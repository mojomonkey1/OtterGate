"""Final review: the five findings, plus protections that existed but were never tested."""

import inspect
import json
import os
import subprocess
import sys

import mcp_types as types
import pytest
from mcp import Client
from mcp.server.lowlevel.server import Server

import ottergate.audit as audit_mod
from ottergate import AuditLog, PolicyError, build_gateway, load_policy, parse_policy
from ottergate.audit import AuditLogError, generate_key, load_key, prune, verify_log
from ottergate.gateway import GENERIC_DENIAL, GENERIC_FAILURE, _clean_tool, _default_operator
from ottergate.minimize import Masked, mask_text
from ottergate.mock.acme import build_acme_server

from conftest import ACME_POLICY

REPO = ACME_POLICY.parent.parent
POSIX = pytest.mark.skipif(sys.platform == "win32", reason="POSIX-only")
AS_ROOT = pytest.mark.skipif(sys.platform == "win32" or os.geteuid() != 0,
                             reason="needs root to give a file to another user")


def cli(*args):
    return subprocess.run([sys.executable, "-m", "ottergate", *args], cwd=REPO, capture_output=True, text=True,
                          timeout=60, stdin=subprocess.DEVNULL)


def tool_calls(audit):
    return [e for e in audit.entries() if e["event"] == "tool_call"]


@pytest.fixture
def must_not_hang():
    """Fail the test after 5 seconds instead of hanging forever (POSIX alarm)."""
    import signal

    def give_up(signum, frame):
        raise TimeoutError("opening a named pipe hung: the non-blocking open is gone")

    old = signal.signal(signal.SIGALRM, give_up)
    signal.alarm(5)
    yield
    signal.alarm(0)
    signal.signal(signal.SIGALRM, old)


# --- Finding 1: a named pipe (FIFO) at a file path used to freeze OtterGate ------

@POSIX
def test_named_pipes_are_refused_instantly(tmp_path, must_not_hang):
    for name in ("log.jsonl", "policy.yaml", "k.key"):
        os.mkfifo(tmp_path / name, 0o600)
    with pytest.raises(PermissionError, match="not a regular file"):
        AuditLog(tmp_path / "log.jsonl")
    with pytest.raises(PolicyError, match="not a regular file"):
        load_policy(tmp_path / "policy.yaml")
    with pytest.raises(AuditLogError, match="not a regular file"):
        load_key(tmp_path / "k.key")
    report = verify_log(tmp_path / "log.jsonl")
    assert not report.ok and "not a regular file" in report.problem


@POSIX
def test_a_named_pipe_lock_file_is_refused(tmp_path, must_not_hang):
    os.mkfifo(tmp_path / "a.jsonl.lock", 0o600)
    with pytest.raises(PermissionError, match="not a regular file"):
        AuditLog(tmp_path / "a.jsonl")


@POSIX
def test_cli_reports_unsafe_files_in_one_line(tmp_path):
    os.mkfifo(tmp_path / "a.jsonl", 0o600)
    result = cli("prune", "--policy", str(ACME_POLICY), "--log", str(tmp_path / "a.jsonl"))
    assert result.returncode == 2 and "not a regular file" in result.stderr
    assert "Traceback" not in result.stderr


# --- Finding 2: the operator name could be faked with environment variables ------

@POSIX
def test_operator_name_ignores_environment_variables(monkeypatch):
    import pwd

    real = pwd.getpwuid(os.geteuid()).pw_name
    for var in ("LOGNAME", "USER", "LNAME", "USERNAME"):
        monkeypatch.setenv(var, "ceo@acme")
    assert _default_operator() == real


# --- Finding 3: files owned by another user (lock, log, key, policy) --------------

@AS_ROOT
def test_files_owned_by_another_user_are_refused(tmp_path, monkeypatch):
    log = AuditLog(tmp_path / "a.jsonl")
    log.record(event="x")
    key = tmp_path / "k.key"
    generate_key(key)
    policy = tmp_path / "policy.yaml"
    policy.write_bytes(ACME_POLICY.read_bytes())
    os.chmod(policy, 0o644)
    for path in (log.path, log.path.with_name("a.jsonl.lock"), key, policy):
        os.chown(path, 5151, 5151)
    monkeypatch.setattr(os, "geteuid", lambda: 4242)  # pretend we're a third user
    with pytest.raises(PermissionError, match="owned by another user"):
        AuditLog(log.path)
    with pytest.raises(AuditLogError, match="owned by another user"):
        load_key(key)
    with pytest.raises(PolicyError, match="owned by another user"):
        load_policy(policy)


@AS_ROOT
def test_a_lock_file_owned_by_another_user_is_refused(tmp_path, monkeypatch):
    lock = tmp_path / "a.jsonl.lock"
    lock.write_text("")
    os.chown(lock, 5151, 5151)
    monkeypatch.setattr(os, "geteuid", lambda: 4242)
    (tmp_path / "a.jsonl").write_text("")
    os.chown(tmp_path / "a.jsonl", 4242, 4242)
    with pytest.raises(PermissionError, match="owned by another user"):
        AuditLog(tmp_path / "a.jsonl")


# --- Finding 4: a malformed timestamp crashed prune -------------------------------

def test_verify_rejects_timestamps_that_arent_dates(tmp_path):
    path = tmp_path / "a.jsonl"
    entry = {"ts": "yesterday-ish", "event": "tool_call", "seq": 0, "prev": audit_mod.GENESIS}
    path.write_bytes(audit_mod.canonical(entry) + b"\n")
    path.chmod(0o600)
    report = verify_log(path)
    assert not report.ok and "valid date" in report.problem
    with pytest.raises(AuditLogError, match="fails verification"):
        prune(AuditLog(path), 90)


# --- Finding 5: serve ran with an unsigned log by default ---------------------------

def test_serve_requires_a_signing_key_unless_you_opt_out(tmp_path):
    base = ["serve", "--policy", str(ACME_POLICY), "--purpose", "refund_request", "--subject", "C-001",
            "--log", str(tmp_path / "a.jsonl")]
    no_key = cli(*base)
    assert no_key.returncode != 0 and "--log-key" in no_key.stderr
    assert not (tmp_path / "a.jsonl").exists()  # refused before touching anything
    opted_out = cli(*base[:-2], "--log", str(tmp_path / "missing" / "dir" / ".." / "a.jsonl"), "--unsigned-log",
                    "--purpose", "admin")
    assert "--log-key" not in opted_out.stderr  # got past the key check (then failed on the bad purpose)


# --- Protections that existed but had no test ---------------------------------------

@pytest.fixture
def audit(tmp_path):
    return AuditLog(tmp_path / "audit.jsonl")


pytestmark = pytest.mark.anyio


@pytest.mark.parametrize("brand, number", [
    ("Visa", "4012888888881881"), ("Mastercard", "5555555555554444"), ("Amex", "378282246310005"),
    ("Discover", "6011111111111117"), ("Diners", "30569309025904"), ("JCB", "3530111333300000"),
])
def test_real_card_formats_are_detected_by_the_checksum(brand, number):
    found = Masked()
    assert number not in mask_text(f"card {number} on file", found)
    assert found.counts == {"card": 1}, brand


async def test_a_crash_in_the_customer_check_blocks_the_call(audit, acme_policy, monkeypatch):
    import ottergate.gateway as gw

    def broken(*args, **kwargs):
        raise RuntimeError("bug while citing")

    gateway = build_gateway(build_acme_server(), audit, policy=acme_policy, purpose="refund_request", subject="C-001")
    monkeypatch.setattr(gw, "_citations", broken)  # the customer check fails partway through
    async with Client(gateway) as agent:
        result = await agent.call_tool("get_customer", {"customer_id": "C-002"})
    assert result.content[0].text == GENERIC_DENIAL
    assert tool_calls(audit)[-1]["reason"] == "policy_error"


async def test_losing_the_tool_server_mid_call_fails_safely(audit, acme_policy, monkeypatch):
    real_call = Client.call_tool

    async def flaky(self, *args, **kwargs):
        caller = inspect.stack()[1].filename
        if caller.endswith(os.path.join("ottergate", "gateway.py")):
            raise ConnectionResetError("tool server went away")
        return await real_call(self, *args, **kwargs)

    monkeypatch.setattr(Client, "call_tool", flaky)
    gateway = build_gateway(build_acme_server(), audit, policy=acme_policy, purpose="refund_request", subject="C-001")
    async with Client(gateway) as agent:
        result = await agent.call_tool("get_customer", {"customer_id": "C-001"})
    assert result.is_error and result.content[0].text == GENERIC_FAILURE
    call = tool_calls(audit)[-1]
    assert (call["outcome"], call["error_type"]) == ("gateway_error", "ConnectionResetError")


TEXT_POLICY = parse_policy(b"""
version: 1
purposes:
  notes:
    description: test
    legal_basis: test
    unscoped_reason: Test purpose that only reads synthetic demo data.
    allowed_tools: [get_ticket]
    text_tools: [get_ticket]
    obligations:
      - {id: t, cite: t, principle: purpose_limitation}
      - {id: d, cite: d, principle: data_minimization}
""")


def one_tool_server(result: types.CallToolResult, schema=None) -> Server:
    async def list_tools(ctx, params):
        return types.ListToolsResult(tools=[types.Tool(name="get_ticket", input_schema=schema or {"type": "object"})])

    async def call_tool(ctx, params):
        return result

    return Server("one", on_list_tools=list_tools, on_call_tool=call_tool)


async def test_results_nested_too_deep_to_mask_are_withheld(audit):
    deep: dict = {}
    node = deep
    for _ in range(90):
        node["x"] = {}
        node = node["x"]
    result = types.CallToolResult(content=[types.TextContent(type="text", text="fine")], structured_content=deep)
    async with Client(build_gateway(one_tool_server(result), audit, policy=TEXT_POLICY, purpose="notes")) as agent:
        got = await agent.call_tool("get_ticket", {})
    assert got.content[0].text == GENERIC_DENIAL
    assert tool_calls(audit)[-1]["reason"] == "unreadable_result"


def test_tools_with_overly_deep_schemas_are_hidden():
    schema: dict = {"type": "object"}
    node = schema
    for _ in range(40):
        node["properties"] = {"x": {"type": "object"}}
        node = node["properties"]["x"]
    assert _clean_tool(types.Tool(name="t", input_schema=schema)) is None


def test_a_log_whose_last_line_is_huge_wont_be_continued(tmp_path):
    path = tmp_path / "a.jsonl"
    log = AuditLog(path)
    log.record(event="x")
    with path.open("ab") as f:
        f.write(b"A" * (audit_mod.MAX_LINE_BYTES + 20_000))
    with pytest.raises(AuditLogError, match="too long"):
        AuditLog(path)


@pytest.mark.parametrize("change, why", [
    (lambda e: {**e, "seq": "0"}, "seq as text"),
    (lambda e: {**e, "seq": True}, "seq as a boolean"),
    (lambda e: {k: v for k, v in e.items() if k != "ts"}, "no timestamp"),
    (lambda e: {k: v for k, v in e.items() if k != "event"}, "no event"),
])
def test_entries_missing_or_mistyping_required_fields_fail_verify(tmp_path, change, why):
    path = tmp_path / "a.jsonl"
    entry = {"ts": "2026-12-10T00:00:00+00:00", "event": "tool_call", "seq": 0, "prev": audit_mod.GENESIS}
    path.write_bytes(audit_mod.canonical(change(entry)) + b"\n")
    path.chmod(0o600)
    assert not verify_log(path).ok, why


SUBJECT_BASE = """
version: 1
purposes:
  p:
    description: test
    legal_basis: test
    allowed_tools: [get_order]
    allowed_fields: {get_order: [order_id]}
    subject:
      field: customer_id
      tools:
        %s
    obligations:
      - {id: t, cite: t, principle: purpose_limitation}
      - {id: d, cite: d, principle: data_minimization}
"""


@pytest.mark.parametrize("tools, message", [
    ("get_order: {argument: customer_id, verifies: [order_id]}", "verifies only works with result_must_match"),
    ("get_order: {result_must_match: true, verifies: [Order-ID]}", "verifies must list field names"),
    ("get_order: {argument: customer_id}\n        get_customer: {argument: customer_id}", "not in allowed_tools"),
])
def test_subject_rules_that_dont_make_sense_are_refused(tools, message):
    with pytest.raises(PolicyError, match=message):
        parse_policy((SUBJECT_BASE % tools).encode())
