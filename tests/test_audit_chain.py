"""Milestone 4: the audit log is tamper-evident, and retention pruning is verifiable."""

import json
import multiprocessing
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import pytest
from mcp import Client

import ottergate.audit as audit_mod
from ottergate import AuditLog, build_gateway
from ottergate.audit import GENESIS, AuditLogError, entry_hash, generate_key, load_key, prune, verify_log
from ottergate.mock.acme import build_acme_server

from conftest import ACME_POLICY

REPO = ACME_POLICY.parent.parent
KEY = b"k" * 32


def write_entries(log: AuditLog, n: int) -> None:
    for i in range(n):
        log.record(event="tool_call", tool="get_order", decision="blocked" if i % 2 else "allowed")


def lines(path):
    return path.read_bytes().splitlines(keepends=True)


def rewrite(path, new_lines):
    path.write_bytes(b"".join(new_lines))


# --- The chain ----------------------------------------------------------------

def test_entries_are_numbered_and_chained(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    write_entries(log, 3)
    e = log.entries()
    assert [x["seq"] for x in e] == [0, 1, 2]
    assert e[0]["prev"] == GENESIS
    assert e[1]["prev"] == entry_hash(e[0]) and e[2]["prev"] == entry_hash(e[1])


def test_a_fresh_log_verifies(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    write_entries(log, 5)
    report = verify_log(log.path)
    assert report.ok and report.entries == 5 and report.head == entry_hash(log.entries()[-1])


def test_an_edited_line_is_named(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    write_entries(log, 5)
    ls = lines(log.path)
    ls[1] = ls[1].replace(b'"decision":"blocked"', b'"decision":"allowed"')
    rewrite(log.path, ls)
    report = verify_log(log.path)
    assert not report.ok and report.line == 2 and "changed" in report.problem


@pytest.mark.parametrize("tamper, why", [
    (lambda ls: ls[:2] + ls[3:], "removed"),
    (lambda ls: [ls[0], ls[2], ls[1], *ls[3:]], "reordered"),
    (lambda ls: ls[:2] + [ls[1]] + ls[2:], "duplicated"),
    (lambda ls: ls[1:], "first line removed"),
    (lambda ls: ls[:2] + [b"\n"] + ls[2:], "blank line"),
    (lambda ls: ls[:2] + [b"not json\n"] + ls[2:], "garbage"),
])
def test_removing_reordering_or_inserting_lines_is_caught(tmp_path, tamper, why):
    log = AuditLog(tmp_path / "a.jsonl")
    write_entries(log, 5)
    rewrite(log.path, tamper(lines(log.path)))
    assert not verify_log(log.path).ok, why


def test_duplicate_keys_in_a_line_are_caught(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    write_entries(log, 2)
    ls = lines(log.path)
    ls[1] = ls[1].replace(b'{"decision":"blocked"', b'{"decision":"allowed","decision":"blocked"')
    rewrite(log.path, ls)
    assert not verify_log(log.path).ok


def test_events_cannot_set_chain_fields(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    for field in ("seq", "prev", "mac", "ts"):
        with pytest.raises(ValueError):
            log.record(event="x", **{field: "forged"})


# --- Anchors: catching a log that was cut short or rewritten without a key -------

def test_an_anchor_catches_a_log_cut_short(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    write_entries(log, 5)
    anchor = verify_log(log.path).head
    rewrite(log.path, lines(log.path)[:-1])
    assert verify_log(log.path).ok  # without an anchor, a cut end looks fine...
    report = verify_log(log.path, anchor=anchor)
    assert not report.ok and "anchored entry not found" in report.problem  # ...with one, it doesn't


def test_an_anchor_still_passes_when_entries_are_added_after_it(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    write_entries(log, 3)
    anchor = verify_log(log.path).head
    write_entries(log, 3)
    assert verify_log(log.path, anchor=anchor).ok


def test_an_anchor_catches_a_full_rewrite(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    write_entries(log, 3)
    anchor = verify_log(log.path).head
    log.path.unlink()
    forged = AuditLog(log.path)
    forged.record(event="tool_call", tool="get_order", decision="allowed")
    assert verify_log(log.path).ok and not verify_log(log.path, anchor=anchor).ok


# --- Keys: a forger without the key can't rebuild the chain ----------------------

def test_keyed_entries_carry_macs_and_verify_with_the_key(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl", key=KEY)
    write_entries(log, 3)
    assert all("mac" in e for e in log.entries())
    assert verify_log(log.path, key=KEY).ok


def test_a_forged_log_rebuilt_without_the_key_fails(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl", key=KEY)
    write_entries(log, 3)
    # The forger rebuilds a perfect-looking chain, but can't compute the MACs.
    log.path.unlink()
    forged = AuditLog(log.path)
    write_entries(forged, 3)
    assert verify_log(log.path).ok
    assert not verify_log(log.path, key=KEY).ok


def test_editing_the_last_entry_is_caught_with_a_key(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl", key=KEY)
    write_entries(log, 3)
    ls = lines(log.path)
    ls[-1] = ls[-1].replace(b'"decision":"allowed"', b'"decision":"blocked"')
    rewrite(log.path, ls)
    report = verify_log(log.path, key=KEY)
    assert not report.ok and report.line == 3


def test_the_wrong_key_fails(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl", key=KEY)
    write_entries(log, 2)
    assert not verify_log(log.path, key=b"x" * 32).ok


def test_a_keyed_log_wont_continue_after_a_forged_last_entry(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl", key=KEY)
    write_entries(log, 2)
    AuditLog(log.path).record(event="tool_call", tool="x", decision="allowed")  # written without the key
    with pytest.raises(AuditLogError, match="key check"):
        AuditLog(log.path, key=KEY)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_key_files_must_be_owner_only_and_long_enough(tmp_path):
    path = tmp_path / "key"
    generate_key(path)
    assert oct(os.stat(path).st_mode & 0o777) == "0o600"
    assert len(load_key(path)) >= 32
    os.chmod(path, 0o640)
    with pytest.raises(AuditLogError, match="owner only"):
        load_key(path)
    short = tmp_path / "short"
    short.write_text("abc")
    os.chmod(short, 0o600)
    with pytest.raises(AuditLogError, match="bytes"):
        load_key(short)


def test_keygen_never_overwrites(tmp_path):
    path = tmp_path / "key"
    generate_key(path)
    before = path.read_bytes()
    with pytest.raises(FileExistsError):
        generate_key(path)
    assert path.read_bytes() == before


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlinks")
def test_symlinked_keys_and_lock_files_are_refused(tmp_path):
    real = tmp_path / "real"
    generate_key(real)
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(AuditLogError, match="symlink"):
        load_key(link)
    (tmp_path / "a.jsonl.lock").symlink_to(tmp_path / "victim")
    with pytest.raises(PermissionError, match="symlink"):
        AuditLog(tmp_path / "a.jsonl")


# --- Startup and failure ---------------------------------------------------------

def test_a_log_with_a_corrupt_last_line_wont_be_continued(tmp_path):
    path = tmp_path / "a.jsonl"
    log = AuditLog(path)
    write_entries(log, 2)
    with path.open("ab") as f:
        f.write(b'{"half": "an entry"\n')
    with pytest.raises(AuditLogError, match="last line"):
        AuditLog(path)


@pytest.mark.anyio
async def test_if_the_log_cant_be_written_the_session_stops(tmp_path, acme_policy, monkeypatch):
    log = AuditLog(tmp_path / "a.jsonl")
    calls = []
    real_record = AuditLog.record

    def failing_record(self, **event):
        if event.get("event") == "tool_call":
            calls.append(event.get("tool"))
            raise AuditLogError("disk full")
        return real_record(self, **event)

    monkeypatch.setattr(AuditLog, "record", failing_record)
    gateway = build_gateway(build_acme_server(), log, policy=acme_policy, purpose="refund_request", subject="C-001")
    async with Client(gateway) as agent:
        first = await agent.call_tool("get_customer", {"customer_id": "C-001"})
        second = await agent.call_tool("get_customer", {"customer_id": "C-001"})
    assert first.is_error and second.is_error
    assert calls == ["get_customer"]  # the second call never got as far as the tool


# --- Concurrency -----------------------------------------------------------------

def _append_many(path: str, n: int) -> None:
    log = AuditLog(path)
    for _ in range(n):
        log.record(event="tool_call", tool="t", decision="allowed")


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file locking")
def test_several_processes_appending_at_once_keep_one_chain(tmp_path):
    path = str(tmp_path / "a.jsonl")
    AuditLog(path)
    ctx = multiprocessing.get_context("spawn")
    procs = [ctx.Process(target=_append_many, args=(path, 40)) for _ in range(4)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(60)
    report = verify_log(path)
    assert report.ok and report.entries == 160


# --- Retention -------------------------------------------------------------------

class _Clock:
    def __init__(self, start):
        self.now_value = start

    def now(self, tz=None):
        return self.now_value

    def __getattr__(self, name):
        return getattr(datetime, name)


def aged_log(tmp_path, monkeypatch, key=None):
    """Entries at day 0, 10, 50, 100 and 120."""
    clock = _Clock(datetime(2026, 1, 1, tzinfo=timezone.utc))
    monkeypatch.setattr(audit_mod, "datetime", clock)
    log = AuditLog(tmp_path / "a.jsonl", key=key)
    for day in (0, 10, 50, 100, 120):
        clock.now_value = datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(days=day)
        log.record(event="tool_call", tool="t", decision="allowed", day=day)
    monkeypatch.setattr(audit_mod, "datetime", datetime)
    return log, datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(days=121)


def test_prune_removes_old_entries_and_records_what_it_removed(tmp_path, monkeypatch):
    log, now = aged_log(tmp_path, monkeypatch)
    removed = prune(log, 90, now=now)
    assert removed == 2  # day 0 and day 10 are more than 90 days old
    entries = log.entries()
    assert [e.get("day") for e in entries[:3]] == [50, 100, 120]
    marker = entries[-1]
    assert marker["event"] == "retention_prune" and marker["removed_count"] == 2 and marker["retention_days"] == 90
    report = verify_log(log.path)
    assert report.ok and any("retention pruning" in n for n in report.notes)


def test_prune_keeps_the_log_owner_only(tmp_path, monkeypatch):
    log, now = aged_log(tmp_path, monkeypatch)
    prune(log, 90, now=now)
    assert oct(os.stat(log.path).st_mode & 0o777) == "0o600"


def test_quietly_removing_more_entries_after_a_prune_is_caught(tmp_path, monkeypatch):
    log, now = aged_log(tmp_path, monkeypatch)
    prune(log, 90, now=now)
    rewrite(log.path, lines(log.path)[1:])  # also drop day 50, which retention kept
    assert not verify_log(log.path).ok


def test_removing_old_entries_without_a_prune_record_is_caught(tmp_path, monkeypatch):
    log, _ = aged_log(tmp_path, monkeypatch)
    rewrite(log.path, lines(log.path)[2:])
    report = verify_log(log.path)
    assert not report.ok and "no retention_prune" in report.problem


def test_prune_refuses_a_log_that_fails_verification(tmp_path, monkeypatch):
    log, now = aged_log(tmp_path, monkeypatch)
    ls = lines(log.path)
    ls[0] = ls[0].replace(b'"decision":"allowed"', b'"decision":"blocked"')
    rewrite(log.path, ls)
    with pytest.raises(AuditLogError, match="fails verification"):
        prune(log, 90, now=now)
    assert lines(log.path)[0] == ls[0]  # evidence left exactly as found


def test_keyed_prune_records_are_signed(tmp_path, monkeypatch):
    log, now = aged_log(tmp_path, monkeypatch, key=KEY)
    prune(log, 90, now=now)
    assert verify_log(log.path, key=KEY).ok


def test_pruning_everything_still_verifies(tmp_path, monkeypatch):
    log, _ = aged_log(tmp_path, monkeypatch)
    prune(log, 1, now=datetime(2027, 1, 1, tzinfo=timezone.utc), force=True)
    assert len(log.entries()) == 1 and verify_log(log.path).ok


# --- Command line ----------------------------------------------------------------

def cli(*args, cwd=REPO):
    return subprocess.run([sys.executable, "-m", "ottergate", *args], cwd=cwd, capture_output=True, text=True,
                          timeout=120, stdin=subprocess.DEVNULL)


def test_verify_command_exit_codes(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    write_entries(log, 3)
    assert cli("verify", "--log", str(log.path)).returncode == 0
    ls = lines(log.path)
    ls[0] = ls[0].replace(b'"decision":"allowed"', b'"decision":"blocked"')
    rewrite(log.path, ls)
    result = cli("verify", "--log", str(log.path))
    assert result.returncode == 1 and "BROKEN at line 1" in result.stdout


def test_prune_command_uses_the_policy_retention(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    write_entries(log, 3)
    result = cli("prune", "--policy", str(ACME_POLICY), "--log", str(log.path))
    assert result.returncode == 0 and "nothing older than 90 days" in result.stdout


def test_demo_proves_tampering_is_caught(tmp_path):
    result = cli("demo", "--log", str(tmp_path / "d.jsonl"))
    assert result.returncode == 0
    assert "verify: OK" in result.stdout and "verify: BROKEN at line" in result.stdout


def test_demo_with_a_key(tmp_path):
    key = tmp_path / "key"
    assert cli("keygen", str(key)).returncode == 0
    result = cli("demo", "--log", str(tmp_path / "d.jsonl"), "--log-key", str(key))
    assert "fails the key check" in result.stdout


@pytest.mark.anyio
async def test_serve_can_front_a_separate_tool_server(tmp_path):
    from mcp import StdioServerParameters

    key = tmp_path / "log.key"
    generate_key(key)
    args = ["-m", "ottergate", "serve", "--policy", str(ACME_POLICY), "--purpose", "refund_request",
            "--subject", "C-001", "--log", str(tmp_path / "a.jsonl"), "--log-key", str(key),
            "--tools-command", f"{sys.executable} -m ottergate.mock"]
    async with Client(StdioServerParameters(command=sys.executable, args=args, cwd=str(REPO))) as agent:
        result = await agent.call_tool("get_customer", {"customer_id": "C-001"})
        blocked = await agent.call_tool("export_customers", {"destination": "x"})
    assert sorted(json.loads(result.content[0].text)) == ["customer_id", "email", "name"]
    assert blocked.is_error
    assert verify_log(tmp_path / "a.jsonl", key=load_key(key)).ok


# --- Found in the milestone 4 review ----------------------------------------------

def test_verify_never_reads_a_giant_line_into_memory(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    write_entries(log, 1)
    with log.path.open("ab") as f:
        f.write(b"A" * (audit_mod.MAX_LINE_BYTES * 3) + b"\n")
    report = verify_log(log.path)
    assert not report.ok and "too long" in report.problem


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_a_log_in_a_folder_others_can_write_to_is_refused(tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    os.chmod(shared, 0o777)
    with pytest.raises(PermissionError, match="writable by other users"):
        AuditLog(shared / "a.jsonl")
    os.chmod(shared, 0o1777)  # sticky, like /tmp: others can't replace our file
    AuditLog(shared / "a.jsonl")


def test_tool_servers_launched_by_serve_get_a_minimal_environment(monkeypatch):
    from ottergate.cli import _tool_server

    params = _tool_server("python -m ottergate.mock")
    assert params.command == "python" and params.args == ["-m", "ottergate.mock"]
    assert params.env is None  # the MCP library then passes only a safe default set of variables


# Aimed at single protections, so each is proven on its own.

def test_a_removed_line_is_reported_as_a_gap_in_the_numbering(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    write_entries(log, 4)
    rewrite(log.path, lines(log.path)[:1] + lines(log.path)[2:])
    report = verify_log(log.path)
    assert not report.ok and "expected entry #1, found #2" in report.problem


def test_a_one_entry_log_must_start_the_chain(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    write_entries(log, 1)
    rewrite(log.path, [lines(log.path)[0].replace(GENESIS.encode(), b"1" * 64)])
    report = verify_log(log.path)
    assert not report.ok and "doesn't start the chain" in report.problem


def test_the_line_reader_stops_at_the_size_limit():
    import io

    big = io.BytesIO(b"A" * (audit_mod.MAX_LINE_BYTES * 5))
    with pytest.raises(ValueError):
        list(audit_mod._bounded_lines(big))
    assert big.tell() <= audit_mod.MAX_LINE_BYTES + 2
