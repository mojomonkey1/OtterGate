"""Code-review checklist: access control, session limits, input validation, CI hygiene."""

import json
import re
import tomllib

import mcp_types as types
import pytest
from mcp import Client
from mcp.server.lowlevel.server import Server

import ottergate.gateway as gw
from ottergate import AuditLog, PolicyError, build_gateway, parse_policy
from ottergate.gateway import GENERIC_DENIAL, _check_arguments
from ottergate.mock.acme import build_acme_server

from conftest import ACME_POLICY

REPO = ACME_POLICY.parent.parent
pytestmark = pytest.mark.anyio


@pytest.fixture
def audit(tmp_path):
    return AuditLog(tmp_path / "audit.jsonl")


def tool_calls(audit):
    return [e for e in audit.entries() if e["event"] == "tool_call"]


def refund_session(audit, acme_policy, **kw):
    return build_gateway(build_acme_server(), audit, policy=acme_policy, purpose="refund_request",
                         subject="C-001", **kw)


# --- Broken access control: repeating an allowed action -----------------------------

async def test_one_refund_per_session(audit, acme_policy):
    async with Client(refund_session(audit, acme_policy)) as agent:
        await agent.call_tool("get_order", {"order_id": "1042"})
        first = await agent.call_tool("issue_refund", {"order_id": "1042", "amount": 10.0, "reason": "x"})
        second = await agent.call_tool("issue_refund", {"order_id": "1042", "amount": 10.0, "reason": "x"})
    assert not first.is_error
    assert second.content[0].text == GENERIC_DENIAL
    assert tool_calls(audit)[-1]["reason"] == "tool_call_limit"


async def test_the_tool_itself_refuses_refunds_beyond_the_order_total(tmp_path):
    async with Client(build_acme_server()) as tools:  # straight to the tool, no gateway
        results = [json.loads((await tools.call_tool("issue_refund", {"order_id": "1042", "amount": 30.0,
                                                                        "reason": "x"})).content[0].text)
                   for _ in range(2)]
    assert results[0]["status"] == "issued"
    assert "error" in results[1]  # 30 + 30 > 49.99


# --- Broken access control: a purpose without a customer lock ------------------------

UNLOCKED = """
version: 1
purposes:
  lookup:
    description: Look up any customer
    legal_basis: contract
    allowed_tools: [get_customer]
    allowed_fields: {get_customer: [customer_id, name]}
%s    obligations:
      - {id: t, cite: t, principle: purpose_limitation}
      - {id: d, cite: d, principle: data_minimization}
"""


def test_a_purpose_without_a_customer_lock_must_say_why():
    with pytest.raises(PolicyError, match="unscoped_reason"):
        parse_policy((UNLOCKED % "").encode())
    with pytest.raises(PolicyError):
        parse_policy((UNLOCKED % "    unscoped_reason: because\n").encode())  # too short to be a real reason
    ok = parse_policy((UNLOCKED % "    unscoped_reason: Fraud team reviews flagged accounts across customers.\n").encode())
    assert ok.purpose("lookup").subject is None


def test_a_customer_locked_purpose_cant_also_claim_to_be_unscoped():
    text = ACME_POLICY.read_bytes().replace(
        b"    max_records_per_call: 1\n    # One customer",
        b"    unscoped_reason: Not needed, but trying anyway to be sure.\n    max_records_per_call: 1\n    # One customer", 1)
    with pytest.raises(PolicyError, match="only applies to purposes without a subject"):
        parse_policy(text)


async def test_unlocked_sessions_are_flagged_in_the_log(audit):
    policy = parse_policy((UNLOCKED % "    unscoped_reason: Fraud team reviews flagged accounts across customers.\n").encode())
    async with Client(build_gateway(build_acme_server(), audit, policy=policy, purpose="lookup")):
        pass
    assert audit.entries()[0]["unscoped"] is True


# --- Authentication: who may start a session ------------------------------------------

def operators_policy(accounts: str) -> bytes:
    return ACME_POLICY.read_bytes().replace(
        b"    max_records_per_call: 1\n    # One customer",
        b"    allowed_operators: " + accounts.encode() + b"\n    max_records_per_call: 1\n    # One customer", 1)


async def test_only_listed_accounts_may_start_a_session(audit):
    policy = parse_policy(operators_policy("[support-bot]"))
    with pytest.raises(PolicyError, match="may not start"):
        build_gateway(build_acme_server(), audit, policy=policy, purpose="refund_request", subject="C-001",
                      operator="intern")
    build_gateway(build_acme_server(), audit, policy=policy, purpose="refund_request", subject="C-001",
                  operator="support-bot")


def test_allowed_operators_must_be_a_real_list():
    with pytest.raises(PolicyError):
        parse_policy(operators_policy("[]"))
    with pytest.raises(PolicyError):
        parse_policy(operators_policy("[a, a]"))


# --- Sessions: rate limits and expiry ---------------------------------------------------

async def test_calls_beyond_the_session_limit_are_refused(audit, acme_policy):
    async with Client(refund_session(audit, acme_policy)) as agent:
        results = [await agent.call_tool("get_customer", {"customer_id": "C-001"}) for _ in range(27)]
    assert all(not r.is_error for r in results[:25])
    assert all(r.content[0].text == GENERIC_DENIAL for r in results[25:])
    assert tool_calls(audit)[-1]["reason"] == "call_limit"


async def test_blocked_attempts_count_toward_the_limit(audit, acme_policy):
    async with Client(refund_session(audit, acme_policy)) as agent:
        for _ in range(25):
            await agent.call_tool("export_customers", {"destination": "x"})  # all blocked
        result = await agent.call_tool("get_customer", {"customer_id": "C-001"})
    assert result.content[0].text == GENERIC_DENIAL
    assert tool_calls(audit)[-1]["reason"] == "call_limit"


async def test_sessions_expire(audit, acme_policy, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(gw.time, "monotonic", lambda: clock[0])
    async with Client(refund_session(audit, acme_policy)) as agent:
        early = await agent.call_tool("get_customer", {"customer_id": "C-001"})
        clock[0] += 31 * 60  # the refund purpose allows 30 minutes
        late = await agent.call_tool("get_customer", {"customer_id": "C-001"})
    assert not early.is_error
    assert late.content[0].text == GENERIC_DENIAL
    assert tool_calls(audit)[-1]["reason"] == "session_expired"


def test_purposes_get_limits_even_when_they_set_none():
    policy = parse_policy((UNLOCKED % "    unscoped_reason: Fraud team reviews flagged accounts across customers.\n").encode())
    limits = policy.purpose("lookup").limits
    assert (limits.max_calls_per_session, limits.max_session_minutes) == (200, 60)


@pytest.mark.parametrize("bad", ["{issue_refund: 0}", "{issue_refund: -1}", "{issue_refund: true}", "{nonexistent: 1}"])
def test_per_tool_limits_must_make_sense(bad):
    text = ACME_POLICY.read_bytes().replace(b"max_calls_per_tool: {issue_refund: 1}",
                                            f"max_calls_per_tool: {bad}".encode())
    with pytest.raises(PolicyError):
        parse_policy(text)


# --- Input validation: arguments must match the tool's declared schema -----------------

async def test_wrong_argument_types_never_reach_the_tool(audit, acme_policy):
    calls = []

    async def list_tools(ctx, params):
        schema = {"type": "object", "required": ["customer_id"],
                  "properties": {"customer_id": {"type": "string"}}}
        return types.ListToolsResult(tools=[types.Tool(name=n, input_schema=schema) for n in
                                            ("get_ticket", "get_customer", "get_order", "issue_refund")])

    async def call_tool(ctx, params):
        calls.append(params.arguments)
        return types.CallToolResult(content=[types.TextContent(type="text", text="{}")])

    spy = Server("spy", on_list_tools=list_tools, on_call_tool=call_tool)
    gateway = build_gateway(spy, audit, policy=acme_policy, purpose="refund_request", subject="C-001")
    async with Client(gateway) as agent:
        for bad in ({"customer_id": ["C-001"]}, {"customer_id": {"$ne": None}}, {"customer_id": 1}, {}):
            result = await agent.call_tool("get_customer", bad)
            assert result.content[0].text == GENERIC_DENIAL
    assert calls == []
    assert {c["reason"] for c in tool_calls(audit)} == {"invalid_arguments"}


@pytest.mark.parametrize("args, schema, ok", [
    ({"n": 1}, {"properties": {"n": {"type": "integer"}}}, True),
    ({"n": True}, {"properties": {"n": {"type": "integer"}}}, False),  # a boolean is not a number
    ({"n": 1.5}, {"properties": {"n": {"type": "number"}}}, True),
    ({"s": "x"}, {"properties": {"s": {"type": "string", "enum": ["a", "b"]}}}, False),
    ({"s": None}, {"properties": {"s": {"anyOf": [{"type": "string"}, {"type": "null"}]}}}, True),
    ({"s": 3}, {"properties": {"s": {"anyOf": [{"type": "string"}, {"type": "null"}]}}}, False),
    ({"s": "x"}, {"properties": {"s": {"type": ["string", "null"]}}}, True),
    ({}, {"required": ["s"], "properties": {"s": {"type": "string"}}}, False),
    ({"s": "x"}, {"properties": {"s": {}}}, True),  # no type declared: left to the tool
])
def test_argument_checks(args, schema, ok):
    assert _check_arguments(args, schema) is ok


# --- Misconfiguration: CI and build hygiene -------------------------------------------

def test_ci_installs_only_hash_checked_packages():
    workflow = (REPO / ".github" / "workflows" / "tests.yml").read_text()
    installs = re.findall(r"pip install[^\n]*", workflow)
    assert installs, "no install step found"
    for line in installs:
        assert "--require-hashes" in line and "-r requirements.lock" in line, line
    assert "--upgrade pip" not in workflow and " -e " not in workflow


def test_the_build_backend_is_pinned_exactly():
    build = tomllib.loads((REPO / "pyproject.toml").read_text())["build-system"]["requires"]
    assert all(re.fullmatch(r"[A-Za-z0-9_.-]+==[0-9][\w.]*", r) for r in build), build
