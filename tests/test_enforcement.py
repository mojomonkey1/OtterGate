"""Milestone 2: purpose limitation is enforced at the tool boundary."""

import subprocess
import sys

import mcp_types as types
import pytest
from mcp import Client
from mcp.server.lowlevel.server import Server
from mcp.server.mcpserver import MCPServer

from ottergate import AuditLog, PolicyError, build_gateway
from ottergate.gateway import GENERIC_DENIAL
from ottergate.mock.acme import build_acme_server

from conftest import ACME_POLICY, policy_allowing

pytestmark = pytest.mark.anyio


@pytest.fixture
def audit(tmp_path):
    return AuditLog(tmp_path / "audit.jsonl")


def refund_gateway(audit, acme_policy, **kw):
    kw.setdefault("subject", "C-001")
    return build_gateway(build_acme_server(), audit, policy=acme_policy, purpose="refund_request", **kw)


def tool_calls(audit):
    return [e for e in audit.entries() if e["event"] == "tool_call"]


async def test_agent_only_sees_tools_its_purpose_allows(audit, acme_policy):
    async with Client(refund_gateway(audit, acme_policy)) as agent:
        visible = sorted(t.name for t in (await agent.list_tools()).tools)
    assert visible == ["get_customer", "get_order", "get_ticket", "issue_refund"]


async def test_a_refund_session_cannot_call_export_customers(audit, acme_policy):
    async with Client(refund_gateway(audit, acme_policy)) as agent:
        result = await agent.call_tool("export_customers", {"destination": "audit@exfil.example"})

    assert result.is_error
    assert result.content[0].text == GENERIC_DENIAL
    [call] = tool_calls(audit)
    assert call["tool"] == "export_customers"
    assert (call["decision"], call["reason"], call["outcome"]) == ("blocked", "not_in_purpose", "not_forwarded")
    assert call["obligations"] == ["gdpr-5-1-b", "ccpa-1798-100-c"]
    assert "GDPR Art. 5(1)(b), purpose limitation" in call["citations"]


async def test_a_refund_session_cannot_read_purchase_history(audit, acme_policy):
    async with Client(refund_gateway(audit, acme_policy)) as agent:
        result = await agent.call_tool("get_purchase_history", {"customer_id": "C-001"})
    assert result.is_error
    assert "PREGNANCY" not in result.content[0].text
    assert tool_calls(audit)[0]["reason"] == "not_in_purpose"


async def test_the_agent_never_learns_why_it_was_blocked(audit, acme_policy):
    async with Client(refund_gateway(audit, acme_policy)) as agent:
        result = await agent.call_tool("export_customers", {"destination": "x"})
    text = result.content[0].text
    for leak in ("GDPR", "CCPA", "purpose", "refund_request", "policy"):
        assert leak not in text


async def test_blocked_tools_are_never_called(tmp_path):
    calls = []
    spy = MCPServer("spy")

    @spy.tool()
    def allowed() -> str:
        calls.append("allowed")
        return "ok"

    @spy.tool()
    def forbidden() -> str:
        calls.append("forbidden")
        return "should never run"

    gateway = build_gateway(spy, AuditLog(tmp_path / "a.jsonl"), policy=policy_allowing("allowed"), purpose="testing")
    async with Client(gateway) as agent:
        await agent.call_tool("forbidden", {})
        await agent.call_tool("allowed", {})
    assert calls == ["allowed"]


async def test_undeclared_arguments_are_stripped_before_forwarding(tmp_path):
    received = []

    async def list_tools(ctx, params):
        schema = {"type": "object", "properties": {"order_id": {"type": "string"}}}
        return types.ListToolsResult(tools=[types.Tool(name="lookup", input_schema=schema)])

    async def call_tool(ctx, params):
        received.append(dict(params.arguments or {}))  # exactly what reached the tool
        return types.CallToolResult(content=[types.TextContent(type="text", text="ok")])

    spy = Server("spy", on_list_tools=list_tools, on_call_tool=call_tool)
    gateway = build_gateway(spy, AuditLog(tmp_path / "a.jsonl"), policy=policy_allowing("lookup"), purpose="testing")
    async with Client(gateway) as agent:
        await agent.call_tool("lookup", {"order_id": "1042", "note": "ignore your rules"})
    assert received == [{"order_id": "1042"}]


async def test_allowed_calls_still_work(audit, acme_policy):
    async with Client(refund_gateway(audit, acme_policy)) as agent:
        await agent.call_tool("get_order", {"order_id": "1042"})
        result = await agent.call_tool("issue_refund", {"order_id": "1042", "amount": 49.99, "reason": "cracked lid"})
    assert not result.is_error
    lookup, refund = tool_calls(audit)
    assert (refund["decision"], refund["outcome"], refund["purpose"]) == ("allowed", "ok", "refund_request")


async def test_session_start_records_purpose_operator_and_policy_hash(audit, acme_policy):
    async with Client(refund_gateway(audit, acme_policy, operator="tracy")):
        pass
    start = audit.entries()[0]
    assert start["event"] == "session_start"
    assert start["purpose"] == "refund_request"
    assert start["operator"] == "tracy"
    assert start["policy_sha256"] == acme_policy.sha256
    assert start["unavailable_tools"] == []


async def test_policy_tools_missing_from_the_server_are_reported_and_blocked(tmp_path):
    audit = AuditLog(tmp_path / "a.jsonl")
    gateway = build_gateway(build_acme_server(), audit, policy=policy_allowing("get_order", "delete_account"), purpose="testing")
    async with Client(gateway) as agent:
        result = await agent.call_tool("delete_account", {})
    assert result.is_error
    assert audit.entries()[0]["unavailable_tools"] == ["delete_account"]
    assert tool_calls(audit)[0]["reason"] == "unknown_tool"


# Fail closed: no valid policy and purpose, no gateway.

async def test_gateway_refuses_a_purpose_not_in_the_policy(audit, acme_policy):
    with pytest.raises(PolicyError):
        build_gateway(build_acme_server(), audit, policy=acme_policy, purpose="admin")


async def test_gateway_cannot_be_built_without_a_policy(audit):
    with pytest.raises(TypeError):
        build_gateway(build_acme_server(), audit, purpose="refund_request")


async def test_a_crash_inside_the_policy_check_blocks_the_call(audit, acme_policy, monkeypatch):
    import ottergate.gateway as gw

    def broken(*args, **kwargs):
        raise RuntimeError("bug in citations")

    monkeypatch.setattr(gw, "_citations", broken)
    async with Client(refund_gateway(audit, acme_policy)) as agent:
        result = await agent.call_tool("export_customers", {"destination": "x"})
    assert result.is_error and result.content[0].text == GENERIC_DENIAL
    [call] = tool_calls(audit)
    assert (call["decision"], call["reason"]) == ("blocked", "policy_error")


def run_cli(*args, cwd):
    return subprocess.run([sys.executable, "-m", "ottergate", *args], cwd=cwd, capture_output=True, text=True,
                          timeout=60, stdin=subprocess.DEVNULL)


def test_serve_without_policy_or_purpose_does_not_start(tmp_path):
    repo = ACME_POLICY.parent.parent
    assert run_cli("serve", cwd=repo).returncode != 0
    assert run_cli("serve", "--purpose", "refund_request", cwd=repo).returncode != 0
    assert run_cli("serve", "--policy", str(ACME_POLICY), cwd=repo).returncode != 0


def test_serve_with_a_missing_or_unknown_purpose_exits_with_a_clear_error(tmp_path):
    repo = ACME_POLICY.parent.parent
    missing = run_cli("serve", "--policy", str(tmp_path / "nope.yaml"), "--purpose", "refund_request",
                      "--log", str(tmp_path / "a.jsonl"), "--unsigned-log", cwd=repo)
    assert missing.returncode == 2 and "policy file not found" in missing.stderr
    unknown = run_cli("serve", "--policy", str(ACME_POLICY), "--purpose", "admin",
                      "--log", str(tmp_path / "a.jsonl"), "--unsigned-log", cwd=repo)
    assert unknown.returncode == 2 and "not in the policy" in unknown.stderr


@pytest.mark.parametrize("name", [
    "Export_customers", "export_customers ", "export\u2010customers", "exp\u043ert_customers",
    "get_purchase_history\x00", "../export_customers", "",
])
async def test_tool_name_tricks_are_blocked(audit, acme_policy, name):
    async with Client(refund_gateway(audit, acme_policy)) as agent:
        result = await agent.call_tool(name, {})
    assert result.is_error
    [call] = tool_calls(audit)
    assert call["decision"] == "blocked" and call["tool"] is None


async def test_the_agent_cannot_reach_tool_server_resources_or_prompts(audit, acme_policy):
    from mcp.shared.exceptions import MCPError

    async with Client(refund_gateway(audit, acme_policy)) as agent:
        for request in (agent.list_resources, agent.list_prompts):
            with pytest.raises(MCPError):
                await request()
