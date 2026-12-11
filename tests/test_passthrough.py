"""Milestone 1: the gateway forwards faithfully and logs without leaking."""

import pytest
from mcp import Client

from ottergate import AuditLog, build_gateway
from ottergate.minimize import Masked, mask_text
from ottergate.mock.acme import CUSTOMERS, build_acme_server

pytestmark = pytest.mark.anyio


@pytest.fixture
def audit(tmp_path):
    return AuditLog(tmp_path / "audit.jsonl")


async def test_agent_sees_the_same_tools_as_the_server(audit, open_policy):
    async with Client(build_acme_server()) as direct:
        expected = sorted(t.name for t in (await direct.list_tools()).tools)
    async with Client(build_gateway(build_acme_server(), audit, policy=open_policy, purpose="testing")) as agent:
        through_gateway = sorted(t.name for t in (await agent.list_tools()).tools)
    assert through_gateway == expected


async def test_tool_results_pass_through_unchanged(audit, open_policy):
    # Plain-text tools pass through as-is, apart from masking (the order's
    # tracking number is a long number, which is masked unless a policy keeps it).
    async with Client(build_acme_server()) as direct:
        expected = await direct.call_tool("get_order", {"order_id": "1042"})
    async with Client(build_gateway(build_acme_server(), audit, policy=open_policy, purpose="testing")) as agent:
        actual = await agent.call_tool("get_order", {"order_id": "1042"})
    assert actual.content[0].text == mask_text(expected.content[0].text, Masked())
    assert len(actual.content) == len(expected.content) == 1
    assert not actual.is_error


async def test_every_call_is_logged_with_its_session(audit, open_policy):
    async with Client(build_gateway(build_acme_server(), audit, policy=open_policy, purpose="testing", session_id="s-test")) as agent:
        await agent.call_tool("get_customer", {"customer_id": "C-001"})
        await agent.call_tool("get_order", {"order_id": "1042"})

    events = [e["event"] for e in audit.entries()]
    assert events == ["session_start", "tool_call", "tool_call", "session_end"]
    assert all(e["session"] == "s-test" for e in audit.entries())
    assert [e["tool"] for e in audit.entries() if e["event"] == "tool_call"] == ["get_customer", "get_order"]


async def test_audit_log_never_stores_personal_data(audit, open_policy):
    async with Client(build_gateway(build_acme_server(), audit, policy=open_policy, purpose="testing")) as agent:
        await agent.call_tool("get_customer", {"customer_id": "C-001"})
        await agent.call_tool("issue_refund", {"order_id": "1042", "amount": 10.0, "reason": "Ada's lid cracked"})

    raw_log = audit.path.read_text()
    customer = CUSTOMERS["C-001"]
    for value in (customer["name"], customer["email"], customer["phone"], customer["home_address"], "Ada"):
        assert value not in raw_log, f"audit log leaked {value!r}"
    refund = [e for e in audit.entries() if e.get("tool") == "issue_refund"][0]
    assert refund["argument_names"] == ["amount", "order_id", "reason"]
