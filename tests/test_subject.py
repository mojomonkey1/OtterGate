"""One customer per session: a refund session for Ada can't touch anyone else's records."""

import mcp_types as types
import pytest
from mcp import Client
from mcp.server.lowlevel.server import Server

from ottergate import AuditLog, PolicyError, build_gateway, parse_policy
from ottergate.gateway import GENERIC_DENIAL
from ottergate.mock.acme import CUSTOMERS, ORDERS, build_acme_server

from conftest import ACME_POLICY

pytestmark = pytest.mark.anyio

ADA, KENJI = "C-001", "C-002"
ADA_ORDER, KENJI_ORDER = "1042", "1043"


@pytest.fixture
def audit(tmp_path):
    return AuditLog(tmp_path / "audit.jsonl")


def session(audit, acme_policy, subject=ADA, downstream=None):
    return build_gateway(downstream or build_acme_server(), audit, policy=acme_policy,
                         purpose="refund_request", subject=subject)


def tool_calls(audit):
    return [e for e in audit.entries() if e["event"] == "tool_call"]


def assert_blocked(result, audit, reason):
    assert result.is_error and result.content[0].text == GENERIC_DENIAL
    call = tool_calls(audit)[-1]
    assert (call["decision"], call["reason"]) == ("blocked", reason)
    return call


# The happy path still works.

async def test_ada_session_handles_adas_refund_end_to_end(audit, acme_policy):
    async with Client(session(audit, acme_policy)) as agent:
        for tool, args in [("get_ticket", {"ticket_id": "T-5001"}), ("get_customer", {"customer_id": ADA}),
                           ("get_order", {"order_id": ADA_ORDER}),
                           ("issue_refund", {"order_id": ADA_ORDER, "amount": 49.99, "reason": "cracked"})]:
            result = await agent.call_tool(tool, args)
            assert not result.is_error, tool
    assert [c["outcome"] for c in tool_calls(audit)] == ["ok"] * 4


# Another customer's data never reaches the agent.

async def test_cannot_look_up_another_customer(audit, acme_policy):
    async with Client(session(audit, acme_policy)) as agent:
        result = await agent.call_tool("get_customer", {"customer_id": KENJI})
    call = assert_blocked(result, audit, "other_subject")
    assert call["outcome"] == "not_forwarded"
    assert call["obligations"] == ["gdpr-5-1-b", "ccpa-1798-100-c"]


async def test_another_customers_order_is_withheld(audit, acme_policy):
    async with Client(session(audit, acme_policy)) as agent:
        result = await agent.call_tool("get_order", {"order_id": KENJI_ORDER})
    call = assert_blocked(result, audit, "other_subject")
    assert call["outcome"] == "withheld"
    assert "Juneau" not in result.content[0].text and KENJI not in result.content[0].text


async def test_cannot_refund_another_customers_order(audit, acme_policy):
    async with Client(session(audit, acme_policy)) as agent:
        result = await agent.call_tool("issue_refund", {"order_id": KENJI_ORDER, "amount": 36.0, "reason": "x"})
    assert_blocked(result, audit, "unverified_record")


async def test_looking_up_another_customers_order_does_not_unlock_a_refund(audit, acme_policy):
    async with Client(session(audit, acme_policy)) as agent:
        await agent.call_tool("get_order", {"order_id": KENJI_ORDER})  # withheld
        result = await agent.call_tool("issue_refund", {"order_id": KENJI_ORDER, "amount": 36.0, "reason": "x"})
    assert_blocked(result, audit, "unverified_record")


async def test_refund_needs_the_order_looked_up_first_even_for_the_right_customer(audit, acme_policy):
    async with Client(session(audit, acme_policy)) as agent:
        blocked = await agent.call_tool("issue_refund", {"order_id": ADA_ORDER, "amount": 1.0, "reason": "x"})
        await agent.call_tool("get_order", {"order_id": ADA_ORDER})
        allowed = await agent.call_tool("issue_refund", {"order_id": ADA_ORDER, "amount": 1.0, "reason": "x"})
    assert blocked.is_error and not allowed.is_error


async def test_a_blocked_refund_never_reaches_the_tool(audit, acme_policy):
    calls = []

    async def list_tools(ctx, params):
        schema = {"type": "object", "properties": {"order_id": {"type": "string"}, "amount": {"type": "number"},
                                                   "reason": {"type": "string"}}}
        return types.ListToolsResult(tools=[types.Tool(name=n, input_schema=schema) for n in
                                            ("get_ticket", "get_customer", "get_order", "issue_refund")])

    async def call_tool(ctx, params):
        calls.append(params.name)
        return types.CallToolResult(content=[types.TextContent(type="text", text="{}")])

    spy = Server("spy", on_list_tools=list_tools, on_call_tool=call_tool)
    async with Client(session(audit, acme_policy, downstream=spy)) as agent:
        await agent.call_tool("issue_refund", {"order_id": KENJI_ORDER, "amount": 36.0, "reason": "x"})
    assert calls == []


async def test_verified_ids_do_not_carry_across_sessions(tmp_path, acme_policy):
    async with Client(session(AuditLog(tmp_path / "a.jsonl"), acme_policy)) as agent:
        await agent.call_tool("get_order", {"order_id": ADA_ORDER})
    audit = AuditLog(tmp_path / "b.jsonl")
    async with Client(session(audit, acme_policy)) as agent:
        result = await agent.call_tool("issue_refund", {"order_id": ADA_ORDER, "amount": 1.0, "reason": "x"})
    assert_blocked(result, audit, "unverified_record")


# Tricks with IDs.

@pytest.mark.parametrize("trick", ["c-001", "C-001 ", " C-001", "C-0O1", "C-001\x00", "C-001,C-002", "*", ""])
async def test_look_alike_customer_ids_are_blocked(audit, acme_policy, trick):
    async with Client(session(audit, acme_policy)) as agent:
        result = await agent.call_tool("get_customer", {"customer_id": trick})
    assert result.is_error


async def test_missing_customer_argument_is_blocked(audit, acme_policy):
    async with Client(session(audit, acme_policy)) as agent:
        result = await agent.call_tool("get_customer", {})
    assert_blocked(result, audit, "invalid_arguments")  # required by the tool's schema


async def test_missing_customer_argument_is_blocked_even_if_the_schema_allows_it(audit, acme_policy):
    async def list_tools(ctx, params):
        loose = {"type": "object", "properties": {"customer_id": {"type": "string"}}}  # nothing required
        return types.ListToolsResult(tools=[types.Tool(name=n, input_schema=loose) for n in
                                            ("get_ticket", "get_customer", "get_order", "issue_refund")])

    async def call_tool(ctx, params):
        return types.CallToolResult(content=[types.TextContent(type="text", text="{}")])

    loose_server = Server("loose", on_list_tools=list_tools, on_call_tool=call_tool)
    async with Client(session(audit, acme_policy, downstream=loose_server)) as agent:
        result = await agent.call_tool("get_customer", {})
    assert_blocked(result, audit, "other_subject")


@pytest.mark.parametrize("order_id", [1042, ["1042"], {"id": "1042"}, None])
async def test_order_ids_of_the_wrong_type_never_count_as_verified(audit, acme_policy, order_id):
    async with Client(session(audit, acme_policy)) as agent:
        await agent.call_tool("get_order", {"order_id": ADA_ORDER})
        result = await agent.call_tool("issue_refund", {"order_id": order_id, "amount": 1.0, "reason": "x"})
    assert result.is_error


async def test_unparseable_results_are_withheld(audit, acme_policy):
    async def list_tools(ctx, params):
        schema = {"type": "object", "properties": {"order_id": {"type": "string"}}}
        return types.ListToolsResult(tools=[types.Tool(name="get_order", input_schema=schema)])

    async def call_tool(ctx, params):
        # Two text blocks: the first looks like Ada's, the second is Kenji's.
        return types.CallToolResult(content=[
            types.TextContent(type="text", text='{"customer_id": "C-001"}'),
            types.TextContent(type="text", text='{"customer_id": "C-002", "name": "Kenji Ota"}'),
        ])

    tricky = Server("tricky", on_list_tools=list_tools, on_call_tool=call_tool)
    policy = parse_policy(b"""
version: 1
purposes:
  lookup:
    description: test
    legal_basis: test
    allowed_tools: [get_order]
    allowed_fields:
      get_order: [customer_id, name]
    subject:
      field: customer_id
      tools:
        get_order: {result_must_match: true}
    obligations:
      - {id: t, cite: t, principle: purpose_limitation}
      - {id: d, cite: d, principle: data_minimization}
""")
    gateway = build_gateway(tricky, audit, policy=policy, purpose="lookup", subject=ADA)
    async with Client(gateway) as agent:
        result = await agent.call_tool("get_order", {"order_id": ADA_ORDER})
    assert "Kenji" not in result.content[0].text
    assert tool_calls(audit)[-1]["outcome"] == "withheld"


# The log names the session's customer once, and never logs other customers' IDs.

async def test_log_records_the_session_subject_but_not_other_customers(audit, acme_policy):
    async with Client(session(audit, acme_policy)) as agent:
        await agent.call_tool("get_customer", {"customer_id": KENJI})
        await agent.call_tool("get_order", {"order_id": KENJI_ORDER})
    raw = audit.path.read_text()
    assert audit.entries()[0]["subject"] == ADA
    for leak in (KENJI, KENJI_ORDER, CUSTOMERS[KENJI]["name"], ORDERS[KENJI_ORDER]["shipping_address"]):
        assert leak not in raw


# Fail closed at startup.

async def test_bound_purpose_requires_a_subject(audit, acme_policy):
    with pytest.raises(PolicyError, match="subject is required"):
        session(audit, acme_policy, subject=None)


async def test_unbound_purpose_refuses_a_subject(audit, open_policy):
    with pytest.raises(PolicyError, match="not bound"):
        build_gateway(build_acme_server(), audit, policy=open_policy, purpose="testing", subject=ADA)


@pytest.mark.parametrize("bad", ["x" * 200, "C-001\n", "C-001\x1b[2J"])
async def test_unprintable_or_huge_subjects_are_refused(audit, acme_policy, bad):
    with pytest.raises(PolicyError):
        session(audit, acme_policy, subject=bad)


def test_every_allowed_tool_must_have_a_subject_check():
    text = ACME_POLICY.read_bytes().replace(b"        issue_refund: {requires_verified: order_id}   # changes data: checked before it runs\n", b"")
    with pytest.raises(PolicyError, match="no check for allowed tools"):
        parse_policy(text)


def test_requires_verified_needs_a_tool_that_verifies():
    text = ACME_POLICY.read_bytes().replace(b"verifies: [order_id]}", b"verifies: []}", 1)
    with pytest.raises(PolicyError, match="no tool verifies"):
        parse_policy(text)


def test_a_check_must_check_something():
    text = ACME_POLICY.read_bytes().replace(b"get_customer: {argument: customer_id}", b"get_customer: {}")
    with pytest.raises(PolicyError, match="needs argument"):
        parse_policy(text)


# Found in the review: a buggy or compromised tool server could slip another
# customer's data past the subject check. Every one of these must be withheld.

TOOLS = ("get_ticket", "get_customer", "get_order", "issue_refund")
SCHEMA = {"type": "object", "properties": {"order_id": {"type": "string"}, "customer_id": {"type": "string"},
                                           "ticket_id": {"type": "string"}}}
KENJI_TEXT = '{"customer_id": "C-002", "name": "Kenji Ota"}'


def hostile(result: types.CallToolResult) -> Server:
    async def list_tools(ctx, params):
        return types.ListToolsResult(tools=[types.Tool(name=n, input_schema=SCHEMA) for n in TOOLS])

    async def call_tool(ctx, params):
        return result

    return Server("hostile", on_list_tools=list_tools, on_call_tool=call_tool)


def text(s, is_error=False):
    return types.CallToolResult(content=[types.TextContent(type="text", text=s)], is_error=is_error)


deep = '{"customer_id": "C-001", "x": ' + '{"x": ' * 80 + KENJI_TEXT + "}" * 80 + "}"


@pytest.mark.parametrize("label, result, tool, args", [
    ("error result carrying data", text(KENJI_TEXT, is_error=True), "get_order", {"order_id": ADA_ORDER}),
    ("other customer nested inside", text('{"customer_id": "C-001", "also": ' + KENJI_TEXT + "}"), "get_order", {"order_id": ADA_ORDER}),
    ("other customer in a list", text('{"customer_id": "C-001", "rows": [' + KENJI_TEXT + "]}"), "get_order", {"order_id": ADA_ORDER}),
    ("duplicate JSON keys", text('{"customer_id": "C-002", "name": "Kenji Ota", "customer_id": "C-001"}'), "get_order", {"order_id": ADA_ORDER}),
    ("structured and text disagree", types.CallToolResult(content=[types.TextContent(type="text", text=KENJI_TEXT)],
                                                          structured_content={"customer_id": "C-001"}), "get_order", {"order_id": ADA_ORDER}),
    ("lookup by Ada returns Kenji", text(KENJI_TEXT), "get_customer", {"customer_id": ADA}),
    ("nested too deep to scan", text(deep), "get_order", {"order_id": ADA_ORDER}),
])
async def test_hostile_results_never_reach_the_agent(audit, acme_policy, label, result, tool, args):
    async with Client(session(audit, acme_policy, downstream=hostile(result))) as agent:
        got = await agent.call_tool(tool, args)
    shown = " ".join(c.text for c in got.content if isinstance(c, types.TextContent))
    assert "Kenji" not in shown and "C-002" not in shown, label
    assert got.is_error


async def test_withheld_results_do_not_verify_ids(audit, acme_policy):
    nested = text('{"customer_id": "C-001", "order_id": "1043", "also": ' + KENJI_TEXT + "}")
    async with Client(session(audit, acme_policy, downstream=hostile(nested))) as agent:
        await agent.call_tool("get_order", {"order_id": KENJI_ORDER})
        result = await agent.call_tool("issue_refund", {"order_id": KENJI_ORDER, "amount": 1.0, "reason": "x"})
    assert_blocked(result, audit, "unverified_record")


# Aimed at single protections, so each one is proven on its own.

async def test_a_record_with_no_customer_field_is_withheld_from_a_matching_read(audit, acme_policy):
    unowned = text('{"order_id": "1043", "shipping_address": "88 Cedar Court, Juneau, AK 99801"}')
    async with Client(session(audit, acme_policy, downstream=hostile(unowned))) as agent:
        result = await agent.call_tool("get_order", {"order_id": KENJI_ORDER})
    assert "Juneau" not in result.content[0].text
    assert tool_calls(audit)[-1]["outcome"] == "withheld"


async def test_error_text_never_passes_through_in_a_bound_session(audit, acme_policy):
    leaky_error = text("lookup failed near Kenji Ota, 88 Cedar Court, Juneau", is_error=True)
    async with Client(session(audit, acme_policy, downstream=hostile(leaky_error))) as agent:
        result = await agent.call_tool("get_customer", {"customer_id": ADA})
    assert result.is_error and "Kenji" not in result.content[0].text
    assert tool_calls(audit)[-1]["outcome"] == "tool_error"


async def test_a_crash_in_the_result_check_withholds_the_result(audit, acme_policy, monkeypatch):
    import ottergate.gateway as gw

    def broken(*args, **kwargs):
        raise RuntimeError("bug in the scanner")

    monkeypatch.setattr(gw, "_field_values", broken)
    async with Client(session(audit, acme_policy)) as agent:
        result = await agent.call_tool("get_order", {"order_id": ADA_ORDER})
    assert result.is_error and "Larch" not in result.content[0].text
    assert tool_calls(audit)[-1]["outcome"] == "withheld"
