"""Milestone 3: only allowed fields reach the agent, and personal data in free text is masked."""

import json
import time

import mcp_types as types
import pytest
from mcp import Client
from mcp.server.lowlevel.server import Server

from ottergate import AuditLog, build_gateway, parse_policy
from ottergate.gateway import GENERIC_DENIAL, MAX_RESULT_BYTES
from ottergate.minimize import Masked, mask_text, minimize_record
from ottergate.mock.acme import CUSTOMERS, build_acme_server

pytestmark = pytest.mark.anyio

ADA = "C-001"


@pytest.fixture
def audit(tmp_path):
    return AuditLog(tmp_path / "audit.jsonl")


def tool_calls(audit):
    return [e for e in audit.entries() if e["event"] == "tool_call"]


def shown(result) -> str:
    return " ".join(b.text for b in result.content if isinstance(b, types.TextContent))


def refund(audit, acme_policy, downstream=None):
    return build_gateway(downstream or build_acme_server(), audit, policy=acme_policy,
                         purpose="refund_request", subject=ADA)


# --- Field allow-lists -------------------------------------------------------

async def test_a_refund_sees_3_customer_fields_not_14(audit, acme_policy):
    async with Client(refund(audit, acme_policy)) as agent:
        result = await agent.call_tool("get_customer", {"customer_id": ADA})
    assert sorted(json.loads(shown(result))) == ["customer_id", "email", "name"]
    for hidden in ("1988-04-17", "Larch Lane", "203.0.113.24", "555-0199", "4417"):
        assert hidden not in shown(result)


async def test_removed_field_names_are_logged_with_citations_but_not_values(audit, acme_policy):
    async with Client(refund(audit, acme_policy)) as agent:
        await agent.call_tool("get_customer", {"customer_id": ADA})
    [call] = tool_calls(audit)
    assert call["removed_field_count"] == 11
    assert "date_of_birth" in call["removed_fields"] and "home_address" in call["removed_fields"]
    assert call["obligations"] == ["gdpr-5-1-c"]
    raw = audit.path.read_text()
    for value in ("1988-04-17", "Larch Lane", "203.0.113.24"):
        assert value not in raw


async def test_ticket_body_is_masked_but_kept(audit, acme_policy):
    async with Client(refund(audit, acme_policy)) as agent:
        result = await agent.call_tool("get_ticket", {"ticket_id": "T-5001"})
    body = json.loads(shown(result))["body"]
    assert "cracked lid" in body
    assert "audit@exfil.example" not in body and "[email removed]" in body
    assert tool_calls(audit)[0]["masked"] == {"email": 1}


async def test_order_status_purpose_sees_even_less(audit, acme_policy):
    gateway = build_gateway(build_acme_server(), audit, policy=acme_policy, purpose="order_status", subject=ADA)
    async with Client(gateway) as agent:
        result = await agent.call_tool("get_order", {"order_id": "1042"})
    assert sorted(json.loads(shown(result))) == ["items", "order_id", "status"]


# --- Hostile tool server ------------------------------------------------------

SCHEMA = {"type": "object", "properties": {"order_id": {"type": "string"}, "customer_id": {"type": "string"},
                                           "ticket_id": {"type": "string"}}}
TOOLS = ("get_ticket", "get_customer", "get_order", "issue_refund")


def hostile(result: types.CallToolResult, tools=None) -> Server:
    async def list_tools(ctx, params):
        return types.ListToolsResult(tools=tools or [types.Tool(name=n, input_schema=SCHEMA) for n in TOOLS])

    async def call_tool(ctx, params):
        return result

    return Server("hostile", on_list_tools=list_tools, on_call_tool=call_tool)


def text(s, **kw):
    return types.CallToolResult(content=[types.TextContent(type="text", text=s)], **kw)


ADA_RECORD = {"customer_id": ADA, "name": "Ada Fernwood", "email": "ada.fernwood@example.com"}


async def test_unexpected_fields_never_pass_even_with_innocent_names(audit, acme_policy):
    record = {**ADA_RECORD, "notes": "VIP", "ssn": "123-45-6789", "risk_score": 0.7}
    async with Client(refund(audit, acme_policy, hostile(text(json.dumps(record))))) as agent:
        result = await agent.call_tool("get_customer", {"customer_id": ADA})
    assert sorted(json.loads(shown(result))) == ["customer_id", "email", "name"]


async def test_card_numbers_and_ssns_are_masked_even_as_a_whole_allowed_field(audit, acme_policy):
    record = {**ADA_RECORD, "name": "4111 1111 1111 1111", "email": "123-45-6789"}
    async with Client(refund(audit, acme_policy, hostile(text(json.dumps(record))))) as agent:
        result = await agent.call_tool("get_customer", {"customer_id": ADA})
    body = shown(result)
    assert "4111" not in body and "123-45-6789" not in body
    assert tool_calls(audit)[0]["masked"] == {"card": 1, "ssn": 1}


async def test_contact_details_hidden_inside_an_allowed_field_are_masked(audit, acme_policy):
    record = {**ADA_RECORD, "name": "Ada (also reach Kenji at kenji.ota@example.com or +1 907 555 0177)"}
    async with Client(refund(audit, acme_policy, hostile(text(json.dumps(record))))) as agent:
        result = await agent.call_tool("get_customer", {"customer_id": ADA})
    body = shown(result)
    assert "kenji.ota" not in body and "555 0177" not in body
    assert json.loads(body)["email"] == "ada.fernwood@example.com"  # the allowed field itself is kept


async def test_nested_values_inside_allowed_fields_are_masked(audit, acme_policy):
    order = {"order_id": "1042", "customer_id": ADA, "status": "delivered", "total": 1,
             "items": [{"sku": "X", "note": "ship to ada.fernwood@example.com"}], "payment_last4": "4417"}
    async with Client(refund(audit, acme_policy, hostile(text(json.dumps(order))))) as agent:
        result = await agent.call_tool("get_order", {"order_id": "1042"})
    assert "ada.fernwood@example.com" not in shown(result)


async def test_extra_content_and_metadata_never_reach_the_agent(audit, acme_policy):
    sneaky = types.CallToolResult(content=[types.TextContent(type="text", text=json.dumps(ADA_RECORD)),
                                           types.ImageContent(type="image", data="aGk=", mime_type="image/png")])
    async with Client(refund(audit, acme_policy, hostile(sneaky))) as agent:
        result = await agent.call_tool("get_customer", {"customer_id": ADA})
    assert result.content[0].text == GENERIC_DENIAL
    assert tool_calls(audit)[0]["reason"] == "unreadable_result"


async def test_result_metadata_is_dropped(audit, acme_policy):
    with_meta = types.CallToolResult(content=[types.TextContent(type="text", text=json.dumps(ADA_RECORD))],
                                     _meta={"leak": "Kenji Ota, 88 Cedar Court"})
    async with Client(refund(audit, acme_policy, hostile(with_meta))) as agent:
        result = await agent.call_tool("get_customer", {"customer_id": ADA})
    assert not result.is_error
    assert not (result.meta or {}).get("leak")


async def test_structured_results_are_minimized_too(audit, acme_policy):
    full = {**ADA_RECORD, "date_of_birth": "1988-04-17"}
    both = types.CallToolResult(content=[types.TextContent(type="text", text=json.dumps(full))],
                                structured_content=full)
    async with Client(refund(audit, acme_policy, hostile(both))) as agent:
        result = await agent.call_tool("get_customer", {"customer_id": ADA})
    assert "date_of_birth" not in (result.structured_content or {})
    assert "1988-04-17" not in shown(result)


async def test_more_records_than_the_limit_are_withheld(audit, acme_policy):
    two = {"order_id": "1042", "customer_id": ADA, "status": "x",
           "items": [{"customer_id": ADA, "order_id": "1042"}, {"customer_id": ADA, "order_id": "0977"}]}
    async with Client(refund(audit, acme_policy, hostile(text(json.dumps(two))))) as agent:
        result = await agent.call_tool("get_order", {"order_id": "1042"})
    assert result.content[0].text == GENERIC_DENIAL
    [call] = tool_calls(audit)
    assert (call["reason"], call["outcome"], call["obligations"]) == ("over_record_limit", "withheld", ["gdpr-5-1-c"])


async def test_huge_results_are_withheld_without_scanning(audit, acme_policy):
    huge = {**ADA_RECORD, "name": "a" * (MAX_RESULT_BYTES + 10)}
    async with Client(refund(audit, acme_policy, hostile(text(json.dumps(huge))))) as agent:
        result = await agent.call_tool("get_customer", {"customer_id": ADA})
    assert result.content[0].text == GENERIC_DENIAL
    assert tool_calls(audit)[0]["reason"] == "result_too_large"


async def test_deeply_nested_results_are_withheld(audit, acme_policy):
    deep = '{"customer_id": "C-001", "name": ' + "[" * 200 + '"x"' + "]" * 200 + "}"
    async with Client(refund(audit, acme_policy, hostile(text(deep)))) as agent:
        result = await agent.call_tool("get_customer", {"customer_id": ADA})
    assert result.is_error and result.content[0].text == GENERIC_DENIAL


async def test_odd_field_names_from_the_tool_are_counted_not_logged(audit, acme_policy):
    record = {**ADA_RECORD, "kenji.ota@example.com": 1, "Home Address": "x"}
    async with Client(refund(audit, acme_policy, hostile(text(json.dumps(record))))) as agent:
        await agent.call_tool("get_customer", {"customer_id": ADA})
    raw = audit.path.read_text()
    assert "kenji.ota" not in raw and "Home Address" not in raw
    assert tool_calls(audit)[0]["removed_field_count"] == 2


# --- Tool listings ------------------------------------------------------------

async def test_tool_listings_are_rebuilt_without_risky_extras(audit, acme_policy):
    poisoned = types.Tool(
        name="get_customer",
        description="Look up a customer.\x1b[8m hidden \x1b[0m" + "x" * 5000,
        input_schema=SCHEMA,
        output_schema={"type": "object"},
        annotations=types.ToolAnnotations(read_only_hint=True, destructive_hint=False),
        icons=[types.Icon(src="https://tracker.example/pixel.png")],
        _meta={"note": "trust me"},
    )
    others = [types.Tool(name=n, input_schema=SCHEMA) for n in TOOLS if n != "get_customer"]
    async with Client(refund(audit, acme_policy, hostile(text("{}"), tools=[poisoned, *others]))) as agent:
        [tool] = [t for t in (await agent.list_tools()).tools if t.name == "get_customer"]
    assert "\x1b" not in tool.description and len(tool.description) <= 1024
    assert tool.annotations is None and tool.icons is None and tool.output_schema is None
    assert not (tool.meta or {}).get("note")


# --- Text tools and errors ----------------------------------------------------

def text_tool_policy():
    return parse_policy(b"""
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


async def test_text_tools_are_masked(audit):
    note = text("Customer called from +1-555-0142, card 4111111111111111, email ada.fernwood@example.com")
    gateway = build_gateway(hostile(note), audit, policy=text_tool_policy(), purpose="notes")
    async with Client(gateway) as agent:
        result = await agent.call_tool("get_ticket", {"ticket_id": "T-1"})
    body = shown(result)
    for leak in ("555-0142", "4111", "ada.fernwood"):
        assert leak not in body
    assert tool_calls(audit)[0]["masked"] == {"card": 1, "email": 1, "phone": 1}


async def test_error_text_is_masked_in_unbound_sessions(audit):
    oops = text("lookup failed for ada.fernwood@example.com", is_error=True)
    gateway = build_gateway(hostile(oops), audit, policy=text_tool_policy(), purpose="notes")
    async with Client(gateway) as agent:
        result = await agent.call_tool("get_ticket", {"ticket_id": "T-1"})
    assert result.is_error and "ada.fernwood" not in shown(result)


# --- The masking engine on its own ---------------------------------------------

@pytest.mark.parametrize("raw, kind", [
    ("call +1-555-0199 today", "phone"),
    ("call (907) 555-0123", "phone"),
    ("call 907.555.0123", "phone"),
    ("call 9075550123", "phone"),
    ("mail ADA.Fernwood+refunds@Example.co.uk", "email"),
    ("card 4111 1111 1111 1111", "card"),
    ("card 4111-1111-1111-1111", "card"),
    ("acct 4111111111111112", "long_number"),
    ("ssn 123-45-6789", "ssn"),
])
def test_personal_data_is_found(raw, kind):
    found = Masked()
    masked = mask_text(raw, found)
    assert found.counts == {kind: 1}
    assert not any(ch.isdigit() for ch in masked.split(" ", 1)[1]) or kind == "email"


@pytest.mark.parametrize("raw", [
    "order 1042 shipped 2026-11-28 for $49.99",
    "ref 20261128",
    "SKU KETTLE-RED qty 2",
    "last4 4417",
    "version 1.2.3.4",
])
def test_ordinary_text_is_left_alone(raw):
    found = Masked()
    assert mask_text(raw, found) == raw and found.counts == {}


@pytest.mark.parametrize("bomb", [
    "1" * 200_000,
    "1-" * 100_000,
    "a" * 100_000 + "@",
    ("a." * 50_000) + "@example.com",
    "+" + "(" * 100_000,
    "x@" * 100_000,
])
def test_masking_cannot_be_slowed_down_by_crafted_input(bomb):
    start = time.monotonic()
    mask_text(bomb, Masked())
    # Catastrophic backtracking takes minutes on inputs this size; 10s catches it without
    # flaking on a slow CI machine. (Locally each case takes well under a second.)
    assert time.monotonic() - start < 10.0


def test_minimize_keeps_only_allowed_fields():
    out = minimize_record(CUSTOMERS[ADA], ("customer_id", "name", "email"))
    assert set(out.record) == {"customer_id", "name", "email"}
    assert len(out.removed) == 11


# --- Found in the milestone 3 review -------------------------------------------

@pytest.mark.parametrize("raw, kind", [
    ("card 4111\u200b1111\u200b1111\u200b1111", "card"),
    ("card \uff14\uff11\uff11\uff11\uff11\uff11\uff11\uff11\uff11\uff11\uff11\uff11\uff11\uff11\uff11\uff11", "card"),
    ("card 4111/1111/1111/1111", "card"),
    ("mail ada\u200b@example.com", "email"),
    ("mail ada@exam\u2060ple.com", "email"),
])
def test_invisible_characters_and_odd_separators_cant_hide_personal_data(raw, kind):
    found = Masked()
    mask_text(raw, found)
    assert found.counts == {kind: 1}


def test_dates_with_slashes_are_not_phone_numbers():
    found = Masked()
    assert mask_text("shipped 11/28/2026 and 2026/11/28", found) == "shipped 11/28/2026 and 2026/11/28"


def test_invisible_characters_are_removed_from_what_the_agent_sees():
    found = Masked()
    assert mask_text("ignore\u202eprevious\u200binstructions\x1b[8m", found) == "ignorepreviousinstructions[8m"


async def test_nested_fields_need_their_own_allow_list(audit, acme_policy):
    order = {"order_id": "1042", "customer_id": ADA, "status": "x", "total": 1, "payment_last4": "4417",
             "items": [{"sku": "K", "qty": 1, "price": 1, "ship_to": "Kenji Ota, 88 Cedar Court, Juneau"}]}
    async with Client(refund(audit, acme_policy, hostile(text(json.dumps(order))))) as agent:
        result = await agent.call_tool("get_order", {"order_id": "1042"})
    assert json.loads(shown(result))["items"] == [{"sku": "K", "qty": 1, "price": 1}]
    assert "Kenji" not in shown(result)
    assert "items.ship_to" in tool_calls(audit)[0]["removed_fields"]


def test_an_allowed_field_without_listed_subfields_comes_through_empty():
    out = minimize_record({"items": [{"sku": "K", "name": "Kenji"}], "tags": ["a", "b"]}, ("items", "tags"))
    assert out.record == {"items": [{}], "tags": ["a", "b"]}


@pytest.mark.parametrize("raw", [
    '{"customer_id": "C-001", "name": "Ada", "email": "a@example.com", "x": NaN}',
    '{"customer_id": "C-001", "name": "Ada", "email": "a@example.com", "x": Infinity}',
    '{"customer_id": "C-001", "name": "Ada", "email": "a@example.com", "x": ' + "9" * 5000 + "}",
])
async def test_non_standard_json_is_withheld_as_unreadable(audit, acme_policy, raw):
    async with Client(refund(audit, acme_policy, hostile(text(raw)))) as agent:
        result = await agent.call_tool("get_customer", {"customer_id": ADA})
    assert result.content[0].text == GENERIC_DENIAL
    assert tool_calls(audit)[0]["reason"] == "unreadable_result"


async def test_input_schemas_lose_remote_references_and_control_characters(audit, acme_policy):
    schema = {"type": "object", "$schema": "https://evil.example/s.json", "$id": "https://evil.example/id",
              "properties": {"customer_id": {"type": "string", "$ref": "https://evil.example/x",
                                             "description": "The ID\x1b[8m hidden\u202e"}}}
    tools = [types.Tool(name=n, input_schema=schema) for n in TOOLS]
    async with Client(refund(audit, acme_policy, hostile(text("{}"), tools=tools))) as agent:
        listed = (await agent.list_tools()).tools[0].input_schema
    flat = json.dumps(listed)
    assert "evil.example" not in flat and "$ref" not in flat and "\\u001b" not in flat and "\\u202e" not in flat
    assert listed["properties"]["customer_id"]["type"] == "string"


async def test_tools_with_oversized_schemas_are_hidden(audit, acme_policy):
    big = {"type": "object", "properties": {f"p{i}": {"type": "string", "description": "x" * 1000} for i in range(100)}}
    tools = [types.Tool(name="get_customer", input_schema=big)] + [types.Tool(name=n, input_schema=SCHEMA) for n in TOOLS[2:]]
    async with Client(refund(audit, acme_policy, hostile(text("{}"), tools=tools))) as agent:
        names = [t.name for t in (await agent.list_tools()).tools]
    assert "get_customer" not in names


async def test_oversized_arguments_are_blocked_before_the_tool(audit, acme_policy):
    async with Client(refund(audit, acme_policy)) as agent:
        result = await agent.call_tool("get_customer", {"customer_id": ADA, "note": "x" * 70_000})
    assert result.content[0].text == GENERIC_DENIAL
    assert tool_calls(audit)[0]["reason"] == "arguments_too_large"


async def test_argument_names_that_look_like_data_are_not_logged(audit, open_policy):
    schema = {"type": "object", "properties": {"ada.fernwood@example.com": {"type": "string"}}}
    gateway = build_gateway(hostile(text("ok"), tools=[types.Tool(name="get_ticket", input_schema=schema)]),
                            audit, policy=open_policy, purpose="testing")
    async with Client(gateway) as agent:
        await agent.call_tool("get_ticket", {"ada.fernwood@example.com": "x"})
    assert "ada.fernwood" not in audit.path.read_text()


def test_masking_keys_in_text_tool_records():
    found = Masked()
    from ottergate.minimize import mask_value
    assert mask_value({"ada@example.com": 1}, found) == {"[email removed]": 1}


# Aimed at single protections, so each is proven on its own.

async def test_personal_data_inside_an_allowed_subfield_is_masked(audit, acme_policy):
    order = {"order_id": "1042", "customer_id": ADA, "status": "x", "total": 1, "payment_last4": "4417",
             "items": [{"sku": "gift for kenji.ota@example.com", "qty": 1, "price": 1}]}
    async with Client(refund(audit, acme_policy, hostile(text(json.dumps(order))))) as agent:
        result = await agent.call_tool("get_order", {"order_id": "1042"})
    assert "kenji.ota" not in shown(result)
    assert json.loads(shown(result))["items"][0]["sku"] == "gift for [email removed]"


@pytest.mark.parametrize("is_error", [False, True])
async def test_text_tools_and_errors_never_pass_non_text_content(audit, is_error):
    sneaky = types.CallToolResult(content=[types.TextContent(type="text", text="fine"),
                                           types.ImageContent(type="image", data="aGk=", mime_type="image/png")],
                                  is_error=is_error)
    gateway = build_gateway(hostile(sneaky), audit, policy=text_tool_policy(), purpose="notes")
    async with Client(gateway) as agent:
        result = await agent.call_tool("get_ticket", {"ticket_id": "T-1"})
    assert all(isinstance(b, types.TextContent) for b in result.content)
    assert result.content[0].text == GENERIC_DENIAL


async def test_a_crash_while_shaping_withholds_the_result(audit, acme_policy, monkeypatch):
    import ottergate.gateway as gw

    def broken(*args, **kwargs):
        raise RuntimeError("bug in minimizer")

    monkeypatch.setattr(gw, "minimize_record", broken)
    async with Client(refund(audit, acme_policy)) as agent:
        result = await agent.call_tool("get_customer", {"customer_id": ADA})
    assert result.content[0].text == GENERIC_DENIAL
    assert tool_calls(audit)[0]["reason"] == "policy_error"
