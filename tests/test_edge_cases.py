"""v1.2.0: edge cases agreed in the design review.

- Data-changing tools (`changes_data`), tool timeouts, and what happens when
  the outcome of a refund is unknown: the session ends and a human reviews it.
- A lost tool server ends the session; nothing reconnects.
- `keep_numbers`: a narrow, reasoned exemption from long-number masking.
- `max_records_per_tool`: list tools in customer-locked purposes.
- `ottergate review` and `--resolve`, signed into the same log.
- `prune` refuses odd-looking runs unless `--force`, and records when forced.
"""

import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import anyio
import pytest
from mcp import Client, StdioServerParameters
from mcp.server.mcpserver import MCPServer

import ottergate.audit as audit_mod
import ottergate.gateway as gw
from ottergate import AuditLog, build_gateway
from ottergate.audit import PruneRefused, open_reviews, prune, resolve_review, verify_log
from ottergate.minimize import Masked, mask_text, mask_value, minimize_record
from ottergate.mock.acme import build_acme_server
from ottergate.policy import PolicyError, load_policy, parse_policy

from conftest import ACME_POLICY

REPO = ACME_POLICY.parent.parent
CRASHING_TOOLS = Path(__file__).resolve().parent / "servers" / "crashing_tools.py"
KEY = b"k" * 32
OBLIGATIONS = """
    obligations:
      - id: t-pl
        cite: "Test, purpose limitation"
        principle: purpose_limitation
      - id: t-dm
        cite: "Test, data minimisation"
        principle: data_minimization
"""


def policy(body: str):
    return parse_policy(("version: 1\npurposes:\n  p:\n    description: d\n    legal_basis: test\n"
                         + body + OBLIGATIONS).encode())


UNSCOPED = "    unscoped_reason: Test purpose that only reads synthetic demo data.\n"


def text_policy(tools=("lookup", "change"), changes=("change",), timeout=1):
    t = ", ".join(tools)
    c = ", ".join(changes)
    return policy(UNSCOPED + f"    allowed_tools: [{t}]\n    text_tools: [{t}]\n    changes_data: [{c}]\n"
                  f"    limits: {{tool_timeout_seconds: {timeout}}}\n")


# --- Policy rules ---------------------------------------------------------------

def test_the_acme_refund_purpose_marks_refunds_as_data_changing():
    refund = load_policy(ACME_POLICY).purposes["refund_request"]
    assert refund.changes_data == ("issue_refund",)
    assert refund.limits.tool_timeout_seconds == 30


@pytest.mark.parametrize("body, problem", [
    (UNSCOPED + "    allowed_tools: [a]\n    text_tools: [a]\n    changes_data: [b]\n", "not in allowed_tools"),
    (UNSCOPED + "    allowed_tools: [a]\n    text_tools: [a]\n    changes_data: [a, a]\n", "more than once"),
    (UNSCOPED + "    allowed_tools: [a]\n    text_tools: [a]\n    limits: {tool_timeout_seconds: 0}\n", "tool_timeout"),
    (UNSCOPED + "    allowed_tools: [a]\n    text_tools: [a]\n    limits: {tool_timeout_seconds: 301}\n", "tool_timeout"),
    (UNSCOPED + "    allowed_tools: [a]\n    text_tools: [a]\n    limits: {tool_timeout_seconds: true}\n", "tool_timeout"),
])
def test_bad_changes_data_and_timeouts_are_refused(body, problem):
    with pytest.raises(PolicyError, match=problem):
        policy(body)


def test_timeouts_default_to_30_seconds():
    assert text_policy(timeout=30).purposes["p"].limits.tool_timeout_seconds == 30
    assert policy(UNSCOPED + "    allowed_tools: [a]\n    text_tools: [a]\n").purposes["p"].limits.tool_timeout_seconds == 30


LOCKED = """    allowed_tools: [get_order, refund]
    allowed_fields: {get_order: [order_id, customer_id], refund: [status]}
    subject:
      field: customer_id
      tools:
        get_order: {result_must_match: true, verifies: [order_id]}
        refund: REFUND_CHECK
"""


def test_a_data_changing_tool_in_a_locked_purpose_must_check_before_it_runs():
    # A check after the call is too late for a tool that changes things.
    with pytest.raises(PolicyError, match="need requires_verified"):
        policy(LOCKED.replace("REFUND_CHECK", "{result_must_match: true}") + "    changes_data: [refund]\n")
    ok = policy(LOCKED.replace("REFUND_CHECK", "{requires_verified: order_id}") + "    changes_data: [refund]\n")
    assert ok.purposes["p"].changes_data == ("refund",)


KEEP_BASE = """    allowed_tools: [get_order, notes]
    allowed_fields: {get_order: [order_id, tracking_number, items.tracking]}
    text_tools: [notes]
"""
REASON = "Agents read tracking numbers to customers."


@pytest.mark.parametrize("keep, problem", [
    ("{notes: {fields: [x], reason: R}}", "without allowed_fields"),
    ("{other: {fields: [x], reason: R}}", "without allowed_fields"),
    ("{get_order: {fields: [secret], reason: R}}", "not in its allowed_fields"),
    ("{get_order: {fields: [tracking_number, tracking_number], reason: R}}", "more than once"),
    ("{get_order: {fields: [tracking_number], reason: too short}}", "reason"),
    ("{get_order: {fields: [], reason: R}}", "fields"),
    ("{get_order: {fields: [tracking_number], reason: R, everything: true}}", "everything"),
])
def test_keep_numbers_must_name_allowed_fields_with_a_real_reason(keep, problem):
    with pytest.raises(PolicyError, match=problem):
        policy(UNSCOPED + KEEP_BASE + f"    keep_numbers: {keep.replace(' R}', ' ' + json.dumps(REASON) + '}')}\n")


def test_keep_numbers_accepts_nested_fields():
    p = policy(UNSCOPED + KEEP_BASE + f"    keep_numbers: {{get_order: {{fields: [items.tracking], reason: {json.dumps(REASON)}}}}}\n")
    assert p.purposes["p"].keep_numbers["get_order"].fields == ("items.tracking",)


LIST_LOCKED = """    allowed_tools: [list_orders, get_customer]
    allowed_fields: {list_orders: [customer_id, orders.order_id, orders.customer_id], get_customer: [customer_id]}
    max_records_per_call: 1
    subject:
      field: customer_id
      tools:
        list_orders: LIST_CHECK
        get_customer: {argument: customer_id}
"""


@pytest.mark.parametrize("body, problem", [
    (UNSCOPED + "    allowed_tools: [a]\n    allowed_fields: {a: [x]}\n    max_records_per_tool: {a: 5}\n",
     "customer-locked"),
    (LIST_LOCKED.replace("LIST_CHECK", "{argument: customer_id}") + "    max_records_per_tool: {list_orders: 5}\n",
     "needs result_must_match"),
    (LIST_LOCKED.replace("LIST_CHECK", "{result_must_match: true}") + "    max_records_per_tool: {list_orders: 101}\n",
     "1 to 100"),
    (LIST_LOCKED.replace("LIST_CHECK", "{result_must_match: true}") + "    max_records_per_tool: {list_orders: 0}\n",
     "1 to 100"),
    (LIST_LOCKED.replace("LIST_CHECK", "{result_must_match: true}") + "    max_records_per_tool: {list_orders: true}\n",
     "max_records_per_tool"),
    (LIST_LOCKED.replace("LIST_CHECK", "{result_must_match: true}") + "    max_records_per_tool: {nope: 5}\n",
     "without allowed_fields"),
])
def test_record_overrides_only_where_every_record_is_checked(body, problem):
    with pytest.raises(PolicyError, match=problem):
        policy(body)


# --- keep_numbers masking --------------------------------------------------------

TRACKING = "794612300015847"   # 15 digits, fails the card checksum: a "long number"
CARD = "4111111111111111"      # passes the checksum
OTHER_LONG = "771234567890123"


def test_a_kept_field_keeps_long_numbers_and_nothing_else():
    record = {"order_id": "1", "tracking_number": TRACKING, "note": OTHER_LONG}
    out = minimize_record(record, ("order_id", "tracking_number", "note"), keep_numbers=("tracking_number",))
    assert out.record["tracking_number"] == TRACKING
    assert out.record["note"] == "[number removed]"   # not exempt


@pytest.mark.parametrize("value, placeholder", [
    (CARD, "[card number removed]"),
    ("123-45-6789", "[SSN removed]"),
    (f"tracking {TRACKING}, card {CARD}", f"tracking {TRACKING}, card [card number removed]"),
    (f"{TRACKING} call +1-555-0142", f"{TRACKING} call [phone removed]"),
    (f"{TRACKING} ada@example.com", f"{TRACKING} [email removed]"),
])
def test_cards_ssns_phones_and_emails_are_still_masked_in_a_kept_field(value, placeholder):
    out = minimize_record({"tracking_number": value}, ("tracking_number",), keep_numbers=("tracking_number",))
    assert out.record["tracking_number"] == placeholder


def test_nested_kept_fields_follow_their_path_and_keys_are_always_masked():
    record = {"items": [{"tracking": TRACKING, "sku": OTHER_LONG}]}
    out = minimize_record(record, ("items.tracking", "items.sku"), keep_numbers=("items.tracking",))
    assert out.record["items"] == [{"tracking": TRACKING, "sku": "[number removed]"}]
    keyed = mask_value({TRACKING: "x"}, Masked(), path="", keep=frozenset({""}))
    assert list(keyed) == ["[number removed]"]


def test_mask_text_keeps_long_numbers_only_when_asked():
    assert mask_text(TRACKING, Masked()) == "[number removed]"
    assert mask_text(TRACKING, Masked(), keep_long_numbers=True) == TRACKING



@pytest.mark.anyio
async def test_the_refund_agent_sees_the_tracking_number(tmp_path):
    audit = AuditLog(tmp_path / "a.jsonl")
    gateway = build_gateway(build_acme_server(), audit, policy=load_policy(ACME_POLICY),
                            purpose="refund_request", subject="C-001")
    async with Client(gateway) as agent:
        result = await agent.call_tool("get_order", {"order_id": "1042"})
    assert json.loads(result.content[0].text)["tracking_number"] == TRACKING
    start = audit.entries()[0]
    assert start["keep_numbers"] == {"get_order": ["tracking_number"]}
    assert start["changes_data"] == ["issue_refund"]
    assert start["limits"]["tool_timeout_seconds"] == 30


# --- Numbers sent as JSON numbers ----------------------------------------------

@pytest.mark.parametrize("value", [4111111111111111, 4111111111111111.0, [4111111111111111], {"x": 4111111111111111}])
def test_a_card_number_sent_as_a_number_is_masked(value):
    out = minimize_record({"f": value}, ("f", "f.x"))
    assert "4111" not in json.dumps(out.record) and out.masked.counts == {"card": 1}


@pytest.mark.parametrize("value", [2, 49.99, 1234567.89, True, None, 1e20])
def test_ordinary_numbers_pass_unchanged(value):
    out = minimize_record({"f": value}, ("f",))
    assert out.record["f"] == value and type(out.record["f"]) is type(value)


def test_a_whole_phone_number_field_follows_the_same_rule_as_text():
    # An allowed `phone` field is kept whether the tool sends it as text or as a number.
    out = minimize_record({"phone": 5550142000, "note": 5550142000}, ("phone", "note.x"))
    assert out.record["phone"] == 5550142000


def test_a_kept_tracking_number_sent_as_a_number_stays_a_number():
    out = minimize_record({"t": int(TRACKING)}, ("t",), keep_numbers=("t",))
    assert out.record["t"] == int(TRACKING)


def test_text_tool_results_mask_numbers_too():
    assert mask_value({"card": 4111111111111111, "qty": 3}, Masked()) == {"card": "[card number removed]", "qty": 3}


# --- Timeouts and unknown outcomes -----------------------------------------------

def slow_server(seconds: float):
    server = MCPServer("slow")
    calls = {"lookup": 0, "change": 0}

    @server.tool()
    async def lookup(item: str) -> str:
        """Slow lookup."""
        calls["lookup"] += 1
        if item == "slow":
            await anyio.sleep(seconds)
        return "found"

    @server.tool()
    async def change(item: str) -> str:
        """Slow change."""
        calls["change"] += 1
        if item == "slow":
            await anyio.sleep(seconds)
        return "changed"

    return server, calls


def tool_calls(audit):
    return [e for e in audit.entries() if e["event"] == "tool_call"]


@pytest.mark.anyio
async def test_a_slow_lookup_fails_but_the_session_carries_on(tmp_path):
    audit = AuditLog(tmp_path / "a.jsonl")
    server, calls = slow_server(10)
    async with Client(build_gateway(server, audit, policy=text_policy(), purpose="p")) as agent:
        with anyio.fail_after(4):  # the 1-second limit, well before the 5-second backstop
            slow = await agent.call_tool("lookup", {"item": "slow"})
        fine = await agent.call_tool("lookup", {"item": "fast"})
    assert slow.is_error and slow.content[0].text == gw.GENERIC_FAILURE
    assert not fine.is_error and fine.content[0].text == "found"
    first, second = tool_calls(audit)
    assert first["outcome"] == "timeout" and first["failure"] == "timeout" and "review_required" not in first
    assert second["outcome"] == "ok"
    assert not any(e["event"] == "session_stopped" for e in audit.entries())


@pytest.mark.anyio
async def test_a_slow_data_change_is_flagged_for_review_and_ends_the_session(tmp_path):
    audit = AuditLog(tmp_path / "a.jsonl")
    server, calls = slow_server(10)
    async with Client(build_gateway(server, audit, policy=text_policy(), purpose="p")) as agent:
        with anyio.fail_after(4):  # the 1-second limit, well before the 5-second backstop
            slow = await agent.call_tool("change", {"item": "slow"})
        after = await agent.call_tool("lookup", {"item": "fast"})
    assert slow.content[0].text == gw.GENERIC_FAILURE
    assert after.is_error and after.content[0].text == gw.GENERIC_FAILURE
    assert calls["lookup"] == 0   # nothing is forwarded once the session has stopped
    unknown, refused = tool_calls(audit)
    assert unknown["outcome"] == "outcome_unknown" and unknown["review_required"] is True
    assert unknown["failure"] == "timeout" and unknown["tool"] == "change"
    assert refused["reason"] == "session_stopped" and refused["outcome"] == "not_forwarded"
    stopped = [e for e in audit.entries() if e["event"] == "session_stopped"]
    assert stopped and stopped[0]["reason"] == "timeout"
    assert [e["seq"] for e in open_reviews(audit.entries())] == [unknown["seq"]]


@pytest.mark.anyio
async def test_the_backstop_catches_a_reply_that_never_comes(tmp_path, monkeypatch):
    # If the client's own timeout somehow didn't fire, the gateway's outer limit still does.
    audit = AuditLog(tmp_path / "a.jsonl")
    server, _ = slow_server(10)
    monkeypatch.setattr(gw, "TIMEOUT_GRACE_SECONDS", 0)
    real_call = Client.call_tool

    async def no_client_timeout(self, name, arguments=None, read_timeout_seconds=None, **kw):
        return await real_call(self, name, arguments, **kw)

    monkeypatch.setattr(Client, "call_tool", no_client_timeout)
    async with Client(build_gateway(server, audit, policy=text_policy(), purpose="p")) as agent:
        with anyio.fail_after(8):
            await real_call(agent, "change", {"item": "slow"})
    assert tool_calls(audit)[0]["outcome"] == "outcome_unknown"


@pytest.mark.anyio
@pytest.mark.parametrize("tool, outcome", [("lookup", "gateway_error"), ("change", "outcome_unknown")])
async def test_a_lost_tool_server_ends_the_session(tmp_path, tool, outcome):
    audit = AuditLog(tmp_path / "a.jsonl")
    downstream = StdioServerParameters(command=sys.executable, args=[str(CRASHING_TOOLS)])
    async with Client(build_gateway(downstream, audit, policy=text_policy(timeout=20), purpose="p")) as agent:
        with anyio.fail_after(20):
            first = await agent.call_tool(tool, {"item": "x"})
            second = await agent.call_tool("lookup", {"item": "y"})
    assert first.content[0].text == second.content[0].text == gw.GENERIC_FAILURE
    crashed, refused = tool_calls(audit)
    assert crashed["outcome"] == outcome and crashed["failure"] == "connection_lost"
    assert crashed.get("review_required") is (True if tool == "change" else None)
    assert refused["reason"] == "session_stopped"
    stopped = [e for e in audit.entries() if e["event"] == "session_stopped"]
    assert stopped[0]["reason"] == "connection_lost"


@pytest.mark.anyio
async def test_a_tool_error_reply_does_not_end_the_session(tmp_path):
    # The tool server answered (with an error): the outcome is known, so carry on.
    audit = AuditLog(tmp_path / "a.jsonl")
    server = MCPServer("errors")

    @server.tool()
    def change(item: str) -> str:
        """Always fails."""
        raise ValueError("nope")

    async with Client(build_gateway(server, audit, policy=text_policy(tools=("change",)), purpose="p")) as agent:
        await agent.call_tool("change", {"item": "x"})
        await agent.call_tool("change", {"item": "x"})
    assert [e["outcome"] for e in tool_calls(audit)] == ["tool_error", "tool_error"]
    assert not open_reviews(audit.entries())


# --- List tools in locked purposes ------------------------------------------------

def list_server(orders):
    server = MCPServer("lists")

    @server.tool()
    def list_orders(customer_id: str) -> dict:
        """List a customer's orders."""
        return {"customer_id": customer_id, "orders": orders}

    @server.tool()
    def get_customer(customer_id: str) -> dict:
        """Fetch customers (wrongly returns two)."""
        return {"customer_id": customer_id, "spouse": {"customer_id": customer_id}}

    return server


def list_policy(limit=20):
    return policy(LIST_LOCKED.replace("LIST_CHECK", "{result_must_match: true}")
                  + f"    max_records_per_tool: {{list_orders: {limit}}}\n")


@pytest.mark.anyio
async def test_a_list_tool_can_return_many_records_for_the_one_customer(tmp_path):
    audit = AuditLog(tmp_path / "a.jsonl")
    orders = [{"order_id": str(i), "customer_id": "C-001"} for i in range(5)]
    gateway = build_gateway(list_server(orders), audit, policy=list_policy(), purpose="p", subject="C-001")
    async with Client(gateway) as agent:
        listed = await agent.call_tool("list_orders", {"customer_id": "C-001"})
        other = await agent.call_tool("get_customer", {"customer_id": "C-001"})
    assert len(json.loads(listed.content[0].text)["orders"]) == 5
    assert other.content[0].text == gw.GENERIC_DENIAL   # still limited to 1 record
    assert [e.get("reason") for e in tool_calls(audit)] == [None, "over_record_limit"]
    assert audit.entries()[0]["max_records_per_tool"] == {"list_orders": 20}


@pytest.mark.anyio
@pytest.mark.parametrize("orders, reason", [
    ([{"order_id": "1", "customer_id": "C-001"}, {"order_id": "2", "customer_id": "C-002"}], "other_subject"),
    ([{"order_id": str(i), "customer_id": "C-001"} for i in range(20)], "over_record_limit"),
])
async def test_a_list_still_withholds_other_customers_and_oversized_lists(tmp_path, orders, reason):
    audit = AuditLog(tmp_path / "a.jsonl")
    gateway = build_gateway(list_server(orders), audit, policy=list_policy(), purpose="p", subject="C-001")
    async with Client(gateway) as agent:
        result = await agent.call_tool("list_orders", {"customer_id": "C-001"})
    assert result.content[0].text == gw.GENERIC_DENIAL
    assert tool_calls(audit)[0]["reason"] == reason


# --- Review ------------------------------------------------------------------------

def log_with_unknown(tmp_path, key=None):
    log = AuditLog(tmp_path / "a.jsonl", key=key)
    log.record(event="session_start", session="s1", subject="C-001")
    unknown = log.record(event="tool_call", session="s1", tool="issue_refund", decision="allowed",
                         outcome="outcome_unknown", failure="timeout", review_required=True)
    log.record(event="tool_call", session="s1", tool="get_order", decision="allowed", outcome="ok")
    return log, unknown["seq"]


def test_resolving_a_review_is_signed_into_the_chain(tmp_path):
    log, seq = log_with_unknown(tmp_path, key=KEY)
    assert [e["seq"] for e in open_reviews(log.entries())] == [seq]
    entry = resolve_review(log, seq, "Refund R-0001 confirmed in the payment system.", "tracy")
    assert entry["event"] == "review_resolved" and entry["resolves"] == seq and entry["reviewer"] == "tracy"
    assert entry["session"] == "s1" and entry["tool"] == "issue_refund"
    assert open_reviews(log.entries()) == []
    assert verify_log(log.path, key=KEY).ok


def test_a_review_note_never_puts_personal_data_in_the_log(tmp_path):
    log, seq = log_with_unknown(tmp_path)
    entry = resolve_review(log, seq, "Called ada@example.com at +1-555-0142, card 4111 1111 1111 1111", "tracy")
    assert "ada@" not in entry["note"] and "4111" not in entry["note"] and "555" not in entry["note"]
    assert entry["note_masked"] == {"email": 1, "phone": 1, "card": 1}


@pytest.mark.parametrize("seq_offset, note, problem", [
    (1, "fine", "isn't a call waiting for review"),    # an ordinary ok call
    (99, "fine", "isn't a call waiting for review"),
    (0, "", "1 to 500"),
    (0, "x" * 501, "1 to 500"),
    (0, "\u200b\u200b", "1 to 500"),                    # only invisible characters
])
def test_only_open_reviews_can_be_resolved_with_a_real_note(tmp_path, seq_offset, note, problem):
    log, seq = log_with_unknown(tmp_path)
    with pytest.raises(ValueError, match=problem):
        resolve_review(log, seq + seq_offset, note, "tracy")


def test_a_review_cant_be_resolved_twice(tmp_path):
    log, seq = log_with_unknown(tmp_path)
    resolve_review(log, seq, "checked", "tracy")
    with pytest.raises(ValueError, match="waiting for review"):
        resolve_review(log, seq, "checked again", "tracy")


def test_a_signed_log_needs_its_key_to_resolve(tmp_path):
    log_with_unknown(tmp_path, key=KEY)
    unkeyed = AuditLog(tmp_path / "a.jsonl")
    with pytest.raises(audit_mod.AuditLogError, match="signed"):
        resolve_review(unkeyed, 1, "checked", "tracy")


def test_a_tampered_log_cant_be_resolved(tmp_path):
    log, seq = log_with_unknown(tmp_path)
    data = log.path.read_bytes().replace(b'"issue_refund"', b'"get_ticket"')
    log.path.write_bytes(data)
    with pytest.raises(audit_mod.AuditLogError, match="fails verification"):
        resolve_review(log, seq, "checked", "tracy")


def cli(*args):
    return subprocess.run([sys.executable, "-m", "ottergate", *args], cwd=REPO, capture_output=True, text=True,
                          timeout=60)


def test_review_command_exit_codes_and_resolve(tmp_path):
    log, seq = log_with_unknown(tmp_path)
    path = str(log.path)
    waiting = cli("review", "--log", path)
    assert waiting.returncode == 1 and f"#{seq}" in waiting.stdout and "C-001" in waiting.stdout
    assert cli("review", "--log", path, "--resolve", str(seq)).returncode != 0   # a note is required
    assert cli("review", "--log", path, "--note", "x").returncode != 0           # a note needs --resolve
    done = cli("review", "--log", path, "--resolve", str(seq), "--note", "Refund confirmed.")
    assert done.returncode == 0, done.stderr
    clear = cli("review", "--log", path)
    assert clear.returncode == 0 and "no calls need review" in clear.stdout
    again = cli("review", "--log", path, "--resolve", str(seq), "--note", "again")
    assert again.returncode == 2 and "waiting for review" in again.stderr


def test_review_prints_plain_text_only(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    log.record(event="tool_call", session="s\x1b[2Jx", tool="t\x07", outcome="outcome_unknown")
    result = cli("review", "--log", str(log.path))
    assert result.returncode == 1 and "\x1b" not in result.stdout and "\x07" not in result.stdout


def test_review_refuses_a_broken_log(tmp_path):
    log, _ = log_with_unknown(tmp_path)
    log.path.write_bytes(log.path.read_bytes().replace(b'"timeout"', b'"tool_error"'))
    result = cli("review", "--log", str(log.path))
    assert result.returncode == 2 and "BROKEN" in result.stdout


# --- Prune guards ----------------------------------------------------------------

class _Clock:
    def __init__(self, start):
        self.now_value = start

    def now(self, tz=None):
        return self.now_value

    def __getattr__(self, name):
        return getattr(datetime, name)


START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def dated_log(tmp_path, monkeypatch, days, extra=None):
    """One entry per day in `days`; `extra` maps a day to fields for that entry."""
    clock = _Clock(START)
    monkeypatch.setattr(audit_mod, "datetime", clock)
    log = AuditLog(tmp_path / "a.jsonl")
    for day in days:
        clock.now_value = START + timedelta(days=day)
        fields = {"outcome": "ok", **(extra or {}).get(day, {})}
        log.record(event="tool_call", tool="t", decision="allowed", day=day, **fields)
    monkeypatch.setattr(audit_mod, "datetime", datetime)
    return log


def test_prune_refuses_when_the_newest_entry_is_in_the_future(tmp_path, monkeypatch):
    log = dated_log(tmp_path, monkeypatch, [0, 100, 101, 102, 300])
    now = START + timedelta(days=103)   # the day-300 entry is "in the future"
    with pytest.raises(PruneRefused, match="future"):
        prune(log, 90, now=now)
    assert prune(log, 90, now=now, force=True) == 1
    marker = log.entries()[-1]
    assert marker["forced"] is True and marker["overrode"] == ["future_timestamp"]
    assert verify_log(log.path).ok


def test_prune_allows_a_little_clock_drift(tmp_path, monkeypatch):
    log = dated_log(tmp_path, monkeypatch, [0, 100, 101, 102])
    now = START + timedelta(days=102) - timedelta(minutes=4)
    assert prune(log, 90, now=now) == 1


def test_prune_refuses_a_future_clock_even_when_nothing_is_old(tmp_path, monkeypatch):
    log = dated_log(tmp_path, monkeypatch, [100, 300])
    with pytest.raises(PruneRefused, match="future"):
        prune(log, 90, now=START + timedelta(days=101))


def test_prune_refuses_to_remove_more_than_half(tmp_path, monkeypatch):
    log = dated_log(tmp_path, monkeypatch, [0, 1, 2, 100, 101])
    now = START + timedelta(days=101)
    with pytest.raises(PruneRefused, match="3 of 5"):
        prune(log, 90, now=now)
    assert len(log.entries()) == 5   # nothing changed
    assert prune(log, 90, now=now, force=True) == 3
    assert log.entries()[-1]["overrode"] == ["removes_over_half"]


def test_prune_allows_exactly_half(tmp_path, monkeypatch):
    log = dated_log(tmp_path, monkeypatch, [0, 1, 100, 101])
    assert prune(log, 90, now=START + timedelta(days=101)) == 2


def test_prune_refuses_to_remove_everything(tmp_path, monkeypatch):
    log = dated_log(tmp_path, monkeypatch, [0, 1])
    with pytest.raises(PruneRefused, match="every entry"):
        prune(log, 90, now=START + timedelta(days=200))


def test_prune_wont_remove_a_call_still_waiting_for_review(tmp_path, monkeypatch):
    unknown = {"outcome": "outcome_unknown", "review_required": True}
    log = dated_log(tmp_path, monkeypatch, [0, 100, 101, 102], extra={0: unknown})
    now = START + timedelta(days=102)
    with pytest.raises(PruneRefused, match="waiting for review"):
        prune(log, 90, now=now)
    monkeypatch.setattr(audit_mod, "datetime", _Clock(now))
    resolve_review(log, 0, "Checked by hand.", "tracy")
    monkeypatch.setattr(audit_mod, "datetime", datetime)
    assert prune(log, 90, now=now) == 1


def test_an_unforced_prune_doesnt_say_forced(tmp_path, monkeypatch):
    log = dated_log(tmp_path, monkeypatch, [0, 100, 101, 102])
    prune(log, 90, now=START + timedelta(days=102))
    assert "forced" not in log.entries()[-1]


def test_prune_command_force_flag(tmp_path, monkeypatch):
    now = datetime.now(timezone.utc)
    clock = _Clock(now - timedelta(days=200))
    monkeypatch.setattr(audit_mod, "datetime", clock)
    log = AuditLog(tmp_path / "a.jsonl")
    for age in (200, 199, 0):
        clock.now_value = now - timedelta(days=age)
        log.record(event="tool_call", tool="t")
    monkeypatch.setattr(audit_mod, "datetime", datetime)
    args = ("prune", "--policy", str(ACME_POLICY), "--log", str(log.path))
    refused = cli(*args)
    assert refused.returncode == 2 and "--force" in refused.stderr and "2 of 3" in refused.stderr
    forced = cli(*args, "--force")
    assert forced.returncode == 0 and "removed 2" in forced.stdout
    assert log.entries()[-1]["forced"] is True
