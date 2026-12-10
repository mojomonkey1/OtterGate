"""OtterGate: an MCP proxy that sits between an AI agent and its tools.

To the agent, OtterGate looks like the tool server. To the tool server,
OtterGate looks like the agent. Every tool call passes through `on_call_tool`.

Milestone 2 enforces purpose limitation:
- The operator declares the purpose when starting OtterGate. The agent has no
  way to see or change it.
- The agent is only shown the tools its purpose allows.
- Calls to any other tool are blocked. The agent gets a generic denial; the
  reason and the clause behind it go only to the audit log.
- Arguments the tool doesn't declare are stripped before forwarding, so the
  agent can't pass extra data through.
- If the policy check itself fails for any reason, the call is blocked
  (fail closed).

Logging rules (the log must never become a copy of personal data):
- Anything the agent sends is untrusted, including tool names and argument
  names. We only log names the tool server declared; the rest is counted.
- Error text from tools can echo data, so we log error codes, never messages.
- `decision` is what OtterGate decided (allowed / blocked). `outcome` is what
  actually happened (ok / tool_error / gateway_error / not_forwarded).
"""

from __future__ import annotations

import contextlib
import getpass
import json
import uuid
from typing import Any

import mcp_types as types
from mcp import Client, StdioServerParameters
from mcp.server.lowlevel.server import Server
from mcp.server.mcpserver import MCPServer
from mcp.shared.exceptions import MCPError

from ottergate._version import __version__
from ottergate.audit import AuditLog
from ottergate.policy import Policy, PolicyError, Principle, Purpose

Downstream = Server[Any] | MCPServer | StdioServerParameters | str
"""Anything mcp.Client can connect to: an in-process server, a command to launch, or a URL."""

GENERIC_DENIAL = "This tool call is not available. Contact IT if you need help."
GENERIC_FAILURE = "Tool call failed."


def _declared_tools(listing: types.ListToolsResult) -> dict[str, frozenset[str]]:
    """Map each tool the server declares to the argument names its schema declares."""
    return {
        tool.name: frozenset((tool.input_schema or {}).get("properties", {}).keys())
        for tool in listing.tools
    }


def _text_result(text: str) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=True)


def _citations(purpose: Purpose, principle: Principle) -> dict[str, list[str]]:
    obligations = purpose.citations(principle)
    return {"obligations": [o.id for o in obligations], "citations": [o.cite for o in obligations]}


class _DuplicateKey(ValueError):
    pass


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise _DuplicateKey(key)  # the checker and the agent could read different values
        seen[key] = value
    return seen


def _parse_object(text: str) -> dict[str, Any] | None:
    try:
        value = json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except (json.JSONDecodeError, _DuplicateKey, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def _result_object(result: types.CallToolResult) -> dict[str, Any] | None:
    """The tool result as exactly one JSON object, or None if that's ambiguous.

    Used for subject checks. Anything the checker and the agent might read
    differently returns None and the caller withholds it: several or non-text
    content blocks, invalid JSON, duplicate keys, a non-object, or a structured
    copy that disagrees with the text copy.
    """
    text_record = None
    if result.content:
        if len(result.content) != 1 or not isinstance(result.content[0], types.TextContent):
            return None
        text_record = _parse_object(result.content[0].text)
        if text_record is None:
            return None
    structured = result.structured_content
    if structured is not None:
        if not isinstance(structured, dict) or (text_record is not None and structured != text_record):
            return None
        return structured
    return text_record


def _field_values(value: Any, field: str, depth: int = 0) -> list[Any]:
    """Every value stored under `field`, at any depth (records can hide inside records)."""
    if depth > 64:
        return [_TOO_DEEP]
    found = []
    if isinstance(value, dict):
        for key, inner in value.items():
            if key == field:
                found.append(inner)
            found.extend(_field_values(inner, field, depth + 1))
    elif isinstance(value, list):
        for inner in value:
            found.extend(_field_values(inner, field, depth + 1))
    return found


_TOO_DEEP = object()


def _default_operator() -> str:
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001 - no login name in some containers
        return "unknown"


def check_session(policy: Policy, purpose: str, subject: str | None) -> Purpose:
    """Check a purpose and subject against the policy before anything starts. Raises PolicyError."""
    active = policy.purpose(purpose)
    binding = active.subject
    if binding is not None and not subject:
        raise PolicyError(f"purpose {purpose!r} is bound to one {binding.field} per session; a subject is required")
    if binding is None and subject is not None:
        raise PolicyError(f"purpose {purpose!r} is not bound to a subject; don't pass one")
    if subject is not None and (not isinstance(subject, str) or len(subject) > 128 or not subject.isprintable()):
        raise PolicyError("subject must be a short printable ID")
    return active


def build_gateway(
    downstream: Downstream,
    audit: AuditLog,
    *,
    policy: Policy,
    purpose: str,
    subject: str | None = None,
    operator: str | None = None,
    session_id: str | None = None,
) -> Server[Any]:
    """Wrap `downstream` in a gateway that enforces `purpose` from `policy`.

    If the purpose is bound to a subject (one customer per session), `subject`
    is that customer's ID and is required.

    Raises PolicyError straight away on any mismatch, so a misconfigured
    gateway never starts.
    """
    active = check_session(policy, purpose, subject)
    allowed_tools = frozenset(active.allowed_tools)
    binding = active.subject
    session_id = session_id or uuid.uuid4().hex[:12]
    operator = operator or _default_operator()

    @contextlib.asynccontextmanager
    async def lifespan(_server: Server[Any]):
        # One connection to the real tools, held open for the gateway's lifetime.
        async with Client(downstream) as tools:
            declared = _declared_tools(await tools.list_tools())
            audit.record(
                event="session_start", session=session_id, purpose=purpose, operator=operator,
                subject=subject,
                policy_sha256=policy.sha256, gateway_version=__version__,
                allowed_tools=sorted(allowed_tools),
                unavailable_tools=sorted(allowed_tools - declared.keys()),
            )
            try:
                # IDs proven to belong to this session's subject, by field name.
                yield {"tools": tools, "declared": declared, "verified": {}}
            finally:
                audit.record(event="session_end", session=session_id)

    async def on_list_tools(ctx, params: types.PaginatedRequestParams | None) -> types.ListToolsResult:
        tools: Client = ctx.lifespan_context["tools"]
        listing = await tools.list_tools(cursor=params.cursor if params else None)
        ctx.lifespan_context["declared"].update(_declared_tools(listing))
        visible = [tool for tool in listing.tools if tool.name in allowed_tools]
        return listing.model_copy(update={"tools": visible})

    def check(name: str, declared: dict[str, frozenset[str]]) -> dict[str, Any] | None:
        """Return a log entry for a blocked call, or None if the call may go through."""
        if name not in declared:
            # The agent chose this name and the server never declared it: don't log it.
            return dict(tool=None, reason="unknown_tool")
        if name not in allowed_tools:
            return dict(tool=name, reason="not_in_purpose", **_citations(active, Principle.PURPOSE_LIMITATION))
        return None

    def check_subject_before(name: str, args: dict[str, Any], verified: dict[str, set[str]]) -> dict[str, Any] | None:
        """Before forwarding: arguments must point at this session's subject only."""
        if binding is None:
            return None
        rule = binding.tools[name]
        if rule.argument is not None and args.get(rule.argument) != subject:
            return dict(reason="other_subject")
        if rule.requires_verified is not None:
            value = args.get(rule.requires_verified)
            if not isinstance(value, str) or value not in verified.get(rule.requires_verified, set()):
                return dict(reason="unverified_record")
        return None

    def check_subject_after(name: str, result: types.CallToolResult, verified: dict[str, set[str]]) -> bool:
        """After the call: every record in the result must belong to this session's subject.

        - If the result mentions the subject field anywhere, every mention must be the subject.
        - For `result_must_match` tools, the result must also be unambiguous JSON
          whose top-level subject field is the subject.
        Records the result's IDs as verified only when all of that holds.
        """
        if binding is None:
            return True
        rule = binding.tools[name]
        record = _result_object(result)
        if record is None:
            return not rule.result_must_match
        if any(value != subject for value in _field_values(record, binding.field)):
            return False
        if rule.result_must_match:
            if record.get(binding.field) != subject:
                return False
            for field in rule.verifies:
                value = record.get(field)
                if isinstance(value, str):
                    verified.setdefault(field, set()).add(value)
        return True

    async def on_call_tool(ctx, params: types.CallToolRequestParams) -> types.CallToolResult:
        tools: Client = ctx.lifespan_context["tools"]
        declared: dict[str, frozenset[str]] = ctx.lifespan_context["declared"]
        provided = dict(params.arguments or {})
        base = dict(event="tool_call", session=session_id, purpose=purpose)

        try:
            blocked = check(params.name, declared)
        except Exception as err:  # noqa: BLE001 - fail closed on any policy-check bug
            blocked = dict(tool=None, reason="policy_error", error_type=type(err).__name__)
        if blocked is not None:
            audit.record(**base, **blocked, decision="blocked", outcome="not_forwarded",
                         argument_count=len(provided))
            return _text_result(GENERIC_DENIAL)

        accepted = declared[params.name]
        forwarded = {k: v for k, v in provided.items() if k in accepted}
        verified: dict[str, set[str]] = ctx.lifespan_context["verified"]
        names = dict(argument_names=sorted(forwarded), undeclared_argument_count=len(provided) - len(forwarded))
        cited = {}

        try:
            wrong_subject = check_subject_before(params.name, forwarded, verified)
            if wrong_subject is not None:
                cited = _citations(active, Principle.PURPOSE_LIMITATION)
        except Exception as err:  # noqa: BLE001 - fail closed
            wrong_subject = dict(reason="policy_error", error_type=type(err).__name__)
        if wrong_subject is not None:
            audit.record(**base, tool=params.name, **names, **wrong_subject, **cited,
                         decision="blocked", outcome="not_forwarded")
            return _text_result(GENERIC_DENIAL)

        logged = dict(**base, tool=params.name, decision="allowed", **names)

        try:
            result = await tools.call_tool(params.name, forwarded)
        except MCPError as err:
            audit.record(**logged, outcome="gateway_error", error_code=err.error.code)
            return _text_result(GENERIC_FAILURE)
        except Exception as err:  # noqa: BLE001 - lost connection, bad response, etc.
            audit.record(**logged, outcome="gateway_error", error_type=type(err).__name__)
            return _text_result(GENERIC_FAILURE)

        if binding is not None and result.is_error:
            # Error text can carry another customer's data; in a bound session it never passes through.
            audit.record(**logged, outcome="tool_error")
            return _text_result(GENERIC_FAILURE)

        try:
            belongs = check_subject_after(params.name, result, verified)
        except Exception:  # noqa: BLE001 - fail closed
            belongs = False
        if not belongs:
            # The read already happened, but the agent never sees it.
            audit.record(**base, tool=params.name, **names, decision="blocked", reason="other_subject",
                         outcome="withheld", **_citations(active, Principle.PURPOSE_LIMITATION))
            return _text_result(GENERIC_DENIAL)

        audit.record(**logged, outcome="tool_error" if result.is_error else "ok")
        return result

    return Server(
        "ottergate",
        version=__version__,
        instructions="Privacy gateway. Only tools approved for this session's purpose are available.",
        lifespan=lifespan,
        on_list_tools=on_list_tools,
        on_call_tool=on_call_tool,
    )
