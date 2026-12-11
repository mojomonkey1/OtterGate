"""OtterGate: an MCP proxy that sits between an AI agent and its tools.

To the agent, OtterGate looks like the tool server. To the tool server,
OtterGate looks like the agent. Every tool call passes through `on_call_tool`,
in this order:

1. Purpose: the operator declares the purpose (and, for locked purposes, the
   one customer) when starting OtterGate. The agent can't see or change
   either, and is only shown the tools its purpose allows. Other calls are
   blocked with a generic denial; the reason and clause go to the audit log.
2. Arguments the tool doesn't declare are stripped, and oversized arguments
   are blocked, before anything is forwarded.
3. Customer lock: arguments must point at the session's customer, and
   records a refund acts on must already be verified this session.
4. After the call: the result must belong to the session's customer, then it
   is rebuilt with only allowed fields and personal data in free text masked
   (see minimize.py). Anything ambiguous, unreadable or oversized is withheld.

Every step fails closed: a crash in any check blocks or withholds, and if the
audit log can't be written, the session stops.

Calls that run too long or lose the tool server:
- Every call has a time limit (`limits.tool_timeout_seconds`).
- A timed-out lookup just fails. A timed-out *data-changing* tool (the
  purpose's `changes_data`) may or may not have done its work, so it's logged
  as `outcome_unknown` with `review_required`, and the session ends.
- If the tool server disconnects, the session ends at once; it never
  reconnects (that would quietly reset what the session has verified).

Logging rules (the log must never become a copy of personal data):
- Anything the agent sends is untrusted, including tool names and argument
  names. We only log names the tool server declared; the rest is counted.
- Error text from tools can echo data, so we log error codes, never messages.
- Removed fields are logged by name, masked data by kind and count, never values.
- `decision` is what OtterGate decided (allowed / blocked). `outcome` is what
  actually happened (ok / tool_error / gateway_error / timeout / outcome_unknown /
  not_forwarded / withheld).
"""

from __future__ import annotations

import contextlib
import json
import os
import time
import re
import uuid
from typing import Any

import anyio
import mcp_types as types
from mcp import Client, StdioServerParameters
from mcp.server.lowlevel.server import Server
from mcp.server.mcpserver import MCPServer
from mcp.shared.exceptions import MCPError

from ottergate._version import __version__
from ottergate.audit import AuditLog, AuditLogError
from ottergate.minimize import Masked, TooDeep, mask_value, minimize_record, strip_invisible
from ottergate.policy import FIELD_PATH_PATTERN, Policy, PolicyError, Principle, Purpose

Downstream = Server[Any] | MCPServer | StdioServerParameters | str
"""Anything mcp.Client can connect to: an in-process server, a command to launch, or a URL."""

GENERIC_DENIAL = "This tool call is not available. Contact IT if you need help."
GENERIC_FAILURE = "Tool call failed."

MAX_RESULT_BYTES = 1_000_000
"""Results bigger than this are withheld, not scanned: a size bomb can't slow the gateway down."""

MAX_DESCRIPTION_CHARS = 1024
MAX_ARGUMENT_BYTES = 64_000
"""Arguments bigger than this are blocked before they reach the tool."""
MAX_SCHEMA_BYTES = 64_000
LOGGABLE_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
TIMEOUT_GRACE_SECONDS = 5
"""Backstop on top of the client's own timeout, in case a reply never comes back at all."""


def _declared_tools(listing: types.ListToolsResult) -> dict[str, frozenset[str]]:
    """Map each tool the server declares to the argument names its schema declares."""
    return {
        tool.name: frozenset((tool.input_schema or {}).get("properties", {}).keys())
        for tool in listing.tools
    }


def _tool_schemas(listing: types.ListToolsResult) -> dict[str, dict[str, Any]]:
    return {tool.name: dict(tool.input_schema or {}) for tool in listing.tools}


_JSON_TYPES: dict[str, Any] = {
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "array": lambda v: isinstance(v, list),
    "object": lambda v: isinstance(v, dict),
    "null": lambda v: v is None,
}


def _matches(value: Any, schema: Any) -> bool:
    """A light check of one argument against its schema: type (including
    `anyOf`/`oneOf` of types) and `enum`. Anything more detailed is left to the
    tool's own validation; this stops the wrong *kind* of value at the gateway."""
    if not isinstance(schema, dict):
        return True
    if "enum" in schema and value not in schema["enum"]:
        return False
    options = schema.get("anyOf") or schema.get("oneOf")
    if isinstance(options, list) and options:
        return any(_matches(value, option) for option in options)
    declared = schema.get("type")
    if declared is None:
        return True
    kinds = declared if isinstance(declared, list) else [declared]
    return any(_JSON_TYPES.get(kind, lambda v: True)(value) for kind in kinds)


def _check_arguments(args: dict[str, Any], schema: dict[str, Any]) -> bool:
    """True if every required argument is present and every argument is the declared kind."""
    required = schema.get("required") or []
    if any(name not in args for name in required if isinstance(name, str)):
        return False
    properties = schema.get("properties") or {}
    return all(_matches(value, properties.get(name)) for name, value in args.items())


def _text_result(text: str) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=True)


def _citations(purpose: Purpose, principle: Principle) -> dict[str, list[str]]:
    obligations = purpose.citations(principle)
    return {"obligations": [o.id for o in obligations], "citations": [o.cite for o in obligations]}


class _DuplicateKey(ValueError):  # a ValueError, so _parse_object's catch covers it
    pass


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise _DuplicateKey(key)  # the checker and the agent could read different values
        seen[key] = value
    return seen


def _reject_constant(name: str) -> Any:
    raise ValueError(f"non-standard JSON constant {name}")  # NaN / Infinity aren't valid JSON


def _parse_object(text: str) -> dict[str, Any] | None:
    try:
        value = json.loads(text, object_pairs_hook=_no_duplicate_keys, parse_constant=_reject_constant)
    except (ValueError, RecursionError):  # includes bad JSON, duplicate keys, huge integers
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


class Withhold(Exception):
    """A result the agent must not see. `reason` goes to the audit log."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _result_size(result: types.CallToolResult) -> int:
    size = 0
    for block in result.content:
        size += len(block.text.encode("utf-8")) if isinstance(block, types.TextContent) else len(block.model_dump_json())
    if result.structured_content is not None:
        size += len(json.dumps(result.structured_content, default=str).encode("utf-8"))
    return size


def _clean_text(text: str | None, limit: int) -> str | None:
    """Tool descriptions come from the tool server: drop control characters and cap the length."""
    if text is None:
        return None
    cleaned = strip_invisible(text)
    return cleaned[:limit]


def _clean_schema(value: Any, depth: int = 0) -> Any:
    """Copy an input schema without `$`-keywords (`$ref`, `$schema`, `$id` can
    point a client at remote URLs) and with clean, capped strings."""
    if depth > 32:
        raise ValueError("schema too deep")
    if isinstance(value, dict):
        return {k: _clean_schema(v, depth + 1) for k, v in value.items()
                if isinstance(k, str) and not k.startswith("$")}
    if isinstance(value, list):
        return [_clean_schema(v, depth + 1) for v in value]
    if isinstance(value, str):
        return _clean_text(value, MAX_DESCRIPTION_CHARS)
    return value


def _clean_tool(tool: types.Tool) -> types.Tool | None:
    """Rebuild a tool listing with only what the agent needs to call it.

    Dropped on purpose: annotations (a tool server could mark a destructive tool
    "read-only" so a client skips asking the user), icons (URLs a client might
    fetch), output schemas (results are reshaped, so they no longer apply),
    and `_meta`. The input schema is copied without remote references.
    Returns None (the tool is hidden) if its schema is too big or too deep.
    """
    try:
        schema = _clean_schema(tool.input_schema or {"type": "object"})
    except ValueError:
        return None
    if len(json.dumps(schema, default=str)) > MAX_SCHEMA_BYTES:
        return None
    return types.Tool(
        name=tool.name,
        title=_clean_text(tool.title, 200),
        description=_clean_text(tool.description, MAX_DESCRIPTION_CHARS),
        input_schema=schema,
    )


def _safe_field_names(names: list[str]) -> list[str]:
    """Field names removed from a result came from the tool server; log only ordinary ones."""
    return [n for n in names if re.fullmatch(FIELD_PATH_PATTERN, n)]


def _default_operator() -> str:
    """The OS account running OtterGate, looked up from its user ID.

    Not getpass.getuser(): that reads LOGNAME/USER first, so anyone starting
    OtterGate could make the audit log name someone else.
    """
    try:
        import pwd

        return pwd.getpwuid(os.geteuid()).pw_name
    except (ImportError, KeyError):  # Windows, or a container with no passwd entry
        try:
            return f"uid:{os.geteuid()}"
        except AttributeError:  # Windows has no uid: fall back to the login name
            import getpass

            return getpass.getuser()


def check_session(policy: Policy, purpose: str, subject: str | None, operator: str | None = None) -> Purpose:
    """Check a purpose, subject and operator against the policy before anything starts. Raises PolicyError."""
    active = policy.purpose(purpose)
    if active.allowed_operators is not None:
        who = operator or _default_operator()
        if who not in active.allowed_operators:
            raise PolicyError(f"account {who!r} may not start a {purpose!r} session")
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
    operator = operator or _default_operator()
    active = check_session(policy, purpose, subject, operator)
    allowed_tools = frozenset(active.allowed_tools)
    limits = active.limits
    binding = active.subject
    session_id = session_id or uuid.uuid4().hex[:12]

    @contextlib.asynccontextmanager
    async def lifespan(_server: Server[Any]):
        # One connection to the real tools, held open for the gateway's lifetime.
        async with Client(downstream) as tools:
            listing = await tools.list_tools()
            declared = _declared_tools(listing)
            audit.record(
                event="session_start", session=session_id, purpose=purpose, operator=operator,
                subject=subject,
                policy_sha256=policy.sha256, gateway_version=__version__,
                allowed_tools=sorted(allowed_tools),
                unavailable_tools=sorted(allowed_tools - declared.keys()),
                unscoped=active.subject is None,
                limits=limits.model_dump(),
                changes_data=sorted(active.changes_data),
                keep_numbers={tool: list(rule.fields) for tool, rule in sorted(active.keep_numbers.items())},
                max_records_per_tool=dict(sorted(active.max_records_per_tool.items())),
            )
            try:
                # IDs proven to belong to this session's subject, by field name.
                yield {"tools": tools, "declared": declared, "schemas": _tool_schemas(listing),
                       "verified": {}, "started": time.monotonic(), "calls": 0, "per_tool": {}}
            finally:
                audit.record(event="session_end", session=session_id)

    async def on_list_tools(ctx, params: types.PaginatedRequestParams | None) -> types.ListToolsResult:
        tools: Client = ctx.lifespan_context["tools"]
        listing = await tools.list_tools(cursor=params.cursor if params else None)
        ctx.lifespan_context["declared"].update(_declared_tools(listing))
        ctx.lifespan_context["schemas"].update(_tool_schemas(listing))
        cleaned = (_clean_tool(tool) for tool in listing.tools if tool.name in allowed_tools)
        visible = [tool for tool in cleaned if tool is not None]
        return types.ListToolsResult(tools=visible, next_cursor=listing.next_cursor)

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

    def check_subject_after(name: str, result: types.CallToolResult, verified: dict[str, set[str]]) -> str | None:
        """After the call: every record in the result must belong to this session's subject.

        - If the result mentions the subject field anywhere, every mention must be the subject.
        - For `result_must_match` tools, the result must also be unambiguous JSON
          whose top-level subject field is the subject.
        Records the result's IDs as verified only when all of that holds.
        Returns None if the result may pass, or the reason it may not.
        """
        if binding is None:
            return None
        rule = binding.tools[name]
        record = _result_object(result)
        if record is None:
            return "unreadable_result" if rule.result_must_match else None
        if any(value != subject for value in _field_values(record, binding.field)):
            return "other_subject"
        if rule.result_must_match:
            if record.get(binding.field) != subject:
                return "other_subject"
            for field in rule.verifies:
                value = record.get(field)
                if isinstance(value, str):
                    verified.setdefault(field, set()).add(value)
        return None

    def shape_result(name: str, result: types.CallToolResult) -> tuple[types.CallToolResult, dict[str, Any]]:
        """Build the result the agent sees: only allowed fields, personal data masked.

        Always returns a new result built from scratch, so nothing the tool server
        added (extra content blocks, images, links, `_meta`) rides along. Raises
        Withhold if the result can't be made safe.
        """
        if _result_size(result) > MAX_RESULT_BYTES:
            raise Withhold("result_too_large")
        found = Masked()

        if result.is_error or name in active.text_tools:
            blocks = [b for b in result.content if isinstance(b, types.TextContent)]
            if len(blocks) != len(result.content):
                raise Withhold("unreadable_result")
            texts = [mask_value(b.text, found) for b in blocks]
            structured = None
            if result.structured_content is not None:
                if result.is_error:
                    structured = None  # error details never need structure
                else:
                    structured = mask_value(result.structured_content, found)
            shaped = types.CallToolResult(content=[types.TextContent(type="text", text=t) for t in texts],
                                          structured_content=structured, is_error=result.is_error)
            return shaped, {"masked": found.counts, "removed": []}

        record = _result_object(result)
        if record is None:
            raise Withhold("unreadable_result")
        marker = active.record_marker
        record_limit = active.record_limit(name)
        if record_limit is not None and marker is not None:
            records = _field_values(record, marker)
            if _TOO_DEEP in records or len(records) > record_limit:
                raise Withhold("over_record_limit")
        kept = active.keep_numbers.get(name)
        minimized = minimize_record(record, active.allowed_fields[name], kept.fields if kept else ())
        text = json.dumps(minimized.record, indent=2, ensure_ascii=False)
        shaped = types.CallToolResult(
            content=[types.TextContent(type="text", text=text)],
            structured_content=minimized.record if result.structured_content is not None else None,
        )
        return shaped, {"masked": minimized.masked.counts, "removed": minimized.removed}

    async def on_call_tool(ctx, params: types.CallToolRequestParams) -> types.CallToolResult:
        """Every call is logged. If the log can't be written, the session stops:
        this call and every later one get a generic failure and nothing is forwarded."""
        if ctx.lifespan_context.get("log_broken"):
            return _text_result(GENERIC_FAILURE)
        try:
            return await handle_call(ctx, params)
        except AuditLogError:
            ctx.lifespan_context["log_broken"] = True
            return _text_result(GENERIC_FAILURE)

    async def handle_call(ctx, params: types.CallToolRequestParams) -> types.CallToolResult:
        tools: Client = ctx.lifespan_context["tools"]
        declared: dict[str, frozenset[str]] = ctx.lifespan_context["declared"]
        provided = dict(params.arguments or {})
        base = dict(event="tool_call", session=session_id, purpose=purpose)

        # Session limits come first: every attempt counts, and an expired or
        # exhausted session refuses everything.
        state = ctx.lifespan_context
        if state.get("stopped"):
            # A data-changing call with an unknown outcome, or a lost tool server, ended this session.
            audit.record(**base, tool=None, reason="session_stopped", decision="blocked", outcome="not_forwarded",
                         argument_count=len(provided))
            return _text_result(GENERIC_FAILURE)
        state["calls"] += 1
        over = None
        if time.monotonic() - state["started"] > limits.max_session_minutes * 60:
            over = "session_expired"
        elif state["calls"] > limits.max_calls_per_session:
            over = "call_limit"
        if over is not None:
            audit.record(**base, tool=None, reason=over, decision="blocked", outcome="not_forwarded",
                         argument_count=len(provided))
            return _text_result(GENERIC_DENIAL)

        try:
            blocked = check(params.name, declared)
            if blocked is None and len(json.dumps(provided, default=str)) > MAX_ARGUMENT_BYTES:
                blocked = dict(tool=params.name, reason="arguments_too_large")
        except Exception as err:  # noqa: BLE001 - fail closed on any policy-check bug
            blocked = dict(tool=None, reason="policy_error", error_type=type(err).__name__)
        if blocked is not None:
            audit.record(**base, **blocked, decision="blocked", outcome="not_forwarded",
                         argument_count=len(provided))
            return _text_result(GENERIC_DENIAL)

        accepted = declared[params.name]
        forwarded = {k: v for k, v in provided.items() if k in accepted}
        verified: dict[str, set[str]] = ctx.lifespan_context["verified"]
        names = dict(
            argument_names=sorted(n for n in forwarded if LOGGABLE_NAME.fullmatch(n)),
            undeclared_argument_count=len(provided) - len(forwarded),
        )
        cited = {}

        try:
            schema = state["schemas"].get(params.name, {})
            if not _check_arguments(forwarded, schema):
                audit.record(**base, tool=params.name, **names, reason="invalid_arguments",
                             decision="blocked", outcome="not_forwarded")
                return _text_result(GENERIC_DENIAL)
        except Exception as err:  # noqa: BLE001 - fail closed
            audit.record(**base, tool=params.name, **names, reason="policy_error", error_type=type(err).__name__,
                         decision="blocked", outcome="not_forwarded")
            return _text_result(GENERIC_DENIAL)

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

        tool_limit = limits.max_calls_per_tool.get(params.name)
        if tool_limit is not None and state["per_tool"].get(params.name, 0) >= tool_limit:
            audit.record(**base, tool=params.name, **names, reason="tool_call_limit", decision="blocked",
                         outcome="not_forwarded")
            return _text_result(GENERIC_DENIAL)
        state["per_tool"][params.name] = state["per_tool"].get(params.name, 0) + 1

        logged = dict(**base, tool=params.name, decision="allowed", **names)
        changes_data = params.name in active.changes_data
        timeout = limits.tool_timeout_seconds

        failure: str | None = None  # "timeout" or "connection_lost"
        detail: dict[str, Any] = {}
        try:
            with anyio.fail_after(timeout + TIMEOUT_GRACE_SECONDS):
                result = await tools.call_tool(params.name, forwarded, read_timeout_seconds=timeout)
        except TimeoutError:
            failure = "timeout"
        except MCPError as err:
            if err.error.code == types.REQUEST_TIMEOUT:
                failure = "timeout"
            elif err.error.code == types.CONNECTION_CLOSED:
                failure = "connection_lost"
            else:
                # The tool server answered with an error: the call failed, and we know it.
                audit.record(**logged, outcome="gateway_error", error_code=err.error.code)
                return _text_result(GENERIC_FAILURE)
        except Exception as err:  # noqa: BLE001 - broken connection or response: treat as lost
            failure = "connection_lost"
            detail = dict(error_type=type(err).__name__)

        if failure is not None:
            if changes_data:
                # It may or may not have happened (a refund sent, or not). A human checks.
                audit.record(**logged, outcome="outcome_unknown", failure=failure, review_required=True, **detail)
            else:
                audit.record(**logged, outcome="timeout" if failure == "timeout" else "gateway_error",
                             failure=failure, **detail)
            if changes_data or failure == "connection_lost":
                state["stopped"] = failure
                audit.record(event="session_stopped", session=session_id, reason=failure,
                             tool=params.name)
            return _text_result(GENERIC_FAILURE)

        if binding is not None and result.is_error:
            # Error text can carry another customer's data; in a bound session it never passes through.
            audit.record(**logged, outcome="tool_error")
            return _text_result(GENERIC_FAILURE)

        try:
            refused = check_subject_after(params.name, result, verified)
        except Exception:  # noqa: BLE001 - fail closed
            refused = "policy_error"
        if refused is not None:
            # The read already happened, but the agent never sees it.
            cites = _citations(active, Principle.PURPOSE_LIMITATION) if refused == "other_subject" else {}
            audit.record(**base, tool=params.name, **names, decision="blocked", reason=refused,
                         outcome="withheld", **cites)
            return _text_result(GENERIC_DENIAL)

        try:
            shaped, info = shape_result(params.name, result)
        except Withhold as held:
            cites = _citations(active, Principle.DATA_MINIMIZATION) if held.reason == "over_record_limit" else {}
            audit.record(**base, tool=params.name, **names, decision="blocked", reason=held.reason,
                         outcome="withheld", **cites)
            return _text_result(GENERIC_DENIAL)
        except (TooDeep, RecursionError):
            audit.record(**base, tool=params.name, **names, decision="blocked", reason="unreadable_result",
                         outcome="withheld")
            return _text_result(GENERIC_DENIAL)
        except Exception as err:  # noqa: BLE001 - fail closed on any shaping bug
            audit.record(**base, tool=params.name, **names, decision="blocked", reason="policy_error",
                         outcome="withheld", error_type=type(err).__name__)
            return _text_result(GENERIC_DENIAL)

        minimization: dict[str, Any] = {}
        if info["removed"] or info["masked"]:
            minimization = dict(
                removed_fields=_safe_field_names(info["removed"]),
                removed_field_count=len(info["removed"]),
                masked=info["masked"],
                **_citations(active, Principle.DATA_MINIMIZATION),
            )
        audit.record(**logged, outcome="tool_error" if result.is_error else "ok", **minimization)
        return shaped

    return Server(
        "ottergate",
        version=__version__,
        instructions="Privacy gateway. Only tools approved for this session's purpose are available.",
        lifespan=lifespan,
        on_list_tools=on_list_tools,
        on_call_tool=on_call_tool,
    )
