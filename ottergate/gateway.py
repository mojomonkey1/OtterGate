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
import uuid
from typing import Any

import mcp_types as types
from mcp import Client, StdioServerParameters
from mcp.server.lowlevel.server import Server
from mcp.server.mcpserver import MCPServer
from mcp.shared.exceptions import MCPError

from ottergate._version import __version__
from ottergate.audit import AuditLog
from ottergate.policy import Policy, Principle, Purpose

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


def _default_operator() -> str:
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001 - no login name in some containers
        return "unknown"


def build_gateway(
    downstream: Downstream,
    audit: AuditLog,
    *,
    policy: Policy,
    purpose: str,
    operator: str | None = None,
    session_id: str | None = None,
) -> Server[Any]:
    """Wrap `downstream` in a gateway that enforces `purpose` from `policy`.

    Raises PolicyError straight away if the purpose isn't in the policy, so a
    misconfigured gateway never starts.
    """
    active = policy.purpose(purpose)
    allowed_tools = frozenset(active.allowed_tools)
    session_id = session_id or uuid.uuid4().hex[:12]
    operator = operator or _default_operator()

    @contextlib.asynccontextmanager
    async def lifespan(_server: Server[Any]):
        # One connection to the real tools, held open for the gateway's lifetime.
        async with Client(downstream) as tools:
            declared = _declared_tools(await tools.list_tools())
            audit.record(
                event="session_start", session=session_id, purpose=purpose, operator=operator,
                policy_sha256=policy.sha256, gateway_version=__version__,
                allowed_tools=sorted(allowed_tools),
                unavailable_tools=sorted(allowed_tools - declared.keys()),
            )
            try:
                yield {"tools": tools, "declared": declared}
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
        logged = dict(
            **base, tool=params.name, decision="allowed",
            argument_names=sorted(forwarded),
            undeclared_argument_count=len(provided) - len(forwarded),
        )

        try:
            result = await tools.call_tool(params.name, forwarded)
        except MCPError as err:
            audit.record(**logged, outcome="gateway_error", error_code=err.error.code)
            return _text_result(GENERIC_FAILURE)
        except Exception as err:  # noqa: BLE001 - lost connection, bad response, etc.
            audit.record(**logged, outcome="gateway_error", error_type=type(err).__name__)
            return _text_result(GENERIC_FAILURE)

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
