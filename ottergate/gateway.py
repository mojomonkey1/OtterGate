"""OtterGate: an MCP proxy that sits between an AI agent and its tools.

To the agent, OtterGate looks like the tool server. To the tool server,
OtterGate looks like the agent. Every tool call passes through `on_call_tool`,
which is where policy checks (milestone 2) and minimization (milestone 3)
will go.

Milestone 1 forwards known tools and logs everything.

Logging rules (the log must never become a copy of personal data):
- Anything the agent sends is untrusted, including tool names and argument
  names. We only log names the tool server itself declared; anything else is
  counted, never written.
- Error text from tools can echo data, so we log error codes, never messages.
- `decision` is what OtterGate decided (allowed / blocked). `outcome` is what
  actually happened (ok / tool_error / gateway_error). They are separate so an
  auditor never reads a failed call as a successful one.
"""

from __future__ import annotations

import contextlib
import uuid
from typing import Any

import mcp_types as types
from mcp import Client, StdioServerParameters
from mcp.server.lowlevel.server import Server
from mcp.server.mcpserver import MCPServer
from mcp.shared.exceptions import MCPError

from ottergate.audit import AuditLog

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


def build_gateway(downstream: Downstream, audit: AuditLog, *, session_id: str | None = None) -> Server[Any]:
    """Wrap `downstream` in a gateway server that logs every call."""
    session_id = session_id or uuid.uuid4().hex[:12]

    @contextlib.asynccontextmanager
    async def lifespan(_server: Server[Any]):
        # One connection to the real tools, held open for the gateway's lifetime.
        async with Client(downstream) as tools:
            state = {"tools": tools, "declared": _declared_tools(await tools.list_tools())}
            audit.record(event="session_start", session=session_id)
            try:
                yield state
            finally:
                audit.record(event="session_end", session=session_id)

    async def on_list_tools(ctx, params: types.PaginatedRequestParams | None) -> types.ListToolsResult:
        tools: Client = ctx.lifespan_context["tools"]
        listing = await tools.list_tools(cursor=params.cursor if params else None)
        ctx.lifespan_context["declared"].update(_declared_tools(listing))
        return listing

    async def on_call_tool(ctx, params: types.CallToolRequestParams) -> types.CallToolResult:
        tools: Client = ctx.lifespan_context["tools"]
        declared: dict[str, frozenset[str]] = ctx.lifespan_context["declared"]
        provided = set((params.arguments or {}).keys())

        # Unknown tool: block it, and don't log the name (the agent chose it).
        if params.name not in declared:
            audit.record(event="tool_call", session=session_id, tool=None, decision="blocked",
                         reason="unknown_tool", outcome="not_forwarded",
                         argument_count=len(provided))
            return _text_result(GENERIC_DENIAL)

        allowed_names = declared[params.name]
        logged = dict(
            event="tool_call", session=session_id, tool=params.name, decision="allowed",
            argument_names=sorted(provided & allowed_names),
            undeclared_argument_count=len(provided - allowed_names),
        )

        try:
            result = await tools.call_tool(params.name, params.arguments)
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
        version="0.1.0",
        instructions="Privacy gateway. Tool calls are checked against the session's declared purpose.",
        lifespan=lifespan,
        on_list_tools=on_list_tools,
        on_call_tool=on_call_tool,
    )
