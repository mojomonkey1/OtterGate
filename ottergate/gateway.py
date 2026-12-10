"""OtterGate: an MCP proxy that sits between an AI agent and its tools.

To the agent, OtterGate looks like the tool server. To the tool server,
OtterGate looks like the agent. Every tool call passes through `on_call_tool`,
which is where policy checks (milestone 2) and minimization (milestone 3)
will go.

Milestone 1 is pass-through only: forward everything, log everything.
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


def build_gateway(downstream: Downstream, audit: AuditLog, *, session_id: str | None = None) -> Server[Any]:
    """Wrap `downstream` in a gateway server that logs every call."""
    session_id = session_id or uuid.uuid4().hex[:12]

    @contextlib.asynccontextmanager
    async def lifespan(_server: Server[Any]):
        # One connection to the real tools, held open for the gateway's lifetime.
        async with Client(downstream) as tools:
            audit.record(event="session_start", session=session_id)
            try:
                yield {"tools": tools}
            finally:
                audit.record(event="session_end", session=session_id)

    async def on_list_tools(ctx, params: types.PaginatedRequestParams | None) -> types.ListToolsResult:
        tools: Client = ctx.lifespan_context["tools"]
        return await tools.list_tools(cursor=params.cursor if params else None)

    async def on_call_tool(ctx, params: types.CallToolRequestParams) -> types.CallToolResult:
        tools: Client = ctx.lifespan_context["tools"]
        arg_names = sorted((params.arguments or {}).keys())

        try:
            result = await tools.call_tool(params.name, params.arguments)
        except MCPError as err:
            audit.record(event="tool_call", session=session_id, tool=params.name,
                         argument_names=arg_names, decision="error", detail=err.error.message)
            return types.CallToolResult(content=[types.TextContent(type="text", text="Tool call failed.")], is_error=True)

        audit.record(event="tool_call", session=session_id, tool=params.name,
                     argument_names=arg_names, decision="allowed")
        return result

    return Server(
        "ottergate",
        version="0.1.0",
        instructions="Privacy gateway. Tool calls are checked against the session's declared purpose.",
        lifespan=lifespan,
        on_list_tools=on_list_tools,
        on_call_tool=on_call_tool,
    )
