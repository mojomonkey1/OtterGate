"""A tool server that dies in the middle of any call, to test a lost connection."""

import os

from mcp.server.mcpserver import MCPServer

server = MCPServer("crashing-tools")


@server.tool()
def lookup(item: str) -> str:
    """Look something up (and crash)."""
    os._exit(1)


@server.tool()
def change(item: str) -> str:
    """Change something (and crash)."""
    os._exit(1)


server.run("stdio")
