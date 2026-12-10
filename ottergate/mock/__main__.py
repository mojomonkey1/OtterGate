"""Run the Acme Support mock tools as their own MCP server over stdio.

    python -m ottergate.mock

Handy for trying `ottergate serve --tools-command "python -m ottergate.mock"`,
which puts OtterGate in front of a separate tool server process, the way it
would sit in front of a real one.
"""

from ottergate.mock.acme import build_acme_server

build_acme_server().run("stdio")
