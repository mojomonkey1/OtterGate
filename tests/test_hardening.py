"""Security review fixes for milestone 1. Each test pins one finding shut."""

import logging
import os
import stat
import sys

import mcp_types as types
import pytest
from mcp import Client
from mcp.server.lowlevel.server import Server
from mcp.server.mcpserver import MCPServer
from mcp.shared.exceptions import MCPError

from ottergate import AuditLog, build_gateway
from ottergate.audit import is_ottergate_log
from ottergate.cli import StripExceptionDetails, demo
from ottergate.mock.acme import build_acme_server

from conftest import policy_allowing

pytestmark = pytest.mark.anyio

SECRET = "db-password=hunter2"


@pytest.fixture
def audit(tmp_path):
    return AuditLog(tmp_path / "audit.jsonl")


def tool_calls(audit):
    return [e for e in audit.entries() if e["event"] == "tool_call"]


# Finding 1: the log was readable by every user on the machine.

@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
async def test_log_file_is_owner_only(audit, open_policy):
    assert stat.S_IMODE(os.stat(audit.path).st_mode) == 0o600


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
async def test_existing_loose_log_is_tightened(tmp_path):
    path = tmp_path / "old.jsonl"
    path.write_text("")
    os.chmod(path, 0o644)
    AuditLog(path)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


# Finding 2: an agent could smuggle personal data into the log as an argument name.

async def test_undeclared_argument_names_are_counted_not_logged(audit, open_policy):
    async with Client(build_gateway(build_acme_server(), audit, policy=open_policy, purpose="testing")) as agent:
        await agent.call_tool("get_order", {"order_id": "1042", "ada.fernwood@example.com": "x"})

    assert "ada.fernwood@example.com" not in audit.path.read_text()
    [call] = tool_calls(audit)
    assert call["argument_names"] == ["order_id"]
    assert call["undeclared_argument_count"] == 1


async def test_unknown_tool_is_blocked_and_its_name_never_logged(audit, open_policy):
    async with Client(build_gateway(build_acme_server(), audit, policy=open_policy, purpose="testing")) as agent:
        result = await agent.call_tool("ada.fernwood@example.com", {})

    assert result.is_error
    assert "ada.fernwood" not in result.content[0].text
    assert "ada.fernwood" not in audit.path.read_text()
    [call] = tool_calls(audit)
    assert call["tool"] is None
    assert call["decision"] == "blocked"
    assert call["reason"] == "unknown_tool"
    assert call["outcome"] == "not_forwarded"


# Finding 3: failed calls were logged as plain "allowed".

async def test_failed_tool_call_is_logged_as_tool_error(audit, open_policy):
    async with Client(build_gateway(build_acme_server(), audit, policy=open_policy, purpose="testing")) as agent:
        await agent.call_tool("issue_refund", {"order_id": "1042", "amount": "not a number", "reason": "r"})
        await agent.call_tool("get_order", {"order_id": "1042"})

    first, second = tool_calls(audit)
    # A wrong-type argument is now stopped at the gateway, before the tool;
    # either way it is never logged as a successful call.
    assert (first["decision"], first["outcome"], first["reason"]) == ("blocked", "not_forwarded", "invalid_arguments")
    assert (second["decision"], second["outcome"]) == ("allowed", "ok")


# Finding 4: `demo --log` deleted whatever file it was pointed at.

async def test_demo_refuses_to_overwrite_a_file_that_is_not_an_audit_log(tmp_path):
    precious = tmp_path / "precious.txt"
    precious.write_text("my notes\n")
    with pytest.raises(SystemExit, match="Refusing"):
        await demo(precious)
    assert precious.read_text() == "my notes\n"


async def test_demo_does_replace_its_own_previous_log(tmp_path, capsys):
    log = tmp_path / "audit.jsonl"
    await demo(log)
    assert is_ottergate_log(log)
    await demo(log)
    assert len([e for e in AuditLog(log).entries() if e["event"] == "session_start"]) == 1


# Finding 5: error text from tools was copied into the log.

async def test_tool_crash_details_never_reach_the_log(audit, open_policy):
    crashy = MCPServer("crashy")

    @crashy.tool()
    def leaky() -> str:
        raise RuntimeError(SECRET)

    async with Client(build_gateway(crashy, audit, policy=policy_allowing("leaky"), purpose="testing")) as agent:
        result = await agent.call_tool("leaky", {})

    assert result.is_error
    assert SECRET not in audit.path.read_text()
    assert tool_calls(audit)[0]["outcome"] == "tool_error"


async def test_protocol_error_logs_its_code_not_its_message(audit, open_policy):
    async def list_tools(ctx, params):
        return types.ListToolsResult(tools=[types.Tool(name="lookup", input_schema={"type": "object", "properties": {}})])

    async def call_tool(ctx, params):
        raise MCPError(-32603, f"lookup failed for ada.fernwood@example.com ({SECRET})")

    broken = Server("broken", on_list_tools=list_tools, on_call_tool=call_tool)
    async with Client(build_gateway(broken, audit, policy=policy_allowing("lookup"), purpose="testing")) as agent:
        result = await agent.call_tool("lookup", {})

    raw_log = audit.path.read_text()
    assert result.is_error
    assert SECRET not in raw_log and "ada.fernwood" not in raw_log
    assert SECRET not in result.content[0].text
    [call] = tool_calls(audit)
    assert call["outcome"] == "gateway_error"
    assert call["error_code"] == -32603


# Low finding: the MCP library logged full tracebacks, including crash messages.

def test_library_logs_keep_the_line_but_drop_the_traceback():
    try:
        raise RuntimeError(SECRET)
    except RuntimeError:
        record = logging.LogRecord("mcp.server", logging.ERROR, __file__, 1,
                                   "Tool %r raised an unexpected exception", ("leaky",), sys.exc_info())

    assert StripExceptionDetails().filter(record)
    formatted = logging.Formatter("%(message)s").format(record)
    assert SECRET not in formatted
    assert "Tool 'leaky' raised an unexpected exception [RuntimeError]" in formatted


# Found in the milestone 2 review: a planted symlink redirected the audit log.

@pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlinks")
async def test_audit_log_refuses_to_write_through_a_symlink(tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_text("do not touch\n")
    os.chmod(victim, 0o644)
    link = tmp_path / "audit.jsonl"
    link.symlink_to(victim)

    with pytest.raises(PermissionError, match="symlink"):
        AuditLog(link)
    assert victim.read_text() == "do not touch\n"
    assert stat.S_IMODE(os.stat(victim).st_mode) == 0o644


async def test_audit_log_refuses_a_directory(tmp_path):
    with pytest.raises(PermissionError, match="not a regular file"):
        AuditLog(tmp_path)
