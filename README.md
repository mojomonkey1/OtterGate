# OtterGate 🦦

**A privacy gateway for AI agents.** OtterGate sits between an agent and its tools and only lets through the personal data the agent's declared purpose actually needs.

Role-based access answers *"may this agent touch customer data?"* Privacy law asks something harder: *"is this use of this data necessary for this purpose, right now?"* OtterGate answers that second question at the tool-call boundary, where the agent can't skip it.

> Status: **milestone 1 of 4** — pass-through proxy with audit logging. Purpose checks, minimization and a tamper-evident log are next. The full reasoning — threat model, policy model, decisions — is in the **[design doc](docs/design.md)**.

## How it works

OtterGate is an [MCP](https://modelcontextprotocol.io) proxy. To the agent it looks like the tool server; to the tool server it looks like the agent. Nothing on either side has to change.

![OtterGate request and response path](docs/architecture.png)

## Try it

Requires Python 3.12+.

```bash
pip install -e ".[dev]"

python -m ottergate demo     # play the refund-agent scenario
python -m pytest             # run the tests
```

The demo runs a support agent handling a refund for a cracked kettle. Right now, every call goes through — including the two it shouldn't:

```
get_customer           passed  14 fields: ... date_of_birth, home_address, last_login_ip ...
get_purchase_history   passed   2 fields: customer_id, orders
export_customers       passed   3 fields: destination, exported, records
```

That's the "before" picture. A refund needs 3 of those 14 customer fields. The purchase history reveals sensitive inferences. And the export was triggered by a prompt injection hidden in the support ticket. Milestones 2 and 3 shut each of those down.

## Connect a real agent

`python -m ottergate serve` runs the gateway over stdio, in front of the mock Acme Support tools. Point any MCP client at it, for example:

```json
{
  "mcpServers": {
    "ottergate": {
      "command": "python",
      "args": ["-m", "ottergate", "serve", "--log", "ottergate-audit.jsonl"]
    }
  }
}
```

## The audit log

Every decision is one JSON line, in a file only its owner can read. The log proves what happened without becoming a second copy of the personal data:

- **Argument names, never values.** And only names the tool actually declares; anything else the agent sends is counted, not written.
- **Error codes, never error messages**, since tool errors can echo customer data.
- **Decision and outcome are separate**, so a failed call is never mistaken for a successful one.

```json
{"argument_names": ["order_id"], "decision": "allowed", "event": "tool_call", "outcome": "ok", "session": "877e6f98c542", "tool": "get_order", "ts": "...", "undeclared_argument_count": 0}
```

Each of those rules has a test. See the [milestone 1 security review](docs/security-review.md) for how they were found.

## Roadmap

1. ✅ **Pass-through proxy** — forward and log every call
2. ⬜ **Purpose and blocking** — YAML policy, default deny, citations
3. ⬜ **Minimization and detection** — strip unlisted fields, mask personal data in free text
4. ⬜ **Evidence** — hash-chained log, `verify` command, full demo

## Data

All data in `ottergate/mock/` is synthetic. Emails use `example.com`, phone numbers use the fictional 555 range, and IPs come from documentation ranges.
