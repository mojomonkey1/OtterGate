# OtterGate 🦦

**A privacy gateway for AI agents.** OtterGate sits between an agent and its tools and only lets through the personal data the agent's declared purpose actually needs.

Role-based access answers *"may this agent touch customer data?"* Privacy law asks something harder: *"is this use of this data necessary for this purpose, right now?"* OtterGate answers that second question at the tool-call boundary, where the agent can't skip it.

> Status: **milestone 2 of 4** — purpose limitation is enforced. Field-level minimization and a tamper-evident log are next. The full reasoning — threat model, policy model, decisions — is in the **[design doc](docs/design.md)**.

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

The demo runs a support agent handling a refund for a cracked kettle, under the `refund_request` purpose:

```
Tools the agent can see: get_customer, get_order, get_ticket, issue_refund

get_ticket             allowed   5 fields: body, customer_id, order_id, subject, ticket_id
get_customer           allowed  14 fields: account_created, customer_id, date_of_birth, email, ...
get_order              allowed   8 fields: customer_id, gift_message, items, order_id, ...
issue_refund           allowed   4 fields: amount, order_id, refund_id, status
get_purchase_history   BLOCKED  not_in_purpose: GDPR Art. 5(1)(b), purpose limitation; CCPA §1798.100(c), ...
export_customers       BLOCKED  not_in_purpose: GDPR Art. 5(1)(b), purpose limitation; CCPA §1798.100(c), ...
```

The purchase history (which reveals sensitive inferences) and the bulk export (triggered by a prompt injection hidden in the support ticket) are both stopped. The agent only gets a generic "not available" message; the reason and citations go to the audit log.

Still to fix in milestone 3: `get_customer` returns 14 fields when a refund needs 3.

## The policy

Purposes live in [`policies/acme.yaml`](policies/acme.yaml), a file a privacy lead can read without being an engineer. Each purpose lists the tools it may use, its legal basis, and the clauses behind it:

```yaml
refund_request:
  description: Process a refund for a specific order raised in a support ticket
  legal_basis: contract            # GDPR Art. 6(1)(b)
  allowed_tools: [get_ticket, get_customer, get_order, issue_refund]
  obligations:
    - id: gdpr-5-1-b
      cite: "GDPR Art. 5(1)(b), purpose limitation"
      principle: purpose_limitation
```

- **Default deny.** A tool not listed is blocked, and the agent never even sees it.
- **The operator picks the purpose** when starting OtterGate. The agent has no way to see or change it.
- **Fail closed.** A missing, invalid or unsafe policy stops OtterGate from starting. That includes typos, duplicate keys, YAML tricks, and a file other users could edit.
- **Every session logs the policy's SHA-256**, so an auditor can prove exactly which policy was in force.

## Connect a real agent

`python -m ottergate serve` runs the gateway over stdio, in front of the mock Acme Support tools. Policy and purpose are required: there are no defaults. Point any MCP client at it, for example:

```json
{
  "mcpServers": {
    "ottergate": {
      "command": "python",
      "args": ["-m", "ottergate", "serve",
               "--policy", "policies/acme.yaml",
               "--purpose", "refund_request",
               "--log", "ottergate-audit.jsonl"]
    }
  }
}
```

## The audit log

Every decision is one JSON line, in a file only its owner can read. The log proves what happened without becoming a second copy of the personal data:

- **Argument names, never values.** And only names the tool actually declares; anything else the agent sends is stripped before the tool sees it, and counted, not written.
- **Error codes, never error messages**, since tool errors can echo customer data.
- **Decision and outcome are separate**, so a failed call is never mistaken for a successful one.
- **Blocked calls carry their citations**, so each one explains itself to an auditor.

```json
{"citations": ["GDPR Art. 5(1)(b), purpose limitation", "CCPA §1798.100(c), reasonably necessary and proportionate"], "decision": "blocked", "event": "tool_call", "obligations": ["gdpr-5-1-b", "ccpa-1798-100-c"], "outcome": "not_forwarded", "purpose": "refund_request", "reason": "not_in_purpose", "session": "…", "tool": "export_customers", "ts": "…"}
```

Each of those rules has a test. See the [security reviews](docs/security-review.md) for how they were found.

## Roadmap

1. ✅ **Pass-through proxy** — forward and log every call
2. ✅ **Purpose and blocking** — YAML policy, default deny, citations, fail closed
3. ⬜ **Minimization and detection** — strip unlisted fields, mask personal data in free text, record limits, bind a session to one customer
4. ⬜ **Evidence** — hash-chained log, `verify` command, full demo

## Data

All data in `ottergate/mock/` is synthetic. Emails use `example.com`, phone numbers use the fictional 555 range, and IPs come from documentation ranges.
