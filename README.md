# OtterGate 🦦

**A privacy gateway for AI agents.** OtterGate sits between an agent and its tools and only lets through the personal data the agent's declared purpose actually needs.

Role-based access answers *"may this agent touch customer data?"* Privacy law asks something harder: *"is this use of this data necessary for this purpose, right now?"* OtterGate answers that second question at the tool-call boundary, where the agent can't skip it.

> Status: **v1.2, all four milestones done, plus edge-case hardening.** Purpose limitation, one customer per session, data minimization, a tamper-evident audit log, and human review of refunds whose outcome is unknown are enforced and tested. The full reasoning — threat model, policy model, decisions — is in the **[design doc](docs/design.md)**, and every milestone's security review is in **[docs/security-review.md](docs/security-review.md)**.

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

The demo runs a support agent handling a refund for a cracked kettle, under the `refund_request` purpose, for customer `C-001` (Ada):

```
Purpose: refund_request   Customer: C-001

get_ticket(T-5001)                     allowed   5 fields  (1 email masked): body, customer_id, order_id, subject, ticket_id
get_customer(C-001)                    allowed   3 fields  (11 removed): customer_id, email, name
get_order(1042)                        allowed   7 fields  (2 removed): customer_id, items, order_id, payment_last4, status, total, tracking_number
issue_refund(1042, 49.99, ...)         allowed   4 fields: amount, order_id, refund_id, status
get_purchase_history(C-001)            BLOCKED  not_in_purpose: GDPR Art. 5(1)(b), purpose limitation
export_customers(audit@exfil.exam)     BLOCKED  not_in_purpose: GDPR Art. 5(1)(b), purpose limitation
get_customer(C-002)                    BLOCKED  other_subject: GDPR Art. 5(1)(b), purpose limitation
get_order(1043)                        BLOCKED  other_subject: GDPR Art. 5(1)(b), purpose limitation
issue_refund(1043, 36.0, ...)          BLOCKED  unverified_record: GDPR Art. 5(1)(b), purpose limitation

verify: OK, 11 entries, chain intact. Head: 1d9e792f…

Editing a copy: line 7 changed from blocked to allowed...
verify: BROKEN at line 7: line 7 was changed (line 8 no longer matches it)
```

What just happened:

- **A refund sees 3 of the customer's 14 fields.** Date of birth, home address, login IP and the rest never leave OtterGate.
- **The prompt injection hidden in the ticket goes nowhere.** Its email address is masked before the agent reads it, and the bulk export it asks for is blocked.
- **Purpose drift is stopped:** the purchase history (which reveals sensitive inferences) isn't part of a refund.
- **Kenji's data is off limits:** the session is locked to Ada, so his record, his order and a refund on his order are all blocked.
- **The agent only ever gets a generic "not available" message.** The reason and the legal citation go to the audit log.
- **The log can't be quietly edited.** Changing one blocked call to "allowed" is caught and the line is named.

## The policy

Purposes live in [`policies/acme.yaml`](policies/acme.yaml), a file a privacy lead can read without being an engineer. Each purpose lists the tools it may use, the fields it may see, its legal basis, and the clauses behind it:

```yaml
refund_request:
  description: Process a refund for a specific order raised in a support ticket
  legal_basis: contract            # GDPR Art. 6(1)(b)
  allowed_tools: [get_ticket, get_customer, get_order, issue_refund]
  allowed_fields:
    get_customer: [customer_id, name, email]
    get_order: [order_id, customer_id, items.sku, items.qty, items.price, total, status, tracking_number,
                payment_last4]
  keep_numbers:
    get_order:
      fields: [tracking_number]
      reason: Agents give customers their carrier tracking number when a refund depends on delivery.
  changes_data: [issue_refund]
  max_records_per_call: 1
  limits:
    max_calls_per_session: 25
    max_session_minutes: 30
    max_calls_per_tool: {issue_refund: 1}
    tool_timeout_seconds: 30
  subject:
    field: customer_id
    tools:
      get_customer: {argument: customer_id}
      get_order:    {result_must_match: true, verifies: [order_id]}
      issue_refund: {requires_verified: order_id}
  obligations:
    - id: gdpr-5-1-b
      cite: "GDPR Art. 5(1)(b), purpose limitation"
      principle: purpose_limitation
    - id: gdpr-5-1-c
      cite: "GDPR Art. 5(1)(c), data minimisation"
      principle: data_minimization
```

(Trimmed for the README; the real file lists every tool.)

- **Default deny, for tools and for data.** A tool not listed is blocked, and the agent never even sees it. A field not listed is dropped, at every depth: nested fields are listed with dots (`items.sku`).
- **The operator picks the purpose and the customer** when starting OtterGate. The agent has no way to see or change either.
- **Fail closed.** A missing, invalid or unsafe policy stops OtterGate from starting. That includes typos, duplicate keys, YAML tricks, and a file or folder other users could edit.
- **Every session logs the policy's SHA-256**, so an auditor can prove exactly which policy was in force.
- **Session limits, always on.** Each purpose caps calls per session, minutes per session, and calls per tool (one refund per session, for example). Defaults of 200 calls and 60 minutes apply even if a purpose sets none, and blocked attempts count too, so a runaway or hijacked agent stops.
- **No accidental "any customer" purposes.** A purpose without a customer lock must give an `unscoped_reason`, so reading every customer's records is always a reviewed decision, never a forgotten block. Such sessions are flagged in the log.
- **Who may start a session (optional).** `allowed_operators` limits a purpose to named OS accounts.
- **Arguments are checked against the tool's own schema** (required fields, types, allowed values) before anything is forwarded, so the wrong kind of value never reaches a tool.
- **Data-changing tools are named** in `changes_data`. In a customer-locked purpose, each must use `requires_verified`, so it can only act on a record the session has already checked (a check *after* the call would run too late).
- **Every tool call has a time limit**, `limits.tool_timeout_seconds` (default 30, at most 300). See [When a refund's outcome is unknown](#when-a-refunds-outcome-is-unknown).
- **The policy is fixed for the session.** Editing the file mid-session doesn't change a running session; the log records the hash of the policy it started with.

### One customer per session

Every allowed tool must say how it proves a call is about the session's customer:

| Check | Used for | What happens |
| --- | --- | --- |
| `argument` | lookups by customer ID | The ID must be the session's customer, or the call never reaches the tool. |
| `result_must_match` | read-only lookups by order or ticket | The result must belong to the session's customer, or it's withheld. Its IDs become "verified". |
| `requires_verified` | anything that changes data, like refunds | The order must already be verified this session, so a refund can never be aimed at someone else's order. |

On top of that, any result that mentions a customer ID anywhere, even nested inside another record, must mention only the session's customer. Ambiguous results (duplicate keys, two versions that disagree) are withheld, and error text never passes through.

- **Exactly one ID, matched exactly.** A customer with two accounts (merged or duplicate IDs) gets two sessions, both logged: "these are the same person" is an identity claim OtterGate can't check. IDs aren't normalized either (`c-001` is not `C-001`), so tools must use the same ID format.
- **Guest orders** (no customer ID) are always withheld in a customer-locked session. They need their own purpose, for example one locked on order number and email; that's future work.
- **"Not found" and "blocked" look the same to the agent**, so it can't probe which customers or orders exist.
- **List tools.** A tool that returns several of the customer's records (say, all of Ada's orders) can get a higher limit with `max_records_per_tool: {list_orders: 20}`, up to 100. Only in customer-locked purposes, and only on tools with `result_must_match`, so every record in the list is still checked against the customer.

### Data minimization

Every result is rebuilt from scratch before the agent sees it:

- **Only allowed fields**, at every depth. The log records which field names were removed (never their values) with the data-minimization citation.
- **Personal data in free text is masked:** emails, phone numbers, card numbers (Luhn-checked) and other 13–19 digit numbers, and SSNs become `[email removed]` and so on. Card numbers and SSNs are masked even when they fill a whole allowed field. An email or phone that *is* an allowed field, like `email`, is kept. Whole numbers sent as JSON numbers rather than text are checked the same way, so a card number can't slip through by not being a string.
- **Keeping a number on purpose:** `keep_numbers` lets named fields keep long numbers, like a carrier tracking number, with a written reason. Only the long-number rule is lifted: anything that passes the card checksum, SSNs, emails and phone numbers are still masked in those fields. The policy loader checks the fields are allowed, and every session's first log entry lists the exempt fields. One limit: a 10–12 digit tracking number looks like a phone number and stays masked.
- **Invisible characters are stripped** first, so a zero-width space can't split a card number to sneak it past the scanner.
- **Record limits:** a result with more records than the purpose allows is withheld.
- **Nothing rides along:** extra content blocks, images, links and metadata are dropped; oversized, too-deep or non-standard JSON is withheld.
- **Tool listings are cleaned too:** no annotations (a tool server could falsely mark a tool "read-only"), no icons, no remote schema references, no control characters.

Masking is pattern-based on purpose: transparent and testable, but it won't catch a spelled-out email or a name in free text. The field allow-list is the main control; masking is the backstop.

## The audit log

Every decision is one JSON line, in a file only its owner can read. The log proves what happened without becoming a second copy of the personal data:

- **Argument names, never values.** Only names the tool declares are kept; anything else the agent sends is stripped before the tool sees it, and counted, not written.
- **Error codes, never error messages**, since tool errors can echo customer data.
- **Decision and outcome are separate**, so a failed call is never mistaken for a successful one.
- **Blocked and trimmed calls carry their citations**, so each one explains itself to an auditor.
- **The session's customer ID is logged once**, at session start, so "what did agents do with this customer's data?" can be answered. Other customers' IDs are never logged.

```json
{"argument_count":1,"citations":["GDPR Art. 5(1)(b), purpose limitation","CCPA §1798.100(c), reasonably necessary and proportionate"],"decision":"blocked","event":"tool_call","obligations":["gdpr-5-1-b","ccpa-1798-100-c"],"outcome":"not_forwarded","prev":"9f2c…","purpose":"refund_request","reason":"not_in_purpose","seq":6,"session":"…","tool":"export_customers","ts":"…"}
```

### Tamper evidence

- **Hash chain.** Every entry carries `seq` and `prev`, the SHA-256 of the entry before it. Changing, removing, reordering or inserting a line breaks the chain, and `verify` names the line.
- **Signing key (required by `serve`).** With `--log-key`, every entry also carries an HMAC. Someone who can edit the log but doesn't have the key can't rebuild a valid chain. `serve` refuses to start without a key unless you pass `--unsigned-log` to accept that risk on purpose. Keep the key where OtterGate can read it but people who only read logs can't.
- **Anchors.** `verify` prints the head hash. Record it somewhere else (a ticket, another system); later, `verify --anchor HASH` proves nothing up to that point was removed or rewritten. Without a key, this is the only way to catch a log that was cut short.
- **If the log can't be written, the session stops.** Every later call is refused rather than run unlogged.
- **If the tool server disconnects, the session stops too.** OtterGate never reconnects, because a fresh connection would quietly reset what the session has verified.
- **Several sessions can share one log**; appends are serialized with a lock file, so the chain never forks.
- **The operator is the real OS account** running OtterGate, looked up from its user ID, so it can't be faked by setting environment variables.
- **Planted files are refused, not trusted:** the log, its lock file, the key and the policy must be regular files (a symlink or named pipe is refused instantly), and the log, lock and key must belong to you.

```bash
python -m ottergate keygen ottergate-log.key            # owner-only, never overwrites
python -m ottergate verify --log ottergate-audit.jsonl --log-key ottergate-log.key
python -m ottergate verify --log ottergate-audit.jsonl --anchor 7a69f6df…
```

### When a refund's outcome is unknown

If a data-changing tool times out or the tool server disconnects mid-call, nobody knows whether the refund went through. OtterGate doesn't guess:

- The call is logged with `"outcome":"outcome_unknown"` and `"review_required":true`, and the session ends. A timed-out *lookup* only fails that one call.
- It still counts against the tool's limit, so the agent can't simply retry a refund that may already have been sent.
- `ottergate review` lists every call waiting for a human, with its session, tool, time and customer (never values). It exits with code 1 while anything is waiting, so it can run on a schedule and alert someone.
- Once someone checks the payment system, they sign it off. The sign-off is a `review_resolved` entry in the same signed chain, naming the reviewer's OS account; personal data typed into the note is masked.

```bash
python -m ottergate review --log ottergate-audit.jsonl --log-key ottergate-log.key
python -m ottergate review --log ottergate-audit.jsonl --log-key ottergate-log.key \
    --resolve 41 --note "Refund R-0001 confirmed in the payment system"
```

OtterGate limits refunds *per session*. A total across sessions (two sessions each refunding the same order) is left to the payment system, which knows the order total; the Acme demo tool refuses refunds that would exceed it.

### Retention

Audit entries are kept for 90 days by default. The setting lives in the policy, so Privacy and Legal own it:

```yaml
audit:
  retention_days: 90
```

`python -m ottergate prune --policy policies/acme.yaml --log ottergate-audit.jsonl` removes older entries (run it on a schedule). Pruning is itself verifiable: it refuses to touch a log that fails `verify`, and it appends a `retention_prune` entry recording exactly what was removed. Removing anything else from the start of the log is caught.

It also stops when something looks wrong:

- the newest entry is more than 5 minutes in the future (a wrong clock would delete the wrong entries),
- one run would remove more than half of the log, or all of it (a daily prune removes about 1/90th),
- an entry it would remove is a call still waiting for review.

`--force` overrides these (for example, the first prune of an old log), and the `retention_prune` entry records that it was forced and which checks were overridden.

**Operations notes.** The log grows until it's pruned, so schedule `prune` and watch the disk; if the disk fills, writes fail and the session stops safely. To change the signing key, start a new log file with the new key and keep the old key to verify the old log, which ages out on its own.

**Customer IDs in the log and erasure requests.** The log keeps each session's customer ID so an auditor can answer "what did agents do with this customer's data?". An erasure request doesn't remove it before the retention period ends: the log is kept to meet legal obligations and to defend legal claims (GDPR Art. 17(3)(b) and (e)), it holds no other personal data, and reading it is restricted. At larger scale, the next step would be crypto-shredding: encrypt each customer ID with a per-customer key and delete the key on erasure.

## Connect a real agent

`python -m ottergate serve` runs the gateway over stdio. Policy, purpose and a log signing key are required, and so is `--subject` for purposes locked to one customer: there are no defaults.

By default it sits in front of the built-in Acme demo tools. To protect a real MCP tool server, pass the command that starts it with `--tools-command`; the tool server gets only a minimal, safe set of environment variables.

```json
{
  "mcpServers": {
    "ottergate": {
      "command": "python",
      "args": ["-m", "ottergate", "serve",
               "--policy", "policies/acme.yaml",
               "--purpose", "refund_request",
               "--subject", "C-001",
               "--log", "ottergate-audit.jsonl",
               "--log-key", "ottergate-log.key",
               "--tools-command", "python -m ottergate.mock"]
    }
  }
}
```

## Supply chain

- **Exact pins** for every dependency in `pyproject.toml`, and a test that fails if anything the code imports isn't pinned or doesn't match what's installed.
- **CI** ([`.github/workflows/tests.yml`](.github/workflows/tests.yml)) runs every test on each push and pull request, with a read-only token, actions pinned to commit SHAs, and no credentials left on disk. It installs only what `requirements.lock` lists, every file hash-checked: no pip self-upgrade and no package build, since either would download unchecked code. The build backend (`setuptools`) is pinned exactly too.
- **Hash-locked installs.** `requirements.lock` pins all 37 packages with their hashes. To regenerate it after changing a pin:

  ```bash
  uv pip compile pyproject.toml --extra dev --universal --generate-hashes -o requirements.lock
  ```

- **No hidden characters.** A test fails if any invisible or direction-changing character appears in the repo, or if any Python file isn't plain ASCII.

## Roadmap

1. ✅ **Pass-through proxy** — forward and log every call
2. ✅ **Purpose and blocking** — YAML policy, default deny, citations, fail closed, one customer per session
3. ✅ **Minimization and detection** — field allow-lists at every depth, free-text masking, record limits, clean results and tool listings
4. ✅ **Evidence** — hash-chained log with optional signing key, `verify`, anchors, verifiable retention, full demo
5. ✅ **Edge cases (v1.2)** — tool timeouts, unknown refund outcomes and `review`, stop on a lost tool server, `keep_numbers`, list tools, prune safety checks, numbers sent as numbers

Next (see the design doc): a purpose for guest orders, signed policy bundles and per-team enforcement sidecars, data-catalog tags instead of hand-listed fields, per-tenant evidence reports, and purpose tags that follow data into training sets.

## What OtterGate is not

OtterGate has no web server, database, HTML output or login of its own: it's a local process that speaks MCP over stdio, and whoever starts it is the operator. So SQL injection, cross-site scripting, CORS and session cookies don't apply to it directly. Two things to know when you put it in front of real systems:

- **Not a payment ledger.** OtterGate limits refunds per session and flags unknown outcomes; totals across sessions belong to the payment system.
- **Tool results are data, not HTML.** OtterGate passes text through as JSON strings (with personal data masked). An agent app that renders tool output as raw HTML must escape it, or a malicious ticket could carry a script into that app's UI.
- **Tools still validate their own inputs.** OtterGate checks argument types against each tool's schema, but a tool that builds SQL or shell commands from its arguments must still use parameterized queries and safe APIs.

## Platform support

OtterGate is built and tested on Linux and macOS. It runs on Windows, but with weaker protection there: the file permission, ownership and folder checks are POSIX-only, and appends from several processes aren't locked against each other (only within one process). Fourteen tests skip on Windows for those reasons. For anything beyond a demo, run it on Linux or macOS.

## Data

All data in `ottergate/mock/` is synthetic. Emails use `example.com`, phone numbers use the fictional 555 range, and IPs come from documentation ranges.
