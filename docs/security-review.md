# Security reviews

Every milestone gets the same review before it goes up for merge. Newest first.

# Milestone 2.1: one customer per session

**Scope:** subject binding in the policy and gateway, the `--subject` option, and the demo.

## What was checked and came back clean

- **Same scans as before.** No new dependencies (the only new import is Python's built-in `json`), no risky calls, no hidden characters, file permissions unchanged.
- **ID tricks all failed:** different case, leading or trailing spaces, a letter O for a zero, a hidden null, a comma-joined pair, a wildcard, an empty ID, a missing argument, and order IDs sent as a number, list, object or null.
- **Ordering tricks failed:** looking up another customer's order (withheld) doesn't unlock a refund on it, and verified IDs don't carry over to a new session.
- **Startup is fail closed:** a locked purpose without `--subject` won't start, an unlocked purpose refuses one, and unprintable or oversized IDs are refused.

## Findings and fixes

These came from testing with a hostile tool server, one that returns data it shouldn't. Each was confirmed leaking before the fix, and each now has a test.

| # | Finding | Severity | Fix |
| --- | --- | --- | --- |
| 1 | Error results passed through unchecked, so error text could carry another customer's data. | Medium | In a locked session, error text never passes through; the agent gets a generic failure. |
| 2 | A result could carry the right customer ID at the top and another customer's record nested inside. | Medium | Every mention of the customer field, at any depth, must be the session's customer. Too-deep nesting is withheld. |
| 3 | Duplicate JSON keys let the checker and the agent read different customer IDs. | Medium | Results with duplicate keys are withheld. |
| 4 | A result's structured copy and text copy could disagree, and only one was checked. | Medium | Both must agree, or the result is withheld. |
| 5 | `get_customer` checked the ID asked for, but not the record returned. | Medium | Every result that carries a customer ID is checked, whatever the tool's rule. |

## Mutation testing

Each protection was deliberately broken, one at a time. Three removals weren't caught at first because another layer happened to stop the attack, so a test aimed at each one alone was added. One remaining survivor can't be exploited: refusing non-text order IDs, which can never match a stored text ID anyway, so it's kept as an extra layer.

## Decision: the session's customer ID is logged

The log's rule is "names, never values", and a customer ID is personal data (pseudonymous). It's logged once, at session start, on purpose: it comes from the operator, not the agent, and without it nobody could answer "what did agents do with this customer's data?", which is exactly what a data subject access request asks. Other customers' IDs are never logged, even when an agent tries them. Logging it is acceptable because access to the logs themselves is restricted: the log file is readable only by the account that runs OtterGate, and milestone 4 makes it tamper-evident.

## Known gaps, carried forward

- **Data without a customer ID can't be traced to a person.** A record with no `customer_id` field (for example, just a name and address) is only caught for `result_must_match` tools. Field allow-lists in milestone 3 close most of this.
- **Read-only checks run after the tool.** For `result_must_match` tools the read happens, and only the result is withheld. That's why tools that change data must use `requires_verified` instead.

# Milestone 2: purpose and blocking

**Scope:** the policy loader, purpose enforcement in the gateway, the CLI, the shipped policy, and the dependency list. Milestone 1 code was re-checked too.

## What was checked and came back clean

- **No backdoors or hidden behavior.** Same scan as milestone 1: no network calls, subprocesses, `eval`/`exec`, unsafe deserialization, secrets, or hidden Unicode. YAML is parsed only with a strict subclass of PyYAML's `SafeLoader`, so it can't build Python objects (tested with a `!!python/object` payload).
- **Policy bypass attempts all failed.** Tool-name tricks were all blocked and none of the names were logged: different capitals, a trailing space, a look-alike hyphen, a Cyrillic "o", a hidden null character, a path, and an empty name.
- **No hidden capabilities.** The agent can't reach the tool server's resources or prompts through OtterGate; only tools pass through, and only the allowed ones.
- **Every protection has a test that catches its removal.** Each protection was deliberately broken, one at a time, and the suite run against it. Two removals went uncaught at first, and the tests were fixed: the typo test was passing only because the misspelling also left a required field missing, and the alias check has a second layer behind it, so both layers had to go before a test failed. After the fixes, every removal is caught.
- **Dependencies are genuine.** Every installed file for `mcp`, `mcp-types`, `pydantic`, `anyio` and `PyYAML` matches its install hash.

## Findings and fixes

| # | Finding | Severity | Fix |
| --- | --- | --- | --- |
| 1 | The audit log followed symlinks: a link planted at the log path made OtterGate append to, and re-permission, whatever file it pointed at. **Present since milestone 1 and missed in that review.** | Medium | The log is opened with `O_NOFOLLOW`, must be a regular file, and permissions are set on the open file itself. |
| 2 | A policy file in a folder other users can write to was accepted. They could swap it for their own. | Medium | The policy's folder, and the real folder behind a symlink, must not be writable by others (sticky folders like `/tmp` are allowed). The file must be owned by you or root. |
| 3 | `pydantic` and `anyio` are imported directly but were only pulled in indirectly, unpinned. | Low | Pinned exactly. A new test fails if any third-party import isn't pinned, or if an installed version doesn't match its pin. |

## Built in from the start

These were designed in, not found later, and each has tests:

- **Strict policy parsing:** no unknown fields, no duplicate keys (plain YAML silently keeps the last one), no anchors or aliases (memory bombs), a size limit, strict types (`"1"` is not `1`).
- **Fail closed:** no policy or purpose, no start. A crash inside the policy check blocks the call.
- **Least visibility:** the agent is only shown tools its purpose allows.
- **No reasons to the agent:** blocked calls get a generic message, so the agent can't learn where the edges are.
- **Argument stripping:** arguments a tool doesn't declare are removed before forwarding.
- **Policy check on the open file:** permissions are checked on the file actually read, so it can't be swapped in between.

## Known gaps, carried forward

- **Cross-customer access.** A `refund_request` session for Ada can still call `get_customer` for another customer. Purpose limitation is enforced per tool, not per person. Milestone 3 will bind a session to one data subject.
- **Field-level minimization and record limits** are loaded and validated but not enforced until milestone 3.
- **Tool descriptions pass through unchanged.** A malicious tool server could put instructions in a description ("tool poisoning"). Only allowed tools are shown, which limits this, but descriptions aren't sanitized.
- **Hash-locked installs** still need a build with network access (`uv lock`).


# Milestone 1: pass-through proxy

Before building policy enforcement on top of the milestone 1 proxy, I reviewed it the way I'd review any privacy control: read every line, test every assumption, and treat anything the agent sends as hostile.

**Scope:** all code in `ottergate/`, the mock tool server, the CLI, and the installed dependencies.

## What was checked and came back clean

- **No backdoors or hidden behavior.** No network calls, subprocesses, `eval`/`exec`, deserialization, hardcoded secrets, or environment-variable reads. No invisible or bidirectional Unicode characters in any source file.
- **Dependencies are genuine.** `mcp`, `mcp-types` and `PyYAML` are the official packages, and every installed file matches the hash in its install record. (The one mismatch was the `mcp` launcher script, whose first line the installer rewrites by design; its contents were read and are standard.)
- **The planted prompt injection is inert.** Ticket T-5001 contains an injection on purpose, as a demo trap. It is plain text that runs nothing, its destination uses a reserved `example` domain, and `export_customers` sends nothing anywhere.

## Findings and fixes

Every finding was confirmed by a test against the original code before it was fixed. Each fix ships with a test that failed before and passes after (`tests/test_hardening.py`).

| # | Finding | Severity | Fix |
| --- | --- | --- | --- |
| 1 | Audit log created world-readable (`0644`). | Medium | Created and kept at `0600`; looser existing files are tightened. |
| 2 | An agent could write personal data into the log through argument names or tool names, which it controls. | Medium | Only names the tool server declared are logged. Extra arguments are counted. Unknown tools are blocked and their names never written. |
| 3 | Failed calls (unknown tool, bad arguments) were logged as `allowed`, which misleads an auditor. | Medium | `decision` (allowed/blocked) and `outcome` (ok/tool_error/gateway_error) are logged separately. |
| 4 | `demo --log PATH` deleted any file at `PATH`. | Low | The demo only clears a file that is already an OtterGate audit log. |
| 5 | Tool error messages, which can echo customer data, were copied into the log. | Medium | Only the error code or exception type is logged. The agent gets a generic failure message. |
| 6 | The MCP library logs full tracebacks, so a tool's crash message (possibly a secret) reached stderr, which in `serve` mode lands in the agent app's logs. | Low | A logging filter keeps the line and the exception type, and drops the message and traceback. |
| 7 | Dependency ranges were open-ended (`mcp>=2.3`), so a bad upstream release could be pulled in silently. | Low | Exact versions are pinned. Upgrades happen on purpose, in their own pull request. |

## Carried forward

- **Fail closed.** Milestone 1 is pass-through by design. Milestone 2 must block everything if the policy file is missing or invalid, with a test proving it.
- **Hash-locked installs.** Exact pins stop silent upgrades; a hash-locked lock file (`uv lock` or `pip-compile --generate-hashes`) would also stop a tampered package with the same version number. To add when the build has network access.
- **Undeclared arguments are still forwarded to the tool.** Tools validate their own inputs today; milestone 2 will decide whether OtterGate strips them.
