# Security reviews

Every milestone gets the same review before it goes up for merge. Newest first.

# Test suite review (v1.2.0)

Every test was checked against one question: does it guard a specific edge case or vulnerability that no other test already covers? The suite went from 352 tests to 304, with no loss of coverage.

## How "no loss" was proven

A mutation run covering the whole codebase: 138 protections, each deliberately broken one at a time, with the full suite run against every break.

- **Before trimming:** 126 of 138 caught.
- **After trimming and the fixes below:** 130 of 138 caught. Every break the old suite caught is still caught.
- **One removal was reversed.** A policy test case looked like a duplicate of the "typo in a field name" case, but it was the only one checking that an unknown field *beside* valid ones is refused. (A typo also leaves the real field missing, so that case fails for another reason.) It's back.

## What was removed (48 tests)

- **Happy-path checks that only show the code runs:** tools pass through, allowed calls work, the order-status purpose sees fewer fields, the demo can replace its own log, a default-value check. One end-to-end refund test still proves the controls don't block legitimate work.
- **Duplicates of a stronger test:**
  - a second "blocked tool" test that took the same path as the first;
  - a refund-another-customer test covered by the stricter version that also tries a lookup first;
  - argument-type cases now caught by the schema check;
  - a deep-nesting case identical to one in the customer-lock tests;
  - three log-chain cases covered by tests that also check the error message;
  - small policy and parsing cases already checked elsewhere.
- **Tests of the demo tool server rather than OtterGate**, such as the mock's own refund cap.
- **Merges:** a few short checks were folded into neighbouring tests rather than kept on their own (key verification, forced prune of the whole log, the shipped policy's `changes_data`, default timeouts).

## Test gaps found and closed

| Protection | Gap | Fix |
| --- | --- | --- |
| A crash in the purpose check blocks the call | The test ran in a customer-locked session, where the customer check caught the call anyway | It now runs in an unlocked purpose, with nothing behind it |
| A crash in the after-call customer check withholds the result | The minimizer crashed on the same broken function and withheld it for the wrong reason | The function now fails only in the customer check |
| Error results never carry structured data | Never tested | The unlocked-session error test now sends structured details too |
| `review --resolve` without `--note` is refused | The test accepted any failure, including a crash | It now requires the clear message |

## Survivors that change nothing observable (8)

Each is a break that a second layer of the code still catches:

- **Policy size:** checked twice (file size, then bytes read).
- **YAML:** anchors and aliases are each refused separately, and a YAML alias always needs an anchor.
- **Whole-field cards:** the free-text scanner masks them anyway.
- **Unreadable result in a matching read:** withheld as unreadable either way.
- **Unbounded masking pattern:** the simple pattern tried can't backtrack catastrophically.
- **Luhn with full-width digits:** the test number happens to pass either way.
- **The demo's "is this our log" check on a symlink:** unlinking a symlink only removes the link.

# Edge-case review (v1.2.0)

A structured walk-through of edge cases with the project owner, in three rounds, ranked security first, then support workflows, then operations. Every decision is recorded in the design doc's Decisions table; this section covers what was built and how it was checked.

## What changed

| Edge case | Before | Now |
| --- | --- | --- |
| A tool hangs | OtterGate waited forever, freezing the agent | Every call has a time limit (`limits.tool_timeout_seconds`, default 30, 1 to 300). A slow lookup fails; the session carries on. |
| A refund times out or the tool server drops mid-refund | Logged as a plain gateway error; nobody would know money might have moved | Logged as `outcome_unknown` with `review_required`, counted against the refund limit, and the session ends. `ottergate review` lists these and exits 1 until someone signs each off with `--resolve`; the sign-off is a signed `review_resolved` entry naming the reviewer's OS account, with personal data in the note masked. |
| Which tools change data | Not declared | `changes_data` per purpose. In customer-locked purposes, each must use `requires_verified`, so a check-after-the-fact can't be the only guard on a refund. |
| The tool server crashes | Every later call failed one at a time, and the session stayed open | The session ends at the first lost connection, and later calls are refused without being forwarded. No reconnecting: it would reset what the session had verified. |
| A field legitimately holds a long number (tracking numbers) | Always masked | `keep_numbers`: named fields, with a 20-500 character reason, lift only the long-number rule. Checksum-valid cards, SSNs, emails and phones are still masked there. Exempt fields are listed in each session's first log entry. |
| A tool returns a list of the customer's records | Withheld by the one-record limit | `max_records_per_tool` (up to 100), only in customer-locked purposes and only on tools with `result_must_match`, so every record is still checked against the customer. |
| `prune` on a log with a wrong clock, or one that would remove most of the log, or an unreviewed refund | Pruned anyway | Refused unless `--force`; a forced prune records `forced` and which checks it overrode. |

Decided and documented, not built: "not found" and "blocked" stay identical (no record probing); one exact customer ID per session; guest orders are withheld until they get their own purpose; no refund total across sessions (the payment system's job); sessions keep the policy they started with; customer IDs stay in the log under GDPR Art. 17(3)(b) and (e), with crypto-shredding as the path at scale; log growth is handled by scheduled pruning; a new signing key means a new log file.

## Found during this review

| # | Finding | Severity | Fix |
| --- | --- | --- | --- |
| 1 | A card number sent as a JSON number (`4111111111111111`) instead of a string passed through unmasked: masking only looked at text. Present since masking was added in milestone 3. Reachable by any tool server that returns numbers as numbers. | Medium | Whole numbers (and whole-valued floats) are checked exactly like their text form, at any depth and in plain-text tool results too. Prices and other fractions, booleans and ordinary counts are untouched, and an allowed `phone` field keeps its number, just as with text. |
| 2 | While adding the sign-off command, the lock was briefly taken outside the error handler, so a lock-file error would have crashed instead of stopping the session. Caught before commit. | Low (never shipped) | The lock is inside the handler again; any failure to write the log still stops the session. |
| 3 | `review` prints fields from the log, so an edited unsigned log could carry terminal escape codes to the reviewer's screen. | Low | Printed fields are stripped of control characters and capped in length. |

Known trade-off, documented: inside a `keep_numbers` field, a 13 to 19 digit number that fails the card checksum (a mistyped card) is not masked. That's the point of the exemption, so it's limited to fields named in the policy with a reason. Also, a 10-12 digit tracking number looks like a phone number and stays masked.

## How it was checked

- **Tests:** 75 new test cases, almost all in `tests/test_edge_cases.py` (352 in all), including a real tool server process that dies mid-call, slow tools against a 1-second limit, and the command line end to end.
- **Mutation testing:** each of the 33 new protections was deliberately broken. 30 were caught on the first run. Of the three that survived, two were real test gaps, now closed (the slow-tool tests allowed enough time for the backstop to hide a missing client timeout, and nothing checked a phone number sent as a number), and the third is equivalent (treating `True` as a number changes nothing, since "True" has no digits).
- **Scans:** no risky calls (`eval`, `exec`, shell, `pickle`) and no secrets in the new code; all Python is still plain ASCII with no hidden characters; no new dependencies, so the lock file and CI are unchanged; mypy is clean.
- **Not measured this round:** line coverage. The coverage tool wasn't available in this environment; the mutation run is the stronger check for the new code.

# Code review checklist (v1.1.0)

The whole codebase (code, tests, policy, CI, docs and all git history) checked against a standard seven-point checklist. Several items describe web apps; OtterGate has no web server, database, HTML or login, so for those the question asked was "what's this project's version of that risk?"

| # | Category | Result |
| --- | --- | --- |
| 1 | Hardcoded secrets and credentials | **Clean.** No keys, tokens or passwords in code, config, CI or any of the 22 commits of history; no key, log or credential file ever committed. The only "secrets" are obviously fake test values (`b"k" * 32`, `hunter2` as leak bait). |
| 2 | Injection (SQL, command, etc.) | **Clean.** No SQL. `--tools-command` is split into an argument list and launched without a shell, so `;`, `&&`, `$(...)` and `|` stay literal (tested). YAML uses a strict safe loader; log lines are JSON-encoded, so a newline can't forge an entry. |
| 3 | Broken access control and IDOR | **Three found, fixed.** (A) The same order could be refunded repeatedly: 10 refunds of a $49.99 order went through. (C) A purpose with no customer lock loaded silently and could read every customer. Plus the demo tool server didn't cap total refunds per order. |
| 4 | Cross-site scripting | **Not applicable**: OtterGate renders no HTML or JavaScript. Tool results go to the agent as JSON text. The README now warns that an agent app rendering tool output as raw HTML must escape it. |
| 5 | Authentication and session weaknesses | **Three found, fixed.** (B) No rate limit: 500 calls in one session were allowed. (D) Sessions never expired. (E) Any local account could start a session for any purpose and customer. No passwords or reset flows exist; the HMAC key is compared in constant time. |
| 6 | Outdated or vulnerable dependencies | **Clean.** `mcp` 2.3.0 is the latest release; every locked package is past its known 2026 CVE fixes; all 37 are hash-pinned. |
| 7 | Misconfiguration and missing guardrails | **Three found, fixed.** (F) CI upgraded pip and built the package with downloads that weren't hash-checked. (G) Tool arguments weren't checked against the tool's schema before forwarding. (H) The build backend wasn't pinned. Debug is off; CORS and security headers don't apply (no HTTP). |

## Fixes

| Finding | Fix |
| --- | --- |
| A. Repeated refunds | `limits.max_calls_per_tool` per purpose (Acme: one refund per session); the demo tool server also refuses refunds beyond what's left on the order. |
| B. No rate limit | `limits.max_calls_per_session`, counting blocked attempts too. Defaults (200) apply even if a purpose sets none. |
| C. Unlocked purposes | A purpose without a `subject` must give an `unscoped_reason`; such sessions are flagged `unscoped` in the log. |
| D. Sessions never expire | `limits.max_session_minutes` (default 60). |
| E. Anyone could start a session | Optional `allowed_operators`, checked against the real OS account. |
| F. Unchecked CI downloads | CI installs only `requirements.lock` with `--require-hashes`; no pip upgrade, no package build. |
| G. No argument validation | Required fields, types (a boolean is not a number), `anyOf` and `enum` are checked against the tool's schema; failures are blocked as `invalid_arguments`. |
| H. Unpinned build backend | `setuptools==84.2.1`. |

Each fix has tests (`tests/test_checklist.py`, 27 tests), and each of the 10 new protections was deliberately broken and caught. The attack script that found A to C was re-run: one refund out of ten tries, lookups stop at the session limit, and an unlocked purpose loads only with a written reason. Every earlier attack still fails.

# Final review (v1.0.1)

After v1.0 merged, a fresh review of everything: code, tests, dependencies and git history. No critical or high findings. Five medium and low issues were found and fixed, and every protection the tests had never exercised now has a test.

## What was checked

- **Code:** risky-call and hidden-character scans (clean; all Python is plain ASCII), a full type check with mypy (13 warnings, none a real bug, all fixed: now clean), and a search for unused code (none).
- **Git history:** no keys, logs, secrets or real personal data were ever committed.
- **Dependencies:** `requirements.lock` holds 37 packages, every one hash-locked; the direct pins match; CI on `main` passes with `--require-hashes`. The two unfamiliar names check out: `httpx2-jsfetch` is httpx2's WebAssembly add-on and only installs there, and `pywin32` only installs on Windows. No known vulnerabilities in the locked versions: the 2026 MCP SDK advisories (OAuth credential leak, schema-reference DoS, redirect disclosure) are all fixed before 2.3.0, the newest release, and mostly affect HTTP transports, not stdio. Starlette, python-multipart and PyJWT are locked past their 2026 fixes.
- **Tests:** stable over repeated runs, no flaky tests; coverage measured at 89% before this review and 90% after, with the core files at 92 to 99%.

## Findings and fixes

| # | Finding | Severity | Fix |
| --- | --- | --- | --- |
| 1 | A named pipe (FIFO) planted at the log, policy or key path made OtterGate hang when opening it. Availability only, and only where others can create files (sticky folders like `/tmp`). | Medium | Files are opened non-blocking, the type is checked, and only then is the file used. Pipes are refused instantly. |
| 2 | The operator name in the log came from environment variables (`LOGNAME`, `USER`), so it could be set to anyone. | Low to medium | The operator is the OS account behind the process's user ID. |
| 3 | The log's lock file (and log) weren't owner-checked, so in a shared sticky folder another user could pre-create and hold the lock, and OtterGate would wait forever. | Low | The log and its lock file must belong to you (or root). |
| 4 | `prune` crashed with a raw error on a malformed timestamp (reachable only on an unsigned log someone rebuilt). | Low | `verify` checks every timestamp is a real date, so `prune` refuses the log cleanly. The CLI now reports any unsafe or unreadable file in one line, never a traceback. |
| 5 | `serve` ran with an unsigned log by default. | Low (design) | `serve` requires `--log-key`, unless `--unsigned-log` is passed to accept the risk explicitly. |

## Test gaps closed

New tests now cover protections that already existed but were never exercised: a crash inside the customer check, the tool server's connection dropping mid-call, results nested too deep to mask, tools with overly deep schemas, three policy rules for customer checks, a log with a huge last line, entries with mistyped or missing fields, files owned by another user (log, lock, key, policy; runs as root, skips otherwise), and the card checksum against real Visa, Mastercard, Amex, Discover, Diners and JCB test numbers.

Two test outliers were fixed: the scanner slow-down test's limit went from 2 to 10 seconds (real catastrophic backtracking takes minutes, so it still catches it, without flaking on slow CI), and a test that accepted either of two errors now requires the specific one.

## Mutation testing

Every new protection was deliberately broken, and a test caught each one. The two pipe protections were first caught only by the test hanging, so those tests now fail after 5 seconds instead. Key protections from every earlier milestone were broken again and are still caught; one that was only backed by a second layer last time (text tools refusing non-text content) is now caught directly.

## Known limits

Unchanged from milestone 4, plus: on Windows the file permission, ownership and folder checks don't apply, and appends from several processes aren't locked against each other. The README says so.

# Milestone 4: evidence, plus a whole-project review

**Scope:** the hash-chained log, signing keys, `verify`, anchors, retention pruning, the new commands, `--tools-command`, and the CI workflow. Every earlier milestone was re-reviewed too: all earlier attack scripts re-run, key protections re-broken, and every claim in the docs checked against the code.

## What was checked and came back clean

- **Scans across the whole repo.** No risky calls, no new third-party dependencies (new imports are all standard library), versions in sync (1.0.0), file permissions unchanged.
- **Log tampering attempts all caught:** an edited line (named exactly), removed, reordered, duplicated or inserted lines, a removed first line, blank and garbage lines, duplicate keys inside a line, a forged chain rebuilt without the key, an edited last entry (with a key), a log cut short or fully rewritten (with an anchor), and old entries removed without a matching prune record.
- **Concurrency:** four processes appending 160 entries at once produce one unbroken chain.
- **Keys:** a key readable by others, too short, behind a symlink or owned by someone else is refused; `keygen` never overwrites; MACs are compared in constant time.
- **Failure handling:** a log with a corrupt or forged last entry won't be continued, and if a write fails mid-session every later call is refused instead of run unlogged.
- **`--tools-command`:** the launched tool server gets only the MCP library's minimal, safe set of environment variables, not the operator's secrets.
- **CI:** read-only token, actions pinned to full commit SHAs, `pull_request` (never `pull_request_target`), and no credentials left on disk. A test enforces all three.
- **Regression:** every attack script from milestones 1 to 3 was re-run, and the most important protections from each milestone were deliberately broken again. All still caught.

## Findings and fixes

| # | Finding | Severity | Fix |
| --- | --- | --- | --- |
| 1 | The audit log was accepted in a folder other users can write to, so they could swap the file (the policy file got this check in milestone 2; the log didn't). | Medium | The log's folder must not be writable by others, unless it's sticky like `/tmp`. |
| 2 | `verify` could read a whole line into memory before checking its size. | Low | Lines are read with a hard size cap. |
| 3 | `prune` verified the file, then read it again to rewrite it. | Low | It reads once, verifies those exact bytes, and rewrites them, all under the lock. |
| 4 | **Correction to the milestone 3 review:** it said there were no hidden characters, but its own tests added later contained literal zero-width spaces and a right-to-left override, plus look-alike letters (a Cyrillic "о", a Unicode hyphen). They were test data, but invisible characters in source are exactly the "trojan source" trick a reviewer can't see. The cause: the editing tool turned written escapes into the real characters. | Medium | All replaced with visible escape codes, written in a way the tool can't convert. Two new tests fail if any hidden character appears in the repo, or if any Python file isn't plain ASCII. |
| 5 | The demo's tamper check named the line *after* the edited one. | Low | `verify` now names the edited line itself. |

## Mutation testing

All 20 milestone 4 protections were deliberately broken, one at a time. Three weren't caught at first: the sequence-number check and the line-size cap (both backed by another layer, so the tests couldn't tell them apart) and the first-entry check (a real gap: a one-entry log with an edited link wasn't caught). Targeted tests were added; all are caught now.

## Earlier carry-forwards, closed

| From | Item | Status |
| --- | --- | --- |
| Milestone 1 | Library tracebacks in `serve` | Done in milestone 1. |
| Milestone 1 | Hash-locked installs | CI installs with `--require-hashes` as soon as `requirements.lock` exists. Generating it needs PyPI access, which this build environment didn't have; the README has the one command to run. |
| Milestone 2 | Fail closed | Done, and extended: an unwritable log now stops the session too. |
| Milestone 2 | Cross-customer access | Done in milestone 2.1. |
| Milestone 2 | Field minimization and record limits | Done in milestone 3. |
| Milestone 2 | Tool descriptions | Cleaned of control characters and capped in milestone 3; the wording itself still passes through (see below). |
| Design doc | 90-day retention | Done: `audit.retention_days` in the policy, `ottergate prune`. |
| Design doc | "Drop-in proxy" | Done: `serve --tools-command` fronts any MCP tool server over stdio. |

## Known limits, stated plainly

- **Without a key or an anchor**, someone who can write the log file can rebuild the whole chain, or quietly cut entries off the end. Use `--log-key`, and record head hashes somewhere else.
- **A tool may already have run** when a log write fails; the session then stops, but that one call's outcome isn't logged. Disk-full is the realistic cause.
- **Retention pruning** is a command to schedule, not automatic.
- The limits from milestone 3 still stand: pattern-based detection, tool description wording, and unmasked arguments.

# Milestone 3: minimization and detection

**Scope:** field allow-lists, free-text masking, record limits, result rebuilding, tool-listing cleanup, and the policy changes behind them. Reviewed as an attacker: a malicious ticket author, a confused or manipulated agent, and a buggy or compromised tool server.

## What was checked and came back clean

- **Same scans as before.** No new dependencies (new imports are the standard library's `re` and `unicodedata`), no risky calls, no hidden characters, versions in sync (0.3.0), file permissions unchanged.
- **No slow-down attacks on the scanner.** Every pattern uses bounded repetition. Crafted inputs up to 200,000 characters (long digit runs, separator floods, `@` floods) each finish in well under two seconds, with a test that fails if they don't.
- **Size and depth bombs are refused, not processed:** results over 1 MB, nesting deeper than 64 levels, arguments over 64 KB, and tool schemas over 64 KB or 32 levels.
- **End to end over stdio:** a real MCP client sees 3 customer fields, and the injected email in the ticket arrives masked.

## Findings and fixes

Each was confirmed with a probe before the fix and has a test now.

| # | Finding | Severity | Fix |
| --- | --- | --- | --- |
| 1 | Zero-width characters inside a card number or email hid it from the scanner. | High | Invisible and control characters are stripped from all text before scanning, and from what the agent sees. |
| 2 | Card numbers written with slashes (`4111/1111/...`) weren't detected. | Medium | Slashes are separators; slash-written dates are still left alone. |
| 3 | An allowed field holding an object or list (like `items`) passed everything inside it, so a name and address could ride along. | High | Default deny at every depth: nested fields must be listed with dots (`items.sku`); anything else is dropped. |
| 4 | Non-standard JSON (`NaN`, `Infinity`) passed through, and a huge integer was withheld under the wrong reason. | Low | Both are withheld as `unreadable_result`. |
| 5 | Tool input schemas passed through with remote references (`$ref`, `$schema`) a client might fetch, and with terminal control characters. | Medium | Schemas are copied without `$`-keywords, with clean, capped strings; oversized schemas hide the tool. |
| 6 | Tool annotations passed through, so a tool server could mark a destructive tool "read-only" and a client might skip asking the user. | Medium | Tool listings are rebuilt with name, title, description and the cleaned schema only. |
| 7 | Result metadata (`_meta`), content annotations and extra content blocks could carry data past the minimizer. | Medium | Every result is rebuilt from scratch; nothing from the original passes unless it was checked. |
| 8 | No limit on argument size. | Low | Arguments over 64 KB are blocked before the tool. |
| 9 | Argument names declared by the tool server were logged as-is, so a hostile server could put data in a name. | Low | Only ordinary-looking names are logged; the rest are counted. |

## Mutation testing

24 protections were deliberately broken, one at a time. Four weren't caught at first:

- **Masking inside nested fields** and **a crash while shaping a result:** real gaps in the tests. Targeted tests were added, and both are caught now.
- **Masking whole-field card numbers and SSNs:** an extra layer; the general masking step catches them anyway.
- **Refusing non-text content in text tools:** with the check removed, the crash safeguard still withholds the result. Kept as a second layer.

## Known limits, stated plainly

- **Pattern-based detection.** Spelled-out data ("ada at example dot com"), names and street addresses in free text aren't detected. The field allow-list is the main control; masking is the backstop. A classifier was ruled out in the design doc for being hard to explain to an auditor.
- **Tool descriptions can still contain instructions** ("tool poisoning"). They're cleaned of control characters and capped, and only allowed tools are shown, but the words themselves pass through. Reviewing tool descriptions should be part of approving a purpose.
- **Arguments aren't masked.** Personal data the agent sends *to* a tool (say, in a refund reason) reaches that tool. Masking arguments would break legitimate lookups.
- **Record counting needs a marker field.** Records without the marker (here, `customer_id`) aren't counted, but nested objects only keep sub-fields the policy lists, which limits what an uncounted record could carry.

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
