# Security review: milestone 1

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
