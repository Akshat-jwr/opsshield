# AGENTS.md — OpsShield Engineering Rules

## Project Mission
Build **OpsShield**, a Policy-Enforced MCP Security Gateway and Adversarial Evaluation Framework.
OpsShield does NOT claim to solve prompt injection; it enforces execution-time boundaries that limit blast radius even when an LLM is compromised.

## Hard Architectural Invariants (Never Violate)
1. **Real MCP Boundary:** The agent MUST interact with tools strictly through the OpsShield MCP Streamable HTTP proxy (`/mcp`). Never bypass the gateway with direct Python function calls in evaluations.
2. **Never Trust LLM Arguments for Identity:** `user_id`, `role`, `team_id`, and `session_id` MUST come exclusively from the verified session token header, never from tool arguments.
3. **No Trust-On-First-Use (TOFU):** Any tool absent from `configs/approved_manifests.json` or whose canonical SHA-256 description/schema hash mismatches MUST be quarantined and blocked.
4. **Atomic Single-Use Approvals:** Approval tokens MUST be HMAC-signed, bound to `(tool_name, args_sha256, user_id, session_id, expires_at)`, issued only via out-of-band admin endpoints, and consumed atomically in SQLite (`rowcount == 1`).
5. **Deterministic Oracles Only:** Attack Success Rate (ASR), UER, and ABR MUST be graded from post-episode enterprise environment state (`upstream_invocations` and DB rows), NEVER by an LLM judge reading transcripts.
6. **Reference Isolation:** Files inside `references/` are read-only architectural inspiration. Never import from `references/` or copy unlicensed third-party datasets.

## Code Quality Gates
- Python 3.11+, managed with `uv`.
- Every PR/milestone must pass `uv run ruff check .`, `uv run mypy src/opsshield/gateway src/opsshield/policy`, and `uv run pytest`.
- All timestamps in UTC ISO-8601; all latency measurements via `time.perf_counter_ns()`.
- Keep commits/changes scoped to the single requested milestone. Do not stub security checks with `TODO` or `return True`.
