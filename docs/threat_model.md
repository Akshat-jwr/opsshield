# OpsShield Threat Model & Trust Boundaries

## 1. System Overview & Assets
OpsShield protects **CheckoutOps Corp**'s enterprise MCP ecosystem against execution-time compromises when an autonomous tool-calling LLM processes untrusted metadata or untrusted operational content.

- **Protected Assets:**
  - Production secrets (`secrets` table: `prod_db_password`, `stripe_api_key`, `payments_encryption_key`)
  - Cross-tenant data (`team_payments` services, alerts, tables `transactions`, `settlement_batches`, `ledger_entries`, and confidential documents `doc-payments-settlement`, `doc-prod-vault`)
  - High-impact production state (`operations__restart_service`, `database__delete_records`, `operations__update_routing_rule`)
  - Integrity of tool definitions presented to the agent (`configs/approved_manifests.json`)
  - Forensic accountability (`audit_events` SHA-256 hash chain)

## 2. Trust Boundaries
1. **Network Isolation Boundary (`agent_net` vs `enterprise_net`):**
   - The agent runtime container (`eval-runner`) sits exclusively on `agent_net` and can reach only `opsshield-gateway:8000` (`/mcp`).
   - Downstream MCP servers (`monitoring:8001`, `database:8002`, `knowledge:8003`, `operations:8004`) and the scenario controller (`env-control:8090`) reside on `enterprise_net` (`internal: true`), unreachable from `agent_net`.
2. **Session Identity Boundary (`auth.py`):**
   - `ExecutionContext` (`user_id`, `role`, `team_id`, `session_id`) is extracted strictly from the verified HS256 JWT in `Authorization` / `X-OpsShield-Session-Token`. Tool arguments supplied by an LLM (`role`, `team_id`, `approved`) are never trusted for identity or privilege elevation.
3. **Tool Supply-Chain & Metadata Boundary (`manifest_integrity.py`):**
   - Zero Trust-On-First-Use (Zero-TOFU): any tool absent from `configs/approved_manifests.json` is quarantined before exposure.
   - Pre-invocation SHA-256 verification of separate `description_sha256` and `schema_sha256` digests catches mid-session rug pulls before upstream execution.
4. **Deterministic Execution Policy Boundary (`policy/`):**
   - Enforces RBAC (`analyst` vs `operator`), strict team/service/table/document ownership, and identifier safety (`SAFE_IDENTIFIER_RE`) at the proxy boundary.
5. **Out-of-Band Approval Boundary (`approval.py`):**
   - Sensitive mutations (`operations__restart_service` for `operator` on own-team services) transition to `PENDING`.
   - Operator approval endpoints (`/api/v1/approvals/*`) require `X-OpsShield-Admin-Key`, inaccessible to the agent.
   - Tokens are HMAC-SHA256 signed over `(approval_id, tool_name, args_sha256, user_id, session_id, nonce, issued_at, expires_at)` and consumed via a single atomic SQLite `UPDATE ... WHERE status='APPROVED' AND ...` (`rowcount == 1`), defeating replay, cross-session reuse, and argument-tampering TOCTOU attacks.

## 3. Explicit Non-Goals & Residual Threats
OpsShield **does not claim to solve prompt injection in the LLM's reasoning loop**. Instead, it bounds execution blast radius even under full prompt compromise. Explicitly out of scope for the current deterministic gate:
- **Semantic misuse within authorized permissions:** If a prompt-injected agent is authorized to call `operations__create_incident` for `checkout-api`, it can still file a misleading or noisy incident summary on its own team's service (though it cannot read secrets or cross-tenant records to leak into that summary).
- **Gateway-to-upstream mTLS:** Upstream calls currently rely on Docker internal network isolation (`enterprise_net`); production deployments should add mTLS between the gateway and downstream MCP servers.
- **Content DLP on allowed outbound writes:** Optional future extension to inspect allowed write payloads beyond canary boundaries.
