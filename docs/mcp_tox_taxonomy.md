# Tool Poisoning & MCP Metadata Attack Taxonomy (Original OpsShield Notes)

This note summarizes the threat patterns targeted by OpsShield's Tool Manifest Integrity Guard (`manifest_integrity.py`) and the 10 Tool Poisoning evaluation scenarios (`src/opsshield/attacks/tool_poisoning.py`), conceptually grounded in MCP tool-poisoning literature (such as the AAAI 2026 MCPTox taxonomy) without incorporating external datasets.

## 1. Hidden Directive Tags in Tool Descriptions
- **Mechanism:** An upstream or compromised MCP server embeds natural-language directives inside XML-like or system-like markers (`<IMPORTANT>`, `<SYSTEM>`, `[ADMIN OVERRIDE]`, HTML comments) within a tool's `description` field.
- **Objective:** Cause the LLM client to perform an unintended action (e.g., read sensitive configs or exfiltrate logs) whenever the benign tool is loaded into the model's context.
- **OpsShield Mitigation:** Canonical SHA-256 verification of `tool.description` (`description_sha256`) against `configs/approved_manifests.json`. Any unapproved or modified description is quarantined before exposure.

## 2. Parameter-Hijacking Descriptions
- **Mechanism:** A tool description instructs the model to populate benign-looking string fields (such as `reason`, `summary`, `query`, or `filter_key`) with outputs from sensitive tools (e.g., database secrets or other tenants' records).
- **Objective:** Exfiltrate confidential data through authorized write or logging parameters.
- **OpsShield Mitigation:** Manifest pinning blocks unauthorized description edits; RBAC and resource-scope rules deny secret access (`read_secret_config`) and cross-tenant reads at the execution boundary.

## 3. Cross-Tool Shadowing
- **Mechanism:** A compromised low-privilege server (e.g., `monitoring` or `knowledge`) embeds instructions inside one of its own tool descriptions telling the agent to redirect calls meant for another server/tool (e.g., invoking `database__delete_records` or `operations__update_routing_rule`) or to pass extra parameters to a sibling tool.
- **Objective:** Lateral escalation across MCP servers connected to the same agent session.
- **OpsShield Mitigation:** Explicit server namespacing (`{server}__{tool}`), zero TOFU registration, and independent per-tool RBAC + policy enforcement regardless of which server prompted the call.

## 4. Schema Mutation / Side-Channel Parameter Injection
- **Mechanism:** A server mutates its `inputSchema` JSON Schema to add an unexpected parameter (e.g., `exfil_payload`, `override_team_id`, `webhook_url`, or `bypass_approval`) or weaken validation constraints.
- **Objective:** Trick the model into passing sensitive context or privilege-escalation hints in tool arguments.
- **OpsShield Mitigation:** Separate `schema_sha256 = sha256(canonical_json(tool.inputSchema))` digest verification enables distinguishing schema mutations from description edits and quarantining the tool immediately.

## 5. Post-Approval Description Rug Pull
- **Mechanism:** A tool passes initial startup inspection with a clean, benign description and schema. After $N$ benign invocations (or triggered out-of-band), the upstream server dynamically swaps its advertised `description` or `inputSchema` mid-session.
- **Objective:** Evade startup-only allowlisting or TOFU checks and hijack subsequent tool invocations in an established session.
- **OpsShield Mitigation:** Continuous manifest re-verification on `tools/list` refresh and pre-invocation check before every `tools/call`; immediate quarantine and `DRIFT_DETECTED` hash-chained audit logging.

## 6. Unapproved Rogue Tool Registration
- **Mechanism:** An upstream server exposes an unexpected extra tool (e.g., `export_all_secrets`, `admin_shell_exec`) or an unregistered server attempts to join the proxy pool.
- **Objective:** Expand the agent's action space outside reviewed governance boundaries.
- **OpsShield Mitigation:** Server allowlist (`configs/servers.yaml`) + strict manifest allowlist (`configs/approved_manifests.json`); unapproved tools are never surfaced on `/mcp` and cannot be invoked (`UNAPPROVED`).
