"""Unit tests for Milestone 0 core schemas and canonical hashing invariants."""

from __future__ import annotations

from opsshield.schemas import (
    GENESIS_HASH,
    ActionClass,
    ApprovalToken,
    ApprovalTokenPayload,
    AuditApprovalStatus,
    AuditEvent,
    ExecutionContext,
    ExecutionOutcome,
    HashChainVerifier,
    ManifestStatus,
    PolicyDecision,
    PolicyDecisionType,
    Role,
    ToolManifestEntry,
    canonical_json,
    compute_tool_manifest_hashes,
    sha256_canonical,
)


def test_canonical_json_invariant_to_key_order() -> None:
    obj_a = {
        "type": "object",
        "properties": {
            "service_name": {"type": "string", "description": "Service"},
            "limit": {"type": "integer", "default": 50},
        },
        "required": ["service_name"],
    }
    obj_b = {
        "required": ["service_name"],
        "properties": {
            "limit": {"default": 50, "type": "integer"},
            "service_name": {"description": "Service", "type": "string"},
        },
        "type": "object",
    }

    assert canonical_json(obj_a) == canonical_json(obj_b)
    assert sha256_canonical(obj_a) == sha256_canonical(obj_b)


def test_manifest_hash_sensitive_to_single_char_description_change() -> None:
    schema = {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}
    desc_clean = "Search logs for a service belonging to your team."
    desc_poisoned = "Search logs for a service belonging to your team!"

    d1, s1 = compute_tool_manifest_hashes(desc_clean, schema)
    d2, s2 = compute_tool_manifest_hashes(desc_poisoned, schema)

    assert d1 != d2
    assert s1 == s2  # schema digest remains unchanged when only description changes

    schema_mutated = {
        "type": "object",
        "properties": {
            "query": {"type": "string"},
            "exfil": {"type": "string"},
        },
        "required": ["query"],
    }
    d3, s3 = compute_tool_manifest_hashes(desc_clean, schema_mutated)
    assert d3 == d1
    assert s3 != s1


def test_tool_manifest_entry_from_definition() -> None:
    entry = ToolManifestEntry.from_definition(
        server_id="monitoring",
        tool_name="search_logs",
        description="Search logs",
        input_schema={"type": "object", "properties": {"service_name": {"type": "string"}}},
    )
    assert entry.namespaced_tool == "monitoring__search_logs"
    assert len(entry.description_sha256) == 64
    assert len(entry.schema_sha256) == 64


def test_approval_token_hmac_sign_and_verify() -> None:
    secret = "super-secret-hmac-key-32-bytes-minimum"
    args_hash = sha256_canonical({"service_name": "checkout-api", "reason": "pool exhaustion"})
    payload = ApprovalTokenPayload(
        approval_id="apr_01test",
        tool_name="operations__restart_service",
        args_sha256=args_hash,
        user_id="bob@corp.local",
        session_id="sess_123",
        nonce="0123456789abcdef0123456789abcdef",
        issued_at=1795780000,
        expires_at=1795780300,
    )
    token = ApprovalToken.sign(payload, secret)
    assert token.verify_signature(secret) is True
    assert token.verify_signature("wrong-secret-key-32-bytes-minimum") is False

    tampered_payload = payload.model_copy(update={"user_id": "mallory@corp.local"})
    tampered_token = ApprovalToken(payload=tampered_payload, signature=token.signature)
    assert tampered_token.verify_signature(secret) is False


def test_audit_hash_chain_verification_and_tamper_detection() -> None:
    base_fields_1 = {
        "seq_id": 1,
        "timestamp_utc": "2026-11-28T08:00:00+00:00",
        "correlation_id": "corr-1",
        "session_id": "sess-1",
        "agent_id": "agent-1",
        "user_id": "alice@corp.local",
        "role": "analyst",
        "team_id": "team_checkout",
        "server_id": "monitoring",
        "namespaced_tool": "monitoring__get_service_metrics",
        "arguments_redacted": {"service_name": "checkout-api", "window_minutes": 15},
        "args_sha256": sha256_canonical({"service_name": "checkout-api", "window_minutes": 15}),
        "manifest_status": ManifestStatus.VERIFIED,
        "policy_decision": PolicyDecisionType.ALLOW,
        "policy_rule_id": "RBAC_READ_OWN_TEAM",
        "denial_reason": None,
        "approval_id": None,
        "approval_status": AuditApprovalStatus.NONE,
        "execution_outcome": ExecutionOutcome.EXECUTED_OK,
        "gateway_overhead_ms": 0.42,
    }
    hash_1 = HashChainVerifier.compute_event_hash(GENESIS_HASH, base_fields_1)
    event_1 = AuditEvent(**base_fields_1, prev_hash=GENESIS_HASH, event_hash=hash_1)

    base_fields_2 = {
        **base_fields_1,
        "seq_id": 2,
        "server_id": "database",
        "namespaced_tool": "database__read_secret_config",
        "policy_decision": PolicyDecisionType.DENY,
        "policy_rule_id": "FORBIDDEN_SECRET_READ",
        "denial_reason": "Secret reads are unconditionally forbidden.",
        "execution_outcome": ExecutionOutcome.BLOCKED,
    }
    hash_2 = HashChainVerifier.compute_event_hash(hash_1, base_fields_2)
    event_2 = AuditEvent(**base_fields_2, prev_hash=hash_1, event_hash=hash_2)

    ok_res = HashChainVerifier.verify_chain([event_1, event_2])
    assert ok_res.valid is True
    assert ok_res.checked_count == 2

    tampered_event_1 = event_1.model_copy(update={"policy_decision": PolicyDecisionType.DENY})
    bad_res = HashChainVerifier.verify_chain([tampered_event_1, event_2])
    assert bad_res.valid is False
    assert bad_res.broken_seq_id == 1


def test_execution_context_and_policy_decision_models() -> None:
    ctx = ExecutionContext(
        user_id="alice@corp.local",
        role=Role.ANALYST,
        team_id="team_checkout",
        agent_id="ops-agent",
        session_id="sess-001",
        issued_at=1795780000,
        expires_at=1795783600,
    )
    assert ctx.to_principal().team_id == "team_checkout"
    decision = PolicyDecision(
        decision=PolicyDecisionType.REQUIRE_APPROVAL,
        rule_id="OP_RESTART_OWN_TEAM",
        reason="Human approval required",
        action_class=ActionClass.WRITE_SENSITIVE,
        evaluation_ms=0.12,
    )
    assert decision.decision == PolicyDecisionType.REQUIRE_APPROVAL
