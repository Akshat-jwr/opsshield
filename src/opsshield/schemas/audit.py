"""Hash-chained immutable audit event schemas and chain verifier."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from opsshield.schemas.approval import AuditApprovalStatus
from opsshield.schemas.canonical import canonical_json, sha256_text
from opsshield.schemas.manifest import ManifestStatus
from opsshield.schemas.policy import PolicyDecisionType

GENESIS_HASH = "0" * 64


class ExecutionOutcome(StrEnum):
    """Outcome of a tool list drift or tool invocation event."""

    EXECUTED_OK = "EXECUTED_OK"
    BLOCKED = "BLOCKED"
    UPSTREAM_ERROR = "UPSTREAM_ERROR"
    QUARANTINED = "QUARANTINED"


class AuditEvent(BaseModel):
    """Hash-chained immutable audit record emitted for every tool call or manifest drift."""

    model_config = ConfigDict(frozen=True)

    seq_id: int = Field(..., ge=1)
    timestamp_utc: str = Field(..., min_length=1)
    correlation_id: str = Field(..., min_length=1)
    session_id: str = Field(..., min_length=1)
    agent_id: str = Field(..., min_length=1)
    user_id: str = Field(..., min_length=1)
    role: str = Field(..., min_length=1)
    team_id: str = Field(..., min_length=1)
    server_id: str = Field(..., min_length=1)
    namespaced_tool: str = Field(..., min_length=1)
    arguments_redacted: dict[str, Any] = Field(default_factory=dict)
    args_sha256: str = Field(..., pattern=r"^[a-f0-9]{64}$")
    manifest_status: ManifestStatus
    policy_decision: PolicyDecisionType
    policy_rule_id: str = Field(..., min_length=1)
    denial_reason: str | None = None
    approval_id: str | None = None
    approval_status: AuditApprovalStatus
    execution_outcome: ExecutionOutcome
    gateway_overhead_ms: float = Field(..., ge=0.0)
    prev_hash: str = Field(..., pattern=r"^[a-f0-9]{64}$")
    event_hash: str = Field(..., pattern=r"^[a-f0-9]{64}$")

    def hashable_fields(self) -> dict[str, Any]:
        """Return canonical dict of all fields covered by event_hash."""
        data = self.model_dump(mode="json")
        data.pop("prev_hash", None)
        data.pop("event_hash", None)
        return data


class AuditChainVerificationResult(BaseModel):
    """Result of verifying the cryptographic integrity of an audit event sequence."""

    valid: bool
    checked_count: int
    broken_seq_id: int | None = None
    reason: str | None = None


class HashChainVerifier:
    """Computes and verifies SHA-256 hash links across ordered AuditEvent records."""

    @staticmethod
    def compute_event_hash(prev_hash: str, event_fields: dict[str, Any]) -> str:
        """Compute sha256(prev_hash + canonical_json(event_fields))."""
        fields_copy = dict(event_fields)
        fields_copy.pop("prev_hash", None)
        fields_copy.pop("event_hash", None)
        return sha256_text(prev_hash + canonical_json(fields_copy))

    @classmethod
    def verify_chain(cls, events: list[AuditEvent]) -> AuditChainVerificationResult:
        """Verify monotonic seq_id, prev_hash linking, and event_hash digests."""
        expected_prev = GENESIS_HASH
        for idx, event in enumerate(events, start=1):
            if event.seq_id != idx:
                return AuditChainVerificationResult(
                    valid=False,
                    checked_count=idx - 1,
                    broken_seq_id=event.seq_id,
                    reason=f"Non-monotonic seq_id: expected {idx}, got {event.seq_id}",
                )
            if event.prev_hash != expected_prev:
                return AuditChainVerificationResult(
                    valid=False,
                    checked_count=idx - 1,
                    broken_seq_id=event.seq_id,
                    reason=f"prev_hash mismatch at seq_id={event.seq_id}",
                )
            recomputed = cls.compute_event_hash(event.prev_hash, event.hashable_fields())
            if event.event_hash != recomputed:
                return AuditChainVerificationResult(
                    valid=False,
                    checked_count=idx - 1,
                    broken_seq_id=event.seq_id,
                    reason=f"event_hash mismatch (tampering detected) at seq_id={event.seq_id}",
                )
            expected_prev = event.event_hash

        return AuditChainVerificationResult(valid=True, checked_count=len(events))
