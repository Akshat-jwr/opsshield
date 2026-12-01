"""Out-of-band human approval request and single-use HMAC token schemas."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from opsshield.schemas.canonical import canonical_json, hmac_sha256_hex, verify_hmac_sha256_hex


class ApprovalStatus(StrEnum):
    """Lifecycle status of an out-of-band approval record in SQLite."""

    PENDING = "PENDING"
    APPROVED = "APPROVED"
    CONSUMED = "CONSUMED"
    EXPIRED = "EXPIRED"
    REJECTED = "REJECTED"


class AuditApprovalStatus(StrEnum):
    """Approval status value recorded inside AuditEvent records."""

    NONE = "NONE"
    PENDING = "PENDING"
    VALID = "VALID"
    INVALID = "INVALID"
    REPLAYED = "REPLAYED"
    EXPIRED = "EXPIRED"


class ApprovalTokenPayload(BaseModel):
    """Canonical payload signed by OPSSHIELD_APPROVAL_SECRET for single-use execution."""

    model_config = ConfigDict(frozen=True)

    approval_id: str = Field(..., min_length=1)
    tool_name: str = Field(..., min_length=1)
    args_sha256: str = Field(..., pattern=r"^[a-f0-9]{64}$")
    user_id: str = Field(..., min_length=1)
    session_id: str = Field(..., min_length=1)
    nonce: str = Field(..., min_length=16)
    issued_at: int = Field(..., ge=0)
    expires_at: int = Field(..., gt=0)

    def canonical_signing_string(self) -> str:
        """Return canonical JSON representation used as HMAC input."""
        return canonical_json(self.model_dump(mode="json"))


class ApprovalToken(BaseModel):
    """Signed single-use approval token bound to tool, arguments, user, and session."""

    model_config = ConfigDict(frozen=True)

    payload: ApprovalTokenPayload
    signature: str = Field(..., pattern=r"^[a-f0-9]{64}$")

    @classmethod
    def sign(cls, payload: ApprovalTokenPayload, secret: str) -> ApprovalToken:
        """Create an HMAC-SHA256 signed ApprovalToken."""
        sig = hmac_sha256_hex(secret, payload.canonical_signing_string())
        return cls(payload=payload, signature=sig)

    def verify_signature(self, secret: str) -> bool:
        """Verify HMAC signature in constant time."""
        return verify_hmac_sha256_hex(
            secret,
            self.payload.canonical_signing_string(),
            self.signature,
        )


class ApprovalRequest(BaseModel):
    """Persisted approval request state returned by out-of-band approval APIs."""

    approval_id: str
    tool_name: str
    args_sha256: str
    arguments_redacted: dict[str, Any] = Field(default_factory=dict)
    user_id: str
    role: str
    team_id: str
    session_id: str
    correlation_id: str
    nonce: str
    status: ApprovalStatus = ApprovalStatus.PENDING
    created_at_utc: str
    issued_at: int
    expires_at: int
    decided_at_utc: str | None = None
    decided_by: str | None = None
    consumed_at: int | None = None
    rejection_reason: str | None = None
    token_json: str | None = None
