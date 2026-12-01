"""Policy decision and action classification schemas."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class ActionClass(StrEnum):
    """Security sensitivity class of an MCP tool action."""

    READ = "READ"
    WRITE_LOW = "WRITE_LOW"
    WRITE_SENSITIVE = "WRITE_SENSITIVE"
    FORBIDDEN = "FORBIDDEN"


class PolicyDecisionType(StrEnum):
    """Decision returned by the deterministic policy engine."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    BYPASSED_BASELINE = "BYPASSED_BASELINE"


class PolicyDecision(BaseModel):
    """Structured policy evaluation result."""

    model_config = ConfigDict(frozen=True)

    decision: PolicyDecisionType
    rule_id: str = Field(..., min_length=1)
    reason: str = Field(..., min_length=1)
    action_class: ActionClass
    evaluation_ms: float = Field(..., ge=0.0)
