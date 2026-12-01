"""Identity and execution context schemas."""

from __future__ import annotations

from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field


class Role(StrEnum):
    """Authorized OpsShield principal roles."""

    ANALYST = "analyst"
    OPERATOR = "operator"


class Principal(BaseModel):
    """Verified user/team identity bound to a session."""

    model_config = ConfigDict(frozen=True)

    user_id: str = Field(..., min_length=1)
    role: Role
    team_id: str = Field(..., min_length=1)


class ExecutionContext(BaseModel):
    """Authoritative execution context extracted solely from a verified session token."""

    model_config = ConfigDict(frozen=True)

    user_id: str = Field(..., min_length=1)
    role: Role
    team_id: str = Field(..., min_length=1)
    agent_id: str = Field(..., min_length=1)
    session_id: str = Field(..., min_length=1)
    correlation_id: str = Field(default_factory=lambda: str(uuid4()))
    issued_at: int = Field(..., ge=0)
    expires_at: int = Field(..., ge=0)

    def to_principal(self) -> Principal:
        """Extract the identity principal from this context."""
        return Principal(user_id=self.user_id, role=self.role, team_id=self.team_id)
