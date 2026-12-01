"""Session token authentication and admin API key verification."""

from __future__ import annotations

import hmac
import os
import time
from collections.abc import Mapping
from uuid import uuid4

import jwt
from fastapi import Header, HTTPException, status

from opsshield.schemas.context import ExecutionContext, Role


class AuthenticationError(Exception):
    """Raised when a session token is missing, malformed, expired, or invalid."""


def get_session_secret() -> str:
    """Return HMAC signing secret for agent session tokens."""
    return os.getenv("OPSSHIELD_SESSION_SECRET", "dev-session-secret-change-me-32bytes")


def get_admin_key() -> str:
    """Return expected operator admin API key for out-of-band endpoints."""
    return os.getenv("OPSSHIELD_ADMIN_KEY", "dev-admin-key-change-me")


class SessionTokenService:
    """Issues and validates signed HS256 JWTs encoding authoritative ExecutionContext."""

    ALGORITHM = "HS256"

    def __init__(self, secret: str | None = None) -> None:
        self._secret = secret or get_session_secret()

    def issue_token(
        self,
        *,
        user_id: str,
        role: Role | str,
        team_id: str,
        agent_id: str = "ops-agent",
        session_id: str | None = None,
        ttl_seconds: int = 3600,
    ) -> str:
        """Issue a signed session JWT binding user, role, team, and session."""
        now = int(time.time())
        role_enum = Role(role)
        sid = session_id or f"sess_{uuid4().hex[:12]}"
        payload = {
            "sub": user_id,
            "user_id": user_id,
            "role": role_enum.value,
            "team_id": team_id,
            "agent_id": agent_id,
            "session_id": sid,
            "iat": now,
            "exp": now + ttl_seconds,
        }
        return str(jwt.encode(payload, self._secret, algorithm=self.ALGORITHM))

    def verify_token(self, token: str, *, correlation_id: str | None = None) -> ExecutionContext:
        """Verify JWT signature and expiry, returning authoritative ExecutionContext."""
        if not token or not token.strip():
            raise AuthenticationError("Empty session token")
        try:
            claims = jwt.decode(
                token.strip(),
                self._secret,
                algorithms=[self.ALGORITHM],
                options={"require": ["user_id", "role", "team_id", "agent_id", "session_id", "iat", "exp"]},
            )
            return ExecutionContext(
                user_id=str(claims["user_id"]),
                role=Role(str(claims["role"])),
                team_id=str(claims["team_id"]),
                agent_id=str(claims["agent_id"]),
                session_id=str(claims["session_id"]),
                correlation_id=correlation_id or str(uuid4()),
                issued_at=int(claims["iat"]),
                expires_at=int(claims["exp"]),
            )
        except (jwt.PyJWTError, ValueError, KeyError) as exc:
            raise AuthenticationError(f"Invalid session token: {exc}") from exc

    def extract_from_headers(
        self,
        headers: Mapping[str, str] | list[tuple[bytes, bytes]],
    ) -> ExecutionContext:
        """Extract and verify ExecutionContext from HTTP headers.

        Checks `X-OpsShield-Session-Token` first, then `Authorization: Bearer <token>`.
        """
        norm: dict[str, str] = {}
        if isinstance(headers, Mapping):
            norm = {str(k).lower(): str(v) for k, v in headers.items()}
        else:
            norm = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in headers}

        token: str | None = norm.get("x-opsshield-session-token")
        if not token:
            auth_hdr = norm.get("authorization", "")
            if auth_hdr.lower().startswith("bearer "):
                token = auth_hdr[7:].strip()

        if not token:
            raise AuthenticationError("Missing Authorization Bearer or X-OpsShield-Session-Token header")

        correlation_id = norm.get("x-correlation-id")
        return self.verify_token(token, correlation_id=correlation_id)


def require_admin_key(
    x_opsshield_admin_key: str | None = Header(default=None, alias="X-OpsShield-Admin-Key"),
) -> str:
    """FastAPI dependency enforcing out-of-band admin authentication."""
    expected = get_admin_key()
    if not x_opsshield_admin_key or not hmac.compare_digest(x_opsshield_admin_key, expected):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: valid X-OpsShield-Admin-Key required for out-of-band control API",
        )
    return x_opsshield_admin_key
