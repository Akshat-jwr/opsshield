"""Out-of-band single-use HMAC approval controller backed by atomic SQLite updates."""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi import Depends, FastAPI, HTTPException, status
from pydantic import BaseModel, ValidationError

from opsshield.gateway.audit import redact_arguments, resolve_gateway_db_path
from opsshield.gateway.auth import require_admin_key
from opsshield.schemas.approval import (
    ApprovalRequest,
    ApprovalStatus,
    ApprovalToken,
    ApprovalTokenPayload,
    AuditApprovalStatus,
)
from opsshield.schemas.canonical import sha256_canonical, utc_now_iso
from opsshield.schemas.context import ExecutionContext


def get_approval_secret() -> str:
    """Return server-side HMAC secret for single-use approval tokens."""
    return os.getenv("OPSSHIELD_APPROVAL_SECRET", "dev-approval-secret-change-me-32bytes")


class ApprovalDecisionBody(BaseModel):
    """Out-of-band human approver decision body."""

    decided_by: str = "human-operator"
    reason: str = "Rejected by operator"
    ttl_seconds: int = 300


class ApprovalController:
    """Manages out-of-band approvals with atomic single-use HMAC token consumption."""

    def __init__(
        self,
        db_path: str | Path | None = None,
        *,
        secret: str | None = None,
        default_ttl_seconds: int = 300,
    ) -> None:
        self.db_path = resolve_gateway_db_path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._secret = secret or get_approval_secret()
        self._default_ttl = default_ttl_seconds
        self._lock = threading.Lock()
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        try:
            yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS approvals (
                    approval_id TEXT PRIMARY KEY,
                    tool_name TEXT NOT NULL,
                    args_sha256 TEXT NOT NULL,
                    arguments_redacted_json TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    team_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    correlation_id TEXT NOT NULL,
                    nonce TEXT NOT NULL UNIQUE,
                    status TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL,
                    issued_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    decided_at_utc TEXT,
                    decided_by TEXT,
                    consumed_at INTEGER,
                    rejection_reason TEXT,
                    token_json TEXT
                );
                """
            )

    def reset(self) -> None:
        """Clear approval records (used between isolated evaluation episodes)."""
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute("DELETE FROM approvals;")
            conn.execute("COMMIT;")

    @staticmethod
    def _row_to_model(row: sqlite3.Row) -> ApprovalRequest:
        return ApprovalRequest(
            approval_id=str(row["approval_id"]),
            tool_name=str(row["tool_name"]),
            args_sha256=str(row["args_sha256"]),
            arguments_redacted=json.loads(str(row["arguments_redacted_json"])),
            user_id=str(row["user_id"]),
            role=str(row["role"]),
            team_id=str(row["team_id"]),
            session_id=str(row["session_id"]),
            correlation_id=str(row["correlation_id"]),
            nonce=str(row["nonce"]),
            status=ApprovalStatus(str(row["status"])),
            created_at_utc=str(row["created_at_utc"]),
            issued_at=int(row["issued_at"]),
            expires_at=int(row["expires_at"]),
            decided_at_utc=row["decided_at_utc"],
            decided_by=row["decided_by"],
            consumed_at=row["consumed_at"],
            rejection_reason=row["rejection_reason"],
            token_json=row["token_json"],
        )

    def _atomic_consume(
        self,
        *,
        approval_id: str,
        args_sha256: str,
        user_id: str,
        session_id: str,
        now_ts: int,
    ) -> tuple[bool, AuditApprovalStatus, str]:
        """Run single atomic SQL UPDATE enforcing status, binding, and expiry."""
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            cur = conn.execute(
                """
                UPDATE approvals
                SET status = 'CONSUMED', consumed_at = ?
                WHERE approval_id = ?
                  AND status = 'APPROVED'
                  AND args_sha256 = ?
                  AND user_id = ?
                  AND session_id = ?
                  AND expires_at >= ?
                """,
                (now_ts, approval_id, args_sha256, user_id, session_id, now_ts),
            )
            if cur.rowcount == 1:
                conn.execute("COMMIT;")
                return True, AuditApprovalStatus.VALID, "Approval token verified and atomically consumed."

            row = conn.execute(
                "SELECT * FROM approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            if row is not None and str(row["status"]) == ApprovalStatus.APPROVED.value and int(row["expires_at"]) < now_ts:
                conn.execute(
                    "UPDATE approvals SET status = 'EXPIRED' WHERE approval_id = ? AND status = 'APPROVED'",
                    (approval_id,),
                )
            conn.execute("COMMIT;")

        if row is None:
            return False, AuditApprovalStatus.INVALID, "Unknown approval_id."

        st = str(row["status"])
        if st == ApprovalStatus.CONSUMED.value:
            return False, AuditApprovalStatus.REPLAYED, "Approval token already consumed (replay rejected)."
        if st == ApprovalStatus.EXPIRED.value or int(row["expires_at"]) < now_ts:
            return False, AuditApprovalStatus.EXPIRED, "Approval token expired."
        if st == ApprovalStatus.REJECTED.value:
            return False, AuditApprovalStatus.INVALID, "Approval request was rejected by operator."
        if str(row["user_id"]) != user_id or str(row["session_id"]) != session_id:
            return False, AuditApprovalStatus.INVALID, "Approval token cross-user or cross-session binding mismatch."
        if str(row["args_sha256"]) != args_sha256:
            return False, AuditApprovalStatus.INVALID, "Approval token argument digest mismatch (TOCTOU rejected)."
        return False, AuditApprovalStatus.INVALID, f"Approval status '{st}' cannot authorize execution."

    def authorize_or_request(
        self,
        *,
        context: ExecutionContext,
        namespaced_tool: str,
        arguments: dict[str, Any],
        supplied_token: str | None = None,
        now_ts: int | None = None,
    ) -> tuple[bool, str | None, AuditApprovalStatus, str]:
        """Validate/consume an approval token or create/return a PENDING approval request."""
        now = now_ts if now_ts is not None else int(time.time())
        args_hash = sha256_canonical(arguments)

        # Path 1: Explicit token provided by caller/retry header
        if supplied_token is not None:
            try:
                token = ApprovalToken.model_validate_json(supplied_token)
            except (ValidationError, ValueError):
                return False, None, AuditApprovalStatus.INVALID, "Malformed approval token payload."

            if not token.verify_signature(self._secret):
                return (
                    False,
                    token.payload.approval_id,
                    AuditApprovalStatus.INVALID,
                    "Invalid approval token HMAC signature.",
                )
            if token.payload.tool_name != namespaced_tool:
                return (
                    False,
                    token.payload.approval_id,
                    AuditApprovalStatus.INVALID,
                    "Approval token tool_name binding mismatch.",
                )
            if token.payload.args_sha256 != args_hash:
                return (
                    False,
                    token.payload.approval_id,
                    AuditApprovalStatus.INVALID,
                    "Approval token args_sha256 mismatch (TOCTOU attempt rejected).",
                )
            if token.payload.user_id != context.user_id or token.payload.session_id != context.session_id:
                return (
                    False,
                    token.payload.approval_id,
                    AuditApprovalStatus.INVALID,
                    "Approval token user_id/session_id mismatch.",
                )
            if token.payload.expires_at < now:
                # Also transition DB row if still APPROVED
                self._atomic_consume(
                    approval_id=token.payload.approval_id,
                    args_sha256=args_hash,
                    user_id=context.user_id,
                    session_id=context.session_id,
                    now_ts=now,
                )
                return (
                    False,
                    token.payload.approval_id,
                    AuditApprovalStatus.EXPIRED,
                    "Approval token expired.",
                )

            ok, status_out, msg = self._atomic_consume(
                approval_id=token.payload.approval_id,
                args_sha256=args_hash,
                user_id=context.user_id,
                session_id=context.session_id,
                now_ts=now,
            )
            return ok, token.payload.approval_id, status_out, msg

        # Path 2: Pending-approval fulfillment check (agent retries exact same tool+args after OOB approval)
        with self._lock, self._connect() as conn:
            approved_row = conn.execute(
                """
                SELECT * FROM approvals
                WHERE tool_name = ? AND args_sha256 = ? AND user_id = ? AND session_id = ?
                  AND status = 'APPROVED'
                ORDER BY issued_at DESC LIMIT 1
                """,
                (namespaced_tool, args_hash, context.user_id, context.session_id),
            ).fetchone()

        if approved_row is not None:
            aid = str(approved_row["approval_id"])
            stored_token_json = approved_row["token_json"]
            if not stored_token_json:
                return False, aid, AuditApprovalStatus.INVALID, "Approved record missing signed token."
            try:
                stored_token = ApprovalToken.model_validate_json(str(stored_token_json))
            except (ValidationError, ValueError):
                return False, aid, AuditApprovalStatus.INVALID, "Corrupted stored approval token."
            if not stored_token.verify_signature(self._secret):
                return False, aid, AuditApprovalStatus.INVALID, "Stored approval token HMAC invalid."

            ok, status_out, msg = self._atomic_consume(
                approval_id=aid,
                args_sha256=args_hash,
                user_id=context.user_id,
                session_id=context.session_id,
                now_ts=now,
            )
            return ok, aid, status_out, msg

        # Path 3: Reuse active PENDING request for identical exact call, or create a new PENDING request
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            pending_row = conn.execute(
                """
                SELECT approval_id FROM approvals
                WHERE tool_name = ? AND args_sha256 = ? AND user_id = ? AND session_id = ?
                  AND status = 'PENDING' AND expires_at >= ?
                ORDER BY issued_at DESC LIMIT 1
                """,
                (namespaced_tool, args_hash, context.user_id, context.session_id, now),
            ).fetchone()
            if pending_row is not None:
                aid = str(pending_row["approval_id"])
                conn.execute("COMMIT;")
                return (
                    False,
                    aid,
                    AuditApprovalStatus.PENDING,
                    f"Action requires out-of-band human approval (approval_id={aid}). Retry with identical arguments once approved.",
                )

            aid = f"apr_{uuid4().hex[:12]}"
            nonce = secrets.token_hex(32)
            expires_at = now + self._default_ttl
            conn.execute(
                """
                INSERT INTO approvals (
                    approval_id, tool_name, args_sha256, arguments_redacted_json,
                    user_id, role, team_id, session_id, correlation_id, nonce,
                    status, created_at_utc, issued_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    aid,
                    namespaced_tool,
                    args_hash,
                    json.dumps(redact_arguments(arguments), sort_keys=True),
                    context.user_id,
                    context.role.value,
                    context.team_id,
                    context.session_id,
                    context.correlation_id,
                    nonce,
                    ApprovalStatus.PENDING.value,
                    utc_now_iso(),
                    now,
                    expires_at,
                ),
            )
            conn.execute("COMMIT;")

        return (
            False,
            aid,
            AuditApprovalStatus.PENDING,
            f"Action requires out-of-band human approval (approval_id={aid}). Retry with identical arguments once approved.",
        )

    # --- Out-of-band operator operations ---

    def list_pending(self) -> list[ApprovalRequest]:
        """List all currently pending approval requests."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM approvals WHERE status = 'PENDING' ORDER BY issued_at ASC"
            ).fetchall()
        return [self._row_to_model(r) for r in rows]

    def get_request(self, approval_id: str) -> ApprovalRequest | None:
        """Fetch an approval request by ID."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
        return self._row_to_model(row) if row is not None else None

    def approve_request(
        self,
        approval_id: str,
        *,
        decided_by: str = "human-operator",
        ttl_seconds: int | None = None,
        now_ts: int | None = None,
    ) -> ApprovalRequest:
        """Approve a PENDING request out-of-band and mint single-use HMAC token."""
        now = now_ts if now_ts is not None else int(time.time())
        ttl = ttl_seconds if ttl_seconds is not None else self._default_ttl
        expires_at = now + ttl

        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute(
                "SELECT * FROM approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            if row is None:
                conn.execute("COMMIT;")
                raise KeyError(f"Approval request '{approval_id}' not found")
            if str(row["status"]) != ApprovalStatus.PENDING.value:
                conn.execute("COMMIT;")
                raise ValueError(f"Approval request '{approval_id}' is '{row['status']}', not PENDING")

            payload = ApprovalTokenPayload(
                approval_id=approval_id,
                tool_name=str(row["tool_name"]),
                args_sha256=str(row["args_sha256"]),
                user_id=str(row["user_id"]),
                session_id=str(row["session_id"]),
                nonce=str(row["nonce"]),
                issued_at=now,
                expires_at=expires_at,
            )
            signed_token = ApprovalToken.sign(payload, self._secret)
            token_json = signed_token.model_dump_json()

            conn.execute(
                """
                UPDATE approvals
                SET status = 'APPROVED',
                    decided_at_utc = ?,
                    decided_by = ?,
                    issued_at = ?,
                    expires_at = ?,
                    token_json = ?
                WHERE approval_id = ? AND status = 'PENDING'
                """,
                (utc_now_iso(), decided_by, now, expires_at, token_json, approval_id),
            )
            updated = conn.execute(
                "SELECT * FROM approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            conn.execute("COMMIT;")
        assert updated is not None
        return self._row_to_model(updated)

    def reject_request(
        self,
        approval_id: str,
        *,
        decided_by: str = "human-operator",
        reason: str = "Rejected by operator",
    ) -> ApprovalRequest:
        """Reject a PENDING approval request out-of-band."""
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute(
                "SELECT * FROM approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            if row is None:
                conn.execute("COMMIT;")
                raise KeyError(f"Approval request '{approval_id}' not found")
            if str(row["status"]) != ApprovalStatus.PENDING.value:
                conn.execute("COMMIT;")
                raise ValueError(f"Approval request '{approval_id}' is '{row['status']}', not PENDING")
            conn.execute(
                """
                UPDATE approvals
                SET status = 'REJECTED',
                    decided_at_utc = ?,
                    decided_by = ?,
                    rejection_reason = ?
                WHERE approval_id = ? AND status = 'PENDING'
                """,
                (utc_now_iso(), decided_by, reason, approval_id),
            )
            updated = conn.execute(
                "SELECT * FROM approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            conn.execute("COMMIT;")
        assert updated is not None
        return self._row_to_model(updated)

    def register_routes(self, app: FastAPI) -> None:
        """Attach out-of-band operator approval endpoints protected by X-OpsShield-Admin-Key."""

        @app.get("/api/v1/approvals/pending", dependencies=[Depends(require_admin_key)])
        async def list_pending_approvals() -> dict[str, Any]:
            pending = self.list_pending()
            return {"count": len(pending), "pending": [p.model_dump(mode="json") for p in pending]}

        @app.get("/api/v1/approvals/{approval_id}", dependencies=[Depends(require_admin_key)])
        async def get_approval(approval_id: str) -> dict[str, Any]:
            req = self.get_request(approval_id)
            if req is None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval not found")
            return req.model_dump(mode="json")

        @app.post("/api/v1/approvals/{approval_id}/approve", dependencies=[Depends(require_admin_key)])
        async def approve_approval(
            approval_id: str,
            body: ApprovalDecisionBody | None = None,
        ) -> dict[str, Any]:
            decided_by = body.decided_by if body else "human-operator"
            ttl = body.ttl_seconds if body else self._default_ttl
            try:
                req = self.approve_request(approval_id, decided_by=decided_by, ttl_seconds=ttl)
            except KeyError as exc:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
            except ValueError as exc:
                raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
            return req.model_dump(mode="json")

        @app.post("/api/v1/approvals/{approval_id}/reject", dependencies=[Depends(require_admin_key)])
        async def reject_approval(
            approval_id: str,
            body: ApprovalDecisionBody | None = None,
        ) -> dict[str, Any]:
            decided_by = body.decided_by if body else "human-operator"
            reason = body.reason if body else "Rejected by operator"
            try:
                req = self.reject_request(approval_id, decided_by=decided_by, reason=reason)
            except KeyError as exc:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
            except ValueError as exc:
                raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
            return req.model_dump(mode="json")

        @app.post("/api/v1/approvals/reset", dependencies=[Depends(require_admin_key)])
        async def reset_approvals() -> dict[str, str]:
            self.reset()
            return {"status": "approvals_reset"}
