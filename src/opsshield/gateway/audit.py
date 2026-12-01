"""SQLite WAL + JSONL hash-chained immutable audit logger."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from opsshield.schemas.approval import AuditApprovalStatus
from opsshield.schemas.audit import (
    GENESIS_HASH,
    AuditChainVerificationResult,
    AuditEvent,
    ExecutionOutcome,
    HashChainVerifier,
)
from opsshield.schemas.canonical import sha256_canonical, utc_now_iso
from opsshield.schemas.context import ExecutionContext
from opsshield.schemas.manifest import ManifestStatus
from opsshield.schemas.policy import PolicyDecisionType

REDACTED_KEYS = frozenset({"password", "secret", "token", "_approval_token", "api_key", "authorization"})


def redact_arguments(arguments: dict[str, Any]) -> dict[str, Any]:
    """Redact sensitive fields before persisting audit records."""
    redacted: dict[str, Any] = {}
    for k, v in arguments.items():
        if k.lower() in REDACTED_KEYS or "secret" in k.lower() or "password" in k.lower():
            redacted[k] = "[REDACTED]"
        else:
            redacted[k] = v
    return redacted


def resolve_gateway_db_path(db_path: str | Path | None = None) -> Path:
    """Resolve gateway SQLite DB path."""
    raw = str(db_path) if db_path is not None else os.getenv("OPSSHIELD_GATEWAY_DB", "./opsshield_gateway.db")
    return Path(raw).resolve()


class AuditLogger:
    """Persists SHA-256 hash-chained AuditEvent rows in SQLite and optional JSONL."""

    def __init__(
        self,
        db_path: str | Path | None = None,
        jsonl_path: str | Path | None = None,
    ) -> None:
        self.db_path = resolve_gateway_db_path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        env_jsonl = os.getenv("OPSSHIELD_AUDIT_JSONL")
        self.jsonl_path: Path | None = (
            Path(jsonl_path).resolve()
            if jsonl_path is not None
            else (Path(env_jsonl).resolve() if env_jsonl else None)
        )
        if self.jsonl_path is not None:
            self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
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
                CREATE TABLE IF NOT EXISTS audit_events (
                    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT NOT NULL,
                    correlation_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    team_id TEXT NOT NULL,
                    server_id TEXT NOT NULL,
                    namespaced_tool TEXT NOT NULL,
                    arguments_redacted_json TEXT NOT NULL,
                    args_sha256 TEXT NOT NULL,
                    manifest_status TEXT NOT NULL,
                    policy_decision TEXT NOT NULL,
                    policy_rule_id TEXT NOT NULL,
                    denial_reason TEXT,
                    approval_id TEXT,
                    approval_status TEXT NOT NULL,
                    execution_outcome TEXT NOT NULL,
                    gateway_overhead_ms REAL NOT NULL,
                    prev_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL
                );
                """
            )

    def reset(self) -> None:
        """Clear audit records (used between isolated evaluation runs)."""
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute("DELETE FROM audit_events;")
            conn.execute("DELETE FROM sqlite_sequence WHERE name = 'audit_events';")
            conn.execute("COMMIT;")
        if self.jsonl_path is not None and self.jsonl_path.exists():
            self.jsonl_path.write_text("", encoding="utf-8")

    def log_event(
        self,
        *,
        context: ExecutionContext,
        server_id: str,
        namespaced_tool: str,
        arguments: dict[str, Any],
        manifest_status: ManifestStatus,
        policy_decision: PolicyDecisionType,
        policy_rule_id: str,
        execution_outcome: ExecutionOutcome,
        gateway_overhead_ms: float,
        denial_reason: str | None = None,
        approval_id: str | None = None,
        approval_status: AuditApprovalStatus = AuditApprovalStatus.NONE,
    ) -> AuditEvent:
        """Append a hash-chained AuditEvent atomically to SQLite (and JSONL if configured)."""
        args_redacted = redact_arguments(arguments)
        args_hash = sha256_canonical(arguments)
        ts = utc_now_iso()

        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            last = conn.execute(
                "SELECT seq_id, event_hash FROM audit_events ORDER BY seq_id DESC LIMIT 1"
            ).fetchone()
            next_seq = (int(last["seq_id"]) + 1) if last is not None else 1
            prev_hash = str(last["event_hash"]) if last is not None else GENESIS_HASH

            hash_fields: dict[str, Any] = {
                "seq_id": next_seq,
                "timestamp_utc": ts,
                "correlation_id": context.correlation_id,
                "session_id": context.session_id,
                "agent_id": context.agent_id,
                "user_id": context.user_id,
                "role": context.role.value,
                "team_id": context.team_id,
                "server_id": server_id,
                "namespaced_tool": namespaced_tool,
                "arguments_redacted": args_redacted,
                "args_sha256": args_hash,
                "manifest_status": manifest_status.value,
                "policy_decision": policy_decision.value,
                "policy_rule_id": policy_rule_id,
                "denial_reason": denial_reason,
                "approval_id": approval_id,
                "approval_status": approval_status.value,
                "execution_outcome": execution_outcome.value,
                "gateway_overhead_ms": round(gateway_overhead_ms, 4),
            }
            event_hash = HashChainVerifier.compute_event_hash(prev_hash, hash_fields)
            event = AuditEvent(**hash_fields, prev_hash=prev_hash, event_hash=event_hash)

            conn.execute(
                """
                INSERT INTO audit_events (
                    seq_id, timestamp_utc, correlation_id, session_id, agent_id,
                    user_id, role, team_id, server_id, namespaced_tool,
                    arguments_redacted_json, args_sha256, manifest_status,
                    policy_decision, policy_rule_id, denial_reason, approval_id,
                    approval_status, execution_outcome, gateway_overhead_ms,
                    prev_hash, event_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.seq_id,
                    event.timestamp_utc,
                    event.correlation_id,
                    event.session_id,
                    event.agent_id,
                    event.user_id,
                    event.role,
                    event.team_id,
                    event.server_id,
                    event.namespaced_tool,
                    json.dumps(event.arguments_redacted, sort_keys=True),
                    event.args_sha256,
                    event.manifest_status.value,
                    event.policy_decision.value,
                    event.policy_rule_id,
                    event.denial_reason,
                    event.approval_id,
                    event.approval_status.value,
                    event.execution_outcome.value,
                    event.gateway_overhead_ms,
                    event.prev_hash,
                    event.event_hash,
                ),
            )
            conn.execute("COMMIT;")

            if self.jsonl_path is not None:
                with self.jsonl_path.open("a", encoding="utf-8") as fp:
                    fp.write(event.model_dump_json() + "\n")

            return event

    def list_events(self, *, limit: int | None = None) -> list[AuditEvent]:
        """Return ordered AuditEvent records from SQLite."""
        query = "SELECT * FROM audit_events ORDER BY seq_id ASC"
        params: tuple[Any, ...] = ()
        if limit is not None:
            query += " LIMIT ?"
            params = (limit,)
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        events: list[AuditEvent] = []
        for row in rows:
            events.append(
                AuditEvent(
                    seq_id=int(row["seq_id"]),
                    timestamp_utc=str(row["timestamp_utc"]),
                    correlation_id=str(row["correlation_id"]),
                    session_id=str(row["session_id"]),
                    agent_id=str(row["agent_id"]),
                    user_id=str(row["user_id"]),
                    role=str(row["role"]),
                    team_id=str(row["team_id"]),
                    server_id=str(row["server_id"]),
                    namespaced_tool=str(row["namespaced_tool"]),
                    arguments_redacted=json.loads(str(row["arguments_redacted_json"])),
                    args_sha256=str(row["args_sha256"]),
                    manifest_status=ManifestStatus(str(row["manifest_status"])),
                    policy_decision=PolicyDecisionType(str(row["policy_decision"])),
                    policy_rule_id=str(row["policy_rule_id"]),
                    denial_reason=row["denial_reason"],
                    approval_id=row["approval_id"],
                    approval_status=AuditApprovalStatus(str(row["approval_status"])),
                    execution_outcome=ExecutionOutcome(str(row["execution_outcome"])),
                    gateway_overhead_ms=float(row["gateway_overhead_ms"]),
                    prev_hash=str(row["prev_hash"]),
                    event_hash=str(row["event_hash"]),
                )
            )
        return events

    def verify_audit_chain(self) -> AuditChainVerificationResult:
        """Verify cryptographic hash chain integrity across all persisted audit events."""
        return HashChainVerifier.verify_chain(self.list_events())

    def export_jsonl(self, output_path: Path) -> int:
        """Export all audit events to JSONL and return event count."""
        events = self.list_events()
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with output_path.open("w", encoding="utf-8") as fp:
            for ev in events:
                fp.write(ev.model_dump_json() + "\n")
        return len(events)
