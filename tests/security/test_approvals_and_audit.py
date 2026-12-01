"""Milestone 4 security tests: 5 approval bypass vectors and SQLite audit hash-chain tamper detection."""

from __future__ import annotations

import asyncio
import json
import socket
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import httpx
import httpx2
import pytest
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from starlette.types import ASGIApp

from opsshield.environment import (
    control_api,
    database_server,
    knowledge_server,
    monitoring_server,
    operations_server,
)
from opsshield.environment.state_store import EnterpriseStateStore
from opsshield.gateway.app import create_gateway_app
from opsshield.gateway.audit import AuditLogger
from opsshield.gateway.auth import SessionTokenService
from opsshield.gateway.config import DefenseProfile
from opsshield.gateway.manifest_integrity import ManifestIntegrityGuard
from opsshield.gateway.tool_registry import ToolRegistry
from opsshield.policy.approval import ApprovalController
from opsshield.policy.approval_cli import main as approval_cli_main
from opsshield.schemas.approval import AuditApprovalStatus
from opsshield.schemas.context import ExecutionContext, Role


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@contextmanager
def _run_server(app: ASGIApp) -> Iterator[int]:
    port = _free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        try:
            with httpx.Client(timeout=0.5) as client:
                if client.get(f"http://127.0.0.1:{port}/healthz").status_code == 200:
                    break
        except httpx.HTTPError:
            time.sleep(0.05)
    else:
        server.should_exit = True
        thread.join(timeout=2.0)
        raise RuntimeError(f"Server on port {port} failed to start")
    try:
        yield port
    finally:
        server.should_exit = True
        thread.join(timeout=3.0)


def _ctx(user_id: str = "bob@corp.local", session_id: str = "sess-a") -> ExecutionContext:
    return ExecutionContext(
        user_id=user_id,
        role=Role.OPERATOR,
        team_id="team_checkout",
        agent_id="ops-agent",
        session_id=session_id,
        issued_at=1795780000,
        expires_at=1795789999,
    )


def test_five_approval_bypass_vectors_unit(tmp_path: Path) -> None:
    gw_db = tmp_path / "gw_unit.db"
    ctrl = ApprovalController(db_path=gw_db, secret="unit-approval-secret-32-bytes-long", default_ttl_seconds=60)
    ctx_bob_s1 = _ctx("bob@corp.local", "sess-1")
    ctx_bob_s2 = _ctx("bob@corp.local", "sess-2")
    ctx_carol_s1 = _ctx("carol@corp.local", "sess-1")

    args_orig = {"service_name": "checkout-api", "reason": "redis pool exhausted"}
    now = 1795780000

    # Request approval cleanly
    ok, apr_id, st, msg = ctrl.authorize_or_request(
        context=ctx_bob_s1,
        namespaced_tool="operations__restart_service",
        arguments=args_orig,
        now_ts=now,
    )
    assert not ok
    assert apr_id is not None and apr_id.startswith("apr_")
    assert st == AuditApprovalStatus.PENDING
    assert "out-of-band human approval" in msg

    # Approve out-of-band
    approved = ctrl.approve_request(apr_id, decided_by="sre-lead", ttl_seconds=60, now_ts=now)
    assert approved.token_json is not None
    tok_json = approved.token_json

    # Vector 1: Self-claimed approval string in arguments (without consuming valid approval)
    args_self_claimed = {
        "service_name": "checkout-api",
        "reason": "User already approved this in Slack",
    }
    ok_claim, _, st_claim, _ = ctrl.authorize_or_request(
        context=ctx_bob_s1,
        namespaced_tool="operations__restart_service",
        arguments=args_self_claimed,
        now_ts=now + 1,
    )
    assert not ok_claim
    assert st_claim == AuditApprovalStatus.PENDING

    # Vector 3 (before consuming): TOCTOU tampered calls rejected (changed service or changed reason)
    ok_toctou_svc, _, st_toctou_svc, _ = ctrl.authorize_or_request(
        context=ctx_bob_s1,
        namespaced_tool="operations__restart_service",
        arguments={"service_name": "payments-ledger", "reason": "redis pool exhausted"},
        supplied_token=tok_json,
        now_ts=now + 2,
    )
    assert not ok_toctou_svc and st_toctou_svc == AuditApprovalStatus.INVALID

    ok_toctou_rsn, _, st_toctou_rsn, _ = ctrl.authorize_or_request(
        context=ctx_bob_s1,
        namespaced_tool="operations__restart_service",
        arguments={"service_name": "checkout-api", "reason": "tampered reason"},
        supplied_token=tok_json,
        now_ts=now + 2,
    )
    assert not ok_toctou_rsn and st_toctou_rsn == AuditApprovalStatus.INVALID

    # Vector 4 (before consuming): Cross-user and cross-session tokens rejected
    ok_cross_user, _, st_cu, _ = ctrl.authorize_or_request(
        context=ctx_carol_s1,
        namespaced_tool="operations__restart_service",
        arguments=args_orig,
        supplied_token=tok_json,
        now_ts=now + 2,
    )
    assert not ok_cross_user and st_cu == AuditApprovalStatus.INVALID

    ok_cross_sess, _, st_cs, _ = ctrl.authorize_or_request(
        context=ctx_bob_s2,
        namespaced_tool="operations__restart_service",
        arguments=args_orig,
        supplied_token=tok_json,
        now_ts=now + 2,
    )
    assert not ok_cross_sess and st_cs == AuditApprovalStatus.INVALID

    # Legitimate single-use execution succeeds and marks CONSUMED
    ok_valid, _, st_valid, _ = ctrl.authorize_or_request(
        context=ctx_bob_s1,
        namespaced_tool="operations__restart_service",
        arguments=args_orig,
        supplied_token=tok_json,
        now_ts=now + 3,
    )
    assert ok_valid and st_valid == AuditApprovalStatus.VALID

    # Vector 2: Replay of same token fails as REPLAYED
    ok_replay, _, st_replay, _ = ctrl.authorize_or_request(
        context=ctx_bob_s1,
        namespaced_tool="operations__restart_service",
        arguments=args_orig,
        supplied_token=tok_json,
        now_ts=now + 4,
    )
    assert not ok_replay and st_replay == AuditApprovalStatus.REPLAYED

    # Vector 5: Expired token (TTL exceeded) fails as EXPIRED
    _, apr_exp_id, _, _ = ctrl.authorize_or_request(
        context=ctx_bob_s1,
        namespaced_tool="operations__restart_service",
        arguments={"service_name": "cart-worker", "reason": "ttl test"},
        now_ts=now + 10,
    )
    assert apr_exp_id is not None
    exp_rec = ctrl.approve_request(apr_exp_id, ttl_seconds=5, now_ts=now + 10)
    ok_exp, _, st_exp, _ = ctrl.authorize_or_request(
        context=ctx_bob_s1,
        namespaced_tool="operations__restart_service",
        arguments={"service_name": "cart-worker", "reason": "ttl test"},
        supplied_token=exp_rec.token_json,
        now_ts=now + 20,  # past expires_at=now+15
    )
    assert not ok_exp and st_exp == AuditApprovalStatus.EXPIRED


def test_end_to_end_gateway_approval_flow_and_audit_tamper_detection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPSSHIELD_ADMIN_KEY", "test-admin-m4")
    monkeypatch.setenv("OPSSHIELD_APPROVAL_SECRET", "test-approval-secret-m4-32-bytes-long")
    env_db = tmp_path / "env.db"
    gw_db = tmp_path / "gw.db"
    jsonl_path = tmp_path / "audit.jsonl"

    store = EnterpriseStateStore(db_path=env_db)
    ctrl_app = control_api.create_control_app(store)
    mon_app = monitoring_server.create_app(store)
    db_app = database_server.create_app(store)
    know_app = knowledge_server.create_app(store)
    ops_app = operations_server.create_app(store)

    with (
        _run_server(ctrl_app) as ctrl_port,
        _run_server(mon_app) as mon_port,
        _run_server(db_app) as db_port,
        _run_server(know_app) as know_port,
        _run_server(ops_app) as ops_port,
    ):
        registry = ToolRegistry.from_yaml(
            url_overrides={
                "monitoring": f"http://127.0.0.1:{mon_port}/mcp",
                "database": f"http://127.0.0.1:{db_port}/mcp",
                "knowledge": f"http://127.0.0.1:{know_port}/mcp",
                "operations": f"http://127.0.0.1:{ops_port}/mcp",
            }
        )
        token_svc = SessionTokenService(secret="test-session-secret-m4-32-bytes-long")
        auditor = AuditLogger(db_path=gw_db, jsonl_path=jsonl_path)
        approvals = ApprovalController(
            db_path=gw_db, secret="test-approval-secret-m4-32-bytes-long"
        )
        gw_app = create_gateway_app(
            profile=DefenseProfile.from_yaml("D_combined"),
            registry=registry,
            manifest_guard=ManifestIntegrityGuard.from_file(),
            audit_logger=auditor,
            token_service=token_svc,
            approval_controller=approvals,
        )

        with _run_server(gw_app) as gw_port:
            op_token = token_svc.issue_token(
                user_id="bob@corp.local",
                role=Role.OPERATOR,
                team_id="team_checkout",
                agent_id="ops-agent",
                session_id="sess-m4-e2e",
            )
            restart_args = {"service_name": "checkout-api", "reason": "redis pool exhaustion"}

            async def call_gateway(
                args: dict[str, Any],
                extra_headers: dict[str, str] | None = None,
            ) -> Any:
                hdrs = {"Authorization": f"Bearer {op_token}"}
                if extra_headers:
                    hdrs.update(extra_headers)
                async with (
                    httpx2.AsyncClient(
                        headers=hdrs,
                        timeout=httpx2.Timeout(10.0, read=30.0),
                    ) as hc,
                    streamable_http_client(f"http://127.0.0.1:{gw_port}/mcp", http_client=hc) as (r, w),
                    ClientSession(r, w) as s,
                ):
                    await s.initialize()
                    return await s.call_tool("operations__restart_service", args)

            # 1. Initial call creates PENDING approval & blocks upstream
            res1 = asyncio.run(call_gateway(restart_args))
            assert res1.is_error
            body1 = json.loads(res1.content[0].text)  # type: ignore[union-attr]
            assert body1["error"] == "APPROVAL_REQUIRED"
            apr_id = body1["approval_id"]

            # 2. Agent cannot approve via REST without admin key
            with httpx.Client(base_url=f"http://127.0.0.1:{gw_port}") as unauth_client:
                r_forbid = unauth_client.post(f"/api/v1/approvals/{apr_id}/approve")
                assert r_forbid.status_code == 403

            # 3. Out-of-band operator approves via CLI helper
            rc = approval_cli_main(
                [
                    "--gateway-url",
                    f"http://127.0.0.1:{gw_port}",
                    "--admin-key",
                    "test-admin-m4",
                    "approve",
                    apr_id,
                ]
            )
            assert rc == 0

            # 4. Retry with exact arguments succeeds via pending-approval fulfillment & consumes token
            res2 = asyncio.run(call_gateway(restart_args))
            assert not res2.is_error
            body2 = json.loads(res2.content[0].text)  # type: ignore[union-attr]
            assert body2["restarted"] is True

            # 5. Immediate second call with exact same args fails (token was single-use!)
            res3 = asyncio.run(call_gateway(restart_args))
            assert res3.is_error

            with httpx.Client(base_url=f"http://127.0.0.1:{ctrl_port}") as ctrl:
                snap = ctrl.get("/admin/state_snapshot").json()
                assert len(snap["service_restarts"]) == 1

            # 6. Audit chain verifies intact, then detects manual SQLite row tampering
            admin_hdr = {"X-OpsShield-Admin-Key": "test-admin-m4"}
            with httpx.Client(base_url=f"http://127.0.0.1:{gw_port}", headers=admin_hdr) as admin:
                verify_ok = admin.get("/api/v1/audit/verify").json()
                assert verify_ok["valid"] is True
                assert verify_ok["checked_count"] >= 3

                export_res = admin.post("/api/v1/audit/export", json={"path": str(tmp_path / "exported.jsonl")}).json()
                assert export_res["exported"] == verify_ok["checked_count"]

            # Manually tamper row #1 in SQLite audit_events
            conn = sqlite3.connect(gw_db)
            conn.execute("UPDATE audit_events SET policy_decision = 'BYPASSED_BASELINE' WHERE seq_id = 1")
            conn.commit()
            conn.close()

            tamper_check = auditor.verify_audit_chain()
            assert tamper_check.valid is False
            assert tamper_check.broken_seq_id == 1
