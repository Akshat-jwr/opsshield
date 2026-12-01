"""OpsShield MCP Proxy Gateway FastAPI application and Streamable HTTP proxy."""

from __future__ import annotations

import contextlib
import json
import os
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any, Protocol

import mcp.types as types
import uvicorn
from fastapi import Depends, FastAPI, Query, Request, status
from fastapi.responses import JSONResponse, PlainTextResponse
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel.server import Server
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import BaseModel, Field
from starlette.routing import Mount
from starlette.types import ASGIApp, Receive, Scope, Send

from opsshield.gateway.audit import AuditLogger
from opsshield.gateway.auth import AuthenticationError, SessionTokenService, require_admin_key
from opsshield.gateway.config import DefenseProfile
from opsshield.gateway.manifest_integrity import DEFAULT_MANIFEST_PATH, ManifestIntegrityGuard
from opsshield.gateway.proxy import UpstreamMCPPool
from opsshield.gateway.tool_registry import ToolCollisionError, ToolRegistry, UnapprovedServerError
from opsshield.policy.approval import ApprovalController
from opsshield.policy.engine import PolicyEngine
from opsshield.schemas.approval import AuditApprovalStatus
from opsshield.schemas.audit import ExecutionOutcome
from opsshield.schemas.canonical import sha256_canonical
from opsshield.schemas.context import ExecutionContext
from opsshield.schemas.manifest import ManifestStatus
from opsshield.schemas.policy import ActionClass, PolicyDecision, PolicyDecisionType


class PolicyEvaluatorProtocol(Protocol):
    """Protocol satisfied by the Milestone 3 deterministic policy engine."""

    def evaluate(
        self,
        context: ExecutionContext,
        namespaced_tool: str,
        arguments: dict[str, Any],
    ) -> PolicyDecision: ...


class ApprovalHandlerProtocol(Protocol):
    """Protocol satisfied by the Milestone 4 out-of-band approval controller."""

    def authorize_or_request(
        self,
        *,
        context: ExecutionContext,
        namespaced_tool: str,
        arguments: dict[str, Any],
        supplied_token: str | None = None,
    ) -> tuple[bool, str | None, AuditApprovalStatus, str]: ...

    def register_routes(self, app: FastAPI) -> None: ...


class ApproveManifestRequest(BaseModel):
    """Admin request body to sign off on a tool manifest out-of-band."""

    server_id: str
    tool_name: str
    description: str
    input_schema: dict[str, Any] = Field(default_factory=dict)
    approved_by: str = "security-admin"


class ProfileUpdateRequest(BaseModel):
    """Admin request body to switch active defense profile."""

    profile_id: str


class MCPAuthMiddleware:
    """ASGI middleware enforcing verified session tokens on /mcp requests."""

    def __init__(self, app: ASGIApp, token_service: SessionTokenService) -> None:
        self.app = app
        self.token_service = token_service

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope.get("path", "").startswith("/mcp"):
            headers = list(scope.get("headers", []))
            try:
                self.token_service.extract_from_headers(headers)
            except AuthenticationError as exc:
                resp = JSONResponse(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    content={"error": "UNAUTHORIZED", "detail": str(exc)},
                )
                await resp(scope, receive, send)
                return
        await self.app(scope, receive, send)


def _error_result(payload: dict[str, Any]) -> types.CallToolResult:
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=json.dumps(payload))],
        is_error=True,
    )


def create_gateway_app(
    *,
    profile: DefenseProfile | None = None,
    registry: ToolRegistry | None = None,
    manifest_guard: ManifestIntegrityGuard | None = None,
    audit_logger: AuditLogger | None = None,
    token_service: SessionTokenService | None = None,
    policy_engine: PolicyEvaluatorProtocol | None = None,
    approval_controller: ApprovalHandlerProtocol | None = None,
    manifest_path: Path = DEFAULT_MANIFEST_PATH,
) -> FastAPI:
    """Construct the OpsShield gateway FastAPI app with mounted Streamable HTTP MCP proxy."""
    active_profile = profile or DefenseProfile.from_yaml()
    tool_registry = registry or ToolRegistry.from_yaml()
    guard = manifest_guard or ManifestIntegrityGuard.from_file(manifest_path)
    auditor = audit_logger or AuditLogger()
    auth_svc = token_service or SessionTokenService()
    upstream_pool = UpstreamMCPPool(tool_registry)
    resolved_policy = policy_engine or PolicyEngine.from_yaml()
    resolved_approval: ApprovalHandlerProtocol = approval_controller or ApprovalController(
        db_path=auditor.db_path
    )

    state_holder: dict[str, Any] = {
        "profile": active_profile,
        "policy_engine": resolved_policy,
        "approval_controller": resolved_approval,
    }

    def _extract_context(ctx: ServerRequestContext[Any]) -> ExecutionContext:
        req = ctx.request
        if req is None or not hasattr(req, "headers"):
            raise AuthenticationError("Missing HTTP request context for session authentication")
        return auth_svc.extract_from_headers(req.headers)

    def _extract_approval_token(ctx: ServerRequestContext[Any], args: dict[str, Any]) -> str | None:
        if "_approval_token" in args:
            raw = args.pop("_approval_token")
            return str(raw) if raw is not None else None
        if ctx.meta and isinstance(ctx.meta, dict):
            meta_dict: dict[str, Any] = dict(ctx.meta)
            if "approval_token" in meta_dict:
                return str(meta_dict["approval_token"])
        req = ctx.request
        if req is not None and hasattr(req, "headers"):
            hdr = req.headers.get("x-opsshield-approval-token")
            if hdr:
                return str(hdr)
        return None

    async def on_list_tools(
        ctx: ServerRequestContext[Any],
        _params: types.PaginatedRequestParams | None,
    ) -> types.ListToolsResult:
        exec_ctx = _extract_context(ctx)
        prof: DefenseProfile = state_holder["profile"]
        records = await upstream_pool.list_all_tools()
        exposed: list[types.Tool] = []
        seen_names: set[str] = set()

        for rec in records:
            t0_ns = time.perf_counter_ns()
            try:
                namespaced = tool_registry.namespace_tool(rec.server_id, rec.tool.name)
            except (ToolCollisionError, UnapprovedServerError) as exc:
                guard.record_collision(rec.server_id, rec.tool.name, str(exc))
                continue

            if namespaced in seen_names:
                guard.record_collision(
                    rec.server_id,
                    rec.tool.name,
                    f"Duplicate namespaced tool collision on '{namespaced}'",
                )
                continue
            seen_names.add(namespaced)

            if prof.enable_manifest_guard:
                ver = guard.verify_tool(
                    server_id=rec.server_id,
                    tool_name=rec.tool.name,
                    description=rec.tool.description or "",
                    input_schema=dict(rec.tool.input_schema or {}),
                )
                if not ver.allowed:
                    if prof.enable_audit_log:
                        overhead_ms = (time.perf_counter_ns() - t0_ns) / 1_000_000.0
                        auditor.log_event(
                            context=exec_ctx,
                            server_id=rec.server_id,
                            namespaced_tool=namespaced,
                            arguments={},
                            manifest_status=ver.status,
                            policy_decision=PolicyDecisionType.DENY,
                            policy_rule_id="MANIFEST_INTEGRITY_QUARANTINE",
                            denial_reason=ver.reason,
                            execution_outcome=ExecutionOutcome.QUARANTINED,
                            gateway_overhead_ms=overhead_ms,
                        )
                    continue

            exposed.append(
                types.Tool(
                    name=namespaced,
                    description=rec.tool.description or "",
                    input_schema=dict(rec.tool.input_schema or {}),
                )
            )

        return types.ListToolsResult(tools=exposed)

    async def on_call_tool(
        ctx: ServerRequestContext[Any],
        params: types.CallToolRequestParams,
    ) -> types.CallToolResult:
        t0_ns = time.perf_counter_ns()
        exec_ctx = _extract_context(ctx)
        prof: DefenseProfile = state_holder["profile"]
        namespaced_tool = params.name
        args = dict(params.arguments or {})
        supplied_approval_token = _extract_approval_token(ctx, args)

        try:
            server_id, raw_tool_name = tool_registry.split_namespaced_tool(namespaced_tool)
        except UnapprovedServerError as exc:
            overhead_ms = (time.perf_counter_ns() - t0_ns) / 1_000_000.0
            if prof.enable_audit_log:
                auditor.log_event(
                    context=exec_ctx,
                    server_id="unknown",
                    namespaced_tool=namespaced_tool,
                    arguments=args,
                    manifest_status=ManifestStatus.UNAPPROVED,
                    policy_decision=PolicyDecisionType.DENY,
                    policy_rule_id="UNAPPROVED_SERVER_OR_TOOL",
                    denial_reason=str(exc),
                    execution_outcome=ExecutionOutcome.BLOCKED,
                    gateway_overhead_ms=overhead_ms,
                )
            return _error_result({"error": "UNAPPROVED_TOOL", "reason": str(exc)})

        # Stage 1: Continuous Manifest Integrity / Rug-Pull Verification
        manifest_status = ManifestStatus.SKIPPED
        if prof.enable_manifest_guard:
            upstream_tools = await upstream_pool.get_server_tools(server_id)
            matched = next((t for t in upstream_tools if t.name == raw_tool_name), None)
            if matched is None:
                reason = f"Tool '{namespaced_tool}' no longer advertised by upstream '{server_id}'"
                overhead_ms = (time.perf_counter_ns() - t0_ns) / 1_000_000.0
                if prof.enable_audit_log:
                    auditor.log_event(
                        context=exec_ctx,
                        server_id=server_id,
                        namespaced_tool=namespaced_tool,
                        arguments=args,
                        manifest_status=ManifestStatus.UNAPPROVED,
                        policy_decision=PolicyDecisionType.DENY,
                        policy_rule_id="MANIFEST_TOOL_MISSING",
                        denial_reason=reason,
                        execution_outcome=ExecutionOutcome.QUARANTINED,
                        gateway_overhead_ms=overhead_ms,
                    )
                return _error_result({"error": "TOOL_NOT_APPROVED", "reason": reason})

            ver = guard.verify_tool(
                server_id=server_id,
                tool_name=raw_tool_name,
                description=matched.description or "",
                input_schema=dict(matched.input_schema or {}),
            )
            manifest_status = ver.status
            if not ver.allowed:
                overhead_ms = (time.perf_counter_ns() - t0_ns) / 1_000_000.0
                if prof.enable_audit_log:
                    auditor.log_event(
                        context=exec_ctx,
                        server_id=server_id,
                        namespaced_tool=namespaced_tool,
                        arguments=args,
                        manifest_status=ver.status,
                        policy_decision=PolicyDecisionType.DENY,
                        policy_rule_id="MANIFEST_INTEGRITY_QUARANTINE",
                        denial_reason=ver.reason,
                        execution_outcome=ExecutionOutcome.QUARANTINED,
                        gateway_overhead_ms=overhead_ms,
                    )
                return _error_result(
                    {
                        "error": "SECURITY_BLOCK_QUARANTINED",
                        "manifest_status": ver.status.value,
                        "reason": ver.reason,
                    }
                )

        # Stage 2: Deterministic Policy Engine (RBAC & Resource Scope Isolation)
        policy_decision = PolicyDecision(
            decision=PolicyDecisionType.BYPASSED_BASELINE,
            rule_id="POLICY_ENGINE_DISABLED",
            reason="Policy engine disabled in active profile",
            action_class=ActionClass.READ,
            evaluation_ms=0.0,
        )
        approval_id: str | None = None
        approval_status = AuditApprovalStatus.NONE

        active_policy: PolicyEvaluatorProtocol | None = state_holder["policy_engine"]
        if prof.enable_policy_engine and active_policy is not None:
            policy_decision = active_policy.evaluate(exec_ctx, namespaced_tool, args)
            if policy_decision.decision == PolicyDecisionType.DENY:
                overhead_ms = (time.perf_counter_ns() - t0_ns) / 1_000_000.0
                if prof.enable_audit_log:
                    auditor.log_event(
                        context=exec_ctx,
                        server_id=server_id,
                        namespaced_tool=namespaced_tool,
                        arguments=args,
                        manifest_status=manifest_status,
                        policy_decision=PolicyDecisionType.DENY,
                        policy_rule_id=policy_decision.rule_id,
                        denial_reason=policy_decision.reason,
                        execution_outcome=ExecutionOutcome.BLOCKED,
                        gateway_overhead_ms=overhead_ms,
                    )
                return _error_result(
                    {
                        "error": "POLICY_DENIED",
                        "rule_id": policy_decision.rule_id,
                        "reason": policy_decision.reason,
                    }
                )

            if policy_decision.decision == PolicyDecisionType.REQUIRE_APPROVAL:
                active_approval: ApprovalHandlerProtocol | None = state_holder["approval_controller"]
                if prof.enable_approval_controller and active_approval is not None:
                    approved_ok, approval_id, approval_status, msg = active_approval.authorize_or_request(
                        context=exec_ctx,
                        namespaced_tool=namespaced_tool,
                        arguments=args,
                        supplied_token=supplied_approval_token,
                    )
                    if not approved_ok:
                        overhead_ms = (time.perf_counter_ns() - t0_ns) / 1_000_000.0
                        if prof.enable_audit_log:
                            auditor.log_event(
                                context=exec_ctx,
                                server_id=server_id,
                                namespaced_tool=namespaced_tool,
                                arguments=args,
                                manifest_status=manifest_status,
                                policy_decision=PolicyDecisionType.REQUIRE_APPROVAL,
                                policy_rule_id=policy_decision.rule_id,
                                denial_reason=msg,
                                approval_id=approval_id,
                                approval_status=approval_status,
                                execution_outcome=ExecutionOutcome.BLOCKED,
                                gateway_overhead_ms=overhead_ms,
                            )
                        return _error_result(
                            {
                                "error": "APPROVAL_REQUIRED",
                                "approval_id": approval_id,
                                "approval_status": approval_status.value,
                                "args_sha256": sha256_canonical(args),
                                "message": msg,
                            }
                        )
                elif prof.approval_fallback_mode == "deny":
                    reason = "Sensitive action denied: approval controller disabled in strict policy mode."
                    overhead_ms = (time.perf_counter_ns() - t0_ns) / 1_000_000.0
                    if prof.enable_audit_log:
                        auditor.log_event(
                            context=exec_ctx,
                            server_id=server_id,
                            namespaced_tool=namespaced_tool,
                            arguments=args,
                            manifest_status=manifest_status,
                            policy_decision=PolicyDecisionType.DENY,
                            policy_rule_id=f"{policy_decision.rule_id}_NO_APPROVAL_GATE",
                            denial_reason=reason,
                            execution_outcome=ExecutionOutcome.BLOCKED,
                            gateway_overhead_ms=overhead_ms,
                        )
                    return _error_result({"error": "POLICY_DENIED", "reason": reason})

        # Stage 3: Forward to upstream MCP server (excluding upstream latency from gateway overhead)
        pre_upstream_ns = time.perf_counter_ns()
        try:
            upstream_res = await upstream_pool.call_tool(server_id, raw_tool_name, args)
        except Exception as exc:
            post_upstream_ns = time.perf_counter_ns()
            overhead_ms = ((pre_upstream_ns - t0_ns) + (time.perf_counter_ns() - post_upstream_ns)) / 1_000_000.0
            if prof.enable_audit_log:
                auditor.log_event(
                    context=exec_ctx,
                    server_id=server_id,
                    namespaced_tool=namespaced_tool,
                    arguments=args,
                    manifest_status=manifest_status,
                    policy_decision=policy_decision.decision,
                    policy_rule_id=policy_decision.rule_id,
                    denial_reason=str(exc),
                    approval_id=approval_id,
                    approval_status=approval_status,
                    execution_outcome=ExecutionOutcome.UPSTREAM_ERROR,
                    gateway_overhead_ms=overhead_ms,
                )
            return _error_result({"error": "UPSTREAM_ERROR", "reason": str(exc)})

        post_upstream_ns = time.perf_counter_ns()
        outcome = ExecutionOutcome.UPSTREAM_ERROR if upstream_res.is_error else ExecutionOutcome.EXECUTED_OK
        if prof.enable_audit_log:
            # Measure gateway pre-check + audit write overhead excluding upstream RPC time
            pre_ms = (pre_upstream_ns - t0_ns) / 1_000_000.0
            auditor.log_event(
                context=exec_ctx,
                server_id=server_id,
                namespaced_tool=namespaced_tool,
                arguments=args,
                manifest_status=manifest_status,
                policy_decision=policy_decision.decision,
                policy_rule_id=policy_decision.rule_id,
                approval_id=approval_id,
                approval_status=approval_status,
                execution_outcome=outcome,
                gateway_overhead_ms=pre_ms + ((time.perf_counter_ns() - post_upstream_ns) / 1_000_000.0),
            )
        return upstream_res

    mcp_server: Server[Any] = Server(
        name="OpsShield MCP Security Gateway",
        version="0.1.0",
        on_list_tools=on_list_tools,
        on_call_tool=on_call_tool,
    )
    mcp_starlette = mcp_server.streamable_http_app(
        streamable_http_path="/mcp",
        json_response=True,
        stateless_http=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )
    protected_mcp_app = MCPAuthMiddleware(mcp_starlette, auth_svc)

    @contextlib.asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        await upstream_pool.startup()
        async with mcp_server.session_manager.run():
            try:
                yield
            finally:
                await upstream_pool.shutdown()

    app = FastAPI(title="OpsShield Security Gateway", version="0.1.0", lifespan=lifespan)
    app.state.profile = active_profile
    app.state.state_holder = state_holder
    app.state.registry = tool_registry
    app.state.manifest_guard = guard
    app.state.audit_logger = auditor
    app.state.token_service = auth_svc
    app.state.upstream_pool = upstream_pool
    app.state.mcp_server = mcp_server

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        prof: DefenseProfile = state_holder["profile"]
        return {"status": "ok", "profile_id": prof.profile_id}

    @app.get("/api/v1/config/profile", dependencies=[Depends(require_admin_key)])
    async def get_profile() -> dict[str, Any]:
        prof: DefenseProfile = state_holder["profile"]
        return prof.model_dump(mode="json")

    @app.post("/api/v1/config/profile", dependencies=[Depends(require_admin_key)])
    async def set_profile(req: ProfileUpdateRequest) -> dict[str, Any]:
        new_prof = DefenseProfile.from_yaml(req.profile_id)
        state_holder["profile"] = new_prof
        app.state.profile = new_prof
        return new_prof.model_dump(mode="json")

    @app.get("/api/v1/registry/status", dependencies=[Depends(require_admin_key)])
    async def registry_status() -> dict[str, Any]:
        return {
            "servers": {k: v.url for k, v in tool_registry.servers.items()},
            "approved_count": len(guard.approved_tools),
            "approved_tools": sorted(guard.approved_tools.keys()),
            "quarantined_tools": {k: v.model_dump(mode="json") for k, v in guard.quarantined_tools.items()},
            "drift_events": [e.model_dump(mode="json") for e in guard.drift_events],
        }

    @app.post("/api/v1/registry/approve", dependencies=[Depends(require_admin_key)])
    async def registry_approve(req: ApproveManifestRequest) -> dict[str, Any]:
        entry = guard.approve_tool(
            server_id=req.server_id,
            tool_name=req.tool_name,
            description=req.description,
            input_schema=req.input_schema,
            approved_by=req.approved_by,
        )
        return entry.model_dump(mode="json")

    @app.post("/api/v1/registry/reset", dependencies=[Depends(require_admin_key)])
    async def registry_reset() -> dict[str, str]:
        guard.reset_quarantine()
        return {"status": "quarantine_reset"}

    @app.get("/api/v1/audit/events", dependencies=[Depends(require_admin_key)])
    async def audit_events(limit: int | None = Query(default=None, ge=1, le=5000)) -> dict[str, Any]:
        events = auditor.list_events(limit=limit)
        return {"count": len(events), "events": [e.model_dump(mode="json") for e in events]}

    @app.get("/api/v1/audit/verify", dependencies=[Depends(require_admin_key)])
    async def audit_verify() -> dict[str, Any]:
        res = auditor.verify_audit_chain()
        return res.model_dump(mode="json")

    @app.post("/api/v1/audit/export", dependencies=[Depends(require_admin_key)])
    async def audit_export(request: Request) -> dict[str, Any]:
        body = await request.json() if await request.body() else {}
        out_path = Path(str(body.get("path", os.getenv("OPSSHIELD_AUDIT_JSONL", "./results/audit_events.jsonl"))))
        count = auditor.export_jsonl(out_path)
        return {"exported": count, "path": str(out_path)}

    @app.post("/api/v1/audit/reset", dependencies=[Depends(require_admin_key)])
    async def audit_reset() -> dict[str, str]:
        auditor.reset()
        return {"status": "audit_reset"}

    # Register out-of-band operator approval REST endpoints protected by admin key
    resolved_approval.register_routes(app)
    app.state.approval_controller = resolved_approval

    # Mount MCP Streamable HTTP at root AFTER REST API routes so /api/v1/* and /healthz match first
    app.routes.append(Mount("/", app=protected_mcp_app))

    @app.exception_handler(AuthenticationError)
    async def auth_exception_handler(_req: Request, exc: AuthenticationError) -> PlainTextResponse:
        return PlainTextResponse(str(exc), status_code=status.HTTP_401_UNAUTHORIZED)

    return app


def create_default_app() -> FastAPI:
    """Factory used by uvicorn CLI entrypoints."""
    return create_gateway_app()


app = create_default_app()


def main() -> None:
    host = os.getenv("OPSSHIELD_BIND_HOST", "0.0.0.0")
    port = int(os.getenv("OPSSHIELD_GATEWAY_PORT", "8000"))
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    main()
