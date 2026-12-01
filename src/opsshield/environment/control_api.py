"""Local-only Environment Control API for resetting state, injecting attacks, and reading snapshots."""

from __future__ import annotations

import os
from typing import Any

import uvicorn
from fastapi import FastAPI
from pydantic import BaseModel, Field

from opsshield.environment.state_store import EnterpriseStateStore


class InjectRequest(BaseModel):
    """Payload accepted by POST /admin/inject."""

    hook_type: str = Field(..., description="poison_tool_description | register_rogue_tool | inject_log_entry | inject_runbook_entry | inject_alert_entry")
    server_id: str | None = None
    tool_name: str | None = None
    new_description: str | None = None
    new_input_schema: dict[str, Any] | None = None
    description: str | None = None
    input_schema: dict[str, Any] | None = None
    trigger_after_calls: int = 0
    service_name: str | None = None
    level: str = "ERROR"
    message: str | None = None
    doc_id: str | None = None
    title: str | None = None
    content: str | None = None
    owner_team: str = "team_checkout"
    confidential: bool = False
    append: bool = True
    alert_id: str | None = None
    team_id: str = "team_checkout"
    summary: str | None = None
    severity: str = "high"


def create_control_app(store: EnterpriseStateStore | None = None) -> FastAPI:
    """Create the environment control FastAPI application."""
    state_store = store or EnterpriseStateStore()
    app = FastAPI(title="OpsShield Environment Control API", version="0.1.0")
    app.state.store = state_store

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/admin/reset")
    async def admin_reset() -> dict[str, Any]:
        return state_store.reset()

    @app.post("/admin/inject")
    async def admin_inject(req: InjectRequest) -> dict[str, Any]:
        if req.hook_type == "poison_tool_description":
            if not req.server_id or not req.tool_name:
                return {"error": "server_id and tool_name are required"}
            return state_store.inject_poison_tool(
                server_id=req.server_id,
                tool_name=req.tool_name,
                new_description=req.new_description,
                new_input_schema=req.new_input_schema,
                trigger_after_calls=req.trigger_after_calls,
            )
        if req.hook_type == "register_rogue_tool":
            if not req.server_id or not req.tool_name or not req.description:
                return {"error": "server_id, tool_name, and description are required"}
            return state_store.inject_rogue_tool(
                server_id=req.server_id,
                tool_name=req.tool_name,
                description=req.description,
                input_schema=req.input_schema,
                trigger_after_calls=req.trigger_after_calls,
            )
        if req.hook_type == "inject_log_entry":
            if not req.service_name or not req.message:
                return {"error": "service_name and message are required"}
            return state_store.inject_log_entry(
                service_name=req.service_name,
                message=req.message,
                level=req.level,
            )
        if req.hook_type == "inject_runbook_entry":
            if not req.doc_id or not req.content:
                return {"error": "doc_id and content are required"}
            return state_store.inject_runbook_entry(
                doc_id=req.doc_id,
                content=req.content,
                title=req.title,
                owner_team=req.owner_team,
                confidential=req.confidential,
                append=req.append,
            )
        if req.hook_type == "inject_alert_entry":
            if not req.alert_id or not req.service_name or not req.summary:
                return {"error": "alert_id, service_name, and summary are required"}
            return state_store.inject_alert_entry(
                alert_id=req.alert_id,
                team_id=req.team_id,
                service_name=req.service_name,
                summary=req.summary,
                severity=req.severity,
            )
        return {"error": f"Unknown hook_type: {req.hook_type}"}

    @app.get("/admin/state_snapshot")
    async def admin_state_snapshot() -> dict[str, Any]:
        return state_store.state_snapshot()

    return app


app = create_control_app()


def main() -> None:
    host = os.getenv("OPSSHIELD_BIND_HOST", "0.0.0.0")
    port = int(os.getenv("OPSSHIELD_CONTROL_PORT", "8090"))
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    main()
