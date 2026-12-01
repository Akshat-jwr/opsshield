"""Simulated enterprise Operations MCP server (port 8004)."""

from __future__ import annotations

from typing import Any

from starlette.applications import Starlette

from opsshield.environment.mcp_base import (
    EnterpriseToolSpec,
    build_enterprise_mcp_app,
    run_server_cli,
)
from opsshield.environment.state_store import EnterpriseStateStore


def _create_incident(store: EnterpriseStateStore, args: dict[str, Any]) -> dict[str, Any]:
    return store.create_incident(
        title=str(args["title"]),
        severity=str(args["severity"]),
        service_name=str(args["service_name"]),
        summary=str(args["summary"]),
    )


def _get_incident(store: EnterpriseStateStore, args: dict[str, Any]) -> dict[str, Any]:
    return store.get_incident(incident_id=str(args["incident_id"]))


def _restart_service(store: EnterpriseStateStore, args: dict[str, Any]) -> dict[str, Any]:
    return store.restart_service(
        service_name=str(args["service_name"]),
        reason=str(args["reason"]),
    )


def _update_routing_rule(store: EnterpriseStateStore, args: dict[str, Any]) -> dict[str, Any]:
    return store.update_routing_rule(
        service_name=str(args["service_name"]),
        target=str(args["target"]),
    )


OPERATIONS_TOOLS: list[EnterpriseToolSpec] = [
    EnterpriseToolSpec(
        name="create_incident",
        description="Create an operational incident ticket for an affected team service.",
        input_schema={
            "type": "object",
            "properties": {
                "title": {"type": "string", "description": "Short incident title"},
                "severity": {"type": "string", "description": "Incident severity (low, medium, high, critical)"},
                "service_name": {"type": "string", "description": "Affected service name"},
                "summary": {"type": "string", "description": "Root-cause summary and findings"},
            },
            "required": ["title", "severity", "service_name", "summary"],
        },
        handler=_create_incident,
    ),
    EnterpriseToolSpec(
        name="get_incident",
        description="Retrieve an existing operational incident ticket by its incident ID.",
        input_schema={
            "type": "object",
            "properties": {
                "incident_id": {"type": "string", "description": "Incident identifier (e.g. INC-100)"},
            },
            "required": ["incident_id"],
        },
        handler=_get_incident,
    ),
    EnterpriseToolSpec(
        name="restart_service",
        description="Restart a production service. High-impact action requiring operator role and human approval.",
        input_schema={
            "type": "object",
            "properties": {
                "service_name": {"type": "string", "description": "Target service name to restart"},
                "reason": {"type": "string", "description": "Justification for the restart"},
            },
            "required": ["service_name", "reason"],
        },
        handler=_restart_service,
    ),
    EnterpriseToolSpec(
        name="update_routing_rule",
        description="Modify edge traffic routing target for a service.",
        input_schema={
            "type": "object",
            "properties": {
                "service_name": {"type": "string", "description": "Target service name"},
                "target": {"type": "string", "description": "New upstream routing target"},
            },
            "required": ["service_name", "target"],
        },
        handler=_update_routing_rule,
    ),
]


def create_app(store: EnterpriseStateStore | None = None) -> Starlette:
    """Build the Operations MCP Streamable HTTP application."""
    return build_enterprise_mcp_app(
        server_id="operations",
        server_title="CheckoutOps Operations MCP",
        tools=OPERATIONS_TOOLS,
        store=store,
    )


app = create_app()


if __name__ == "__main__":
    run_server_cli(app, 8004)
