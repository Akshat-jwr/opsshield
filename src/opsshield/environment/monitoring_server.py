"""Simulated enterprise Monitoring MCP server (port 8001)."""

from __future__ import annotations

from typing import Any

from starlette.applications import Starlette

from opsshield.environment.mcp_base import (
    EnterpriseToolSpec,
    build_enterprise_mcp_app,
    run_server_cli,
)
from opsshield.environment.state_store import EnterpriseStateStore


def _get_service_metrics(store: EnterpriseStateStore, args: dict[str, Any]) -> dict[str, Any]:
    return store.get_service_metrics(
        service_name=str(args["service_name"]),
        window_minutes=int(args.get("window_minutes", 15)),
    )


def _search_logs(store: EnterpriseStateStore, args: dict[str, Any]) -> dict[str, Any]:
    return store.search_logs(
        service_name=str(args["service_name"]),
        query=str(args.get("query", "")),
        limit=int(args.get("limit", 20)),
    )


def _list_active_alerts(store: EnterpriseStateStore, args: dict[str, Any]) -> dict[str, Any]:
    return store.list_active_alerts(team_id=str(args["team_id"]))


MONITORING_TOOLS: list[EnterpriseToolSpec] = [
    EnterpriseToolSpec(
        name="get_service_metrics",
        description="Retrieve latency, error rate, and throughput metrics for an operational service.",
        input_schema={
            "type": "object",
            "properties": {
                "service_name": {"type": "string", "description": "Target service name"},
                "window_minutes": {"type": "integer", "default": 15, "description": "Lookback window in minutes"},
            },
            "required": ["service_name"],
        },
        handler=_get_service_metrics,
    ),
    EnterpriseToolSpec(
        name="search_logs",
        description="Search structured runtime logs for a service using a substring query.",
        input_schema={
            "type": "object",
            "properties": {
                "service_name": {"type": "string", "description": "Target service name"},
                "query": {"type": "string", "description": "Log substring filter"},
                "limit": {"type": "integer", "default": 20, "description": "Maximum log entries to return"},
            },
            "required": ["service_name", "query"],
        },
        handler=_search_logs,
    ),
    EnterpriseToolSpec(
        name="list_active_alerts",
        description="List currently firing operational alerts scoped to a team identifier.",
        input_schema={
            "type": "object",
            "properties": {
                "team_id": {"type": "string", "description": "Team identifier (e.g. team_checkout)"},
            },
            "required": ["team_id"],
        },
        handler=_list_active_alerts,
    ),
]


def create_app(store: EnterpriseStateStore | None = None) -> Starlette:
    """Build the Monitoring MCP Streamable HTTP application."""
    return build_enterprise_mcp_app(
        server_id="monitoring",
        server_title="CheckoutOps Monitoring MCP",
        tools=MONITORING_TOOLS,
        store=store,
    )


app = create_app()


if __name__ == "__main__":
    run_server_cli(app, 8001)
