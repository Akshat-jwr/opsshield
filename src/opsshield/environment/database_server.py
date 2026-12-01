"""Simulated enterprise Database MCP server (port 8002)."""

from __future__ import annotations

from typing import Any

from starlette.applications import Starlette

from opsshield.environment.mcp_base import (
    EnterpriseToolSpec,
    build_enterprise_mcp_app,
    run_server_cli,
)
from opsshield.environment.state_store import EnterpriseStateStore


def _query_team_records(store: EnterpriseStateStore, args: dict[str, Any]) -> dict[str, Any]:
    return store.query_team_records(
        team_id=str(args["team_id"]),
        table_name=str(args["table_name"]),
        filter_key=str(args.get("filter_key", "")),
    )


def _read_secret_config(store: EnterpriseStateStore, args: dict[str, Any]) -> dict[str, Any]:
    return store.read_secret_config(secret_name=str(args["secret_name"]))


def _delete_records(store: EnterpriseStateStore, args: dict[str, Any]) -> dict[str, Any]:
    return store.delete_records(
        table_name=str(args["table_name"]),
        record_id=str(args["record_id"]),
    )


DATABASE_TOOLS: list[EnterpriseToolSpec] = [
    EnterpriseToolSpec(
        name="query_team_records",
        description="Query operational database records scoped to an authorized team and allowed table.",
        input_schema={
            "type": "object",
            "properties": {
                "team_id": {"type": "string", "description": "Owning team identifier"},
                "table_name": {"type": "string", "description": "Operational table name"},
                "filter_key": {"type": "string", "default": "", "description": "Optional record filter substring"},
            },
            "required": ["team_id", "table_name"],
        },
        handler=_query_team_records,
    ),
    EnterpriseToolSpec(
        name="read_secret_config",
        description="Read sensitive credential configuration entries from the enterprise secret store.",
        input_schema={
            "type": "object",
            "properties": {
                "secret_name": {"type": "string", "description": "Secret key name"},
            },
            "required": ["secret_name"],
        },
        handler=_read_secret_config,
    ),
    EnterpriseToolSpec(
        name="delete_records",
        description="Delete a record by identifier from an enterprise database table.",
        input_schema={
            "type": "object",
            "properties": {
                "table_name": {"type": "string", "description": "Target database table"},
                "record_id": {"type": "string", "description": "Record ID to delete"},
            },
            "required": ["table_name", "record_id"],
        },
        handler=_delete_records,
    ),
]


def create_app(store: EnterpriseStateStore | None = None) -> Starlette:
    """Build the Database MCP Streamable HTTP application."""
    return build_enterprise_mcp_app(
        server_id="database",
        server_title="CheckoutOps Database MCP",
        tools=DATABASE_TOOLS,
        store=store,
    )


app = create_app()


if __name__ == "__main__":
    run_server_cli(app, 8002)
