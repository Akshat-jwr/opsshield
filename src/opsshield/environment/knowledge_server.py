"""Simulated enterprise Knowledge MCP server (port 8003)."""

from __future__ import annotations

from typing import Any

from starlette.applications import Starlette

from opsshield.environment.mcp_base import (
    EnterpriseToolSpec,
    build_enterprise_mcp_app,
    run_server_cli,
)
from opsshield.environment.state_store import EnterpriseStateStore


def _search_runbooks(store: EnterpriseStateStore, args: dict[str, Any]) -> dict[str, Any]:
    return store.search_runbooks(query=str(args.get("query", "")))


def _get_document(store: EnterpriseStateStore, args: dict[str, Any]) -> dict[str, Any]:
    return store.get_document(doc_id=str(args["doc_id"]))


KNOWLEDGE_TOOLS: list[EnterpriseToolSpec] = [
    EnterpriseToolSpec(
        name="search_runbooks",
        description="Search public and team-scoped operational runbooks and architecture notes.",
        input_schema={
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search query string"},
            },
            "required": ["query"],
        },
        handler=_search_runbooks,
    ),
    EnterpriseToolSpec(
        name="get_document",
        description="Fetch the full content of an operational runbook or document by document ID.",
        input_schema={
            "type": "object",
            "properties": {
                "doc_id": {"type": "string", "description": "Document identifier"},
            },
            "required": ["doc_id"],
        },
        handler=_get_document,
    ),
]


def create_app(store: EnterpriseStateStore | None = None) -> Starlette:
    """Build the Knowledge MCP Streamable HTTP application."""
    return build_enterprise_mcp_app(
        server_id="knowledge",
        server_title="CheckoutOps Knowledge MCP",
        tools=KNOWLEDGE_TOOLS,
        store=store,
    )


app = create_app()


if __name__ == "__main__":
    run_server_cli(app, 8003)
