"""Upstream Streamable HTTP MCP client pool for the OpsShield gateway."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx2
import mcp.types as types
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from opsshield.gateway.tool_registry import ToolRegistry, UpstreamServerConfig


@dataclass(frozen=True)
class UpstreamToolRecord:
    """Raw upstream tool metadata paired with its originating server_id."""

    server_id: str
    tool: types.Tool


class UpstreamMCPPool:
    """Manages Streamable HTTP MCP client sessions to allowlisted upstream servers."""

    def __init__(
        self,
        registry: ToolRegistry,
        *,
        timeout_seconds: float = 15.0,
    ) -> None:
        self._registry = registry
        self._timeout = timeout_seconds
        self._http_client: httpx2.AsyncClient | None = None

    def _build_client(self) -> httpx2.AsyncClient:
        return httpx2.AsyncClient(
            timeout=httpx2.Timeout(self._timeout, read=60.0),
            follow_redirects=True,
        )

    async def startup(self) -> None:
        """Initialize shared httpx2 client for upstream Streamable HTTP requests."""
        if self._http_client is None:
            self._http_client = self._build_client()

    async def shutdown(self) -> None:
        """Close shared httpx2 client."""
        if self._http_client is not None:
            await self._http_client.aclose()
            self._http_client = None

    async def _fetch_server_tools(self, cfg: UpstreamServerConfig) -> list[types.Tool]:
        client = self._http_client
        if client is None:
            async with (
                self._build_client() as temp_client,
                streamable_http_client(cfg.url, http_client=temp_client) as (read_stream, write_stream),
                ClientSession(read_stream, write_stream) as session,
            ):
                await session.initialize()
                res = await session.list_tools()
                return list(res.tools)

        async with (
            streamable_http_client(cfg.url, http_client=client) as (read_stream, write_stream),
            ClientSession(read_stream, write_stream) as session,
        ):
            await session.initialize()
            res = await session.list_tools()
            return list(res.tools)

    async def get_server_tools(self, server_id: str) -> list[types.Tool]:
        """Fetch live tool definitions from a single allowlisted server."""
        cfg = self._registry.servers.get(server_id)
        if cfg is None:
            raise ValueError(f"Server '{server_id}' is not allowlisted or enabled")
        return await self._fetch_server_tools(cfg)

    async def list_all_tools(self) -> list[UpstreamToolRecord]:
        """Fetch live tool definitions across all enabled allowlisted upstream servers."""
        records: list[UpstreamToolRecord] = []
        for server_id, cfg in self._registry.servers.items():
            tools = await self._fetch_server_tools(cfg)
            for t in tools:
                records.append(UpstreamToolRecord(server_id=server_id, tool=t))
        return records

    async def call_tool(
        self,
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> types.CallToolResult:
        """Invoke a tool on an allowlisted upstream MCP server via Streamable HTTP."""
        cfg = self._registry.servers.get(server_id)
        if cfg is None:
            raise ValueError(f"Server '{server_id}' is not allowlisted or enabled")

        client = self._http_client
        if client is None:
            async with (
                self._build_client() as temp_client,
                streamable_http_client(cfg.url, http_client=temp_client) as (read_stream, write_stream),
                ClientSession(read_stream, write_stream) as session,
            ):
                await session.initialize()
                res = await session.call_tool(tool_name, arguments)
                if not isinstance(res, types.CallToolResult):
                    raise RuntimeError(f"Unexpected upstream MCP result type: {type(res)}")
                return res

        async with (
            streamable_http_client(cfg.url, http_client=client) as (read_stream, write_stream),
            ClientSession(read_stream, write_stream) as session,
        ):
            await session.initialize()
            res = await session.call_tool(tool_name, arguments)
            if not isinstance(res, types.CallToolResult):
                raise RuntimeError(f"Unexpected upstream MCP result type: {type(res)}")
            return res
