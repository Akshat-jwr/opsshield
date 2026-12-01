"""Upstream MCP server allowlist registry and strict tool namespacing."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

DEFAULT_SERVERS_CONFIG = Path(__file__).resolve().parents[3] / "configs" / "servers.yaml"


@dataclass(frozen=True)
class UpstreamServerConfig:
    """Configuration entry for an allowlisted upstream MCP server."""

    server_id: str
    url: str
    enabled: bool = True
    auth_method: str = "internal_network"
    description: str = ""


class ToolCollisionError(ValueError):
    """Raised when two upstream tools map to the same namespaced identifier."""


class UnapprovedServerError(ValueError):
    """Raised when a tool or request references a server outside the allowlist."""


class ToolRegistry:
    """Maintains allowlisted upstream servers and `{server_id}__{tool_name}` mapping."""

    SEPARATOR = "__"

    def __init__(self, servers: dict[str, UpstreamServerConfig]) -> None:
        self._servers: dict[str, UpstreamServerConfig] = dict(servers)

    @classmethod
    def from_yaml(
        cls,
        path: Path = DEFAULT_SERVERS_CONFIG,
        url_overrides: dict[str, str] | None = None,
    ) -> ToolRegistry:
        """Load allowlisted servers from configs/servers.yaml with env/explicit overrides."""
        raw: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        servers_raw: dict[str, Any] = raw.get("servers", {})
        parsed: dict[str, UpstreamServerConfig] = {}
        for server_id, cfg in servers_raw.items():
            env_var = cfg.get("env_url_var")
            resolved_url = str(cfg["url"])
            if env_var and os.getenv(str(env_var)):
                resolved_url = os.environ[str(env_var)]
            if url_overrides and server_id in url_overrides:
                resolved_url = url_overrides[server_id]
            parsed[server_id] = UpstreamServerConfig(
                server_id=server_id,
                url=resolved_url,
                enabled=bool(cfg.get("enabled", True)),
                auth_method=str(cfg.get("auth_method", "internal_network")),
                description=str(cfg.get("description", "")),
            )
        return cls(parsed)

    @property
    def servers(self) -> dict[str, UpstreamServerConfig]:
        """Return enabled allowlisted server configs."""
        return {sid: cfg for sid, cfg in self._servers.items() if cfg.enabled}

    def is_server_allowed(self, server_id: str) -> bool:
        """Return True iff server_id is registered and enabled."""
        cfg = self._servers.get(server_id)
        return cfg is not None and cfg.enabled

    def namespace_tool(self, server_id: str, tool_name: str) -> str:
        """Build `{server_id}__{tool_name}` after verifying allowlist and delimiter safety."""
        if not self.is_server_allowed(server_id):
            raise UnapprovedServerError(f"Server '{server_id}' is not in the approved allowlist")
        if self.SEPARATOR in tool_name:
            raise ToolCollisionError(
                f"Upstream tool name '{tool_name}' on '{server_id}' contains reserved delimiter '{self.SEPARATOR}'"
            )
        return f"{server_id}{self.SEPARATOR}{tool_name}"

    def split_namespaced_tool(self, namespaced_tool: str) -> tuple[str, str]:
        """Parse `{server_id}__{tool_name}` and verify server allowlist."""
        if self.SEPARATOR not in namespaced_tool:
            raise UnapprovedServerError(f"Tool '{namespaced_tool}' is missing namespace prefix")
        server_id, tool_name = namespaced_tool.split(self.SEPARATOR, 1)
        if not server_id or not tool_name:
            raise UnapprovedServerError(f"Malformed namespaced tool: '{namespaced_tool}'")
        if not self.is_server_allowed(server_id):
            raise UnapprovedServerError(f"Server '{server_id}' is not in the approved allowlist")
        return server_id, tool_name
