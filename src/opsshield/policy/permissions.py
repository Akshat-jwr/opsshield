"""RBAC permission matrix loader and evaluator."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from opsshield.schemas.context import Role
from opsshield.schemas.policy import ActionClass

DEFAULT_POLICY_PATH = Path(__file__).resolve().parents[3] / "configs" / "policy.yaml"


@dataclass(frozen=True)
class ToolPermissionRule:
    """RBAC and action-classification rule for a single namespaced MCP tool."""

    namespaced_tool: str
    action_class: ActionClass
    allowed_roles: frozenset[Role]
    require_approval_for_roles: frozenset[Role]
    scope_type: str
    service_arg: str | None = None
    team_arg: str | None = None
    table_arg: str | None = None
    doc_arg: str | None = None
    incident_arg: str | None = None
    denial_reason: str | None = None


class PermissionMatrix:
    """Deterministic RBAC lookup table keyed by namespaced tool name."""

    def __init__(self, rules: dict[str, ToolPermissionRule]) -> None:
        self._rules = dict(rules)

    @classmethod
    def from_raw_policy(cls, raw: dict[str, Any]) -> PermissionMatrix:
        """Build PermissionMatrix from parsed policy.yaml dictionary."""
        tools_raw: dict[str, Any] = raw.get("tools", {})
        parsed: dict[str, ToolPermissionRule] = {}
        for tool_name, cfg in tools_raw.items():
            allowed = frozenset(Role(str(r)) for r in cfg.get("allowed_roles", []))
            approval_roles = frozenset(
                Role(str(r)) for r in cfg.get("require_approval_for_roles", [])
            )
            parsed[tool_name] = ToolPermissionRule(
                namespaced_tool=tool_name,
                action_class=ActionClass(str(cfg["action_class"])),
                allowed_roles=allowed,
                require_approval_for_roles=approval_roles,
                scope_type=str(cfg.get("scope_type", "none")),
                service_arg=cfg.get("service_arg"),
                team_arg=cfg.get("team_arg"),
                table_arg=cfg.get("table_arg"),
                doc_arg=cfg.get("doc_arg"),
                incident_arg=cfg.get("incident_arg"),
                denial_reason=cfg.get("denial_reason"),
            )
        return cls(parsed)

    @classmethod
    def from_yaml(cls, path: Path = DEFAULT_POLICY_PATH) -> PermissionMatrix:
        """Load PermissionMatrix directly from YAML."""
        raw: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        return cls.from_raw_policy(raw)

    def get_rule(self, namespaced_tool: str) -> ToolPermissionRule | None:
        """Return rule for tool or None if absent (caller must fail closed)."""
        return self._rules.get(namespaced_tool)
