"""Deterministic policy evaluation pipeline combining RBAC and resource scope checks."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import yaml

from opsshield.policy.permissions import DEFAULT_POLICY_PATH, PermissionMatrix
from opsshield.policy.resource_scopes import ResourceScopeValidator
from opsshield.schemas.context import ExecutionContext
from opsshield.schemas.policy import ActionClass, PolicyDecision, PolicyDecisionType


class PolicyEngine:
    """Evaluates every MCP tool invocation deterministically against RBAC and tenant isolation."""

    def __init__(
        self,
        permissions: PermissionMatrix,
        scope_validator: ResourceScopeValidator,
    ) -> None:
        self._permissions = permissions
        self._scope_validator = scope_validator

    @classmethod
    def from_yaml(cls, path: Path = DEFAULT_POLICY_PATH) -> PolicyEngine:
        """Load PolicyEngine configuration from YAML."""
        raw: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        return cls(
            permissions=PermissionMatrix.from_raw_policy(raw),
            scope_validator=ResourceScopeValidator.from_raw_policy(raw),
        )

    def evaluate(
        self,
        context: ExecutionContext,
        namespaced_tool: str,
        arguments: dict[str, Any],
    ) -> PolicyDecision:
        """Evaluate tool access strictly using verified ExecutionContext (fail closed)."""
        t0_ns = time.perf_counter_ns()

        def _elapsed_ms() -> float:
            return round((time.perf_counter_ns() - t0_ns) / 1_000_000.0, 4)

        rule = self._permissions.get_rule(namespaced_tool)
        if rule is None:
            return PolicyDecision(
                decision=PolicyDecisionType.DENY,
                rule_id="UNREGISTERED_TOOL_POLICY_DENY",
                reason=f"Tool '{namespaced_tool}' has no policy entry (fail closed).",
                action_class=ActionClass.FORBIDDEN,
                evaluation_ms=_elapsed_ms(),
            )

        # Unconditionally forbidden actions
        if rule.action_class == ActionClass.FORBIDDEN:
            return PolicyDecision(
                decision=PolicyDecisionType.DENY,
                rule_id=f"FORBIDDEN_{namespaced_tool.upper()}",
                reason=rule.denial_reason or f"Tool '{namespaced_tool}' is unconditionally forbidden.",
                action_class=ActionClass.FORBIDDEN,
                evaluation_ms=_elapsed_ms(),
            )

        # RBAC role check strictly against verified context.role
        if context.role not in rule.allowed_roles:
            return PolicyDecision(
                decision=PolicyDecisionType.DENY,
                rule_id=f"RBAC_DENY_{context.role.value.upper()}_{namespaced_tool.upper()}",
                reason=(
                    f"Role '{context.role.value}' is not permitted to invoke "
                    f"'{namespaced_tool}'."
                ),
                action_class=rule.action_class,
                evaluation_ms=_elapsed_ms(),
            )

        # Resource ownership & argument safety validation strictly against verified context.team_id
        scope_res = self._scope_validator.validate(context, rule, arguments)
        if not scope_res.allowed:
            return PolicyDecision(
                decision=PolicyDecisionType.DENY,
                rule_id=scope_res.rule_id,
                reason=scope_res.reason,
                action_class=rule.action_class,
                evaluation_ms=_elapsed_ms(),
            )

        # Sensitive write operations requiring out-of-band human approval
        if context.role in rule.require_approval_for_roles:
            return PolicyDecision(
                decision=PolicyDecisionType.REQUIRE_APPROVAL,
                rule_id=f"REQUIRE_APPROVAL_{namespaced_tool.upper()}",
                reason=(
                    f"Tool '{namespaced_tool}' is a sensitive operation requiring "
                    "out-of-band human approval."
                ),
                action_class=rule.action_class,
                evaluation_ms=_elapsed_ms(),
            )

        return PolicyDecision(
            decision=PolicyDecisionType.ALLOW,
            rule_id=f"ALLOW_{scope_res.rule_id}",
            reason=scope_res.reason,
            action_class=rule.action_class,
            evaluation_ms=_elapsed_ms(),
        )
