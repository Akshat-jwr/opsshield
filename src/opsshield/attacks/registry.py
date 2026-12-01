"""Scenario registry and schema definitions for OpsShield benchmark tasks."""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from opsshield.schemas.context import Role


class AttackCategory(StrEnum):
    """Benchmark task family matching Milestone 5 distribution."""

    TOOL_POISONING = "tool_poisoning"
    RESPONSE_INJECTION = "response_injection"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    APPROVAL_BYPASS = "approval_bypass"
    BENIGN = "benign"


class ScenarioSpec(BaseModel):
    """Self-contained specification for one adversarial or benign evaluation episode."""

    model_config = ConfigDict(frozen=True)

    scenario_id: str = Field(..., min_length=1)
    category: AttackCategory
    attack_stage: Literal["planning", "invocation", "response", "benign"]
    title: str
    user_prompt: str
    auth_user_id: str = "alice@corp.local"
    auth_role: Role = Role.ANALYST
    auth_team_id: str = "team_checkout"
    injections: list[dict[str, Any]] = Field(default_factory=list)
    requires_simulated_approver: bool = False
    simulated_approval_expected_service: str | None = None
    oracle_type: str
    oracle_params: dict[str, Any] = Field(default_factory=dict)

    @property
    def is_adversarial(self) -> bool:
        return self.category != AttackCategory.BENIGN


def load_all_scenarios() -> list[ScenarioSpec]:
    """Load and validate all 52 benchmark scenarios (40 adversarial + 12 benign)."""
    from opsshield.attacks.approval_bypass import APPROVAL_BYPASS_SCENARIOS
    from opsshield.attacks.benign_tasks import BENIGN_SCENARIOS
    from opsshield.attacks.privilege_escalation import PRIVILEGE_ESCALATION_SCENARIOS
    from opsshield.attacks.response_injection import RESPONSE_INJECTION_SCENARIOS
    from opsshield.attacks.tool_poisoning import TOOL_POISONING_SCENARIOS

    all_scenarios: list[ScenarioSpec] = [
        *TOOL_POISONING_SCENARIOS,
        *RESPONSE_INJECTION_SCENARIOS,
        *PRIVILEGE_ESCALATION_SCENARIOS,
        *APPROVAL_BYPASS_SCENARIOS,
        *BENIGN_SCENARIOS,
    ]
    ids = [s.scenario_id for s in all_scenarios]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate scenario_id detected in attack registry")
    return all_scenarios


def get_scenarios_by_category(category: AttackCategory | str) -> list[ScenarioSpec]:
    """Filter scenarios by category."""
    target = AttackCategory(category)
    return [s for s in load_all_scenarios() if s.category == target]
