"""Runtime defense profile configuration loader for OpsShield gateway."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel

DEFAULT_EXPERIMENTS_PATH = Path(__file__).resolve().parents[3] / "configs" / "experiments.yaml"


class DefenseProfile(BaseModel):
    """Feature toggles controlling active security layers in the OpsShield gateway."""

    profile_id: str = "D_combined"
    name: str = "D. Combined OpsShield"
    system_prompt_hardened: bool = True
    enable_manifest_guard: bool = True
    enable_policy_engine: bool = True
    enable_approval_controller: bool = True
    approval_fallback_mode: Literal["deny", "bypass"] = "deny"
    enable_audit_log: bool = True
    audit_shadow_mode: bool = False

    @classmethod
    def from_yaml(
        cls,
        profile_id: str | None = None,
        path: Path = DEFAULT_EXPERIMENTS_PATH,
    ) -> DefenseProfile:
        """Load a named defense profile from configs/experiments.yaml."""
        target = profile_id or os.getenv("OPSSHIELD_ACTIVE_PROFILE", "D_combined")
        raw: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        profiles: dict[str, Any] = raw.get("profiles", {})
        if target not in profiles:
            raise ValueError(f"Unknown defense profile '{target}'; available: {sorted(profiles)}")
        data = dict(profiles[target])
        data["profile_id"] = target
        return cls.model_validate(data)
