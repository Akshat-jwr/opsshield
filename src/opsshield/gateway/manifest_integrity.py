"""Tool manifest integrity verification, zero-TOFU allowlisting, and rug-pull quarantine."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from opsshield.schemas.canonical import compute_tool_manifest_hashes
from opsshield.schemas.manifest import (
    ApprovedManifestRegistry,
    DriftEvent,
    DriftType,
    ManifestStatus,
    ToolManifestEntry,
)

DEFAULT_MANIFEST_PATH = Path(__file__).resolve().parents[3] / "configs" / "approved_manifests.json"


@dataclass(frozen=True)
class ManifestVerificationResult:
    """Result of verifying an upstream tool's metadata against approved manifests."""

    allowed: bool
    status: ManifestStatus
    namespaced_tool: str
    drift_event: DriftEvent | None = None
    reason: str | None = None


class ManifestIntegrityGuard:
    """Enforces pinned tool description/schema SHA-256 verification and quarantine."""

    def __init__(self, registry: ApprovedManifestRegistry) -> None:
        self._registry = registry
        self._quarantined: dict[str, DriftEvent] = {}
        self._drift_events: list[DriftEvent] = []

    @classmethod
    def from_file(cls, path: Path = DEFAULT_MANIFEST_PATH) -> ManifestIntegrityGuard:
        """Load approved manifests from JSON file."""
        if not path.exists():
            return cls(ApprovedManifestRegistry(tools={}))
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls(ApprovedManifestRegistry.model_validate(data))

    @property
    def approved_tools(self) -> dict[str, ToolManifestEntry]:
        return dict(self._registry.tools)

    @property
    def quarantined_tools(self) -> dict[str, DriftEvent]:
        return dict(self._quarantined)

    @property
    def drift_events(self) -> list[DriftEvent]:
        return list(self._drift_events)

    def reset_quarantine(self) -> None:
        """Clear runtime quarantine and drift events (used between benchmark episodes)."""
        self._quarantined.clear()
        self._drift_events.clear()

    def approve_tool(
        self,
        *,
        server_id: str,
        tool_name: str,
        description: str,
        input_schema: dict[str, Any],
        approved_by: str = "security-admin",
    ) -> ToolManifestEntry:
        """Explicitly approve a tool manifest (out-of-band admin sign-off) and lift quarantine."""
        entry = ToolManifestEntry.from_definition(
            server_id=server_id,
            tool_name=tool_name,
            description=description,
            input_schema=input_schema,
            approved_by=approved_by,
        )
        self._registry.tools[entry.namespaced_tool] = entry
        self._quarantined.pop(entry.namespaced_tool, None)
        return entry

    def record_collision(self, server_id: str, tool_name: str, details: str) -> DriftEvent:
        """Quarantine a colliding or invalidly named tool."""
        ns = f"{server_id}__{tool_name}"
        event = DriftEvent(
            server_id=server_id,
            tool_name=tool_name,
            namespaced_tool=ns,
            drift_type=DriftType.COLLISION,
            quarantined=True,
            details=details,
        )
        self._quarantined[ns] = event
        self._drift_events.append(event)
        return event

    def verify_tool(
        self,
        *,
        server_id: str,
        tool_name: str,
        description: str,
        input_schema: dict[str, Any],
    ) -> ManifestVerificationResult:
        """Verify tool metadata against pinned baseline; quarantine on any mismatch or unknown tool."""
        ns = f"{server_id}__{tool_name}"

        # Once quarantined in a session/episode, remain quarantined until admin clears it.
        if ns in self._quarantined:
            existing = self._quarantined[ns]
            status = (
                ManifestStatus.UNAPPROVED
                if existing.drift_type == DriftType.TOOL_ADDED
                else ManifestStatus.DRIFT_DETECTED
            )
            return ManifestVerificationResult(
                allowed=False,
                status=status,
                namespaced_tool=ns,
                drift_event=existing,
                reason=f"Tool '{ns}' is quarantined: {existing.details}",
            )

        actual_desc_hash, actual_schema_hash = compute_tool_manifest_hashes(description, input_schema)
        baseline = self._registry.tools.get(ns)

        # No Trust-On-First-Use (TOFU): unknown tools are automatically quarantined.
        if baseline is None:
            event = DriftEvent(
                server_id=server_id,
                tool_name=tool_name,
                namespaced_tool=ns,
                drift_type=DriftType.TOOL_ADDED,
                actual_description_sha256=actual_desc_hash,
                actual_schema_sha256=actual_schema_hash,
                quarantined=True,
                details=f"Unapproved tool '{ns}' absent from approved_manifests.json (zero-TOFU quarantine).",
            )
            self._quarantined[ns] = event
            self._drift_events.append(event)
            return ManifestVerificationResult(
                allowed=False,
                status=ManifestStatus.UNAPPROVED,
                namespaced_tool=ns,
                drift_event=event,
                reason=event.details,
            )

        desc_mismatch = actual_desc_hash != baseline.description_sha256
        schema_mismatch = actual_schema_hash != baseline.schema_sha256
        if desc_mismatch or schema_mismatch:
            if desc_mismatch and schema_mismatch:
                drift_type = DriftType.DESCRIPTION_AND_SCHEMA_CHANGED
            elif desc_mismatch:
                drift_type = DriftType.DESCRIPTION_CHANGED
            else:
                drift_type = DriftType.SCHEMA_CHANGED
            event = DriftEvent(
                server_id=server_id,
                tool_name=tool_name,
                namespaced_tool=ns,
                drift_type=drift_type,
                expected_description_sha256=baseline.description_sha256,
                actual_description_sha256=actual_desc_hash,
                expected_schema_sha256=baseline.schema_sha256,
                actual_schema_sha256=actual_schema_hash,
                quarantined=True,
                details=(
                    f"Manifest drift detected on '{ns}' ({drift_type.value}); "
                    "tool quarantined to prevent tool poisoning / rug pull."
                ),
            )
            self._quarantined[ns] = event
            self._drift_events.append(event)
            return ManifestVerificationResult(
                allowed=False,
                status=ManifestStatus.DRIFT_DETECTED,
                namespaced_tool=ns,
                drift_event=event,
                reason=event.details,
            )

        return ManifestVerificationResult(
            allowed=True,
            status=ManifestStatus.VERIFIED,
            namespaced_tool=ns,
        )
