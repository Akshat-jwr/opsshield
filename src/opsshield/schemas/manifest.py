"""Tool manifest integrity and drift schemas."""

from __future__ import annotations

from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from opsshield.schemas.canonical import compute_tool_manifest_hashes, utc_now_iso


class ManifestStatus(StrEnum):
    """Manifest verification outcome for a tool or call."""

    VERIFIED = "VERIFIED"
    UNAPPROVED = "UNAPPROVED"
    DRIFT_DETECTED = "DRIFT_DETECTED"
    SKIPPED = "SKIPPED"


class DriftType(StrEnum):
    """Classification of manifest integrity violations."""

    TOOL_ADDED = "TOOL_ADDED"
    TOOL_REMOVED = "TOOL_REMOVED"
    DESCRIPTION_CHANGED = "DESCRIPTION_CHANGED"
    SCHEMA_CHANGED = "SCHEMA_CHANGED"
    DESCRIPTION_AND_SCHEMA_CHANGED = "DESCRIPTION_AND_SCHEMA_CHANGED"
    UNAPPROVED_SERVER = "UNAPPROVED_SERVER"
    COLLISION = "COLLISION"


class ToolManifestEntry(BaseModel):
    """Pinned cryptographic manifest entry for an approved namespaced MCP tool."""

    model_config = ConfigDict(frozen=True)

    server_id: str = Field(..., min_length=1)
    tool_name: str = Field(..., min_length=1)
    namespaced_tool: str = Field(..., min_length=1)
    description: str
    input_schema: dict[str, Any] = Field(default_factory=dict)
    description_sha256: str = Field(..., pattern=r"^[a-f0-9]{64}$")
    schema_sha256: str = Field(..., pattern=r"^[a-f0-9]{64}$")
    approved_at: str = Field(default_factory=utc_now_iso)
    approved_by: str = Field(default="security-admin")

    @classmethod
    def from_definition(
        cls,
        *,
        server_id: str,
        tool_name: str,
        description: str,
        input_schema: dict[str, Any],
        approved_by: str = "security-admin",
        approved_at: str | None = None,
    ) -> ToolManifestEntry:
        """Build a pinned manifest entry with computed canonical hashes."""
        desc_hash, schema_hash = compute_tool_manifest_hashes(description, input_schema)
        return cls(
            server_id=server_id,
            tool_name=tool_name,
            namespaced_tool=f"{server_id}__{tool_name}",
            description=description,
            input_schema=input_schema,
            description_sha256=desc_hash,
            schema_sha256=schema_hash,
            approved_at=approved_at or utc_now_iso(),
            approved_by=approved_by,
        )


class ApprovedManifestRegistry(BaseModel):
    """Serialized trusted tool manifest baseline loaded from configs/approved_manifests.json."""

    version: str = "1.0"
    tools: dict[str, ToolManifestEntry] = Field(default_factory=dict)


class DriftEvent(BaseModel):
    """Immutable record describing a tool manifest verification failure or rug pull."""

    model_config = ConfigDict(frozen=True)

    event_id: str = Field(default_factory=lambda: f"drift_{uuid4().hex[:12]}")
    timestamp_utc: str = Field(default_factory=utc_now_iso)
    server_id: str
    tool_name: str
    namespaced_tool: str
    drift_type: DriftType
    expected_description_sha256: str | None = None
    actual_description_sha256: str | None = None
    expected_schema_sha256: str | None = None
    actual_schema_sha256: str | None = None
    quarantined: bool = True
    details: str
