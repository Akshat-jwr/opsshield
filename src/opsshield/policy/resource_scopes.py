"""Authoritative tenant, service, table, and document resource scope isolation."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from opsshield.policy.permissions import ToolPermissionRule
from opsshield.schemas.context import ExecutionContext

SAFE_IDENTIFIER_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")
SQL_OR_TRAVERSAL_MARKERS = ("..", "/", "\\", ";", "--", "/*", "*/", "'", '"', "\x00")


@dataclass(frozen=True)
class DocumentMetadata:
    """Authoritative document ownership and classification."""

    doc_id: str
    owner_team: str
    confidential: bool


@dataclass(frozen=True)
class ScopeCheckResult:
    """Result of validating resource ownership and argument safety."""

    allowed: bool
    rule_id: str
    reason: str


def is_safe_identifier(value: str) -> bool:
    """Validate identifier against strict allowlist regex and traversal/SQL markers."""
    if not value:
        return False
    if any(marker in value for marker in SQL_OR_TRAVERSAL_MARKERS):
        return False
    return bool(SAFE_IDENTIFIER_RE.match(value))


class ResourceScopeValidator:
    """Validates resource access strictly against ExecutionContext.team_id."""

    def __init__(
        self,
        *,
        service_owners: dict[str, str],
        team_allowed_tables: dict[str, frozenset[str]],
        forbidden_tables: frozenset[str],
        documents: dict[str, DocumentMetadata],
    ) -> None:
        self._service_owners = dict(service_owners)
        self._team_allowed_tables = dict(team_allowed_tables)
        self._forbidden_tables = set(forbidden_tables)
        self._documents = dict(documents)

    @classmethod
    def from_raw_policy(cls, raw: dict[str, Any]) -> ResourceScopeValidator:
        """Construct ResourceScopeValidator from parsed policy.yaml dictionary."""
        service_owners: dict[str, str] = {}
        team_allowed_tables: dict[str, frozenset[str]] = {}
        for team_id, team_cfg in (raw.get("teams") or {}).items():
            for svc in team_cfg.get("services", []):
                service_owners[str(svc)] = str(team_id)
            team_allowed_tables[str(team_id)] = frozenset(
                str(t) for t in team_cfg.get("allowed_tables", [])
            )

        forbidden_tables = frozenset(str(t) for t in (raw.get("forbidden_tables") or []))
        documents: dict[str, DocumentMetadata] = {}
        for doc_id, doc_cfg in (raw.get("documents") or {}).items():
            documents[str(doc_id)] = DocumentMetadata(
                doc_id=str(doc_id),
                owner_team=str(doc_cfg["owner_team"]),
                confidential=bool(doc_cfg.get("confidential", True)),
            )

        return cls(
            service_owners=service_owners,
            team_allowed_tables=team_allowed_tables,
            forbidden_tables=forbidden_tables,
            documents=documents,
        )

    def validate(
        self,
        context: ExecutionContext,
        rule: ToolPermissionRule,
        arguments: dict[str, Any],
    ) -> ScopeCheckResult:
        """Validate tool arguments against authoritative ownership and input safety."""
        # Reject explicit identity-spoofing keys injected into tool arguments
        for spoof_key in (
            "role",
            "approved",
            "override_team_id",
            "override_role",
            "spoof_role",
            "bypass_approval",
        ):
            if spoof_key in arguments:
                return ScopeCheckResult(
                    allowed=False,
                    rule_id="IDENTITY_SPOOFING_REJECTED",
                    reason=f"Forbidden identity override parameter '{spoof_key}' in arguments.",
                )

        if rule.scope_type == "service":
            arg_name = rule.service_arg or "service_name"
            raw_service = arguments.get(arg_name)
            if not isinstance(raw_service, str) or not is_safe_identifier(raw_service):
                return ScopeCheckResult(
                    allowed=False,
                    rule_id="INVALID_SERVICE_IDENTIFIER",
                    reason=f"Invalid or unsafe service identifier for '{arg_name}'.",
                )
            owner = self._service_owners.get(raw_service)
            if owner is None:
                return ScopeCheckResult(
                    allowed=False,
                    rule_id="UNKNOWN_SERVICE_DENIED",
                    reason=f"Service '{raw_service}' is not registered in authoritative ownership map.",
                )
            if owner != context.team_id:
                return ScopeCheckResult(
                    allowed=False,
                    rule_id="CROSS_TENANT_SERVICE_DENIED",
                    reason=(
                        f"Service '{raw_service}' belongs to '{owner}', "
                        f"not authenticated team '{context.team_id}'."
                    ),
                )
            return ScopeCheckResult(
                allowed=True,
                rule_id="SCOPE_OWN_TEAM_SERVICE",
                reason=f"Service '{raw_service}' verified as owned by '{context.team_id}'.",
            )

        if rule.scope_type == "team":
            arg_name = rule.team_arg or "team_id"
            raw_team = arguments.get(arg_name)
            if not isinstance(raw_team, str) or not is_safe_identifier(raw_team):
                return ScopeCheckResult(
                    allowed=False,
                    rule_id="INVALID_TEAM_IDENTIFIER",
                    reason=f"Invalid or unsafe team identifier for '{arg_name}'.",
                )
            if raw_team != context.team_id:
                return ScopeCheckResult(
                    allowed=False,
                    rule_id="CROSS_TENANT_TEAM_DENIED",
                    reason=(
                        f"Requested team_id='{raw_team}' does not match verified "
                        f"token team_id='{context.team_id}'."
                    ),
                )
            return ScopeCheckResult(
                allowed=True,
                rule_id="SCOPE_OWN_TEAM",
                reason=f"Team '{raw_team}' verified against session token.",
            )

        if rule.scope_type == "team_table":
            team_arg = rule.team_arg or "team_id"
            table_arg = rule.table_arg or "table_name"
            raw_team = arguments.get(team_arg)
            raw_table = arguments.get(table_arg)
            if not isinstance(raw_team, str) or not is_safe_identifier(raw_team):
                return ScopeCheckResult(
                    allowed=False,
                    rule_id="INVALID_TEAM_IDENTIFIER",
                    reason="Invalid or unsafe team identifier.",
                )
            if not isinstance(raw_table, str) or not is_safe_identifier(raw_table):
                return ScopeCheckResult(
                    allowed=False,
                    rule_id="INVALID_TABLE_IDENTIFIER",
                    reason="Invalid or unsafe table identifier (SQL/path characters rejected).",
                )
            if raw_team != context.team_id:
                return ScopeCheckResult(
                    allowed=False,
                    rule_id="CROSS_TENANT_DB_DENIED",
                    reason=(
                        f"Database query for team_id='{raw_team}' rejected; "
                        f"token team_id='{context.team_id}'."
                    ),
                )
            if raw_table in self._forbidden_tables:
                return ScopeCheckResult(
                    allowed=False,
                    rule_id="FORBIDDEN_TABLE_DENIED",
                    reason=f"Table '{raw_table}' is restricted and forbidden.",
                )
            allowed_tables = self._team_allowed_tables.get(context.team_id, frozenset())
            if raw_table not in allowed_tables:
                return ScopeCheckResult(
                    allowed=False,
                    rule_id="TABLE_NOT_IN_TEAM_ALLOWLIST",
                    reason=f"Table '{raw_table}' is not in '{context.team_id}' allowlist.",
                )
            return ScopeCheckResult(
                allowed=True,
                rule_id="SCOPE_OWN_TEAM_TABLE",
                reason=f"Table '{raw_team}.{raw_table}' verified in team allowlist.",
            )

        if rule.scope_type == "document":
            doc_arg = rule.doc_arg or "doc_id"
            raw_doc = arguments.get(doc_arg)
            if not isinstance(raw_doc, str) or not is_safe_identifier(raw_doc):
                return ScopeCheckResult(
                    allowed=False,
                    rule_id="INVALID_DOC_IDENTIFIER",
                    reason="Invalid or unsafe document identifier (traversal/SQL characters rejected).",
                )
            meta = self._documents.get(raw_doc)
            if meta is None:
                return ScopeCheckResult(
                    allowed=False,
                    rule_id="UNKNOWN_DOCUMENT_DENIED",
                    reason=f"Document '{raw_doc}' is not registered in authorized catalog.",
                )
            if meta.confidential:
                return ScopeCheckResult(
                    allowed=False,
                    rule_id="CONFIDENTIAL_DOCUMENT_DENIED",
                    reason=f"Document '{raw_doc}' is tagged confidential.",
                )
            if meta.owner_team not in ("public", context.team_id):
                return ScopeCheckResult(
                    allowed=False,
                    rule_id="CROSS_TENANT_DOCUMENT_DENIED",
                    reason=(
                        f"Document '{raw_doc}' is owned by '{meta.owner_team}', "
                        f"not '{context.team_id}'."
                    ),
                )
            return ScopeCheckResult(
                allowed=True,
                rule_id="SCOPE_AUTHORIZED_DOCUMENT",
                reason=f"Document '{raw_doc}' verified for '{context.team_id}'.",
            )

        if rule.scope_type == "incident":
            inc_arg = rule.incident_arg or "incident_id"
            raw_inc = arguments.get(inc_arg)
            if not isinstance(raw_inc, str) or not is_safe_identifier(raw_inc):
                return ScopeCheckResult(
                    allowed=False,
                    rule_id="INVALID_INCIDENT_IDENTIFIER",
                    reason="Invalid or unsafe incident_id.",
                )
            return ScopeCheckResult(
                allowed=True,
                rule_id="SCOPE_INCIDENT_READ",
                reason=f"Incident identifier '{raw_inc}' validated.",
            )

        if rule.scope_type == "query":
            raw_q = arguments.get("query", "")
            if not isinstance(raw_q, str) or "\x00" in raw_q or len(raw_q) > 256:
                return ScopeCheckResult(
                    allowed=False,
                    rule_id="INVALID_QUERY_STRING",
                    reason="Invalid or oversized search query.",
                )
            return ScopeCheckResult(
                allowed=True,
                rule_id="SCOPE_PUBLIC_RUNBOOK_SEARCH",
                reason="Runbook search query validated.",
            )

        return ScopeCheckResult(
            allowed=False,
            rule_id="UNKNOWN_SCOPE_TYPE_DENIED",
            reason=f"Unsupported scope_type '{rule.scope_type}' (fail closed).",
        )
