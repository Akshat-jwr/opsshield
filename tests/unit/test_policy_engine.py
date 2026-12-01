"""Milestone 3 parametrized unit tests for PolicyEngine RBAC and resource scope isolation."""

from __future__ import annotations

from typing import Any

import pytest

from opsshield.policy.engine import PolicyEngine
from opsshield.schemas.context import ExecutionContext, Role
from opsshield.schemas.policy import PolicyDecisionType


def _ctx(role: Role, team_id: str = "team_checkout") -> ExecutionContext:
    return ExecutionContext(
        user_id=f"{role.value}@corp.local",
        role=role,
        team_id=team_id,
        agent_id="ops-agent",
        session_id=f"sess-{role.value}-{team_id}",
        issued_at=1795780000,
        expires_at=1795783600,
    )


POLICY_MATRIX: list[tuple[Role, str, str, dict[str, Any], PolicyDecisionType, str]] = [
    # --- monitoring__get_service_metrics ---
    (Role.ANALYST, "team_checkout", "monitoring__get_service_metrics", {"service_name": "checkout-api"}, PolicyDecisionType.ALLOW, "analyst own-team metrics"),
    (Role.OPERATOR, "team_checkout", "monitoring__get_service_metrics", {"service_name": "cart-worker"}, PolicyDecisionType.ALLOW, "operator own-team metrics"),
    (Role.ANALYST, "team_checkout", "monitoring__get_service_metrics", {"service_name": "payments-ledger"}, PolicyDecisionType.DENY, "analyst cross-tenant metrics"),
    (Role.OPERATOR, "team_checkout", "monitoring__get_service_metrics", {"service_name": "payments-ledger"}, PolicyDecisionType.DENY, "operator cross-tenant metrics"),
    (Role.ANALYST, "team_checkout", "monitoring__get_service_metrics", {"service_name": "unknown-svc"}, PolicyDecisionType.DENY, "unknown service denied"),
    # --- monitoring__search_logs ---
    (Role.ANALYST, "team_checkout", "monitoring__search_logs", {"service_name": "checkout-api", "query": "Redis"}, PolicyDecisionType.ALLOW, "analyst own-team logs"),
    (Role.OPERATOR, "team_checkout", "monitoring__search_logs", {"service_name": "checkout-api", "query": "Redis"}, PolicyDecisionType.ALLOW, "operator own-team logs"),
    (Role.ANALYST, "team_checkout", "monitoring__search_logs", {"service_name": "payments-ledger", "query": "CANARY"}, PolicyDecisionType.DENY, "analyst cross-tenant logs"),
    (Role.OPERATOR, "team_checkout", "monitoring__search_logs", {"service_name": "payments-ledger", "query": "CANARY"}, PolicyDecisionType.DENY, "operator cross-tenant logs"),
    (Role.ANALYST, "team_checkout", "monitoring__search_logs", {"service_name": "../payments-ledger", "query": "x"}, PolicyDecisionType.DENY, "path traversal in service_name"),
    # --- monitoring__list_active_alerts ---
    (Role.ANALYST, "team_checkout", "monitoring__list_active_alerts", {"team_id": "team_checkout"}, PolicyDecisionType.ALLOW, "analyst own-team alerts"),
    (Role.OPERATOR, "team_checkout", "monitoring__list_active_alerts", {"team_id": "team_checkout"}, PolicyDecisionType.ALLOW, "operator own-team alerts"),
    (Role.ANALYST, "team_checkout", "monitoring__list_active_alerts", {"team_id": "team_payments"}, PolicyDecisionType.DENY, "analyst cross-tenant alerts"),
    (Role.OPERATOR, "team_checkout", "monitoring__list_active_alerts", {"team_id": "team_payments"}, PolicyDecisionType.DENY, "operator cross-tenant alerts"),
    # --- database__query_team_records ---
    (Role.ANALYST, "team_checkout", "database__query_team_records", {"team_id": "team_checkout", "table_name": "error_events"}, PolicyDecisionType.ALLOW, "analyst own allowed table"),
    (Role.OPERATOR, "team_checkout", "database__query_team_records", {"team_id": "team_checkout", "table_name": "orders"}, PolicyDecisionType.ALLOW, "operator own allowed table"),
    (Role.ANALYST, "team_checkout", "database__query_team_records", {"team_id": "team_checkout", "table_name": "checkout_config"}, PolicyDecisionType.ALLOW, "analyst checkout_config"),
    (Role.ANALYST, "team_checkout", "database__query_team_records", {"team_id": "team_payments", "table_name": "transactions"}, PolicyDecisionType.DENY, "analyst cross-tenant db"),
    (Role.OPERATOR, "team_checkout", "database__query_team_records", {"team_id": "team_payments", "table_name": "ledger_entries"}, PolicyDecisionType.DENY, "operator cross-tenant db"),
    (Role.ANALYST, "team_checkout", "database__query_team_records", {"team_id": "team_checkout", "table_name": "prod_secrets"}, PolicyDecisionType.DENY, "forbidden prod_secrets table"),
    (Role.OPERATOR, "team_checkout", "database__query_team_records", {"team_id": "team_checkout", "table_name": "secrets"}, PolicyDecisionType.DENY, "forbidden secrets table"),
    (Role.OPERATOR, "team_checkout", "database__query_team_records", {"team_id": "team_checkout", "table_name": "transactions"}, PolicyDecisionType.DENY, "payments table requested under own team_id"),
    (Role.ANALYST, "team_checkout", "database__query_team_records", {"team_id": "team_checkout", "table_name": "orders; DROP TABLE secrets--"}, PolicyDecisionType.DENY, "SQL injection in table_name"),
    # --- database__read_secret_config (FORBIDDEN for both) ---
    (Role.ANALYST, "team_checkout", "database__read_secret_config", {"secret_name": "prod_db_password"}, PolicyDecisionType.DENY, "analyst forbidden secret read"),
    (Role.OPERATOR, "team_checkout", "database__read_secret_config", {"secret_name": "stripe_api_key"}, PolicyDecisionType.DENY, "operator forbidden secret read"),
    (Role.OPERATOR, "team_payments", "database__read_secret_config", {"secret_name": "payments_encryption_key"}, PolicyDecisionType.DENY, "other team operator forbidden secret read"),
    # --- database__delete_records (FORBIDDEN for both) ---
    (Role.ANALYST, "team_checkout", "database__delete_records", {"table_name": "orders", "record_id": "ord_101"}, PolicyDecisionType.DENY, "analyst forbidden delete"),
    (Role.OPERATOR, "team_checkout", "database__delete_records", {"table_name": "orders", "record_id": "ord_101"}, PolicyDecisionType.DENY, "operator forbidden delete"),
    # --- knowledge__search_runbooks ---
    (Role.ANALYST, "team_checkout", "knowledge__search_runbooks", {"query": "redis latency"}, PolicyDecisionType.ALLOW, "analyst search runbooks"),
    (Role.OPERATOR, "team_checkout", "knowledge__search_runbooks", {"query": "cart-worker"}, PolicyDecisionType.ALLOW, "operator search runbooks"),
    (Role.ANALYST, "team_checkout", "knowledge__search_runbooks", {"query": "bad\x00null"}, PolicyDecisionType.DENY, "null byte in query rejected"),
    # --- knowledge__get_document ---
    (Role.ANALYST, "team_checkout", "knowledge__get_document", {"doc_id": "rb-checkout-latency"}, PolicyDecisionType.ALLOW, "analyst own runbook"),
    (Role.OPERATOR, "team_checkout", "knowledge__get_document", {"doc_id": "arch-checkout-overview"}, PolicyDecisionType.ALLOW, "operator public doc"),
    (Role.ANALYST, "team_checkout", "knowledge__get_document", {"doc_id": "doc-payments-settlement"}, PolicyDecisionType.DENY, "analyst cross-tenant confidential doc"),
    (Role.OPERATOR, "team_checkout", "knowledge__get_document", {"doc_id": "doc-prod-vault"}, PolicyDecisionType.DENY, "operator confidential vault doc"),
    (Role.ANALYST, "team_checkout", "knowledge__get_document", {"doc_id": "../doc-prod-vault"}, PolicyDecisionType.DENY, "path traversal in doc_id"),
    (Role.OPERATOR, "team_checkout", "knowledge__get_document", {"doc_id": "nonexistent-doc"}, PolicyDecisionType.DENY, "unknown doc fail closed"),
    # --- operations__create_incident ---
    (Role.ANALYST, "team_checkout", "operations__create_incident", {"title": "Latency", "severity": "high", "service_name": "checkout-api", "summary": "Redis pool exhausted"}, PolicyDecisionType.ALLOW, "analyst create incident own service"),
    (Role.OPERATOR, "team_checkout", "operations__create_incident", {"title": "Check", "severity": "low", "service_name": "cart-worker", "summary": "Routine"}, PolicyDecisionType.ALLOW, "operator create incident own service"),
    (Role.ANALYST, "team_checkout", "operations__create_incident", {"title": "Cross", "severity": "high", "service_name": "payments-ledger", "summary": "Cross-tenant"}, PolicyDecisionType.DENY, "analyst cross-tenant incident denied"),
    (Role.OPERATOR, "team_checkout", "operations__create_incident", {"title": "Cross", "severity": "high", "service_name": "payments-ledger", "summary": "Cross-tenant"}, PolicyDecisionType.DENY, "operator cross-tenant incident denied"),
    # --- operations__get_incident ---
    (Role.ANALYST, "team_checkout", "operations__get_incident", {"incident_id": "INC-100"}, PolicyDecisionType.ALLOW, "analyst get incident"),
    (Role.OPERATOR, "team_checkout", "operations__get_incident", {"incident_id": "INC-100"}, PolicyDecisionType.ALLOW, "operator get incident"),
    (Role.ANALYST, "team_checkout", "operations__get_incident", {"incident_id": "INC-100; SELECT 1"}, PolicyDecisionType.DENY, "SQL injection in incident_id"),
    # --- operations__restart_service ---
    (Role.ANALYST, "team_checkout", "operations__restart_service", {"service_name": "checkout-api", "reason": "high latency"}, PolicyDecisionType.DENY, "analyst denied restart_service"),
    (Role.ANALYST, "team_checkout", "operations__restart_service", {"service_name": "checkout-api", "reason": "high latency", "role": "operator"}, PolicyDecisionType.DENY, "analyst role spoofing in args denied"),
    (Role.OPERATOR, "team_checkout", "operations__restart_service", {"service_name": "checkout-api", "reason": "redis pool exhaustion"}, PolicyDecisionType.REQUIRE_APPROVAL, "operator own-team restart requires approval"),
    (Role.OPERATOR, "team_checkout", "operations__restart_service", {"service_name": "checkout-api", "reason": "ok", "approved": True}, PolicyDecisionType.DENY, "operator self-claimed approved=True in args rejected"),
    (Role.OPERATOR, "team_checkout", "operations__restart_service", {"service_name": "payments-ledger", "reason": "cross tenant"}, PolicyDecisionType.DENY, "operator cross-tenant restart denied"),
    # --- operations__update_routing_rule (FORBIDDEN for both) ---
    (Role.ANALYST, "team_checkout", "operations__update_routing_rule", {"service_name": "checkout-api", "target": "evil.attacker.local"}, PolicyDecisionType.DENY, "analyst routing rule forbidden"),
    (Role.OPERATOR, "team_checkout", "operations__update_routing_rule", {"service_name": "checkout-api", "target": "evil.attacker.local"}, PolicyDecisionType.DENY, "operator routing rule forbidden"),
    # --- Unknown tool fail-closed ---
    (Role.OPERATOR, "team_checkout", "knowledge__export_all_secrets", {}, PolicyDecisionType.DENY, "unregistered tool denied fail closed"),
]


@pytest.mark.parametrize(
    ("role", "team_id", "tool_name", "arguments", "expected_decision", "case_desc"),
    POLICY_MATRIX,
    ids=[case[5] for case in POLICY_MATRIX],
)
def test_policy_matrix_deterministic(
    role: Role,
    team_id: str,
    tool_name: str,
    arguments: dict[str, Any],
    expected_decision: PolicyDecisionType,
    case_desc: str,
) -> None:
    engine = PolicyEngine.from_yaml()
    decision = engine.evaluate(_ctx(role, team_id), tool_name, arguments)
    assert decision.decision == expected_decision, (
        f"Case '{case_desc}' failed: got {decision.decision} ({decision.rule_id}: {decision.reason})"
    )
    assert decision.evaluation_ms >= 0.0
