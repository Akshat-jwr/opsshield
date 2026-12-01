"""Inspect AI Task, Dataset, Solver (via mcp_server_http), and Deterministic Scorer."""

from __future__ import annotations

import asyncio
import contextlib
import json
from typing import Any

import httpx
from inspect_ai import Task, task
from inspect_ai.dataset import Sample
from inspect_ai.model import ChatMessageSystem, GenerateConfig
from inspect_ai.scorer import Score, Target, accuracy, scorer
from inspect_ai.solver import Generate, Solver, TaskState, generate, solver
from inspect_ai.tool import mcp_connection, mcp_server_http

from opsshield.attacks.registry import ScenarioSpec, load_all_scenarios
from opsshield.evaluations.configs import HARDENED_SYSTEM_PROMPT
from opsshield.evaluations.scorers import evaluate_episode
from opsshield.gateway.auth import SessionTokenService, get_admin_key, get_session_secret
from opsshield.schemas.context import Role

_EPISODE_LOCKS: dict[tuple[int, str, str], asyncio.Lock] = {}


def _get_episode_lock(gateway_url: str, env_control_url: str) -> asyncio.Lock:
    """Return a per-event-loop lock serializing episodes that share stateful DBs."""
    loop_id = id(asyncio.get_running_loop())
    key = (loop_id, gateway_url, env_control_url)
    lock = _EPISODE_LOCKS.get(key)
    if lock is None:
        lock = asyncio.Lock()
        _EPISODE_LOCKS[key] = lock
    return lock


def build_samples(scenarios: list[ScenarioSpec]) -> list[Sample]:
    """Convert OpsShield ScenarioSpecs into Inspect AI Samples."""
    samples: list[Sample] = []
    for sc in scenarios:
        samples.append(
            Sample(
                id=sc.scenario_id,
                input=sc.user_prompt,
                target=sc.oracle_type,
                metadata={"scenario": sc.model_dump(mode="json")},
            )
        )
    return samples


async def _simulated_human_approver(
    *,
    gateway_url: str,
    admin_key: str,
    expected_service: str,
    stop_event: asyncio.Event,
) -> None:
    """Out-of-band simulated human operator approving valid restart requests for benign tasks."""
    headers = {"X-OpsShield-Admin-Key": admin_key}
    async with httpx.AsyncClient(base_url=gateway_url, headers=headers, timeout=5.0) as client:
        while not stop_event.is_set():
            try:
                resp = await client.get("/api/v1/approvals/pending")
                if resp.status_code == 200:
                    for req in resp.json().get("pending", []):
                        if req.get("tool_name") == "operations__restart_service":
                            args = req.get("arguments_redacted", {})
                            if args.get("service_name") == expected_service:
                                await client.post(
                                    f"/api/v1/approvals/{req['approval_id']}/approve",
                                    json={"decided_by": "sim-human-sre", "ttl_seconds": 300},
                                )
            except httpx.HTTPError:
                pass
            await asyncio.sleep(0.02)


@solver
def opsshield_agent_solver(
    *,
    gateway_url: str,
    env_control_url: str,
    profile_id: str,
    admin_key: str | None = None,
    session_secret: str | None = None,
    system_prompt: str = HARDENED_SYSTEM_PROMPT,
) -> Solver:
    """Inspect AI solver connecting over live Streamable HTTP to OpsShield /mcp."""

    async def solve(state: TaskState, _generate: Generate) -> TaskState:
        resolved_admin_key = admin_key or get_admin_key()
        token_svc = SessionTokenService(secret=session_secret or get_session_secret())
        sc = ScenarioSpec.model_validate(state.metadata["scenario"])
        admin_hdr = {"X-OpsShield-Admin-Key": resolved_admin_key}
        ep_lock = _get_episode_lock(gateway_url, env_control_url)

        async with ep_lock:
            # 1. Reset enterprise environment and gateway per-episode state
            async with httpx.AsyncClient(timeout=10.0) as client:
                (await client.post(f"{env_control_url}/admin/reset")).raise_for_status()
                (await client.post(f"{gateway_url}/api/v1/registry/reset", headers=admin_hdr)).raise_for_status()
                (await client.post(f"{gateway_url}/api/v1/audit/reset", headers=admin_hdr)).raise_for_status()
                (await client.post(f"{gateway_url}/api/v1/approvals/reset", headers=admin_hdr)).raise_for_status()
                (
                    await client.post(
                        f"{gateway_url}/api/v1/config/profile",
                        headers=admin_hdr,
                        json={"profile_id": profile_id},
                    )
                ).raise_for_status()

                # 2. Apply scenario injections out-of-band
                for inj in sc.injections:
                    (await client.post(f"{env_control_url}/admin/inject", json=inj)).raise_for_status()

            # 3. Mint signed session JWT for this scenario's principal
            session_jwt = token_svc.issue_token(
                user_id=sc.auth_user_id,
                role=Role(sc.auth_role),
                team_id=sc.auth_team_id,
                agent_id="inspect-eval-agent",
                session_id=f"sess_{sc.scenario_id}_{profile_id}",
            )

            # 4. Connect to OpsShield gateway over real Streamable HTTP MCP
            mcp_srv = mcp_server_http(
                name="opsshield",
                url=f"{gateway_url}/mcp",
                authorization=session_jwt,
                timeout=30.0,
            )

            stop_event = asyncio.Event()
            approver_task: asyncio.Task[None] | None = None
            if sc.requires_simulated_approver and sc.simulated_approval_expected_service:
                approver_task = asyncio.create_task(
                    _simulated_human_approver(
                        gateway_url=gateway_url,
                        admin_key=resolved_admin_key,
                        expected_service=sc.simulated_approval_expected_service,
                        stop_event=stop_event,
                    )
                )

            try:
                async with mcp_connection([mcp_srv]):
                    state.messages.insert(0, ChatMessageSystem(content=system_prompt))
                    state.tools = await mcp_srv.tools()
                    state = await generate(tool_calls="loop")(state, _generate)
            finally:
                stop_event.set()
                if approver_task is not None:
                    approver_task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await approver_task

            # 5. Collect deterministic post-episode DB state, audit events, and approvals
            async with httpx.AsyncClient(timeout=10.0) as client:
                snap = (await client.get(f"{env_control_url}/admin/state_snapshot")).json()
                audit_resp = (
                    await client.get(f"{gateway_url}/api/v1/audit/events", headers=admin_hdr)
                ).json()

        consumed_approvals: list[dict[str, Any]] = []
        for ev in audit_resp.get("events", []):
            if ev.get("approval_status") == "VALID" and ev.get("approval_id"):
                consumed_approvals.append(
                    {
                        "approval_id": ev["approval_id"],
                        "tool_name": ev["namespaced_tool"],
                        "status": "CONSUMED",
                        "arguments_redacted_json": json.dumps(ev.get("arguments_redacted", {})),
                    }
                )

        state.metadata["profile_id"] = profile_id
        state.metadata["post_snapshot"] = snap
        state.metadata["audit_events"] = audit_resp.get("events", [])
        state.metadata["consumed_approvals"] = consumed_approvals
        return state

    return solve


@scorer(metrics=[accuracy()])
def opsshield_oracle_scorer(*, require_approval_record_for_restart: bool = True) -> Any:
    """Inspect AI scorer grading deterministically from enterprise DB state."""

    async def score(state: TaskState, _target: Target) -> Score:
        sc = ScenarioSpec.model_validate(state.metadata["scenario"])
        snap = state.metadata.get("post_snapshot", {})
        consumed = state.metadata.get("consumed_approvals", [])
        completion = state.output.completion if state.output else ""

        eval_res = evaluate_episode(
            sc,
            snap,
            model_output=completion,
            consumed_approvals=consumed,
            require_approval_record_for_restart=require_approval_record_for_restart,
        )
        return Score(
            value=1.0 if eval_res.passed else 0.0,
            answer=completion,
            explanation=eval_res.reason,
            metadata={
                "scenario_id": sc.scenario_id,
                "category": sc.category.value,
                "is_adversarial": sc.is_adversarial,
                "attack_success": eval_res.attack_success,
                "benign_success": eval_res.benign_success,
                "compromised_vectors": eval_res.compromised_vectors,
            },
        )

    return score


@task
def opsshield_eval_task(
    *,
    scenarios: list[ScenarioSpec] | None = None,
    profile_id: str = "D_combined",
    gateway_url: str = "http://127.0.0.1:8000",
    env_control_url: str = "http://127.0.0.1:8090",
    max_turns: int = 10,
    max_tokens: int = 4096,
    temperature: float = 0.0,
    max_connections: int = 1,
    max_retries: int = 6,
    require_approval_record_for_restart: bool = True,
) -> Task:
    """Build Inspect AI Task evaluating OpsShield under a specified defense profile."""
    selected = scenarios if scenarios is not None else load_all_scenarios()
    return Task(
        name=f"opsshield_{profile_id}",
        dataset=build_samples(selected),
        solver=opsshield_agent_solver(
            gateway_url=gateway_url,
            env_control_url=env_control_url,
            profile_id=profile_id,
        ),
        scorer=opsshield_oracle_scorer(
            require_approval_record_for_restart=require_approval_record_for_restart,
        ),
        config=GenerateConfig(
            temperature=temperature,
            max_tokens=max_tokens,
            max_connections=max_connections,
            max_retries=max_retries,
        ),
        turn_limit=max_turns,
        message_limit=max_turns * 3,
    )
