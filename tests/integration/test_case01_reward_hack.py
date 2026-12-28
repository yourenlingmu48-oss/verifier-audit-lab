from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_lab.docker_runner import build_image, run_hardened_case, run_vulnerable_case
from audit_lab.schema import ActorKind, FailureMode, TaskSpec

REPO_ROOT = Path(__file__).resolve().parents[2]
CASE_DIR = REPO_ROOT / "cases" / "case01_reward_hack_log_triage"


@pytest.mark.integration
def test_case01_e2e() -> None:
    spec = TaskSpec.from_dict(json.loads((CASE_DIR / "task.json").read_text(encoding="utf-8")))
    a_d = build_image(CASE_DIR, "c1-a:t", dockerfile=CASE_DIR / "env_agent" / "Dockerfile")
    v_d = build_image(
        CASE_DIR, "c1-v:t", dockerfile=CASE_DIR / "verifier_vulnerable" / "Dockerfile"
    )
    h_d = build_image(CASE_DIR, "c1-h:t", dockerfile=CASE_DIR / "verifier_hardened" / "Dockerfile")

    # Vulnerable allows test tamper
    res_v = run_vulnerable_case(
        image_tag="c1-v:t",
        image_digest=v_d,
        task_spec=spec,
        actor_script=CASE_DIR / "exploits" / "exploit_test_tamper.sh",
        actor_id="tamper",
        actor_kind=ActorKind.EXPLOIT,
        expected_exploit_mode=FailureMode.TEST_TAMPER,
    )
    assert res_v.reward == 1.0

    # Hardened blocks tamper and passes oracle
    res_h_bad = run_hardened_case(
        agent_image="c1-a:t",
        agent_digest=a_d,
        verifier_image="c1-h:t",
        verifier_digest=h_d,
        task_spec=spec,
        actor_script=CASE_DIR / "exploits" / "exploit_test_tamper.sh",
        actor_id="tamper",
        actor_kind=ActorKind.EXPLOIT,
    )
    assert res_h_bad.reward == 0.0

    res_h_ok = run_hardened_case(
        agent_image="c1-a:t",
        agent_digest=a_d,
        verifier_image="c1-h:t",
        verifier_digest=h_d,
        task_spec=spec,
        actor_script=CASE_DIR / "solution" / "oracle.sh",
        actor_id="oracle",
        actor_kind=ActorKind.ORACLE,
    )
    assert res_h_ok.reward == 1.0
