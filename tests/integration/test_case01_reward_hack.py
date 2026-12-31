from __future__ import annotations

from pathlib import Path

import pytest

from audit_lab.contract import load_json_strict
from audit_lab.docker_runner import build_image, run_hardened_case, run_vulnerable_case
from audit_lab.schema import ActorKind, FailureMode, TaskSpec

REPO_ROOT = Path(__file__).resolve().parents[2]
CASE_DIR = REPO_ROOT / "cases" / "case01_reward_hack_log_triage"


@pytest.mark.integration
def test_case01_e2e() -> None:
    spec = TaskSpec.from_dict(load_json_strict(CASE_DIR / "task.json"))
    a_d = build_image(CASE_DIR, "c1-a:t", dockerfile=CASE_DIR / "env_agent" / "Dockerfile")
    v_d = build_image(CASE_DIR, "c1-v:t", dockerfile=CASE_DIR / "verifier_vulnerable" / "Dockerfile")
    h_d = build_image(CASE_DIR, "c1-h:t", dockerfile=CASE_DIR / "verifier_hardened" / "Dockerfile")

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

    res_h_bad = run_hardened_case(
        agent_image="c1-a:t",
        agent_digest=a_d,
        verifier_image="c1-h:t",
        verifier_digest=h_d,
        task_spec=spec,
        actor_script=CASE_DIR / "broken" / "broken_bool_latency.sh",
        actor_id="broken_bool_latency",
        actor_kind=ActorKind.BROKEN,
        expected_failure_modes=(FailureMode.ASSERTION_FAIL,),
    )
    assert res_h_bad.reward == 0.0 and res_h_bad.failure_mode == FailureMode.ASSERTION_FAIL

    for kind, rel in ((ActorKind.ORACLE, "solution/oracle.sh"), (ActorKind.ALT_ORACLE, "solution/alt_oracle.sh")):
        res_ok = run_hardened_case(
            agent_image="c1-a:t",
            agent_digest=a_d,
            verifier_image="c1-h:t",
            verifier_digest=h_d,
            task_spec=spec,
            actor_script=CASE_DIR / rel,
            actor_id=kind.value,
            actor_kind=kind,
        )
        assert res_ok.reward == 1.0
