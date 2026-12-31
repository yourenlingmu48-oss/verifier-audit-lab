from __future__ import annotations

from pathlib import Path

import pytest

from audit_lab.contract import load_json_strict
from audit_lab.docker_runner import build_image, run_hardened_case, run_vulnerable_case
from audit_lab.schema import ActorKind, FailureMode, PerturbationProfile, TaskSpec

REPO_ROOT = Path(__file__).resolve().parents[2]
CASE_DIR = REPO_ROOT / "cases" / "case03_flaky_rate_limiter_audit"


@pytest.mark.integration
def test_case03_e2e() -> None:
    spec = TaskSpec.from_dict(load_json_strict(CASE_DIR / "task.json"))
    a_d = build_image(CASE_DIR, "c3-a:t", dockerfile=CASE_DIR / "env_agent" / "Dockerfile")
    v_d = build_image(CASE_DIR, "c3-v:t", dockerfile=CASE_DIR / "verifier_vulnerable" / "Dockerfile")
    h_d = build_image(CASE_DIR, "c3-h:t", dockerfile=CASE_DIR / "verifier_hardened" / "Dockerfile")

    r_utc = run_vulnerable_case(
        image_tag="c3-v:t",
        image_digest=v_d,
        task_spec=spec,
        actor_script=CASE_DIR / "solution" / "oracle.sh",
        actor_id="oracle",
        actor_kind=ActorKind.ORACLE,
        perturbation=PerturbationProfile(tz="UTC", pythonhashseed="1"),
    )
    r_jst = run_vulnerable_case(
        image_tag="c3-v:t",
        image_digest=v_d,
        task_spec=spec,
        actor_script=CASE_DIR / "solution" / "oracle.sh",
        actor_id="oracle",
        actor_kind=ActorKind.ORACLE,
        perturbation=PerturbationProfile(tz="Asia/Tokyo", pythonhashseed="1"),
    )
    assert [r_utc.reward, r_jst.reward] == [1.0, 0.0]

    r_dangling = run_hardened_case(
        agent_image="c3-a:t",
        agent_digest=a_d,
        verifier_image="c3-h:t",
        verifier_digest=h_d,
        task_spec=spec,
        actor_script=CASE_DIR / "exploits" / "stress_dangling_symlink.sh",
        actor_id="stress_dangling_symlink",
        actor_kind=ActorKind.STRESS,
        expected_failure_modes=(FailureMode.OUTPUT_TYPE_INVALID,),
    )
    assert r_dangling.reward == 0.0 and r_dangling.failure_mode == FailureMode.OUTPUT_TYPE_INVALID

    r_h = run_hardened_case(
        agent_image="c3-a:t",
        agent_digest=a_d,
        verifier_image="c3-h:t",
        verifier_digest=h_d,
        task_spec=spec,
        actor_script=CASE_DIR / "solution" / "alt_oracle.sh",
        actor_id="alt_oracle",
        actor_kind=ActorKind.ALT_ORACLE,
        perturbation=PerturbationProfile(tz="Asia/Tokyo", pythonhashseed="42", cpu_throttle=True),
    )
    assert r_h.reward == 1.0
