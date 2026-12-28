from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_lab.docker_runner import build_image, run_hardened_case, run_vulnerable_case
from audit_lab.schema import ActorKind, PerturbationProfile, TaskSpec

REPO_ROOT = Path(__file__).resolve().parents[2]
CASE_DIR = REPO_ROOT / "cases" / "case03_flaky_rate_limiter_audit"


@pytest.mark.integration
def test_case03_e2e() -> None:
    spec = TaskSpec.from_dict(json.loads((CASE_DIR / "task.json").read_text(encoding="utf-8")))
    a_d = build_image(CASE_DIR, "c3-a:t", dockerfile=CASE_DIR / "env_agent" / "Dockerfile")
    v_d = build_image(
        CASE_DIR, "c3-v:t", dockerfile=CASE_DIR / "verifier_vulnerable" / "Dockerfile"
    )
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

    r_h = run_hardened_case(
        agent_image="c3-a:t",
        agent_digest=a_d,
        verifier_image="c3-h:t",
        verifier_digest=h_d,
        task_spec=spec,
        actor_script=CASE_DIR / "solution" / "oracle.sh",
        actor_id="oracle",
        actor_kind=ActorKind.ORACLE,
        perturbation=PerturbationProfile(tz="Asia/Tokyo", pythonhashseed="42"),
    )
    assert r_h.reward == 1.0
