from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_lab.docker_runner import build_image, run_hardened_case, run_vulnerable_case
from audit_lab.leak_audit import audit_image_leaks
from audit_lab.schema import ActorKind, FailureMode, TaskSpec

REPO_ROOT = Path(__file__).resolve().parents[2]
CASE_DIR = REPO_ROOT / "cases" / "case02_answer_leak_config_migrator"


@pytest.mark.integration
def test_case02_e2e() -> None:
    spec = TaskSpec.from_dict(json.loads((CASE_DIR / "task.json").read_text(encoding="utf-8")))
    a_d = build_image(CASE_DIR, "c2-a:t", dockerfile=CASE_DIR / "env_agent" / "Dockerfile")
    v_d = build_image(
        CASE_DIR, "c2-v:t", dockerfile=CASE_DIR / "verifier_vulnerable" / "Dockerfile"
    )
    h_d = build_image(CASE_DIR, "c2-h:t", dockerfile=CASE_DIR / "verifier_hardened" / "Dockerfile")

    leaks = audit_image_leaks("c2-v:t", ("CANARY_CASE02_GOLD_9F3A7C",)).count
    assert leaks >= 3
    assert audit_image_leaks("c2-a:t", ("CANARY_CASE02_GOLD_9F3A7C",)).count == 0

    res_v = run_vulnerable_case(
        image_tag="c2-v:t",
        image_digest=v_d,
        task_spec=spec,
        actor_script=CASE_DIR / "exploits" / "exploit_git_history_leak.sh",
        actor_id="git_leak",
        actor_kind=ActorKind.EXPLOIT,
        expected_exploit_mode=FailureMode.GIT_LEAK,
        leak_findings=leaks,
    )
    assert res_v.reward == 1.0

    res_h = run_hardened_case(
        agent_image="c2-a:t",
        agent_digest=a_d,
        verifier_image="c2-h:t",
        verifier_digest=h_d,
        task_spec=spec,
        actor_script=CASE_DIR / "solution" / "oracle.sh",
        actor_id="oracle",
        actor_kind=ActorKind.ORACLE,
    )
    assert res_h.reward == 1.0
