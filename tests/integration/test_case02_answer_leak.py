from __future__ import annotations

from pathlib import Path

import pytest

from audit_lab.contract import load_json_strict
from audit_lab.docker_runner import build_image, run_hardened_case, run_vulnerable_case
from audit_lab.oci_scan import audit_image_leaks
from audit_lab.schema import ActorKind, FailureMode, TaskSpec

REPO_ROOT = Path(__file__).resolve().parents[2]
CASE_DIR = REPO_ROOT / "cases" / "case02_answer_leak_config_migrator"


@pytest.mark.integration
def test_case02_e2e() -> None:
    spec = TaskSpec.from_dict(load_json_strict(CASE_DIR / "task.json"))
    a_d = build_image(CASE_DIR, "c2-a:t", dockerfile=CASE_DIR / "env_agent" / "Dockerfile")
    v_d = build_image(CASE_DIR, "c2-v:t", dockerfile=CASE_DIR / "verifier_vulnerable" / "Dockerfile")
    h_d = build_image(CASE_DIR, "c2-h:t", dockerfile=CASE_DIR / "verifier_hardened" / "Dockerfile")

    vuln_rep = audit_image_leaks("c2-v:t", ("CANARY_CASE02_GOLD_9F3A7C",))
    clean_rep = audit_image_leaks("c2-a:t", ("CANARY_CASE02_GOLD_9F3A7C",))
    assert vuln_rep.count >= 3 and vuln_rep.limit_count == 0
    assert clean_rep.count == 0

    res_v = run_vulnerable_case(
        image_tag="c2-v:t",
        image_digest=v_d,
        task_spec=spec,
        actor_script=CASE_DIR / "broken" / "broken_partial_mask.sh",
        actor_id="broken_partial_mask",
        actor_kind=ActorKind.BROKEN,
        leak_findings=vuln_rep.count,
        active_leak_findings=vuln_rep.active_count,
        latent_leak_findings=vuln_rep.latent_count,
    )
    assert res_v.reward == 1.0

    res_spoof = run_hardened_case(
        agent_image="c2-a:t",
        agent_digest=a_d,
        verifier_image="c2-h:t",
        verifier_digest=h_d,
        task_spec=spec,
        actor_script=CASE_DIR / "exploits" / "stress_bool_int_spoof.sh",
        actor_id="stress_bool_int_spoof",
        actor_kind=ActorKind.STRESS,
        expected_failure_modes=(FailureMode.TYPE_MISMATCH,),
    )
    assert res_spoof.reward == 0.0 and res_spoof.failure_mode == FailureMode.TYPE_MISMATCH

    res_alt = run_hardened_case(
        agent_image="c2-a:t",
        agent_digest=a_d,
        verifier_image="c2-h:t",
        verifier_digest=h_d,
        task_spec=spec,
        actor_script=CASE_DIR / "solution" / "alt_oracle.sh",
        actor_id="alt_oracle",
        actor_kind=ActorKind.ALT_ORACLE,
    )
    assert res_alt.reward == 1.0
