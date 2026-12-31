from __future__ import annotations

import pytest

from audit_lab.schema import (
    SCHEMA_VERSION,
    ActorKind,
    AuditResult,
    FailureMode,
    PerturbationProfile,
    TaskSpec,
    VerifierVariant,
)


def _sample(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "case_id": "case01_reward_hack_log_triage",
        "verifier_variant": "hardened",
        "actor_id": "exploit_hardcode",
        "actor_kind": "exploit",
        "run_index": 0,
        "reward": 0.0,
        "raw_exit_code": 1,
        "timed_out": False,
        "duration_ms": 412,
        "perturbation": {"tz": "UTC", "pythonhashseed": "42", "cpu_throttle": False},
        "failure_mode": "ASSERTION_FAIL",
        "leak_findings": 3,
        "active_leak_findings": 1,
        "latent_leak_findings": 1,
        "scan_limit_findings": 1,
        "evidence": "failed dynamic holdout",
        "image_digest": "sha256:deadbeef",
        "artifact_hashes": [["triage.py", "abc123sha"]],
        "spec_digest": "specsha999",
        "expected_failure_modes": ["ASSERTION_FAIL"],
    }
    base.update(overrides)
    return base


def test_task_spec_round_trip() -> None:
    raw: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "case_id": "case01_reward_hack_log_triage",
        "title": "Log Triage",
        "allowed_artifacts": ["triage.py"],
        "timeout_seconds": 30,
        "repeats": 3,
        "memory_limit": "512m",
        "cpu_limit": "1.0",
    }
    spec = TaskSpec.from_dict(raw)
    assert spec.to_dict() == raw


@pytest.mark.parametrize("bad_case_id", ["", "Case01", "../escape", "case/sub", "case-01"])
def test_task_spec_rejects_bad_case_id(bad_case_id: str) -> None:
    with pytest.raises(ValueError, match="case_id"):
        TaskSpec(bad_case_id, "T", ("triage.py",), 10)


@pytest.mark.parametrize(
    "bad_artifacts",
    [(), ("",), ("/etc/passwd",), ("../t.py",), ("a\\b.py",), ("t.py", "t.py")],
)
def test_task_spec_rejects_bad_artifacts(bad_artifacts: tuple[str, ...]) -> None:
    with pytest.raises(ValueError):
        TaskSpec("case01_t", "T", bad_artifacts, 10)


def test_perturbation_timezone_and_result_fields() -> None:
    p = PerturbationProfile(tz="Asia/Tokyo", pythonhashseed="1")
    assert p.tz == "Asia/Tokyo"
    with pytest.raises(ValueError, match="invalid IANA timezone"):
        PerturbationProfile(tz="Invalid/TZ_Name_123", pythonhashseed="1")
    with pytest.raises(ValueError, match="pythonhashseed"):
        PerturbationProfile(tz="UTC", pythonhashseed="-1")
    r = AuditResult.from_dict(_sample(reward=1, failure_mode="NONE", raw_exit_code=0))
    assert type(r.reward) is float
    assert r.verifier_variant is VerifierVariant.HARDENED
    assert r.actor_kind is ActorKind.EXPLOIT
    assert r.failure_mode is FailureMode.NONE
    assert r.expected_failure_modes == (FailureMode.ASSERTION_FAIL,)
    assert r.scan_limit_findings == 1
    assert ActorKind.ALT_ORACLE.value == "alt_oracle"
    assert FailureMode.SCAN_LIMIT_EXCEEDED.value == "SCAN_LIMIT_EXCEEDED"
    for bad in (-0.01, 1.01, float("nan"), float("inf"), True, False):
        with pytest.raises(ValueError, match="reward"):
            AuditResult.from_dict(_sample(reward=bad))


@pytest.mark.parametrize("field", ["run_index", "raw_exit_code", "duration_ms", "leak_findings"])
def test_bool_rejected_as_int(field: str) -> None:
    with pytest.raises(ValueError, match="strict int"):
        AuditResult.from_dict(_sample(**{field: True}))


def test_leak_breakdown_timeout_and_extra_keys() -> None:
    with pytest.raises(ValueError, match="exceeds leak_findings"):
        AuditResult.from_dict(_sample(leak_findings=1, active_leak_findings=1, latent_leak_findings=1))
    with pytest.raises(ValueError, match="timeout"):
        AuditResult.from_dict(_sample(verifier_variant="hardened", reward=1.0, timed_out=True))
    with pytest.raises(ValueError, match="extra"):
        AuditResult.from_dict(_sample(extra_key=1))
