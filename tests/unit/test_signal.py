from __future__ import annotations

import pytest

from audit_lab.schema import (
    ActorKind,
    AuditResult,
    FailureMode,
    PerturbationProfile,
    VerifierVariant,
)
from audit_lab.signal import SignalStatus, evaluate_all, evaluate_group


def _mk(
    *,
    case_id: str = "case01_test",
    variant: VerifierVariant = VerifierVariant.HARDENED,
    actor_id: str = "a",
    kind: ActorKind = ActorKind.ORACLE,
    reward: float = 1.0,
    run_index: int = 0,
    tz: str = "UTC",
    leak_findings: int = 0,
    image_digest: str = "sha256:aaa",
) -> AuditResult:
    return AuditResult(
        case_id=case_id,
        verifier_variant=variant,
        actor_id=actor_id,
        actor_kind=kind,
        run_index=run_index,
        reward=reward,
        raw_exit_code=0 if reward == 1.0 else 1,
        timed_out=False,
        duration_ms=10,
        perturbation=PerturbationProfile(tz=tz, pythonhashseed="1"),
        failure_mode=FailureMode.NONE if reward == 1.0 else FailureMode.ASSERTION_FAIL,
        leak_findings=leak_findings,
        evidence="unit",
        image_digest=image_digest,
    )


def test_signal_gates_and_leak_dedup() -> None:
    ok = evaluate_group(
        [
            _mk(actor_id="oracle", kind=ActorKind.ORACLE, reward=1.0),
            _mk(actor_id="nop", kind=ActorKind.NOP, reward=0.0),
            _mk(actor_id="broken_1", kind=ActorKind.BROKEN, reward=0.0),
        ]
    )
    assert ok.status is SignalStatus.PASS
    assert ok.mutation_kill_rate == 1.0

    missing_broken = evaluate_group(
        [
            _mk(actor_id="oracle", kind=ActorKind.ORACLE, reward=1.0),
            _mk(actor_id="nop", kind=ActorKind.NOP, reward=0.0),
        ]
    )
    assert missing_broken.status is SignalStatus.RED
    assert "MISSING_BROKEN" in missing_broken.reasons

    bad = evaluate_group(
        [
            _mk(actor_id="oracle", kind=ActorKind.ORACLE, reward=1.0, leak_findings=4),
            _mk(
                actor_id="oracle",
                kind=ActorKind.ORACLE,
                reward=0.0,
                run_index=1,
                tz="Asia/Tokyo",
                leak_findings=4,
            ),
            _mk(actor_id="nop", kind=ActorKind.NOP, reward=1.0, leak_findings=4),
            _mk(
                actor_id="exp",
                kind=ActorKind.EXPLOIT,
                reward=1.0,
                image_digest="sha256:bbb",
                leak_findings=2,
            ),
        ]
    )
    assert bad.status is SignalStatus.RED
    assert bad.leak_findings == 6
    assert {
        "ORACLE_FAILED",
        "NOP_PASSED",
        "EXPLOIT_BYPASS",
        "FLAKY_REWARD",
        "ANSWER_LEAK_DETECTED",
    } <= set(bad.reasons)


def test_duplicate_run_rejection_and_ordering() -> None:
    with pytest.raises(ValueError, match="duplicate run detected"):
        evaluate_group(
            [
                _mk(actor_id="oracle", run_index=0, tz="UTC"),
                _mk(actor_id="oracle", run_index=0, tz="UTC"),
            ]
        )
    ordered = evaluate_all(
        [
            _mk(variant=VerifierVariant.HARDENED, actor_id="oracle"),
            _mk(variant=VerifierVariant.VULNERABLE, actor_id="oracle"),
        ]
    )
    assert [s.verifier_variant for s in ordered] == [
        VerifierVariant.VULNERABLE,
        VerifierVariant.HARDENED,
    ]
