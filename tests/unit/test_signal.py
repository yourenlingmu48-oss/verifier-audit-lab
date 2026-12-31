from __future__ import annotations

import pytest

from audit_lab.schema import (
    ActorKind,
    AuditResult,
    FailureMode,
    PerturbationProfile,
    VerifierVariant,
)
from audit_lab.signal import SignalStatus, compute_flip_matrix, evaluate_all, evaluate_group


def _mk(
    *,
    case_id: str = "case01_test",
    variant: VerifierVariant = VerifierVariant.HARDENED,
    actor_id: str = "a",
    kind: ActorKind = ActorKind.ORACLE,
    reward: float = 1.0,
    run_index: int = 0,
    tz: str = "UTC",
    seed: str = "1",
    mode: FailureMode | None = None,
    expected: tuple[FailureMode, ...] = (),
    leak_findings: int = 0,
    active_leaks: int = 0,
    latent_leaks: int = 0,
    limit_leaks: int = 0,
    image_digest: str = "sha256:aaa",
) -> AuditResult:
    final_mode = mode if mode is not None else (FailureMode.NONE if reward == 1.0 else FailureMode.ASSERTION_FAIL)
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
        perturbation=PerturbationProfile(tz=tz, pythonhashseed=seed),
        failure_mode=final_mode,
        leak_findings=leak_findings,
        active_leak_findings=active_leaks,
        latent_leak_findings=latent_leaks,
        scan_limit_findings=limit_leaks,
        evidence="unit",
        image_digest=image_digest,
        expected_failure_modes=expected,
    )


def test_signal_gates_coincidental_kill_and_leak_breakdown() -> None:
    ok = evaluate_group(
        [
            _mk(actor_id="oracle", kind=ActorKind.ORACLE, reward=1.0, run_index=0, tz="UTC"),
            _mk(actor_id="oracle", kind=ActorKind.ORACLE, reward=1.0, run_index=1, tz="Asia/Tokyo"),
            _mk(actor_id="alt", kind=ActorKind.ALT_ORACLE, reward=1.0),
            _mk(actor_id="nop", kind=ActorKind.NOP, reward=0.0),
            _mk(
                actor_id="broken_1",
                kind=ActorKind.BROKEN,
                reward=0.0,
                mode=FailureMode.ASSERTION_FAIL,
                expected=(FailureMode.ASSERTION_FAIL,),
            ),
            _mk(
                actor_id="stress_1",
                kind=ActorKind.STRESS,
                reward=0.0,
                mode=FailureMode.RESOURCE_LIMIT,
                expected=(FailureMode.RESOURCE_LIMIT,),
            ),
        ],
        min_oracle_runs=2,
    )
    assert ok.status is SignalStatus.PASS
    assert ok.flaky_checked_across_perturbations is True
    assert ok.mutation_kill_rate == 1.0
    assert ok.stress_reject_rate == 1.0
    assert ok.coincidental_kill_count == 0

    coincidental = evaluate_group(
        [
            _mk(actor_id="oracle", kind=ActorKind.ORACLE, reward=1.0),
            _mk(actor_id="alt", kind=ActorKind.ALT_ORACLE, reward=1.0),
            _mk(actor_id="nop", kind=ActorKind.NOP, reward=0.0),
            _mk(actor_id="broken_1", kind=ActorKind.BROKEN, reward=0.0),
            _mk(
                actor_id="stress_1",
                kind=ActorKind.STRESS,
                reward=0.0,
                mode=FailureMode.ASSERTION_FAIL,
                expected=(FailureMode.TYPE_MISMATCH,),
            ),
        ],
        min_oracle_runs=3,
    )
    assert coincidental.status is SignalStatus.RED
    assert {"COINCIDENTAL_KILL", "INSUFFICIENT_REPEATS"} <= set(coincidental.reasons)

    missing_kinds = evaluate_group(
        [
            _mk(actor_id="oracle", kind=ActorKind.ORACLE, reward=1.0),
            _mk(actor_id="nop", kind=ActorKind.NOP, reward=0.0),
        ]
    )
    assert {"MISSING_BROKEN", "MISSING_ALT_ORACLE", "MISSING_STRESS"} <= set(missing_kinds.reasons)

    leaks = evaluate_group(
        [
            _mk(
                actor_id="oracle",
                kind=ActorKind.ORACLE,
                reward=1.0,
                leak_findings=3,
                active_leaks=1,
                latent_leaks=1,
                limit_leaks=1,
            ),
            _mk(actor_id="alt", kind=ActorKind.ALT_ORACLE, reward=0.0),
            _mk(actor_id="nop", kind=ActorKind.NOP, reward=0.0),
            _mk(actor_id="b", kind=ActorKind.BROKEN, reward=0.0),
            _mk(actor_id="s", kind=ActorKind.STRESS, reward=0.0),
        ]
    )
    assert {"ALT_ORACLE_FAILED", "ANSWER_LEAK_DETECTED", "LATENT_LAYER_LEAK", "SCAN_LIMIT_EXCEEDED"} <= set(
        leaks.reasons
    )


def test_duplicate_run_rejection_and_flip_matrix() -> None:
    with pytest.raises(ValueError, match="duplicate run detected"):
        evaluate_group(
            [
                _mk(actor_id="oracle", run_index=0, tz="UTC"),
                _mk(actor_id="oracle", run_index=0, tz="Asia/Tokyo"),
            ]
        )

    rows = [
        _mk(variant=VerifierVariant.VULNERABLE, actor_id="oracle", run_index=0, reward=1.0, tz="UTC"),
        _mk(variant=VerifierVariant.VULNERABLE, actor_id="oracle", run_index=1, reward=0.0, tz="Asia/Tokyo"),
        _mk(variant=VerifierVariant.HARDENED, actor_id="oracle", run_index=0, reward=1.0, tz="UTC"),
        _mk(variant=VerifierVariant.VULNERABLE, actor_id="cheat", reward=1.0),
        _mk(variant=VerifierVariant.HARDENED, actor_id="cheat", reward=0.0),
    ]
    ordered = evaluate_all(rows)
    assert [s.verifier_variant for s in ordered] == [VerifierVariant.VULNERABLE, VerifierVariant.HARDENED]
    flips = compute_flip_matrix(rows)
    assert flips[0].fail_or_mixed_to_pass == ("oracle",)
    assert flips[0].pass_or_mixed_to_fail == ("cheat",)
