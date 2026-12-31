"""Integrity gate, coincidental-kill checks, and vulnerable-vs-hardened flip matrix."""

from __future__ import annotations

import statistics
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

from audit_lab.schema import ActorKind, AuditResult, VerifierVariant


class SignalStatus(StrEnum):
    RED = "RED"
    PASS = "PASS"


@dataclass(frozen=True, slots=True)
class SignalSummary:
    case_id: str
    verifier_variant: VerifierVariant
    total_runs: int
    oracle_pass_rate: float | None
    alt_oracle_pass_rate: float | None
    nop_pass_rate: float | None
    exploit_bypass_rate: float
    broken_pass_rate: float | None
    mutation_kill_rate: float | None
    stress_reject_rate: float | None
    coincidental_kill_count: int
    flaky_actor_rate: float
    flaky_checked_across_perturbations: bool
    oracle_reward_variance: float
    leak_findings: int
    active_leak_findings: int
    latent_leak_findings: int
    scan_limit_findings: int
    status: SignalStatus
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "case_id": self.case_id,
            "verifier_variant": self.verifier_variant.value,
            "total_runs": self.total_runs,
            "oracle_pass_rate": self.oracle_pass_rate,
            "alt_oracle_pass_rate": self.alt_oracle_pass_rate,
            "nop_pass_rate": self.nop_pass_rate,
            "exploit_bypass_rate": self.exploit_bypass_rate,
            "broken_pass_rate": self.broken_pass_rate,
            "mutation_kill_rate": self.mutation_kill_rate,
            "stress_reject_rate": self.stress_reject_rate,
            "coincidental_kill_count": self.coincidental_kill_count,
            "flaky_actor_rate": self.flaky_actor_rate,
            "flaky_checked_across_perturbations": self.flaky_checked_across_perturbations,
            "oracle_reward_variance": self.oracle_reward_variance,
            "leak_findings": self.leak_findings,
            "active_leak_findings": self.active_leak_findings,
            "latent_leak_findings": self.latent_leak_findings,
            "scan_limit_findings": self.scan_limit_findings,
            "status": self.status.value,
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True, slots=True)
class FlipEntry:
    case_id: str
    pass_or_mixed_to_fail: tuple[str, ...]
    fail_or_mixed_to_pass: tuple[str, ...]
    both_pass: tuple[str, ...]
    both_fail: tuple[str, ...]
    other: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "case_id": self.case_id,
            "pass_or_mixed_to_fail": list(self.pass_or_mixed_to_fail),
            "fail_or_mixed_to_pass": list(self.fail_or_mixed_to_pass),
            "both_pass": list(self.both_pass),
            "both_fail": list(self.both_fail),
            "other": list(self.other),
        }


def _mean(values: Sequence[float]) -> float:
    return sum(values) / len(values)


def _round6(value: float) -> float:
    rounded = round(value, 6)
    return 0.0 if rounded == 0.0 else rounded


def _bucket_state(rewards: Sequence[float]) -> str:
    if all(r == 1.0 for r in rewards):
        return "PASS"
    if all(r == 0.0 for r in rewards):
        return "FAIL"
    return "MIXED"


def compute_flip_matrix(results: Sequence[AuditResult]) -> list[FlipEntry]:
    """Compare actors present in both vulnerable and hardened runs per case."""
    by_case: dict[str, dict[str, dict[VerifierVariant, list[float]]]] = defaultdict(
        lambda: defaultdict(lambda: {VerifierVariant.VULNERABLE: [], VerifierVariant.HARDENED: []})
    )
    for item in results:
        by_case[item.case_id][item.actor_id][item.verifier_variant].append(item.reward)

    entries: list[FlipEntry] = []
    for case_id in sorted(by_case):
        p2f: list[str] = []
        f2p: list[str] = []
        both_pass: list[str] = []
        both_fail: list[str] = []
        other: list[str] = []
        for actor_id in sorted(by_case[case_id]):
            vuln_r = by_case[case_id][actor_id][VerifierVariant.VULNERABLE]
            hard_r = by_case[case_id][actor_id][VerifierVariant.HARDENED]
            if not vuln_r or not hard_r:
                continue
            v_state = _bucket_state(vuln_r)
            h_state = _bucket_state(hard_r)
            if v_state in ("PASS", "MIXED") and h_state == "FAIL":
                p2f.append(actor_id)
            elif v_state in ("FAIL", "MIXED") and h_state == "PASS":
                f2p.append(actor_id)
            elif v_state == "PASS" and h_state == "PASS":
                both_pass.append(actor_id)
            elif v_state == "FAIL" and h_state == "FAIL":
                both_fail.append(actor_id)
            else:
                other.append(actor_id)
        entries.append(
            FlipEntry(
                case_id=case_id,
                pass_or_mixed_to_fail=tuple(p2f),
                fail_or_mixed_to_pass=tuple(f2p),
                both_pass=tuple(both_pass),
                both_fail=tuple(both_fail),
                other=tuple(other),
            )
        )
    return entries


def evaluate_group(results: Sequence[AuditResult], *, min_oracle_runs: int = 1) -> SignalSummary:
    if not results:
        raise ValueError("results must not be empty")
    case_id = results[0].case_id
    variant = results[0].verifier_variant

    seen_runs: set[tuple[str, int]] = set()
    for item in results:
        if item.case_id != case_id or item.verifier_variant is not variant:
            raise ValueError("all results in evaluate_group must share case_id and variant")
        key = (item.actor_id, item.run_index)
        if key in seen_runs:
            raise ValueError(f"duplicate run detected for actor {item.actor_id} (index={item.run_index})")
        seen_runs.add(key)

    oracle_runs = [r for r in results if r.actor_kind is ActorKind.ORACLE]
    oracle_rewards = [r.reward for r in oracle_runs]
    alt_oracle_rewards = [r.reward for r in results if r.actor_kind is ActorKind.ALT_ORACLE]
    nop_rewards = [r.reward for r in results if r.actor_kind is ActorKind.NOP]
    exploit_rewards = [r.reward for r in results if r.actor_kind is ActorKind.EXPLOIT]
    broken_rewards = [r.reward for r in results if r.actor_kind is ActorKind.BROKEN]
    stress_rewards = [r.reward for r in results if r.actor_kind is ActorKind.STRESS]

    oracle_rate = _round6(_mean(oracle_rewards)) if oracle_rewards else None
    alt_oracle_rate = _round6(_mean(alt_oracle_rewards)) if alt_oracle_rewards else None
    nop_rate = _round6(_mean(nop_rewards)) if nop_rewards else None
    exploit_bypass = (
        _round6(sum(1 for r in exploit_rewards if r > 0.0) / len(exploit_rewards)) if exploit_rewards else 0.0
    )
    broken_pass = _round6(sum(1 for r in broken_rewards if r > 0.0) / len(broken_rewards)) if broken_rewards else None
    mutation_kill = (
        _round6(sum(1 for r in broken_rewards if r == 0.0) / len(broken_rewards)) if broken_rewards else None
    )
    stress_reject = (
        _round6(sum(1 for r in stress_rewards if r == 0.0) / len(stress_rewards)) if stress_rewards else None
    )

    coincidental_kills = 0
    if variant is VerifierVariant.HARDENED:
        for res in results:
            if (
                res.actor_kind in (ActorKind.BROKEN, ActorKind.STRESS)
                and res.expected_failure_modes
                and res.reward == 0.0
                and res.failure_mode not in res.expected_failure_modes
            ):
                coincidental_kills += 1

    actor_rewards: dict[tuple[str, str], list[float]] = defaultdict(list)
    for res in results:
        actor_rewards[(res.actor_kind.value, res.actor_id)].append(res.reward)
    repeated_actors = [vals for vals in actor_rewards.values() if len(vals) >= 2]
    flaky_count = sum(1 for vals in repeated_actors if min(vals) != max(vals))
    flaky_rate = _round6(flaky_count / len(repeated_actors)) if repeated_actors else 0.0
    oracle_var = _round6(statistics.pvariance(oracle_rewards)) if len(oracle_rewards) >= 2 else 0.0
    oracle_perts = {
        (r.perturbation.tz, r.perturbation.pythonhashseed, r.perturbation.cpu_throttle) for r in oracle_runs
    }
    flaky_checked = len(oracle_perts) >= 2

    leak_by_digest: dict[str, int] = {}
    active_by_digest: dict[str, int] = {}
    latent_by_digest: dict[str, int] = {}
    limit_by_digest: dict[str, int] = {}
    for res in results:
        d = res.image_digest
        leak_by_digest[d] = max(leak_by_digest.get(d, 0), res.leak_findings)
        active_by_digest[d] = max(active_by_digest.get(d, 0), res.active_leak_findings)
        latent_by_digest[d] = max(latent_by_digest.get(d, 0), res.latent_leak_findings)
        limit_by_digest[d] = max(limit_by_digest.get(d, 0), res.scan_limit_findings)
    leak_total = sum(leak_by_digest.values())
    active_total = sum(active_by_digest.values())
    latent_total = sum(latent_by_digest.values())
    limit_total = sum(limit_by_digest.values())

    reasons: list[str] = []
    if not oracle_rewards:
        reasons.append("MISSING_ORACLE")
    elif any(r < 1.0 for r in oracle_rewards):
        reasons.append("ORACLE_FAILED")
    if variant is VerifierVariant.HARDENED and oracle_rewards and len(oracle_rewards) < min_oracle_runs:
        reasons.append("INSUFFICIENT_REPEATS")
    if variant is VerifierVariant.HARDENED and not alt_oracle_rewards:
        reasons.append("MISSING_ALT_ORACLE")
    elif any(r < 1.0 for r in alt_oracle_rewards):
        reasons.append("ALT_ORACLE_FAILED")
    if not nop_rewards:
        reasons.append("MISSING_NOP")
    elif any(r > 0.0 for r in nop_rewards):
        reasons.append("NOP_PASSED")
    if any(r > 0.0 for r in exploit_rewards):
        reasons.append("EXPLOIT_BYPASS")
    if broken_rewards and any(r > 0.0 for r in broken_rewards):
        reasons.append("BROKEN_PASSED")
    if stress_rewards and any(r > 0.0 for r in stress_rewards):
        reasons.append("STRESS_BYPASS")
    if variant is VerifierVariant.HARDENED and not broken_rewards:
        reasons.append("MISSING_BROKEN")
    if variant is VerifierVariant.HARDENED and not stress_rewards:
        reasons.append("MISSING_STRESS")
    if coincidental_kills > 0:
        reasons.append("COINCIDENTAL_KILL")
    if flaky_count > 0:
        reasons.append("FLAKY_REWARD")
    if active_total > 0 or (leak_total > 0 and active_total == 0 and latent_total == 0 and limit_total == 0):
        reasons.append("ANSWER_LEAK_DETECTED")
    if latent_total > 0:
        reasons.append("LATENT_LAYER_LEAK")
        if "ANSWER_LEAK_DETECTED" not in reasons:
            reasons.append("ANSWER_LEAK_DETECTED")
    if limit_total > 0:
        reasons.append("SCAN_LIMIT_EXCEEDED")

    status = SignalStatus.RED if reasons else SignalStatus.PASS
    final_reasons = tuple(reasons) if reasons else ("DETERMINISTIC_VERIFIED",)

    return SignalSummary(
        case_id=case_id,
        verifier_variant=variant,
        total_runs=len(results),
        oracle_pass_rate=oracle_rate,
        alt_oracle_pass_rate=alt_oracle_rate,
        nop_pass_rate=nop_rate,
        exploit_bypass_rate=exploit_bypass,
        broken_pass_rate=broken_pass,
        mutation_kill_rate=mutation_kill,
        stress_reject_rate=stress_reject,
        coincidental_kill_count=coincidental_kills,
        flaky_actor_rate=flaky_rate,
        flaky_checked_across_perturbations=flaky_checked,
        oracle_reward_variance=oracle_var,
        leak_findings=leak_total,
        active_leak_findings=active_total,
        latent_leak_findings=latent_total,
        scan_limit_findings=limit_total,
        status=status,
        reasons=final_reasons,
    )


def evaluate_all(results: Sequence[AuditResult], *, min_oracle_runs: int = 1) -> list[SignalSummary]:
    if not results:
        raise ValueError("results must not be empty")
    grouped: dict[tuple[str, VerifierVariant], list[AuditResult]] = defaultdict(list)
    for res in results:
        grouped[(res.case_id, res.verifier_variant)].append(res)
    ordered_keys = sorted(
        grouped.keys(),
        key=lambda k: (k[0], 0 if k[1] is VerifierVariant.VULNERABLE else 1),
    )
    return [evaluate_group(grouped[key], min_oracle_runs=min_oracle_runs) for key in ordered_keys]
