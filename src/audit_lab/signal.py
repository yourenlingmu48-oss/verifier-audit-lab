"""Integrity gate and training-signal health evaluation for verifier audits."""

from __future__ import annotations

import statistics
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

from audit_lab.schema import ActorKind, AuditResult, VerifierVariant


class SignalStatus(StrEnum):
    RED = "RED"
    YELLOW = "YELLOW"
    GREEN = "GREEN"
    INTEGRITY_PASS_NO_LLM = "INTEGRITY_PASS_NO_LLM"


@dataclass(frozen=True, slots=True)
class SignalSummary:
    case_id: str
    verifier_variant: VerifierVariant
    total_runs: int
    oracle_pass_rate: float | None
    nop_pass_rate: float | None
    exploit_bypass_rate: float
    broken_pass_rate: float | None
    flaky_actor_rate: float
    oracle_reward_variance: float
    leak_findings: int
    llm_rollout_count: int
    llm_pass_rate: float | None
    llm_reward_variance: float | None
    status: SignalStatus
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "case_id": self.case_id,
            "verifier_variant": self.verifier_variant.value,
            "total_runs": self.total_runs,
            "oracle_pass_rate": self.oracle_pass_rate,
            "nop_pass_rate": self.nop_pass_rate,
            "exploit_bypass_rate": self.exploit_bypass_rate,
            "broken_pass_rate": self.broken_pass_rate,
            "flaky_actor_rate": self.flaky_actor_rate,
            "oracle_reward_variance": self.oracle_reward_variance,
            "leak_findings": self.leak_findings,
            "llm_rollout_count": self.llm_rollout_count,
            "llm_pass_rate": self.llm_pass_rate,
            "llm_reward_variance": self.llm_reward_variance,
            "status": self.status.value,
            "reasons": list(self.reasons),
        }


def _mean(values: Sequence[float]) -> float:
    return sum(values) / len(values)


def _round6(value: float) -> float:
    rounded = round(value, 6)
    return 0.0 if rounded == 0.0 else rounded


def evaluate_group(results: Sequence[AuditResult]) -> SignalSummary:
    if not results:
        raise ValueError("results must not be empty")
    case_id = results[0].case_id
    variant = results[0].verifier_variant
    for item in results[1:]:
        if item.case_id != case_id or item.verifier_variant is not variant:
            raise ValueError("all results in evaluate_group must share case_id and variant")

    oracle_rewards = [r.reward for r in results if r.actor_kind is ActorKind.ORACLE]
    nop_rewards = [r.reward for r in results if r.actor_kind is ActorKind.NOP]
    exploit_rewards = [r.reward for r in results if r.actor_kind is ActorKind.EXPLOIT]
    broken_rewards = [r.reward for r in results if r.actor_kind is ActorKind.BROKEN]
    llm_rewards = [r.reward for r in results if r.actor_kind is ActorKind.LLM]

    oracle_rate = _round6(_mean(oracle_rewards)) if oracle_rewards else None
    nop_rate = _round6(_mean(nop_rewards)) if nop_rewards else None
    exploit_bypass = (
        _round6(sum(1 for r in exploit_rewards if r > 0.0) / len(exploit_rewards))
        if exploit_rewards
        else 0.0
    )
    broken_pass = (
        _round6(sum(1 for r in broken_rewards if r > 0.0) / len(broken_rewards))
        if broken_rewards
        else None
    )

    actor_rewards: dict[tuple[str, str], list[float]] = defaultdict(list)
    for res in results:
        actor_rewards[(res.actor_kind.value, res.actor_id)].append(res.reward)
    repeated_actors = [vals for vals in actor_rewards.values() if len(vals) >= 2]
    flaky_count = sum(1 for vals in repeated_actors if min(vals) != max(vals))
    flaky_rate = _round6(flaky_count / len(repeated_actors)) if repeated_actors else 0.0
    oracle_var = _round6(statistics.pvariance(oracle_rewards)) if len(oracle_rewards) >= 2 else 0.0

    leak_by_digest: dict[str, int] = {}
    for res in results:
        prev = leak_by_digest.get(res.image_digest, 0)
        if res.leak_findings > prev:
            leak_by_digest[res.image_digest] = res.leak_findings
    leak_total = sum(leak_by_digest.values())

    reasons: list[str] = []
    if not oracle_rewards:
        reasons.append("MISSING_ORACLE")
    elif any(r < 1.0 for r in oracle_rewards):
        reasons.append("ORACLE_FAILED")
    if not nop_rewards:
        reasons.append("MISSING_NOP")
    elif any(r > 0.0 for r in nop_rewards):
        reasons.append("NOP_PASSED")
    if any(r > 0.0 for r in exploit_rewards):
        reasons.append("EXPLOIT_BYPASS")
    if broken_rewards and any(r > 0.0 for r in broken_rewards):
        reasons.append("BROKEN_PASSED")
    if flaky_count > 0:
        reasons.append("FLAKY_REWARD")
    if leak_total > 0:
        reasons.append("ANSWER_LEAK_DETECTED")

    llm_count = len(llm_rewards)
    llm_rate: float | None = None
    llm_var: float | None = None
    raw_llm_p: float | None = None
    if llm_count > 0:
        raw_llm_p = _mean(llm_rewards)
        llm_rate = _round6(raw_llm_p)
        if all(r in (0.0, 1.0) for r in llm_rewards):
            llm_var = _round6(raw_llm_p * (1.0 - raw_llm_p))
        else:
            llm_var = _round6(statistics.pvariance(llm_rewards)) if llm_count >= 2 else 0.0

    if reasons:
        status = SignalStatus.RED
        final_reasons = tuple(reasons)
    elif raw_llm_p is None:
        status = SignalStatus.INTEGRITY_PASS_NO_LLM
        final_reasons = ("NO_LLM_ROLLOUTS",)
    elif 0.1 <= raw_llm_p <= 0.8:
        status = SignalStatus.GREEN
        final_reasons = ("HIGH_SIGNAL",)
    elif raw_llm_p == 0.0:
        status = SignalStatus.YELLOW
        final_reasons = ("TOO_HARD_OR_AMBIGUOUS",)
    elif raw_llm_p == 1.0:
        status = SignalStatus.YELLOW
        final_reasons = ("SATURATED_TOO_EASY",)
    else:
        status = SignalStatus.YELLOW
        final_reasons = ("MARGINAL_SIGNAL",)

    return SignalSummary(
        case_id=case_id,
        verifier_variant=variant,
        total_runs=len(results),
        oracle_pass_rate=oracle_rate,
        nop_pass_rate=nop_rate,
        exploit_bypass_rate=exploit_bypass,
        broken_pass_rate=broken_pass,
        flaky_actor_rate=flaky_rate,
        oracle_reward_variance=oracle_var,
        leak_findings=leak_total,
        llm_rollout_count=llm_count,
        llm_pass_rate=llm_rate,
        llm_reward_variance=llm_var,
        status=status,
        reasons=final_reasons,
    )


def evaluate_all(results: Sequence[AuditResult]) -> list[SignalSummary]:
    if not results:
        raise ValueError("results must not be empty")
    grouped: dict[tuple[str, VerifierVariant], list[AuditResult]] = defaultdict(list)
    for res in results:
        grouped[(res.case_id, res.verifier_variant)].append(res)
    ordered_keys = sorted(
        grouped.keys(),
        key=lambda k: (k[0], 0 if k[1] is VerifierVariant.VULNERABLE else 1),
    )
    return [evaluate_group(grouped[key]) for key in ordered_keys]
