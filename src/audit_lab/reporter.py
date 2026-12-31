"""Deterministic JSON and Markdown report generation for audit results."""

from __future__ import annotations

import json
import os
from collections import defaultdict
from collections.abc import Sequence
from pathlib import Path

from audit_lab.schema import AuditResult, VerifierVariant
from audit_lab.signal import SignalSummary


def _o_nofollow() -> int:
    return int(os.O_NOFOLLOW) if hasattr(os, "O_NOFOLLOW") else 0


def _escape_md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").replace("\r", " ").strip()


def _write_text_no_symlink(path: Path, text: str) -> None:
    if path.is_symlink():
        raise ValueError(f"refusing to write through symlink: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise ValueError(f"refusing to write through symlink: {path}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _o_nofollow()
    fd = os.open(str(path), flags, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def write_json_report(path: Path, payload: dict[str, object]) -> None:
    serialized = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    _write_text_no_symlink(path, serialized)


def write_markdown_report(path: Path, content: str) -> None:
    _write_text_no_symlink(path, content if content.endswith("\n") else content + "\n")


def _fmt_opt(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.2f}"


def render_markdown_report(
    summaries: Sequence[SignalSummary],
    results: Sequence[AuditResult],
) -> str:
    lines: list[str] = [
        "# Verifier Audit Report",
        "",
        "## Case Summary",
        "",
        (
            "| Case | Variant | P_oracle | P_nop | B_exploit | B_broken "
            "| Kill Rate | F_flip | Leaks | Status | Reasons |"
        ),
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- | :--- |",
    ]
    for s in summaries:
        reasons_str = _escape_md(", ".join(s.reasons))
        lines.append(
            f"| `{s.case_id}` | `{s.verifier_variant.value}` | {_fmt_opt(s.oracle_pass_rate)} "
            f"| {_fmt_opt(s.nop_pass_rate)} | {s.exploit_bypass_rate:.2f} "
            f"| {_fmt_opt(s.broken_pass_rate)} | {_fmt_opt(s.mutation_kill_rate)} "
            f"| {s.flaky_actor_rate:.2f} | {s.leak_findings} "
            f"| `{s.status.value}` | `{reasons_str}` |"
        )
    grouped: dict[tuple[str, VerifierVariant, str, str], list[AuditResult]] = defaultdict(list)
    for res in results:
        grouped[(res.case_id, res.verifier_variant, res.actor_kind.value, res.actor_id)].append(res)
    lines.extend(
        [
            "",
            "## Actor Matrix",
            "",
            ("| Case | Variant | Actor | Kind | Runs | Mean Reward | Min-Max | Failure Modes | Artifact Hashes |"),
            "| :--- | :--- | :--- | :--- | ---: | ---: | :---: | :--- | :--- |",
        ]
    )
    ordered_keys = sorted(
        grouped.keys(),
        key=lambda k: (k[0], 0 if k[1] is VerifierVariant.VULNERABLE else 1, k[2], k[3]),
    )
    for case_id, variant, kind, actor_id in ordered_keys:
        batch = grouped[(case_id, variant, kind, actor_id)]
        rewards = [r.reward for r in batch]
        modes = _escape_md(", ".join(sorted({r.failure_mode.value for r in batch})))
        all_hashes: set[str] = set()
        for r in batch:
            for p, h in r.artifact_hashes:
                all_hashes.add(f"{Path(p).name}:{h[:8]}")
        hash_str = _escape_md(", ".join(sorted(all_hashes))) if all_hashes else "n/a"
        lines.append(
            f"| `{case_id}` | `{variant.value}` | `{_escape_md(actor_id)}` | `{kind}` "
            f"| {len(batch)} | {sum(rewards) / len(rewards):.2f} "
            f"| {min(rewards):.2f}-{max(rewards):.2f} | `{modes}` | `{hash_str}` |"
        )
    return "\n".join(lines) + "\n"
