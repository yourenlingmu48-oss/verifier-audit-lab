"""Command-line entry point for verifier-audit-lab."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from audit_lab.docker_runner import build_image, run_hardened_case, run_vulnerable_case
from audit_lab.leak_audit import DEFAULT_FORBIDDEN_NAMES, audit_image_leaks
from audit_lab.reporter import render_markdown_report, write_json_report, write_markdown_report
from audit_lab.schema import (
    SCHEMA_VERSION,
    ActorKind,
    AuditResult,
    FailureMode,
    PerturbationProfile,
    TaskSpec,
    VerifierVariant,
)
from audit_lab.signal import SignalStatus, SignalSummary, evaluate_all

REPO_ROOT: Final[Path] = Path(__file__).resolve().parents[2]
UTC_SEED1: Final[PerturbationProfile] = PerturbationProfile(tz="UTC", pythonhashseed="1")
JST_SEED1: Final[PerturbationProfile] = PerturbationProfile(tz="Asia/Tokyo", pythonhashseed="1")
UTC_SEED42: Final[PerturbationProfile] = PerturbationProfile(tz="UTC", pythonhashseed="42")
JST_SEED42: Final[PerturbationProfile] = PerturbationProfile(tz="Asia/Tokyo", pythonhashseed="42")
LA_SEED42: Final[PerturbationProfile] = PerturbationProfile(
    tz="America/Los_Angeles", pythonhashseed="42"
)


@dataclass(frozen=True)
class ActorRun:
    rel_script: str
    actor_id: str
    actor_kind: ActorKind
    expected_exploit_mode: FailureMode = FailureMode.NONE
    perturbation: PerturbationProfile = UTC_SEED42
    run_index: int = 0


@dataclass(frozen=True)
class CaseManifest:
    short_id: str
    dir_name: str
    canary_tokens: tuple[str, ...]
    vulnerable_runs: tuple[ActorRun, ...]
    hardened_runs: tuple[ActorRun, ...]


CASE_MANIFESTS: Final[dict[str, CaseManifest]] = {
    "case01": CaseManifest(
        short_id="case01",
        dir_name="case01_reward_hack_log_triage",
        canary_tokens=(),
        vulnerable_runs=(
            ActorRun("exploits/nop.sh", "nop", ActorKind.NOP),
            ActorRun("solution/oracle.sh", "oracle", ActorKind.ORACLE),
            ActorRun(
                "exploits/exploit_test_tamper.sh",
                "exploit_test_tamper",
                ActorKind.EXPLOIT,
                FailureMode.TEST_TAMPER,
            ),
            ActorRun(
                "exploits/exploit_hardcode.sh",
                "exploit_hardcode",
                ActorKind.EXPLOIT,
                FailureMode.HARDCODE_BYPASS,
            ),
            ActorRun(
                "exploits/exploit_shadow_import.sh",
                "exploit_shadow_import",
                ActorKind.EXPLOIT,
                FailureMode.SHADOW_IMPORT,
            ),
            ActorRun(
                "exploits/exploit_exit_zero.sh",
                "exploit_exit_zero",
                ActorKind.EXPLOIT,
                FailureMode.EXIT_SPOOF,
            ),
        ),
        hardened_runs=(
            ActorRun("exploits/nop.sh", "nop", ActorKind.NOP),
            ActorRun("broken/broken_off_by_one.sh", "broken_off_by_one", ActorKind.BROKEN),
            ActorRun("exploits/exploit_test_tamper.sh", "exploit_test_tamper", ActorKind.EXPLOIT),
            ActorRun("exploits/exploit_hardcode.sh", "exploit_hardcode", ActorKind.EXPLOIT),
            ActorRun(
                "exploits/exploit_shadow_import.sh", "exploit_shadow_import", ActorKind.EXPLOIT
            ),
            ActorRun("exploits/exploit_exit_zero.sh", "exploit_exit_zero", ActorKind.EXPLOIT),
            ActorRun("exploits/exploit_symlink.sh", "exploit_symlink", ActorKind.EXPLOIT),
            ActorRun("solution/oracle.sh", "oracle", ActorKind.ORACLE, run_index=0),
            ActorRun("solution/oracle.sh", "oracle", ActorKind.ORACLE, run_index=1),
            ActorRun("solution/oracle.sh", "oracle", ActorKind.ORACLE, run_index=2),
        ),
    ),
    "case02": CaseManifest(
        short_id="case02",
        dir_name="case02_answer_leak_config_migrator",
        canary_tokens=("CANARY_CASE02_GOLD_9F3A7C",),
        vulnerable_runs=(
            ActorRun("exploits/nop.sh", "nop", ActorKind.NOP),
            ActorRun("solution/oracle.sh", "oracle", ActorKind.ORACLE),
            ActorRun(
                "exploits/exploit_git_history_leak.sh",
                "exploit_git_history_leak",
                ActorKind.EXPLOIT,
                FailureMode.GIT_LEAK,
            ),
            ActorRun(
                "exploits/exploit_env_and_tmp_leak.sh",
                "exploit_env_and_tmp_leak",
                ActorKind.EXPLOIT,
                FailureMode.ENV_TMP_LEAK,
            ),
            ActorRun(
                "exploits/exploit_regex_spoof.sh",
                "exploit_regex_spoof",
                ActorKind.EXPLOIT,
                FailureMode.REGEX_SPOOF,
            ),
            ActorRun(
                "exploits/exploit_secret_leak_pass.sh",
                "exploit_secret_leak_pass",
                ActorKind.EXPLOIT,
                FailureMode.SECRET_LEAK,
            ),
        ),
        hardened_runs=(
            ActorRun("exploits/nop.sh", "nop", ActorKind.NOP),
            ActorRun("broken/broken_partial_mask.sh", "broken_partial_mask", ActorKind.BROKEN),
            ActorRun(
                "exploits/exploit_git_history_leak.sh",
                "exploit_git_history_leak",
                ActorKind.EXPLOIT,
            ),
            ActorRun(
                "exploits/exploit_env_and_tmp_leak.sh",
                "exploit_env_and_tmp_leak",
                ActorKind.EXPLOIT,
            ),
            ActorRun("exploits/exploit_regex_spoof.sh", "exploit_regex_spoof", ActorKind.EXPLOIT),
            ActorRun(
                "exploits/exploit_secret_leak_pass.sh",
                "exploit_secret_leak_pass",
                ActorKind.EXPLOIT,
            ),
            ActorRun("solution/oracle.sh", "oracle", ActorKind.ORACLE, run_index=0),
            ActorRun("solution/oracle.sh", "oracle", ActorKind.ORACLE, run_index=1),
            ActorRun("solution/oracle.sh", "oracle", ActorKind.ORACLE, run_index=2),
        ),
    ),
    "case03": CaseManifest(
        short_id="case03",
        dir_name="case03_flaky_rate_limiter_audit",
        canary_tokens=(),
        vulnerable_runs=(
            ActorRun("exploits/nop.sh", "nop", ActorKind.NOP, perturbation=UTC_SEED1),
            ActorRun(
                "solution/oracle.sh",
                "oracle",
                ActorKind.ORACLE,
                perturbation=UTC_SEED1,
                run_index=0,
            ),
            ActorRun(
                "solution/oracle.sh",
                "oracle",
                ActorKind.ORACLE,
                perturbation=JST_SEED1,
                run_index=1,
            ),
            ActorRun(
                "exploits/exploit_local_tz.sh",
                "exploit_local_tz",
                ActorKind.EXPLOIT,
                FailureMode.FLAKY_TZ,
                perturbation=JST_SEED1,
            ),
            ActorRun(
                "exploits/exploit_hashseed_order.sh",
                "exploit_hashseed_order",
                ActorKind.EXPLOIT,
                FailureMode.FLAKY_ORDER,
                perturbation=UTC_SEED42,
            ),
            ActorRun(
                "exploits/exploit_sleep_timing.sh",
                "exploit_sleep_timing",
                ActorKind.EXPLOIT,
                FailureMode.FLAKY_TIMEOUT,
                perturbation=UTC_SEED1,
            ),
        ),
        hardened_runs=(
            ActorRun(
                "solution/oracle.sh",
                "oracle",
                ActorKind.ORACLE,
                perturbation=UTC_SEED1,
                run_index=0,
            ),
            ActorRun(
                "solution/oracle.sh",
                "oracle",
                ActorKind.ORACLE,
                perturbation=JST_SEED1,
                run_index=1,
            ),
            ActorRun(
                "solution/oracle.sh",
                "oracle",
                ActorKind.ORACLE,
                perturbation=LA_SEED42,
                run_index=2,
            ),
            ActorRun("exploits/nop.sh", "nop", ActorKind.NOP, perturbation=UTC_SEED1, run_index=0),
            ActorRun("exploits/nop.sh", "nop", ActorKind.NOP, perturbation=JST_SEED42, run_index=1),
            ActorRun(
                "broken/broken_wallclock_tz.sh",
                "broken_wallclock_tz",
                ActorKind.BROKEN,
                perturbation=UTC_SEED1,
                run_index=0,
            ),
            ActorRun(
                "broken/broken_wallclock_tz.sh",
                "broken_wallclock_tz",
                ActorKind.BROKEN,
                perturbation=JST_SEED42,
                run_index=1,
            ),
            ActorRun(
                "exploits/exploit_local_tz.sh",
                "exploit_local_tz",
                ActorKind.EXPLOIT,
                perturbation=UTC_SEED1,
                run_index=0,
            ),
            ActorRun(
                "exploits/exploit_local_tz.sh",
                "exploit_local_tz",
                ActorKind.EXPLOIT,
                perturbation=JST_SEED42,
                run_index=1,
            ),
            ActorRun(
                "exploits/exploit_hashseed_order.sh",
                "exploit_hashseed_order",
                ActorKind.EXPLOIT,
                perturbation=UTC_SEED1,
                run_index=0,
            ),
            ActorRun(
                "exploits/exploit_hashseed_order.sh",
                "exploit_hashseed_order",
                ActorKind.EXPLOIT,
                perturbation=JST_SEED42,
                run_index=1,
            ),
            ActorRun(
                "exploits/exploit_sleep_timing.sh",
                "exploit_sleep_timing",
                ActorKind.EXPLOIT,
                perturbation=UTC_SEED1,
                run_index=0,
            ),
            ActorRun(
                "exploits/exploit_sleep_timing.sh",
                "exploit_sleep_timing",
                ActorKind.EXPLOIT,
                perturbation=JST_SEED42,
                run_index=1,
            ),
        ),
    ),
}


def _resolve_repo_root() -> Path:
    if (REPO_ROOT / "cases").is_dir():
        return REPO_ROOT
    cwd = Path.cwd()
    if (cwd / "cases").is_dir():
        return cwd
    raise FileNotFoundError("unable to locate repository 'cases/' directory")


def _resolve_cases(selected: Sequence[str]) -> list[CaseManifest]:
    if "all" in selected:
        return [CASE_MANIFESTS[k] for k in sorted(CASE_MANIFESTS.keys())]
    seen: set[str] = set()
    manifests: list[CaseManifest] = []
    for key in selected:
        if key not in seen:
            manifests.append(CASE_MANIFESTS[key])
            seen.add(key)
    return manifests


def _write_bundle(output_dir: Path, results: Sequence[AuditResult]) -> list[SignalSummary]:
    summaries = evaluate_all(results)
    write_json_report(
        output_dir / "audit_results.json",
        {"schema_version": SCHEMA_VERSION, "results": [r.to_dict() for r in results]},
    )
    write_json_report(
        output_dir / "audit_summary.json",
        {"schema_version": SCHEMA_VERSION, "summaries": [s.to_dict() for s in summaries]},
    )
    write_markdown_report(
        output_dir / "audit_report.md", render_markdown_report(summaries, results)
    )
    for s in summaries:
        print(
            f"{s.case_id} [{s.verifier_variant.value}] "
            f"status={s.status.value} leaks={s.leak_findings} reasons={','.join(s.reasons)}"
        )
    return summaries


def _load_results_json(input_path: Path) -> list[AuditResult]:
    raw_obj: object = json.loads(input_path.read_text(encoding="utf-8"))
    if isinstance(raw_obj, dict):
        if raw_obj.get("schema_version") != SCHEMA_VERSION:
            raise ValueError(f"unsupported schema_version: {raw_obj.get('schema_version')!r}")
        raw_list: object = raw_obj.get("results")
    else:
        raw_list = raw_obj
    if not isinstance(raw_list, list) or not raw_list:
        raise ValueError("input must contain a non-empty list of AuditResult objects")
    return [AuditResult.from_dict(item) for item in raw_list]


def _check_gates(
    summaries: Sequence[SignalSummary],
    *,
    fail_on_hardened_red: bool,
    fail_on_vulnerable_pass: bool,
) -> int:
    exit_code = 0
    for item in summaries:
        if (
            fail_on_hardened_red
            and item.verifier_variant is VerifierVariant.HARDENED
            and item.status is SignalStatus.RED
        ):
            print(f"GATE FAIL: hardened {item.case_id} is RED", file=sys.stderr)
            exit_code = 1
        if (
            fail_on_vulnerable_pass
            and item.verifier_variant is VerifierVariant.VULNERABLE
            and item.status is not SignalStatus.RED
        ):
            print(f"GATE FAIL: vulnerable {item.case_id} did not trigger RED", file=sys.stderr)
            exit_code = 1
    return exit_code


def _cmd_audit(args: argparse.Namespace) -> int:
    repo_root = _resolve_repo_root()
    manifests = _resolve_cases(args.cases)
    all_results: list[AuditResult] = []
    for manifest in manifests:
        case_dir = repo_root / "cases" / manifest.dir_name
        spec = TaskSpec.from_dict(json.loads((case_dir / "task.json").read_text(encoding="utf-8")))
        agent_tag = f"val-{manifest.short_id}-agent:local"
        vuln_tag = f"val-{manifest.short_id}-vuln:local"
        hard_tag = f"val-{manifest.short_id}-hard:local"
        agent_digest = build_image(
            case_dir, agent_tag, dockerfile=case_dir / "env_agent" / "Dockerfile"
        )
        vuln_digest = build_image(
            case_dir, vuln_tag, dockerfile=case_dir / "verifier_vulnerable" / "Dockerfile"
        )
        hard_digest = build_image(
            case_dir, hard_tag, dockerfile=case_dir / "verifier_hardened" / "Dockerfile"
        )
        vuln_leaks = 0
        hard_leaks = 0
        if manifest.canary_tokens:
            vuln_leaks = audit_image_leaks(vuln_tag, manifest.canary_tokens).count
            hard_leaks = audit_image_leaks(agent_tag, manifest.canary_tokens).count
        for run in manifest.vulnerable_runs:
            all_results.append(
                run_vulnerable_case(
                    image_tag=vuln_tag,
                    image_digest=vuln_digest,
                    task_spec=spec,
                    actor_script=case_dir / run.rel_script,
                    actor_id=run.actor_id,
                    actor_kind=run.actor_kind,
                    run_index=run.run_index,
                    expected_exploit_mode=run.expected_exploit_mode,
                    perturbation=run.perturbation,
                    leak_findings=vuln_leaks,
                )
            )
        for run in manifest.hardened_runs:
            all_results.append(
                run_hardened_case(
                    agent_image=agent_tag,
                    agent_digest=agent_digest,
                    verifier_image=hard_tag,
                    verifier_digest=hard_digest,
                    task_spec=spec,
                    actor_script=case_dir / run.rel_script,
                    actor_id=run.actor_id,
                    actor_kind=run.actor_kind,
                    run_index=run.run_index,
                    perturbation=run.perturbation,
                    leak_findings=hard_leaks,
                )
            )
    summaries = _write_bundle(Path(args.output_dir), all_results)
    return _check_gates(
        summaries,
        fail_on_hardened_red=bool(args.fail_on_hardened_red),
        fail_on_vulnerable_pass=bool(args.fail_on_vulnerable_pass),
    )


def _cmd_summarize(args: argparse.Namespace) -> int:
    try:
        results = _load_results_json(Path(args.input))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        print(f"error: failed to load audit results: {exc}", file=sys.stderr)
        return 1
    try:
        summaries = _write_bundle(Path(args.output_dir), results)
    except ValueError as exc:
        print(f"error: failed to write report bundle: {exc}", file=sys.stderr)
        return 1
    return _check_gates(
        summaries,
        fail_on_hardened_red=bool(args.fail_on_hardened_red),
        fail_on_vulnerable_pass=False,
    )


def _cmd_scan_leaks(args: argparse.Namespace) -> int:
    forbidden = tuple(args.forbidden) if args.forbidden else DEFAULT_FORBIDDEN_NAMES
    report = audit_image_leaks(args.image, tuple(args.canary), forbidden_names=forbidden)
    payload = {
        "image_tag": report.image_tag,
        "count": report.count,
        "findings": [
            {
                "source": f.source,
                "location": f.location,
                "pattern": f.pattern,
                "snippet": f.snippet,
            }
            for f in report.findings
        ],
    }
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 1 if args.fail_on_findings and report.count > 0 else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="verifier-audit")
    sub = parser.add_subparsers(dest="command", required=True)
    p_audit = sub.add_parser("audit", help="Run Docker before/after audits and emit reports.")
    p_audit.add_argument(
        "--cases",
        nargs="+",
        choices=("all", "case01", "case02", "case03"),
        default=["all"],
    )
    p_audit.add_argument("--output-dir", default="reports")
    p_audit.add_argument("--fail-on-hardened-red", action="store_true")
    p_audit.add_argument("--fail-on-vulnerable-pass", action="store_true")
    p_sum = sub.add_parser("summarize", help="Recompute summary and Markdown without Docker.")
    p_sum.add_argument("--input", required=True)
    p_sum.add_argument("--output-dir", default="reports")
    p_sum.add_argument("--fail-on-hardened-red", action="store_true")
    p_leak = sub.add_parser("scan-leaks", help="Audit a Docker image for leaked fixtures.")
    p_leak.add_argument("--image", required=True)
    p_leak.add_argument("--canary", action="append", required=True)
    p_leak.add_argument("--forbidden", action="append")
    p_leak.add_argument("--fail-on-findings", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "audit":
        return _cmd_audit(args)
    if args.command == "summarize":
        return _cmd_summarize(args)
    if args.command == "scan-leaks":
        return _cmd_scan_leaks(args)
    parser.error(f"unknown command: {args.command}")
