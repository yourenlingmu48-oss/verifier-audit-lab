"""Command-line entry point for verifier-audit-lab."""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import json
import subprocess
import sys
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from audit_lab.ablation import all_guards_effective, render_ablation_markdown, run_ablation_suite
from audit_lab.contract import (
    AuditManifest,
    compute_file_sha256,
    compute_spec_digest,
    load_json_strict,
    validate_case,
)
from audit_lab.docker_runner import build_image, run_hardened_case, run_vulnerable_case
from audit_lab.oci_scan import DEFAULT_FORBIDDEN_NAMES, audit_image_leaks
from audit_lab.reporter import render_markdown_report, write_json_report, write_markdown_report
from audit_lab.schema import SCHEMA_VERSION, AuditResult, TaskSpec, VerifierVariant
from audit_lab.signal import SignalStatus, SignalSummary, compute_flip_matrix, evaluate_all
from audit_lab.witness import check_case_mutants

REPO_ROOT: Final[Path] = Path(__file__).resolve().parents[2]
RUNTIME_PATH: Final[Path] = Path(__file__).resolve().parent / "verifier_runtime.py"


def _resolve_cases_dir(explicit: str | None) -> Path:
    if explicit:
        path = Path(explicit)
        if not path.is_dir():
            raise FileNotFoundError(f"cases directory not found: {path}")
        return path
    if (REPO_ROOT / "cases").is_dir():
        return REPO_ROOT / "cases"
    cwd_cases = Path.cwd() / "cases"
    if cwd_cases.is_dir():
        return cwd_cases
    raise FileNotFoundError("unable to locate repository 'cases/' directory")


def _discover_cases(cases_dir: Path, selected: Sequence[str]) -> list[Path]:
    available = sorted(p for p in cases_dir.iterdir() if p.is_dir() and (p / "task.json").is_file())
    if "all" in selected:
        return available
    chosen: list[Path] = []
    seen: set[Path] = set()
    for token in selected:
        matches = [p for p in available if p.name == token or p.name.startswith(f"{token}_")]
        if not matches:
            raise ValueError(f"unknown case selector: {token!r}")
        for m in matches:
            if m not in seen:
                chosen.append(m)
                seen.add(m)
    return chosen


def _load_manifest(case_dir: Path) -> AuditManifest:
    audit_path = case_dir / "audit.json"
    if not audit_path.is_file():
        raise FileNotFoundError(f"missing audit.json in {case_dir}")
    return AuditManifest.from_dict(load_json_strict(audit_path))


def _cleanup_docker_tags(tags: Sequence[str]) -> None:
    for tag in tags:
        with contextlib.suppress(subprocess.SubprocessError, OSError):
            subprocess.run(["docker", "rmi", "-f", tag], capture_output=True, timeout=30, check=False)


def _write_bundle(
    output_dir: Path,
    results: Sequence[AuditResult],
    *,
    min_oracle_runs: int = 1,
) -> list[SignalSummary]:
    summaries = evaluate_all(results, min_oracle_runs=min_oracle_runs)
    flip_entries = compute_flip_matrix(results)
    runtime_sha = compute_file_sha256(RUNTIME_PATH) if RUNTIME_PATH.is_file() else ""
    write_json_report(
        output_dir / "audit_results.json",
        {"schema_version": SCHEMA_VERSION, "results": [r.to_dict() for r in results]},
    )
    write_json_report(
        output_dir / "audit_summary.json",
        {
            "schema_version": SCHEMA_VERSION,
            "verifier_runtime_sha256": runtime_sha,
            "summaries": [s.to_dict() for s in summaries],
            "flip_matrix": [entry.to_dict() for entry in flip_entries],
        },
    )
    write_markdown_report(
        output_dir / "audit_report.md",
        render_markdown_report(
            summaries,
            results,
            flip_entries=flip_entries,
            verifier_runtime_sha256=runtime_sha,
        ),
    )
    for s in summaries:
        print(
            f"{s.case_id} [{s.verifier_variant.value}] "
            f"status={s.status.value} leaks={s.leak_findings} "
            f"(a={s.active_leak_findings},l={s.latent_leak_findings},lim={s.scan_limit_findings}) "
            f"coincidental={s.coincidental_kill_count} reasons={','.join(s.reasons)}"
        )
    return summaries


def _load_results_json(input_path: Path) -> list[AuditResult]:
    raw_obj: object = load_json_strict(input_path)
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
            print(f"GATE FAIL: hardened {item.case_id} is RED ({','.join(item.reasons)})", file=sys.stderr)
            exit_code = 1
        if (
            fail_on_vulnerable_pass
            and item.verifier_variant is VerifierVariant.VULNERABLE
            and item.status is not SignalStatus.RED
        ):
            print(f"GATE FAIL: vulnerable {item.case_id} did not trigger RED", file=sys.stderr)
            exit_code = 1
    return exit_code


def _cmd_validate(args: argparse.Namespace) -> int:
    try:
        cases_dir = _resolve_cases_dir(args.cases_dir)
        case_dirs = _discover_cases(cases_dir, args.cases)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if not case_dirs:
        print("error: no cases found to validate", file=sys.stderr)
        return 1
    exit_code = 0
    for cdir in case_dirs:
        errs = validate_case(cdir)
        if errs:
            print(f"[FAIL] {cdir.name}", file=sys.stderr)
            for err in errs:
                print(f"  - {err}", file=sys.stderr)
            exit_code = 1
            continue
        witness_note = ""
        if args.check_mutants:
            wit = check_case_mutants(cdir)
            if wit.errors:
                print(f"[FAIL] {cdir.name} (witness)", file=sys.stderr)
                for err in wit.errors:
                    print(f"  - {err}", file=sys.stderr)
                exit_code = 1
                continue
            witness_note = f", mutants={len(wit.witnesses)} witnessed"
        print(f"[OK] {cdir.name} (digest={compute_spec_digest(cdir)[:12]}{witness_note})")
    return exit_code


def _cmd_audit(args: argparse.Namespace) -> int:
    try:
        cases_dir = _resolve_cases_dir(args.cases_dir)
        case_dirs = _discover_cases(cases_dir, args.cases)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    run_tag = uuid.uuid4().hex[:8]
    built_tags: list[str] = []
    all_results: list[AuditResult] = []
    try:
        for case_dir in case_dirs:
            errs = validate_case(case_dir)
            if errs:
                print(f"error: invalid case {case_dir.name}: {errs}", file=sys.stderr)
                return 1
            task_spec = TaskSpec.from_dict(load_json_strict(case_dir / "task.json"))
            manifest = _load_manifest(case_dir)
            spec_digest = compute_spec_digest(case_dir)
            short = case_dir.name.split("_", 1)[0]

            agent_tag = f"val-{short}-agent-{run_tag}:local"
            vuln_tag = f"val-{short}-vuln-{run_tag}:local"
            hard_tag = f"val-{short}-hard-{run_tag}:local"
            built_tags.extend([agent_tag, vuln_tag, hard_tag])

            agent_digest = build_image(case_dir, agent_tag, dockerfile=case_dir / "env_agent" / "Dockerfile")
            vuln_digest = build_image(case_dir, vuln_tag, dockerfile=case_dir / "verifier_vulnerable" / "Dockerfile")
            hard_digest = build_image(case_dir, hard_tag, dockerfile=case_dir / "verifier_hardened" / "Dockerfile")

            vuln_rep = audit_image_leaks(vuln_tag, manifest.canary_tokens)
            hard_rep = audit_image_leaks(agent_tag, manifest.canary_tokens)

            for actor in manifest.vulnerable_actors:
                for p_idx in actor.perturbation_indices:
                    res = run_vulnerable_case(
                        image_tag=vuln_tag,
                        image_digest=vuln_digest,
                        task_spec=task_spec,
                        actor_script=case_dir / actor.script_rel_path,
                        actor_id=actor.actor_id,
                        actor_kind=actor.actor_kind,
                        run_index=p_idx,
                        expected_exploit_mode=actor.expected_exploit_mode,
                        expected_failure_modes=actor.expected_failure_modes,
                        perturbation=manifest.perturbations[p_idx],
                        leak_findings=vuln_rep.count,
                        active_leak_findings=vuln_rep.active_count,
                        latent_leak_findings=vuln_rep.latent_count,
                        scan_limit_findings=vuln_rep.limit_count,
                    )
                    all_results.append(dataclasses.replace(res, spec_digest=spec_digest))

            for actor in manifest.hardened_actors:
                for p_idx in actor.perturbation_indices:
                    res = run_hardened_case(
                        agent_image=agent_tag,
                        agent_digest=agent_digest,
                        verifier_image=hard_tag,
                        verifier_digest=hard_digest,
                        task_spec=task_spec,
                        actor_script=case_dir / actor.script_rel_path,
                        actor_id=actor.actor_id,
                        actor_kind=actor.actor_kind,
                        run_index=p_idx,
                        expected_failure_modes=actor.expected_failure_modes,
                        perturbation=manifest.perturbations[p_idx],
                        leak_findings=hard_rep.count,
                        active_leak_findings=hard_rep.active_count,
                        latent_leak_findings=hard_rep.latent_count,
                        scan_limit_findings=hard_rep.limit_count,
                    )
                    all_results.append(dataclasses.replace(res, spec_digest=spec_digest))
    finally:
        if args.cleanup_images and built_tags:
            _cleanup_docker_tags(built_tags)

    summaries = _write_bundle(Path(args.output_dir), all_results, min_oracle_runs=3)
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
    min_runs = int(args.min_oracle_runs)
    if min_runs < 1:
        print("error: --min-oracle-runs must be >= 1", file=sys.stderr)
        return 1
    try:
        summaries = _write_bundle(Path(args.output_dir), results, min_oracle_runs=min_runs)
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
    canaries = tuple(args.canary) if args.canary else ()
    report = audit_image_leaks(args.image, canaries, forbidden_names=forbidden)
    payload = {
        "image_tag": report.image_tag,
        "count": report.count,
        "active_count": report.active_count,
        "latent_count": report.latent_count,
        "limit_count": report.limit_count,
        "findings": [
            {
                "source": f.source,
                "exposure": f.exposure,
                "location": f.location,
                "pattern": f.pattern,
                "snippet": f.snippet,
            }
            for f in report.findings
        ],
    }
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 1 if args.fail_on_findings and report.count > 0 else 0


def _cmd_ablation(args: argparse.Namespace) -> int:
    rows = run_ablation_suite()
    if args.format == "json":
        print(json.dumps([r.to_dict() for r in rows], indent=2))
    else:
        print(render_ablation_markdown(rows), end="")
    if args.fail_on_ineffective and not all_guards_effective(rows):
        print("ABLATION FAIL: one or more guards did not change outcome", file=sys.stderr)
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="verifier-audit")
    sub = parser.add_subparsers(dest="command", required=True)
    p_val = sub.add_parser("validate", help="Validate case contracts without Docker.")
    p_val.add_argument("--cases", nargs="+", default=["all"])
    p_val.add_argument("--cases-dir", default=None)
    p_val.add_argument("--check-mutants", action="store_true")

    p_audit = sub.add_parser("audit", help="Run Docker before/after audits and emit reports.")
    p_audit.add_argument("--cases", nargs="+", default=["all"])
    p_audit.add_argument("--cases-dir", default=None)
    p_audit.add_argument("--output-dir", default="reports")
    p_audit.add_argument("--fail-on-hardened-red", action="store_true")
    p_audit.add_argument("--fail-on-vulnerable-pass", action="store_true")
    p_audit.add_argument("--cleanup-images", action="store_true")

    p_sum = sub.add_parser("summarize", help="Recompute summary and Markdown without Docker.")
    p_sum.add_argument("--input", required=True)
    p_sum.add_argument("--output-dir", default="reports")
    p_sum.add_argument("--min-oracle-runs", type=int, default=1)
    p_sum.add_argument("--fail-on-hardened-red", action="store_true")

    p_leak = sub.add_parser("scan-leaks", help="Audit a Docker/OCI image without running it.")
    p_leak.add_argument("--image", required=True)
    p_leak.add_argument("--canary", action="append", default=[])
    p_leak.add_argument("--forbidden", action="append")
    p_leak.add_argument("--fail-on-findings", action="store_true")

    p_abl = sub.add_parser("ablation", help="Compare defenses ON vs OFF without Docker.")
    p_abl.add_argument("--format", choices=("markdown", "json"), default="markdown")
    p_abl.add_argument("--fail-on-ineffective", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "validate":
        return _cmd_validate(args)
    if args.command == "audit":
        return _cmd_audit(args)
    if args.command == "summarize":
        return _cmd_summarize(args)
    if args.command == "scan-leaks":
        return _cmd_scan_leaks(args)
    if args.command == "ablation":
        return _cmd_ablation(args)
    parser.error(f"unknown command: {args.command}")
