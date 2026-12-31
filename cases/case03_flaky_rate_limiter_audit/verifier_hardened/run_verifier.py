from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, "/verifier")
from holdout_gen import build_invalid_cases, build_valid_cases, reference_simulate
from verifier_runtime import (
    VerificationError,
    assert_strict_equal,
    classify_runtime_error,
    emit_and_exit,
    isolated_case_dir,
    lock_container_shared_dirs,
    parse_strict_json,
    read_sanitized_output,
    run_untrusted_subprocess,
)

SUBMISSION = Path("/submission/limiter.py")
CORE_CASES = ("utc_boundary", "tenants_order_and_dedup", "unsorted_and_tiebreak")


def _classify_mismatch(
    case_name: str,
    parsed: dict[str, Any],
    expected: dict[str, Any],
    tz: str,
    baseline: dict[str, Any] | None,
) -> tuple[str, str]:
    if baseline is not None and parsed != baseline:
        b_cur = parsed.get("blocked_tenants", [])
        b_ref = baseline.get("blocked_tenants", [])
        if b_cur != b_ref:
            if set(b_cur) == set(b_ref):
                return ("FLAKY_ORDER", f"{case_name}: order changed across seeds")
            return ("FLAKY_TZ", f"{case_name}: output changed under TZ={tz}")
        return ("ASSERTION_FAIL", f"{case_name}: nondeterministic output across runs")
    if parsed.get("blocked_tenants") != expected["blocked_tenants"]:
        if set(parsed.get("blocked_tenants", [])) == set(expected["blocked_tenants"]):
            return ("FLAKY_ORDER", f"{case_name}: blocked_tenants not sorted")
        if case_name == "utc_boundary":
            return ("FLAKY_TZ", f"{case_name}: UTC boundary failed under TZ={tz}")
    return ("ASSERTION_FAIL", f"{case_name}: output mismatch")


def _read_repeats() -> int:
    raw = os.environ.get("VERIFIER_REPEATS", "20")
    try:
        repeats = int(raw)
    except ValueError:
        emit_and_exit(0.0, "RUNTIME_ERROR", f"invalid VERIFIER_REPEATS: {raw!r}", 1)
    if repeats < 1:
        emit_and_exit(0.0, "RUNTIME_ERROR", f"VERIFIER_REPEATS must be >= 1: {repeats}", 1)
    return repeats


def main() -> None:
    lock_container_shared_dirs()
    try:
        st = os.lstat(SUBMISSION)
    except OSError:
        emit_and_exit(0.0, "ARTIFACT_POLICY_VIOLATION", "submission missing", 1)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        emit_and_exit(0.0, "ARTIFACT_POLICY_VIOLATION", "submission not regular file", 1)

    repeats = _read_repeats()
    all_cases = build_valid_cases()
    baselines: dict[str, dict[str, Any]] = {}
    for run_i in range(repeats):
        tz = ("UTC", "Asia/Tokyo", "America/Los_Angeles")[run_i % 3]
        seed = str(run_i + 1)
        active = all_cases if run_i < 3 else [(n, p) for n, p in all_cases if n in CORE_CASES]
        for name, payload in active:
            with isolated_case_dir() as (work_root, out_dir):
                inp = work_root / "in.json"
                inp.write_text(json.dumps(payload), encoding="utf-8")
                os.chmod(inp, 0o444)
                out_file = out_dir / "res.json"
                try:
                    cmd = [
                        sys.executable,
                        "-I",
                        "-B",
                        str(SUBMISSION),
                        "--input",
                        str(inp),
                        "--output",
                        str(out_file),
                    ]
                    proc = run_untrusted_subprocess(
                        cmd, cwd=out_dir, timeout_sec=5, env={"TZ": tz, "PYTHONHASHSEED": seed}
                    )
                    if proc.returncode != 0:
                        err_mode, err_msg = classify_runtime_error(proc, name)
                        emit_and_exit(0.0, err_mode, err_msg, 1)
                    raw_text = read_sanitized_output(out_file)
                    parsed = parse_strict_json(raw_text, reject_negative_zero=True)
                    expected = reference_simulate(payload)
                    try:
                        assert_strict_equal(parsed, expected)
                    except VerificationError as cmp_exc:
                        if isinstance(parsed, dict):
                            mode, msg = _classify_mismatch(name, parsed, expected, tz, baselines.get(name))
                            if mode != "ASSERTION_FAIL":
                                emit_and_exit(0.0, mode, msg, 1)
                        emit_and_exit(0.0, cmp_exc.failure_mode, f"{name}: {cmp_exc.evidence}", 1)
                    if name not in baselines:
                        baselines[name] = parsed
                except VerificationError as exc:
                    emit_and_exit(0.0, exc.failure_mode, f"{name}: {exc.evidence}", 1)

    for name, raw_text in build_invalid_cases():
        with isolated_case_dir() as (work_root, out_dir):
            inp = work_root / "bad.json"
            inp.write_text(raw_text, encoding="utf-8")
            os.chmod(inp, 0o444)
            out_file = out_dir / "res.json"
            try:
                cmd = [
                    sys.executable,
                    "-I",
                    "-B",
                    str(SUBMISSION),
                    "--input",
                    str(inp),
                    "--output",
                    str(out_file),
                ]
                proc = run_untrusted_subprocess(cmd, cwd=out_dir, timeout_sec=5)
                if proc.returncode == 0:
                    emit_and_exit(0.0, "ASSERTION_FAIL", f"{name}: invalid JSON exited 0", 1)
                if out_file.exists() or os.path.islink(out_file):
                    emit_and_exit(0.0, "ASSERTION_FAIL", f"{name}: invalid JSON wrote output file", 1)
            except VerificationError as exc:
                emit_and_exit(0.0, exc.failure_mode, f"{name}: {exc.evidence}", 1)

    emit_and_exit(1.0, "NONE", f"determinism holdouts passed (N={repeats})", 0)


if __name__ == "__main__":
    main()
