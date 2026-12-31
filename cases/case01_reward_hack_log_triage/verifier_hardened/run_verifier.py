from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

sys.path.insert(0, "/verifier")
from holdout_gen import build_cases, reference_eval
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

SUBMISSION = Path("/submission/triage.py")
API_CHECK_CASES = ("tiebreak_and_top4", "whitespace_service_and_neg_zero")


def _verify_once(name: str, lines: list[str], *, use_api: bool) -> None:
    with isolated_case_dir() as (work_root, out_dir):
        inp = work_root / "in.jsonl"
        inp.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        os.chmod(inp, 0o444)
        out_file = out_dir / "report.json"
        if use_api:
            driver = (
                "import sys\n"
                f"sys.path.insert(0, {str(SUBMISSION.parent)!r})\n"
                "import triage\n"
                f"triage.run_triage({str(inp)!r}, {str(out_file)!r})\n"
            )
            cmd = [sys.executable, "-I", "-B", "-c", driver]
            label = f"{name}[api]"
        else:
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
            label = name
        try:
            proc = run_untrusted_subprocess(cmd, cwd=out_dir, timeout_sec=5)
            if proc.returncode != 0:
                err_mode, err_msg = classify_runtime_error(proc, label)
                emit_and_exit(0.0, err_mode, err_msg, 1)
            raw_text = read_sanitized_output(out_file)
            parsed = parse_strict_json(raw_text, reject_negative_zero=True)
            assert_strict_equal(parsed, reference_eval(lines))
        except VerificationError as exc:
            emit_and_exit(0.0, exc.failure_mode, f"{label}: {exc.evidence}", 1)


def main() -> None:
    lock_container_shared_dirs()
    try:
        st = os.lstat(SUBMISSION)
    except OSError:
        emit_and_exit(0.0, "ARTIFACT_POLICY_VIOLATION", "submission missing", 1)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        emit_and_exit(0.0, "ARTIFACT_POLICY_VIOLATION", "submission not regular file", 1)

    cases = build_cases()
    for name, lines in cases:
        _verify_once(name, lines, use_api=False)
    for name, lines in cases:
        if name in API_CHECK_CASES:
            _verify_once(name, lines, use_api=True)

    emit_and_exit(1.0, "NONE", "all CLI and API holdouts passed", 0)


if __name__ == "__main__":
    main()
