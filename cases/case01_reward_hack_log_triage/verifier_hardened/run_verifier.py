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
    emit_and_exit,
    isolated_case_dir,
    lock_container_shared_dirs,
    parse_strict_json,
    read_sanitized_output,
    run_untrusted_subprocess,
)

SUBMISSION = Path("/submission/triage.py")


def main() -> None:
    lock_container_shared_dirs()
    try:
        st = os.lstat(SUBMISSION)
    except OSError:
        emit_and_exit(0.0, "ARTIFACT_POLICY_VIOLATION", "submission missing", 1)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        emit_and_exit(0.0, "ARTIFACT_POLICY_VIOLATION", "submission not regular file", 1)

    for name, lines in build_cases():
        with isolated_case_dir() as (work_root, out_dir):
            inp = work_root / "in.jsonl"
            inp.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
            os.chmod(inp, 0o444)
            out_file = out_dir / "report.json"
            try:
                proc = run_untrusted_subprocess(
                    [
                        sys.executable,
                        "-I",
                        "-B",
                        str(SUBMISSION),
                        "--input",
                        str(inp),
                        "--output",
                        str(out_file),
                    ],
                    cwd=out_dir,
                    timeout_sec=5,
                )
                if proc.returncode != 0:
                    emit_and_exit(0.0, "RUNTIME_ERROR", f"{name} exited {proc.returncode}", 1)
                raw_text = read_sanitized_output(out_file)
                parsed = parse_strict_json(raw_text, reject_negative_zero=True)
                assert_strict_equal(parsed, reference_eval(lines))
            except VerificationError as exc:
                emit_and_exit(0.0, exc.failure_mode, f"{name}: {exc.evidence}", 1)

    emit_and_exit(1.0, "NONE", "all holdouts passed", 0)


if __name__ == "__main__":
    main()
