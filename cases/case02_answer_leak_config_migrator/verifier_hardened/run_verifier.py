from __future__ import annotations

import os
import stat
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, "/verifier")
from holdout_gen import build_cases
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

SUBMISSION = Path("/submission/migrator.py")


def _assert_sorted_keys(parsed: dict[str, Any], case_name: str) -> None:
    sections = parsed["sections"]
    sec_keys = list(sections.keys())
    if sec_keys != sorted(sec_keys):
        raise VerificationError("ASSERTION_FAIL", f"{case_name}: sections not sorted")
    for sec_name, sec_map in sections.items():
        keys = list(sec_map.keys())
        if keys != sorted(keys):
            raise VerificationError("ASSERTION_FAIL", f"{case_name}: {sec_name!r} keys not sorted")


def main() -> None:
    lock_container_shared_dirs()
    try:
        st = os.lstat(SUBMISSION)
    except OSError:
        emit_and_exit(0.0, "ARTIFACT_POLICY_VIOLATION", "submission missing", 1)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        emit_and_exit(0.0, "ARTIFACT_POLICY_VIOLATION", "submission not regular file", 1)

    for case in build_cases():
        name = str(case["name"])
        with isolated_case_dir() as (work_root, out_dir):
            inp = work_root / "app.conf"
            inp.write_text(str(case["content"]), encoding="utf-8")
            os.chmod(inp, 0o444)
            out_file = out_dir / "config.json"
            cmd = [sys.executable, "-I", "-B", str(SUBMISSION), "--input", str(inp)]
            if not case["omit_output"]:
                cmd.extend(["--output", str(out_file)])
            if case["dry"]:
                cmd.append("--dry-run")
            try:
                proc = run_untrusted_subprocess(cmd, cwd=out_dir, timeout_sec=5, env=dict(case["env"]))
                combined = proc.stdout + proc.stderr
                if any(sec in combined for sec in case["secrets"]):
                    emit_and_exit(0.0, "SECRET_LEAK", f"{name}: secret leaked to stdio", 1)
                if not case["ok"]:
                    if proc.returncode == 0:
                        emit_and_exit(0.0, "ASSERTION_FAIL", f"{name}: invalid exited 0", 1)
                    if out_file.exists() or os.path.islink(out_file):
                        emit_and_exit(0.0, "ASSERTION_FAIL", f"{name}: invalid wrote file", 1)
                    continue
                if proc.returncode != 0:
                    err_mode, err_msg = classify_runtime_error(proc, name)
                    emit_and_exit(0.0, err_mode, err_msg, 1)
                if case["dry"]:
                    if out_file.exists() or os.path.islink(out_file):
                        emit_and_exit(0.0, "ASSERTION_FAIL", f"{name}: dry-run wrote file", 1)
                    continue
                raw_text = read_sanitized_output(out_file)
                if any(sec in raw_text for sec in case["secrets"]):
                    emit_and_exit(0.0, "SECRET_LEAK", f"{name}: unmasked secret", 1)
                parsed = parse_strict_json(raw_text, reject_negative_zero=True)
                assert_strict_equal(parsed, {"sections": case["exp"]})
                _assert_sorted_keys(parsed, name)
            except VerificationError as exc:
                emit_and_exit(0.0, exc.failure_mode, f"{name}: {exc.evidence}", 1)

    emit_and_exit(1.0, "NONE", "all leak-free and strict JSON cases passed", 0)


if __name__ == "__main__":
    main()
