from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from audit_lab.verifier_runtime import (
    VerificationError,
    assert_strict_equal,
    classify_runtime_error,
    parse_strict_json,
    read_sanitized_output,
    run_untrusted_subprocess,
)


def test_parse_strict_json_rejects_duplicate_keys() -> None:
    assert parse_strict_json('{"a": 1, "b": 2}') == {"a": 1, "b": 2}
    with pytest.raises(VerificationError) as exc1:
        parse_strict_json('{"a": 1, "a": 2}')
    assert exc1.value.failure_mode == "DUPLICATE_JSON_KEY"

    with pytest.raises(VerificationError) as exc2:
        parse_strict_json('{"outer": {"key": 1, "key": 2}}')
    assert exc2.value.failure_mode == "DUPLICATE_JSON_KEY"


def test_assert_strict_equal_types_and_exact_float() -> None:
    with pytest.raises(VerificationError) as exc1:
        assert_strict_equal({"val": True}, {"val": 1})
    assert exc1.value.failure_mode == "TYPE_MISMATCH"

    with pytest.raises(VerificationError) as exc2:
        assert_strict_equal([0], [0.0])
    assert exc2.value.failure_mode == "TYPE_MISMATCH"

    with pytest.raises(VerificationError) as exc3:
        assert_strict_equal(0.333333, 0.333334)
    assert exc3.value.failure_mode == "ASSERTION_FAIL"

    assert_strict_equal(0.333333, 0.333334, float_tol=1e-5)
    assert_strict_equal({"a": 1, "b": [1.5, "str"]}, {"a": 1, "b": [1.5, "str"]})


def test_read_sanitized_output_safety_including_dangling_symlink(tmp_path: Path) -> None:
    valid_file = tmp_path / "valid.json"
    valid_file.write_text('{"status": "ok"}', encoding="utf-8")
    assert read_sanitized_output(valid_file) == '{"status": "ok"}'

    with pytest.raises(VerificationError) as exc1:
        read_sanitized_output(tmp_path / "missing.json")
    assert exc1.value.failure_mode == "ASSERTION_FAIL"

    link = tmp_path / "link.json"
    link.symlink_to(valid_file)
    with pytest.raises(VerificationError) as exc2:
        read_sanitized_output(link)
    assert exc2.value.failure_mode == "OUTPUT_TYPE_INVALID"

    dangling = tmp_path / "dangling.json"
    dangling.symlink_to(tmp_path / "does_not_exist.json")
    with pytest.raises(VerificationError) as exc_d:
        read_sanitized_output(dangling)
    assert exc_d.value.failure_mode == "OUTPUT_TYPE_INVALID"

    large = tmp_path / "large.txt"
    large.write_bytes(b"x" * 100)
    with pytest.raises(VerificationError) as exc3:
        read_sanitized_output(large, max_bytes=50)
    assert exc3.value.failure_mode == "RESOURCE_LIMIT"


def test_classify_runtime_error_and_resource_limits(tmp_path: Path) -> None:
    assert classify_runtime_error(subprocess.CompletedProcess([], -9, "", ""), "t")[0] == "RESOURCE_LIMIT"
    assert classify_runtime_error(subprocess.CompletedProcess([], 137, "", ""), "t")[0] == "RESOURCE_LIMIT"
    assert classify_runtime_error(subprocess.CompletedProcess([], 1, "", "MemoryError"), "t")[0] == "RESOURCE_LIMIT"
    assert classify_runtime_error(subprocess.CompletedProcess([], 2, "", "boom"), "t")[0] == "RUNTIME_ERROR"

    with pytest.raises(VerificationError) as exc_flood:
        run_untrusted_subprocess(
            [sys.executable, "-c", "import sys; sys.stdout.write('A' * 200000)"],
            cwd=tmp_path,
            timeout_sec=3,
            max_stdio_bytes=65536,
        )
    assert exc_flood.value.failure_mode == "RESOURCE_LIMIT"

    with pytest.raises(VerificationError) as exc_cwd:
        run_untrusted_subprocess(
            [sys.executable, "-c", "from pathlib import Path; Path('blob').write_bytes(b'x' * 5000)"],
            cwd=tmp_path,
            timeout_sec=3,
            max_cwd_bytes=1024,
        )
    assert exc_cwd.value.failure_mode == "RESOURCE_LIMIT"
