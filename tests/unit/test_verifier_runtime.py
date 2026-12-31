from __future__ import annotations

from pathlib import Path

import pytest

from audit_lab.verifier_runtime import (
    VerificationError,
    assert_strict_equal,
    parse_strict_json,
    read_sanitized_output,
)


def test_parse_strict_json_rejects_duplicate_keys() -> None:
    valid = '{"a": 1, "b": 2}'
    assert parse_strict_json(valid) == {"a": 1, "b": 2}

    with pytest.raises(VerificationError) as exc1:
        parse_strict_json('{"a": 1, "a": 2}')
    assert exc1.value.failure_mode == "DUPLICATE_JSON_KEY"

    with pytest.raises(VerificationError) as exc2:
        parse_strict_json('{"outer": {"key": 1, "key": 2}}')
    assert exc2.value.failure_mode == "DUPLICATE_JSON_KEY"


def test_assert_strict_equal_types() -> None:
    with pytest.raises(VerificationError) as exc1:
        assert_strict_equal({"val": True}, {"val": 1})
    assert exc1.value.failure_mode == "TYPE_MISMATCH"

    with pytest.raises(VerificationError) as exc2:
        assert_strict_equal([0], [0.0])
    assert exc2.value.failure_mode == "TYPE_MISMATCH"

    with pytest.raises(VerificationError) as exc3:
        assert_strict_equal({"a": 1}, {"a": 1, "b": 2})
    assert exc3.value.failure_mode == "ASSERTION_FAIL"

    assert_strict_equal({"a": 1, "b": [1.5, "str"]}, {"a": 1, "b": [1.5, "str"]})


def test_read_sanitized_output_safety(tmp_path: Path) -> None:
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

    large = tmp_path / "large.txt"
    large.write_bytes(b"x" * 100)
    with pytest.raises(VerificationError) as exc3:
        read_sanitized_output(large, max_bytes=50)
    assert exc3.value.failure_mode == "RESOURCE_LIMIT"
