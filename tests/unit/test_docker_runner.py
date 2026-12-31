from __future__ import annotations

from audit_lab.docker_runner import _parse_verifier_json
from audit_lab.schema import FailureMode


def test_parse_verifier_json_valid_and_invalid() -> None:
    stdout = b'debug log line 1\n{"reward": 1.0, "failure_mode": "NONE", "evidence": "all passed"}\n'
    r, mode, ev = _parse_verifier_json(stdout, b"", 0)
    assert r == 1.0
    assert mode == FailureMode.NONE
    assert "all passed" in ev

    r, mode, ev = _parse_verifier_json(b"", b"fatal traceback", 1)
    assert r == 0.0
    assert mode == FailureMode.RUNTIME_ERROR

    r, mode, ev = _parse_verifier_json(b"not json", b"", 1)
    assert r == 0.0
    assert mode == FailureMode.RUNTIME_ERROR
    assert "non-JSON" in ev
