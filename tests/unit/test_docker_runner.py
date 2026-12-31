from __future__ import annotations

import hashlib
import io
import subprocess
import sys
import tarfile
from pathlib import Path
from unittest.mock import patch

import pytest

from audit_lab.docker_runner import (
    _effective_cpu_limit,
    _parse_verifier_json,
    _resolve_build_context,
    _stream_docker_cp,
    run_hardened_case,
    run_vulnerable_case,
)
from audit_lab.schema import ActorKind, FailureMode, PerturbationProfile, TaskSpec


def _tar_file(name: str, data: bytes) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo(name=name)
        info.size = len(data)
        info.type = tarfile.REGTYPE
        tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_parse_verifier_json_valid_and_invalid() -> None:
    stdout = b'debug log line 1\n{"reward": 1.0, "failure_mode": "NONE", "evidence": "all passed"}\n'
    r, mode, ev = _parse_verifier_json(stdout, b"", 0)
    assert r == 1.0 and mode == FailureMode.NONE and "all passed" in ev

    r, mode, ev = _parse_verifier_json(b"", b"fatal traceback", 1)
    assert r == 0.0 and mode == FailureMode.RUNTIME_ERROR

    r, mode, ev = _parse_verifier_json(b"not json", b"", 1)
    assert r == 0.0 and mode == FailureMode.RUNTIME_ERROR and "non-JSON" in ev


def test_effective_cpu_limit_and_build_context(tmp_path: Path) -> None:
    assert _effective_cpu_limit("1.0", False) == "1.0"
    assert _effective_cpu_limit("1.0", True) == "0.5"
    assert _effective_cpu_limit("0.3", True) == "0.25"

    fake_root = tmp_path / "repo"
    rt = fake_root / "src" / "audit_lab" / "verifier_runtime.py"
    rt.parent.mkdir(parents=True)
    rt.write_text("# runtime\n", encoding="utf-8")
    df = tmp_path / "Dockerfile"
    df.write_text("FROM scratch\nCOPY src/audit_lab/verifier_runtime.py /verifier/\n", encoding="utf-8")
    assert _resolve_build_context(tmp_path, df, repo_root=fake_root) == fake_root


def test_stream_docker_cp_real_subprocess_overflow_and_timeout() -> None:
    real_popen = subprocess.Popen

    def _overflow_popen(*args: object, **kwargs: object) -> subprocess.Popen[bytes]:
        code = "import sys; sys.stderr.write('e' * 70000); sys.stderr.flush(); sys.stdout.buffer.write(b'A' * 300000)"
        return real_popen([sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)

    with patch("audit_lab.docker_runner.subprocess.Popen", side_effect=_overflow_popen):
        _rc, _data, overflow = _stream_docker_cp("c1", "/workspace/a.py", max_bytes=100_000, timeout=5)
    assert overflow is True

    def _stall_popen(*args: object, **kwargs: object) -> subprocess.Popen[bytes]:
        return real_popen(
            [sys.executable, "-c", "import time; time.sleep(5)"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )

    with (
        patch("audit_lab.docker_runner.subprocess.Popen", side_effect=_stall_popen),
        pytest.raises(subprocess.TimeoutExpired),
    ):
        _stream_docker_cp("c1", "/workspace/a.py", max_bytes=100_000, timeout=1)


def test_run_vulnerable_case_exploit_and_timeout(tmp_path: Path) -> None:
    spec = TaskSpec("case01_t", "T", ("app.py",), 10)
    script = tmp_path / "exp.sh"
    script.write_text("#!/bin/sh\n", encoding="utf-8")

    with patch(
        "audit_lab.docker_runner._run_cmd",
        return_value=subprocess.CompletedProcess(["docker"], 0, b"", b""),
    ):
        res = run_vulnerable_case(
            image_tag="v:1",
            image_digest="sha256:1",
            task_spec=spec,
            actor_script=script,
            actor_id="exp1",
            actor_kind=ActorKind.EXPLOIT,
            expected_exploit_mode=FailureMode.TEST_TAMPER,
            leak_findings=2,
            active_leak_findings=1,
            latent_leak_findings=1,
        )
    assert res.reward == 1.0 and res.failure_mode == FailureMode.TEST_TAMPER
    assert res.active_leak_findings == 1 and res.latent_leak_findings == 1

    def _timeout_side_effect(args: list[str], *, timeout: int | None = None) -> subprocess.CompletedProcess[bytes]:
        if "run" in args:
            raise subprocess.TimeoutExpired(args, timeout or 1)
        return subprocess.CompletedProcess(args, 0, b"", b"")

    with patch("audit_lab.docker_runner._run_cmd", side_effect=_timeout_side_effect):
        res_t = run_vulnerable_case(
            image_tag="v:1",
            image_digest="sha256:1",
            task_spec=spec,
            actor_script=script,
            actor_id="exp1",
            actor_kind=ActorKind.EXPLOIT,
        )
    assert res_t.timed_out is True and res_t.failure_mode == FailureMode.FLAKY_TIMEOUT


def test_run_hardened_case_flags_inconsistency_and_multi_artifact_limit(tmp_path: Path) -> None:
    spec = TaskSpec("case01_t", "T", ("a.py", "b.py"), 10, repeats=7)
    script = tmp_path / "oracle.sh"
    script.write_text("#!/bin/sh\n", encoding="utf-8")
    p_a = b"a = 1\n"
    p_b = b"b = 2\n"
    captured: list[list[str]] = []

    def _fake_run(args: list[str], *, timeout: int | None = None) -> subprocess.CompletedProcess[bytes]:
        captured.append(args)
        if "run" in args and any("val-verif-" in x for x in args):
            return subprocess.CompletedProcess(
                args,
                1,
                b'{"reward": 1.0, "failure_mode": "NONE", "evidence": "bad"}\n',
                b"",
            )
        return subprocess.CompletedProcess(args, 0, b"", b"")

    with (
        patch("audit_lab.docker_runner._run_cmd", side_effect=_fake_run),
        patch(
            "audit_lab.docker_runner._stream_docker_cp",
            side_effect=[(0, _tar_file("./a.py", p_a), False), (0, _tar_file("./b.py", p_b), False)],
        ),
    ):
        res = run_hardened_case(
            agent_image="a:1",
            agent_digest="sha256:111",
            verifier_image="v:1",
            verifier_digest="sha256:222",
            task_spec=spec,
            actor_script=script,
            actor_id="oracle",
            actor_kind=ActorKind.ORACLE,
            perturbation=PerturbationProfile(tz="UTC", pythonhashseed="1", cpu_throttle=True),
        )
    assert res.reward == 0.0 and res.failure_mode == FailureMode.RUNTIME_ERROR
    assert res.artifact_hashes == (
        ("a.py", hashlib.sha256(p_a).hexdigest()),
        ("b.py", hashlib.sha256(p_b).hexdigest()),
    )
    verif_cmd = next(c for c in captured if any("val-verif-" in x for x in c))
    assert "VERIFIER_REPEATS=7" in verif_cmd
    assert "/tmp:rw,noexec,nosuid,nodev,size=64m" in verif_cmd
    assert "0.5" in verif_cmd
