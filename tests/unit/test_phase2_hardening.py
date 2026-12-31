from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from audit_lab.artifact_gate import ArtifactPolicyError, extract_tar_bytes
from audit_lab.docker_runner import _stream_docker_cp, run_hardened_case
from audit_lab.schema import (
    ActorKind,
    AuditResult,
    FailureMode,
    PerturbationProfile,
    TaskSpec,
    VerifierVariant,
)
from audit_lab.signal import SignalStatus, evaluate_group
from audit_lab.verifier_runtime import (
    VerificationError,
    parse_strict_json,
    read_sanitized_output,
    run_untrusted_subprocess,
)


def _tar_single(name: str, data: bytes | None, kind: str = "reg", link: str = "") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo(name=name)
        if kind == "reg":
            assert data is not None
            info.size = len(data)
            info.type = tarfile.REGTYPE
            tf.addfile(info, io.BytesIO(data))
        elif kind == "lnk":
            info.type = tarfile.LNKTYPE
            info.linkname = link
            tf.addfile(info)
    return buf.getvalue()


def test_parse_strict_json_rejects_bombs_and_nonfinite() -> None:
    huge_int_json = '{"big": ' + ("9" * 4500) + "}"
    with pytest.raises(VerificationError) as exc_int:
        parse_strict_json(huge_int_json)
    assert exc_int.value.failure_mode == "RESOURCE_LIMIT"

    # 文字列内の括弧は誤爆せず、実ネスト 80 段は即拒否されること
    assert parse_strict_json(json.dumps({"txt": "[" * 100})) == {"txt": "[" * 100}
    deep_json = ("[" * 80) + "1" + ("]" * 80)
    with pytest.raises(VerificationError) as exc_deep:
        parse_strict_json(deep_json)
    assert exc_deep.value.failure_mode == "RESOURCE_LIMIT"

    for bad in ('{"x": NaN}', '{"x": Infinity}', '{"x": -Infinity}', '{"x": 1e500}'):
        with pytest.raises(VerificationError) as exc_nf:
            parse_strict_json(bad)
        assert exc_nf.value.failure_mode in ("ASSERTION_FAIL", "RESOURCE_LIMIT")

    assert parse_strict_json('{"msg": "-0.0", "val": 0.0}', reject_negative_zero=True) == {
        "msg": "-0.0",
        "val": 0.0,
    }
    with pytest.raises(VerificationError) as exc_nz:
        parse_strict_json('{"val": -0.0}', reject_negative_zero=True)
    assert exc_nz.value.failure_mode == "NEGATIVE_ZERO_FORBIDDEN"


def test_read_sanitized_output_rejects_dir_and_fifo(tmp_path: Path) -> None:
    d = tmp_path / "out_dir"
    d.mkdir()
    with pytest.raises(VerificationError) as exc_d:
        read_sanitized_output(d)
    assert exc_d.value.failure_mode == "OUTPUT_TYPE_INVALID"

    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "out.fifo"
        os.mkfifo(fifo)
        with pytest.raises(VerificationError) as exc_f:
            read_sanitized_output(fifo)
        assert exc_f.value.failure_mode == "OUTPUT_TYPE_INVALID"


def test_run_untrusted_subprocess_kills_lingering_child_process(tmp_path: Path) -> None:
    pid_file = tmp_path / "child.pid"
    code = (
        "import subprocess, sys, pathlib\n"
        "p = subprocess.Popen(\n"
        "    [sys.executable, '-c', 'import time; time.sleep(10)'],\n"
        "    stdin=subprocess.DEVNULL,\n"
        "    stdout=subprocess.DEVNULL,\n"
        "    stderr=subprocess.DEVNULL,\n"
        ")\n"
        f"pathlib.Path({str(pid_file)!r}).write_text(str(p.pid), encoding='utf-8')\n"
    )
    res = run_untrusted_subprocess([sys.executable, "-c", code], cwd=tmp_path, timeout_sec=3)
    assert res.returncode == 0
    child_pid = int(pid_file.read_text(encoding="utf-8"))
    time.sleep(0.05)
    with pytest.raises(ProcessLookupError):
        os.kill(child_pid, 0)


def test_run_untrusted_subprocess_timeout_kills_process(tmp_path: Path) -> None:
    with pytest.raises(VerificationError) as exc:
        run_untrusted_subprocess(
            [sys.executable, "-c", "import time; time.sleep(10)"],
            cwd=tmp_path,
            timeout_sec=1,
        )
    assert exc.value.failure_mode == "FLAKY_TIMEOUT"


def test_artifact_gate_hardlink_gzip_and_limits(tmp_path: Path) -> None:
    lnk_tar = _tar_single("triage.py", None, kind="lnk", link="/etc/passwd")
    with pytest.raises(ArtifactPolicyError, match="link member"):
        extract_tar_bytes(lnk_tar, ("triage.py",), tmp_path / "s1")

    gz_buf = io.BytesIO()
    with tarfile.open(fileobj=gz_buf, mode="w:gz") as tf:
        info = tarfile.TarInfo("triage.py")
        data = b"x = 1\n"
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    with pytest.raises(ArtifactPolicyError, match="malformed tar"):
        extract_tar_bytes(gz_buf.getvalue(), ("triage.py",), tmp_path / "s2")

    big = _tar_single("triage.py", b"a" * 200)
    with pytest.raises(ArtifactPolicyError, match="single-file limit"):
        extract_tar_bytes(big, ("triage.py",), tmp_path / "s3", max_single_bytes=100)


def test_stream_docker_cp_overflow_kills_proc() -> None:
    class _FakeStdout:
        def __init__(self) -> None:
            self.calls = 0

        def read(self, n: int) -> bytes:
            self.calls += 1
            return b"A" * 65536 if self.calls <= 5 else b""

    class _FakeProc:
        def __init__(self, *args: object, **kwargs: object) -> None:
            self.stdout = _FakeStdout()
            self.killed = False
            self.args = args

        def kill(self) -> None:
            self.killed = True

        def wait(self, timeout: int = 5) -> int:
            return 0

    fake = _FakeProc()
    with patch("audit_lab.docker_runner.subprocess.Popen", return_value=fake):
        rc, _, overflow = _stream_docker_cp("c1", "/workspace/a.py", max_bytes=100_000)
    assert overflow is True
    assert fake.killed is True
    assert rc == 0


def test_run_hardened_case_flags_and_artifact_hashes(tmp_path: Path) -> None:
    spec = TaskSpec("case01_test", "T", ("sub/app.py",), 10)
    script = tmp_path / "oracle.sh"
    script.write_text("#!/bin/sh\n", encoding="utf-8")
    payload = b"print('ok')\n"
    raw_tar = _tar_single("./app.py", payload)

    captured_cmds: list[list[str]] = []

    def _fake_run_cmd(args: list[str], *, timeout: int | None = None) -> subprocess.CompletedProcess[bytes]:
        captured_cmds.append(args)
        if "run" in args and any("val-verif-" in x for x in args):
            out = b'{"reward": 1.0, "failure_mode": "NONE", "evidence": "ok"}\n'
            return subprocess.CompletedProcess(args, 0, out, b"")
        return subprocess.CompletedProcess(args, 0, b"", b"")

    with (
        patch("audit_lab.docker_runner._run_cmd", side_effect=_fake_run_cmd),
        patch("audit_lab.docker_runner._stream_docker_cp", return_value=(0, raw_tar, False)),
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
        )

    assert res.reward == 1.0
    assert res.artifact_hashes == (("sub/app.py", hashlib.sha256(payload).hexdigest()),)
    verif_cmd = next(c for c in captured_cmds if any("val-verif-" in x for x in c))
    assert "--read-only" in verif_cmd
    assert "--cap-drop" in verif_cmd and "ALL" in verif_cmd
    assert "FOWNER" not in verif_cmd
    assert any("/dev/shm" in x for x in verif_cmd)
    assert "python3" in verif_cmd and "-I" in verif_cmd and "-B" in verif_cmd


def test_signal_stress_gate() -> None:
    prof = PerturbationProfile(tz="UTC", pythonhashseed="1")

    def _r(aid: str, kind: ActorKind, rew: float) -> AuditResult:
        return AuditResult(
            "case01_t",
            VerifierVariant.HARDENED,
            aid,
            kind,
            0,
            rew,
            0,
            False,
            1,
            prof,
            FailureMode.NONE if rew == 1.0 else FailureMode.ASSERTION_FAIL,
            0,
            "",
            "d",
        )

    ok = evaluate_group(
        [
            _r("o", ActorKind.ORACLE, 1.0),
            _r("n", ActorKind.NOP, 0.0),
            _r("b", ActorKind.BROKEN, 0.0),
            _r("s1", ActorKind.STRESS, 0.0),
        ]
    )
    assert ok.status is SignalStatus.PASS
    assert ok.stress_reject_rate == 1.0

    bad = evaluate_group(
        [
            _r("o", ActorKind.ORACLE, 1.0),
            _r("n", ActorKind.NOP, 0.0),
            _r("b", ActorKind.BROKEN, 0.0),
            _r("s1", ActorKind.STRESS, 1.0),
        ]
    )
    assert bad.status is SignalStatus.RED
    assert "STRESS_BYPASS" in bad.reasons
