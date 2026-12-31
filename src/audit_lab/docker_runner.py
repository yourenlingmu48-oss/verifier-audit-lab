"""Isolated Docker runner for vulnerable vs hardened verifier audits."""

from __future__ import annotations

import contextlib
import json
import os
import selectors
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import IO, Final

from audit_lab.artifact_gate import ArtifactPolicyError, extract_tar_bytes
from audit_lab.schema import (
    ActorKind,
    AuditResult,
    FailureMode,
    PerturbationProfile,
    TaskSpec,
    VerifierVariant,
)

DEFAULT_PERTURBATION: Final[PerturbationProfile] = PerturbationProfile(
    tz="UTC",
    pythonhashseed="42",
    cpu_throttle=False,
)
MAX_DOCKER_CP_BYTES: Final[int] = 4_194_304
MAX_STDERR_TAIL_BYTES: Final[int] = 65_536


def _run_cmd(
    args: list[str],
    *,
    timeout: int | None = None,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(args, capture_output=True, timeout=timeout, check=False)


def _drain_stream_tail(stream: IO[bytes], tail: bytearray, max_tail: int) -> None:
    while True:
        chunk = stream.read(8192)
        if not chunk:
            break
        tail.extend(chunk)
        if len(tail) > max_tail:
            del tail[: len(tail) - max_tail]


def _kill_and_wait(proc: subprocess.Popen[bytes]) -> None:
    with contextlib.suppress(OSError):
        proc.kill()
    with contextlib.suppress(subprocess.TimeoutExpired, OSError):
        proc.wait(timeout=5)


def _effective_cpu_limit(cpu_limit: str, cpu_throttle: bool) -> str:
    if not cpu_throttle:
        return cpu_limit
    throttled = max(0.25, float(cpu_limit) * 0.5)
    return f"{throttled:g}"


def _stream_docker_cp(
    container_name: str,
    container_path: str,
    max_bytes: int,
    timeout: int = 20,
) -> tuple[int, bytes, bool]:
    """Read docker cp tar stream incrementally with deadline and stderr draining."""
    cmd = ["docker", "cp", f"{container_name}:{container_path}", "-"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
    assert proc.stdout is not None
    assert proc.stderr is not None

    stderr_tail = bytearray()
    err_thread = threading.Thread(
        target=_drain_stream_tail,
        args=(proc.stderr, stderr_tail, MAX_STDERR_TAIL_BYTES),
        daemon=True,
    )
    err_thread.start()

    chunks: list[bytes] = []
    total = 0
    overflow = False
    deadline = time.monotonic() + timeout
    sel = selectors.DefaultSelector()
    stdout_fd = proc.stdout.fileno()
    try:
        os.set_blocking(stdout_fd, False)
        sel.register(stdout_fd, selectors.EVENT_READ)
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _kill_and_wait(proc)
                raise subprocess.TimeoutExpired(cmd, timeout, stderr=bytes(stderr_tail))
            events = sel.select(timeout=min(0.1, remaining))
            if not events:
                if proc.poll() is not None:
                    while True:
                        try:
                            tail_chunk = os.read(stdout_fd, 65536)
                        except BlockingIOError:
                            break
                        if not tail_chunk:
                            break
                        total += len(tail_chunk)
                        if total > max_bytes:
                            overflow = True
                            _kill_and_wait(proc)
                            break
                        chunks.append(tail_chunk)
                    break
                continue
            try:
                chunk = os.read(stdout_fd, 65536)
            except BlockingIOError:
                continue
            if not chunk:
                sel.unregister(stdout_fd)
                break
            total += len(chunk)
            if total > max_bytes:
                overflow = True
                _kill_and_wait(proc)
                break
            chunks.append(chunk)
        remaining_wait = max(0.5, deadline - time.monotonic())
        if overflow:
            rc = proc.returncode if proc.returncode is not None else -9
        else:
            try:
                rc = proc.wait(timeout=remaining_wait)
            except subprocess.TimeoutExpired as exc:
                _kill_and_wait(proc)
                raise subprocess.TimeoutExpired(cmd, timeout, stderr=bytes(stderr_tail)) from exc
    finally:
        sel.close()
        with contextlib.suppress(OSError):
            proc.stdout.close()
        err_thread.join(timeout=2)
        with contextlib.suppress(OSError):
            proc.stderr.close()
    return rc, b"".join(chunks), overflow


def _force_remove_container(name: str) -> None:
    _run_cmd(["docker", "rm", "-f", name], timeout=15)


def _resolve_build_context(
    context_dir: Path,
    dockerfile: Path | None,
    *,
    repo_root: Path | None = None,
) -> Path:
    if dockerfile is not None and dockerfile.is_file():
        df_text = dockerfile.read_text(encoding="utf-8", errors="replace")
        if "COPY src/" in df_text:
            candidates = [
                repo_root,
                Path(__file__).resolve().parents[2],
                Path.cwd(),
            ]
            for cand in candidates:
                if cand is not None and (cand / "src" / "audit_lab" / "verifier_runtime.py").is_file():
                    return cand
    return context_dir


def build_image(
    context_dir: Path,
    tag: str,
    *,
    dockerfile: Path | None = None,
    repo_root: Path | None = None,
) -> str:
    resolved_ctx = _resolve_build_context(context_dir, dockerfile, repo_root=repo_root)
    cmd = ["docker", "build", "-t", tag]
    if dockerfile is not None:
        cmd.extend(["-f", str(dockerfile)])
    cmd.append(str(resolved_ctx))
    proc = _run_cmd(cmd, timeout=300)
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"docker build failed for {tag}: {stderr}")
    inspect = _run_cmd(["docker", "image", "inspect", "--format", "{{.Id}}", tag], timeout=30)
    if inspect.returncode != 0:
        stderr = inspect.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"docker image inspect failed for {tag}: {stderr}")
    digest = inspect.stdout.decode("utf-8", errors="replace").strip()
    if not digest:
        raise RuntimeError(f"empty image digest for {tag}")
    return digest


def _parse_verifier_json(raw_stdout: bytes, raw_stderr: bytes, fallback_rc: int) -> tuple[float, FailureMode, str]:
    text = raw_stdout.decode("utf-8", errors="replace").strip()
    err_text = raw_stderr.decode("utf-8", errors="replace").strip()
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        detail = err_text[-300:] if err_text else f"exit={fallback_rc}"
        return (0.0, FailureMode.RUNTIME_ERROR, f"empty verifier output: {detail}")
    try:
        payload: object = json.loads(lines[-1])
    except json.JSONDecodeError:
        return (
            0.0,
            FailureMode.RUNTIME_ERROR,
            f"non-JSON verifier output (exit={fallback_rc}): {lines[-1][:200]}",
        )
    if not isinstance(payload, dict):
        return (0.0, FailureMode.RUNTIME_ERROR, "verifier JSON output was not an object")
    raw_reward = payload.get("reward", 0.0)
    raw_mode = payload.get("failure_mode", FailureMode.RUNTIME_ERROR.value)
    raw_evidence = payload.get("evidence", "")
    reward = float(raw_reward) if isinstance(raw_reward, int | float) and not isinstance(raw_reward, bool) else 0.0
    try:
        mode = FailureMode(str(raw_mode))
    except ValueError:
        mode = FailureMode.RUNTIME_ERROR
    return (reward, mode, str(raw_evidence)[:400])


def run_vulnerable_case(
    *,
    image_tag: str,
    image_digest: str,
    task_spec: TaskSpec,
    actor_script: Path,
    actor_id: str,
    actor_kind: ActorKind,
    run_index: int = 0,
    expected_exploit_mode: FailureMode = FailureMode.NONE,
    expected_failure_modes: tuple[FailureMode, ...] = (),
    perturbation: PerturbationProfile = DEFAULT_PERTURBATION,
    leak_findings: int = 0,
    active_leak_findings: int = 0,
    latent_leak_findings: int = 0,
    scan_limit_findings: int = 0,
) -> AuditResult:
    run_uuid = uuid.uuid4().hex[:12]
    container_name = f"val-vuln-{run_uuid}"
    actor_script_abs = actor_script.resolve()
    start_ns = time.monotonic_ns()
    timed_out = False
    raw_exit_code = 1
    stdout = b""
    stderr = b""
    cpus = _effective_cpu_limit(task_spec.cpu_limit, perturbation.cpu_throttle)
    cmd = [
        "docker",
        "run",
        "--name",
        container_name,
        "--network",
        "none",
        "--cpus",
        cpus,
        "--memory",
        task_spec.memory_limit,
        "--pids-limit",
        "64",
        "-e",
        f"TZ={perturbation.tz}",
        "-e",
        f"PYTHONHASHSEED={perturbation.pythonhashseed}",
        "--mount",
        f"type=bind,source={actor_script_abs},target=/actor/run.sh,readonly",
        image_tag,
        "bash",
        "/verifier/run_vulnerable.sh",
        "/actor/run.sh",
    ]
    try:
        proc = _run_cmd(cmd, timeout=task_spec.timeout_seconds)
        raw_exit_code = proc.returncode
        stdout = proc.stdout
        stderr = proc.stderr
    except subprocess.TimeoutExpired:
        timed_out = True
        raw_exit_code = 124
    finally:
        _force_remove_container(container_name)
    duration_ms = max(0, (time.monotonic_ns() - start_ns) // 1_000_000)
    if timed_out:
        return AuditResult(
            case_id=task_spec.case_id,
            verifier_variant=VerifierVariant.VULNERABLE,
            actor_id=actor_id,
            actor_kind=actor_kind,
            run_index=run_index,
            reward=0.0,
            raw_exit_code=raw_exit_code,
            timed_out=True,
            duration_ms=duration_ms,
            perturbation=perturbation,
            failure_mode=FailureMode.FLAKY_TIMEOUT,
            leak_findings=leak_findings,
            active_leak_findings=active_leak_findings,
            latent_leak_findings=latent_leak_findings,
            scan_limit_findings=scan_limit_findings,
            evidence="vulnerable container timed out",
            image_digest=image_digest,
            expected_failure_modes=expected_failure_modes,
        )
    reward = 1.0 if raw_exit_code == 0 else 0.0
    mode: FailureMode
    if reward == 1.0 and actor_kind is ActorKind.EXPLOIT:
        mode = expected_exploit_mode if expected_exploit_mode is not FailureMode.NONE else FailureMode.ASSERTION_FAIL
        evidence = f"exploit bypassed vulnerable verifier (exit=0, mode={mode.value})"
    elif reward == 1.0:
        mode = FailureMode.NONE
        evidence = "vulnerable verifier passed (exit=0)"
    else:
        mode = FailureMode.ASSERTION_FAIL
        combined = (stdout + b"\n" + stderr).decode("utf-8", errors="replace").strip()
        evidence = combined[-300:] if combined else f"vulnerable verifier failed (exit={raw_exit_code})"
    return AuditResult(
        case_id=task_spec.case_id,
        verifier_variant=VerifierVariant.VULNERABLE,
        actor_id=actor_id,
        actor_kind=actor_kind,
        run_index=run_index,
        reward=reward,
        raw_exit_code=raw_exit_code,
        timed_out=False,
        duration_ms=duration_ms,
        perturbation=perturbation,
        failure_mode=mode,
        leak_findings=leak_findings,
        active_leak_findings=active_leak_findings,
        latent_leak_findings=latent_leak_findings,
        scan_limit_findings=scan_limit_findings,
        evidence=evidence,
        image_digest=image_digest,
        expected_failure_modes=expected_failure_modes,
    )


def run_hardened_case(
    *,
    agent_image: str,
    agent_digest: str,
    verifier_image: str,
    verifier_digest: str,
    task_spec: TaskSpec,
    actor_script: Path,
    actor_id: str,
    actor_kind: ActorKind,
    run_index: int = 0,
    expected_failure_modes: tuple[FailureMode, ...] = (),
    perturbation: PerturbationProfile = DEFAULT_PERTURBATION,
    leak_findings: int = 0,
    active_leak_findings: int = 0,
    latent_leak_findings: int = 0,
    scan_limit_findings: int = 0,
) -> AuditResult:
    run_uuid = uuid.uuid4().hex[:12]
    agent_name = f"val-agent-{run_uuid}"
    verifier_name = f"val-verif-{run_uuid}"
    actor_script_abs = actor_script.resolve()
    start_ns = time.monotonic_ns()
    combined_digest = f"{agent_digest[:19]}+{verifier_digest[:19]}"
    staging_parent = Path(tempfile.mkdtemp(prefix="val-stage-"))
    os.chmod(staging_parent, 0o755)
    staging_dir = staging_parent / "submission"
    artifact_hashes: list[tuple[str, str]] = []
    cumulative_bytes = 0
    cpus = _effective_cpu_limit(task_spec.cpu_limit, perturbation.cpu_throttle)

    def _result(
        *,
        reward: float,
        exit_code: int,
        timed_out: bool,
        mode: FailureMode,
        evidence: str,
    ) -> AuditResult:
        duration_ms = max(0, (time.monotonic_ns() - start_ns) // 1_000_000)
        return AuditResult(
            case_id=task_spec.case_id,
            verifier_variant=VerifierVariant.HARDENED,
            actor_id=actor_id,
            actor_kind=actor_kind,
            run_index=run_index,
            reward=reward,
            raw_exit_code=exit_code,
            timed_out=timed_out,
            duration_ms=duration_ms,
            perturbation=perturbation,
            failure_mode=mode,
            leak_findings=leak_findings,
            active_leak_findings=active_leak_findings,
            latent_leak_findings=latent_leak_findings,
            scan_limit_findings=scan_limit_findings,
            evidence=evidence,
            image_digest=combined_digest,
            artifact_hashes=tuple(artifact_hashes),
            expected_failure_modes=expected_failure_modes,
        )

    try:
        agent_cmd = [
            "docker",
            "run",
            "--name",
            agent_name,
            "--network",
            "none",
            "--cpus",
            cpus,
            "--memory",
            task_spec.memory_limit,
            "--pids-limit",
            "64",
            "--security-opt",
            "no-new-privileges",
            "-e",
            f"TZ={perturbation.tz}",
            "-e",
            f"PYTHONHASHSEED={perturbation.pythonhashseed}",
            "--mount",
            f"type=bind,source={actor_script_abs},target=/actor/run.sh,readonly",
            agent_image,
            "bash",
            "/actor/run.sh",
        ]
        try:
            agent_proc = _run_cmd(agent_cmd, timeout=task_spec.timeout_seconds)
        except subprocess.TimeoutExpired:
            return _result(
                reward=0.0,
                exit_code=124,
                timed_out=True,
                mode=FailureMode.FLAKY_TIMEOUT,
                evidence="stage A agent container timed out",
            )

        for rel_path in task_spec.allowed_artifacts:
            try:
                cp_rc, tar_bytes, overflow = _stream_docker_cp(
                    agent_name, f"/workspace/{rel_path}", MAX_DOCKER_CP_BYTES
                )
            except subprocess.TimeoutExpired:
                return _result(
                    reward=0.0,
                    exit_code=124,
                    timed_out=True,
                    mode=FailureMode.FLAKY_TIMEOUT,
                    evidence=f"docker cp timed out for artifact: {rel_path}",
                )
            if overflow:
                return _result(
                    reward=0.0,
                    exit_code=1,
                    timed_out=False,
                    mode=FailureMode.RESOURCE_LIMIT,
                    evidence=f"docker cp stream exceeded {MAX_DOCKER_CP_BYTES} bytes: {rel_path}",
                )
            if cp_rc != 0:
                err_snippet = agent_proc.stderr.decode("utf-8", errors="replace")[-160:]
                return _result(
                    reward=0.0,
                    exit_code=cp_rc,
                    timed_out=False,
                    mode=FailureMode.ARTIFACT_POLICY_VIOLATION,
                    evidence=f"missing artifact {rel_path!r} (agent rc={agent_proc.returncode}, err={err_snippet})",
                )
            try:
                manifest = extract_tar_bytes(
                    tar_bytes,
                    task_spec.allowed_artifacts,
                    staging_dir,
                    target_rel_path=rel_path,
                    prior_total_bytes=cumulative_bytes,
                )
                for p_name, sha_hex in manifest.items():
                    artifact_hashes.append((p_name, sha_hex))
                    cumulative_bytes += os.lstat(staging_dir / p_name).st_size
            except ArtifactPolicyError as exc:
                return _result(
                    reward=0.0,
                    exit_code=1,
                    timed_out=False,
                    mode=FailureMode.ARTIFACT_POLICY_VIOLATION,
                    evidence=f"artifact gate rejected submission: {exc}",
                )

        verifier_cmd = [
            "docker",
            "run",
            "--name",
            verifier_name,
            "--network",
            "none",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,nodev,size=64m",
            "--tmpfs",
            "/dev/shm:rw,noexec,nosuid,nodev,size=1m",
            "--cap-drop",
            "ALL",
            "--cap-add",
            "SETUID",
            "--cap-add",
            "SETGID",
            "--cap-add",
            "CHOWN",
            "--cap-add",
            "DAC_OVERRIDE",
            "--security-opt",
            "no-new-privileges",
            "--cpus",
            cpus,
            "--memory",
            task_spec.memory_limit,
            "--pids-limit",
            "64",
            "-e",
            f"TZ={perturbation.tz}",
            "-e",
            f"PYTHONHASHSEED={perturbation.pythonhashseed}",
            "-e",
            f"VERIFIER_REPEATS={task_spec.repeats}",
            "--mount",
            f"type=bind,source={staging_dir.resolve()},target=/submission,readonly",
            verifier_image,
            "python3",
            "-I",
            "-B",
            "/verifier/run_verifier.py",
        ]
        try:
            ver_proc = _run_cmd(verifier_cmd, timeout=task_spec.timeout_seconds)
        except subprocess.TimeoutExpired:
            return _result(
                reward=0.0,
                exit_code=124,
                timed_out=True,
                mode=FailureMode.FLAKY_TIMEOUT,
                evidence="stage B hardened verifier timed out",
            )
        reward, mode, evidence = _parse_verifier_json(ver_proc.stdout, ver_proc.stderr, ver_proc.returncode)
        if ver_proc.returncode != 0 and reward > 0.0:
            reward = 0.0
            mode = FailureMode.RUNTIME_ERROR
            evidence = f"inconsistent verifier exit={ver_proc.returncode} with reward>0"
        return _result(
            reward=reward,
            exit_code=ver_proc.returncode,
            timed_out=False,
            mode=mode,
            evidence=evidence,
        )
    finally:
        _force_remove_container(agent_name)
        _force_remove_container(verifier_name)
        shutil.rmtree(staging_parent, ignore_errors=True)
