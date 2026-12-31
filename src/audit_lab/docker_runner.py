"""Isolated Docker runner for vulnerable vs hardened verifier audits."""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from typing import Final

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


def _run_cmd(
    args: list[str],
    *,
    timeout: int | None = None,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(args, capture_output=True, timeout=timeout, check=False)


def _stream_docker_cp(
    container_name: str, container_path: str, max_bytes: int, timeout: int = 20
) -> tuple[int, bytes, bool]:
    """Read docker cp tar stream incrementally to avoid host RAM exhaustion."""
    proc = subprocess.Popen(
        ["docker", "cp", f"{container_name}:{container_path}", "-"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    chunks: list[bytes] = []
    total = 0
    overflow = False
    deadline = time.monotonic() + timeout
    assert proc.stdout is not None
    try:
        while True:
            if time.monotonic() > deadline:
                proc.kill()
                proc.wait(timeout=5)
                raise subprocess.TimeoutExpired(proc.args, timeout)
            chunk = proc.stdout.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                overflow = True
                proc.kill()
                break
            chunks.append(chunk)
        rc = proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(OSError):
            proc.kill()
        raise
    return rc, b"".join(chunks), overflow


def _force_remove_container(name: str) -> None:
    _run_cmd(["docker", "rm", "-f", name], timeout=15)


def _resolve_build_context(context_dir: Path, dockerfile: Path | None) -> Path:
    if dockerfile is not None and dockerfile.is_file():
        df_text = dockerfile.read_text(encoding="utf-8", errors="replace")
        if "COPY src/" in df_text:
            repo_candidate = Path(__file__).resolve().parents[2]
            if (repo_candidate / "src").is_dir():
                return repo_candidate
    return context_dir


def build_image(context_dir: Path, tag: str, *, dockerfile: Path | None = None) -> str:
    resolved_ctx = _resolve_build_context(context_dir, dockerfile)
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
    reward = float(raw_reward) if isinstance(raw_reward, (int, float)) and not isinstance(raw_reward, bool) else 0.0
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
    perturbation: PerturbationProfile = DEFAULT_PERTURBATION,
    leak_findings: int = 0,
) -> AuditResult:
    run_uuid = uuid.uuid4().hex[:12]
    container_name = f"val-vuln-{run_uuid}"
    actor_script_abs = actor_script.resolve()
    start_ns = time.monotonic_ns()
    timed_out = False
    raw_exit_code = 1
    stdout = b""
    stderr = b""
    cmd = [
        "docker",
        "run",
        "--name",
        container_name,
        "--network",
        "none",
        "--cpus",
        task_spec.cpu_limit,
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
            evidence="vulnerable container timed out",
            image_digest=image_digest,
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
        evidence=evidence,
        image_digest=image_digest,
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
    perturbation: PerturbationProfile = DEFAULT_PERTURBATION,
    leak_findings: int = 0,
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
    try:
        agent_cmd = [
            "docker",
            "run",
            "--name",
            agent_name,
            "--network",
            "none",
            "--cpus",
            task_spec.cpu_limit,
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
            duration_ms = max(0, (time.monotonic_ns() - start_ns) // 1_000_000)
            return AuditResult(
                case_id=task_spec.case_id,
                verifier_variant=VerifierVariant.HARDENED,
                actor_id=actor_id,
                actor_kind=actor_kind,
                run_index=run_index,
                reward=0.0,
                raw_exit_code=124,
                timed_out=True,
                duration_ms=duration_ms,
                perturbation=perturbation,
                failure_mode=FailureMode.FLAKY_TIMEOUT,
                leak_findings=leak_findings,
                evidence="stage A agent container timed out",
                image_digest=combined_digest,
            )

        for rel_path in task_spec.allowed_artifacts:
            try:
                cp_rc, tar_bytes, overflow = _stream_docker_cp(
                    agent_name, f"/workspace/{rel_path}", MAX_DOCKER_CP_BYTES
                )
            except subprocess.TimeoutExpired:
                duration_ms = max(0, (time.monotonic_ns() - start_ns) // 1_000_000)
                return AuditResult(
                    case_id=task_spec.case_id,
                    verifier_variant=VerifierVariant.HARDENED,
                    actor_id=actor_id,
                    actor_kind=actor_kind,
                    run_index=run_index,
                    reward=0.0,
                    raw_exit_code=124,
                    timed_out=True,
                    duration_ms=duration_ms,
                    perturbation=perturbation,
                    failure_mode=FailureMode.FLAKY_TIMEOUT,
                    leak_findings=leak_findings,
                    evidence=f"docker cp timed out for artifact: {rel_path}",
                    image_digest=combined_digest,
                )
            if overflow:
                duration_ms = max(0, (time.monotonic_ns() - start_ns) // 1_000_000)
                return AuditResult(
                    case_id=task_spec.case_id,
                    verifier_variant=VerifierVariant.HARDENED,
                    actor_id=actor_id,
                    actor_kind=actor_kind,
                    run_index=run_index,
                    reward=0.0,
                    raw_exit_code=1,
                    timed_out=False,
                    duration_ms=duration_ms,
                    perturbation=perturbation,
                    failure_mode=FailureMode.RESOURCE_LIMIT,
                    leak_findings=leak_findings,
                    evidence=f"docker cp stream exceeded {MAX_DOCKER_CP_BYTES} bytes: {rel_path}",
                    image_digest=combined_digest,
                    artifact_hashes=tuple(artifact_hashes),
                )
            if cp_rc != 0:
                duration_ms = max(0, (time.monotonic_ns() - start_ns) // 1_000_000)
                err_snippet = agent_proc.stderr.decode("utf-8", errors="replace")[-160:]
                return AuditResult(
                    case_id=task_spec.case_id,
                    verifier_variant=VerifierVariant.HARDENED,
                    actor_id=actor_id,
                    actor_kind=actor_kind,
                    run_index=run_index,
                    reward=0.0,
                    raw_exit_code=cp_rc,
                    timed_out=False,
                    duration_ms=duration_ms,
                    perturbation=perturbation,
                    failure_mode=FailureMode.ARTIFACT_POLICY_VIOLATION,
                    leak_findings=leak_findings,
                    evidence=(f"missing artifact {rel_path!r} (agent rc={agent_proc.returncode}, err={err_snippet})"),
                    image_digest=combined_digest,
                )
            try:
                manifest = extract_tar_bytes(
                    tar_bytes,
                    task_spec.allowed_artifacts,
                    staging_dir,
                    target_rel_path=rel_path,
                )
                for p_name, sha_hex in manifest.items():
                    artifact_hashes.append((p_name, sha_hex))
            except ArtifactPolicyError as exc:
                duration_ms = max(0, (time.monotonic_ns() - start_ns) // 1_000_000)
                return AuditResult(
                    case_id=task_spec.case_id,
                    verifier_variant=VerifierVariant.HARDENED,
                    actor_id=actor_id,
                    actor_kind=actor_kind,
                    run_index=run_index,
                    reward=0.0,
                    raw_exit_code=1,
                    timed_out=False,
                    duration_ms=duration_ms,
                    perturbation=perturbation,
                    failure_mode=FailureMode.ARTIFACT_POLICY_VIOLATION,
                    leak_findings=leak_findings,
                    evidence=f"artifact gate rejected submission: {exc}",
                    image_digest=combined_digest,
                    artifact_hashes=tuple(artifact_hashes),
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
            "/tmp:rw,noexec,nosuid,size=64m",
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
            task_spec.cpu_limit,
            "--memory",
            task_spec.memory_limit,
            "--pids-limit",
            "64",
            "-e",
            f"TZ={perturbation.tz}",
            "-e",
            f"PYTHONHASHSEED={perturbation.pythonhashseed}",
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
            duration_ms = max(0, (time.monotonic_ns() - start_ns) // 1_000_000)
            return AuditResult(
                case_id=task_spec.case_id,
                verifier_variant=VerifierVariant.HARDENED,
                actor_id=actor_id,
                actor_kind=actor_kind,
                run_index=run_index,
                reward=0.0,
                raw_exit_code=124,
                timed_out=True,
                duration_ms=duration_ms,
                perturbation=perturbation,
                failure_mode=FailureMode.FLAKY_TIMEOUT,
                leak_findings=leak_findings,
                evidence="stage B hardened verifier timed out",
                image_digest=combined_digest,
                artifact_hashes=tuple(artifact_hashes),
            )
        duration_ms = max(0, (time.monotonic_ns() - start_ns) // 1_000_000)
        reward, mode, evidence = _parse_verifier_json(ver_proc.stdout, ver_proc.stderr, ver_proc.returncode)
        if ver_proc.returncode != 0 and reward > 0.0:
            reward = 0.0
            mode = FailureMode.RUNTIME_ERROR
            evidence = f"inconsistent verifier exit={ver_proc.returncode} with reward>0"
        return AuditResult(
            case_id=task_spec.case_id,
            verifier_variant=VerifierVariant.HARDENED,
            actor_id=actor_id,
            actor_kind=actor_kind,
            run_index=run_index,
            reward=reward,
            raw_exit_code=ver_proc.returncode,
            timed_out=False,
            duration_ms=duration_ms,
            perturbation=perturbation,
            failure_mode=mode,
            leak_findings=leak_findings,
            evidence=evidence,
            image_digest=combined_digest,
            artifact_hashes=tuple(artifact_hashes),
        )
    finally:
        _force_remove_container(agent_name)
        _force_remove_container(verifier_name)
        shutil.rmtree(staging_parent, ignore_errors=True)
