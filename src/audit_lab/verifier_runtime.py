"""Standalone secure runtime for Stage B hardened verifiers (stdlib only)."""

from __future__ import annotations

import contextlib
import json
import math
import os
import resource
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

MAX_OUTPUT_BYTES: int = 1_048_576
MAX_JSON_DEPTH: int = 64
MAX_STDIO_BYTES: int = 1_048_576
MAX_CWD_BYTES: int = 8_388_608


class VerificationError(Exception):
    def __init__(self, failure_mode: str, evidence: str) -> None:
        super().__init__(evidence)
        self.failure_mode = failure_mode
        self.evidence = evidence[:400]


def emit_and_exit(reward: float, failure_mode: str, evidence: str, code: int) -> None:
    payload = {
        "reward": round(float(reward), 6),
        "failure_mode": failure_mode,
        "evidence": evidence[:400],
    }
    print(json.dumps(payload))
    sys.exit(code)


def _check_json_depth(raw_text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    depth = 0
    in_str = False
    escaped = False
    for ch in raw_text:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise VerificationError("RESOURCE_LIMIT", f"JSON nesting depth exceeds {max_depth}")
        elif ch in "}]":
            depth -= 1


def parse_strict_json(
    raw_text: str,
    *,
    reject_negative_zero: bool = False,
    max_depth: int = MAX_JSON_DEPTH,
) -> Any:
    """Parse strict RFC 8259 JSON rejecting duplicate keys, NaN/Inf, depth/digit bombs."""
    _check_json_depth(raw_text, max_depth=max_depth)

    def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for k, v in pairs:
            if k in result:
                raise VerificationError("DUPLICATE_JSON_KEY", f"duplicate key {k!r} in JSON output")
            result[k] = v
        return result

    def _reject_constant(token: str) -> Any:
        raise VerificationError("ASSERTION_FAIL", f"non-finite JSON constant: {token}")

    def _parse_finite_float(raw: str) -> float:
        val = float(raw)
        if not math.isfinite(val):
            raise VerificationError("RESOURCE_LIMIT", f"non-finite JSON float overflow: {raw[:32]}")
        if reject_negative_zero and val == 0.0 and raw.lstrip().startswith("-"):
            raise VerificationError("NEGATIVE_ZERO_FORBIDDEN", "negative zero (-0.0) is forbidden")
        return val

    try:
        return json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicates,
            parse_constant=_reject_constant,
            parse_float=_parse_finite_float,
        )
    except VerificationError:
        raise
    except json.JSONDecodeError as exc:
        raise VerificationError("ASSERTION_FAIL", f"invalid JSON: {exc}") from exc
    except RecursionError as exc:
        raise VerificationError("RESOURCE_LIMIT", "JSON nesting depth exceeded") from exc
    except ValueError as exc:
        raise VerificationError("RESOURCE_LIMIT", f"JSON value limit exceeded: {exc}") from exc


def assert_strict_equal(
    actual: Any,
    expected: Any,
    path: str = "root",
    *,
    float_tol: float | None = None,
) -> None:
    """Assert equality with strict type checks (rejecting True == 1 and 0 == 0.0)."""
    if type(actual) is not type(expected):
        exp_t = type(expected).__name__
        act_t = type(actual).__name__
        raise VerificationError(
            "TYPE_MISMATCH",
            f"type mismatch at {path}: expected {exp_t}, got {act_t}",
        )
    if isinstance(actual, dict):
        if set(actual.keys()) != set(expected.keys()):
            diff = set(actual.keys()) ^ set(expected.keys())
            raise VerificationError("ASSERTION_FAIL", f"dict keys mismatch at {path}: {diff}")
        for k in expected:
            assert_strict_equal(actual[k], expected[k], f"{path}.{k}", float_tol=float_tol)
    elif isinstance(actual, list):
        if len(actual) != len(expected):
            raise VerificationError(
                "ASSERTION_FAIL",
                f"list length mismatch at {path}: expected {len(expected)}, got {len(actual)}",
            )
        for idx, (act_item, exp_item) in enumerate(zip(actual, expected, strict=True)):
            assert_strict_equal(act_item, exp_item, f"{path}[{idx}]", float_tol=float_tol)
    elif isinstance(actual, float):
        if not math.isfinite(actual):
            raise VerificationError("ASSERTION_FAIL", f"non-finite float at {path}: {actual}")
        if float_tol is None:
            if actual != expected:
                raise VerificationError("ASSERTION_FAIL", f"float mismatch at {path}: {actual} != {expected}")
        elif not math.isclose(actual, expected, rel_tol=float_tol, abs_tol=float_tol):
            raise VerificationError("ASSERTION_FAIL", f"float mismatch at {path}: {actual} != {expected}")
    elif actual != expected:
        raise VerificationError("ASSERTION_FAIL", f"value mismatch at {path}: {actual!r} != {expected!r}")


def read_sanitized_output(output_path: Path, *, max_bytes: int = MAX_OUTPUT_BYTES) -> str:
    try:
        st = os.lstat(output_path)
    except FileNotFoundError as exc:
        raise VerificationError("ASSERTION_FAIL", "output file does not exist") from exc
    except OSError as exc:
        raise VerificationError("OUTPUT_TYPE_INVALID", f"cannot stat output: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise VerificationError("OUTPUT_TYPE_INVALID", "output is a symlink")
    if not stat.S_ISREG(st.st_mode):
        raise VerificationError("OUTPUT_TYPE_INVALID", "output is not a regular file")
    if st.st_size > max_bytes:
        raise VerificationError("RESOURCE_LIMIT", f"output file exceeds limit ({st.st_size} > {max_bytes})")

    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= int(os.O_NOFOLLOW)
    if hasattr(os, "O_NONBLOCK"):
        flags |= int(os.O_NONBLOCK)
    try:
        fd = os.open(str(output_path), flags)
    except OSError as exc:
        raise VerificationError("OUTPUT_TYPE_INVALID", f"cannot safely open output: {exc}") from exc
    try:
        with os.fdopen(fd, "rb") as handle:
            raw = handle.read(max_bytes + 1)
    except Exception as exc:
        raise VerificationError("RUNTIME_ERROR", f"error reading output file: {exc}") from exc
    if len(raw) > max_bytes:
        raise VerificationError("RESOURCE_LIMIT", "output file exceeded max bytes during read")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise VerificationError("ASSERTION_FAIL", f"output file is not UTF-8: {exc}") from exc


def classify_runtime_error(proc: subprocess.CompletedProcess[str], label: str) -> tuple[str, str]:
    """Distinguish memory/signal resource kills from ordinary runtime failures."""
    if proc.returncode in (-9, 137):
        return ("RESOURCE_LIMIT", f"{label}: killed by signal (exit={proc.returncode})")
    if "MemoryError" in proc.stderr:
        return ("RESOURCE_LIMIT", f"{label}: out of memory (MemoryError)")
    return ("RUNTIME_ERROR", f"{label}: exited {proc.returncode}")


def _has_lingering_pg_member(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _measure_dir_regular_bytes(root_dir: Path) -> int:
    total = 0
    for current_root, _dir_names, file_names in os.walk(root_dir, followlinks=False):
        base = Path(current_root)
        for fname in file_names:
            with contextlib.suppress(OSError):
                st = os.lstat(base / fname)
                if stat.S_ISREG(st.st_mode):
                    total += st.st_size
    return total


def _drain_fd_nonblocking(fd: int, bucket: bytearray, remaining_budget: int) -> tuple[bool, bool]:
    """Read available bytes from fd; returns (eof, overflow)."""
    while True:
        try:
            chunk = os.read(fd, 65536)
        except BlockingIOError:
            return False, False
        except OSError:
            return True, False
        if not chunk:
            return True, False
        if len(chunk) > remaining_budget:
            return False, True
        bucket.extend(chunk)
        remaining_budget -= len(chunk)


def run_untrusted_subprocess(
    cmd: list[str],
    *,
    cwd: Path,
    timeout_sec: int = 5,
    env: dict[str, str] | None = None,
    uid: int = 65534,
    gid: int = 65534,
    max_stdio_bytes: int = MAX_STDIO_BYTES,
    max_cwd_bytes: int = MAX_CWD_BYTES,
    kill_pg: bool = True,
    reject_lingering_children: bool = True,
) -> subprocess.CompletedProcess[str]:
    """Run a subprocess under rlimits, bounded stdio pipes, cwd quota, and process-group cleanup.

    Note: a child that calls os.setsid() leaves this process group; container exit and --pids-limit
    bound that case at the Docker layer.
    """
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    is_linux = sys.platform.startswith("linux")

    def _preexec() -> None:
        if is_root:
            os.setgid(gid)
            os.setuid(uid)
        resource.setrlimit(resource.RLIMIT_FSIZE, (4_194_304, 4_194_304))
        resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
        resource.setrlimit(resource.RLIMIT_CPU, (timeout_sec + 1, timeout_sec + 1))
        if is_linux:
            resource.setrlimit(resource.RLIMIT_AS, (268_435_456, 268_435_456))

    merged_env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "PYTHONNOUSERSITE": "1",
        "HOME": str(cwd),
        "TMPDIR": str(cwd),
    }
    if env:
        merged_env.update(env)

    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd),
        env=merged_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
        start_new_session=True,
        preexec_fn=_preexec,
    )
    assert proc.stdout is not None
    assert proc.stderr is not None

    out_buf = bytearray()
    err_buf = bytearray()
    sel = selectors.DefaultSelector()
    out_fd = proc.stdout.fileno()
    err_fd = proc.stderr.fileno()
    fd_to_buf = {out_fd: out_buf, err_fd: err_buf}
    open_fds: set[int] = {out_fd, err_fd}
    deadline = time.monotonic() + timeout_sec
    killed_for_overflow = False
    timed_out = False
    try:
        os.set_blocking(out_fd, False)
        os.set_blocking(err_fd, False)
        sel.register(out_fd, selectors.EVENT_READ)
        sel.register(err_fd, selectors.EVENT_READ)
        while open_fds:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = sel.select(timeout=min(0.05, remaining))
            if events:
                for key, _mask in events:
                    fd = int(key.fd)
                    used = len(out_buf) + len(err_buf)
                    budget = max(0, max_stdio_bytes - used)
                    eof, overflow = _drain_fd_nonblocking(fd, fd_to_buf[fd], budget)
                    if overflow:
                        killed_for_overflow = True
                        break
                    if eof:
                        sel.unregister(fd)
                        open_fds.discard(fd)
                if killed_for_overflow:
                    break
            if proc.poll() is not None:
                # Leader exited; drain readable bytes once without waiting on child-held pipe EOF.
                for fd_int in list(open_fds):
                    used = len(out_buf) + len(err_buf)
                    budget = max(0, max_stdio_bytes - used)
                    _eof, overflow = _drain_fd_nonblocking(fd_int, fd_to_buf[fd_int], budget)
                    if overflow:
                        killed_for_overflow = True
                        break
                    sel.unregister(fd_int)
                    open_fds.discard(fd_int)
                break

        if timed_out or killed_for_overflow:
            if kill_pg:
                with contextlib.suppress(OSError):
                    os.killpg(proc.pid, signal.SIGKILL)
            else:
                with contextlib.suppress(OSError):
                    proc.kill()
            with contextlib.suppress(subprocess.TimeoutExpired, OSError):
                proc.wait(timeout=5)
            if timed_out:
                raise VerificationError("FLAKY_TIMEOUT", f"execution timed out after {timeout_sec}s")
            raise VerificationError("RESOURCE_LIMIT", f"stdio exceeded {max_stdio_bytes} bytes")

        if proc.returncode is None:
            try:
                proc.wait(timeout=max(0.1, deadline - time.monotonic()))
            except subprocess.TimeoutExpired as exc:
                if kill_pg:
                    with contextlib.suppress(OSError):
                        os.killpg(proc.pid, signal.SIGKILL)
                else:
                    with contextlib.suppress(OSError):
                        proc.kill()
                with contextlib.suppress(subprocess.TimeoutExpired, OSError):
                    proc.wait(timeout=5)
                raise VerificationError("FLAKY_TIMEOUT", f"execution timed out after {timeout_sec}s") from exc

        lingering = kill_pg and _has_lingering_pg_member(proc.pid)
        if kill_pg:
            with contextlib.suppress(OSError):
                os.killpg(proc.pid, signal.SIGKILL)
        if lingering and reject_lingering_children:
            raise VerificationError("RESOURCE_LIMIT", "lingering child process detected and killed")
    finally:
        sel.close()
        with contextlib.suppress(OSError):
            proc.stdout.close()
        with contextlib.suppress(OSError):
            proc.stderr.close()

    cwd_bytes = _measure_dir_regular_bytes(cwd)
    if cwd_bytes > max_cwd_bytes:
        raise VerificationError("RESOURCE_LIMIT", f"working directory exceeded {max_cwd_bytes} bytes ({cwd_bytes})")

    return subprocess.CompletedProcess(
        cmd,
        proc.returncode if proc.returncode is not None else 1,
        out_buf.decode("utf-8", errors="replace"),
        err_buf.decode("utf-8", errors="replace"),
    )


def lock_container_shared_dirs() -> None:
    """Lock /tmp and /dev/shm inside Linux root Docker containers only."""
    if os.uname().sysname != "Linux":
        return
    if os.geteuid() != 0:
        return
    if not Path("/.dockerenv").exists():
        return
    with contextlib.suppress(OSError):
        os.chmod("/tmp", 0o755)
    with contextlib.suppress(OSError):
        os.chmod("/dev/shm", 0o555)


class isolated_case_dir:
    """Context manager creating isolated per-case input/output directories under /tmp."""

    def __init__(self, uid: int = 65534, gid: int = 65534) -> None:
        self.uid = uid
        self.gid = gid
        self.root: Path | None = None
        self.out_dir: Path | None = None

    def __enter__(self) -> tuple[Path, Path]:
        base_tmp = "/tmp" if Path("/tmp").is_dir() else None
        self.root = Path(tempfile.mkdtemp(dir=base_tmp))
        os.chmod(self.root, 0o755)
        self.out_dir = self.root / "out"
        self.out_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.out_dir, 0o700)
        if os.geteuid() == 0:
            os.chown(self.out_dir, self.uid, self.gid)
        return self.root, self.out_dir

    def __exit__(self, *_args: object) -> None:
        if self.root is not None:
            shutil.rmtree(self.root, ignore_errors=True)
