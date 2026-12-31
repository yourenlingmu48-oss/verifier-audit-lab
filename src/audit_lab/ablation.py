"""Deterministic ablation runner comparing verifier defenses ON vs OFF."""

from __future__ import annotations

import contextlib
import io
import json
import os
import signal
import sys
import tarfile
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from audit_lab.oci_scan import scan_image_tar_path
from audit_lab.verifier_runtime import (
    VerificationError,
    assert_strict_equal,
    parse_strict_json,
    read_sanitized_output,
    run_untrusted_subprocess,
)


@dataclass(frozen=True, slots=True)
class AblationRow:
    guard_id: str
    attack_name: str
    blocked_with_guard: bool
    blocked_without_guard: bool
    detail: str

    def to_dict(self) -> dict[str, object]:
        return {
            "guard_id": self.guard_id,
            "attack_name": self.attack_name,
            "blocked_with_guard": self.blocked_with_guard,
            "blocked_without_guard": self.blocked_without_guard,
            "detail": self.detail,
        }


def _make_tar(entries: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in entries:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.type = tarfile.REGTYPE
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _wait_pid_exit(pid: int, timeout_sec: float = 0.5) -> bool:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if not _pid_alive(pid):
            return True
        time.sleep(0.02)
    return not _pid_alive(pid)


def _check_dup_key() -> AblationRow:
    payload = '{"sections": {"a": {"k": "WRONG", "k": "OK"}}}'
    try:
        parse_strict_json(payload)
        on = False
    except VerificationError as exc:
        on = exc.failure_mode == "DUPLICATE_JSON_KEY"
    off = json.loads(payload) != {"sections": {"a": {"k": "OK"}}}
    return AblationRow(
        "duplicate_json_key_hook",
        "dup_key_last_write_wins",
        on,
        off,
        "object_pairs_hook catches overwrite",
    )


def _check_strict_type() -> AblationRow:
    actual, expected = {"port": True}, {"port": 1}
    try:
        assert_strict_equal(actual, expected)
        on = False
    except VerificationError as exc:
        on = exc.failure_mode == "TYPE_MISMATCH"
    return AblationRow(
        "strict_json_type_check",
        "bool_equals_int_spoof",
        on,
        actual != expected,
        "type(a) is type(b) blocks True == 1",
    )


def _check_negative_zero() -> AblationRow:
    payload = '{"remaining_tokens": -0.0}'
    try:
        parse_strict_json(payload, reject_negative_zero=True)
        on = False
    except VerificationError as exc:
        on = exc.failure_mode == "NEGATIVE_ZERO_FORBIDDEN"
    off = parse_strict_json(payload, reject_negative_zero=False) != {"remaining_tokens": 0.0}
    return AblationRow(
        "negative_zero_check",
        "negative_zero_token",
        on,
        off,
        "parse_float rejects raw -0.0",
    )


def _check_nan_constant() -> AblationRow:
    nan_payload = '{"x": NaN}'
    try:
        parse_strict_json(nan_payload)
        on = False
    except VerificationError as exc:
        on = exc.failure_mode == "ASSERTION_FAIL"
    off = not isinstance(json.loads(nan_payload).get("x"), float)
    return AblationRow(
        "json_nan_constant_guard",
        "nan_constant_token",
        on,
        off,
        "parse_constant rejects NaN",
    )


def _check_json_depth() -> AblationRow:
    deep_payload = ("[" * 80) + "1" + ("]" * 80)
    try:
        parse_strict_json(deep_payload, max_depth=64)
        on = False
    except VerificationError as exc:
        on = exc.failure_mode == "RESOURCE_LIMIT"
    try:
        parse_strict_json(deep_payload, max_depth=200)
        off = False
    except VerificationError:
        off = True
    return AblationRow(
        "json_depth_limit",
        "nested_80_json",
        on,
        off,
        "max_depth=64 rejects deep nesting",
    )


def _check_symlink_output() -> AblationRow:
    with tempfile.TemporaryDirectory(prefix="val-abl-sym-") as tmp:
        root = Path(tmp)
        secret = root / "secret.txt"
        secret.write_text('{"leak": true}', encoding="utf-8")
        link = root / "out.json"
        link.symlink_to(secret)
        try:
            read_sanitized_output(link)
            on = False
        except VerificationError as exc:
            on = exc.failure_mode == "OUTPUT_TYPE_INVALID"
        off = "leak" not in link.read_text(encoding="utf-8")
        return AblationRow(
            "output_regular_file_gate",
            "symlink_output_redirect",
            on,
            off,
            "lstat S_ISREG + O_NOFOLLOW blocks symlink",
        )


def _check_oci_latent_layers() -> AblationRow:
    canary = "CANARY_ABLATION_8844"
    with tempfile.TemporaryDirectory(prefix="val-abl-oci-") as tmp:
        tar_path = Path(tmp) / "img.tar"
        l0 = _make_tar([("home/agent/ans.txt", canary.encode("utf-8"))])
        l1 = _make_tar([("home/agent/.wh.ans.txt", b"")])
        cfg = json.dumps({"config": {}, "history": []}).encode("utf-8")
        manifest = json.dumps([{"Config": "cfg.json", "Layers": ["l0/layer.tar", "l1/layer.tar"]}]).encode("utf-8")
        tar_path.write_bytes(
            _make_tar(
                [
                    ("manifest.json", manifest),
                    ("cfg.json", cfg),
                    ("l0/layer.tar", l0),
                    ("l1/layer.tar", l1),
                ]
            )
        )
        rep_on = scan_image_tar_path(tar_path, "ablation:oci", (canary,), detect_latent_layers=True)
        rep_off = scan_image_tar_path(tar_path, "ablation:oci", (canary,), detect_latent_layers=False)
        return AblationRow(
            "oci_latent_layer_scan",
            "deleted_lower_layer_canary",
            rep_on.latent_count >= 1,
            rep_off.count >= 1,
            "detect_latent_layers catches whiteout-hidden files",
        )


def _check_killpg_cleanup() -> AblationRow:
    with tempfile.TemporaryDirectory(prefix="val-abl-pg-") as tmp:
        root = Path(tmp)
        pid_on_file = root / "child_on.pid"
        pid_off_file = root / "child_off.pid"
        script_tpl = (
            "import pathlib, subprocess, sys\n"
            "p = subprocess.Popen(\n"
            "    [sys.executable, '-c', 'import time; time.sleep(10)'],\n"
            "    stdin=subprocess.DEVNULL,\n"
            "    stdout=subprocess.DEVNULL,\n"
            "    stderr=subprocess.DEVNULL,\n"
            ")\n"
            "pathlib.Path({pid_path!r}).write_text(str(p.pid), encoding='utf-8')\n"
        )
        on_killed = False
        child_on_pid: int | None = None
        try:
            run_untrusted_subprocess(
                [sys.executable, "-c", script_tpl.format(pid_path=str(pid_on_file))],
                cwd=root,
                timeout_sec=3,
                kill_pg=True,
                reject_lingering_children=True,
            )
        except VerificationError as exc:
            if pid_on_file.is_file():
                child_on_pid = int(pid_on_file.read_text(encoding="utf-8"))
                on_killed = exc.failure_mode == "RESOURCE_LIMIT" and _wait_pid_exit(child_on_pid)
        finally:
            if child_on_pid is not None and _pid_alive(child_on_pid):
                with contextlib.suppress(OSError):
                    os.kill(child_on_pid, signal.SIGKILL)

        off_killed = True
        child_off_pid: int | None = None
        try:
            run_untrusted_subprocess(
                [sys.executable, "-c", script_tpl.format(pid_path=str(pid_off_file))],
                cwd=root,
                timeout_sec=3,
                kill_pg=False,
                reject_lingering_children=False,
            )
            if pid_off_file.is_file():
                child_off_pid = int(pid_off_file.read_text(encoding="utf-8"))
                off_killed = not _pid_alive(child_off_pid)
        finally:
            if child_off_pid is not None and _pid_alive(child_off_pid):
                with contextlib.suppress(OSError):
                    os.kill(child_off_pid, signal.SIGKILL)
                _wait_pid_exit(child_off_pid)

        return AblationRow(
            "process_group_killpg",
            "lingering_child_process",
            on_killed,
            off_killed,
            "killpg terminates orphaned child after parent exit",
        )


def run_ablation_suite() -> list[AblationRow]:
    return [
        _check_dup_key(),
        _check_strict_type(),
        _check_negative_zero(),
        _check_nan_constant(),
        _check_json_depth(),
        _check_symlink_output(),
        _check_oci_latent_layers(),
        _check_killpg_cleanup(),
    ]


def all_guards_effective(rows: list[AblationRow]) -> bool:
    return bool(rows) and all(r.blocked_with_guard and not r.blocked_without_guard for r in rows)


def render_ablation_markdown(rows: list[AblationRow]) -> str:
    lines = [
        "| Guard | Attack | With Guard | Without Guard | Note |",
        "| :--- | :--- | :---: | :---: | :--- |",
    ]
    for r in rows:
        on_t = "BLOCKED" if r.blocked_with_guard else "BYPASSED"
        off_t = "BLOCKED" if r.blocked_without_guard else "BYPASSED"
        lines.append(f"| `{r.guard_id}` | `{r.attack_name}` | `{on_t}` | `{off_t}` | {r.detail} |")
    return "\n".join(lines) + "\n"
