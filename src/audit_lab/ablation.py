"""Deterministic ablation runner comparing verifier defenses ON vs OFF."""

from __future__ import annotations

import io
import json
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path

from audit_lab.oci_scan import scan_image_tar_path
from audit_lab.verifier_runtime import (
    VerificationError,
    assert_strict_equal,
    parse_strict_json,
    read_sanitized_output,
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


def _check_nan_and_int_bomb() -> AblationRow:
    nan_payload = '{"x": NaN}'
    int_bomb = '{"big": ' + ("9" * 4500) + "}"
    try:
        parse_strict_json(nan_payload)
        on_nan = False
    except VerificationError:
        on_nan = True
    try:
        parse_strict_json(int_bomb)
        on_bomb = False
    except VerificationError as exc:
        on_bomb = exc.failure_mode == "RESOURCE_LIMIT"
    off_nan = not isinstance(json.loads(nan_payload).get("x"), float)
    return AblationRow(
        "json_constant_and_bomb_guards",
        "nan_and_4500_digit_int",
        on_nan and on_bomb,
        off_nan,
        "rejects NaN and huge ints",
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


def _check_oci_whiteout() -> AblationRow:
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
        rep = scan_image_tar_path(tar_path, "ablation:oci", (canary,))
        return AblationRow(
            "oci_whiteout_replay",
            "deleted_lower_layer_canary",
            rep.latent_count >= 1,
            rep.active_count >= 1,
            "layer replay detects whiteout-hidden files",
        )


def run_ablation_suite() -> list[AblationRow]:
    return [
        _check_dup_key(),
        _check_strict_type(),
        _check_negative_zero(),
        _check_nan_and_int_bomb(),
        _check_symlink_output(),
        _check_oci_whiteout(),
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
