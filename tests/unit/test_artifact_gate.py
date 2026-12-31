from __future__ import annotations

import hashlib
import io
import os
import tarfile
from pathlib import Path

import pytest

from audit_lab.artifact_gate import (
    MAX_TAR_MEMBERS,
    ArtifactPolicyError,
    extract_directory,
    extract_tar_bytes,
)


def _build_tar(entries: list[tuple[str, bytes | None, str]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data, kind in entries:
            info = tarfile.TarInfo(name=name)
            if kind == "reg":
                assert data is not None
                info.size = len(data)
                info.type = tarfile.REGTYPE
                tf.addfile(info, io.BytesIO(data))
            elif kind == "fifo":
                info.type = tarfile.FIFOTYPE
                tf.addfile(info)
            elif kind == "dir":
                info.type = tarfile.DIRTYPE
                tf.addfile(info)
            elif kind == "lnk":
                info.type = tarfile.LNKTYPE
                info.linkname = "other.py"
                tf.addfile(info)
            else:
                info.type = tarfile.SYMTYPE
                info.linkname = kind
                tf.addfile(info)
    return buf.getvalue()


def test_extract_tar_valid_and_member_cap(tmp_path: Path) -> None:
    payload = b"print('ok')\n"
    raw = _build_tar([("./triage.py", payload, "reg")])
    stage = tmp_path / "stage"
    manifest = extract_tar_bytes(raw, ("triage.py",), stage)
    assert manifest == {"triage.py": hashlib.sha256(payload).hexdigest()}
    assert (stage / "triage.py").read_bytes() == payload

    bomb = _build_tar([("./", None, "dir")] * (MAX_TAR_MEMBERS + 1))
    with pytest.raises(ArtifactPolicyError, match="too many tar members"):
        extract_tar_bytes(bomb, ("triage.py",), tmp_path / "bomb")


@pytest.mark.parametrize(
    "bad_entries,match",
    [
        ([("triage.py", None, "/etc/passwd")], "link"),
        ([("triage.py", None, "lnk")], "link"),
        ([("triage.py", None, "fifo")], "non-regular"),
        ([("../triage.py", b"x", "reg")], "traversal"),
        ([("conftest.py", b"x", "reg")], "hook"),
        ([("evil.pth", b"x", "reg")], "hook"),
        ([(".hidden.py", b"x", "reg")], "hidden"),
        ([("__pycache__/triage.py", b"x", "reg")], "forbidden directory"),
        ([("triage.py", b"ok", "reg"), ("extra.py", b"x", "reg")], "unapproved"),
        ([("triage.py", b"a", "reg"), ("triage.py", b"b", "reg")], "duplicate"),
        ([("triage.py", b"a\x00b", "reg")], "NUL"),
        ([("triage.py", b"\xff\xfe", "reg")], "UTF-8"),
    ],
)
def test_extract_tar_rejects_malicious(
    tmp_path: Path, bad_entries: list[tuple[str, bytes | None, str]], match: str
) -> None:
    with pytest.raises(ArtifactPolicyError, match=match):
        extract_tar_bytes(_build_tar(bad_entries), ("triage.py",), tmp_path / "stage")


def test_extract_directory_rejects_symlink_and_hook(tmp_path: Path) -> None:
    src_sym = tmp_path / "sym"
    src_sym.mkdir()
    os.symlink("/etc/passwd", src_sym / "triage.py")
    with pytest.raises(ArtifactPolicyError, match="symlink"):
        extract_directory(src_sym, ("triage.py",), tmp_path / "s1")
    src_hook = tmp_path / "hook"
    src_hook.mkdir()
    (src_hook / "triage.py").write_text("x = 1\n", encoding="utf-8")
    (src_hook / "conftest.py").write_text("pass\n", encoding="utf-8")
    with pytest.raises(ArtifactPolicyError, match="hook"):
        extract_directory(src_hook, ("triage.py",), tmp_path / "s2")


def test_target_rel_path_mapping_and_prior_total_budget(tmp_path: Path) -> None:
    payload = b"print('nested')\n"
    raw = _build_tar([("./app.py", payload, "reg")])
    stage = tmp_path / "stage_nested"
    manifest = extract_tar_bytes(raw, ("sub/app.py",), stage, target_rel_path="sub/app.py")
    assert manifest == {"sub/app.py": hashlib.sha256(payload).hexdigest()}
    assert (stage / "sub/app.py").read_bytes() == payload

    wrong_dir = _build_tar([("evil/app.py", payload, "reg")])
    with pytest.raises(ArtifactPolicyError, match="unapproved"):
        extract_tar_bytes(wrong_dir, ("sub/app.py",), tmp_path / "stage_evil", target_rel_path="sub/app.py")

    with pytest.raises(ArtifactPolicyError, match="total artifacts exceed"):
        extract_tar_bytes(
            raw,
            ("sub/app.py",),
            tmp_path / "stage_cap",
            target_rel_path="sub/app.py",
            max_total_bytes=20,
            prior_total_bytes=10,
        )
