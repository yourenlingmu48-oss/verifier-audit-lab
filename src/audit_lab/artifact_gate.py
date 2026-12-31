"""Sanitized artifact transfer gate between untrusted agent and verifier stages."""

from __future__ import annotations

import hashlib
import io
import os
import stat
import tarfile
from pathlib import Path
from typing import Final

MAX_SINGLE_FILE_BYTES: Final[int] = 1_048_576
MAX_TOTAL_BYTES: Final[int] = 2_097_152
MAX_TAR_MEMBERS: Final[int] = 128
FORBIDDEN_FILENAMES: Final[frozenset[str]] = frozenset({"conftest.py", "sitecustomize.py", "usercustomize.py"})
FORBIDDEN_DIR_PARTS: Final[frozenset[str]] = frozenset(
    {"__pycache__", ".git", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
)


class ArtifactPolicyError(ValueError):
    """Raised when an agent submission violates artifact transfer policies."""


def _o_nofollow() -> int:
    return int(os.O_NOFOLLOW) if hasattr(os, "O_NOFOLLOW") else 0


def _normalize_member_path(raw_name: str, *, allow_root: bool) -> str | None:
    if not raw_name or "\x00" in raw_name or "\\" in raw_name:
        raise ArtifactPolicyError(f"unsafe path characters: {raw_name!r}")
    normalized = raw_name
    while normalized.startswith("./"):
        normalized = normalized[2:]
    if normalized in ("", "."):
        if allow_root:
            return None
        raise ArtifactPolicyError(f"invalid empty path: {raw_name!r}")
    if normalized.startswith("/") or normalized.endswith("/"):
        raise ArtifactPolicyError(f"absolute or trailing-slash path rejected: {raw_name!r}")
    parts = normalized.split("/")
    for part in parts:
        if part in ("", ".", ".."):
            raise ArtifactPolicyError(f"path traversal or empty segment rejected: {raw_name!r}")
        if part.startswith("."):
            raise ArtifactPolicyError(f"hidden file or directory rejected: {raw_name!r}")
        if part in FORBIDDEN_DIR_PARTS:
            raise ArtifactPolicyError(f"forbidden directory component rejected: {raw_name!r}")
    leaf = parts[-1].lower()
    if leaf in FORBIDDEN_FILENAMES or leaf.endswith(".pth"):
        raise ArtifactPolicyError(f"forbidden Python hook file rejected: {raw_name!r}")
    return "/".join(parts)


def _validate_content(data: bytes, rel_path: str, *, require_utf8_text: bool) -> None:
    if require_utf8_text:
        if b"\x00" in data:
            raise ArtifactPolicyError(f"NUL byte rejected in text artifact: {rel_path}")
        try:
            data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ArtifactPolicyError(f"non-UTF-8 text artifact rejected: {rel_path}") from exc


def _prepare_staging_dir(staging_dir: Path) -> Path:
    if staging_dir.is_symlink():
        raise ArtifactPolicyError(f"staging_dir must not be a symlink: {staging_dir}")
    staging_dir.mkdir(parents=True, exist_ok=True)
    if staging_dir.is_symlink() or not staging_dir.is_dir():
        raise ArtifactPolicyError(f"staging_dir is not a real directory: {staging_dir}")
    os.chmod(staging_dir, 0o755)
    return staging_dir.resolve()


def _write_sanitized_file(staging_root: Path, rel_path: str, data: bytes) -> str:
    target = staging_root / rel_path
    current = staging_root
    for part in rel_path.split("/")[:-1]:
        current = current / part
        if current.is_symlink():
            raise ArtifactPolicyError(f"symlink directory encountered in staging: {current}")
        current.mkdir(exist_ok=True)
        os.chmod(current, 0o755)
    try:
        target.parent.resolve().relative_to(staging_root)
    except ValueError as exc:
        raise ArtifactPolicyError(f"staging path escape blocked: {rel_path}") from exc
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _o_nofollow()
    try:
        fd = os.open(str(target), flags, 0o444)
    except FileExistsError as exc:
        raise ArtifactPolicyError(f"duplicate target file in staging: {rel_path}") from exc
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    os.chmod(target, 0o444)
    return hashlib.sha256(data).hexdigest()


def _validate_allowed_set(allowed_artifacts: tuple[str, ...]) -> frozenset[str]:
    if not allowed_artifacts:
        raise ArtifactPolicyError("allowed_artifacts must not be empty")
    normalized: set[str] = set()
    for item in allowed_artifacts:
        clean = _normalize_member_path(item, allow_root=False)
        if clean is None or clean in normalized:
            raise ArtifactPolicyError(f"invalid or duplicate allowed artifact: {item!r}")
        normalized.add(clean)
    return frozenset(normalized)


def extract_tar_bytes(
    tar_bytes: bytes,
    allowed_artifacts: tuple[str, ...],
    staging_dir: Path,
    *,
    require_utf8_text: bool = True,
    max_single_bytes: int = MAX_SINGLE_FILE_BYTES,
    max_total_bytes: int = MAX_TOTAL_BYTES,
    target_rel_path: str | None = None,
    prior_total_bytes: int = 0,
) -> dict[str, str]:
    if not tar_bytes:
        raise ArtifactPolicyError("empty tar archive")
    if prior_total_bytes < 0:
        raise ArtifactPolicyError("prior_total_bytes must be non-negative")
    allowed = _validate_allowed_set(allowed_artifacts)
    if target_rel_path is not None and target_rel_path not in allowed:
        raise ArtifactPolicyError(f"target_rel_path not in allowed_artifacts: {target_rel_path}")
    staging_root = _prepare_staging_dir(staging_dir)
    manifest: dict[str, str] = {}
    total_bytes = 0
    seen: set[str] = set()
    member_count = 0

    try:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
            while True:
                member = tf.next()
                if member is None:
                    break
                member_count += 1
                if member_count > MAX_TAR_MEMBERS:
                    raise ArtifactPolicyError(f"too many tar members: {member_count} > {MAX_TAR_MEMBERS}")
                raw_name = member.name
                if raw_name in (".", "./") and member.isdir():
                    continue
                if member.issym() or member.islnk():
                    raise ArtifactPolicyError(f"link member rejected: {raw_name!r}")
                if not member.isreg():
                    raise ArtifactPolicyError(f"non-regular member rejected: {raw_name!r}")
                rel_path = _normalize_member_path(raw_name, allow_root=False)
                if rel_path is None:
                    raise ArtifactPolicyError(f"unexpected root member: {raw_name!r}")
                effective_rel_path = rel_path
                if target_rel_path is not None and rel_path in (target_rel_path, Path(target_rel_path).name):
                    # docker cp strips parent dirs when copying a single nested file.
                    effective_rel_path = target_rel_path
                if effective_rel_path in seen:
                    raise ArtifactPolicyError(f"duplicate tar member rejected: {effective_rel_path}")
                if effective_rel_path not in allowed:
                    raise ArtifactPolicyError(f"unapproved artifact rejected: {effective_rel_path}")
                if member.size < 0 or member.size > max_single_bytes:
                    raise ArtifactPolicyError(f"artifact exceeds single-file limit: {effective_rel_path}")
                extracted = tf.extractfile(member)
                if extracted is None:
                    raise ArtifactPolicyError(f"unable to read tar member: {effective_rel_path}")
                data = extracted.read(max_single_bytes + 1)
                if len(data) > max_single_bytes:
                    raise ArtifactPolicyError(f"actual payload exceeds limit: {effective_rel_path}")
                total_bytes += len(data)
                if prior_total_bytes + total_bytes > max_total_bytes:
                    combined = prior_total_bytes + total_bytes
                    raise ArtifactPolicyError(f"total artifacts exceed limit ({combined} bytes)")
                _validate_content(data, effective_rel_path, require_utf8_text=require_utf8_text)
                manifest[effective_rel_path] = _write_sanitized_file(staging_root, effective_rel_path, data)
                seen.add(effective_rel_path)
    except tarfile.TarError as exc:
        raise ArtifactPolicyError(f"malformed tar archive: {exc}") from exc

    if target_rel_path is not None:
        if target_rel_path not in seen:
            raise ArtifactPolicyError(f"missing target artifact: {target_rel_path}")
    else:
        missing = sorted(allowed - seen)
        if missing:
            raise ArtifactPolicyError(f"missing required artifacts: {missing}")
    return manifest


def extract_directory(
    src_dir: Path,
    allowed_artifacts: tuple[str, ...],
    staging_dir: Path,
    *,
    require_utf8_text: bool = True,
    max_single_bytes: int = MAX_SINGLE_FILE_BYTES,
    max_total_bytes: int = MAX_TOTAL_BYTES,
) -> dict[str, str]:
    if src_dir.is_symlink() or not src_dir.is_dir():
        raise ArtifactPolicyError(f"source must be a real directory: {src_dir}")
    allowed = _validate_allowed_set(allowed_artifacts)
    staging_root = _prepare_staging_dir(staging_dir)
    manifest: dict[str, str] = {}
    total_bytes = 0
    seen: set[str] = set()
    nofollow = _o_nofollow()
    for current_root, dir_names, file_names in os.walk(src_dir, followlinks=False):
        root_path = Path(current_root)
        for dname in dir_names:
            dstat = os.lstat(root_path / dname)
            if stat.S_ISLNK(dstat.st_mode):
                raise ArtifactPolicyError(f"symlink directory rejected: {dname!r}")
            if dname.startswith(".") or dname in FORBIDDEN_DIR_PARTS:
                raise ArtifactPolicyError(f"forbidden directory rejected: {dname!r}")
        for fname in file_names:
            fpath = root_path / fname
            rel_raw = fpath.relative_to(src_dir).as_posix()
            fstat = os.lstat(fpath)
            if stat.S_ISLNK(fstat.st_mode):
                raise ArtifactPolicyError(f"symlink file rejected: {rel_raw!r}")
            if not stat.S_ISREG(fstat.st_mode):
                raise ArtifactPolicyError(f"non-regular file rejected: {rel_raw!r}")
            rel_path = _normalize_member_path(rel_raw, allow_root=False)
            if rel_path is None:
                raise ArtifactPolicyError(f"invalid file path: {rel_raw!r}")
            if rel_path not in allowed:
                raise ArtifactPolicyError(f"unapproved artifact rejected: {rel_path}")
            if fstat.st_size > max_single_bytes:
                raise ArtifactPolicyError(f"artifact exceeds single-file limit: {rel_path}")
            fd = os.open(str(fpath), os.O_RDONLY | nofollow)
            with os.fdopen(fd, "rb") as handle:
                data = handle.read(max_single_bytes + 1)
            if len(data) > max_single_bytes:
                raise ArtifactPolicyError(f"actual payload exceeds limit: {rel_path}")
            total_bytes += len(data)
            if total_bytes > max_total_bytes:
                raise ArtifactPolicyError(f"total artifacts exceed limit ({total_bytes} bytes)")
            _validate_content(data, rel_path, require_utf8_text=require_utf8_text)
            manifest[rel_path] = _write_sanitized_file(staging_root, rel_path, data)
            seen.add(rel_path)
    missing = sorted(allowed - seen)
    if missing:
        raise ArtifactPolicyError(f"missing required artifacts: {missing}")
    return manifest
