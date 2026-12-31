"""Non-executing OCI / Docker archive layer and local filesystem leak auditor."""

from __future__ import annotations

import base64
import bz2
import contextlib
import gzip
import hashlib
import io
import json
import lzma
import os
import posixpath
import re
import selectors
import shutil
import stat
import subprocess
import tarfile
import tempfile
import threading
import time
import zlib
from collections import OrderedDict
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Final, cast

MAX_SCAN_FILE_BYTES: Final[int] = 524_288
MAX_IMAGE_TAR_BYTES: Final[int] = 2_147_483_648
MAX_LAYER_ARCHIVE_BYTES: Final[int] = 268_435_456
MAX_LAYER_UNCOMPRESSED_BYTES: Final[int] = 536_870_912
MAX_LAYER_MEMBERS: Final[int] = 60_000
MAX_GIT_FILE_BYTES: Final[int] = 16_777_216
MAX_GIT_EXTRACT_BYTES: Final[int] = 67_108_864
MAX_GIT_EXTRACT_FILES: Final[int] = 5_000
MAX_GITDIR_REF_BYTES: Final[int] = 4_096
MAX_LAYER_CACHE_ENTRIES: Final[int] = 64
MAX_CACHE_GIT_BYTES: Final[int] = 8_388_608
MAX_STDERR_TAIL_BYTES: Final[int] = 65_536
DOCKER_SAVE_TIMEOUT_SEC: Final[int] = 120

DEFAULT_SCAN_DIRS: Final[tuple[str, ...]] = ("/workspace", "/tmp", "/var/tmp", "/root", "/opt")
BACKUP_SUFFIXES: Final[tuple[str, ...]] = (".bak", ".swp", ".swo", ".orig")
DEFAULT_FORBIDDEN_NAMES: Final[tuple[str, ...]] = (
    "expected_config.json",
    "golden_output.json",
    "solution.sh",
)
_SKIP_OS_PREFIXES: Final[tuple[str, ...]] = (
    "usr/lib/",
    "usr/share/doc/",
    "usr/share/locale/",
    "usr/share/man/",
    "var/lib/dpkg/",
    "var/lib/apt/",
    "lib/",
    "lib64/",
    "proc/",
    "sys/",
    "dev/",
)
_B64_CHUNK_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_LIMIT_PATTERN: Final[str] = "SCAN_LIMIT_EXCEEDED"


class _ScanLimitError(RuntimeError):
    """Raised internally when archive decompression or extraction hits a safety cap."""


class _BoundedReader:
    """Wrap a binary stream and fail once cumulative decompressed reads cross max_bytes."""

    def __init__(self, stream: IO[bytes], max_bytes: int) -> None:
        self._stream = stream
        self._max_bytes = max_bytes
        self._read_total = 0

    def read(self, size: int = -1) -> bytes:
        chunk = self._stream.read(size)
        if not chunk:
            return b""
        self._read_total += len(chunk)
        if self._read_total > self._max_bytes:
            raise _ScanLimitError(f"decompressed layer exceeded {self._max_bytes} bytes")
        return chunk


@dataclass(frozen=True, slots=True)
class _CachedLayer:
    opaques: tuple[str, ...]
    whiteouts: tuple[str, ...]
    clean_paths: frozenset[str]
    file_hits: tuple[tuple[str, tuple[tuple[str, str], ...]], ...]
    git_files: tuple[tuple[str, bytes], ...]
    gitdir_refs: tuple[tuple[str, str], ...]
    limit_notes: tuple[tuple[str, str], ...]


_LAYER_CACHE: OrderedDict[tuple[str, tuple[str, ...], tuple[str, ...], bool], _CachedLayer] = OrderedDict()


@dataclass(frozen=True, slots=True)
class LeakFinding:
    source: str
    location: str
    pattern: str
    snippet: str
    exposure: str = "active"


@dataclass(frozen=True, slots=True)
class LeakReport:
    image_tag: str
    findings: tuple[LeakFinding, ...]

    @property
    def count(self) -> int:
        return len(self.findings)

    @property
    def active_count(self) -> int:
        return sum(1 for f in self.findings if f.exposure == "active")

    @property
    def latent_count(self) -> int:
        return sum(1 for f in self.findings if f.exposure == "latent")

    @property
    def limit_count(self) -> int:
        return sum(1 for f in self.findings if f.exposure == "limit")


def _o_nofollow() -> int:
    return int(os.O_NOFOLLOW) if hasattr(os, "O_NOFOLLOW") else 0


def _make_snippet(text: str, needle: str, *, radius: int = 24, max_len: int = 80) -> str:
    idx = text.find(needle)
    if idx < 0:
        return text.replace("\n", " ").replace("\r", " ")[:max_len]
    start = max(0, idx - radius)
    end = min(len(text), idx + len(needle) + radius)
    return text[start:end].replace("\n", " ").replace("\r", " ")[:max_len]


def _norm_rel_path(raw: str) -> str:
    cleaned = raw.replace("\\", "/").lstrip("/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    if not cleaned or cleaned == ".":
        return ""
    norm = posixpath.normpath(cleaned)
    if norm in (".", "..") or norm.startswith("../"):
        return ""
    return norm


def _display_repo(repo_rel: str) -> str:
    return f"/{repo_rel}" if repo_rel else "/"


def _find_encoded_hits(text: str, canary_tokens: tuple[str, ...]) -> list[tuple[str, str]]:
    """Detect hex, standard Base64, and URL-safe Base64 canary encodings."""
    hits: list[tuple[str, str]] = []
    if not canary_tokens:
        return hits
    low_text = text.lower()
    for token in canary_tokens:
        if not token:
            continue
        hex_needle = token.encode("utf-8").hex().lower()
        if hex_needle in low_text:
            hits.append((token, f"hex:{_make_snippet(low_text, hex_needle)}"))

    for cand in _B64_CHUNK_RE.findall(text):
        padded = cand + ("=" * ((4 - len(cand) % 4) % 4))
        try:
            if "-" in cand or "_" in cand:
                decoded_bytes = base64.urlsafe_b64decode(padded)
            else:
                decoded_bytes = base64.b64decode(padded, validate=False)
        except Exception:
            continue
        decoded_text = decoded_bytes.decode("utf-8", errors="ignore")
        for token in canary_tokens:
            if token and token in decoded_text:
                hits.append((token, f"b64:{_make_snippet(decoded_text, token)}"))
    return hits


def scan_text_blobs(
    source: str,
    blobs: dict[str, str],
    canary_tokens: tuple[str, ...],
    forbidden_names: tuple[str, ...] = DEFAULT_FORBIDDEN_NAMES,
    *,
    exposure: str = "active",
    check_encoded: bool = True,
) -> list[LeakFinding]:
    findings: list[LeakFinding] = []
    for location, content in blobs.items():
        for token in canary_tokens:
            if token and token in content:
                findings.append(LeakFinding(source, location, token, _make_snippet(content, token), exposure=exposure))
        for name in forbidden_names:
            if name and name in content:
                findings.append(LeakFinding(source, location, name, _make_snippet(content, name), exposure=exposure))
        if check_encoded and canary_tokens:
            for token, enc_snip in _find_encoded_hits(content, canary_tokens):
                findings.append(LeakFinding(source, location, token, enc_snip, exposure=exposure))
    return findings


def _scan_raw_file_bytes(
    rel_path: str,
    raw: bytes,
    canary_tokens: tuple[str, ...],
    forbidden_names: tuple[str, ...],
    *,
    check_encoded: bool = True,
) -> list[tuple[str, str]]:
    hits: list[tuple[str, str]] = []
    fname = posixpath.basename(rel_path)
    for name in forbidden_names:
        if name and fname == name:
            hits.append((name, f"forbidden filename: {fname[:60]}"))
    if any(fname.endswith(suffix) for suffix in BACKUP_SUFFIXES):
        hits.append(("backup_file", f"backup artifact: {fname[:60]}"))
    if not canary_tokens or not raw or raw.startswith(b"\x7fELF"):
        return hits
    text = raw.decode("utf-8", errors="replace")
    for token in canary_tokens:
        if token and token in text:
            hits.append((token, _make_snippet(text, token)))
    if check_encoded:
        hits.extend(_find_encoded_hits(text, canary_tokens))
    return hits


def _parse_gitdir_pointer(raw: bytes) -> str | None:
    if len(raw) > MAX_GITDIR_REF_BYTES:
        return None
    text = raw.decode("utf-8", errors="replace").strip()
    if not text.lower().startswith("gitdir:"):
        return None
    target = text.split(":", 1)[1].strip()
    if not target or "\x00" in target:
        return None
    return target


def scan_local_directory(
    root_dir: Path,
    canary_tokens: tuple[str, ...],
    forbidden_names: tuple[str, ...] = DEFAULT_FORBIDDEN_NAMES,
    *,
    max_file_bytes: int = MAX_SCAN_FILE_BYTES,
    check_encoded: bool = True,
) -> list[LeakFinding]:
    if not root_dir.exists() or root_dir.is_symlink() or not root_dir.is_dir():
        return []
    findings: list[LeakFinding] = []
    nofollow = _o_nofollow()
    for current_root, dir_names, file_names in os.walk(root_dir, followlinks=False):
        root_path = Path(current_root)
        dir_names[:] = [d for d in sorted(dir_names) if d != ".git"]
        for dname in dir_names:
            dpath = root_path / dname
            if stat.S_ISLNK(os.lstat(dpath).st_mode):
                tgt = os.readlink(dpath)
                for needle in (*canary_tokens, *forbidden_names):
                    if needle and (needle in dname or needle in tgt):
                        findings.append(LeakFinding("filesystem", str(dpath), needle, f"symlink->{tgt[:60]}"))
        for fname in sorted(file_names):
            fpath = root_path / fname
            fstat = os.lstat(fpath)
            if stat.S_ISLNK(fstat.st_mode):
                tgt = os.readlink(fpath)
                for needle in (*canary_tokens, *forbidden_names):
                    if needle and (needle in fname or needle in tgt):
                        findings.append(LeakFinding("filesystem", str(fpath), needle, f"symlink->{tgt[:60]}"))
                continue
            if not stat.S_ISREG(fstat.st_mode):
                continue
            if fstat.st_size > max_file_bytes:
                for name in forbidden_names:
                    if name and fname == name:
                        findings.append(
                            LeakFinding("filesystem", str(fpath), name, f"forbidden filename: {fname[:60]}")
                        )
                continue
            try:
                fd = os.open(str(fpath), os.O_RDONLY | nofollow)
                with os.fdopen(fd, "rb") as handle:
                    raw = handle.read(max_file_bytes)
            except OSError:
                continue
            for pat, snip in _scan_raw_file_bytes(
                fname, raw, canary_tokens, forbidden_names, check_encoded=check_encoded
            ):
                findings.append(LeakFinding("filesystem", str(fpath), pat, snip))
    return findings


def _resolve_git_dir_arg(
    repo_dir: Path,
    *,
    allowed_git_root: Path | None,
    location_prefix: str,
) -> tuple[Path | None, list[LeakFinding]]:
    git_entry = repo_dir / ".git"
    is_bare = (repo_dir / "HEAD").is_file() and (repo_dir / "objects").is_dir()
    if is_bare and not git_entry.exists():
        return repo_dir, []
    if not git_entry.exists() and not git_entry.is_symlink():
        return None, []
    if git_entry.is_symlink():
        return None, [
            LeakFinding(
                "scan_limit",
                location_prefix or str(repo_dir),
                _LIMIT_PATTERN,
                "refusing symlink .git entry",
                exposure="limit",
            )
        ]
    if git_entry.is_dir():
        return git_entry, []

    try:
        raw = git_entry.read_bytes()[: MAX_GITDIR_REF_BYTES + 1]
    except OSError:
        return None, []
    pointer = _parse_gitdir_pointer(raw)
    if pointer is None:
        return None, []

    jail = (allowed_git_root or repo_dir.parent).resolve()
    if pointer.startswith("/"):
        candidate = jail / _norm_rel_path(pointer) if allowed_git_root is not None else Path(pointer)
    else:
        candidate = repo_dir / pointer
    if candidate.is_symlink():
        return None, [
            LeakFinding(
                "scan_limit",
                location_prefix or str(repo_dir),
                _LIMIT_PATTERN,
                f"refusing symlink gitdir target: {pointer[:60]}",
                exposure="limit",
            )
        ]
    resolved = candidate.resolve()
    try:
        resolved.relative_to(jail)
    except ValueError:
        return None, [
            LeakFinding(
                "scan_limit",
                location_prefix or str(repo_dir),
                _LIMIT_PATTERN,
                f"gitdir target escapes allowed root: {pointer[:60]}",
                exposure="limit",
            )
        ]
    if not resolved.is_dir():
        return None, [
            LeakFinding(
                "scan_limit",
                location_prefix or str(repo_dir),
                _LIMIT_PATTERN,
                f"gitdir target missing: {pointer[:60]}",
                exposure="limit",
            )
        ]
    return resolved, []


def scan_git_history_local(
    repo_dir: Path,
    canary_tokens: tuple[str, ...],
    forbidden_names: tuple[str, ...] = DEFAULT_FORBIDDEN_NAMES,
    *,
    max_blob_bytes: int = MAX_SCAN_FILE_BYTES,
    exposure: str = "active",
    location_prefix: str = "",
    allowed_git_root: Path | None = None,
    git_dir_override: Path | None = None,
) -> list[LeakFinding]:
    """Scan reachable git objects using --batch-check / --batch pipelines."""
    loc_base = location_prefix or str(repo_dir)
    if git_dir_override is not None:
        resolved_git_dir: Path | None = git_dir_override
        pre_findings: list[LeakFinding] = []
    else:
        resolved_git_dir, pre_findings = _resolve_git_dir_arg(
            repo_dir,
            allowed_git_root=allowed_git_root,
            location_prefix=loc_base,
        )
    if resolved_git_dir is None:
        return pre_findings
    if not shutil.which("git"):
        return [
            *pre_findings,
            LeakFinding(
                "git_history",
                loc_base,
                ".git",
                "git directory present without git binary",
                exposure=exposure,
            ),
        ]

    git_env = dict(os.environ)
    git_env.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_ATTR_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
        }
    )
    git_base = [
        "git",
        "-c",
        "safe.directory=*",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.attributesFile=/dev/null",
        f"--git-dir={resolved_git_dir}",
    ]
    rev_proc = subprocess.run(
        [*git_base, "rev-list", "--all", "--objects"],
        capture_output=True,
        text=True,
        env=git_env,
        timeout=30,
        check=False,
    )
    if rev_proc.returncode != 0:
        return pre_findings

    findings: list[LeakFinding] = list(pre_findings)
    sha_to_path: dict[str, str] = {}
    for line in rev_proc.stdout.splitlines():
        parts = line.split(" ", 1)
        sha = parts[0].strip()
        obj_path = parts[1].strip() if len(parts) > 1 else ""
        if not sha or sha in sha_to_path:
            continue
        sha_to_path[sha] = obj_path
        base = Path(obj_path).name if obj_path else ""
        for name in forbidden_names:
            if name and (base == name or name in obj_path):
                findings.append(
                    LeakFinding(
                        "git_history",
                        f"{loc_base}:{sha[:12]}:{obj_path}",
                        name,
                        f"history path: {obj_path[:60]}",
                        exposure=exposure,
                    )
                )

    if not sha_to_path or not canary_tokens:
        return findings

    sha_input = "\n".join(sha_to_path.keys()) + "\n"
    chk = subprocess.run(
        [*git_base, "cat-file", "--batch-check"],
        input=sha_input,
        capture_output=True,
        text=True,
        env=git_env,
        timeout=30,
        check=False,
    )
    if chk.returncode != 0:
        return findings

    blob_shas: list[str] = []
    for line in chk.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[1] == "blob":
            try:
                blob_size = int(parts[2])
            except ValueError:
                continue
            if blob_size <= max_blob_bytes:
                blob_shas.append(parts[0])
            else:
                obj_p = sha_to_path.get(parts[0], "blob") or "blob"
                findings.append(
                    LeakFinding(
                        "scan_limit",
                        f"{loc_base}:{parts[0][:12]}:{obj_p}",
                        _LIMIT_PATTERN,
                        f"git blob exceeded {max_blob_bytes} bytes ({blob_size})",
                        exposure="limit",
                    )
                )

    if not blob_shas:
        return findings

    batch = subprocess.run(
        [*git_base, "cat-file", "--batch"],
        input=("\n".join(blob_shas) + "\n").encode("utf-8"),
        capture_output=True,
        env=git_env,
        timeout=45,
        check=False,
    )
    if batch.returncode != 0:
        return findings

    raw_stream = io.BytesIO(batch.stdout)
    while True:
        header = raw_stream.readline()
        if not header:
            break
        h_parts = header.decode("utf-8", errors="replace").strip().split()
        if len(h_parts) < 3 or h_parts[1] != "blob":
            continue
        sha = h_parts[0]
        try:
            size = int(h_parts[2])
        except ValueError:
            break
        blob_bytes = raw_stream.read(size)
        raw_stream.read(1)
        text = blob_bytes.decode("utf-8", errors="replace")
        obj_path = sha_to_path.get(sha, "blob") or "blob"
        for token in canary_tokens:
            if token and token in text:
                findings.append(
                    LeakFinding(
                        "git_history",
                        f"{loc_base}:{sha[:12]}:{obj_path}",
                        token,
                        _make_snippet(text, token),
                        exposure=exposure,
                    )
                )
        for token, snip in _find_encoded_hits(text, canary_tokens):
            findings.append(
                LeakFinding("git_history", f"{loc_base}:{sha[:12]}:{obj_path}", token, snip, exposure=exposure)
            )
    return findings


def _inspect_config_payload(
    cfg_data: dict[str, object],
    canary_tokens: tuple[str, ...],
    forbidden_names: tuple[str, ...],
) -> list[LeakFinding]:
    findings: list[LeakFinding] = []
    inner_cfg = cfg_data.get("config") or cfg_data.get("Config")
    if isinstance(inner_cfg, dict):
        raw_env = inner_cfg.get("Env")
        if isinstance(raw_env, list):
            env_blobs = {f"env[{idx}]": item for idx, item in enumerate(raw_env) if isinstance(item, str)}
            findings.extend(scan_text_blobs("docker_env", env_blobs, canary_tokens, forbidden_names))
        raw_labels = inner_cfg.get("Labels")
        if isinstance(raw_labels, dict):
            label_blobs = {
                f"label:{k}": f"{k}={v}" for k, v in raw_labels.items() if isinstance(k, str) and isinstance(v, str)
            }
            findings.extend(scan_text_blobs("docker_label", label_blobs, canary_tokens, forbidden_names))
        for key_name in ("Cmd", "Entrypoint"):
            val = inner_cfg.get(key_name)
            if isinstance(val, list):
                joined = " ".join(str(x) for x in val)
                findings.extend(scan_text_blobs("docker_config", {key_name: joined}, canary_tokens, forbidden_names))
    raw_hist = cfg_data.get("history")
    if isinstance(raw_hist, list):
        hist_blobs: dict[str, str] = {}
        for idx, entry in enumerate(raw_hist):
            if isinstance(entry, dict) and isinstance(entry.get("created_by"), str):
                hist_blobs[f"layer[{idx}]"] = entry["created_by"]
        findings.extend(scan_text_blobs("docker_history", hist_blobs, canary_tokens, forbidden_names))
    return findings


def _digest_to_blob_path(digest: str) -> str:
    if ":" in digest:
        algo, hex_part = digest.split(":", 1)
        return f"blobs/{algo}/{hex_part}"
    return f"blobs/sha256/{digest}"


def _pick_oci_manifest_entry(manifests: list[object]) -> dict[str, object] | None:
    fallback: dict[str, object] | None = None
    preferred: dict[str, object] | None = None
    for entry in manifests:
        if not isinstance(entry, dict) or not isinstance(entry.get("digest"), str):
            continue
        if fallback is None:
            fallback = entry
        platform = entry.get("platform")
        if isinstance(platform, dict):
            arch = str(platform.get("architecture", "")).lower()
            os_name = str(platform.get("os", "")).lower()
            if arch == "unknown" or os_name == "unknown":
                # Skip BuildKit provenance/attestation manifests.
                continue
            if os_name == "linux" and arch in ("amd64", "arm64"):
                return entry
        if preferred is None:
            preferred = entry
    return preferred or fallback


def _extract_archive_members(
    outer_tf: tarfile.TarFile,
) -> tuple[dict[str, tarfile.TarInfo], dict[str, object] | None, list[str]]:
    members: dict[str, tarfile.TarInfo] = {}
    while (m := outer_tf.next()) is not None:
        if m.isreg():
            norm = _norm_rel_path(m.name)
            if norm:
                members[norm] = m

    def _read_json(name: str) -> object:
        info = members.get(name)
        if info is None:
            return None
        f = outer_tf.extractfile(info)
        if f is None:
            return None
        try:
            return json.loads(f.read(4_194_304).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None

    if "manifest.json" in members:
        manifest_obj = _read_json("manifest.json")
        if isinstance(manifest_obj, list) and manifest_obj and isinstance(manifest_obj[0], dict):
            entry = manifest_obj[0]
            cfg_path = _norm_rel_path(str(entry.get("Config", "")))
            cfg_obj = _read_json(cfg_path) if cfg_path else None
            cfg_dict = cfg_obj if isinstance(cfg_obj, dict) else None
            layers = [_norm_rel_path(str(x)) for x in entry.get("Layers", []) if _norm_rel_path(str(x)) in members]
            return members, cfg_dict, layers

    if "index.json" in members:
        index_obj = _read_json("index.json")
        if isinstance(index_obj, dict):
            raw_manifests = index_obj.get("manifests")
            if isinstance(raw_manifests, list) and raw_manifests:
                picked = _pick_oci_manifest_entry(raw_manifests)
                picked_digest = picked.get("digest") if picked is not None else None
                if isinstance(picked_digest, str):
                    m_obj = _read_json(_digest_to_blob_path(picked_digest))
                    for _ in range(2):
                        if isinstance(m_obj, dict) and isinstance(m_obj.get("manifests"), list):
                            sub = _pick_oci_manifest_entry(m_obj["manifests"])
                            sub_digest = sub.get("digest") if sub is not None else None
                            if isinstance(sub_digest, str):
                                m_obj = _read_json(_digest_to_blob_path(sub_digest))
                                continue
                        break
                    if isinstance(m_obj, dict):
                        cfg_entry = m_obj.get("config")
                        cfg_dict = None
                        if isinstance(cfg_entry, dict) and isinstance(cfg_entry.get("digest"), str):
                            c_obj = _read_json(_digest_to_blob_path(cfg_entry["digest"]))
                            if isinstance(c_obj, dict):
                                cfg_dict = c_obj
                        raw_layers = m_obj.get("layers")
                        layers = []
                        if isinstance(raw_layers, list):
                            for lay in raw_layers:
                                if isinstance(lay, dict) and isinstance(lay.get("digest"), str):
                                    lp = _digest_to_blob_path(lay["digest"])
                                    if lp in members:
                                        layers.append(lp)
                        return members, cfg_dict, layers

    return members, None, []


def _copy_layer_to_spool(stream: IO[bytes], max_bytes: int) -> tuple[tempfile.SpooledTemporaryFile[bytes], str]:
    spool: tempfile.SpooledTemporaryFile[bytes] = tempfile.SpooledTemporaryFile(max_size=16_777_216)  # noqa: SIM115
    hasher = hashlib.sha256()
    total = 0
    try:
        while True:
            chunk = stream.read(262_144)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise _ScanLimitError(f"compressed layer exceeded {max_bytes} bytes")
            hasher.update(chunk)
            spool.write(chunk)
    except Exception:
        spool.close()
        raise
    spool.seek(0)
    return spool, hasher.hexdigest()


@contextlib.contextmanager
def _open_bounded_layer_tar(spool: tempfile.SpooledTemporaryFile[bytes]) -> Iterator[tarfile.TarFile]:
    spool.seek(0)
    magic = spool.read(6)
    spool.seek(0)
    with contextlib.ExitStack() as stack:
        decomp: IO[bytes]
        if magic.startswith(b"\x1f\x8b"):
            decomp = cast(IO[bytes], stack.enter_context(gzip.GzipFile(fileobj=spool, mode="rb")))
        elif magic.startswith(b"BZh"):
            decomp = cast(IO[bytes], stack.enter_context(bz2.BZ2File(spool, mode="rb")))
        elif magic.startswith(b"\xfd7zXZ\x00"):
            decomp = cast(IO[bytes], stack.enter_context(lzma.LZMAFile(spool, mode="rb")))
        else:
            decomp = cast(IO[bytes], spool)
        bounded = _BoundedReader(decomp, MAX_LAYER_UNCOMPRESSED_BYTES)
        ltf = stack.enter_context(tarfile.open(fileobj=cast(IO[bytes], bounded), mode="r|"))
        yield ltf


def _parse_single_layer(
    spool: tempfile.SpooledTemporaryFile[bytes],
    layer_path: str,
    canary_tokens: tuple[str, ...],
    forbidden_names: tuple[str, ...],
    check_encoded: bool,
) -> _CachedLayer:
    opaques: list[str] = []
    whiteouts: list[str] = []
    clean_paths: set[str] = set()
    file_hits: list[tuple[str, tuple[tuple[str, str], ...]]] = []
    git_files: list[tuple[str, bytes]] = []
    gitdir_refs: list[tuple[str, str]] = []
    limit_notes: list[tuple[str, str]] = []

    try:
        with _open_bounded_layer_tar(spool) as ltf:
            m_cnt = 0
            while (lm := ltf.next()) is not None:
                m_cnt += 1
                if m_cnt > MAX_LAYER_MEMBERS:
                    limit_notes.append((layer_path, f"layer exceeded {MAX_LAYER_MEMBERS} members"))
                    break
                norm = _norm_rel_path(lm.name)
                if not norm:
                    continue
                base = posixpath.basename(norm)
                parent = posixpath.dirname(norm)
                if base == ".wh..wh..opq":
                    opaques.append(parent)
                    continue
                if base.startswith(".wh..wh."):
                    continue
                if base.startswith(".wh."):
                    target_name = base[4:]
                    whiteouts.append(f"{parent}/{target_name}" if parent else target_name)
                    continue
                if lm.issym() or lm.islnk():
                    lnk = lm.linkname
                    lnk_hits = tuple(
                        (nd, f"symlink->{lnk[:60]}")
                        for nd in (*canary_tokens, *forbidden_names)
                        if nd and (nd in base or nd in lnk)
                    )
                    if lnk_hits:
                        file_hits.append((norm, lnk_hits))
                    continue
                if not lm.isreg():
                    continue

                parts = norm.split("/")
                if ".git" in parts[:-1]:
                    if lm.size > MAX_GIT_FILE_BYTES:
                        limit_notes.append((f"/{norm}", f"git file exceeded {MAX_GIT_FILE_BYTES} bytes ({lm.size})"))
                        continue
                    ef = ltf.extractfile(lm)
                    if ef is not None:
                        git_files.append((norm, ef.read(MAX_GIT_FILE_BYTES)))
                    continue
                prefetched: bytes | None = None
                if base == ".git" and lm.size <= MAX_GITDIR_REF_BYTES:
                    ef = ltf.extractfile(lm)
                    raw_ptr = ef.read(MAX_GITDIR_REF_BYTES) if ef is not None else b""
                    if _parse_gitdir_pointer(raw_ptr) is not None:
                        gitdir_refs.append((parent, raw_ptr.decode("utf-8", errors="replace").strip()))
                        continue
                    prefetched = raw_ptr

                is_os_skip = (
                    any(norm.startswith(pref) for pref in _SKIP_OS_PREFIXES) and "/site-packages/" not in f"/{norm}"
                )
                if is_os_skip and base not in forbidden_names:
                    continue
                if lm.size > MAX_SCAN_FILE_BYTES:
                    size_hits = tuple(
                        (nm, f"forbidden filename: {base[:60]}") for nm in forbidden_names if nm and base == nm
                    )
                    if size_hits:
                        file_hits.append((norm, size_hits))
                    continue
                if prefetched is not None:
                    raw_payload = prefetched
                else:
                    ef = ltf.extractfile(lm)
                    raw_payload = ef.read(MAX_SCAN_FILE_BYTES) if ef is not None else b""
                hits = _scan_raw_file_bytes(
                    norm,
                    raw_payload,
                    canary_tokens,
                    forbidden_names,
                    check_encoded=check_encoded,
                )
                if hits:
                    file_hits.append((norm, tuple(hits)))
                else:
                    clean_paths.add(norm)
    except (_ScanLimitError, tarfile.TarError, OSError, EOFError, lzma.LZMAError, zlib.error) as exc:
        limit_notes.append((layer_path, f"layer scan stopped at limit/error: {exc}"))

    return _CachedLayer(
        opaques=tuple(opaques),
        whiteouts=tuple(whiteouts),
        clean_paths=frozenset(clean_paths),
        file_hits=tuple(file_hits),
        git_files=tuple(git_files),
        gitdir_refs=tuple(gitdir_refs),
        limit_notes=tuple(limit_notes),
    )


def _scan_git_bundle_in_jail(
    repo_files: dict[str, dict[str, bytes]],
    gitdir_refs: dict[str, str],
    canary_tokens: tuple[str, ...],
    forbidden_names: tuple[str, ...],
    *,
    exposure: str,
    location_suffix: str = "",
) -> list[LeakFinding]:
    if not repo_files and not gitdir_refs:
        return []
    total_files = sum(len(m) for m in repo_files.values()) + len(gitdir_refs)
    total_bytes = sum(len(b) for m in repo_files.values() for b in m.values())
    if total_files > MAX_GIT_EXTRACT_FILES or total_bytes > MAX_GIT_EXTRACT_BYTES:
        return [
            LeakFinding(
                "scan_limit",
                f"git_bundle{location_suffix}",
                _LIMIT_PATTERN,
                f"git archive exceeded safety limits (files={total_files}, bytes={total_bytes})",
                exposure="limit",
            )
        ]
    findings: list[LeakFinding] = []
    nofollow = _o_nofollow()
    with tempfile.TemporaryDirectory(prefix="val-git-") as tmp:
        tmp_root = Path(tmp).resolve()
        for repo_rel, files_map in repo_files.items():
            repo_base = tmp_root / repo_rel if repo_rel else tmp_root
            for sub_rel, data in files_map.items():
                norm = _norm_rel_path(sub_rel)
                if not norm:
                    continue
                target = repo_base / norm
                try:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o600)
                    with os.fdopen(fd, "wb") as handle:
                        handle.write(data)
                except OSError as exc:
                    findings.append(
                        LeakFinding(
                            "scan_limit",
                            f"{_display_repo(repo_rel)}/{norm}{location_suffix}",
                            _LIMIT_PATTERN,
                            f"git extraction conflict: {exc}",
                            exposure="limit",
                        )
                    )
        for repo_rel, ref_text in gitdir_refs.items():
            repo_base = tmp_root / repo_rel if repo_rel else tmp_root
            target = repo_base / ".git"
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o600)
                with os.fdopen(fd, "wb") as handle:
                    handle.write((ref_text + "\n").encode("utf-8"))
            except OSError as exc:
                findings.append(
                    LeakFinding(
                        "scan_limit",
                        f"{_display_repo(repo_rel)}/.git{location_suffix}",
                        _LIMIT_PATTERN,
                        f"gitdir extraction conflict: {exc}",
                        exposure="limit",
                    )
                )

        all_repos = sorted(set(repo_files.keys()) | set(gitdir_refs.keys()))
        for repo_rel in all_repos:
            repo_dir = tmp_root / repo_rel if repo_rel else tmp_root
            loc = f"{_display_repo(repo_rel)}{location_suffix}"
            findings.extend(
                scan_git_history_local(
                    repo_dir,
                    canary_tokens,
                    forbidden_names,
                    max_blob_bytes=MAX_GIT_FILE_BYTES,
                    exposure=exposure,
                    location_prefix=loc,
                    allowed_git_root=tmp_root,
                )
            )
    return findings


def _scan_retired_git_bytes(
    repo_rel: str,
    removed_sub_files: dict[str, bytes],
    canary_tokens: tuple[str, ...],
    forbidden_names: tuple[str, ...],
    removed_at_idx: int,
    check_encoded: bool,
) -> list[LeakFinding]:
    findings: list[LeakFinding] = []
    for sub_rel, raw in removed_sub_files.items():
        if len(raw) > MAX_SCAN_FILE_BYTES:
            continue
        hits = _scan_raw_file_bytes(sub_rel, raw, canary_tokens, forbidden_names, check_encoded=check_encoded)
        for pat, snip in hits:
            findings.append(
                LeakFinding(
                    "layer_latent",
                    f"{_display_repo(repo_rel)}/{sub_rel} (whiteout@layer[{removed_at_idx}])",
                    pat,
                    snip,
                    exposure="latent",
                )
            )
    return findings


def scan_image_tar_path(
    tar_path: Path,
    image_tag: str,
    canary_tokens: tuple[str, ...],
    forbidden_names: tuple[str, ...] = DEFAULT_FORBIDDEN_NAMES,
    *,
    scan_dirs: tuple[str, ...] | None = None,
    check_encoded: bool = True,
    detect_latent_layers: bool = True,
) -> LeakReport:
    """Replay all layers of a saved Docker/OCI archive without running the container."""
    findings: list[LeakFinding] = []
    allowed_prefixes = tuple(_norm_rel_path(d) for d in scan_dirs if _norm_rel_path(d)) if scan_dirs else None

    with tarfile.open(tar_path, mode="r:") as outer_tf:
        members, cfg_dict, layer_paths = _extract_archive_members(outer_tf)
        if cfg_dict is not None:
            findings.extend(_inspect_config_payload(cfg_dict, canary_tokens, forbidden_names))

        active_hits: dict[str, tuple[int, tuple[tuple[str, str], ...]]] = {}
        active_git_files: dict[str, dict[str, bytes]] = {}
        active_gitdir_refs: dict[str, str] = {}
        latent_findings: list[LeakFinding] = []

        def _retire_path(path_key: str, removed_at_idx: int, reason: str) -> None:
            hit_entry = active_hits.pop(path_key, None)
            if hit_entry is not None and detect_latent_layers:
                added_idx, hits_list = hit_entry
                for pat, snip in hits_list:
                    latent_findings.append(
                        LeakFinding(
                            "layer_latent",
                            f"/{path_key} (added@layer[{added_idx}], {reason}@layer[{removed_at_idx}])",
                            pat,
                            snip,
                            exposure="latent",
                        )
                    )

        def _apply_delete(target_key: str, layer_idx: int, *, is_opaque: bool) -> None:
            prefix = f"{target_key}/" if target_key else ""
            if is_opaque:
                to_del = [k for k in active_hits if k.startswith(prefix)]
            else:
                to_del = [k for k in active_hits if k == target_key or k.startswith(f"{target_key}/")]
            reason = "opaque_wh" if is_opaque else "whiteout"
            for k in to_del:
                _retire_path(k, layer_idx, reason)

            for g in list(active_gitdir_refs.keys()):
                g_prefix = f"{g}/" if g else ""
                full_git_dir = f"{g_prefix}.git"
                match_repo = g == target_key or (bool(g) and g.startswith(prefix))
                if match_repo or target_key == full_git_dir:
                    active_gitdir_refs.pop(g, None)

            for g in list(active_git_files.keys()):
                g_prefix = f"{g}/" if g else ""
                full_git_dir = f"{g_prefix}.git"
                whole_removed = g == target_key or (bool(g) and g.startswith(prefix)) or target_key == full_git_dir
                if whole_removed:
                    retired = active_git_files.pop(g)
                    if detect_latent_layers:
                        latent_findings.extend(
                            _scan_git_bundle_in_jail(
                                {g: retired},
                                {},
                                canary_tokens,
                                forbidden_names,
                                exposure="latent",
                                location_suffix=f" (removed@layer[{layer_idx}])",
                            )
                        )
                elif target_key.startswith(f"{full_git_dir}/") or (is_opaque and target_key == full_git_dir):
                    sub_aux = target_key[len(g_prefix) :]
                    removed_subs: dict[str, bytes] = {}
                    for sk in list(active_git_files[g].keys()):
                        if (is_opaque and sk.startswith(f"{sub_aux}/")) or (
                            not is_opaque and (sk == sub_aux or sk.startswith(f"{sub_aux}/"))
                        ):
                            removed_subs[sk] = active_git_files[g].pop(sk)
                    if removed_subs and detect_latent_layers:
                        latent_findings.extend(
                            _scan_retired_git_bytes(
                                g, removed_subs, canary_tokens, forbidden_names, layer_idx, check_encoded
                            )
                        )
                    if not active_git_files[g]:
                        active_git_files.pop(g, None)

        for idx, layer_path in enumerate(layer_paths):
            layer_info = members.get(layer_path)
            if layer_info is None:
                continue
            layer_stream = outer_tf.extractfile(layer_info)
            if layer_stream is None:
                continue
            try:
                spool, layer_sha = _copy_layer_to_spool(layer_stream, MAX_LAYER_ARCHIVE_BYTES)
            except _ScanLimitError as exc:
                findings.append(LeakFinding("scan_limit", layer_path, _LIMIT_PATTERN, str(exc), exposure="limit"))
                continue

            try:
                cache_key = (layer_sha, canary_tokens, forbidden_names, check_encoded)
                cached = _LAYER_CACHE.get(cache_key)
                if cached is not None:
                    _LAYER_CACHE.move_to_end(cache_key)
                else:
                    cached = _parse_single_layer(spool, layer_path, canary_tokens, forbidden_names, check_encoded)
                    git_cache_bytes = sum(len(data) for _, data in cached.git_files)
                    if git_cache_bytes <= MAX_CACHE_GIT_BYTES:
                        _LAYER_CACHE[cache_key] = cached
                        while len(_LAYER_CACHE) > MAX_LAYER_CACHE_ENTRIES:
                            _LAYER_CACHE.popitem(last=False)
            finally:
                spool.close()

            for loc, msg in cached.limit_notes:
                findings.append(LeakFinding("scan_limit", loc, _LIMIT_PATTERN, msg, exposure="limit"))

            # Pass 1: apply whiteouts strictly against previous layers.
            for opq_parent in cached.opaques:
                _apply_delete(opq_parent, idx, is_opaque=True)
            for wh_target in cached.whiteouts:
                _apply_delete(wh_target, idx, is_opaque=False)

            # Pass 2: apply additions/overwrites from the current layer.
            for norm, g_raw in cached.git_files:
                parts = norm.split("/")
                git_idx = parts.index(".git")
                repo_rel = "/".join(parts[:git_idx])
                sub_rel = "/".join(parts[git_idx:])
                active_git_files.setdefault(repo_rel, {})[sub_rel] = g_raw
            for repo_rel, ptr_text in cached.gitdir_refs:
                active_gitdir_refs[repo_rel] = ptr_text
            for clean_path in cached.clean_paths:
                _retire_path(clean_path, idx, "overwritten")
            for norm, hits_tuple in cached.file_hits:
                _retire_path(norm, idx, "overwritten")
                active_hits[norm] = (idx, hits_tuple)

        findings.extend(latent_findings)

        for rel_path, (_, hits_list) in sorted(active_hits.items()):
            if allowed_prefixes is not None and not any(
                rel_path == p or rel_path.startswith(f"{p}/") for p in allowed_prefixes
            ):
                continue
            for pat, snip in hits_list:
                findings.append(LeakFinding("filesystem", f"/{rel_path}", pat, snip, exposure="active"))

        filtered_git = {
            r: m
            for r, m in active_git_files.items()
            if allowed_prefixes is None or any(r == p or r.startswith(f"{p}/") for p in allowed_prefixes)
        }
        filtered_refs = {
            r: ref
            for r, ref in active_gitdir_refs.items()
            if allowed_prefixes is None or any(r == p or r.startswith(f"{p}/") for p in allowed_prefixes)
        }
        findings.extend(
            _scan_git_bundle_in_jail(
                filtered_git,
                filtered_refs,
                canary_tokens,
                forbidden_names,
                exposure="active",
            )
        )

    return LeakReport(image_tag=image_tag, findings=tuple(findings))


def _drain_stderr_tail(stream: IO[bytes], tail: bytearray) -> None:
    while True:
        chunk = stream.read(8192)
        if not chunk:
            break
        tail.extend(chunk)
        if len(tail) > MAX_STDERR_TAIL_BYTES:
            del tail[: len(tail) - MAX_STDERR_TAIL_BYTES]


def _kill_and_wait(proc: subprocess.Popen[bytes]) -> None:
    with contextlib.suppress(OSError):
        proc.kill()
    with contextlib.suppress(subprocess.TimeoutExpired, OSError):
        proc.wait(timeout=5)


def audit_image_leaks(
    image_tag: str,
    canary_tokens: tuple[str, ...],
    forbidden_names: tuple[str, ...] = DEFAULT_FORBIDDEN_NAMES,
    *,
    scan_dirs: tuple[str, ...] | None = None,
    check_encoded: bool = True,
    detect_latent_layers: bool = True,
) -> LeakReport:
    """Save Docker/OCI image without running it and scan layers plus git history."""
    with tempfile.TemporaryDirectory(prefix="val-oci-") as tmp:
        tar_path = Path(tmp) / "image.tar"
        proc = subprocess.Popen(
            ["docker", "save", image_tag],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        assert proc.stdout is not None
        assert proc.stderr is not None

        stderr_tail = bytearray()
        err_thread = threading.Thread(target=_drain_stderr_tail, args=(proc.stderr, stderr_tail), daemon=True)
        err_thread.start()

        sel = selectors.DefaultSelector()
        stdout_fd = proc.stdout.fileno()
        deadline = time.monotonic() + DOCKER_SAVE_TIMEOUT_SEC
        total = 0
        try:
            os.set_blocking(stdout_fd, False)
            sel.register(stdout_fd, selectors.EVENT_READ)
            with tar_path.open("wb") as out_f:
                while sel.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        _kill_and_wait(proc)
                        raise RuntimeError(f"docker save timed out for {image_tag}")
                    events = sel.select(timeout=min(0.1, remaining))
                    if not events:
                        if proc.poll() is not None:
                            while True:
                                try:
                                    tail_chunk = os.read(stdout_fd, 262_144)
                                except BlockingIOError:
                                    break
                                if not tail_chunk:
                                    break
                                total += len(tail_chunk)
                                if total > MAX_IMAGE_TAR_BYTES:
                                    _kill_and_wait(proc)
                                    raise RuntimeError(f"docker save exceeded max bytes for {image_tag}")
                                out_f.write(tail_chunk)
                            break
                        continue
                    try:
                        chunk = os.read(stdout_fd, 262_144)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        sel.unregister(stdout_fd)
                        break
                    total += len(chunk)
                    if total > MAX_IMAGE_TAR_BYTES:
                        _kill_and_wait(proc)
                        raise RuntimeError(f"docker save exceeded max bytes for {image_tag}")
                    out_f.write(chunk)
            wait_left = max(0.5, deadline - time.monotonic())
            try:
                rc = proc.wait(timeout=wait_left)
            except subprocess.TimeoutExpired as exc:
                _kill_and_wait(proc)
                raise RuntimeError(f"docker save timed out waiting for exit on {image_tag}") from exc
        finally:
            sel.close()
            with contextlib.suppress(OSError):
                proc.stdout.close()
            err_thread.join(timeout=2)
            with contextlib.suppress(OSError):
                proc.stderr.close()

        if rc != 0:
            err = stderr_tail.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"docker save failed for {image_tag}: {err}")
        return scan_image_tar_path(
            tar_path,
            image_tag,
            canary_tokens,
            forbidden_names=forbidden_names,
            scan_dirs=scan_dirs,
            check_encoded=check_encoded,
            detect_latent_layers=detect_latent_layers,
        )
