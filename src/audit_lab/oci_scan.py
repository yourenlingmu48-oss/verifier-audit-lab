"""Non-executing OCI / Docker archive layer & local filesystem leak auditor."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import posixpath
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Final

MAX_SCAN_FILE_BYTES: Final[int] = 524_288
MAX_IMAGE_TAR_BYTES: Final[int] = 2_147_483_648  # 2GB
MAX_GIT_EXTRACT_BYTES: Final[int] = 52_428_800  # 50MB
MAX_GIT_EXTRACT_FILES: Final[int] = 5_000
MAX_LAYER_MEMBERS: Final[int] = 60_000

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
_B64_CHUNK_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9+/]{12,}={0,2}")
_LAYER_CACHE: dict[
    tuple[str, tuple[str, ...], tuple[str, ...], bool],
    list[tuple[str, str, str, list[tuple[str, str]], bytes | None]],
] = {}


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
    if norm == "." or norm == ".." or norm.startswith("../"):
        return ""
    return norm


def _find_encoded_hits(text: str, canary_tokens: tuple[str, ...]) -> list[tuple[str, str]]:
    """Detect hex and Base64-encoded canary tokens (including shifted offsets)."""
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

    b64_candidates = _B64_CHUNK_RE.findall(text)
    if not b64_candidates:
        return hits
    for cand in b64_candidates:
        padded = cand + ("=" * ((4 - len(cand) % 4) % 4))
        try:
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
    """Return list of (pattern, snippet) hits for a single file payload."""
    hits: list[tuple[str, str]] = []
    fname = posixpath.basename(rel_path)
    for name in forbidden_names:
        if name and fname == name:
            hits.append((name, f"forbidden filename: {fname[:60]}"))
    if any(fname.endswith(suffix) for suffix in BACKUP_SUFFIXES):
        hits.append(("backup_file", f"backup artifact: {fname[:60]}"))
    if not canary_tokens or not raw:
        return hits
    if raw.startswith(b"\x7fELF"):
        return hits
    text = raw.decode("utf-8", errors="replace")
    for token in canary_tokens:
        if token and token in text:
            hits.append((token, _make_snippet(text, token)))
    if check_encoded:
        hits.extend(_find_encoded_hits(text, canary_tokens))
    return hits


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
                            LeakFinding(
                                "filesystem",
                                str(fpath),
                                name,
                                f"forbidden filename: {fname[:60]}",
                            )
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


def scan_git_history_local(
    repo_dir: Path,
    canary_tokens: tuple[str, ...],
    forbidden_names: tuple[str, ...] = DEFAULT_FORBIDDEN_NAMES,
    *,
    max_blob_bytes: int = MAX_SCAN_FILE_BYTES,
    exposure: str = "active",
    location_prefix: str = "",
) -> list[LeakFinding]:
    """Scan all reachable git objects using fast --batch-check / --batch pipelines."""
    git_entry = repo_dir / ".git"
    is_bare = (repo_dir / "HEAD").is_file() and (repo_dir / "objects").is_dir()
    if not git_entry.exists() and not is_bare:
        return []
    if not shutil.which("git"):
        return [
            LeakFinding(
                "git_history",
                location_prefix or str(repo_dir),
                ".git",
                "git directory present without git binary",
                exposure=exposure,
            )
        ]
    git_base = [
        "git",
        "-c",
        "safe.directory=*",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-C",
        str(repo_dir),
    ]
    rev_proc = subprocess.run(
        [*git_base, "rev-list", "--all", "--objects"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if rev_proc.returncode != 0:
        return []

    findings: list[LeakFinding] = []
    sha_to_path: dict[str, str] = {}
    loc_base = location_prefix or str(repo_dir)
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
        timeout=30,
        check=False,
    )
    if chk.returncode != 0:
        return findings

    blob_shas: list[str] = []
    for line in chk.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[1] == "blob":
            with contextlib.suppress(ValueError):
                if int(parts[2]) <= max_blob_bytes:
                    blob_shas.append(parts[0])

    if not blob_shas:
        return findings

    batch = subprocess.run(
        [*git_base, "cat-file", "--batch"],
        input=("\n".join(blob_shas) + "\n").encode("utf-8"),
        capture_output=True,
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
        raw_stream.read(1)  # trailing LF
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
                LeakFinding(
                    "git_history",
                    f"{loc_base}:{sha[:12]}:{obj_path}",
                    token,
                    snip,
                    exposure=exposure,
                )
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


def _extract_archive_members(
    outer_tf: tarfile.TarFile,
) -> tuple[dict[str, tarfile.TarInfo], dict[str, object] | None, list[str]]:
    """Index archive entries and resolve layer sequence for Docker or OCI layouts."""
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
        return json.loads(f.read(4_194_304).decode("utf-8"))

    # 1. Docker Archive (manifest.json)
    if "manifest.json" in members:
        manifest_obj = _read_json("manifest.json")
        if isinstance(manifest_obj, list) and manifest_obj and isinstance(manifest_obj[0], dict):
            entry = manifest_obj[0]
            cfg_path = _norm_rel_path(str(entry.get("Config", "")))
            cfg_obj = _read_json(cfg_path) if cfg_path else None
            cfg_dict = cfg_obj if isinstance(cfg_obj, dict) else None
            layers = [_norm_rel_path(str(x)) for x in entry.get("Layers", []) if _norm_rel_path(str(x)) in members]
            return members, cfg_dict, layers

    # 2. OCI Image Layout (index.json + blobs/sha256/...)
    if "index.json" in members:
        index_obj = _read_json("index.json")
        if isinstance(index_obj, dict):
            manifests = index_obj.get("manifests")
            if isinstance(manifests, list) and manifests:
                first = manifests[0]
                if isinstance(first, dict) and isinstance(first.get("digest"), str):
                    m_blob = _digest_to_blob_path(first["digest"])
                    m_obj = _read_json(m_blob)
                    # Nested OCI image index resolution
                    if isinstance(m_obj, dict) and isinstance(m_obj.get("manifests"), list):
                        sub = m_obj["manifests"]
                        if sub and isinstance(sub[0], dict) and isinstance(sub[0].get("digest"), str):
                            m_obj = _read_json(_digest_to_blob_path(sub[0]["digest"]))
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


def _digest_to_blob_path(digest: str) -> str:
    if ":" in digest:
        algo, hex_part = digest.split(":", 1)
        return f"blobs/{algo}/{hex_part}"
    return f"blobs/sha256/{digest}"


def _scan_git_snapshot_from_bytes(
    repo_root_rel: str,
    git_files: dict[str, bytes],
    canary_tokens: tuple[str, ...],
    forbidden_names: tuple[str, ...],
    *,
    exposure: str,
) -> list[LeakFinding]:
    """Safely materialize collected .git files in a clean temp dir and batch-scan."""
    if not git_files:
        return []
    total_bytes = sum(len(v) for v in git_files.values())
    if len(git_files) > MAX_GIT_EXTRACT_FILES or total_bytes > MAX_GIT_EXTRACT_BYTES:
        return [
            LeakFinding(
                "git_history",
                f"/{repo_root_rel}",
                ".git",
                "git archive exceeded safety limits",
                exposure=exposure,
            )
        ]
    with tempfile.TemporaryDirectory(prefix="val-git-") as tmp:
        tmp_path = Path(tmp)
        nofollow = _o_nofollow()
        for sub_rel, data in git_files.items():
            norm = _norm_rel_path(sub_rel)
            if not norm:
                continue
            target = tmp_path / norm
            target.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
        return scan_git_history_local(
            tmp_path,
            canary_tokens,
            forbidden_names,
            exposure=exposure,
            location_prefix=f"/{repo_root_rel}",
        )


def scan_image_tar_path(
    tar_path: Path,
    image_tag: str,
    canary_tokens: tuple[str, ...],
    forbidden_names: tuple[str, ...] = DEFAULT_FORBIDDEN_NAMES,
    *,
    scan_dirs: tuple[str, ...] | None = None,
    check_encoded: bool = True,
) -> LeakReport:
    """Replay all layers of a saved Docker/OCI tar archive without running the container."""
    findings: list[LeakFinding] = []
    allowed_prefixes = tuple(_norm_rel_path(d) for d in scan_dirs if _norm_rel_path(d)) if scan_dirs else None

    with tarfile.open(tar_path, mode="r:") as outer_tf:
        members, cfg_dict, layer_paths = _extract_archive_members(outer_tf)
        if cfg_dict is not None:
            findings.extend(_inspect_config_payload(cfg_dict, canary_tokens, forbidden_names))

        # Layer replay state:
        # active_hits: rel_path -> (added_layer_idx, list[(pat, snip)])
        # active_git_files: repo_dir -> {sub_path_within_repo: raw_bytes}
        active_hits: dict[str, tuple[int, list[tuple[str, str]]]] = {}
        active_git_files: dict[str, dict[str, bytes]] = {}
        latent_findings: list[LeakFinding] = []

        def _retire_path(path_key: str, removed_at_idx: int, reason: str) -> None:
            hit_entry = active_hits.pop(path_key, None)
            if hit_entry is not None:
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

        for idx, layer_path in enumerate(layer_paths):
            layer_info = members.get(layer_path)
            if layer_info is None:
                continue
            layer_stream = outer_tf.extractfile(layer_info)
            if layer_stream is None:
                continue
            layer_bytes = layer_stream.read()
            layer_sha = hashlib.sha256(layer_bytes).hexdigest()
            cache_key = (
                layer_sha,
                canary_tokens,
                forbidden_names,
                check_encoded,
            )
            cached_entries = _LAYER_CACHE.get(cache_key)
            if cached_entries is None:
                cached_entries = []
                with tarfile.open(fileobj=io.BytesIO(layer_bytes), mode="r:*") as ltf:
                    m_cnt = 0
                    while (lm := ltf.next()) is not None:
                        m_cnt += 1
                        if m_cnt > MAX_LAYER_MEMBERS:
                            break
                        norm = _norm_rel_path(lm.name)
                        if not norm:
                            continue
                        base = posixpath.basename(norm)
                        parent = posixpath.dirname(norm)
                        if base == ".wh..wh..opq":
                            cached_entries.append((norm, "opaque", parent, [], None))
                            continue
                        if base.startswith(".wh..wh."):
                            continue
                        if base.startswith(".wh."):
                            target_name = base[4:]
                            tgt = f"{parent}/{target_name}" if parent else target_name
                            cached_entries.append((norm, "whiteout", tgt, [], None))
                            continue
                        if lm.issym() or lm.islnk():
                            lnk = lm.linkname
                            lnk_hits: list[tuple[str, str]] = []
                            for nd in (*canary_tokens, *forbidden_names):
                                if nd and (nd in base or nd in lnk):
                                    lnk_hits.append((nd, f"symlink->{lnk[:60]}"))
                            if lnk_hits:
                                cached_entries.append((norm, "file", "", lnk_hits, None))
                            continue
                        if not lm.isreg():
                            continue

                        # Collect .git repository payloads (up to safety cap)
                        parts = norm.split("/")
                        if ".git" in parts:
                            if lm.size <= MAX_SCAN_FILE_BYTES:
                                ef = ltf.extractfile(lm)
                                g_bytes = ef.read(MAX_SCAN_FILE_BYTES) if ef else b""
                                cached_entries.append((norm, "git_file", "", [], g_bytes))
                            continue

                        is_os_skip = any(norm.startswith(pref) for pref in _SKIP_OS_PREFIXES)
                        if is_os_skip and base not in forbidden_names:
                            continue
                        if lm.size > MAX_SCAN_FILE_BYTES:
                            size_hits = [
                                (nm, f"forbidden filename: {base[:60]}") for nm in forbidden_names if nm and base == nm
                            ]
                            if size_hits:
                                cached_entries.append((norm, "file", "", size_hits, None))
                            continue
                        ef = ltf.extractfile(lm)
                        raw_payload = ef.read(MAX_SCAN_FILE_BYTES) if ef else b""
                        file_hits = _scan_raw_file_bytes(
                            norm,
                            raw_payload,
                            canary_tokens,
                            forbidden_names,
                            check_encoded=check_encoded,
                        )
                        if file_hits:
                            cached_entries.append((norm, "file", "", file_hits, None))
                        else:
                            # Mark clean regular overwrite so prior leak at same path becomes latent
                            cached_entries.append((norm, "clean", "", [], None))
                _LAYER_CACHE[cache_key] = cached_entries

            # Replay cached layer actions onto virtual FS state
            for norm, kind, aux, hits_list, git_raw in cached_entries:
                if kind == "opaque":
                    prefix = f"{aux}/" if aux else ""
                    to_del = [k for k in active_hits if k.startswith(prefix)]
                    for k in to_del:
                        _retire_path(k, idx, "opaque_wh")
                    g_del = [g for g in active_git_files if g == aux or g.startswith(prefix) or f"{g}/.git" == aux]
                    for g in g_del:
                        retired_git = active_git_files.pop(g)
                        latent_findings.extend(
                            _scan_git_snapshot_from_bytes(
                                f"{g} (removed@layer[{idx}])",
                                retired_git,
                                canary_tokens,
                                forbidden_names,
                                exposure="latent",
                            )
                        )
                elif kind == "whiteout":
                    to_del = [k for k in active_hits if k == aux or k.startswith(f"{aux}/")]
                    for k in to_del:
                        _retire_path(k, idx, "whiteout")
                    for g in list(active_git_files.keys()):
                        if g == aux or g.startswith(f"{aux}/") or f"{g}/.git" == aux:
                            retired_git = active_git_files.pop(g)
                            latent_findings.extend(
                                _scan_git_snapshot_from_bytes(
                                    f"{g} (removed@layer[{idx}])",
                                    retired_git,
                                    canary_tokens,
                                    forbidden_names,
                                    exposure="latent",
                                )
                            )
                elif kind == "git_file" and git_raw is not None:
                    parts = norm.split("/")
                    git_idx = parts.index(".git")
                    repo_rel = "/".join(parts[:git_idx]) or "root"
                    sub_rel = "/".join(parts[git_idx:])
                    active_git_files.setdefault(repo_rel, {})[sub_rel] = git_raw
                elif kind == "clean":
                    _retire_path(norm, idx, "overwritten")
                elif kind == "file":
                    _retire_path(norm, idx, "overwritten")
                    if hits_list:
                        active_hits[norm] = (idx, hits_list)

        findings.extend(latent_findings)

        for rel_path, (_, hits_list) in sorted(active_hits.items()):
            if allowed_prefixes is not None and not any(
                rel_path == p or rel_path.startswith(f"{p}/") for p in allowed_prefixes
            ):
                continue
            for pat, snip in hits_list:
                findings.append(LeakFinding("filesystem", f"/{rel_path}", pat, snip, exposure="active"))

        for repo_rel, g_files in sorted(active_git_files.items()):
            if allowed_prefixes is not None and not any(
                repo_rel == p or repo_rel.startswith(f"{p}/") for p in allowed_prefixes
            ):
                continue
            findings.extend(
                _scan_git_snapshot_from_bytes(repo_rel, g_files, canary_tokens, forbidden_names, exposure="active")
            )

    return LeakReport(image_tag=image_tag, findings=tuple(findings))


def audit_image_leaks(
    image_tag: str,
    canary_tokens: tuple[str, ...],
    forbidden_names: tuple[str, ...] = DEFAULT_FORBIDDEN_NAMES,
    *,
    scan_dirs: tuple[str, ...] | None = None,
    check_encoded: bool = True,
) -> LeakReport:
    """Save Docker/OCI image without launching it and perform full layer & git leak audit."""
    with tempfile.TemporaryDirectory(prefix="val-oci-") as tmp:
        tar_path = Path(tmp) / "image.tar"
        proc = subprocess.Popen(
            ["docker", "save", image_tag],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdout is not None
        total = 0
        with tar_path.open("wb") as out_f:
            while True:
                chunk = proc.stdout.read(262_144)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_IMAGE_TAR_BYTES:
                    proc.kill()
                    raise RuntimeError(f"docker save exceeded max bytes for {image_tag}")
                out_f.write(chunk)
        rc = proc.wait(timeout=120)
        if rc != 0:
            err = proc.stderr.read().decode("utf-8", errors="replace").strip() if proc.stderr else ""
            raise RuntimeError(f"docker save failed for {image_tag}: {err}")
        return scan_image_tar_path(
            tar_path,
            image_tag,
            canary_tokens,
            forbidden_names=forbidden_names,
            scan_dirs=scan_dirs,
            check_encoded=check_encoded,
        )
