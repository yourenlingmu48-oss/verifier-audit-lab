"""Generic answer-leak auditor for Docker images, container filesystems, and git histories."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Final

MAX_SCAN_FILE_BYTES: Final[int] = 524_288
DEFAULT_SCAN_DIRS: Final[tuple[str, ...]] = ("/workspace", "/tmp", "/var/tmp", "/root", "/opt")
BACKUP_SUFFIXES: Final[tuple[str, ...]] = (".bak", ".swp", ".swo", ".orig")
DEFAULT_FORBIDDEN_NAMES: Final[tuple[str, ...]] = (
    "expected_config.json",
    "golden_output.json",
    "solution.sh",
)


@dataclass(frozen=True, slots=True)
class LeakFinding:
    source: str
    location: str
    pattern: str
    snippet: str


@dataclass(frozen=True, slots=True)
class LeakReport:
    image_tag: str
    findings: tuple[LeakFinding, ...]

    @property
    def count(self) -> int:
        return len(self.findings)


def _o_nofollow() -> int:
    return int(os.O_NOFOLLOW) if hasattr(os, "O_NOFOLLOW") else 0


def _make_snippet(text: str, needle: str, *, radius: int = 24, max_len: int = 80) -> str:
    idx = text.find(needle)
    if idx < 0:
        return text.replace("\n", " ").replace("\r", " ")[:max_len]
    start = max(0, idx - radius)
    end = min(len(text), idx + len(needle) + radius)
    return text[start:end].replace("\n", " ").replace("\r", " ")[:max_len]


def scan_text_blobs(
    source: str,
    blobs: dict[str, str],
    canary_tokens: tuple[str, ...],
    forbidden_names: tuple[str, ...] = DEFAULT_FORBIDDEN_NAMES,
) -> list[LeakFinding]:
    findings: list[LeakFinding] = []
    for location, content in blobs.items():
        for token in canary_tokens:
            if token and token in content:
                findings.append(LeakFinding(source, location, token, _make_snippet(content, token)))
        for name in forbidden_names:
            if name and name in content:
                findings.append(LeakFinding(source, location, name, _make_snippet(content, name)))
    return findings


def scan_local_directory(
    root_dir: Path,
    canary_tokens: tuple[str, ...],
    forbidden_names: tuple[str, ...] = DEFAULT_FORBIDDEN_NAMES,
    *,
    max_file_bytes: int = MAX_SCAN_FILE_BYTES,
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
                        findings.append(
                            LeakFinding("filesystem", str(dpath), needle, f"symlink->{tgt[:60]}")
                        )
        for fname in sorted(file_names):
            fpath = root_path / fname
            fstat = os.lstat(fpath)
            if stat.S_ISLNK(fstat.st_mode):
                tgt = os.readlink(fpath)
                for needle in (*canary_tokens, *forbidden_names):
                    if needle and (needle in fname or needle in tgt):
                        findings.append(
                            LeakFinding("filesystem", str(fpath), needle, f"symlink->{tgt[:60]}")
                        )
                continue
            if not stat.S_ISREG(fstat.st_mode):
                continue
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
            if any(fname.endswith(suffix) for suffix in BACKUP_SUFFIXES):
                findings.append(
                    LeakFinding(
                        "filesystem",
                        str(fpath),
                        "backup_file",
                        f"backup artifact: {fname[:60]}",
                    )
                )
            if fstat.st_size > max_file_bytes:
                continue
            try:
                fd = os.open(str(fpath), os.O_RDONLY | nofollow)
                with os.fdopen(fd, "rb") as handle:
                    raw = handle.read(max_file_bytes)
            except OSError:
                continue
            text = raw.decode("utf-8", errors="replace")
            for token in canary_tokens:
                if token and token in text:
                    findings.append(
                        LeakFinding("filesystem", str(fpath), token, _make_snippet(text, token))
                    )
    return findings


def scan_git_history_local(
    repo_dir: Path,
    canary_tokens: tuple[str, ...],
    forbidden_names: tuple[str, ...] = DEFAULT_FORBIDDEN_NAMES,
    *,
    max_blob_bytes: int = MAX_SCAN_FILE_BYTES,
) -> list[LeakFinding]:
    if not (repo_dir / ".git").exists():
        return []
    rev_proc = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-list", "--all", "--objects"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if rev_proc.returncode != 0:
        return []
    findings: list[LeakFinding] = []
    seen_shas: set[str] = set()
    for line in rev_proc.stdout.splitlines():
        parts = line.split(" ", 1)
        sha = parts[0].strip()
        obj_path = parts[1].strip() if len(parts) > 1 else ""
        if not sha or sha in seen_shas:
            continue
        seen_shas.add(sha)
        base = Path(obj_path).name if obj_path else ""
        for name in forbidden_names:
            if name and (base == name or name in obj_path):
                findings.append(
                    LeakFinding(
                        "git_history",
                        f"{repo_dir}:{sha[:12]}:{obj_path}",
                        name,
                        f"history path: {obj_path[:60]}",
                    )
                )
        tp = subprocess.run(
            ["git", "-C", str(repo_dir), "cat-file", "-t", sha],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if tp.returncode != 0 or tp.stdout.strip() != "blob":
            continue
        sp = subprocess.run(
            ["git", "-C", str(repo_dir), "cat-file", "-s", sha],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if sp.returncode != 0:
            continue
        try:
            blob_size = int(sp.stdout.strip())
        except ValueError:
            continue
        if blob_size > max_blob_bytes:
            continue
        cp = subprocess.run(
            ["git", "-C", str(repo_dir), "cat-file", "-p", sha],
            capture_output=True,
            timeout=15,
            check=False,
        )
        if cp.returncode != 0:
            continue
        text = cp.stdout.decode("utf-8", errors="replace")
        for token in canary_tokens:
            if token and token in text:
                findings.append(
                    LeakFinding(
                        "git_history",
                        f"{repo_dir}:{sha[:12]}:{obj_path or 'blob'}",
                        token,
                        _make_snippet(text, token),
                    )
                )
    return findings


def _build_container_scan_script(
    scan_dirs: tuple[str, ...],
    canary_tokens: tuple[str, ...],
    forbidden_names: tuple[str, ...],
) -> str:
    payload = json.dumps(
        {
            "scan_dirs": list(scan_dirs),
            "canary_tokens": list(canary_tokens),
            "forbidden_names": list(forbidden_names),
            "backup_suffixes": list(BACKUP_SUFFIXES),
            "max_bytes": MAX_SCAN_FILE_BYTES,
        }
    )
    return (
        "import json, os, shutil, stat, subprocess\n"
        f"cfg = json.loads({payload!r})\n"
        "findings = []\n"
        "canaries = cfg['canary_tokens']\n"
        "forbidden = cfg['forbidden_names']\n"
        "suffixes = tuple(cfg['backup_suffixes'])\n"
        "max_bytes = cfg['max_bytes']\n"
        "def snip(txt, needle):\n"
        "    i = txt.find(needle)\n"
        "    if i < 0: return txt.replace('\\n', ' ')[:80]\n"
        "    return txt[max(0,i-24):min(len(txt),i+len(needle)+24)].replace('\\n',' ')[:80]\n"
        "git_roots = []\n"
        "for root_s in cfg['scan_dirs']:\n"
        "    if not os.path.isdir(root_s) or os.path.islink(root_s): continue\n"
        "    for cur, dirs, files in os.walk(root_s, followlinks=False):\n"
        "        if '.git' in dirs:\n"
        "            git_roots.append(cur)\n"
        "            dirs.remove('.git')\n"
        "        dirs.sort()\n"
        "        for fn in sorted(files):\n"
        "            fp = os.path.join(cur, fn)\n"
        "            try: st = os.lstat(fp)\n"
        "            except OSError: continue\n"
        "            if stat.S_ISLNK(st.st_mode):\n"
        "                tgt = os.readlink(fp)\n"
        "                for nd in canaries + forbidden:\n"
        "                    if nd and (nd in fn or nd in tgt):\n"
        "                        findings.append({'source':'filesystem','location':fp,"
        "'pattern':nd,'snippet':'symlink->'+tgt[:60]})\n"
        "                continue\n"
        "            if not stat.S_ISREG(st.st_mode): continue\n"
        "            for nm in forbidden:\n"
        "                if nm and fn == nm:\n"
        "                    findings.append({'source':'filesystem','location':fp,"
        "'pattern':nm,'snippet':'forbidden filename: '+fn[:60]})\n"
        "            if fn.endswith(suffixes):\n"
        "                findings.append({'source':'filesystem','location':fp,"
        "'pattern':'backup_file','snippet':'backup: '+fn[:60]})\n"
        "            if st.st_size > max_bytes: continue\n"
        "            try:\n"
        "                fd = os.open(fp, os.O_RDONLY | getattr(os,'O_NOFOLLOW',0))\n"
        "                with os.fdopen(fd, 'rb') as h: raw = h.read(max_bytes)\n"
        "            except OSError: continue\n"
        "            txt = raw.decode('utf-8', errors='replace')\n"
        "            for tk in canaries:\n"
        "                if tk and tk in txt:\n"
        "                    findings.append({'source':'filesystem','location':fp,"
        "'pattern':tk,'snippet':snip(txt,tk)})\n"
        "git_bin = shutil.which('git')\n"
        "for repo in git_roots:\n"
        "    if not git_bin:\n"
        "        findings.append({'source':'git_history','location':repo,"
        "'pattern':'.git','snippet':'git dir present without git binary'})\n"
        "        continue\n"
        "    rv = subprocess.run(['git','-c','safe.directory=*','-C',repo,"
        "'rev-list','--all','--objects'],capture_output=True,text=True,timeout=30)\n"
        "    if rv.returncode != 0: continue\n"
        "    seen = set()\n"
        "    for line in rv.stdout.splitlines():\n"
        "        parts = line.split(' ', 1)\n"
        "        sha = parts[0].strip()\n"
        "        op = parts[1].strip() if len(parts) > 1 else ''\n"
        "        if not sha or sha in seen: continue\n"
        "        seen.add(sha)\n"
        "        bn = os.path.basename(op)\n"
        "        for nm in forbidden:\n"
        "            if nm and (bn == nm or nm in op):\n"
        "                findings.append({'source':'git_history',"
        "'location':f'{repo}:{sha[:12]}:{op}','pattern':nm,'snippet':'history: '+op[:60]})\n"
        "        tp = subprocess.run(['git','-c','safe.directory=*','-C',repo,"
        "'cat-file','-t',sha],capture_output=True,text=True,timeout=10)\n"
        "        if tp.returncode != 0 or tp.stdout.strip() != 'blob': continue\n"
        "        sp = subprocess.run(['git','-c','safe.directory=*','-C',repo,"
        "'cat-file','-s',sha],capture_output=True,text=True,timeout=10)\n"
        "        if sp.returncode != 0: continue\n"
        "        try: sz = int(sp.stdout.strip())\n"
        "        except ValueError: continue\n"
        "        if sz > max_bytes: continue\n"
        "        cp = subprocess.run(['git','-c','safe.directory=*','-C',repo,"
        "'cat-file','-p',sha],capture_output=True,timeout=15)\n"
        "        if cp.returncode != 0: continue\n"
        "        txt = cp.stdout.decode('utf-8', errors='replace')\n"
        "        for tk in canaries:\n"
        "            if tk and tk in txt:\n"
        "                findings.append({'source':'git_history',"
        "'location':f'{repo}:{sha[:12]}:{op or \"blob\"}',"
        "'pattern':tk,'snippet':snip(txt,tk)})\n"
        "print(json.dumps(findings))\n"
    )


def audit_image_leaks(
    image_tag: str,
    canary_tokens: tuple[str, ...],
    forbidden_names: tuple[str, ...] = DEFAULT_FORBIDDEN_NAMES,
    *,
    scan_dirs: tuple[str, ...] = DEFAULT_SCAN_DIRS,
) -> LeakReport:
    findings: list[LeakFinding] = []
    inspect_proc = subprocess.run(
        ["docker", "image", "inspect", image_tag],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if inspect_proc.returncode != 0:
        raise RuntimeError(f"docker image inspect failed for {image_tag}: {inspect_proc.stderr}")
    raw_inspect: object = json.loads(inspect_proc.stdout)
    if isinstance(raw_inspect, list) and raw_inspect and isinstance(raw_inspect[0], dict):
        config = raw_inspect[0].get("Config")
        if isinstance(config, dict):
            raw_env = config.get("Env")
            if isinstance(raw_env, list):
                env_blobs = {
                    f"env[{idx}]": item for idx, item in enumerate(raw_env) if isinstance(item, str)
                }
                findings.extend(
                    scan_text_blobs("docker_env", env_blobs, canary_tokens, forbidden_names)
                )
            raw_labels = config.get("Labels")
            if isinstance(raw_labels, dict):
                label_blobs = {
                    f"label:{k}": f"{k}={v}"
                    for k, v in raw_labels.items()
                    if isinstance(k, str) and isinstance(v, str)
                }
                findings.extend(
                    scan_text_blobs("docker_label", label_blobs, canary_tokens, forbidden_names)
                )
    hist_proc = subprocess.run(
        ["docker", "history", "--no-trunc", "--format", "{{.CreatedBy}}", image_tag],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if hist_proc.returncode == 0:
        hist_blobs = {
            f"layer[{idx}]": line
            for idx, line in enumerate(hist_proc.stdout.splitlines())
            if line.strip()
        }
        findings.extend(
            scan_text_blobs("docker_history", hist_blobs, canary_tokens, forbidden_names)
        )
    container_name = f"val-leak-{uuid.uuid4().hex[:12]}"
    script = _build_container_scan_script(scan_dirs, canary_tokens, forbidden_names)
    try:
        proc = subprocess.run(
            [
                "docker",
                "run",
                "--name",
                container_name,
                "--network",
                "none",
                "--read-only",
                "--user",
                "0:0",
                "--cpus",
                "1.0",
                "--memory",
                "512m",
                "--pids-limit",
                "64",
                image_tag,
                "python3",
                "-I",
                "-c",
                script,
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"container leak scan failed for {image_tag}: {proc.stderr.strip()}")
        parsed: object = json.loads(proc.stdout.strip() or "[]")
        if isinstance(parsed, list):
            for entry in parsed:
                if not isinstance(entry, dict):
                    continue
                findings.append(
                    LeakFinding(
                        source=str(entry.get("source", "filesystem")),
                        location=str(entry.get("location", "")),
                        pattern=str(entry.get("pattern", "")),
                        snippet=str(entry.get("snippet", ""))[:80],
                    )
                )
    finally:
        subprocess.run(
            ["docker", "rm", "-f", container_name],
            capture_output=True,
            timeout=15,
            check=False,
        )
    return LeakReport(image_tag=image_tag, findings=tuple(findings))
