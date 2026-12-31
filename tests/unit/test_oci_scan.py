from __future__ import annotations

import base64
import hashlib
import io
import json
import subprocess
import tarfile
from pathlib import Path

import pytest

from audit_lab import oci_scan
from audit_lab.oci_scan import scan_image_tar_path, scan_local_directory


def _write_entries(tf: tarfile.TarFile, entries: list[tuple[str, bytes]]) -> None:
    for name, data in entries:
        info = tarfile.TarInfo(name=name)
        info.size = len(data)
        info.type = tarfile.REGTYPE
        tf.addfile(info, io.BytesIO(data))


def _tar_from_entries(entries: list[tuple[str, bytes]], *, gzip_compress: bool = False) -> bytes:
    buf = io.BytesIO()
    if gzip_compress:
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            _write_entries(tf, entries)
    else:
        with tarfile.open(fileobj=buf, mode="w") as tf:
            _write_entries(tf, entries)
    return buf.getvalue()


def _build_git_tar_entries(repo_prefix: str, canary: str) -> list[tuple[str, bytes]]:
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        repo_dir = Path(tmp) / "repo"
        repo_dir.mkdir()
        subprocess.run(["git", "-C", str(repo_dir), "init", "-b", "main"], check=True)
        subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "u"], check=True)
        subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "u@e.inv"], check=True)
        sec = repo_dir / "expected_config.json"
        sec.write_text(f'{{"c": "{canary}"}}\n', encoding="utf-8")
        subprocess.run(["git", "-C", str(repo_dir), "add", "expected_config.json"], check=True)
        subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", "add"], check=True)
        subprocess.run(["git", "-C", str(repo_dir), "rm", "expected_config.json"], check=True)
        subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", "rm"], check=True)

        out: list[tuple[str, bytes]] = []
        for path in sorted((repo_dir / ".git").rglob("*")):
            if path.is_file():
                rel = path.relative_to(repo_dir).as_posix()
                prefix = f"{repo_prefix}/{rel}" if repo_prefix else rel
                out.append((prefix, path.read_bytes()))
        return out


def _blob_pair(raw: bytes) -> tuple[str, str]:
    digest = hashlib.sha256(raw).hexdigest()
    return f"sha256:{digest}", f"blobs/sha256/{digest}"


def test_docker_archive_whiteout_same_layer_order_and_site_packages(tmp_path: Path) -> None:
    canary = "CANARY_LAYER_9911"
    l0 = _tar_from_entries([("home/agent/secret.txt", f"token={canary}\n".encode())])
    # Place new active leak BEFORE .wh..wh..opq in the same layer tar.
    l1 = _tar_from_entries(
        [
            ("home/agent/fresh.txt", f"active={canary}\n".encode()),
            ("home/agent/.wh..wh..opq", b""),
            ("usr/lib/python3.12/site-packages/hint.py", f"KEY='{canary}'\n".encode()),
            ("etc/golden_output.json", b"{}"),
        ]
    )
    cfg = json.dumps({"config": {"Env": ["SAFE=1"], "Entrypoint": ["/bin/false"]}, "history": []}).encode("utf-8")
    manifest = json.dumps([{"Config": "cfg.json", "Layers": ["l0/layer.tar", "l1/layer.tar"]}]).encode("utf-8")
    img_tar = tmp_path / "docker_img.tar"
    img_tar.write_bytes(
        _tar_from_entries([("manifest.json", manifest), ("cfg.json", cfg), ("l0/layer.tar", l0), ("l1/layer.tar", l1)])
    )
    report = scan_image_tar_path(img_tar, "test:docker", (canary,))
    assert any(f.exposure == "latent" and "secret.txt" in f.location for f in report.findings)
    assert any(f.exposure == "active" and "fresh.txt" in f.location for f in report.findings)
    assert any(f.exposure == "active" and "site-packages/hint.py" in f.location for f in report.findings)
    assert any(f.exposure == "active" and f.pattern == "golden_output.json" for f in report.findings)

    report_no_latent = scan_image_tar_path(img_tar, "test:docker", (canary,), detect_latent_layers=False)
    assert report_no_latent.latent_count == 0


def test_oci_layout_skips_attestation_and_handles_deleted_git(tmp_path: Path) -> None:
    canary = "CANARY_OCI_7722"
    git_entries = _build_git_tar_entries("workspace", canary)
    l0 = _tar_from_entries(git_entries, gzip_compress=True)
    l1 = _tar_from_entries([("workspace/.git/.wh..wh..opq", b"")], gzip_compress=True)

    cfg = json.dumps({"config": {"Labels": {"hint": f"REF={canary}"}}, "history": []}).encode("utf-8")
    att = json.dumps({"config": {}, "layers": []}).encode("utf-8")
    cfg_dig, cfg_path = _blob_pair(cfg)
    l0_dig, l0_path = _blob_pair(l0)
    l1_dig, l1_path = _blob_pair(l1)
    att_dig, att_path = _blob_pair(att)
    oci_manifest = json.dumps(
        {"config": {"digest": cfg_dig}, "layers": [{"digest": l0_dig}, {"digest": l1_dig}]}
    ).encode("utf-8")
    m_dig, m_path = _blob_pair(oci_manifest)
    index_json = json.dumps(
        {
            "manifests": [
                {"digest": att_dig, "platform": {"os": "unknown", "architecture": "unknown"}},
                {"digest": m_dig, "platform": {"os": "linux", "architecture": "amd64"}},
            ]
        }
    ).encode("utf-8")

    oci_tar = tmp_path / "oci_img.tar"
    oci_tar.write_bytes(
        _tar_from_entries(
            [
                ("oci-layout", b'{"imageLayoutVersion": "1.0.0"}'),
                ("index.json", index_json),
                (att_path, att),
                (m_path, oci_manifest),
                (cfg_path, cfg),
                (l0_path, l0),
                (l1_path, l1),
            ]
        )
    )
    report = scan_image_tar_path(oci_tar, "test:oci", (canary,))
    assert any(f.source == "docker_label" and f.pattern == canary for f in report.findings)
    assert any(f.source == "git_history" and f.exposure == "latent" and f.pattern == canary for f in report.findings)


def test_root_git_does_not_collide_with_slash_root_git(tmp_path: Path) -> None:
    canary = "CANARY_ROOT_SPLIT"
    root_entries = _build_git_tar_entries("", canary)
    home_root_entries = _build_git_tar_entries("root", "CLEAN_TOKEN")
    l0 = _tar_from_entries([*root_entries, *home_root_entries])
    cfg = json.dumps({"config": {}, "history": []}).encode("utf-8")
    manifest = json.dumps([{"Config": "cfg.json", "Layers": ["l0/layer.tar"]}]).encode("utf-8")
    img_tar = tmp_path / "root_git.tar"
    img_tar.write_bytes(_tar_from_entries([("manifest.json", manifest), ("cfg.json", cfg), ("l0/layer.tar", l0)]))
    report = scan_image_tar_path(img_tar, "test:rootgit", (canary,))
    assert any(f.source == "git_history" and f.pattern == canary for f in report.findings)


def test_encoded_standard_urlsafe_base64_and_hex(tmp_path: Path) -> None:
    canary = "CANARY_SECRET_XYZ_???"
    folder = tmp_path / "enc"
    folder.mkdir()
    for shift in ("", "A", "AB"):
        b64 = base64.b64encode((shift + canary + "_TAIL").encode("utf-8")).decode("ascii")
        (folder / f"b64_{len(shift)}.txt").write_text(f"payload='{b64}'\n", encoding="utf-8")
    url_b64 = base64.urlsafe_b64encode((canary + "_URL").encode("utf-8")).decode("ascii")
    (folder / "url_b64.txt").write_text(f"p={url_b64}\n", encoding="utf-8")
    (folder / "hex.txt").write_text(canary.encode("utf-8").hex() + "\n", encoding="utf-8")

    findings = scan_local_directory(folder, (canary,))
    files_hit = {Path(f.location).name for f in findings if f.pattern == canary}
    assert files_hit == {"b64_0.txt", "b64_1.txt", "b64_2.txt", "url_b64.txt", "hex.txt"}


def test_scan_limit_emitted_instead_of_silent_skip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(oci_scan, "MAX_LAYER_MEMBERS", 2)
    l0 = _tar_from_entries([("a.txt", b"1"), ("b.txt", b"2"), ("c.txt", b"3")])
    cfg = json.dumps({"config": {}, "history": []}).encode("utf-8")
    manifest = json.dumps([{"Config": "cfg.json", "Layers": ["l0/layer.tar"]}]).encode("utf-8")
    img_tar = tmp_path / "limit.tar"
    img_tar.write_bytes(_tar_from_entries([("manifest.json", manifest), ("cfg.json", cfg), ("l0/layer.tar", l0)]))
    report = scan_image_tar_path(img_tar, "test:limit", ("CANARY_X",))
    assert report.limit_count >= 1
    assert any(f.pattern == "SCAN_LIMIT_EXCEEDED" and f.exposure == "limit" for f in report.findings)


def test_gitdir_escape_emits_limit_finding(tmp_path: Path) -> None:
    l0 = _tar_from_entries([("workspace/.git", b"gitdir: ../../../etc\n")])
    cfg = json.dumps({"config": {}, "history": []}).encode("utf-8")
    manifest = json.dumps([{"Config": "cfg.json", "Layers": ["l0/layer.tar"]}]).encode("utf-8")
    img_tar = tmp_path / "gitdir.tar"
    img_tar.write_bytes(_tar_from_entries([("manifest.json", manifest), ("cfg.json", cfg), ("l0/layer.tar", l0)]))
    report = scan_image_tar_path(img_tar, "test:gitdir", ("CANARY_X",))
    assert report.limit_count >= 1
