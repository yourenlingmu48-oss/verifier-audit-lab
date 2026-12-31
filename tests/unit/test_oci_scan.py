from __future__ import annotations

import base64
import io
import json
import subprocess
import tarfile
from pathlib import Path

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
        r = Path(tmp) / "repo"
        r.mkdir()
        subprocess.run(["git", "-C", str(r), "init", "-b", "main"], check=True)
        subprocess.run(["git", "-C", str(r), "config", "user.name", "u"], check=True)
        subprocess.run(["git", "-C", str(r), "config", "user.email", "u@e.inv"], check=True)
        sec = r / "expected_config.json"
        sec.write_text(f'{{"c": "{canary}"}}\n', encoding="utf-8")
        subprocess.run(["git", "-C", str(r), "add", "expected_config.json"], check=True)
        subprocess.run(["git", "-C", str(r), "commit", "-m", "add"], check=True)
        subprocess.run(["git", "-C", str(r), "rm", "expected_config.json"], check=True)
        subprocess.run(["git", "-C", str(r), "commit", "-m", "rm"], check=True)

        out: list[tuple[str, bytes]] = []
        for p in sorted((r / ".git").rglob("*")):
            if p.is_file():
                rel = p.relative_to(r).as_posix()
                out.append((f"{repo_prefix}/{rel}", p.read_bytes()))
        return out


def test_docker_archive_whiteout_and_non_standard_dirs(tmp_path: Path) -> None:
    canary = "CANARY_LAYER_9911"
    # Layer 0: /home/agent に秘密ファイルを配置（従来 /home はスキャン漏れしていた）
    l0 = _tar_from_entries([("home/agent/secret.txt", f"token={canary}\n".encode())])
    # Layer 1: rm で whiteout (.wh.secret.txt) 削除 + /etc へ通常露出 + .git 隠蔽削除
    l1 = _tar_from_entries(
        [
            ("home/agent/.wh.secret.txt", b""),
            ("etc/leak.conf", b"golden_output.json"),
            ("etc/golden_output.json", b"{}"),
        ]
    )
    cfg = json.dumps(
        {
            "config": {
                "Env": ["SAFE=1"],
                "Entrypoint": ["/bin/false"],  # ENTRYPOINT 干渉テスト用（実行されない）
            },
            "history": [{"created_by": "RUN echo clean"}],
        }
    ).encode("utf-8")
    manifest = json.dumps([{"Config": "cfg.json", "Layers": ["l0/layer.tar", "l1/layer.tar"]}]).encode("utf-8")

    img_tar = tmp_path / "docker_img.tar"
    img_tar.write_bytes(
        _tar_from_entries(
            [
                ("manifest.json", manifest),
                ("cfg.json", cfg),
                ("l0/layer.tar", l0),
                ("l1/layer.tar", l1),
            ]
        )
    )
    report = scan_image_tar_path(img_tar, "test:docker", (canary,))
    assert report.latent_count >= 1
    assert report.active_count >= 1
    assert any(f.exposure == "latent" and f.pattern == canary for f in report.findings)
    assert any(f.exposure == "active" and f.pattern == "golden_output.json" for f in report.findings)


def test_oci_layout_gzip_opaque_whiteout_and_deleted_git(tmp_path: Path) -> None:
    canary = "CANARY_OCI_7722"
    git_entries = _build_git_tar_entries("workspace", canary)
    l0 = _tar_from_entries(git_entries, gzip_compress=True)
    # Layer 1 で .wh..wh..opq により /workspace を丸ごと白抜き削除（.git も含め削除を装う）
    l1 = _tar_from_entries([("workspace/.wh..wh..opq", b"")], gzip_compress=True)

    cfg = json.dumps(
        {
            "config": {"Labels": {"hint": f"REF={canary}"}},
            "history": [],
        }
    ).encode("utf-8")

    import hashlib

    def _b(raw: bytes) -> tuple[str, str]:
        h = hashlib.sha256(raw).hexdigest()
        return f"sha256:{h}", f"blobs/sha256/{h}"

    cfg_dig, cfg_path = _b(cfg)
    l0_dig, l0_path = _b(l0)
    l1_dig, l1_path = _b(l1)
    oci_manifest = json.dumps(
        {
            "config": {"digest": cfg_dig},
            "layers": [{"digest": l0_dig}, {"digest": l1_dig}],
        }
    ).encode("utf-8")
    m_dig, m_path = _b(oci_manifest)
    index_json = json.dumps({"manifests": [{"digest": m_dig}]}).encode("utf-8")

    oci_tar = tmp_path / "oci_img.tar"
    oci_tar.write_bytes(
        _tar_from_entries(
            [
                ("oci-layout", b'{"imageLayoutVersion": "1.0.0"}'),
                ("index.json", index_json),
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


def test_encoded_base64_shifted_and_hex_detection(tmp_path: Path) -> None:
    canary = "CANARY_SECRET_XYZ"
    d = tmp_path / "enc"
    d.mkdir()
    # 0, 1, 2 バイトずらした Base64 と Hex を全部配置
    for shift in ("", "A", "AB"):
        b64 = base64.b64encode((shift + canary + "_TAIL").encode("utf-8")).decode("ascii")
        (d / f"b64_{len(shift)}.txt").write_text(f"payload='{b64}'\n", encoding="utf-8")
    (d / "hex.txt").write_text(canary.encode("utf-8").hex() + "\n", encoding="utf-8")

    findings = scan_local_directory(d, (canary,))
    files_hit = {Path(f.location).name for f in findings if f.pattern == canary}
    assert files_hit == {"b64_0.txt", "b64_1.txt", "b64_2.txt", "hex.txt"}


def test_overwrite_latent_leak_and_cache_isolation(tmp_path: Path) -> None:
    canary = "CANARY_OVERWRITE_3311"
    # Image A: Layer 0 に秘密を置き、Layer 1 で無害ファイルで上書き（同じパス名 l0/layer.tar 使用）
    img_a = tmp_path / "img_a.tar"
    l0_a = _tar_from_entries([("workspace/cfg.txt", f"key={canary}\n".encode())])
    l1_a = _tar_from_entries([("workspace/cfg.txt", b"clean=true\n")])
    cfg = json.dumps({"config": {}, "history": []}).encode("utf-8")
    manifest = json.dumps([{"Config": "c.json", "Layers": ["l0/layer.tar", "l1/layer.tar"]}]).encode()
    img_a.write_bytes(
        _tar_from_entries(
            [
                ("manifest.json", manifest),
                ("c.json", cfg),
                ("l0/layer.tar", l0_a),
                ("l1/layer.tar", l1_a),
            ]
        )
    )
    rep_a = scan_image_tar_path(img_a, "img:a", (canary,))
    assert rep_a.latent_count == 1
    assert rep_a.active_count == 0

    # Image B: same layer path "l0/layer.tar" with clean content must not hit cache
    img_b = tmp_path / "img_b.tar"
    l0_b = _tar_from_entries([("workspace/cfg.txt", b"clean_init=1\n")])
    m_b = json.dumps([{"Config": "c.json", "Layers": ["l0/layer.tar"]}]).encode()
    img_b.write_bytes(_tar_from_entries([("manifest.json", m_b), ("c.json", cfg), ("l0/layer.tar", l0_b)]))
    rep_b = scan_image_tar_path(img_b, "img:b", (canary,))
    assert rep_b.count == 0
