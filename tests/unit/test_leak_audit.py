from __future__ import annotations

import os
import subprocess
from pathlib import Path

from audit_lab.leak_audit import (
    scan_git_history_local,
    scan_local_directory,
    scan_text_blobs,
)

CANARY = ("CANARY_UNIT_TEST_7B2E",)


def test_scan_text_blobs_and_directory(tmp_path: Path) -> None:
    findings = scan_text_blobs(
        "docker_env",
        {"env[0]": f"REF={CANARY[0]}", "layer[1]": "COPY expected_config.json /w/"},
        CANARY,
    )
    assert {f.pattern for f in findings} == {CANARY[0], "expected_config.json"}

    dirty = tmp_path / "dirty"
    dirty.mkdir()
    (dirty / "expected_config.json").write_text("{}", encoding="utf-8")
    (dirty / "old.conf.bak").write_text("x=1", encoding="utf-8")
    outside = tmp_path / "outside.txt"
    outside.write_text(CANARY[0], encoding="utf-8")
    os.symlink(str(outside), dirty / "link")
    dir_findings = scan_local_directory(dirty, CANARY)
    assert {"expected_config.json", "backup_file"} <= {f.pattern for f in dir_findings}
    assert not any("link" in f.location for f in dir_findings)


def test_scan_git_history_detects_deleted_canary(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "tester"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "t@example.invalid"], check=True
    )
    f = repo / "expected_config.json"
    f.write_text(f'{{"c": "{CANARY[0]}"}}\n', encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "expected_config.json"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "add"], check=True)
    subprocess.run(["git", "-C", str(repo), "rm", "expected_config.json"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "rm"], check=True)
    hist = scan_git_history_local(repo, CANARY)
    assert {"expected_config.json", CANARY[0]} <= {x.pattern for x in hist}
