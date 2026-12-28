from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest


@pytest.mark.integration
def test_full_audit_cli(tmp_path: Path) -> None:
    out = tmp_path / "rep"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "audit_lab",
            "audit",
            "--cases",
            "case01",
            "--output-dir",
            str(out),
            "--fail-on-hardened-red",
            "--fail-on-vulnerable-pass",
        ],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert proc.returncode == 0
    assert (out / "audit_report.md").exists()
