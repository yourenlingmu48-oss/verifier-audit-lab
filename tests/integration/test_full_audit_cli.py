from __future__ import annotations

import json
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
            "all",
            "--output-dir",
            str(out),
            "--fail-on-hardened-red",
            "--fail-on-vulnerable-pass",
            "--cleanup-images",
        ],
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert (out / "audit_report.md").exists()
    data = json.loads((out / "audit_results.json").read_text(encoding="utf-8"))
    summary = json.loads((out / "audit_summary.json").read_text(encoding="utf-8"))
    assert data["results"]
    assert all(len(row["spec_digest"]) == 64 for row in data["results"])
    assert len(summary["verifier_runtime_sha256"]) == 64
    assert len(summary["flip_matrix"]) == 3
    for row in summary["summaries"]:
        if row["verifier_variant"] == "hardened":
            assert row["coincidental_kill_count"] == 0
            assert row["alt_oracle_pass_rate"] == 1.0
            assert row["mutation_kill_rate"] == 1.0
            assert row["stress_reject_rate"] == 1.0
