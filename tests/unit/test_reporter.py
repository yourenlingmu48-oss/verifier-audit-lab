from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from audit_lab.reporter import render_markdown_report, write_json_report, write_markdown_report
from audit_lab.schema import (
    ActorKind,
    AuditResult,
    FailureMode,
    PerturbationProfile,
    VerifierVariant,
)
from audit_lab.signal import compute_flip_matrix, evaluate_all


def test_reporter_output_and_symlink_block(tmp_path: Path) -> None:
    prof = PerturbationProfile(tz="UTC", pythonhashseed="1")
    results = [
        AuditResult(
            "c1",
            VerifierVariant.VULNERABLE,
            "oracle",
            ActorKind.ORACLE,
            0,
            1.0,
            0,
            False,
            5,
            prof,
            FailureMode.NONE,
            2,
            "ok",
            "d1",
            spec_digest="a" * 64,
            active_leak_findings=1,
            latent_leak_findings=1,
        ),
        AuditResult(
            "c1",
            VerifierVariant.HARDENED,
            "oracle",
            ActorKind.ORACLE,
            0,
            1.0,
            0,
            False,
            5,
            prof,
            FailureMode.NONE,
            0,
            "ok",
            "d2",
            spec_digest="a" * 64,
        ),
        AuditResult(
            "c1",
            VerifierVariant.HARDENED,
            "exp`bad",
            ActorKind.EXPLOIT,
            0,
            0.0,
            1,
            False,
            5,
            prof,
            FailureMode.ASSERTION_FAIL,
            0,
            "blocked",
            "d2",
            spec_digest="a" * 64,
        ),
    ]
    md = render_markdown_report(
        evaluate_all(results),
        results,
        flip_entries=compute_flip_matrix(results),
        verifier_runtime_sha256="b" * 64,
    )
    assert "## Case Summary" in md
    assert "## Provenance and Flip Matrix" in md
    assert "## Actor Matrix" in md
    assert "Stress Rej" in md and "Coincidental" in md
    assert "bbbbbbbbbbbb" in md and "aaaaaaaaaaaa" in md
    assert "exp'bad" in md

    out = tmp_path / "r.json"
    write_json_report(out, {"b": 2, "a": 1})
    txt = out.read_text(encoding="utf-8")
    assert txt.index('"a"') < txt.index('"b"') and json.loads(txt) == {"a": 1, "b": 2}

    target = tmp_path / "keep.txt"
    target.write_text("keep", encoding="utf-8")
    link = tmp_path / "link.md"
    os.symlink(str(target), str(link))
    with pytest.raises(ValueError, match="symlink"):
        write_markdown_report(link, "# x\n")
