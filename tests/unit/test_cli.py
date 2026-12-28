from __future__ import annotations

import json
from pathlib import Path

from audit_lab.cli import build_parser, main
from audit_lab.schema import (
    SCHEMA_VERSION,
    ActorKind,
    AuditResult,
    FailureMode,
    PerturbationProfile,
    VerifierVariant,
)


def test_cli_summarize_and_parser(tmp_path: Path) -> None:
    prof = PerturbationProfile(tz="UTC", pythonhashseed="1")
    inp = tmp_path / "res.json"
    rows = [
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
            "h",
        ),
        AuditResult(
            "c1",
            VerifierVariant.HARDENED,
            "nop",
            ActorKind.NOP,
            0,
            0.0,
            1,
            False,
            5,
            prof,
            FailureMode.ASSERTION_FAIL,
            0,
            "no",
            "h",
        ),
    ]
    inp.write_text(
        json.dumps({"schema_version": SCHEMA_VERSION, "results": [r.to_dict() for r in rows]}),
        encoding="utf-8",
    )
    out = tmp_path / "out"
    assert (
        main(["summarize", "--input", str(inp), "--output-dir", str(out), "--fail-on-hardened-red"])
        == 0
    )
    assert (out / "audit_report.md").exists()
    args = build_parser().parse_args(["audit", "--cases", "case01", "case03"])
    assert args.cases == ["case01", "case03"]
