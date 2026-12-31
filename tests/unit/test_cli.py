from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from audit_lab.cli import build_parser, main
from audit_lab.oci_scan import LeakFinding, LeakReport
from audit_lab.schema import (
    SCHEMA_VERSION,
    ActorKind,
    AuditResult,
    FailureMode,
    PerturbationProfile,
    VerifierVariant,
)


def _mk_row(
    actor_id: str,
    kind: ActorKind,
    reward: float,
    mode: FailureMode,
    *,
    variant: VerifierVariant = VerifierVariant.HARDENED,
    expected: tuple[FailureMode, ...] = (),
) -> AuditResult:
    prof = PerturbationProfile(tz="UTC", pythonhashseed="1")
    return AuditResult(
        "c1",
        variant,
        actor_id,
        kind,
        0,
        reward,
        0 if reward == 1.0 else 1,
        False,
        5,
        prof,
        mode,
        0,
        "test",
        "h",
        expected_failure_modes=expected,
    )


def test_cli_summarize_and_parser(tmp_path: Path) -> None:
    inp = tmp_path / "res.json"
    rows = [
        _mk_row("oracle", ActorKind.ORACLE, 1.0, FailureMode.NONE, variant=VerifierVariant.VULNERABLE),
        _mk_row("oracle", ActorKind.ORACLE, 1.0, FailureMode.NONE),
        _mk_row("alt_oracle", ActorKind.ALT_ORACLE, 1.0, FailureMode.NONE),
        _mk_row("nop", ActorKind.NOP, 0.0, FailureMode.ASSERTION_FAIL),
        _mk_row(
            "broken_1",
            ActorKind.BROKEN,
            0.0,
            FailureMode.ASSERTION_FAIL,
            expected=(FailureMode.ASSERTION_FAIL,),
        ),
        _mk_row(
            "stress_1",
            ActorKind.STRESS,
            0.0,
            FailureMode.RESOURCE_LIMIT,
            expected=(FailureMode.RESOURCE_LIMIT,),
        ),
    ]
    inp.write_text(
        json.dumps({"schema_version": SCHEMA_VERSION, "results": [r.to_dict() for r in rows]}),
        encoding="utf-8",
    )
    out = tmp_path / "out"
    rc = main(["summarize", "--input", str(inp), "--output-dir", str(out), "--fail-on-hardened-red"])
    assert rc == 0
    assert (out / "audit_report.md").exists()
    summary = json.loads((out / "audit_summary.json").read_text(encoding="utf-8"))
    assert "flip_matrix" in summary
    assert summary["flip_matrix"][0]["both_pass"] == ["oracle"]

    args = build_parser().parse_args(["audit", "--cases", "case01", "case03"])
    assert args.cases == ["case01", "case03"]


def test_cli_summarize_error_paths(tmp_path: Path) -> None:
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not json", encoding="utf-8")
    assert main(["summarize", "--input", str(bad_json), "--output-dir", str(tmp_path / "o1")]) == 1

    bad_schema = tmp_path / "bad_schema.json"
    bad_schema.write_text(json.dumps({"schema_version": "9.9", "results": []}), encoding="utf-8")
    assert main(["summarize", "--input", str(bad_schema), "--output-dir", str(tmp_path / "o2")]) == 1

    empty_list = tmp_path / "empty.json"
    empty_list.write_text(json.dumps([]), encoding="utf-8")
    assert main(["summarize", "--input", str(empty_list), "--output-dir", str(tmp_path / "o3")]) == 1

    valid = tmp_path / "valid.json"
    row = _mk_row("oracle", ActorKind.ORACLE, 1.0, FailureMode.NONE)
    valid.write_text(json.dumps({"schema_version": SCHEMA_VERSION, "results": [row.to_dict()]}), encoding="utf-8")
    assert main(["summarize", "--input", str(valid), "--min-oracle-runs", "0"]) == 1


def test_cli_validate_ablation_and_scan_leaks(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["validate", "--cases", "all", "--check-mutants"]) == 0
    val_out = capsys.readouterr().out
    assert "[OK] case01_reward_hack_log_triage" in val_out
    assert "[OK] case02_answer_leak_config_migrator" in val_out
    assert "[OK] case03_flaky_rate_limiter_audit" in val_out
    assert "witnessed" in val_out

    assert main(["ablation", "--fail-on-ineffective"]) == 0
    assert "process_group_killpg" in capsys.readouterr().out

    fake_report = LeakReport(
        image_tag="demo:1",
        findings=(
            LeakFinding(
                source="layer_latent",
                location="/ans.txt",
                pattern="CANARY_1",
                snippet="snip",
                exposure="latent",
            ),
            LeakFinding(
                source="scan_limit",
                location="l0/layer.tar",
                pattern="SCAN_LIMIT_EXCEEDED",
                snippet="limit",
                exposure="limit",
            ),
        ),
    )
    with patch("audit_lab.cli.audit_image_leaks", return_value=fake_report):
        rc = main(["scan-leaks", "--image", "demo:1", "--fail-on-findings"])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["latent_count"] == 1
    assert payload["limit_count"] == 1
    assert payload["active_count"] == 0
