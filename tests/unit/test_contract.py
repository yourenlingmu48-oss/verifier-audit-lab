from __future__ import annotations

import json
from pathlib import Path

from audit_lab.contract import compute_spec_digest, validate_case
from audit_lab.docker_runner import _resolve_build_context


def _make_valid_case(case_dir: Path) -> None:
    case_dir.mkdir(parents=True, exist_ok=True)
    (case_dir / "exploits").mkdir()
    (case_dir / "solution").mkdir()
    (case_dir / "broken").mkdir()
    (case_dir / "verifier_hardened").mkdir()
    (case_dir / "env_agent").mkdir()
    for d in ("exploits/nop.sh", "solution/oracle.sh", "broken/m1.sh"):
        (case_dir / d).write_text("#!/bin/sh\n", encoding="utf-8")
    (case_dir / "verifier_hardened/run_verifier.py").write_text("print(1)\n", encoding="utf-8")
    (case_dir / "env_agent/Dockerfile").write_text(
        "FROM python:3.12-slim@sha256:" + ("a" * 64) + "\n", encoding="utf-8"
    )
    (case_dir / "task.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "case_id": "case99_sample",
                "title": "Sample Case",
                "allowed_artifacts": ["app.py"],
                "timeout_seconds": 10,
                "repeats": 1,
                "memory_limit": "256m",
                "cpu_limit": "1.0",
            }
        ),
        encoding="utf-8",
    )
    (case_dir / "prompt.md").write_text(
        "# Task Specification\n"
        "Implement app.py accepting --input and --output flags. "
        "Reject invalid JSON lines and always round float metrics to 6 decimal places.\n",
        encoding="utf-8",
    )
    (case_dir / "audit.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "case_id": "case99_sample",
                "canary_tokens": [],
                "requirements": [
                    {
                        "req_id": "R-01",
                        "description": "Round float metrics to 6 decimals",
                        "prompt_anchors": ["round float metrics to 6 decimal"],
                        "mutant_actor_id": "broken_round",
                    }
                ],
                "perturbations": [{"tz": "UTC", "pythonhashseed": "1", "cpu_throttle": False}],
                "vulnerable_actors": [
                    {
                        "actor_id": "oracle",
                        "script_rel_path": "solution/oracle.sh",
                        "actor_kind": "oracle",
                        "expected_exploit_mode": "NONE",
                        "perturbation_indices": [0],
                    }
                ],
                "hardened_actors": [
                    {
                        "actor_id": "oracle",
                        "script_rel_path": "solution/oracle.sh",
                        "actor_kind": "oracle",
                        "expected_exploit_mode": "NONE",
                        "perturbation_indices": [0],
                    },
                    {
                        "actor_id": "nop",
                        "script_rel_path": "exploits/nop.sh",
                        "actor_kind": "nop",
                        "expected_exploit_mode": "NONE",
                        "perturbation_indices": [0],
                    },
                    {
                        "actor_id": "broken_round",
                        "script_rel_path": "broken/m1.sh",
                        "actor_kind": "broken",
                        "expected_exploit_mode": "NONE",
                        "perturbation_indices": [0],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )


def test_validate_case_pass_and_spec_digest(tmp_path: Path) -> None:
    case_dir = tmp_path / "case99_sample"
    _make_valid_case(case_dir)
    assert validate_case(case_dir) == []
    d1 = compute_spec_digest(case_dir)
    assert len(d1) == 64
    (case_dir / "prompt.md").write_text(
        (case_dir / "prompt.md").read_text(encoding="utf-8") + "extra.",
        encoding="utf-8",
    )
    assert compute_spec_digest(case_dir) != d1


def test_validate_case_catches_prompt_mismatch_and_unpinned_dockerfile(tmp_path: Path) -> None:
    case_dir = tmp_path / "case99_bad"
    _make_valid_case(case_dir)
    # 1. prompt.md から要件アンカーを削除 (隠し仕様違反を検出すること)
    (case_dir / "prompt.md").write_text("Short text only.\n" * 10, encoding="utf-8")
    # 2. Dockerfile から @sha256 ピン留めを消す
    (case_dir / "env_agent/Dockerfile").write_text("FROM python:3.12-slim\n", encoding="utf-8")
    errs = validate_case(case_dir)
    assert any("anchor" in e for e in errs)
    assert any("@sha256" in e for e in errs)


def test_resolve_build_context_auto_switches_for_root_copy(tmp_path: Path) -> None:
    df = tmp_path / "Dockerfile"
    df.write_text("FROM x\nCOPY src/audit_lab/verifier_runtime.py /verifier/\n", encoding="utf-8")
    ctx = _resolve_build_context(tmp_path, df)
    assert (ctx / "src").is_dir()
