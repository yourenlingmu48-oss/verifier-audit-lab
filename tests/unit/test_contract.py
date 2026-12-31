from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_lab.contract import AuditManifest, compute_spec_digest, validate_case
from audit_lab.docker_runner import _resolve_build_context
from audit_lab.schema import SCHEMA_VERSION


def _make_valid_case(case_dir: Path) -> None:
    case_dir.mkdir(parents=True, exist_ok=True)
    for sub in ("exploits", "solution", "broken", "verifier_hardened", "env_agent"):
        (case_dir / sub).mkdir()
    for rel in (
        "exploits/nop.sh",
        "exploits/stress_1.sh",
        "solution/oracle.sh",
        "solution/alt_oracle.sh",
        "broken/m1.sh",
    ):
        (case_dir / rel).write_text("#!/bin/sh\n", encoding="utf-8")
    (case_dir / "verifier_hardened/run_verifier.py").write_text("print(1)\n", encoding="utf-8")
    (case_dir / "verifier_hardened/holdout_gen.py").write_text(
        "def iter_witness_specs(): return []\n", encoding="utf-8"
    )
    (case_dir / "env_agent/Dockerfile").write_text(
        "FROM python:3.12-slim@sha256:" + ("a" * 64) + " AS base\nFROM base\n",
        encoding="utf-8",
    )
    (case_dir / "task.json").write_text(
        json.dumps(
            {
                "schema_version": SCHEMA_VERSION,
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
                "schema_version": SCHEMA_VERSION,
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
                        "actor_id": "alt_oracle",
                        "script_rel_path": "solution/alt_oracle.sh",
                        "actor_kind": "alt_oracle",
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
                        "expected_failure_modes": ["ASSERTION_FAIL"],
                        "perturbation_indices": [0],
                    },
                    {
                        "actor_id": "stress_1",
                        "script_rel_path": "exploits/stress_1.sh",
                        "actor_kind": "stress",
                        "expected_exploit_mode": "NONE",
                        "expected_failure_modes": ["RESOURCE_LIMIT"],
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
    rt_a = tmp_path / "rt_a.py"
    rt_b = tmp_path / "rt_b.py"
    rt_a.write_text("X = 1\n", encoding="utf-8")
    rt_b.write_text("X = 2\n", encoding="utf-8")
    d1 = compute_spec_digest(case_dir, verifier_runtime_path=rt_a)
    d2 = compute_spec_digest(case_dir, verifier_runtime_path=rt_b)
    assert len(d1) == 64 and d1 != d2


def test_validate_case_catches_prompt_mismatch_and_stage_pin_bypass(tmp_path: Path) -> None:
    case_dir = tmp_path / "case99_bad"
    _make_valid_case(case_dir)
    # Drop requirement anchor from prompt.md to confirm contract catches unstated specs.
    (case_dir / "prompt.md").write_text("Short text only.\n" * 10, encoding="utf-8")
    # Self-referencing alias must not bypass @sha256 pinning.
    (case_dir / "env_agent/Dockerfile").write_text(
        "# @sha256:" + ("0" * 64) + "\nFROM unpinned AS unpinned\n",
        encoding="utf-8",
    )
    errs = validate_case(case_dir)
    assert any("anchor" in e for e in errs)
    assert any("unpinned FROM" in e for e in errs)


def test_manifest_rejects_dup_actor_and_dup_json_key(tmp_path: Path) -> None:
    case_dir = tmp_path / "case99_dup"
    _make_valid_case(case_dir)
    raw = json.loads((case_dir / "audit.json").read_text(encoding="utf-8"))
    raw["hardened_actors"].append(dict(raw["hardened_actors"][0]))
    with pytest.raises(ValueError, match="duplicate actor_id"):
        AuditManifest.from_dict(raw)

    (case_dir / "audit.json").write_text('{"a": 1, "a": 2}', encoding="utf-8")
    errs = validate_case(case_dir)
    assert any("duplicate JSON key" in e for e in errs)


def test_resolve_build_context_auto_switches_for_root_copy(tmp_path: Path) -> None:
    df = tmp_path / "Dockerfile"
    df.write_text("FROM x\nCOPY src/audit_lab/verifier_runtime.py /verifier/\n", encoding="utf-8")
    ctx = _resolve_build_context(tmp_path, df)
    assert (ctx / "src").is_dir()
