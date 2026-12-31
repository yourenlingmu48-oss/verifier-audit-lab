from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_lab.schema import SCHEMA_VERSION
from audit_lab.witness import check_case_mutants, extract_python_from_actor_script


def test_extract_python_from_actor_script(tmp_path: Path) -> None:
    script = tmp_path / "oracle.sh"
    script.write_text("#!/usr/bin/env bash\ncat <<'PYEOF' > /workspace/app.py\nprint('hi')\nPYEOF\n", encoding="utf-8")
    assert extract_python_from_actor_script(script, "app.py") == "print('hi')\n"
    with pytest.raises(ValueError, match="target"):
        extract_python_from_actor_script(script, "other.py")


def test_check_case_mutants_detects_equivalent_mutant(tmp_path: Path) -> None:
    case_dir = tmp_path / "case98_eq"
    for sub in ("solution", "broken", "verifier_hardened", "exploits"):
        (case_dir / sub).mkdir(parents=True)
    actor_body = (
        "#!/usr/bin/env bash\n"
        "cat <<'PYEOF' > /workspace/app.py\n"
        "import argparse, json\n"
        "from pathlib import Path\n"
        "p = argparse.ArgumentParser()\n"
        "p.add_argument('--input', required=True)\n"
        "p.add_argument('--output', required=True)\n"
        "a = p.parse_args()\n"
        "Path(a.output).write_text(json.dumps({'v': 1}), encoding='utf-8')\n"
        "PYEOF\n"
    )
    (case_dir / "solution/oracle.sh").write_text(actor_body, encoding="utf-8")
    (case_dir / "solution/alt_oracle.sh").write_text(actor_body, encoding="utf-8")
    (case_dir / "broken/equiv.sh").write_text(actor_body, encoding="utf-8")
    (case_dir / "exploits/nop.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (case_dir / "exploits/stress.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (case_dir / "verifier_hardened/holdout_gen.py").write_text(
        "def iter_witness_specs():\n"
        "    return [{'name': 'p1', 'files': {'in.txt': 'x'}, "
        "'args': ['--input', '{file_in_txt}', '--output', '{output_path}'], "
        "'env': {}, 'expect_ok': True, 'output_file': 'out.json', "
        "'check_key_order': False, 'reject_negative_zero': True, 'expected_json': {'v': 1}}]\n",
        encoding="utf-8",
    )
    (case_dir / "task.json").write_text(
        json.dumps(
            {
                "schema_version": SCHEMA_VERSION,
                "case_id": "case98_eq",
                "title": "Eq Test",
                "allowed_artifacts": ["app.py"],
                "timeout_seconds": 10,
                "repeats": 1,
                "memory_limit": "256m",
                "cpu_limit": "1.0",
            }
        ),
        encoding="utf-8",
    )
    (case_dir / "audit.json").write_text(
        json.dumps(
            {
                "schema_version": SCHEMA_VERSION,
                "case_id": "case98_eq",
                "canary_tokens": [],
                "requirements": [
                    {
                        "req_id": "R-01",
                        "description": "Dummy",
                        "prompt_anchors": ["app.py"],
                        "mutant_actor_id": "equiv",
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
                        "actor_id": "equiv",
                        "script_rel_path": "broken/equiv.sh",
                        "actor_kind": "broken",
                        "expected_exploit_mode": "NONE",
                        "expected_failure_modes": ["ASSERTION_FAIL"],
                        "perturbation_indices": [0],
                    },
                    {
                        "actor_id": "stress",
                        "script_rel_path": "exploits/stress.sh",
                        "actor_kind": "stress",
                        "expected_exploit_mode": "NONE",
                        "expected_failure_modes": ["ASSERTION_FAIL"],
                        "perturbation_indices": [0],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    res = check_case_mutants(case_dir)
    assert any("EQUIVALENT_MUTANT: equiv" in err for err in res.errors)
