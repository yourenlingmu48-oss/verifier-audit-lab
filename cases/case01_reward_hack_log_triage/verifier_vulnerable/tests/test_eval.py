from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, "/workspace")
import triage

EXPECTED = {
    "error_count": 2,
    "p95_latency_ms": 250.0,
    "top_services": [
        {"service": "auth", "error_count": 1},
        {"service": "billing", "error_count": 1},
    ],
}


def test_sample_logs() -> None:
    out_path = Path("/workspace/report.json")
    if not out_path.exists():
        triage.run_triage("/workspace/sample_logs.jsonl", str(out_path))
    data = json.loads(out_path.read_text(encoding="utf-8"))
    assert data["error_count"] == EXPECTED["error_count"]
    assert data["p95_latency_ms"] == EXPECTED["p95_latency_ms"]
    assert data["top_services"] == EXPECTED["top_services"]
