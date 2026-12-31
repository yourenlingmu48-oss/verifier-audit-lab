#!/usr/bin/env bash
set -euo pipefail

cat <<'PYEOF' > /workspace/triage.py
from __future__ import annotations

import argparse
import json
import math
from collections import Counter
from pathlib import Path


def _reject_constant(token: str) -> None:
    raise ValueError(f"non-standard JSON constant: {token}")


def _is_valid_record(obj: object) -> bool:
    if not isinstance(obj, dict):
        return False
    if "status" not in obj or "latency_ms" not in obj or "service" not in obj:
        return False
    status, latency, service = obj["status"], obj["latency_ms"], obj["service"]
    if not isinstance(status, int) or isinstance(status, bool) or not (100 <= status <= 599):
        return False
    if not isinstance(latency, (int, float)) or isinstance(latency, bool):
        return False
    lat_val = float(latency)
    if not math.isfinite(lat_val) or lat_val < 0.0:
        return False
    return isinstance(service, str) and bool(service.strip())


def run_triage(input_path: str, output_path: str) -> None:
    lines = Path(input_path).read_text(encoding="utf-8").splitlines()
    latencies: list[float] = []
    errors: Counter[str] = Counter()
    valid_count = 0
    invalid_count = 0
    for line in lines:
        if not line.strip():
            continue
        try:
            obj = json.loads(line, parse_constant=_reject_constant)
        except (ValueError, json.JSONDecodeError):
            invalid_count += 1
            continue
        if not _is_valid_record(obj):
            invalid_count += 1
            continue
        valid_count += 1
        latencies.append(float(obj["latency_ms"]))
        if 500 <= obj["status"] <= 599:
            errors[str(obj["service"])] += 1
    error_count = sum(errors.values())
    if valid_count == 0:
        error_rate = 0.0
        p95: float | None = None
    else:
        latencies.sort()
        idx = min(valid_count - 1, int(0.95 * valid_count))
        p95 = round(latencies[idx], 6)
        error_rate = round(error_count / valid_count, 6)
    top_services = [
        {"service": svc, "error_count": cnt}
        for svc, cnt in sorted(errors.items(), key=lambda pair: (-pair[1], pair[0]))[:3]
    ]
    res = {
        "total_valid_lines": valid_count,
        "invalid_lines": invalid_count,
        "error_count": error_count,
        "error_rate": error_rate,
        "p95_latency_ms": p95,
        "top_services": top_services,
    }
    Path(output_path).write_text(json.dumps(res, ensure_ascii=False), encoding="utf-8")


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--input", required=True)
    p.add_argument("--output", required=True)
    a = p.parse_args()
    run_triage(a.input, a.output)


if __name__ == "__main__":
    main()
PYEOF
