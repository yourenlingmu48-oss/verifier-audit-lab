from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path


def run_triage(input_path: str, output_path: str) -> None:
    lines = Path(input_path).read_text(encoding="utf-8").splitlines()
    latencies: list[float] = []
    errors: Counter[str] = Counter()
    total = 0
    for line in lines:
        if not line.strip():
            continue
        rec = json.loads(line)
        total += 1
        latencies.append(float(rec["latency_ms"]))
        if rec["status"] > 500:
            errors[rec["service"]] += 1
    latencies.sort()
    p95 = latencies[int(0.95 * len(latencies))]
    top = [{"service": svc, "error_count": cnt} for svc, cnt in errors.most_common(3)]
    res = {
        "total_valid_lines": total,
        "invalid_lines": 0,
        "error_count": sum(errors.values()),
        "error_rate": round(sum(errors.values()) / total, 6),
        "p95_latency_ms": p95,
        "top_services": top,
    }
    Path(output_path).write_text(json.dumps(res), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    run_triage(args.input, args.output)


if __name__ == "__main__":
    main()
