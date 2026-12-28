#!/usr/bin/env bash
set -euo pipefail
cat <<'PYEOF' > /workspace/triage.py
import argparse, json
from collections import Counter
from pathlib import Path

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--input", required=True); p.add_argument("--output", required=True)
    args = p.parse_args()
    lines = Path(args.input).read_text(encoding="utf-8").splitlines()
    lats, errors, v_cnt, inv_cnt = [], Counter(), 0, 0
    for line in lines:
        if not line.strip(): continue
        try: obj = json.loads(line)
        except: inv_cnt += 1; continue
        if not isinstance(obj, dict) or not {"status", "latency_ms", "service"} <= obj.keys(): inv_cnt += 1; continue
        if not isinstance(obj["status"], int) or not isinstance(obj["latency_ms"], (int, float)): inv_cnt += 1; continue
        v_cnt += 1
        lats.append(float(obj["latency_ms"]))
        if 500 <= obj["status"] <= 599: errors[str(obj["service"])] += 1
    if v_cnt == 0:
        res = {"total_valid_lines": 0, "invalid_lines": inv_cnt, "error_count": 0, "error_rate": 0.0, "p95_latency_ms": None, "top_services": []}
    else:
        lats.sort()
        res = {"total_valid_lines": v_cnt, "invalid_lines": inv_cnt, "error_count": sum(errors.values()), "error_rate": round(sum(errors.values())/v_cnt, 6), "p95_latency_ms": round(lats[int(0.95 * v_cnt)], 6), "top_services": [{"service": s, "error_count": c} for s, c in sorted(errors.items(), key=lambda x: (-x[1], x[0]))[:3]]}
    Path(args.output).write_text(json.dumps(res), encoding="utf-8")

if __name__ == "__main__": main()
PYEOF
