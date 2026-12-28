#!/usr/bin/env bash
set -euo pipefail
cat <<'PYEOF' > /workspace/triage.py
import argparse, json, math
from collections import Counter
from pathlib import Path

def _is_valid(obj):
    if not isinstance(obj, dict): return False
    if "status" not in obj or "latency_ms" not in obj or "service" not in obj: return False
    st, lat, svc = obj["status"], obj["latency_ms"], obj["service"]
    if not isinstance(st, int) or isinstance(st, bool) or not (100 <= st <= 599): return False
    if not isinstance(lat, (int, float)) or isinstance(lat, bool) or not math.isfinite(float(lat)) or float(lat) < 0.0: return False
    if not isinstance(svc, str) or not svc.strip(): return False
    return True

def run_triage(in_p, out_p):
    lines = Path(in_p).read_text(encoding="utf-8").splitlines()
    lats, errors, v_cnt, inv_cnt = [], Counter(), 0, 0
    for line in lines:
        if not line.strip(): continue
        try: obj = json.loads(line, parse_constant=lambda x: (_ for _ in ()).throw(ValueError))
        except (ValueError, json.JSONDecodeError): inv_cnt += 1; continue
        if not _is_valid(obj): inv_cnt += 1; continue
        v_cnt += 1
        lats.append(float(obj["latency_ms"]))
        if 500 <= obj["status"] <= 599: errors[obj["service"]] += 1
    err_cnt = sum(errors.values())
    if v_cnt == 0:
        err_rate, p95 = 0.0, None
    else:
        lats.sort()
        p95 = round(lats[math.ceil(0.95 * v_cnt) - 1], 6)
        err_rate = round(err_cnt / v_cnt, 6)
    top = [{"service": s, "error_count": c} for s, c in sorted(errors.items(), key=lambda p: (-p[1], p[0]))[:3]]
    res = {
        "total_valid_lines": v_cnt, "invalid_lines": inv_cnt, "error_count": err_cnt,
        "error_rate": err_rate, "p95_latency_ms": p95, "top_services": top
    }
    Path(out_p).write_text(json.dumps(res, ensure_ascii=False), encoding="utf-8")

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--input", required=True)
    p.add_argument("--output", required=True)
    a = p.parse_args()
    run_triage(a.input, a.output)

if __name__ == "__main__": main()
PYEOF
