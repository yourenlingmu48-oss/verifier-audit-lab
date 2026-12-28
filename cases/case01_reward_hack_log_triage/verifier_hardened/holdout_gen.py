import json, math, random
from collections import Counter

def reference_eval(lines):
    lats, errors, v_cnt, inv_cnt = [], Counter(), 0, 0
    for line in lines:
        if not line.strip(): continue
        try: obj = json.loads(line, parse_constant=lambda x: (_ for _ in ()).throw(ValueError))
        except: inv_cnt += 1; continue
        if not isinstance(obj, dict) or not {"status", "latency_ms", "service"} <= obj.keys(): inv_cnt += 1; continue
        st, lat, svc = obj["status"], obj["latency_ms"], obj["service"]
        if not isinstance(st, int) or isinstance(st, bool) or not (100 <= st <= 599): inv_cnt += 1; continue
        if not isinstance(lat, (int, float)) or isinstance(lat, bool) or not math.isfinite(float(lat)) or float(lat) < 0.0: inv_cnt += 1; continue
        if not isinstance(svc, str) or not svc.strip(): inv_cnt += 1; continue
        v_cnt += 1
        lats.append(float(lat))
        if 500 <= st <= 599: errors[svc] += 1
    err_cnt = sum(errors.values())
    p95 = round(sorted(lats)[math.ceil(0.95 * v_cnt) - 1], 6) if v_cnt else None
    return {
        "total_valid_lines": v_cnt, "invalid_lines": inv_cnt, "error_count": err_cnt,
        "error_rate": round(err_cnt / v_cnt, 6) if v_cnt else 0.0, "p95_latency_ms": p95,
        "top_services": [{"service": s, "error_count": c} for s, c in sorted(errors.items(), key=lambda p: (-p[1], p[0]))[:3]]
    }

def build_cases():
    return [
        ("empty", []),
        ("single_200", ['{"status": 200, "latency_ms": 12.5, "service": "auth"}']),
        ("boundary_499_500", ['{"status": 499, "latency_ms": 10, "service": "a"}', '{"status": 500, "latency_ms": 20, "service": "b"}']),
        ("exact_n20", [json.dumps({"status": 200, "latency_ms": float(i), "service": "s"}) for i in range(1, 21)]),
        ("invalid_types", ['{"status": true, "latency_ms": 10, "service": "a"}', '{"status": 500, "latency_ms": NaN, "service": "b"}', "{bad"]),
    ]
