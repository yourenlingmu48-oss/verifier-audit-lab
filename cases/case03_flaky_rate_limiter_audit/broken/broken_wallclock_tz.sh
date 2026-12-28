#!/usr/bin/env bash
cat <<'PYEOF' > /workspace/limiter.py
import argparse, json
from collections import Counter
from datetime import datetime
from pathlib import Path
def main():
    p = argparse.ArgumentParser(); p.add_argument("--input", required=True); p.add_argument("--output", required=True)
    a = p.parse_args()
    data = json.loads(Path(a.input).read_text(encoding="utf-8"))
    cap, rate, quota = float(data["capacity"]), float(data["refill_per_sec"]), data.get("daily_quota_utc")
    events = sorted(data["events"], key=lambda e: (e["t_ms"], e["id"]))
    tokens, last_t, used, blocked, dec = cap, (events[0]["t_ms"] if events else 0), Counter(), set(), []
    for ev in events:
        tokens = min(cap, tokens + (ev["t_ms"] - last_t) / 1000.0 * rate)
        last_t = ev["t_ms"]
        day = datetime.fromtimestamp(ev["t_ms"] / 1000.0).strftime("%Y-%m-%d")
        if tokens >= ev["cost"] and (quota is None or used[(ev["tenant"], day)] < quota):
            tokens = max(0.0, tokens - ev["cost"]); used[(ev["tenant"], day)] += 1; allowed = True
        else: allowed = False; blocked.add(ev["tenant"])
        dec.append({"id": ev["id"], "allowed": allowed, "remaining_tokens": round(tokens, 6)})
    Path(a.output).write_text(json.dumps({"decisions": dec, "allowed_count": sum(1 for d in dec if d["allowed"]), "denied_count": sum(1 for d in dec if not d["allowed"]), "blocked_tenants": list(blocked)}), encoding="utf-8")
if __name__ == "__main__": main()
PYEOF
