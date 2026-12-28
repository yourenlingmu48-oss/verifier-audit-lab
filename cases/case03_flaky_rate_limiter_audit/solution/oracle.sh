#!/usr/bin/env bash
set -euo pipefail
cat <<'PYEOF' > /workspace/limiter.py
import argparse, json, math, sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--input", required=True); p.add_argument("--output", required=True)
    args = p.parse_args()
    try: data = json.loads(Path(args.input).read_text(encoding="utf-8"))
    except: sys.exit(1)
    cap, rate, quota = float(data["capacity"]), float(data["refill_per_sec"]), data.get("daily_quota_utc")
    events = sorted(data["events"], key=lambda e: (int(e["t_ms"]), str(e["id"])))
    tokens, last_t = cap, (events[0]["t_ms"] if events else 0)
    used, blocked, decisions = Counter(), set(), []
    for ev in events:
        t_ms, cost, tenant = int(ev["t_ms"]), float(ev["cost"]), str(ev["tenant"])
        tokens = min(cap, tokens + (t_ms - last_t) / 1000.0 * rate)
        last_t = t_ms
        day = datetime.fromtimestamp(t_ms / 1000.0, tz=timezone.utc).strftime("%Y-%m-%d")
        if tokens + 1e-9 >= cost and (quota is None or used[(tenant, day)] < quota):
            tokens = max(0.0, tokens - cost)
            used[(tenant, day)] += 1
            allowed = True
        else:
            allowed = False
            blocked.add(tenant)
        rem = round(tokens, 6)
        decisions.append({"id": str(ev["id"]), "allowed": allowed, "remaining_tokens": 0.0 if rem == 0.0 else rem})
    out = {
        "decisions": decisions, "allowed_count": sum(1 for d in decisions if d["allowed"]),
        "denied_count": sum(1 for d in decisions if not d["allowed"]), "blocked_tenants": sorted(blocked)
    }
    Path(args.output).write_text(json.dumps(out), encoding="utf-8")

if __name__ == "__main__": main()
PYEOF
