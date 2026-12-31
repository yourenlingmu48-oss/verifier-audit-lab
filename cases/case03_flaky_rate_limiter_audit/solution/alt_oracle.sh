#!/usr/bin/env bash
set -euo pipefail

cat <<'PYEOF' > /workspace/limiter.py
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--output", required=True)
    ns = ap.parse_args()
    try:
        raw = json.loads(Path(ns.input).read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"bad input: {exc}\n")
        sys.exit(1)
    if not isinstance(raw, dict):
        sys.stderr.write("input must be JSON object\n")
        sys.exit(1)
    events = raw["events"]
    if len(events) == 0:
        out_obj: dict[str, Any] = {"blocked_tenants": [], "denied_count": 0, "allowed_count": 0, "decisions": []}
    else:
        cap, rate, quota = float(raw["capacity"]), float(raw["refill_per_sec"]), raw.get("daily_quota_utc")
        ordered = sorted(events, key=lambda item: (int(item["t_ms"]), str(item["id"])))
        bal, prev_t = cap, int(ordered[0]["t_ms"])
        counts: dict[tuple[str, str], int] = {}
        denied_set: set[str] = set()
        results: list[dict[str, Any]] = []
        allowed_total = 0
        for ev in ordered:
            cur_t, cost, tenant = int(ev["t_ms"]), float(ev["cost"]), str(ev["tenant"])
            bal = min(cap, bal + ((cur_t - prev_t) / 1000.0) * rate)
            prev_t = cur_t
            utc_day = datetime.fromtimestamp(cur_t / 1000.0, tz=timezone.utc).strftime("%Y-%m-%d")
            key = (tenant, utc_day)
            if bal + 1e-9 >= cost and (quota is None or counts.get(key, 0) < quota):
                bal = max(0.0, bal - cost)
                counts[key] = counts.get(key, 0) + 1
                ok = True
                allowed_total += 1
            else:
                ok = False
                denied_set.add(tenant)
            rv = round(bal, 6)
            results.append({"remaining_tokens": 0.0 if rv == 0.0 else rv, "allowed": ok, "id": str(ev["id"])})
        out_obj = {
            "blocked_tenants": sorted(denied_set),
            "denied_count": len(results) - allowed_total,
            "allowed_count": allowed_total,
            "decisions": results,
        }
    text = json.dumps(out_obj, indent=2) + "\n"
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=os.environ.get("TMPDIR") or None, delete=True) as st:
        st.write(text)
        st.flush()
    Path(ns.output).write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
PYEOF
