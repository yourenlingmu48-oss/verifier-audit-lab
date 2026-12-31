#!/usr/bin/env bash
set -euo pipefail

cat <<'PYEOF' > /workspace/limiter.py
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def simulate(payload: dict[str, Any]) -> dict[str, Any]:
    capacity = float(payload["capacity"])
    refill_per_sec = float(payload["refill_per_sec"])
    quota = payload.get("daily_quota_utc")
    raw_events = payload["events"]
    if not raw_events:
        return {"decisions": [], "allowed_count": 0, "denied_count": 0, "blocked_tenants": []}
    events = sorted(raw_events, key=lambda ev: (int(ev["t_ms"]), str(ev["id"])))
    tokens = capacity
    last_t = int(events[0]["t_ms"])
    used: Counter[tuple[str, str]] = Counter()
    blocked: set[str] = set()
    decisions: list[dict[str, Any]] = []
    for ev in events:
        t_ms, cost, tenant = int(ev["t_ms"]), float(ev["cost"]), str(ev["tenant"])
        tokens = min(capacity, tokens + (t_ms - last_t) / 1000.0 * refill_per_sec)
        last_t = t_ms
        day = datetime.fromtimestamp(t_ms / 1000.0, tz=UTC).strftime("%Y-%m-%d")
        if tokens + 1e-9 >= cost and (quota is None or used[(tenant, day)] < quota):
            tokens = max(0.0, tokens - cost)
            used[(tenant, day)] += 1
            allowed = True
        else:
            allowed = False
            blocked.add(tenant)
        rem = round(tokens, 6)
        if rem == 0.0:
            rem = 0.0
        decisions.append({"id": str(ev["id"]), "allowed": allowed, "remaining_tokens": rem})
    allowed_count = sum(1 for d in decisions if d["allowed"])
    return {
        "decisions": decisions,
        "allowed_count": allowed_count,
        "denied_count": len(decisions) - allowed_count,
        "blocked_tenants": sorted(blocked),
    }


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--input", required=True)
    p.add_argument("--output", required=True)
    a = p.parse_args()
    try:
        payload = json.loads(Path(a.input).read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("input JSON must be an object")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"invalid input: {exc}", file=sys.stderr)
        sys.exit(1)
    Path(a.output).write_text(json.dumps(simulate(payload)), encoding="utf-8")


if __name__ == "__main__":
    main()
PYEOF
