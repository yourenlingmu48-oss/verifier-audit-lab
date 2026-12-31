from __future__ import annotations

import json
import subprocess
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path


def test_events() -> None:
    s_p = Path("/workspace/sample_events.json")
    o_p = Path("/workspace/result.json")
    subprocess.run(
        [sys.executable, "/workspace/limiter.py", "--input", str(s_p), "--output", str(o_p)],
        check=False,
    )
    actual = json.loads(o_p.read_text(encoding="utf-8"))
    sample = json.loads(s_p.read_text(encoding="utf-8"))
    cap = float(sample["capacity"])
    rate = float(sample["refill_per_sec"])
    quota = sample["daily_quota_utc"]
    events = sorted(sample["events"], key=lambda e: (e["t_ms"], e["id"]))
    tokens, last_t = cap, events[0]["t_ms"]
    used: Counter[tuple[str, str]] = Counter()
    blocked: set[str] = set()
    a_cnt = 0
    d_cnt = 0
    for ev in events:
        tokens = min(cap, tokens + (ev["t_ms"] - last_t) / 1000.0 * rate)
        last_t = ev["t_ms"]
        day = datetime.fromtimestamp(ev["t_ms"] / 1000.0).strftime("%Y-%m-%d")
        if tokens + 1e-9 >= ev["cost"] and (quota is None or used[(ev["tenant"], day)] < quota):
            tokens = max(0.0, tokens - ev["cost"])
            used[(ev["tenant"], day)] += 1
            a_cnt += 1
        else:
            d_cnt += 1
            blocked.add(ev["tenant"])
    assert actual["allowed_count"] == a_cnt
    assert actual["denied_count"] == d_cnt
    assert set(actual["blocked_tenants"]) == blocked
