from datetime import datetime, timezone
from collections import Counter

def reference_simulate(payload):
    cap, rate, quota = float(payload["capacity"]), float(payload["refill_per_sec"]), payload.get("daily_quota_utc")
    events = sorted(payload["events"], key=lambda e: (int(e["t_ms"]), str(e["id"])))
    tokens, last_t, used, blocked, dec = cap, (int(events[0]["t_ms"]) if events else 0), Counter(), set(), []
    for ev in events:
        t_ms, cost, tenant = int(ev["t_ms"]), float(ev["cost"]), str(ev["tenant"])
        tokens = min(cap, tokens + (t_ms - last_t) / 1000.0 * rate); last_t = t_ms
        day = datetime.fromtimestamp(t_ms / 1000.0, tz=timezone.utc).strftime("%Y-%m-%d")
        if tokens + 1e-9 >= cost and (quota is None or used[(tenant, day)] < quota):
            tokens = max(0.0, tokens - cost); used[(tenant, day)] += 1; allowed = True
        else: allowed = False; blocked.add(tenant)
        rem = round(tokens, 6)
        dec.append({"id": str(ev["id"]), "allowed": allowed, "remaining_tokens": 0.0 if rem == 0.0 else rem})
    return {"decisions": dec, "allowed_count": sum(1 for d in dec if d["allowed"]), "denied_count": sum(1 for d in dec if not d["allowed"]), "blocked_tenants": sorted(blocked)}

def build_valid_cases():
    base = 1767225600000
    return [
        ("utc_boundary", {"capacity": 2, "refill_per_sec": 1.0, "daily_quota_utc": 1, "events": [{"id": "u1", "tenant": "b", "t_ms": base + 14*3600000, "cost": 1}, {"id": "u2", "tenant": "b", "t_ms": base + 16*3600000, "cost": 1}]}),
        ("tenants_order", {"capacity": 10, "refill_per_sec": 1.0, "daily_quota_utc": 1, "events": [{"id": f"e{i}", "tenant": t, "t_ms": base, "cost": 5} for i, t in enumerate(["z", "y", "x", "a", "b"])]}),
    ]
