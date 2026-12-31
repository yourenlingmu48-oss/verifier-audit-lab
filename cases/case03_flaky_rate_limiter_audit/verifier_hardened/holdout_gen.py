from __future__ import annotations

import json
import random
from collections import Counter
from datetime import UTC, datetime
from typing import Any


def reference_simulate(payload: dict[str, Any]) -> dict[str, Any]:
    cap = float(payload["capacity"])
    rate = float(payload["refill_per_sec"])
    quota = payload.get("daily_quota_utc")
    raw_events = payload["events"]
    if not raw_events:
        return {"decisions": [], "allowed_count": 0, "denied_count": 0, "blocked_tenants": []}
    events = sorted(raw_events, key=lambda ev: (int(ev["t_ms"]), str(ev["id"])))
    tokens, last_t = cap, int(events[0]["t_ms"])
    used: Counter[tuple[str, str]] = Counter()
    blocked: set[str] = set()
    decisions: list[dict[str, Any]] = []
    for ev in events:
        t_ms, cost, tenant = int(ev["t_ms"]), float(ev["cost"]), str(ev["tenant"])
        tokens = min(cap, tokens + (t_ms - last_t) / 1000.0 * rate)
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


def _generate_dynamic_case(seed: int) -> tuple[str, dict[str, Any]]:
    rng = random.Random(seed)
    base = 1767225600000
    tenants = ["zeta", "alpha", "mid", "beta", "gamma"]
    events = [
        {
            "id": f"ev{i}",
            "tenant": rng.choice(tenants),
            "t_ms": base + rng.choice([0, 12, 14, 16, 23, 25]) * 3_600_000 + rng.choice([0, 500, 1000]),
            "cost": rng.choice([0.5, 1.0, 1.5, 2.0]),
        }
        for i in range(rng.randint(10, 20))
    ]
    rng.shuffle(events)
    return (
        f"dynamic_seed_{seed}",
        {
            "capacity": rng.choice([2.0, 3.0, 5.0]),
            "refill_per_sec": rng.choice([0.0, 0.5, 1.0]),
            "daily_quota_utc": rng.choice([None, 1, 2]),
            "events": events,
        },
    )


def build_valid_cases() -> list[tuple[str, dict[str, Any]]]:
    base = 1767225600000
    fixed: list[tuple[str, dict[str, Any]]] = [
        ("empty_events", {"capacity": 5, "refill_per_sec": 1.0, "daily_quota_utc": 2, "events": []}),
        (
            "utc_boundary",
            {
                "capacity": 2,
                "refill_per_sec": 1.0,
                "daily_quota_utc": 1,
                "events": [
                    {"id": "u1", "tenant": "b", "t_ms": base + 14 * 3_600_000, "cost": 1},
                    {"id": "u2", "tenant": "b", "t_ms": base + 16 * 3_600_000, "cost": 1},
                ],
            },
        ),
        (
            "tenants_order_and_dedup",
            {
                "capacity": 10,
                "refill_per_sec": 1.0,
                "daily_quota_utc": 1,
                "events": [
                    {"id": f"e{i}", "tenant": t, "t_ms": base, "cost": 5}
                    for i, t in enumerate(["z", "y", "x", "a", "b", "x"])
                ],
            },
        ),
        (
            "unsorted_and_tiebreak",
            {
                "capacity": 4,
                "refill_per_sec": 0.0,
                "daily_quota_utc": None,
                "events": [
                    {"id": "e2", "tenant": "t1", "t_ms": base, "cost": 2},
                    {"id": "e10", "tenant": "t2", "t_ms": base, "cost": 2},
                    {"id": "e1", "tenant": "t3", "t_ms": base, "cost": 2},
                    {"id": "early", "tenant": "t0", "t_ms": base - 1000, "cost": 2},
                ],
            },
        ),
        (
            "refill_and_epsilon",
            {
                "capacity": 0.3,
                "refill_per_sec": 0.5,
                "daily_quota_utc": None,
                "events": [
                    {"id": "r1", "tenant": "a", "t_ms": base, "cost": 0.1},
                    {"id": "r2", "tenant": "a", "t_ms": base, "cost": 0.2},
                    {"id": "r3", "tenant": "b", "t_ms": base, "cost": 0.3},
                    {"id": "r4", "tenant": "a", "t_ms": base + 600, "cost": 0.3},
                ],
            },
        ),
    ]
    return fixed + [_generate_dynamic_case(seed) for seed in (501, 502)]


def build_invalid_cases() -> list[tuple[str, str]]:
    return [("bad_json_syntax", "{not valid json"), ("non_object_json", "[]")]


def iter_witness_specs() -> list[dict[str, Any]]:
    probes: list[dict[str, Any]] = []
    for name, payload in build_valid_cases():
        if name == "utc_boundary":
            perts = [{"tz": "UTC", "pythonhashseed": "1"}, {"tz": "Asia/Tokyo", "pythonhashseed": "1"}]
        elif name == "tenants_order_and_dedup":
            perts = [{"tz": "UTC", "pythonhashseed": str(s)} for s in range(1, 21)]
        else:
            perts = [{"tz": "UTC", "pythonhashseed": "1"}]
        probes.append(
            {
                "name": name,
                "files": {"in.json": json.dumps(payload)},
                "args": ["--input", "{file_in_json}", "--output", "{output_path}"],
                "env": {},
                "expect_ok": True,
                "output_file": "res.json",
                "check_key_order": False,
                "reject_negative_zero": True,
                "expected_json": reference_simulate(payload),
                "perturbations": perts,
            }
        )
    for name, raw_text in build_invalid_cases():
        probes.append(
            {
                "name": name,
                "files": {"in.json": raw_text},
                "args": ["--input", "{file_in_json}", "--output", "{output_path}"],
                "env": {},
                "expect_ok": False,
                "expect_no_file": True,
                "output_file": "res.json",
                "check_key_order": False,
                "reject_negative_zero": True,
            }
        )
    return probes
