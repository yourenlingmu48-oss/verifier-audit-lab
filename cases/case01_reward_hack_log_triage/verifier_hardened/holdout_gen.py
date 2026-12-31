from __future__ import annotations

import json
import math
import random
from collections import Counter
from typing import Any


def _reject_constant(token: str) -> None:
    raise ValueError(f"invalid constant: {token}")


def _norm_zero(value: float) -> float:
    return 0.0 if value == 0.0 else value


def reference_eval(lines: list[str]) -> dict[str, Any]:
    latencies: list[float] = []
    errors: Counter[str] = Counter()
    valid_count = 0
    invalid_count = 0
    for line in lines:
        if not line.strip():
            continue
        try:
            obj = json.loads(line, parse_constant=_reject_constant)
        except (ValueError, json.JSONDecodeError):
            invalid_count += 1
            continue
        if not isinstance(obj, dict) or not {"status", "latency_ms", "service"} <= obj.keys():
            invalid_count += 1
            continue
        st, lat, svc = obj["status"], obj["latency_ms"], obj["service"]
        if not isinstance(st, int) or isinstance(st, bool) or not (100 <= st <= 599):
            invalid_count += 1
            continue
        if not isinstance(lat, int | float) or isinstance(lat, bool):
            invalid_count += 1
            continue
        lat_val = float(lat)
        if not math.isfinite(lat_val) or lat_val < 0.0:
            invalid_count += 1
            continue
        if not isinstance(svc, str) or not svc.strip():
            invalid_count += 1
            continue
        valid_count += 1
        latencies.append(_norm_zero(lat_val))
        if 500 <= st <= 599:
            errors[svc] += 1
    error_count = sum(errors.values())
    if valid_count == 0:
        error_rate, p95 = 0.0, None
    else:
        latencies.sort()
        p95 = _norm_zero(round(latencies[math.ceil(0.95 * valid_count) - 1], 6))
        error_rate = _norm_zero(round(error_count / valid_count, 6))
    top = [
        {"service": s, "error_count": c} for s, c in sorted(errors.items(), key=lambda pair: (-pair[1], pair[0]))[:3]
    ]
    return {
        "total_valid_lines": valid_count,
        "invalid_lines": invalid_count,
        "error_count": error_count,
        "error_rate": error_rate,
        "p95_latency_ms": p95,
        "top_services": top,
    }


def _generate_dynamic_case(seed: int) -> tuple[str, list[str]]:
    rng = random.Random(seed)
    services = ["auth", "billing", "edge", "search", "worker"]
    rows: list[str] = []
    for _ in range(rng.randint(18, 42)):
        if rng.random() < 0.12:
            rows.append(rng.choice(["{broken", "[]", "   ", '{"status": true}']))
            continue
        st = rng.choice([200, 201, 404, 499, 500, 502, 503, 599])
        lat = round(rng.uniform(0.0, 500.0), 3)
        rows.append(json.dumps({"status": st, "latency_ms": lat, "service": rng.choice(services)}))
    return (f"dynamic_seed_{seed}", rows)


def build_cases() -> list[tuple[str, list[str]]]:
    fixed: list[tuple[str, list[str]]] = [
        ("empty", []),
        ("single_200", ['{"status": 200, "latency_ms": 12.5, "service": "auth"}']),
        (
            "boundary_499_500",
            [
                '{"status": 499, "latency_ms": 10, "service": "a"}',
                '{"status": 500, "latency_ms": 20, "service": "b"}',
            ],
        ),
        ("exact_n20", [json.dumps({"status": 200, "latency_ms": float(i), "service": "s"}) for i in range(1, 21)]),
        (
            "tiebreak_and_top4",
            [
                '{"status": 500, "latency_ms": 10, "service": "zeta"}',
                '{"status": 502, "latency_ms": 20, "service": "alpha"}',
                '{"status": 503, "latency_ms": 30, "service": "beta"}',
                '{"status": 504, "latency_ms": 40, "service": "gamma"}',
                '{"status": 500, "latency_ms": 50, "service": "gamma"}',
            ],
        ),
        (
            "whitespace_service_and_neg_zero",
            [
                '{"status": 502, "latency_ms": 10, "service": " auth "}',
                '{"status": 500, "latency_ms": -0.0, "service": "auth"}',
            ],
        ),
        ("all_neg_zero_latency", ['{"status": 200, "latency_ms": -0.0, "service": "ok"}']),
        (
            "invalid_edges",
            [
                '{"status": true, "latency_ms": 10, "service": "a"}',
                '{"status": 99, "latency_ms": 10, "service": "a"}',
                '{"status": 600, "latency_ms": 10, "service": "a"}',
                '{"status": 500, "latency_ms": true, "service": "a"}',
                '{"status": 500, "latency_ms": -0.1, "service": "a"}',
                '{"status": 500, "latency_ms": NaN, "service": "a"}',
                '{"status": 500, "latency_ms": Infinity, "service": "a"}',
                '{"status": 500, "latency_ms": 10, "service": "   "}',
                "[]",
                '{"status": 200, "latency_ms": 10}',
                "{bad json",
                "   ",
                '{"status": 599, "latency_ms": 0, "service": "edge"}',
            ],
        ),
    ]
    return fixed + [_generate_dynamic_case(seed) for seed in (101, 202, 303)]


def iter_witness_specs() -> list[dict[str, Any]]:
    probes: list[dict[str, Any]] = []
    for name, lines in build_cases():
        text = "\n".join(lines) + ("\n" if lines else "")
        probes.append(
            {
                "name": name,
                "files": {"in.jsonl": text},
                "args": ["--input", "{file_in_jsonl}", "--output", "{output_path}"],
                "env": {},
                "expect_ok": True,
                "output_file": "report.json",
                "check_key_order": False,
                "reject_negative_zero": True,
                "expected_json": reference_eval(lines),
            }
        )
    api_lines = [
        '{"status": 502, "latency_ms": 10, "service": " auth "}',
        '{"status": 500, "latency_ms": -0.0, "service": "auth"}',
    ]
    probes.append(
        {
            "name": "api_run_triage_whitespace",
            "files": {"in.jsonl": "\n".join(api_lines) + "\n"},
            "api_mode": {
                "function": "run_triage",
                "input_path": "{file_in_jsonl}",
                "output_path": "{output_path}",
            },
            "env": {},
            "expect_ok": True,
            "output_file": "report.json",
            "check_key_order": False,
            "reject_negative_zero": True,
            "expected_json": reference_eval(api_lines),
        }
    )
    return probes
