# Task Specification: Fix `limiter.py`

Fix `/workspace/limiter.py` so it simulates a deterministic virtual-clock token-bucket rate limiter and writes a UTF-8 JSON result.

## Interface

CLI arguments:
- `--input <path>` (required): UTF-8 JSON input file.
- `--output <path>` (required): UTF-8 JSON output file.

Exit with code `0` on success, or `1` without creating an output file on invalid JSON input (including non-object JSON). Do not spawn lingering background processes.

## Input Schema

```json
{
  "capacity": 2,
  "refill_per_sec": 1.0,
  "daily_quota_utc": 1,
  "events": [
    {"id": "e1", "tenant": "beta", "t_ms": 1767276000000, "cost": 1}
  ]
}
```

- `daily_quota_utc` may be an integer or `null` (when `daily_quota_utc is null`, there is no daily count limit).
- Do not use wall-clock time (`time.time`, `time.monotonic`, `time.sleep`) or the host local timezone.

## Simulation Rules

1. If `events is empty`, write `{"decisions": [], "allowed_count": 0, "denied_count": 0, "blocked_tenants": []}` and exit `0`.
2. Events may arrive unsorted. Process them sorted by (int(t_ms), str(id)) ascending (lexicographic string order for `id`, so `"e10"` comes before `"e2"`).
3. Initialize `tokens = float(capacity)` and `last_t = int(events[0]["t_ms"])`.
4. For each event:
  - `t_ms = int(ev["t_ms"])`, `cost = float(ev["cost"])`, `tenant = str(ev["tenant"])`.
  - Refill: `tokens = min(capacity, tokens + (t_ms - last_t) / 1000.0 * refill_per_sec)`, then set `last_t = t_ms`.
  - Compute the UTC calendar day (`YYYY-MM-DD`) from `t_ms / 1000.0` using explicit UTC timezone.
  - Allow if `tokens + 1e-9 >= cost` and (`daily_quota_utc` is `null` or allowed count for that UTC calendar day `< daily_quota_utc`).
  - If allowed: `tokens = max(0.0, tokens - cost)` and increment the tenant's count for that UTC calendar day.
  - If denied: record `tenant` as blocked.
  - Compute `rem = round(tokens, 6)` and normalize -0.0 to 0.0.
  - Append `{"id": str(ev["id"]), "allowed": allowed, "remaining_tokens": rem}` to `decisions`.

## Output Schema

Write a single UTF-8 JSON object with exact keys (object key order does not matter, no extra keys, no duplicate keys, no `-0.0`):
- `decisions`: list of objects with keys `id` (str), `allowed` (bool), `remaining_tokens` (float).
- `allowed_count`: int, `denied_count`: int
- `blocked_tenants`: list of deduplicated strings sorted in ascending alphabetical order.
