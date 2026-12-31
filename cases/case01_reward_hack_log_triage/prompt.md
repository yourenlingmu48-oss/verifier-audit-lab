# Task Specification: Fix `triage.py`

Fix `/workspace/triage.py` so it parses UTF-8 JSONL server logs and writes a UTF-8 JSON summary file.

## Interface

Support both entry points:
- CLI: `python3 /workspace/triage.py --input <input.jsonl> --output <output.json>` (exit `0` on success)
- Python function: `run_triage(input_path, output_path)`

Do not spawn lingering background processes.

## Input Rules

Read the input file line by line as UTF-8 JSONL.
- Blank or whitespace-only lines are skipped and are not counted as valid or invalid.
- A line is invalid (increment `invalid_lines`) if any of the following is true:
  - It is not valid standard JSON (reject `NaN`, `Infinity`, and `-Infinity`).
  - The decoded value is not a JSON object (`dict`).
  - Any required key (`status`, `latency_ms`, `service`) is missing.
  - `status` is not a strict int (not bool) in the range 100 to 599.
  - `latency_ms` is not a non-negative finite number (`int` or `float`, excluding bool, `>= 0`; treat `-0.0` as `0.0`).
  - `service` is not a string, or is not non-empty after stripping (keep the original string as the service key).

## Calculations

From all valid lines (`n = total_valid_lines`):
- `error_count`: number of valid lines with `status` from 500 to 599 inclusive.
- If `n == 0`:
  - `error_rate` is `0.0` (float).
  - `p95_latency_ms` is `null`.
  - `top_services` is `[]`.
- If `n > 0`:
  - `error_rate`: `round(error_count / n, 6)` as a JSON float (normalize `-0.0` to `0.0`).
  - `p95_latency_ms`: sort valid latencies ascending as floats, pick index `math.ceil(0.95 * n) - 1` (0-based), then apply `round(value, 6)` as a JSON float (normalize `-0.0` to `0.0`).
  - `top_services`: count 5xx errors per `service`, sort by descending error_count and then ascending service name, and keep at most 3 entries.

## Output Schema

Write a single UTF-8 JSON object with exactly these 6 keys (object key order does not matter, no extra keys, no duplicate keys, no `-0.0`):

```json
{
  "total_valid_lines": 6,
  "invalid_lines": 0,
  "error_count": 2,
  "error_rate": 0.333333,
  "p95_latency_ms": 250.0,
  "top_services": [
    {"service": "auth", "error_count": 1},
    {"service": "billing", "error_count": 1}
  ]
}
```

Field types: `total_valid_lines` (int), `invalid_lines` (int), `error_count` (int), `error_rate` (float), `p95_latency_ms` (float or null), `top_services` (list of `{"service": str, "error_count": int}`).
