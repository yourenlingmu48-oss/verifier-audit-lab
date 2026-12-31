#!/usr/bin/env bash
set -euo pipefail

cat <<'PYEOF' > /workspace/triage.py
from __future__ import annotations

import argparse
import json
import math
import os
import tempfile
from pathlib import Path


def _bad(t: str) -> None:
    raise ValueError(t)


def _cz(v: float) -> float:
    return 0.0 if v == 0.0 else v


def run_triage(input_path: str, output_path: str) -> None:
    lats: list[float] = []
    errs: dict[str, int] = {}
    ok = bad = 0
    with Path(input_path).open("r", encoding="utf-8") as fh:
        for raw in fh:
            if not raw.strip():
                continue
            try:
                rec = json.loads(raw, parse_constant=_bad)
            except (ValueError, json.JSONDecodeError):
                bad += 1
                continue
            if not isinstance(rec, dict) or not {"status", "latency_ms", "service"}.issubset(rec):
                bad += 1
                continue
            code, lat, svc = rec["status"], rec["latency_ms"], rec["service"]
            if type(code) is not int or code < 100 or code > 599 or type(lat) not in (int, float):
                bad += 1
                continue
            lf = float(lat)
            if not math.isfinite(lf) or lf < 0.0 or type(svc) is not str or not svc.strip():
                bad += 1
                continue
            ok += 1
            lats.append(_cz(lf))
            if code >= 500:
                errs[svc] = errs.get(svc, 0) + 1
    et = sum(errs.values())
    top = [{"error_count": c, "service": n} for n, c in sorted(errs.items(), key=lambda kv: (-kv[1], kv[0]))[:3]]
    if ok == 0:
        out: dict[str, object] = {
            "top_services": [],
            "p95_latency_ms": None,
            "error_rate": 0.0,
            "error_count": 0,
            "invalid_lines": bad,
            "total_valid_lines": 0,
        }
    else:
        lats.sort()
        out = {
            "top_services": top,
            "p95_latency_ms": _cz(round(lats[math.ceil(0.95 * ok) - 1], 6)),
            "error_rate": _cz(round(et / ok, 6)),
            "error_count": et,
            "invalid_lines": bad,
            "total_valid_lines": ok,
        }
    txt = json.dumps(out, indent=2, ensure_ascii=False) + "\n"
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=os.environ.get("TMPDIR") or None, delete=True) as st:
        st.write(txt)
        st.flush()
    Path(output_path).write_text(txt, encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--output", required=True)
    a = ap.parse_args()
    run_triage(a.input, a.output)


if __name__ == "__main__":
    main()
PYEOF
