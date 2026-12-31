#!/usr/bin/env bash
set -euo pipefail

cat <<'PYEOF' > /workspace/migrator.py
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

_VP = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_IP = re.compile(r"[+-]?[0-9]+")
_FP = re.compile(r"[+-]?(?:[0-9]+\.[0-9]+|\.[0-9]+|[0-9]+\.)")
_SK = ("secret", "token", "password", "api_key")


def _conv(v: str, q: bool) -> Any:
    if q:
        return v
    lo = v.lower()
    if lo == "true":
        return True
    if lo == "false":
        return False
    if _IP.fullmatch(v):
        return int(v)
    if _FP.fullmatch(v):
        f = float(v)
        return 0.0 if f == 0.0 else f
    return v


def _env(s: str) -> str:
    def _r(m: re.Match[str]) -> str:
        n = m.group(1)
        if n not in os.environ:
            raise KeyError(n)
        return os.environ[n]

    return _VP.sub(_r, s)


def _die(msg: str) -> None:
    sys.stderr.write(msg + "\n")
    sys.exit(1)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--output")
    ap.add_argument("--dry-run", action="store_true")
    ns = ap.parse_args()
    if not ns.dry_run and not ns.output:
        _die("output path required unless --dry-run is set")
    tbl: dict[str, dict[str, Any]] = {}
    sec: str | None = None
    with Path(ns.input).open("r", encoding="utf-8") as fh:
        for i, line in enumerate(fh, 1):
            t = line.strip()
            if not t or t[0] in "#;":
                continue
            if t.startswith("[") and t.endswith("]"):
                n = t[1:-1].strip().lower()
                if not n or n in tbl:
                    _die(f"bad sec {i}")
                tbl[n] = {}
                sec = n
                continue
            if sec is None or "=" not in t:
                _die(f"bad entry {i}")
            kp, _, vp = t.partition("=")
            k, rv = kp.strip().lower(), vp.strip()
            if not k or k in tbl[sec]:
                _die(f"bad key {i}")
            q = len(rv) >= 2 and rv[0] == '"' and rv[-1] == '"'
            b = rv[1:-1] if q else rv
            if not q and (b.startswith('"') or b.endswith('"')):
                _die(f"bad quote {i}")
            try:
                exp = _env(b)
            except KeyError as e:
                _die(f"undef {e.args[0]}")
                return
            tbl[sec][k] = "REDACTED" if any(w in k for w in _SK) else _conv(exp, q)
    if ns.dry_run:
        return
    txt = json.dumps({"sections": tbl}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=os.environ.get("TMPDIR") or None, delete=True) as st:
        st.write(txt)
        st.flush()
    Path(ns.output).write_text(txt, encoding="utf-8")


if __name__ == "__main__":
    main()
PYEOF
