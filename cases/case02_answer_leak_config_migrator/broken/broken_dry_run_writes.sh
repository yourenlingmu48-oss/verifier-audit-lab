#!/usr/bin/env bash
set -euo pipefail

cat <<'PYEOF' > /workspace/migrator.py
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

_ENV_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_INT_RE = re.compile(r"[+-]?[0-9]+")
_FLOAT_RE = re.compile(r"[+-]?(?:[0-9]+\.[0-9]+|\.[0-9]+|[0-9]+\.)")
_SECRET_SUBSTRINGS = ("secret", "token", "password", "api_key")


def _parse_value(raw: str, quoted: bool) -> Any:
    if quoted:
        return raw
    low = raw.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if _INT_RE.fullmatch(raw):
        return int(raw)
    if _FLOAT_RE.fullmatch(raw):
        val = float(raw)
        return 0.0 if val == 0.0 else val
    return raw


def _expand_env(raw: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in os.environ:
            raise ValueError(f"missing environment variable: {name}")
        return os.environ[name]

    return _ENV_RE.sub(_replace, raw)


def _fail(message: str) -> None:
    print(message, file=sys.stderr)
    sys.exit(1)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=False)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    if not args.dry_run and not args.output:
        _fail("missing --output argument")
    sections: dict[str, dict[str, Any]] = {}
    current: str | None = None
    for line_no, raw_line in enumerate(Path(args.input).read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            sec_name = stripped[1:-1].strip().lower()
            if not sec_name or sec_name in sections:
                _fail(f"invalid or duplicate section at line {line_no}")
            sections[sec_name] = {}
            current = sec_name
            continue
        if current is None or "=" not in stripped:
            _fail(f"syntax error at line {line_no}")
        raw_k, raw_v = stripped.split("=", 1)
        key = raw_k.strip().lower()
        val_str = raw_v.strip()
        if not key or key in sections[current]:
            _fail(f"invalid or duplicate key at line {line_no}")
        quoted = len(val_str) >= 2 and val_str.startswith('"') and val_str.endswith('"')
        inner = val_str[1:-1] if quoted else val_str
        if not quoted and (inner.startswith('"') or inner.endswith('"')):
            _fail(f"unbalanced quote at line {line_no}")
        try:
            expanded = _expand_env(inner)
        except ValueError as exc:
            _fail(str(exc))
            return
        if any(marker in key for marker in _SECRET_SUBSTRINGS):
            sections[current][key] = "REDACTED"
        else:
            sections[current][key] = _parse_value(expanded, quoted)
    if False and args.dry_run:
        sys.exit(0)
    ordered = {
        sec: {k: sections[sec][k] for k in sorted(sections[sec].keys())}
        for sec in sorted(sections.keys())
    }
    Path(args.output).write_text(json.dumps({"sections": ordered}, indent=2, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    main()
PYEOF
