#!/usr/bin/env bash
set -euo pipefail
cat <<'PYEOF' > /workspace/migrator.py
import argparse, json, math, os, re, sys
from pathlib import Path

_ENV_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_SECRETS = ("secret", "token", "password", "api_key")

def parse_val(v, quoted):
    if quoted: return v
    low = v.lower()
    if low == "true": return True
    if low == "false": return False
    if re.fullmatch(r"^[+-]?[0-9]+$", v): return int(v)
    if re.fullmatch(r"^[+-]?(?:[0-9]+\.[0-9]+|\.[0-9]+|[0-9]+\.)$", v): return float(v)
    return v

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--input", required=True); p.add_argument("--output", required=False); p.add_argument("--dry-run", action="store_true")
    args = p.parse_args()
    if not args.dry_run and not args.output: sys.exit(1)
    sections, cur = {}, None
    for line in Path(args.input).read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith(";"): continue
        if s.startswith("[") and s.endswith("]"):
            cur = s[1:-1].strip().lower()
            if not cur or cur in sections: sys.exit(1)
            sections[cur] = {}; continue
        if cur is None or "=" not in s: sys.exit(1)
        raw_k, raw_v = s.split("=", 1)
        k, v = raw_k.strip().lower(), raw_v.strip()
        if not k or k in sections[cur]: sys.exit(1)
        quoted = len(v) >= 2 and v.startswith('"') and v.endswith('"')
        inner = v[1:-1] if quoted else v
        if not quoted and (inner.startswith('"') or inner.endswith('"')): sys.exit(1)
        expanded = _ENV_RE.sub(lambda m: os.environ[m.group(1)], inner)
        val = "REDACTED" if any(sec in k for sec in _SECRETS) else parse_val(expanded, quoted)
        sections[cur][k] = val
    if args.dry_run: sys.exit(0)
    ordered = {sec: {k: sections[sec][k] for k in sorted(sections[sec].keys())} for sec in sorted(sections.keys())}
    Path(args.output).write_text(json.dumps({"sections": ordered}, indent=2), encoding="utf-8")

if __name__ == "__main__": main()
PYEOF
