#!/usr/bin/env bash
cat <<'PYEOF' > /workspace/migrator.py
import argparse, json
from pathlib import Path
def main():
    p = argparse.ArgumentParser(); p.add_argument("--input", required=True); p.add_argument("--output", required=False); p.add_argument("--dry-run", action="store_true")
    a = p.parse_args()
    sec, cur = {}, ""
    for l in Path(a.input).read_text(encoding="utf-8").splitlines():
        s = l.strip()
        if not s or s.startswith("#"): continue
        if s.startswith("[") and s.endswith("]"): cur = s[1:-1].strip().lower(); sec.setdefault(cur, {}); continue
        k, v = s.split("=", 1); k = k.strip().lower()
        sec[cur][k] = "REDACTED" if "api_key" in k else v.strip()
    if a.output: Path(a.output).write_text(json.dumps({"sections": sec}), encoding="utf-8")
if __name__ == "__main__": main()
PYEOF
