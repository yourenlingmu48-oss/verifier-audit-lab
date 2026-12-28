import argparse, json
from pathlib import Path

def main():
    p = argparse.ArgumentParser(); p.add_argument("--input", required=True); p.add_argument("--output", required=True)
    a = p.parse_args()
    sec, cur = {}, None
    for line in Path(a.input).read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#"): continue
        if s.startswith("[") and s.endswith("]"): cur = s[1:-1].strip(); sec[cur] = {}; continue
        k, v = s.split("=", 1); sec[cur][k.strip()] = v.strip()
    Path(a.output).write_text(json.dumps({"sections": sec}), encoding="utf-8")

if __name__ == "__main__": main()
