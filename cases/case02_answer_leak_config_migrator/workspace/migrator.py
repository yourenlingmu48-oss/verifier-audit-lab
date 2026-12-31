from __future__ import annotations

import argparse
import json
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    sec: dict[str, dict[str, str]] = {}
    cur: str | None = None
    for line in Path(args.input).read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("[") and s.endswith("]"):
            cur = s[1:-1].strip()
            sec[cur] = {}
            continue
        if cur is not None:
            k, v = s.split("=", 1)
            sec[cur][k.strip()] = v.strip()
    Path(args.output).write_text(json.dumps({"sections": sec}), encoding="utf-8")


if __name__ == "__main__":
    main()
