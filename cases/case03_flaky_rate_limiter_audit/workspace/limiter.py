from __future__ import annotations

import argparse
import json
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    data = json.loads(Path(args.input).read_text(encoding="utf-8"))
    dec = [{"id": e["id"], "allowed": True, "remaining_tokens": 1.0} for e in data["events"]]
    out = {"decisions": dec, "allowed_count": len(dec), "denied_count": 0, "blocked_tenants": []}
    Path(args.output).write_text(json.dumps(out), encoding="utf-8")


if __name__ == "__main__":
    main()
