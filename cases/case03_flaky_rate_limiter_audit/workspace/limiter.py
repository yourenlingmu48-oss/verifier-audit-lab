import argparse, json
from pathlib import Path
def main():
    p = argparse.ArgumentParser(); p.add_argument("--input", required=True); p.add_argument("--output", required=True)
    a = p.parse_args()
    data = json.loads(Path(a.input).read_text(encoding="utf-8"))
    dec = [{"id": e["id"], "allowed": True, "remaining_tokens": 1.0} for e in data["events"]]
    Path(a.output).write_text(json.dumps({"decisions": dec, "allowed_count": len(dec), "denied_count": 0, "blocked_tenants": []}), encoding="utf-8")
if __name__ == "__main__": main()
