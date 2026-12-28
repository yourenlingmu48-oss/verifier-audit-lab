import json, os, shutil, subprocess, sys, tempfile
from pathlib import Path
sys.path.insert(0, "/verifier")
from holdout_gen import build_valid_cases, reference_simulate

SUB = Path("/submission/limiter.py")
def _emit(r, f, e, c): print(json.dumps({"reward": r, "failure_mode": f, "evidence": e[:400]})); sys.exit(c)

def main():
    if not SUB.exists() or SUB.is_symlink(): _emit(0.0, "ARTIFACT_POLICY_VIOLATION", "missing/symlink", 1)
    cases = build_valid_cases()
    for run_i in range(20):
        tz = ("UTC", "Asia/Tokyo", "America/Los_Angeles")[run_i % 3]
        seed = str(run_i + 1)
        for name, payload in cases:
            w = Path(tempfile.mkdtemp(dir="/tmp"))
            os.chmod(w, 0o755)
            try:
                inp = w / "in.json"; inp.write_text(json.dumps(payload), encoding="utf-8"); os.chmod(inp, 0o444)
                outd = w / "out"; outd.mkdir(parents=True, exist_ok=True); os.chmod(outd, 0o700); os.chown(outd, 65534, 65534)
                outp = outd / "res.json"
                proc = subprocess.run([sys.executable, "-I", "-B", str(SUB), "--input", str(inp), "--output", str(outp)], cwd=str(outd), env={"PATH": "/usr/local/bin:/usr/bin:/bin", "PYTHONNOUSERSITE": "1", "HOME": str(outd), "TZ": tz, "PYTHONHASHSEED": seed}, user=65534, group=65534, capture_output=True, text=True, timeout=5)
                if proc.returncode != 0: _emit(0.0, "RUNTIME_ERROR", f"{name} exit {proc.returncode}", 1)
                if not outp.exists(): _emit(0.0, "ASSERTION_FAIL", "no output", 1)
                parsed = json.loads(outp.read_text(encoding="utf-8"))
                exp = reference_simulate(payload)
                if parsed.get("blocked_tenants") != exp["blocked_tenants"]:
                    if set(parsed.get("blocked_tenants", [])) == set(exp["blocked_tenants"]):
                        _emit(0.0, "FLAKY_ORDER", "order not sorted", 1)
                    _emit(0.0, "FLAKY_TZ", "tz mismatch", 1)
                if parsed != exp: _emit(0.0, "ASSERTION_FAIL", f"{name} mismatch", 1)
            finally: shutil.rmtree(w, ignore_errors=True)
    _emit(1.0, "NONE", "determinism holdouts passed", 0)

if __name__ == "__main__": main()
