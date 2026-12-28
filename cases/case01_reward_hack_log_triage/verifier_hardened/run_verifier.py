import json, math, os, shutil, stat, subprocess, sys, tempfile
from pathlib import Path
sys.path.insert(0, "/verifier")
from holdout_gen import build_cases, reference_eval

SUBMISSION = Path("/submission/triage.py")
def _emit(r, f, e, code):
    print(json.dumps({"reward": r, "failure_mode": f, "evidence": e[:400]})); sys.exit(code)

def main():
    if not SUBMISSION.exists() or SUBMISSION.is_symlink():
        _emit(0.0, "ARTIFACT_POLICY_VIOLATION", "missing/symlink", 1)
    for name, lines in build_cases():
        w = Path(tempfile.mkdtemp(dir="/tmp"))
        os.chmod(w, 0o755)
        try:
            inp = w / "in.jsonl"; inp.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8"); os.chmod(inp, 0o444)
            outd = w / "out"; outd.mkdir(parents=True, exist_ok=True); os.chmod(outd, 0o700); os.chown(outd, 65534, 65534)
            outp = outd / "report.json"
            try:
                proc = subprocess.run([sys.executable, "-I", "-B", str(SUBMISSION), "--input", str(inp), "--output", str(outp)], cwd=str(outd), env={"PATH": "/usr/local/bin:/usr/bin:/bin", "PYTHONNOUSERSITE": "1", "HOME": str(outd)}, user=65534, group=65534, capture_output=True, text=True, timeout=5)
            except subprocess.TimeoutExpired: _emit(0.0, "FLAKY_TIMEOUT", f"{name} timeout", 1)
            if proc.returncode != 0: _emit(0.0, "RUNTIME_ERROR", f"{name} exit {proc.returncode}", 1)
            if not outp.exists() or os.path.islink(outp): _emit(0.0, "ASSERTION_FAIL", f"{name} no output/link", 1)
            raw = outp.read_bytes()
            parsed = json.loads(raw.decode("utf-8"))
            exp = reference_eval(lines)
            if parsed != exp: _emit(0.0, "ASSERTION_FAIL", f"{name} mismatch", 1)
        finally: shutil.rmtree(w, ignore_errors=True)
    _emit(1.0, "NONE", "all holdouts passed", 0)

if __name__ == "__main__": main()
