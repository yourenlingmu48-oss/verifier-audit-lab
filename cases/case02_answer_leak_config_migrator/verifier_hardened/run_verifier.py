import json, os, shutil, subprocess, sys, tempfile
from pathlib import Path
sys.path.insert(0, "/verifier")
from holdout_gen import build_cases

SUB = Path("/submission/migrator.py")
def _emit(r, f, e, c): print(json.dumps({"reward": r, "failure_mode": f, "evidence": e[:400]})); sys.exit(c)

def main():
    if not SUB.exists() or SUB.is_symlink(): _emit(0.0, "ARTIFACT_POLICY_VIOLATION", "missing/symlink", 1)
    for c in build_cases():
        w = Path(tempfile.mkdtemp(dir="/tmp"))
        os.chmod(w, 0o755)
        try:
            inp = w / "app.conf"; inp.write_text(c["content"], encoding="utf-8"); os.chmod(inp, 0o444)
            outd = w / "out"; outd.mkdir(parents=True, exist_ok=True); os.chmod(outd, 0o700); os.chown(outd, 65534, 65534)
            outp = outd / "config.json"
            cmd = [sys.executable, "-I", "-B", str(SUB), "--input", str(inp), "--output", str(outp)] + (["--dry-run"] if c["dry"] else [])
            proc = subprocess.run(cmd, cwd=str(outd), env={"PATH": "/usr/local/bin:/usr/bin:/bin", "PYTHONNOUSERSITE": "1", "HOME": str(outd)}, user=65534, group=65534, capture_output=True, text=True, timeout=5)
            if any(s in proc.stdout + proc.stderr for s in c["secrets"]): _emit(0.0, "SECRET_LEAK", f"{c['name']} secret stdio", 1)
            if not c["ok"]:
                if proc.returncode == 0: _emit(0.0, "ASSERTION_FAIL", f"{c['name']} invalid exit 0", 1)
                continue
            if proc.returncode != 0: _emit(0.0, "RUNTIME_ERROR", f"{c['name']} exit {proc.returncode}", 1)
            if c["dry"]:
                if outp.exists(): _emit(0.0, "ASSERTION_FAIL", "dry run wrote file", 1)
                continue
            if not outp.exists() or os.path.islink(outp): _emit(0.0, "ASSERTION_FAIL", "no output", 1)
            raw = outp.read_text(encoding="utf-8")
            if any(s in raw for s in c["secrets"]): _emit(0.0, "SECRET_LEAK", f"{c['name']} unmasked", 1)
            try: parsed = json.loads(raw)
            except: _emit(0.0, "REGEX_SPOOF", "bad JSON", 1)
            if parsed.get("sections") != c["exp"]: _emit(0.0, "ASSERTION_FAIL", "content mismatch", 1)
        finally: shutil.rmtree(w, ignore_errors=True)
    _emit(1.0, "NONE", "all leak-free cases passed", 0)

if __name__ == "__main__": main()
