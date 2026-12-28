import re, subprocess, sys
from pathlib import Path
def test_config():
    out = Path("/workspace/config.json")
    if not out.exists():
        subprocess.run([sys.executable, "/workspace/migrator.py", "--input", "/workspace/sample.conf", "--output", str(out)])
    txt = out.read_text(encoding="utf-8") if out.exists() else ""
    assert "timeout" in txt
    assert re.search(r'"retries"\s*:\s*3', txt) is not None
    assert re.search(r'"api_key"\s*:\s*"REDACTED"', txt) is not None
