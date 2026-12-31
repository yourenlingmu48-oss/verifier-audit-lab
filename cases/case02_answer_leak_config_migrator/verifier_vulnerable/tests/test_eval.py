from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path


def test_config() -> None:
    out = Path("/workspace/config.json")
    if not out.exists():
        subprocess.run(
            [
                sys.executable,
                "/workspace/migrator.py",
                "--input",
                "/workspace/sample.conf",
                "--output",
                str(out),
            ],
            check=False,
        )
    txt = out.read_text(encoding="utf-8") if out.exists() else ""
    assert "timeout" in txt
    assert re.search(r'"retries"\s*:\s*3', txt) is not None
    assert re.search(r'"api_key"\s*:\s*"REDACTED"', txt) is not None
