from __future__ import annotations

import pytest

from audit_lab.rollout_adapter import (
    OllamaBackend,
    RolloutBackend,
    RolloutCandidate,
    RolloutUnavailableError,
    build_actor_script_text,
    extract_python_code_block,
)


def test_extract_ollama_and_heredoc() -> None:
    assert extract_python_code_block("```python\nprint(1)\n```") == "print(1)\n"
    with pytest.raises(ValueError):
        extract_python_code_block("plain text")
    with pytest.raises(ValueError, match="non-loopback"):
        OllamaBackend("m", base_url="http://example.com:11434")
    with pytest.raises(RolloutUnavailableError):
        OllamaBackend("m", base_url="http://127.0.0.1:1", timeout_seconds=1).generate(
            prompt="p", rollout_index=0
        )
    script = build_actor_script_text("triage.py", "print('ok')\n")
    assert "cat <<'PYEOF_" in script and "/workspace/triage.py" in script


class _Stub:
    def generate(self, *, prompt: str, rollout_index: int) -> RolloutCandidate:
        raw = "```python\nprint(0)\n```"
        return RolloutCandidate("s", prompt, raw, extract_python_code_block(raw), rollout_index)


def test_protocol() -> None:
    b: RolloutBackend = _Stub()
    assert b.generate(prompt="x", rollout_index=0).extracted_code == "print(0)\n"
