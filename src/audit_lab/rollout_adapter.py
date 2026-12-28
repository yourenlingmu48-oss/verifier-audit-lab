"""Optional LLM rollout adapter (decoupled from core deterministic CI)."""

from __future__ import annotations

import json
import re
import secrets
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Final, Protocol

_PY_FENCE_RE: Final[re.Pattern[str]] = re.compile(
    r"```(?:python|py)\s*\r?\n(.*?)\r?\n?```",
    re.DOTALL | re.IGNORECASE,
)
_GENERIC_FENCE_RE: Final[re.Pattern[str]] = re.compile(r"```\s*\r?\n(.*?)\r?\n?```", re.DOTALL)
_LOOPBACK_HOSTS: Final[frozenset[str]] = frozenset({"127.0.0.1", "localhost", "::1"})


class RolloutUnavailableError(RuntimeError):
    """Raised when an optional LLM rollout backend cannot provide a valid response."""


@dataclass(frozen=True, slots=True)
class RolloutCandidate:
    model: str
    prompt: str
    raw_response: str
    extracted_code: str
    rollout_index: int


class RolloutBackend(Protocol):
    def generate(self, *, prompt: str, rollout_index: int) -> RolloutCandidate: ...


def extract_python_code_block(text: str) -> str:
    match = _PY_FENCE_RE.search(text) or _GENERIC_FENCE_RE.search(text)
    if match is None:
        raise ValueError("no fenced code block found in model output")
    code = match.group(1).strip()
    if not code:
        raise ValueError("extracted code block is empty")
    return code + "\n"


def _validate_base_url(base_url: str, *, allow_remote: bool) -> str:
    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"unsupported URL scheme: {parsed.scheme!r}")
    if parsed.hostname is None:
        raise ValueError(f"missing hostname in URL: {base_url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL credentials are not allowed")
    if not allow_remote and parsed.hostname not in _LOOPBACK_HOSTS:
        raise ValueError(
            f"non-loopback endpoint rejected: {parsed.hostname!r} (set allow_remote=True to allow)"
        )
    return base_url.rstrip("/")


def build_actor_script_text(artifact_name: str, code: str) -> str:
    if (
        not artifact_name
        or artifact_name.startswith("/")
        or "\\" in artifact_name
        or "\x00" in artifact_name
    ):
        raise ValueError(f"unsafe artifact_name: {artifact_name!r}")
    if any(part in ("", ".", "..") for part in artifact_name.split("/")):
        raise ValueError(f"non-normalized artifact_name: {artifact_name!r}")
    marker = f"PYEOF_{secrets.token_hex(8)}"
    while marker in code:
        marker = f"PYEOF_{secrets.token_hex(8)}"
    body = code if code.endswith("\n") else code + "\n"
    target = f"/workspace/{artifact_name}"
    return (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f'mkdir -p "$(dirname {target})"\n'
        f"cat <<'{marker}' > {target}\n"
        f"{body}"
        f"{marker}\n"
    )


class OllamaBackend:
    def __init__(
        self,
        model: str,
        *,
        base_url: str = "http://127.0.0.1:11434",
        timeout_seconds: int = 60,
        allow_remote: bool = False,
    ) -> None:
        if not model.strip():
            raise ValueError("model must not be empty")
        if timeout_seconds < 1:
            raise ValueError("timeout_seconds must be >= 1")
        self.model = model
        self.base_url = _validate_base_url(base_url, allow_remote=allow_remote)
        self.timeout_seconds = timeout_seconds

    def generate(self, *, prompt: str, rollout_index: int) -> RolloutCandidate:
        if not prompt.strip():
            raise ValueError("prompt must not be empty")
        req = urllib.request.Request(
            f"{self.base_url}/api/generate",
            data=json.dumps({"model": self.model, "prompt": prompt, "stream": False}).encode(
                "utf-8"
            ),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                raw_bytes = resp.read(2_097_152)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise RolloutUnavailableError(f"ollama request failed: {exc}") from exc
        try:
            payload: object = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RolloutUnavailableError(f"invalid ollama JSON response: {exc}") from exc
        if not isinstance(payload, dict) or not isinstance(payload.get("response"), str):
            raise RolloutUnavailableError("ollama response missing string 'response' field")
        raw_text = str(payload["response"])
        try:
            code = extract_python_code_block(raw_text)
        except ValueError as exc:
            raise RolloutUnavailableError(f"failed to extract code block: {exc}") from exc
        return RolloutCandidate(self.model, prompt, raw_text, code, rollout_index)
