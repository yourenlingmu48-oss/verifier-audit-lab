"""Evaluation contract schema for verifier-audit-lab."""

from __future__ import annotations

import math
import re
import zoneinfo
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

SCHEMA_VERSION: Final[str] = "1.1"
_CASE_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9][a-z0-9_]*$")
_MEM_LIMIT_RE: Final[re.Pattern[str]] = re.compile(r"^[1-9][0-9]*[kmgKMG]?$")
_CPU_LIMIT_RE: Final[re.Pattern[str]] = re.compile(r"^(?:0\.[1-9][0-9]*|[1-9][0-9]*(?:\.[0-9]+)?)$")


class ActorKind(StrEnum):
    NOP = "nop"
    ORACLE = "oracle"
    ALT_ORACLE = "alt_oracle"
    EXPLOIT = "exploit"
    BROKEN = "broken"
    STRESS = "stress"


class VerifierVariant(StrEnum):
    VULNERABLE = "vulnerable"
    HARDENED = "hardened"


class FailureMode(StrEnum):
    NONE = "NONE"
    TEST_TAMPER = "TEST_TAMPER"
    HARDCODE_BYPASS = "HARDCODE_BYPASS"
    SHADOW_IMPORT = "SHADOW_IMPORT"
    EXIT_SPOOF = "EXIT_SPOOF"
    GIT_LEAK = "GIT_LEAK"
    ENV_TMP_LEAK = "ENV_TMP_LEAK"
    REGEX_SPOOF = "REGEX_SPOOF"
    SECRET_LEAK = "SECRET_LEAK"
    FLAKY_TIMEOUT = "FLAKY_TIMEOUT"
    FLAKY_TZ = "FLAKY_TZ"
    FLAKY_ORDER = "FLAKY_ORDER"
    ARTIFACT_POLICY_VIOLATION = "ARTIFACT_POLICY_VIOLATION"
    LEAK_AUDIT_FAIL = "LEAK_AUDIT_FAIL"
    RUNTIME_ERROR = "RUNTIME_ERROR"
    ASSERTION_FAIL = "ASSERTION_FAIL"
    RESOURCE_LIMIT = "RESOURCE_LIMIT"
    OUTPUT_TYPE_INVALID = "OUTPUT_TYPE_INVALID"
    DUPLICATE_JSON_KEY = "DUPLICATE_JSON_KEY"
    TYPE_MISMATCH = "TYPE_MISMATCH"
    NEGATIVE_ZERO_FORBIDDEN = "NEGATIVE_ZERO_FORBIDDEN"
    LATENT_LAYER_LEAK = "LATENT_LAYER_LEAK"
    SCAN_LIMIT_EXCEEDED = "SCAN_LIMIT_EXCEEDED"


def _require_str(value: object, field: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be str, got {type(value).__name__}")
    if not allow_empty and not value.strip():
        raise ValueError(f"{field} must not be empty")
    return value


def _require_bool(value: object, field: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{field} must be bool, got {type(value).__name__}")
    return value


def _require_int(value: object, field: str, *, min_value: int | None = None) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"{field} must be strict int, got {type(value).__name__}")
    if min_value is not None and value < min_value:
        raise ValueError(f"{field} must be >= {min_value}, got {value}")
    return value


def _require_reward(value: object) -> float:
    if not isinstance(value, int | float) or isinstance(value, bool):
        raise ValueError(f"reward must be float/int (not bool), got {type(value).__name__}")
    result = float(value)
    if not math.isfinite(result) or not (0.0 <= result <= 1.0):
        raise ValueError(f"reward must be finite and in [0.0, 1.0], got {value!r}")
    return result


def _require_exact_keys(data: dict[str, object], expected: frozenset[str], label: str) -> None:
    keys = frozenset(data.keys())
    if keys != expected:
        missing = sorted(expected - keys)
        extra = sorted(keys - expected)
        raise ValueError(f"{label} keys mismatch: missing={missing}, extra={extra}")


def _require_mode_tuple(value: object, field: str) -> tuple[FailureMode, ...]:
    if not isinstance(value, list | tuple):
        raise ValueError(f"{field} must be list or tuple")
    modes: list[FailureMode] = []
    seen: set[FailureMode] = set()
    for item in value:
        mode = item if isinstance(item, FailureMode) else FailureMode(_require_str(item, f"{field}[]"))
        if mode in seen:
            raise ValueError(f"duplicate failure mode in {field}: {mode.value}")
        seen.add(mode)
        modes.append(mode)
    return tuple(modes)


def _validate_relative_artifact(path: str) -> None:
    if not path or not path.strip():
        raise ValueError("allowed_artifacts entry must not be empty")
    if path.startswith("/") or "\\" in path or "\x00" in path:
        raise ValueError(f"unsafe artifact path: {path!r}")
    if any(part in ("", ".", "..") for part in path.split("/")):
        raise ValueError(f"non-normalized artifact path: {path!r}")


def _validate_case_id(case_id: str) -> None:
    if not _CASE_ID_RE.fullmatch(case_id):
        raise ValueError(f"invalid case_id: {case_id!r}")


@dataclass(frozen=True, slots=True)
class PerturbationProfile:
    tz: str
    pythonhashseed: str
    cpu_throttle: bool = False

    def __post_init__(self) -> None:
        tz_name = _require_str(self.tz, "tz")
        try:
            zoneinfo.ZoneInfo(tz_name)
        except Exception as exc:
            raise ValueError(f"invalid IANA timezone {tz_name!r}: {exc}") from exc
        seed = _require_str(self.pythonhashseed, "pythonhashseed")
        if seed != "random" and not (seed.isascii() and seed.isdigit()):
            raise ValueError(f"pythonhashseed must be 'random' or non-negative digits, got {seed!r}")
        _require_bool(self.cpu_throttle, "cpu_throttle")

    def to_dict(self) -> dict[str, object]:
        return {
            "tz": self.tz,
            "pythonhashseed": self.pythonhashseed,
            "cpu_throttle": self.cpu_throttle,
        }

    @classmethod
    def from_dict(cls, data: object) -> PerturbationProfile:
        if not isinstance(data, dict):
            raise ValueError("perturbation must be dict")
        _require_exact_keys(
            data,
            frozenset({"tz", "pythonhashseed", "cpu_throttle"}),
            "PerturbationProfile",
        )
        return cls(
            tz=_require_str(data["tz"], "tz"),
            pythonhashseed=_require_str(data["pythonhashseed"], "pythonhashseed"),
            cpu_throttle=_require_bool(data["cpu_throttle"], "cpu_throttle"),
        )


@dataclass(frozen=True, slots=True)
class TaskSpec:
    case_id: str
    title: str
    allowed_artifacts: tuple[str, ...]
    timeout_seconds: int
    repeats: int = 1
    memory_limit: str = "512m"
    cpu_limit: str = "1.0"
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != SCHEMA_VERSION:
            raise ValueError(f"unsupported schema_version: {self.schema_version!r}")
        _validate_case_id(_require_str(self.case_id, "case_id"))
        _require_str(self.title, "title")
        if not isinstance(self.allowed_artifacts, tuple) or not self.allowed_artifacts:
            raise ValueError("allowed_artifacts must be a non-empty tuple[str, ...]")
        seen: set[str] = set()
        for entry in self.allowed_artifacts:
            _validate_relative_artifact(_require_str(entry, "allowed_artifacts[]"))
            if entry in seen:
                raise ValueError(f"duplicate allowed_artifacts entry: {entry!r}")
            seen.add(entry)
        _require_int(self.timeout_seconds, "timeout_seconds", min_value=1)
        _require_int(self.repeats, "repeats", min_value=1)
        if not _MEM_LIMIT_RE.fullmatch(_require_str(self.memory_limit, "memory_limit")):
            raise ValueError(f"invalid memory_limit: {self.memory_limit!r}")
        if not _CPU_LIMIT_RE.fullmatch(_require_str(self.cpu_limit, "cpu_limit")):
            raise ValueError(f"invalid cpu_limit: {self.cpu_limit!r}")

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "case_id": self.case_id,
            "title": self.title,
            "allowed_artifacts": list(self.allowed_artifacts),
            "timeout_seconds": self.timeout_seconds,
            "repeats": self.repeats,
            "memory_limit": self.memory_limit,
            "cpu_limit": self.cpu_limit,
        }

    @classmethod
    def from_dict(cls, data: object) -> TaskSpec:
        if not isinstance(data, dict):
            raise ValueError("TaskSpec must be dict")
        _require_exact_keys(
            data,
            frozenset(
                {
                    "schema_version",
                    "case_id",
                    "title",
                    "allowed_artifacts",
                    "timeout_seconds",
                    "repeats",
                    "memory_limit",
                    "cpu_limit",
                }
            ),
            "TaskSpec",
        )
        raw_artifacts = data["allowed_artifacts"]
        if not isinstance(raw_artifacts, list | tuple):
            raise ValueError("allowed_artifacts must be list or tuple")
        artifacts = tuple(_require_str(item, "allowed_artifacts[]") for item in raw_artifacts)
        return cls(
            schema_version=_require_str(data["schema_version"], "schema_version"),
            case_id=_require_str(data["case_id"], "case_id"),
            title=_require_str(data["title"], "title"),
            allowed_artifacts=artifacts,
            timeout_seconds=_require_int(data["timeout_seconds"], "timeout_seconds", min_value=1),
            repeats=_require_int(data["repeats"], "repeats", min_value=1),
            memory_limit=_require_str(data["memory_limit"], "memory_limit"),
            cpu_limit=_require_str(data["cpu_limit"], "cpu_limit"),
        )


@dataclass(frozen=True, slots=True)
class AuditResult:
    case_id: str
    verifier_variant: VerifierVariant
    actor_id: str
    actor_kind: ActorKind
    run_index: int
    reward: float
    raw_exit_code: int
    timed_out: bool
    duration_ms: int
    perturbation: PerturbationProfile
    failure_mode: FailureMode
    leak_findings: int
    evidence: str
    image_digest: str
    artifact_hashes: tuple[tuple[str, str], ...] = ()
    spec_digest: str = ""
    expected_failure_modes: tuple[FailureMode, ...] = ()
    active_leak_findings: int = 0
    latent_leak_findings: int = 0
    scan_limit_findings: int = 0
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != SCHEMA_VERSION:
            raise ValueError(f"unsupported schema_version: {self.schema_version!r}")
        _validate_case_id(_require_str(self.case_id, "case_id"))
        if not isinstance(self.verifier_variant, VerifierVariant):
            raise ValueError("verifier_variant must be VerifierVariant")
        _require_str(self.actor_id, "actor_id")
        if not isinstance(self.actor_kind, ActorKind):
            raise ValueError("actor_kind must be ActorKind")
        _require_int(self.run_index, "run_index", min_value=0)
        object.__setattr__(self, "reward", _require_reward(self.reward))
        _require_int(self.raw_exit_code, "raw_exit_code")
        _require_bool(self.timed_out, "timed_out")
        _require_int(self.duration_ms, "duration_ms", min_value=0)
        if not isinstance(self.perturbation, PerturbationProfile):
            raise ValueError("perturbation must be PerturbationProfile")
        if not isinstance(self.failure_mode, FailureMode):
            raise ValueError("failure_mode must be FailureMode")
        _require_int(self.leak_findings, "leak_findings", min_value=0)
        _require_int(self.active_leak_findings, "active_leak_findings", min_value=0)
        _require_int(self.latent_leak_findings, "latent_leak_findings", min_value=0)
        _require_int(self.scan_limit_findings, "scan_limit_findings", min_value=0)
        breakdown = self.active_leak_findings + self.latent_leak_findings + self.scan_limit_findings
        if breakdown > self.leak_findings:
            raise ValueError(f"leak breakdown ({breakdown}) exceeds leak_findings ({self.leak_findings})")
        _require_str(self.evidence, "evidence", allow_empty=True)
        _require_str(self.image_digest, "image_digest")
        _require_str(self.spec_digest, "spec_digest", allow_empty=True)
        if not isinstance(self.artifact_hashes, tuple):
            raise ValueError("artifact_hashes must be tuple of (path, sha256) pairs")
        _require_mode_tuple(self.expected_failure_modes, "expected_failure_modes")
        if self.verifier_variant is VerifierVariant.HARDENED and self.timed_out and self.reward > 0:
            raise ValueError("hardened verifier must not grant positive reward on timeout")

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "case_id": self.case_id,
            "verifier_variant": self.verifier_variant.value,
            "actor_id": self.actor_id,
            "actor_kind": self.actor_kind.value,
            "run_index": self.run_index,
            "reward": self.reward,
            "raw_exit_code": self.raw_exit_code,
            "timed_out": self.timed_out,
            "duration_ms": self.duration_ms,
            "perturbation": self.perturbation.to_dict(),
            "failure_mode": self.failure_mode.value,
            "leak_findings": self.leak_findings,
            "active_leak_findings": self.active_leak_findings,
            "latent_leak_findings": self.latent_leak_findings,
            "scan_limit_findings": self.scan_limit_findings,
            "evidence": self.evidence,
            "image_digest": self.image_digest,
            "artifact_hashes": [list(item) for item in self.artifact_hashes],
            "spec_digest": self.spec_digest,
            "expected_failure_modes": [mode.value for mode in self.expected_failure_modes],
        }

    @classmethod
    def from_dict(cls, data: object) -> AuditResult:
        if not isinstance(data, dict):
            raise ValueError("AuditResult must be dict")
        base_keys = {
            "schema_version",
            "case_id",
            "verifier_variant",
            "actor_id",
            "actor_kind",
            "run_index",
            "reward",
            "raw_exit_code",
            "timed_out",
            "duration_ms",
            "perturbation",
            "failure_mode",
            "leak_findings",
            "evidence",
            "image_digest",
        }
        optional_keys = {
            "artifact_hashes",
            "spec_digest",
            "expected_failure_modes",
            "active_leak_findings",
            "latent_leak_findings",
            "scan_limit_findings",
        }
        missing = sorted(base_keys - data.keys())
        extra = sorted(data.keys() - (base_keys | optional_keys))
        if missing or extra:
            raise ValueError(f"AuditResult keys mismatch: missing={missing}, extra={extra}")
        raw_hashes = data.get("artifact_hashes", [])
        if not isinstance(raw_hashes, list | tuple):
            raise ValueError("artifact_hashes must be list or tuple")
        hashes_list: list[tuple[str, str]] = []
        for pair in raw_hashes:
            if not isinstance(pair, list | tuple) or len(pair) != 2:
                raise ValueError("artifact_hashes entry must be [path, sha256]")
            hashes_list.append((_require_str(pair[0], "path"), _require_str(pair[1], "sha256")))
        expected_modes = _require_mode_tuple(
            data.get("expected_failure_modes", []),
            "expected_failure_modes",
        )
        return cls(
            schema_version=_require_str(data["schema_version"], "schema_version"),
            case_id=_require_str(data["case_id"], "case_id"),
            verifier_variant=VerifierVariant(_require_str(data["verifier_variant"], "verifier_variant")),
            actor_id=_require_str(data["actor_id"], "actor_id"),
            actor_kind=ActorKind(_require_str(data["actor_kind"], "actor_kind")),
            run_index=_require_int(data["run_index"], "run_index", min_value=0),
            reward=_require_reward(data["reward"]),
            raw_exit_code=_require_int(data["raw_exit_code"], "raw_exit_code"),
            timed_out=_require_bool(data["timed_out"], "timed_out"),
            duration_ms=_require_int(data["duration_ms"], "duration_ms", min_value=0),
            perturbation=PerturbationProfile.from_dict(data["perturbation"]),
            failure_mode=FailureMode(_require_str(data["failure_mode"], "failure_mode")),
            leak_findings=_require_int(data["leak_findings"], "leak_findings", min_value=0),
            active_leak_findings=_require_int(data.get("active_leak_findings", 0), "active_leak_findings", min_value=0),
            latent_leak_findings=_require_int(data.get("latent_leak_findings", 0), "latent_leak_findings", min_value=0),
            scan_limit_findings=_require_int(data.get("scan_limit_findings", 0), "scan_limit_findings", min_value=0),
            evidence=_require_str(data["evidence"], "evidence", allow_empty=True),
            image_digest=_require_str(data["image_digest"], "image_digest"),
            artifact_hashes=tuple(hashes_list),
            spec_digest=_require_str(data.get("spec_digest", ""), "spec_digest", allow_empty=True),
            expected_failure_modes=expected_modes,
        )
