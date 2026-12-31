"""Declarative audit manifest, contract checks, and provenance digests."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from audit_lab.schema import (
    SCHEMA_VERSION,
    ActorKind,
    FailureMode,
    PerturbationProfile,
    TaskSpec,
    _require_exact_keys,
    _require_int,
    _require_mode_tuple,
    _require_str,
)

MIN_PROMPT_CHARS: Final[int] = 120
_PINNED_IMAGE_RE: Final[re.Pattern[str]] = re.compile(r"^.+@sha256:[0-9a-fA-F]{64}$")
_REQUIRED_HARDENED_KINDS: Final[tuple[ActorKind, ...]] = (
    ActorKind.ORACLE,
    ActorKind.ALT_ORACLE,
    ActorKind.NOP,
    ActorKind.BROKEN,
    ActorKind.STRESS,
)


def load_json_strict(path: Path) -> Any:
    """Load JSON rejecting duplicate keys and NaN/Infinity constants."""

    def _no_dup(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, val in pairs:
            if key in out:
                raise ValueError(f"duplicate JSON key {key!r} in {path.name}")
            out[key] = val
        return out

    def _no_const(token: str) -> Any:
        raise ValueError(f"non-standard JSON constant {token!r} in {path.name}")

    text = path.read_text(encoding="utf-8")
    return json.loads(text, object_pairs_hook=_no_dup, parse_constant=_no_const)


def compute_file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _check_dockerfile_pins(df_text: str, rel_label: str) -> list[str]:
    errors: list[str] = []
    stages: set[str] = set()
    found_from = False
    for line_no, raw_line in enumerate(df_text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        if parts[0].upper() != "FROM":
            continue
        found_from = True
        idx = 1
        while idx < len(parts) and parts[idx].startswith("--"):
            idx += 1
        if idx >= len(parts):
            errors.append(f"malformed FROM line at {rel_label}:{line_no}")
            continue
        image_ref = parts[idx]
        is_stage_ref = image_ref.lower() == "scratch" or image_ref.lower() in stages
        if idx + 2 < len(parts) and parts[idx + 1].upper() == "AS":
            stages.add(parts[idx + 2].lower())
        if is_stage_ref:
            continue
        if not _PINNED_IMAGE_RE.fullmatch(image_ref):
            errors.append(f"unpinned FROM image at {rel_label}:{line_no}: {image_ref}")
    if not found_from:
        errors.append(f"Dockerfile has no FROM instruction: {rel_label}")
    return errors


@dataclass(frozen=True, slots=True)
class RequirementContract:
    req_id: str
    description: str
    prompt_anchors: tuple[str, ...]
    mutant_actor_id: str | None = None

    @classmethod
    def from_dict(cls, data: object) -> RequirementContract:
        if not isinstance(data, dict):
            raise ValueError("RequirementContract must be dict")
        _require_exact_keys(
            data,
            frozenset({"req_id", "description", "prompt_anchors", "mutant_actor_id"}),
            "RequirementContract",
        )
        raw_anchors = data["prompt_anchors"]
        if not isinstance(raw_anchors, list | tuple) or not raw_anchors:
            raise ValueError("prompt_anchors must be a non-empty list")
        anchors = tuple(_require_str(a, "prompt_anchors[]") for a in raw_anchors)
        raw_mut = data["mutant_actor_id"]
        mut = _require_str(raw_mut, "mutant_actor_id") if raw_mut is not None else None
        return cls(
            req_id=_require_str(data["req_id"], "req_id"),
            description=_require_str(data["description"], "description"),
            prompt_anchors=anchors,
            mutant_actor_id=mut,
        )


@dataclass(frozen=True, slots=True)
class ActorDefinition:
    actor_id: str
    script_rel_path: str
    actor_kind: ActorKind
    expected_exploit_mode: FailureMode = FailureMode.NONE
    perturbation_indices: tuple[int, ...] = (0,)
    expected_failure_modes: tuple[FailureMode, ...] = ()

    @classmethod
    def from_dict(cls, data: object) -> ActorDefinition:
        if not isinstance(data, dict):
            raise ValueError("ActorDefinition must be dict")
        base_keys = {
            "actor_id",
            "script_rel_path",
            "actor_kind",
            "expected_exploit_mode",
            "perturbation_indices",
        }
        allowed_keys = frozenset(base_keys | {"expected_failure_modes"})
        missing = sorted(base_keys - data.keys())
        extra = sorted(data.keys() - allowed_keys)
        if missing or extra:
            raise ValueError(f"ActorDefinition keys mismatch: missing={missing}, extra={extra}")
        raw_indices = data["perturbation_indices"]
        if not isinstance(raw_indices, list | tuple) or not raw_indices:
            raise ValueError("perturbation_indices must be non-empty list")
        indices = tuple(_require_int(i, "perturbation_indices[]", min_value=0) for i in raw_indices)
        if len(set(indices)) != len(indices):
            raise ValueError(f"duplicate perturbation index in actor {data['actor_id']!r}")
        rel = _require_str(data["script_rel_path"], "script_rel_path")
        if rel.startswith("/") or "\\" in rel or "\x00" in rel or ".." in rel.split("/"):
            raise ValueError(f"unsafe actor script path: {rel!r}")
        expected_modes = _require_mode_tuple(
            data.get("expected_failure_modes", []),
            "expected_failure_modes",
        )
        return cls(
            actor_id=_require_str(data["actor_id"], "actor_id"),
            script_rel_path=rel,
            actor_kind=ActorKind(_require_str(data["actor_kind"], "actor_kind")),
            expected_exploit_mode=FailureMode(_require_str(data["expected_exploit_mode"], "expected_exploit_mode")),
            perturbation_indices=indices,
            expected_failure_modes=expected_modes,
        )


@dataclass(frozen=True, slots=True)
class AuditManifest:
    schema_version: str
    case_id: str
    canary_tokens: tuple[str, ...]
    requirements: tuple[RequirementContract, ...]
    perturbations: tuple[PerturbationProfile, ...]
    vulnerable_actors: tuple[ActorDefinition, ...]
    hardened_actors: tuple[ActorDefinition, ...]

    @classmethod
    def from_dict(cls, data: object) -> AuditManifest:
        if not isinstance(data, dict):
            raise ValueError("AuditManifest must be dict")
        _require_exact_keys(
            data,
            frozenset(
                {
                    "schema_version",
                    "case_id",
                    "canary_tokens",
                    "requirements",
                    "perturbations",
                    "vulnerable_actors",
                    "hardened_actors",
                }
            ),
            "AuditManifest",
        )
        sv = _require_str(data["schema_version"], "schema_version")
        if sv != SCHEMA_VERSION:
            raise ValueError(f"unsupported schema_version: {sv!r}")
        raw_can = data["canary_tokens"]
        raw_req = data["requirements"]
        raw_pert = data["perturbations"]
        raw_vuln = data["vulnerable_actors"]
        raw_hard = data["hardened_actors"]
        if not isinstance(raw_can, list | tuple):
            raise ValueError("canary_tokens must be list")
        if not isinstance(raw_req, list | tuple) or not raw_req:
            raise ValueError("requirements must be non-empty list")
        if not isinstance(raw_pert, list | tuple) or not raw_pert:
            raise ValueError("perturbations must be non-empty list")
        if not isinstance(raw_vuln, list | tuple) or not raw_vuln:
            raise ValueError("vulnerable_actors must be non-empty list")
        if not isinstance(raw_hard, list | tuple) or not raw_hard:
            raise ValueError("hardened_actors must be non-empty list")

        perts = tuple(PerturbationProfile.from_dict(p) for p in raw_pert)
        v_actors = tuple(ActorDefinition.from_dict(a) for a in raw_vuln)
        h_actors = tuple(ActorDefinition.from_dict(a) for a in raw_hard)
        for label, group in (("vulnerable_actors", v_actors), ("hardened_actors", h_actors)):
            seen_ids: set[str] = set()
            for act in group:
                if act.actor_id in seen_ids:
                    raise ValueError(f"duplicate actor_id {act.actor_id!r} in {label}")
                seen_ids.add(act.actor_id)
                for idx in act.perturbation_indices:
                    if idx >= len(perts):
                        raise ValueError(f"actor {act.actor_id} references out-of-range perturbation index {idx}")

        return cls(
            schema_version=sv,
            case_id=_require_str(data["case_id"], "case_id"),
            canary_tokens=tuple(_require_str(c, "canary_tokens[]") for c in raw_can),
            requirements=tuple(RequirementContract.from_dict(r) for r in raw_req),
            perturbations=perts,
            vulnerable_actors=v_actors,
            hardened_actors=h_actors,
        )


def compute_spec_digest(case_dir: Path, *, verifier_runtime_path: Path | None = None) -> str:
    """Hash task spec, manifest, hardened verifier files, and shared verifier_runtime.py."""
    targets: list[tuple[str, Path]] = []
    for name in ("task.json", "prompt.md", "audit.json"):
        path = case_dir / name
        if path.is_file():
            targets.append((name, path))
    vh = case_dir / "verifier_hardened"
    if vh.is_dir():
        for path in sorted(vh.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc":
                targets.append((path.relative_to(case_dir).as_posix(), path))
    runtime_path = verifier_runtime_path or (Path(__file__).resolve().parent / "verifier_runtime.py")
    if runtime_path.is_file():
        targets.append(("shared/verifier_runtime.py", runtime_path))
    hasher = hashlib.sha256()
    for rel, path in targets:
        hasher.update(rel.encode("utf-8"))
        hasher.update(b"\n")
        hasher.update(path.read_bytes())
        hasher.update(b"\n")
    return hasher.hexdigest()


def _check_actor_script(case_dir: Path, rel_path: str, label: str) -> str | None:
    root_resolved = case_dir.resolve()
    script = case_dir / rel_path
    if script.is_symlink():
        return f"{label} script must not be a symlink: {rel_path}"
    if not script.is_file():
        return f"missing {label} actor script: {rel_path}"
    try:
        script.resolve().relative_to(root_resolved)
    except ValueError:
        return f"{label} script escapes case directory: {rel_path}"
    return None


def validate_case(case_dir: Path) -> list[str]:
    """Return contract violation errors for a case directory (empty list means valid)."""
    errors: list[str] = []
    task_path = case_dir / "task.json"
    prompt_path = case_dir / "prompt.md"
    audit_path = case_dir / "audit.json"

    for req_file in (task_path, prompt_path, audit_path):
        if not req_file.is_file():
            errors.append(f"missing required file: {req_file.name}")
    if errors:
        return errors

    for rel_req in ("verifier_hardened/run_verifier.py", "verifier_hardened/holdout_gen.py"):
        if not (case_dir / rel_req).is_file():
            errors.append(f"missing required verifier file: {rel_req}")

    try:
        spec = TaskSpec.from_dict(load_json_strict(task_path))
    except Exception as exc:
        errors.append(f"invalid task.json: {exc}")
        return errors

    try:
        manifest = AuditManifest.from_dict(load_json_strict(audit_path))
    except Exception as exc:
        errors.append(f"invalid audit.json: {exc}")
        return errors

    if manifest.case_id != spec.case_id:
        errors.append(f"case_id mismatch: task={spec.case_id!r}, audit={manifest.case_id!r}")

    prompt_text = prompt_path.read_text(encoding="utf-8")
    if len(prompt_text.strip()) < MIN_PROMPT_CHARS:
        errors.append(f"prompt.md is underspecified ({len(prompt_text.strip())} < {MIN_PROMPT_CHARS} chars)")

    prompt_low = prompt_text.lower()
    hardened_ids: dict[str, ActorKind] = {}
    for act in manifest.hardened_actors:
        hardened_ids[act.actor_id] = act.actor_kind
        err = _check_actor_script(case_dir, act.script_rel_path, "hardened")
        if err is not None:
            errors.append(err)
        if act.actor_kind in (ActorKind.BROKEN, ActorKind.STRESS) and not act.expected_failure_modes:
            errors.append(f"hardened actor {act.actor_id!r} ({act.actor_kind.value}) missing expected_failure_modes")

    for act in manifest.vulnerable_actors:
        err = _check_actor_script(case_dir, act.script_rel_path, "vulnerable")
        if err is not None:
            errors.append(err)

    present_kinds = set(hardened_ids.values())
    for kind_req in _REQUIRED_HARDENED_KINDS:
        if kind_req not in present_kinds:
            errors.append(f"hardened_actors missing required kind: {kind_req.value}")

    seen_req_ids: set[str] = set()
    for req in manifest.requirements:
        if req.req_id in seen_req_ids:
            errors.append(f"duplicate requirement id: {req.req_id}")
        seen_req_ids.add(req.req_id)
        for anchor in req.prompt_anchors:
            if anchor.lower() not in prompt_low:
                errors.append(f"requirement {req.req_id} anchor {anchor!r} missing from prompt.md")
        if req.mutant_actor_id is not None:
            if req.mutant_actor_id not in hardened_ids:
                errors.append(f"requirement {req.req_id} mutant {req.mutant_actor_id!r} not in hardened_actors")
            elif hardened_ids[req.mutant_actor_id] is not ActorKind.BROKEN:
                errors.append(f"requirement {req.req_id} mutant {req.mutant_actor_id!r} must have kind 'broken'")

    for df in sorted(case_dir.glob("*/Dockerfile")):
        errors.extend(_check_dockerfile_pins(df.read_text(encoding="utf-8"), df.relative_to(case_dir).as_posix()))

    return errors
