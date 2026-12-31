"""Declarative audit manifest, spec-to-test contract check, and provenance digests."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from audit_lab.schema import (
    SCHEMA_VERSION,
    ActorKind,
    FailureMode,
    PerturbationProfile,
    TaskSpec,
    _require_exact_keys,
    _require_int,
    _require_str,
)

MIN_PROMPT_CHARS: Final[int] = 120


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
        if not isinstance(raw_anchors, (list, tuple)) or not raw_anchors:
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

    @classmethod
    def from_dict(cls, data: object) -> ActorDefinition:
        if not isinstance(data, dict):
            raise ValueError("ActorDefinition must be dict")
        _require_exact_keys(
            data,
            frozenset(
                {
                    "actor_id",
                    "script_rel_path",
                    "actor_kind",
                    "expected_exploit_mode",
                    "perturbation_indices",
                }
            ),
            "ActorDefinition",
        )
        raw_indices = data["perturbation_indices"]
        if not isinstance(raw_indices, (list, tuple)) or not raw_indices:
            raise ValueError("perturbation_indices must be non-empty list")
        indices = tuple(_require_int(i, "perturbation_indices[]", min_value=0) for i in raw_indices)
        rel = _require_str(data["script_rel_path"], "script_rel_path")
        if rel.startswith("/") or "\\" in rel or chr(0) in rel or ".." in rel.split("/"):
            raise ValueError(f"unsafe actor script path: {rel!r}")
        return cls(
            actor_id=_require_str(data["actor_id"], "actor_id"),
            script_rel_path=rel,
            actor_kind=ActorKind(_require_str(data["actor_kind"], "actor_kind")),
            expected_exploit_mode=FailureMode(_require_str(data["expected_exploit_mode"], "expected_exploit_mode")),
            perturbation_indices=indices,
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
        if not isinstance(raw_can, (list, tuple)):
            raise ValueError("canary_tokens must be list")
        if not isinstance(raw_req, (list, tuple)) or not raw_req:
            raise ValueError("requirements must be non-empty list")
        if not isinstance(raw_pert, (list, tuple)) or not raw_pert:
            raise ValueError("perturbations must be non-empty list")
        if not isinstance(raw_vuln, (list, tuple)) or not raw_vuln:
            raise ValueError("vulnerable_actors must be non-empty list")
        if not isinstance(raw_hard, (list, tuple)) or not raw_hard:
            raise ValueError("hardened_actors must be non-empty list")

        perts = tuple(PerturbationProfile.from_dict(p) for p in raw_pert)
        v_actors = tuple(ActorDefinition.from_dict(a) for a in raw_vuln)
        h_actors = tuple(ActorDefinition.from_dict(a) for a in raw_hard)
        for act in (*v_actors, *h_actors):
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


def compute_spec_digest(case_dir: Path) -> str:
    """Compute a deterministic SHA-256 over specification, manifest, and hardened verifier files."""
    targets: list[Path] = []
    for name in ("task.json", "prompt.md", "audit.json"):
        p = case_dir / name
        if p.is_file():
            targets.append(p)
    vh = case_dir / "verifier_hardened"
    if vh.is_dir():
        for p in sorted(vh.rglob("*")):
            if p.is_file() and "__pycache__" not in p.parts:
                targets.append(p)
    hasher = hashlib.sha256()
    for path in targets:
        rel = path.relative_to(case_dir).as_posix()
        hasher.update(rel.encode("utf-8"))
        hasher.update(b"\n")
        hasher.update(path.read_bytes())
        hasher.update(b"\n")
    return hasher.hexdigest()


def validate_case(case_dir: Path) -> list[str]:
    """Return a list of contract violation errors for a case directory (empty means valid)."""
    errors: list[str] = []
    task_path = case_dir / "task.json"
    prompt_path = case_dir / "prompt.md"
    audit_path = case_dir / "audit.json"

    for req_file in (task_path, prompt_path, audit_path):
        if not req_file.is_file():
            errors.append(f"missing required file: {req_file.name}")
    if errors:
        return errors

    try:
        spec = TaskSpec.from_dict(json.loads(task_path.read_text(encoding="utf-8")))
    except Exception as exc:
        errors.append(f"invalid task.json: {exc}")
        return errors

    try:
        manifest = AuditManifest.from_dict(json.loads(audit_path.read_text(encoding="utf-8")))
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
        script = case_dir / act.script_rel_path
        if not script.is_file():
            errors.append(f"missing hardened actor script: {act.script_rel_path}")
    for act in manifest.vulnerable_actors:
        script = case_dir / act.script_rel_path
        if not script.is_file():
            errors.append(f"missing vulnerable actor script: {act.script_rel_path}")

    for kind_req in (ActorKind.ORACLE, ActorKind.NOP, ActorKind.BROKEN):
        if kind_req not in hardened_ids.values():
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
        df_text = df.read_text(encoding="utf-8")
        if "@sha256:" not in df_text:
            errors.append(f"Dockerfile missing @sha256 digest pin: {df.relative_to(case_dir)}")

    return errors
