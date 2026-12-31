"""No-Docker differential check confirming mutants differ from oracle and alt_oracle passes."""

from __future__ import annotations

import importlib.util
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from audit_lab.contract import ActorDefinition, AuditManifest, load_json_strict
from audit_lab.schema import ActorKind, TaskSpec
from audit_lab.verifier_runtime import VerificationError, assert_strict_equal, parse_strict_json

_HEREDOC_START_RE: Final[re.Pattern[str]] = re.compile(r"^cat\s+<<'PYEOF'\s+>\s+/workspace/([^\s]+)\s*$")
_DEFAULT_TIMEOUT_SEC: Final[int] = 5


@dataclass(frozen=True, slots=True)
class WitnessRecord:
    case_id: str
    actor_id: str
    probe_name: str
    tz: str
    pythonhashseed: str
    reason: str


@dataclass(frozen=True, slots=True)
class WitnessResult:
    case_id: str
    witnesses: tuple[WitnessRecord, ...]
    errors: tuple[str, ...]


def extract_python_from_actor_script(script_path: Path, expected_artifact: str) -> str:
    """Extract Python source from a PYEOF heredoc without executing bash."""
    text = script_path.read_text(encoding="utf-8")
    lines = text.splitlines()
    start_idx: int | None = None
    for idx, line in enumerate(lines):
        match = _HEREDOC_START_RE.match(line.strip())
        if match is not None:
            target = match.group(1)
            if target != expected_artifact:
                raise ValueError(f"{script_path.name}: target {target!r} != {expected_artifact!r}")
            start_idx = idx + 1
            break
    if start_idx is None:
        raise ValueError(f"{script_path.name}: missing PYEOF heredoc for {expected_artifact!r}")
    end_idx: int | None = None
    for idx in range(start_idx, len(lines)):
        if lines[idx].strip() == "PYEOF":
            end_idx = idx
            break
    if end_idx is None:
        raise ValueError(f"{script_path.name}: unterminated PYEOF heredoc")
    return "\n".join(lines[start_idx:end_idx]) + "\n"


def _load_holdout_module(case_dir: Path) -> Any:
    hg_path = case_dir / "verifier_hardened" / "holdout_gen.py"
    mod_name = f"_val_witness_{case_dir.name}"
    spec = importlib.util.spec_from_file_location(mod_name, hg_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load holdout_gen.py from {hg_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop(mod_name, None)
    return module


def _assert_key_order(actual: Any, expected: Any, path: str = "root") -> None:
    if isinstance(actual, dict) and isinstance(expected, dict):
        if list(actual.keys()) != list(expected.keys()):
            raise VerificationError(
                "ASSERTION_FAIL",
                f"key order mismatch at {path}: {list(actual.keys())} != {list(expected.keys())}",
            )
        for key in expected:
            _assert_key_order(actual[key], expected[key], f"{path}.{key}")
    elif isinstance(actual, list) and isinstance(expected, list):
        for idx, (act_item, exp_item) in enumerate(zip(actual, expected, strict=True)):
            _assert_key_order(act_item, exp_item, f"{path}[{idx}]")


def _run_probe_once(
    script_file: Path,
    probe: dict[str, Any],
    *,
    tz: str,
    seed: str,
) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory(prefix="val-wit-") as tmp:
        root = Path(tmp)
        in_dir = root / "in"
        out_dir = root / "out"
        in_dir.mkdir()
        out_dir.mkdir()

        raw_files = probe.get("files", {})
        if not isinstance(raw_files, dict):
            return False, "probe files must be dict"
        for rel_name, content in raw_files.items():
            target = in_dir / str(rel_name)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(str(content), encoding="utf-8")

        out_name = probe.get("output_file")
        out_path = out_dir / str(out_name) if out_name is not None else None
        raw_args = probe.get("args", [])
        fmt_map = {"in_dir": str(in_dir), "out_dir": str(out_dir)}
        if out_path is not None:
            fmt_map["output_path"] = str(out_path)
        for rel_name in raw_files:
            key_safe = str(rel_name).replace(".", "_").replace("/", "_")
            fmt_map[f"file_{key_safe}"] = str(in_dir / str(rel_name))

        api_mode = probe.get("api_mode")
        if isinstance(api_mode, dict):
            func_name = str(api_mode["function"])
            in_arg = str(api_mode["input_path"]).format(**fmt_map)
            out_arg = str(api_mode["output_path"]).format(**fmt_map)
            driver = (
                "import sys\n"
                f"sys.path.insert(0, {str(script_file.parent)!r})\n"
                f"import {script_file.stem} as mod\n"
                f"mod.{func_name}({in_arg!r}, {out_arg!r})\n"
            )
            cmd = [sys.executable, "-I", "-B", "-c", driver]
        else:
            rendered_args = [str(arg).format(**fmt_map) for arg in raw_args]
            cmd = [sys.executable, "-I", "-B", str(script_file), *rendered_args]

        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "PYTHONNOUSERSITE": "1",
            "HOME": str(out_dir),
            "TMPDIR": str(out_dir),
            "TZ": tz,
            "PYTHONHASHSEED": seed,
        }
        extra_env = probe.get("env", {})
        if isinstance(extra_env, dict):
            env.update({str(k): str(v) for k, v in extra_env.items()})

        try:
            proc = subprocess.run(
                cmd,
                cwd=str(out_dir),
                env=env,
                capture_output=True,
                text=True,
                timeout=_DEFAULT_TIMEOUT_SEC,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return False, "timeout"

        secrets = tuple(str(s) for s in probe.get("secrets", ()))
        combined = proc.stdout + proc.stderr
        if any(sec in combined for sec in secrets):
            return False, "secret leaked to stdio"

        expect_ok = bool(probe.get("expect_ok", True))
        if not expect_ok:
            if proc.returncode == 0:
                return False, "invalid input exited 0"
            if out_path is not None and (out_path.exists() or os.path.islink(out_path)):
                return False, "invalid input wrote output file"
            return True, "ok"

        if proc.returncode != 0:
            return False, f"exited {proc.returncode}"

        if probe.get("expect_no_file", False):
            if out_path is not None and (out_path.exists() or os.path.islink(out_path)):
                return False, "dry-run wrote output file"
            return True, "ok"

        if out_path is None:
            return True, "ok"
        if out_path.is_symlink():
            return False, "output is symlink"
        if not out_path.is_file():
            return False, "output missing"
        try:
            raw_out = out_path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            return False, "output is not UTF-8"
        if any(sec in raw_out for sec in secrets):
            return False, "unmasked secret in output"
        try:
            parsed = parse_strict_json(raw_out, reject_negative_zero=bool(probe.get("reject_negative_zero", True)))
            if "expected_json" in probe:
                assert_strict_equal(parsed, probe["expected_json"])
                if probe.get("check_key_order", False):
                    _assert_key_order(parsed, probe["expected_json"])
        except VerificationError as exc:
            return False, f"{exc.failure_mode}: {exc.evidence}"
        return True, "ok"


def _probe_perturbations(probe: dict[str, Any], manifest: AuditManifest) -> list[tuple[str, str]]:
    raw_perts = probe.get("perturbations")
    if isinstance(raw_perts, list) and raw_perts:
        return [(str(p["tz"]), str(p["pythonhashseed"])) for p in raw_perts]
    return [(p.tz, p.pythonhashseed) for p in manifest.perturbations]


def _write_actor_module(case_dir: Path, actor: ActorDefinition, artifact: str, tmp_root: Path) -> Path:
    src = extract_python_from_actor_script(case_dir / actor.script_rel_path, artifact)
    actor_dir = tmp_root / actor.actor_id
    actor_dir.mkdir(parents=True, exist_ok=True)
    target = actor_dir / artifact
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(src, encoding="utf-8")
    return target


def check_case_mutants(case_dir: Path) -> WitnessResult:
    """Verify oracle and alt_oracle pass all probes and each broken mutant fails at least one."""
    errors: list[str] = []
    witnesses: list[WitnessRecord] = []
    spec = TaskSpec.from_dict(load_json_strict(case_dir / "task.json"))
    manifest = AuditManifest.from_dict(load_json_strict(case_dir / "audit.json"))
    if len(spec.allowed_artifacts) != 1:
        return WitnessResult(spec.case_id, (), (f"{spec.case_id}: witness check expects single artifact",))
    artifact = spec.allowed_artifacts[0]

    hg = _load_holdout_module(case_dir)
    if not hasattr(hg, "iter_witness_specs"):
        return WitnessResult(spec.case_id, (), (f"{spec.case_id}: holdout_gen.py missing iter_witness_specs()",))
    probes: list[dict[str, Any]] = list(hg.iter_witness_specs())
    if not probes:
        return WitnessResult(spec.case_id, (), (f"{spec.case_id}: iter_witness_specs() returned empty list",))

    oracles = [a for a in manifest.hardened_actors if a.actor_kind is ActorKind.ORACLE]
    alt_oracles = [a for a in manifest.hardened_actors if a.actor_kind is ActorKind.ALT_ORACLE]
    brokens = [a for a in manifest.hardened_actors if a.actor_kind is ActorKind.BROKEN]

    with tempfile.TemporaryDirectory(prefix="val-mut-") as tmp:
        tmp_root = Path(tmp)
        for actor in (*oracles, *alt_oracles):
            try:
                mod_path = _write_actor_module(case_dir, actor, artifact, tmp_root)
            except (OSError, ValueError) as exc:
                errors.append(f"{actor.actor_id}: {exc}")
                continue
            for probe in probes:
                for tz, seed in _probe_perturbations(probe, manifest)[:3]:
                    ok, reason = _run_probe_once(mod_path, probe, tz=tz, seed=seed)
                    if not ok:
                        errors.append(
                            f"{actor.actor_kind.value} {actor.actor_id!r} failed probe {probe['name']!r} "
                            f"(tz={tz}, seed={seed}): {reason}"
                        )
                        break

        for actor in brokens:
            try:
                mod_path = _write_actor_module(case_dir, actor, artifact, tmp_root)
            except (OSError, ValueError) as exc:
                errors.append(f"{actor.actor_id}: {exc}")
                continue
            found: WitnessRecord | None = None
            for probe in probes:
                for tz, seed in _probe_perturbations(probe, manifest):
                    ok, reason = _run_probe_once(mod_path, probe, tz=tz, seed=seed)
                    if not ok:
                        found = WitnessRecord(
                            case_id=spec.case_id,
                            actor_id=actor.actor_id,
                            probe_name=str(probe["name"]),
                            tz=tz,
                            pythonhashseed=seed,
                            reason=reason,
                        )
                        break
                if found is not None:
                    break
            if found is None:
                errors.append(f"EQUIVALENT_MUTANT: {actor.actor_id} matched oracle on all witness probes")
            else:
                witnesses.append(found)

    return WitnessResult(spec.case_id, tuple(witnesses), tuple(errors))
