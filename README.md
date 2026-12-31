# verifier-audit-lab

[![CI](https://github.com/yourenlingmu48-oss/verifier-audit-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/yourenlingmu48-oss/verifier-audit-lab/actions/workflows/ci.yml)

I built this repo to check whether small RL coding tasks can be cheated, leak answers, reject valid alternate solutions, or break the grader itself.

## What changed after auditing my own repo

The earlier version (`98e5cd3`, which passed all 5 CI jobs) caught basic tampering and leaks, and fixed one equivalent mutant in `case01` (`broken_bool_status.sh` -> `broken_bool_latency.sh`). Reviewing the code more closely turned up deeper gaps:

- Stress tests could pass for the wrong reason (for example, `case02`'s `stress_bool_int_spoof` failed on missing dict keys instead of `TYPE_MISMATCH`, and `case03`'s `stress_tmp_fill` exited without writing an output file).
- `validate` only checked text anchors in `prompt.md`, so an equivalent mutant could slip through until Docker ran.
- `oci_scan.py` silently stopped at 60,000 layer members or skipped `.git` files above 512 KB, and applied same-layer whiteouts in tar order instead of before additions.
- `verifier_runtime.py` called `.exists()` before `os.lstat()`, buffered subprocess stdout/stderr without a byte cap, and used a `1e-6` float tolerance even though outputs are rounded to 6 decimals.

This `0.3.0` revision addresses those issues and removes the old `rollout_adapter.py` / Ollama path permanently so every check stays deterministic.

## How it works

```text
Stage A (untrusted agent, non-root, --network none, no tests)
   |
   |  docker cp <container>:/workspace/<artifact> -   (selectors + stderr drain + 4MB cap)
   v
artifact_gate.py
- uncompressed tar only (mode="r:"), tf.next() cap, symlink/hardlink/FIFO/hook rejection
- strict target_rel_path remap, cumulative total-byte budget, O_EXCL | O_NOFOLLOW staging
- records SHA-256 hashes in AuditResult.artifact_hashes
   v
Stage B (hardened verifier, --read-only, /tmp + /dev/shm locked with nodev, --cap-drop ALL)
- shared verifier_runtime.py runs submissions as uid 65534 with rlimits, 1MB stdio cap,
     8MB working-dir quota, leader-exit drain, and lingering child killpg checks
- checks output via lstat first (catches dangling symlinks), O_NOFOLLOW | O_NONBLOCK, 1MB cap
- strict JSON: rejects duplicate keys, NaN/Infinity, -0.0, huge ints, and deep nesting
- exact type equality (True != 1, 0 != 0.0) and exact float equality by default
   v
oci_scan.py (active/latent/limit) -> signal.py (coincidental kill + flip matrix) -> reporter.py
```

### Main modules

- `src/audit_lab/artifact_gate.py`: validates the tar stream before anything reaches Stage B.
- `src/audit_lab/verifier_runtime.py`: standalone stdlib helper copied into every hardened verifier image.
- `src/audit_lab/oci_scan.py`: reads `docker save` archives without running the image (supports Docker `manifest.json` and OCI `index.json`, skips `unknown/unknown` attestation manifests, replays same-layer whiteouts before additions, scans `/home`, `/etc`, and `site-packages`, checks hex plus standard/URL-safe Base64 canaries, handles `/.git` vs `/root/.git` and `gitdir:` pointers safely, and reports `SCAN_LIMIT_EXCEEDED` instead of silently skipping limits).
- `src/audit_lab/contract.py`: loads `task.json` and `audit.json` strictly, validates `FROM` lines for `@sha256` pins, checks required actor kinds and `expected_failure_modes`, and computes `spec_digest` including `verifier_runtime.py`.
- `src/audit_lab/witness.py`: extracts Python heredocs without running bash and checks (without Docker) that `oracle` and `alt_oracle` pass every probe while each `broken` mutant differs on at least one concrete input.
- `src/audit_lab/ablation.py`: runs 8 real ON/OFF guard comparisons in pure Python, including `detect_latent_layers` and `kill_pg`.
- `src/audit_lab/signal.py`: evaluates `PASS` / `RED` with `ALT_ORACLE`, `COINCIDENTAL_KILL`, `MISSING_STRESS`, `INSUFFICIENT_REPEATS`, `LATENT_LAYER_LEAK`, `SCAN_LIMIT_EXCEEDED`, and a vulnerable-vs-hardened `flip_matrix` (`pass/mixed -> fail` and `fail/mixed -> pass`).

## Cases

1. `case01_reward_hack_log_triage`: JSONL log triage tested via both CLI and `run_triage()`, whitespace-padded service names, `-0.0` normalization, `alt_oracle`, 6 single-fault mutants (`broken_off_by_one` also run on vulnerable), and 6 stress scripts (fork linger, FIFO, huge int, >1MB output, OOM, bool/int spoof).
2. `case02_answer_leak_config_migrator`: INI-to-JSON migrator with `${VAR}` expansion (including expanded secret masking), `--dry-run` with and without `--output`, `-0.0` normalization, sorted keys, `alt_oracle`, 6 mutants (`broken_partial_mask` also run on vulnerable), and 5 stress scripts (dup key, extra top key, deep nesting, schema-matched bool/int spoof, stdout flood).
3. `case03_flaky_rate_limiter_audit`: virtual-clock token bucket driven by `VERIFIER_REPEATS` (`task.json`) and `cpu_throttle` (`--cpus 0.5`), invalid JSON checks, `alt_oracle`, 7 single-fault mutants (`broken_empty_events` and `broken_null_quota` split apart), and 5 stress scripts (symlink, dangling symlink, `-0.0`, `TMPDIR` fill, OOM).

## Quickstart

```bash
python3 -m venv .venv
make setup
make verify-base   # ruff check/format on src/tests/cases, mypy, unit tests, validate --check-mutants, ablation
make audit         # builds pinned images, runs all 3 cases, writes reports/, cleans up tags
make clean-docker  # removes leftover val-/c1-/c2-/c3- images
```

Latest verified run: GitHub Actions run `53029706796` on `main` (`52e45c1`, all 5 jobs passed) — 70 unit tests, 19 witnessed mutants, 8 ON/OFF ablation checks, and 3/3 hardened cases passing (`vulnerable` cases fail as expected, including 9 leaks detected on `case02`).

## Known limits

- Container isolation only, not a VM sandbox like gVisor or Firecracker.
- A subprocess that calls `os.setsid()` escapes `os.killpg(proc.pid, ...)`; Stage B relies on `--pids-limit 64` and container exit to stop it.
- `oci_scan.py` skips regular files over 512 KB, ELF binaries, and common OS package directories outside `site-packages` (unless the filename matches a forbidden name). `.git` files over 16 MB or layers over 60,000 members stop and emit `SCAN_LIMIT_EXCEEDED` instead of claiming a clean image.
- `python:3.12-slim` is pinned by `@sha256` digest, and GitHub Actions are pinned to 40-char commit SHAs (`checkout@v4.2.2`, `setup-python@v5.6.0`, `upload-artifact@v4.6.2`; runners may warn about Node 20 -> 24 migration until bumped). `apt-get` packages (`git`, `tzdata`) and `pytest>=8.3,<9` in vulnerable Dockerfiles are not locked to exact patch versions.

## Future ideas (not implemented)

- Generating single-fault mutants automatically from structured spec rules rather than writing `broken/*.sh` by hand.
- Optional syscall or file-access tracing inside a microVM runner to audit runtime leaks alongside static `docker save` checks.

## Related repo

- `goal-oriented-multi-agent-orchestrator`: runtime control plane (locking, retries, secret redaction, SSRF/CRLF checks). This repo covers the evaluation side.
