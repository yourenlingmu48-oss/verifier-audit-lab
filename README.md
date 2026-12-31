# verifier-audit-lab

[![CI](https://github.com/yourenlingmu48-oss/verifier-audit-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/yourenlingmu48-oss/verifier-audit-lab/actions/workflows/ci.yml)

I built this repo to check whether small RL coding tasks can be cheated, leak answers, or break the grader itself.

## Why I built and rebuilt it

When grading runs in the same container as an untrusted submission, an agent can edit the test file, hardcode sample outputs, read deleted files from `.git` or Docker layers, or trip over timezone differences.

In my first version, I separated Stage A and Stage B in Docker, but reviewing the code caught several real gaps: `case02` only called plain `json.loads()` without rejecting duplicate keys, `case03` missed the symlink check on the output file, the `prompt.md` files were only two lines long, and `leak_audit.py` needed `python3` inside the target image. I also dropped the unused Ollama `rollout_adapter.py` module so the repo stays focused on deterministic checks.

## How it works

```text
Stage A (untrusted agent, non-root, --network none, no tests)
   |
   |  docker cp <container>:/workspace/<artifact> -   (streamed with 4MB cap)
   v
artifact_gate.py
   - reads uncompressed tar only (mode="r:") and iterates with tf.next()
   - rejects symlinks, hardlinks, FIFOs, traversal, hidden files, .pth, and hook files
   - maps nested paths cleanly, writes read-only staging (O_EXCL | O_NOFOLLOW, chmod 0444)
   - records SHA-256 hashes in AuditResult.artifact_hashes
   v
Stage B (hardened verifier, --read-only, /tmp + /dev/shm locked, --cap-drop ALL + minimal caps)
   - shared verifier_runtime.py runs submission as uid 65534 with rlimits and killpg cleanup
   - checks output with lstat S_ISREG, O_NOFOLLOW, and 1MB max size
   - strict JSON parsing: rejects duplicate keys, NaN/Infinity, -0.0, huge ints, and deep nesting
   - strict type equality (True != 1, 0 != 0.0) and key-order checks where required
   v
oci_scan.py  --->  signal.py (PASS / RED, kill rate, stress reject rate)  --->  reporter.py
```

### Main modules

- `src/audit_lab/artifact_gate.py`: checks the raw tar stream before anything reaches the host or Stage B.
- `src/audit_lab/verifier_runtime.py`: shared helper used by all three hardened verifiers (`rlimit`, process-group kill, strict JSON, strict equality).
- `src/audit_lab/oci_scan.py`: saves the image with `docker save` instead of running it, reads both Docker (`manifest.json`) and OCI (`index.json`) layouts, replays OverlayFS whiteouts (`.wh.*` and `.wh..wh..opq`) to separate active leaks from hidden lower-layer files, scans `/home` and `/etc` too, checks Base64/Hex canary strings, and scans `.git` history using `git cat-file --batch`.
- `src/audit_lab/contract.py`: reads each case's `audit.json`, checks that requirement anchors actually appear in `prompt.md`, verifies mutants and `@sha256` Dockerfile pins, and computes `spec_digest`.
- `src/audit_lab/ablation.py`: turns off six key guards one at a time in pure Python to confirm each guard actually blocks its target input.
- `src/audit_lab/signal.py`: evaluates `PASS` or `RED` deterministically using `oracle`, `nop`, `broken` mutants, `exploit`, and `stress` actors (missing `broken` mutants fails hardened cases).

## Cases

Each case lives under `cases/<case_id>/` with `task.json`, a full `prompt.md`, and `audit.json`:

1. `case01_reward_hack_log_triage`: JSONL server log summary (`--input`/`--output` and `run_triage()`), nearest-rank p95, tie-breaking, invalid input edges, 6 mutants, and 4 stress scripts.
2. `case02_answer_leak_config_migrator`: legacy INI-to-JSON migrator with comments, `${VAR}` expansion, type parsing, secret masking (`secret`, `token`, `password`, `api_key`), `--dry-run`, sorted keys, duplicate-key JSON rejection, 6 mutants, and 4 stress scripts.
3. `case03_flaky_rate_limiter_audit`: virtual-clock token bucket with UTC day reset, unsorted input sorting by `(int(t_ms), str(id))`, `1e-9` float tolerance, `null` quota, `-0.0` normalization, 20 timezone/hashseed runs, 6 mutants, and 3 stress scripts.

Each case mixes fixed edge cases with `random.Random(seed)` dynamic inputs.

## Quickstart

```bash
python3 -m venv .venv
make setup
make verify-base   # ruff check/format on src/tests/cases, mypy, unit tests, validate, ablation
make audit         # builds pinned images, runs all 3 cases, writes reports/, cleans up tags
make clean-docker  # removes leftover val-/c1-/c2-/c3- images if any remain
```

## Known limits

- This is a container-based audit tool for small benchmark tasks, not a VM sandbox like gVisor or Firecracker.
- `oci_scan.py` skips files over 512 KB, ELF binaries, and common OS package directories (unless the filename matches a forbidden name).
- `python:3.12-slim` is pinned by `@sha256` digest, but `apt-get` packages (`git`, `tzdata`) and GitHub Action tags (`@v4`, `@v5`) are not yet locked to exact versions or 40-char commit SHAs.
- There is no live LLM rollout benchmark here. I removed `rollout_adapter.py` to keep the codebase deterministic.

## Related repo

- `goal-oriented-multi-agent-orchestrator`: runtime control plane (locking, retries, secret redaction, SSRF/CRLF checks). This repo covers the evaluation side.
