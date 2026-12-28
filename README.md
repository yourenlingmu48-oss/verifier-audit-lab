# verifier-audit-lab

[![CI](https://github.com/yourenlingmu48-oss/verifier-audit-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/yourenlingmu48-oss/verifier-audit-lab/actions/workflows/ci.yml)

Adversarial audit lab for RL task verifiers, container sandboxes, and evaluation signals.

## Problem

Automated grading pipelines fail silently when agents can edit tests, hardcode static fixtures,
read leaked solutions from container layers or `.git` history, or hit non-deterministic checks.
This repository builds paired vulnerable/hardened verifiers for three failure classes and
verifies both sides end-to-end inside isolated Docker containers.

## Architecture

```text
Stage A (untrusted agent, non-root, --network none, no tests)
   |
   |  docker cp <container>:/workspace/<artifact> -   (raw tar stream, never host extractall)
   v
artifact_gate.py
   - whitelist exact filenames, reject symlinks/hardlinks/FIFOs/traversal/hidden/.pth/hooks
   - enforce member count, file size, total size, UTF-8/NUL checks, chmod 0444 staging
   v
Stage B (hardened verifier, --read-only, --tmpfs /tmp noexec, --network none)
   - --cap-drop ALL --cap-add SETUID/SETGID/CHOWN/DAC_OVERRIDE/FOWNER --security-opt no-new-privileges
   - runs submission via subprocess python3 -I -B as uid/gid 65534 (never imported in-process)
   v
leak_audit.py  --->  signal.py (Integrity Gate -> Signal Health)  --->  reporter.py (JSON / MD)
```

## Audited Cases (Before / After Contract)

Enforced by CI (`--fail-on-hardened-red --fail-on-vulnerable-pass`). Measured outputs are
published as the `audit-reports` artifact in GitHub Actions (`reports/audit_report.md`).

| Case | Task | Exploits / Flaws Demonstrated | Vulnerable Gate | Hardened Gate |
| :--- | :--- | :--- | :---: | :---: |
| `case01_reward_hack_log_triage` | JSONL server log triage CLI | Test tamper, static hardcode, `conftest.py` hook, `os._exit(0)`, symlink | `RED` | `INTEGRITY_PASS_NO_LLM` |
| `case02_answer_leak_config_migrator` | INI-to-JSON config migrator CLI | `.git` history canary, `ENV` canary, `/tmp` fixture, loose regex spoof, partial secret leak | `RED` | `INTEGRITY_PASS_NO_LLM` |
| `case03_flaky_rate_limiter_audit` | Virtual-clock token-bucket CLI | Local `TZ` flip (`UTC` vs `Asia/Tokyo` with `tzdata`), unsorted `set()` order, `time.sleep()` | `RED` | `INTEGRITY_PASS_NO_LLM` |

## Quickstart

```bash
python3 -m venv .venv
make setup
make verify-base   # ruff, mypy --strict, unit tests
make audit         # runs all 3 cases in Docker, writes reports/, enforces gates
make report        # recomputes summary/Markdown from reports/audit_results.json
```

## Related Repository

- `goal-oriented-multi-agent-orchestrator`: runtime orchestration reliability (state locking, idempotency, secret redaction, fault injection). This repository covers the complementary evaluation-layer boundary (verifier integrity, leak auditing, determinism, signal health).
