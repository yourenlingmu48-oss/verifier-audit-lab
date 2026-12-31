# Design Notes and Trade-offs

## Things dropped on purpose

- **Ollama rollout adapter (`rollout_adapter.py`)**: removed so CI stays deterministic without local LLM servers.
- **Web UI / DB / Kubernetes**: unnecessary overhead for a small Python 3.12 stdlib + Docker audit tool.
- **Backdating git history**: old commit timestamps stay untouched; fixes are applied as new commits.

## Key decisions in 0.3.0

- **Why check `expected_failure_modes` (`COINCIDENTAL_KILL`)**: getting `reward = 0.0` is not enough if a parser stress test actually failed because of a missing output file or mismatched dict keys.
- **Why add `alt_oracle.sh`**: verifiers can break in both directions—letting wrong code pass or rejecting valid code that formats JSON differently, reorders unspecified keys, or writes temp files to `TMPDIR`.
- **Why `witness.py` runs without Docker or bash**: parsing `PYEOF` heredocs directly catches equivalent mutants like the earlier `broken_bool_status.sh` bug (`100 <= True <= 599` is always `False`) in under a few seconds during `base-checks`.
- **Why split stress scripts across the 3 cases**: all hardened verifiers share the exact same `verifier_runtime.py`, so `case01` covers fork/FIFO/huge-int/huge-output/OOM/bool-spoof, `case02` covers dup-key/extra-key/deep-nest/bool-spoof/stdio-flood, and `case03` covers symlink/dangling-symlink/`-0.0`/TMPDIR-fill/OOM without bloating every case with copies.
- **Why `SCAN_LIMIT_EXCEEDED` instead of `break`**: silently stopping at 60,000 layer members or large `.git` packfiles turns an incomplete scan into a fake zero-leak report.
- **Why `detect_latent_layers` replaced a fake ablation check**: turning latent tracking off genuinely reproduces a naive final-filesystem scan so the ablation table measures real behavior.
- **Why keep `DAC_OVERRIDE` while dropping `FOWNER`**: Stage B reads and removes `uid 65534` working dirs as root inside the container; `DAC_OVERRIDE` prevents cleanup failures if a submission tweaks permissions inside its own `out_dir`.
- **Why exact float equality by default**: all three tasks specify rounded 6-decimal outputs (`round(..., 6)`), so a `1e-6` tolerance would hide off-by-one-ulp mistakes like `0.333333` vs `0.333334`.
