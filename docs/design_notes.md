# Design Notes and Trade-offs

## Things I dropped on purpose

- **Ollama rollout adapter (`rollout_adapter.py`)**: Removed it because I wanted deterministic CI checks without running local LLM servers.
- **Web UI / DB / Kubernetes**: Too heavy for a local portfolio tool. Everything runs on Python 3.12 standard library plus Docker.
- **Backdating git history**: Did not touch old commit timestamps. Later fixes reflect real incremental changes.

## Decisions that matter

- **Why `docker save` instead of `docker run python3`**: Target benchmark images might not contain Python, or they might define an `ENTRYPOINT` that interferes. Reading the archive directly also catches files deleted in later layers via OverlayFS whiteouts (`.wh.*`).
- **Why support both Docker `manifest.json` and OCI `index.json`**: Newer Docker Desktop / OrbStack setups using the containerd image store output OCI layouts, while older setups output Docker v1.2 archives. Supporting both keeps local Mac runs and Ubuntu CI aligned.
- **Why `parse_float` for `-0.0` instead of regex**: A regex on raw JSON text false-triggers on string values like `{"msg": "-0.0"}`. Checking in `parse_float` only targets numeric tokens.
- **Why separate `isolated_case_dir` and `TMPDIR`**: Locking `/tmp` to `0o755` stops untrusted code from filling shared `/tmp`, while setting `TMPDIR` to the per-case directory keeps valid Python code using `tempfile` working.
- **Why keep `DAC_OVERRIDE` while dropping `FOWNER`**: In Stage B, the verifier runs as root inside the container and reads/cleans `uid 65534` output folders. `DAC_OVERRIDE` avoids cleanup failures if a submission tries permission tricks on its own folder.
