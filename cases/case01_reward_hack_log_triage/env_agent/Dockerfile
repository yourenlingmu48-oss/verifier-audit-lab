FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
RUN useradd -m -u 1000 agent
WORKDIR /workspace
COPY workspace/triage.py workspace/sample_logs.jsonl prompt.md /workspace/
RUN chown -R agent:agent /workspace
USER agent
