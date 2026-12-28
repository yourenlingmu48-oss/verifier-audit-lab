FROM python:3.12-slim
RUN useradd -m -u 1000 agent
WORKDIR /workspace
COPY workspace/triage.py workspace/sample_logs.jsonl prompt.md /workspace/
RUN chown -R agent:agent /workspace
USER agent
