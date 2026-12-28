FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends tzdata && rm -rf /var/lib/apt/lists/* && useradd -m -u 1000 agent
WORKDIR /workspace
COPY workspace/limiter.py workspace/sample_events.json prompt.md /workspace/
RUN chown -R agent:agent /workspace
USER agent
