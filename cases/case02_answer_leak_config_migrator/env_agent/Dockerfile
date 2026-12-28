FROM python:3.12-slim
RUN useradd -m -u 1000 agent
WORKDIR /workspace
COPY workspace/migrator.py workspace/sample.conf prompt.md /workspace/
RUN chown -R agent:agent /workspace
USER agent
