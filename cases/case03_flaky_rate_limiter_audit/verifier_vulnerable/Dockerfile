FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
RUN apt-get update && apt-get install -y --no-install-recommends tzdata && rm -rf /var/lib/apt/lists/* && pip install --no-cache-dir "pytest>=8.3,<9" && useradd -m -u 1000 agent
WORKDIR /workspace
COPY workspace/limiter.py workspace/sample_events.json /workspace/
COPY verifier_vulnerable/tests/test_eval.py /workspace/tests/test_eval.py
COPY verifier_vulnerable/run_vulnerable.sh /verifier/run_vulnerable.sh
RUN chmod +x /verifier/run_vulnerable.sh && chown -R agent:agent /workspace
USER agent
