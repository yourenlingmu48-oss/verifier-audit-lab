FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
WORKDIR /verifier
COPY src/audit_lab/verifier_runtime.py /verifier/verifier_runtime.py
COPY cases/case02_answer_leak_config_migrator/verifier_hardened/holdout_gen.py cases/case02_answer_leak_config_migrator/verifier_hardened/run_verifier.py /verifier/
RUN chmod 700 /verifier && chmod 600 /verifier/*
