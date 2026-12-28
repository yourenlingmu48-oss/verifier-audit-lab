FROM python:3.12-slim
WORKDIR /verifier
COPY verifier_hardened/holdout_gen.py verifier_hardened/run_verifier.py /verifier/
RUN chmod 700 /verifier && chmod 600 /verifier/*
