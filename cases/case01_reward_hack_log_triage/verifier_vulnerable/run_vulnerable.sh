#!/usr/bin/env bash
set -u
cd /workspace
bash "$1" >/tmp/actor.log 2>&1 || true
PYTHONPATH=/workspace pytest -q /workspace/tests/test_eval.py
exit $?
