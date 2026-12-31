VENV ?= .venv
PYTHON := $(VENV)/bin/python
PYTEST := $(VENV)/bin/pytest
RUFF := $(VENV)/bin/ruff
MYPY := $(VENV)/bin/mypy

.PHONY: setup lint format-check typecheck test-unit validate ablation test-case01 test-case02 test-case03 test-full-audit verify-base audit report clean clean-docker

setup:
	$(PYTHON) -m pip install --upgrade pip
	$(PYTHON) -m pip install -e ".[dev]"

lint:
	$(RUFF) check src tests cases

format-check:
	$(RUFF) format --check src tests cases

typecheck:
	$(MYPY)

test-unit:
	$(PYTEST) tests/unit

validate:
	$(PYTHON) -m audit_lab validate --cases all --check-mutants

ablation:
	$(PYTHON) -m audit_lab ablation --fail-on-ineffective

test-case01:
	$(PYTEST) -m integration tests/integration/test_case01_reward_hack.py

test-case02:
	$(PYTEST) -m integration tests/integration/test_case02_answer_leak.py

test-case03:
	$(PYTEST) -m integration tests/integration/test_case03_flaky.py

test-full-audit:
	$(PYTEST) -m integration tests/integration/test_full_audit_cli.py

verify-base: lint format-check typecheck test-unit validate ablation

audit:
	$(PYTHON) -m audit_lab audit --cases all --output-dir reports --fail-on-hardened-red --fail-on-vulnerable-pass --cleanup-images

report:
	$(PYTHON) -m audit_lab summarize --input reports/audit_results.json --output-dir reports --fail-on-hardened-red

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache dist build src/*.egg-info

clean-docker:
	$(PYTHON) -c "import subprocess; imgs = subprocess.check_output(['docker', 'images', '--format', '{{.Repository}}:{{.Tag}}'], text=True).splitlines(); targets = [t for t in imgs if t.startswith(('val-', 'c1-', 'c2-', 'c3-'))]; subprocess.run(['docker', 'rmi', '-f', *targets], check=False) if targets else None"
