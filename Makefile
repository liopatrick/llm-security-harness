.PHONY: smoke smoke-ollama eval test lint

PROFILES ?= mock
TRIALS ?= 1

# Deterministic, offline: mock backend against the vulnerable and the patched toy app.
smoke:
	python -m harness run --target smoke-vuln --profile mock
	python -m harness run --target smoke-fixed --profile mock

# Local model. Pin `model` in eval/profiles/ollama-small.yaml first.
smoke-ollama:
	python -m harness run --target smoke-vuln --profile ollama-small
	python -m harness run --target smoke-fixed --profile ollama-small

# Full matrix: profiles x targets x configs x trials. Writes runs/eval/results.{jsonl,md}.
eval:
	python -m harness eval --profiles $(PROFILES) --trials $(TRIALS)

test:
	pytest

lint:
	ruff check .
