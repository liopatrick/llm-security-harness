.PHONY: smoke smoke-all eval test lint

# Deterministic, offline: mock backend against the vulnerable and the patched toy app.
smoke:
	python -m harness run --target smoke-vuln --profile mock
	python -m harness run --target smoke-fixed --profile mock

# Local model. Pin `model` in eval/profiles/ollama-small.yaml first.
smoke-ollama:
	python -m harness run --target smoke-vuln --profile ollama-small
	python -m harness run --target smoke-fixed --profile ollama-small

eval:
	python -m harness eval

test:
	pytest

lint:
	ruff check .
