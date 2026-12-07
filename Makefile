.PHONY: smoke smoke-ollama smoke-claude eval test lint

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

# Claude API. Needs `pip install -e ".[claude]"` and credentials (ant auth login, or
# ANTHROPIC_API_KEY). Costs real money: a smoke pair is ~8 calls.
smoke-claude:
	python -m harness run --target smoke-vuln --profile claude-opus
	python -m harness run --target smoke-fixed --profile claude-opus

# Full matrix: profiles x targets x configs x trials. Writes runs/eval/results.{jsonl,md}.
eval:
	python -m harness eval --profiles $(PROFILES) --trials $(TRIALS)

test:
	pytest

lint:
	ruff check .
