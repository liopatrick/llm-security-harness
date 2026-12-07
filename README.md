# llm-vuln-harness

A small, reproducible harness that lets a **local LLM** act as a white-box vulnerability researcher against open-source apps, with deterministic tools doing the heavy lifting and an **execution oracle** deciding what counts as a finding.

> **Status: early scaffold, not yet evaluated.** The pipeline runs end to end offline against two
> toy apps using a mock backend, which shows the plumbing and the oracle work. It says nothing
> about how well a real model finds vulnerabilities. Not built yet: Claude API backend, the full
> `eval` command and ablations, real-world targets, the Docker sandbox. Results will go in
> `docs/results.md` once the evaluation runs.

## Thesis

How far can harness design (deterministic candidate generation, narrow LLM tasks, constrained output, on-disk memory, and a PoC oracle) carry a 7-8B local model in vulnerability research? Design follows the components in [harness-engineering-workshop-book](https://github.com/grahamhelton/harness-engineering-workshop-book). See [docs/thesis.md](docs/thesis.md).

## Pipeline

1. **Candidates (deterministic):** Semgrep, dependency audit, route/sink enumeration.
2. **Triage (LLM):** one candidate at a time, structured output.
3. **PoC generation (LLM):** request or script for confirmed candidates.
4. **Oracle (deterministic):** runs the PoC in the sandbox; a finding exists only if a canary/response check passes.
5. **Report:** templated finding with reproduction steps.

## Layout

```
harness/
  loop.py         plan -> act -> observe loop with a hard step budget
  llm.py          local model client (Ollama), JSON-schema constrained output
  tools/          deterministic tools (semgrep, file read, grep, http)
  hooks/          scope guard, command allowlist, no-finding-without-PoC gate
  memory.py       notes + findings state kept on disk
  oracle.py       executes PoCs in the sandbox, checks canary/response
  telemetry.py    JSONL trace of every LLM call and tool call
eval/             targets.yaml, ground truth, metrics
docs/             thesis, evaluation design, disclosure policy
sandbox/          docker compose for isolated targets
```

## Backends and profiles

A run is configured by a profile in `eval/profiles/`, chosen with `--profile`:

| Profile | Backend | Status |
|---|---|---|
| `mock` | deterministic test double, no model, no network | works; used by tests and `make smoke` |
| `ollama-small` | local 7-8B model via Ollama | works once you pin `model` |
| `ollama-14b` | larger local model, partly offloaded to RAM | works once you pin `model` |
| Claude API | not implemented | requesting it gives a clear error |

The mock backend is not a baseline. It marks every candidate exploitable, so it only shows that
the pipeline and the oracle work: on `smoke-vuln` the oracle confirms both bugs, and on
`smoke-fixed` it rejects every proposed PoC.

## Reproduce the offline smoke test

No model, Docker or Semgrep needed, only Python 3.11+:

```bash
pip install -e ".[dev]"
make test      # unit tests plus an end-to-end run against the toy apps
make smoke     # prints confirmed findings for smoke-vuln and smoke-fixed
```

The toy apps in `targets/` bind to 127.0.0.1 and exist only for this.

## Requirements

- Python 3.11+
- Docker (WSL2 backend on Windows)
- Ollama (or any OpenAI-compatible local server) on the host, with a pinned model tag
- Tested hardware target: 8 GB VRAM GPU, 32 GB RAM

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
make test
make smoke                                           # offline, mock backend
ollama pull <model-tag>                              # then set `model` in eval/profiles/ollama-small.yaml
make smoke-ollama                                    # same targets, real local model
```

The planned one-command reproduction is `make eval`. It is not implemented yet.

## Safety

- The toy targets bind to 127.0.0.1. The Docker sandbox for external targets (`sandbox/`) is not built yet.
- A scope hook blocks any tool call touching anything outside the allowlisted target.
- Target content (source, comments, READMEs) is treated as untrusted input to the model.
- Use only on software you run yourself. Disclosure policy: [docs/disclosure.md](docs/disclosure.md).

## License

MIT, see [LICENSE](LICENSE).
