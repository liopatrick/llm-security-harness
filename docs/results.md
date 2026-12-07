# Results

**No results yet.** Nothing has been run with a real model. The mock backend only checks that
the pipeline works and is deliberately excluded from this file.

This file is filled in after the steps in `docs/evaluation.md`. Paste `runs/eval/results.md`
unedited, then add the context below.

## Run record (fill in per run set)

| Item | Value |
|---|---|
| Date | |
| Commit of this repo | |
| Profile and Ollama model tag | |
| Model digest (`ollama show --modelfile`) | |
| Ollama version | |
| GPU / VRAM / RAM | |
| Python and package versions (`pip freeze`) | |
| Targets and pinned commits | |
| Semgrep version and ruleset (if used) | |
| Trials per cell | |
| Prompts changed since previous run set? | |

## Table

(paste `runs/eval/results.md`)

## Notes

- Hand review of every finding that matched no ground-truth entry.
- Cases where the model did worse than `scanner_only`, and why, if known.
- Anything that looked like contamination (the model naming the CVE unprompted).
- Limits: number of targets, number of trials, bug classes covered.
