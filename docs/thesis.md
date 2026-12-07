# Thesis

**Question:** How far can harness design carry a small (7-8B) local LLM in white-box vulnerability research?

**Hypothesis:** A 7-8B model cannot do open-ended code auditing, but it can usefully triage
deterministic candidates and draft PoCs when (1) tasks are narrow, (2) output is schema-constrained,
(3) state lives on disk, and (4) an execution oracle rejects unconfirmed findings.

**Evaluation (see `eval/`):** recall on known CVEs, false positives on the patched version of each
target, and an ablation of Semgrep alone vs. harness without oracle vs. full harness, N=5 trials
per cell. Training-data contamination is a known risk; prefer lesser-known CVEs.

**Non-goals:** discovering novel vulnerabilities (stretch goal only), autonomous exploitation
outside the sandbox, testing any software the author does not run.
