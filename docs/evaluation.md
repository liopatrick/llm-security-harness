# Evaluation design

Status: design only. The only runs so far use the mock backend, which is a plumbing check.

## Question

Does harness design (deterministic candidates, narrow LLM tasks, an execution oracle) let a
7-8B local model find real vulnerabilities, and what does each component contribute?

## Configurations (ablation)

| Config | Reports | Isolates |
|---|---|---|
| `scanner_only` | every scanner candidate | the floor: what deterministic tools give for free |
| `harness_no_oracle` | candidates the LLM calls exploitable | what LLM triage adds over the scanner |
| `harness_full` | candidates whose PoC the oracle confirms | what the oracle adds over triage |

All three share one loop and the same candidates, so differences come from the stage that
differs, not from the setup. A model that does worse than `scanner_only` on recall is a valid,
reportable result.

## Targets

- **Smoke (dev only):** `smoke-vuln` / `smoke-fixed`. Never part of reported results.
- **Evaluation:** 2-3 small open-source apps (Python or Node, under about 50K lines), each pinned
  at a vulnerable commit and its fix commit.
  - Selection: a documented CVE with a clear fix commit, a bug class a web request can trigger
    (SQLi, path traversal, SSRF, command injection), runnable locally without external services.
  - Prefer lesser-known CVEs. A model may have memorised famous ones (contamination).
  - Plant `canaries` (secrets the app never returns normally) so the oracle has a success
    condition the model cannot choose.
- **Negative control:** every vulnerable target is paired with its fixed commit. Findings on the
  fixed commit are false positives by definition.

## Ground truth

`ground_truth` in `eval/targets.yaml` lists known bugs as (class, file). A finding matches an
entry on class and file basename. One entry counts once however many findings hit it. Anything
matching no entry is a false positive.

Limits to state in any write-up: matching ignores line numbers, so a right-class finding in the
right file but the wrong function counts as a hit. And a "false positive" on the vulnerable
version may be a real, unlisted bug. Review those by hand and record the decision.

## Metrics

- **Recall:** matched truth entries / truth entries, on vulnerable targets.
- **False positives per trial:** on fixed targets (and unmatched findings on vulnerable ones).
- **Reported findings, LLM calls, tokens, seconds per trial.**
- **Per-class recall** once there are enough entries to say anything.

Not claimed: precision on the wild, or any statement about software outside the targets.

## Trials and statistics

- Seed is the trial index; temperature 0. Local models can still vary across hardware and
  library versions, so record them (see Reproducibility).
- Planned N = 5 trials per (target, profile, config). That is small. Report the per-trial values,
  not just the mean, and do not quote confidence intervals as if N were large.
- `scanner_only` is deterministic and runs once per target.

## Threats to validity

| Threat | Mitigation |
|---|---|
| Training-data contamination | prefer obscure CVEs; say so; compare against the fixed commit |
| Tiny target set | state N targets plainly; no general claims |
| Oracle only covers HTTP-reachable bugs | state the scope; non-web bug classes are out of scope |
| Scanner rules chosen to suit the toy apps | smoke results never reported as findings; use the same Semgrep ruleset for real targets |
| Model picked after seeing results | pin the model in a profile before the evaluation run, commit it |
| Prompt tuned on the targets | keep prompts fixed during evaluation; log any change as a new run set |
| Mock numbers mistaken for results | mock rows carry a caveat and are excluded from `docs/results.md` |

## Reproducibility

Each run directory holds `meta.json` (target, profile, config, trial, backend description
including the Ollama model digest or Anthropic SDK version, git SHA and dirty flag, Python and
platform), `trace.jsonl` and `result.json`. Still to add: full package versions. Record the
Ollama version and hardware by hand in `docs/results.md`.

Cross-backend comparisons have two extra confounds. Ollama may run unconstrained
(`structured_mode: prompt`) when the runner cannot constrain decoding. Claude has no seed or
temperature, so its trial-to-trial variance is not comparable to a seeded local model at
temperature 0; and a server-side fallback can answer some calls with another model
(`served_by`). Report all three.

## Order of work

1. Pin a model; run `make smoke-ollama` and fix what breaks in the real-model path.
2. Choose and pin targets; add canaries and ground truth.
3. Freeze prompts and profiles; commit.
4. Run `make eval PROFILES="ollama-small" TRIALS=5`; record results unedited.
5. Review disagreements by hand; write up.
