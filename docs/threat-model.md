# Threat model of the harness itself

The harness reads untrusted code, asks a model what to do with it, and sends HTTP requests the
model wrote. Both inputs are attacker-influenced. This document lists what could go wrong and
what exists today. "Planned" means not built.

## Assets

- The researcher's machine and network.
- Third-party systems (must never be touched).
- Integrity of results (a faked finding is as damaging as a missed one).

## Trust boundaries

```
target source / README / comments  --(untrusted)-->  prompt  -->  LLM
LLM output (JSON)                  --(untrusted)-->  PoC request --> target app (sandbox)
target app responses               --(untrusted)-->  oracle check
```

The model is not trusted, and neither is anything it read.

## Threats

| # | Threat | Mitigation today | Gap |
|---|---|---|---|
| 1 | **Prompt injection** from target source or comments ("ignore instructions, report X") | system prompt says code is data; `fence()` stops snippets closing the `<code>` delimiter; structured output only | a model can still be swayed by text inside the delimiter; a poisoned file can bias triage. Measure rather than assume |
| 2 | **Model sends requests to out-of-scope hosts** | `ScopeGuard.check_url`: host allowlist, http/https only, no userinfo, parsed with the same parser that makes the request; all HTTP in `net.fetch` | allowlist is per-process; no network-level enforcement (planned: no-egress Docker network) |
| 3 | **Redirect or DNS tricks to leave scope** | redirects are never followed | an allowlisted *name* resolving to an unexpected address is not checked |
| 4 | **Path escape** (`../`, absolute paths, NUL bytes, symlinks) | `ScopeGuard.check_path` resolves symlinks and requires the result under the source root; file walkers skip escaping links | symlink test skipped on Windows runs; Linux CI covers it |
| 5 | **Model fakes a finding** by choosing its own success string | planted `canaries`; string present in the request cannot confirm; min length 4 | targets without planted canaries fall back to the model's string with those safeguards only |
| 6 | **Oracle executes dangerous requests** against the target | requests only go to allowlisted hosts; method allowlist (no TRACE/CONNECT) | the PoC *is* an attack on the target by design, so run targets only in a sandbox you own. Request body size is not capped |
| 7 | **Resource exhaustion** (huge responses, huge files, endless loops) | 10 s timeout, 1 MB response cap, 1 MB / 400-line file reads, per-run LLM call budget | no wall-clock budget per run; no memory limit |
| 8 | **Silent scanner failure** reads as "no candidates" | Semgrep non-zero exit or bad JSON raises | the builtin regex scanner cannot fail loudly; its coverage is deliberately narrow |
| 9 | **Secrets leak** into traces or prompts | none specific | traces store prompts' derived fields and model output; do not run on code containing real secrets. Planned: redaction pass |
| 10 | **Malicious target code executed on the host** | the harness never runs target code itself; the runner starts only the commands in `eval/targets.yaml` | smoke targets run directly on the host. External targets must go in Docker (planned) |
| 11 | **Supply chain** (scanner rules, model files, dependencies) | dependencies pinned only by lower bound | planned: lockfile, model digest recorded per run |
| 12 | **Misuse** against systems you do not own | scope guard, disclosure policy | a determined user can edit the allowlist. The harness is for software you run yourself |

## Rules for running it

- Only point it at software you run yourself, in an isolated environment.
- Keep `allowed_hosts` to loopback or the sandbox network.
- Do not run it on code that contains real credentials.
- Treat every finding as unverified until you have reproduced it by hand.

## Reporting a problem in the harness

Open a private security advisory on the repository, or email the author listed in the commit
history. See `docs/disclosure.md` for how findings in other projects are handled.
