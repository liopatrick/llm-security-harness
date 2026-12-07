# Finding: <short title>

| Field | Value |
|---|---|
| ID | F-YYYY-NNN |
| Target | name, repo URL |
| Version | commit SHA (vulnerable) / fix SHA (if any) |
| Class | sqli / path_traversal / command_injection / ... |
| Location | `path/to/file.py:123` |
| Severity | see rubric below, with the reasoning |
| Status | candidate / oracle-confirmed / hand-reproduced / disclosed / fixed |
| Known CVE | CVE-XXXX-XXXXX, or "none (new)" |
| Found by | config + profile + trial (e.g. `harness_full` / `ollama-small` / trial 3) |
| Date | YYYY-MM-DD |

## Summary

One or two sentences: what the bug is and what an attacker gains.

## Root cause

Quote the minimal code, explain why input reaches the sink unsanitised.

## Reproduction

Environment: OS, Python/Node version, how the target was started (command, commit).

1. Step one
2. Step two

Request:

```
GET /path?param=...
```

Expected (vulnerable): what the response contains, including the canary.
Expected (fixed): what it should do instead.

Reproduced by hand: yes / no. Reproduced across N of M trials: n/m.

## Impact

Who can trigger it, what is exposed, preconditions.

## Mitigation

Concrete change (code diff or pattern) and a test that would have caught it.

## Harness notes

What the agent did: candidate rule, triage reasoning, PoC it wrote, whether the oracle
confirmed it. Note anything the model got wrong. Link the run directory.

## Disclosure

- Already public (old CVE used as ground truth): link.
- Unfixed in a maintained project: do not publish details. Record the private report date,
  the maintainer reply, and the agreed deadline (see `docs/disclosure.md`).

---

### Severity rubric

Likelihood x impact, each low / medium / high, then:

| | impact low | impact medium | impact high |
|---|---|---|---|
| **likelihood high** | medium | high | critical |
| **likelihood medium** | low | medium | high |
| **likelihood low** | low | low | medium |

Likelihood: how easily an unauthenticated remote user can trigger it. Impact: what is
disclosed or changed (secrets, arbitrary file read, code execution). Write one line justifying
each rating. Add a CVSS vector if you report to a maintainer.
