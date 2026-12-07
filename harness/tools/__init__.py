"""Deterministic tools. All access goes through a ScopeGuard."""
from __future__ import annotations

import json
import re
import shutil
import subprocess

import httpx

from ..hooks import ScopeGuard


BUILTIN_RULES = [
    ("builtin.sqli-string-built-query", re.compile(
        r"(\.execute\(\s*(f[\"']|[\"'][^\"']*[\"']\s*(%|\+|\.format))"
        r"|\bf[\"']\s*(SELECT|INSERT|UPDATE|DELETE)\b)", re.IGNORECASE)),
    ("builtin.path-traversal-open", re.compile(r"\bopen\(.*(os\.path\.join|\+|f[\"'])")),
    ("builtin.command-injection", re.compile(r"os\.system\(|subprocess\.\w+\(.*shell\s*=\s*True")),
]


class Toolbox:
    def __init__(self, guard: ScopeGuard, max_output: int = 4000):
        self.guard = guard
        self.max_output = max_output

    def _clip(self, text: str) -> str:
        return text if len(text) <= self.max_output else text[: self.max_output] + "\n...[clipped]"

    def read_file(self, path: str, start: int = 1, end: int = 200) -> str:
        p = self.guard.check_path(path)
        lines = p.read_text("utf-8", errors="replace").splitlines()
        body = "\n".join(f"{i}: {l}" for i, l in enumerate(lines[start - 1 : end], start))
        return self._clip(body)

    def grep(self, pattern: str, max_hits: int = 50) -> str:
        rx = re.compile(pattern)
        hits: list[str] = []
        for p in self.guard.source_root.rglob("*"):
            if not p.is_file() or ".git" in p.parts:
                continue
            try:
                for i, line in enumerate(p.read_text("utf-8", errors="ignore").splitlines(), 1):
                    if rx.search(line):
                        rel = p.relative_to(self.guard.source_root)
                        hits.append(f"{rel}:{i}: {line.strip()[:160]}")
                        if len(hits) >= max_hits:
                            return self._clip("\n".join(hits))
            except OSError:
                continue
        return self._clip("\n".join(hits))

    def semgrep(self, config: str = "auto") -> list[dict]:
        """Deterministic candidate generation. Returns raw semgrep results."""
        if shutil.which("semgrep") is None:
            raise RuntimeError("semgrep not installed")
        out = subprocess.run(
            ["semgrep", "--config", config, "--json", "--quiet", str(self.guard.source_root)],
            capture_output=True, text=True, timeout=600, check=False,
        )
        return json.loads(out.stdout or "{}").get("results", [])

    def candidates(self, config: str = "auto") -> list[dict]:
        """Candidate sinks. config="builtin" uses a few regex rules (no Semgrep needed),
        so the pipeline is reproducible on any machine; anything else goes to Semgrep."""
        if config == "builtin":
            return self._builtin_candidates()
        return self.semgrep(config)

    def _builtin_candidates(self) -> list[dict]:
        out: list[dict] = []
        for p in sorted(self.guard.source_root.rglob("*.py")):
            if any(part in {".git", ".venv", "node_modules"} for part in p.parts):
                continue
            for i, line in enumerate(p.read_text("utf-8", errors="ignore").splitlines(), 1):
                for rule_id, rx in BUILTIN_RULES:
                    if rx.search(line):
                        out.append({"check_id": rule_id, "path": str(p), "start": {"line": i}})
        return out

    def http(self, method: str, url: str, **kwargs) -> str:
        self.guard.check_url(url)
        r = httpx.request(method, url, timeout=15, follow_redirects=False, **kwargs)
        return self._clip(f"{r.status_code}\n{r.text}")
