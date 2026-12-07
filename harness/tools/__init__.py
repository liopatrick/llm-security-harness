"""Deterministic tools. All access goes through a ScopeGuard."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path

from ..hooks import HookDenied, ScopeGuard
from ..net import fetch

SKIP_DIRS = {".git", ".venv", "node_modules", "__pycache__"}
MAX_FILE_BYTES = 1_000_000
MAX_READ_LINES = 400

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

    def _iter_files(self, pattern: str = "*") -> Iterator[Path]:
        """Files under the source root that are safe to read: not in skipped directories,
        not symlinks that resolve outside the root, and not oversized."""
        root = self.guard.source_root
        for p in sorted(root.rglob(pattern)):
            try:
                rel = p.relative_to(root)
                if not p.is_file() or SKIP_DIRS & set(rel.parts):
                    continue
                self.guard.check_path(rel)  # resolves symlinks; denies escapes
                if p.stat().st_size > MAX_FILE_BYTES:
                    continue
            except (HookDenied, OSError, ValueError):
                continue
            yield p

    def read_file(self, path: str, start: int = 1, end: int = 200) -> str:
        p = self.guard.check_path(path)
        if not p.is_file():
            raise FileNotFoundError(path)
        if p.stat().st_size > MAX_FILE_BYTES:
            return f"[file larger than {MAX_FILE_BYTES} bytes, not read]"
        start = max(1, start)
        end = min(end, start + MAX_READ_LINES - 1)
        lines = p.read_text("utf-8", errors="replace").splitlines()
        body = "\n".join(f"{i}: {line}" for i, line in enumerate(lines[start - 1 : end], start))
        return self._clip(body)

    def grep(self, pattern: str, max_hits: int = 50) -> str:
        rx = re.compile(pattern)
        hits: list[str] = []
        for p in self._iter_files():
            rel = p.relative_to(self.guard.source_root)
            try:
                text = p.read_text("utf-8", errors="ignore")
            except OSError:
                continue
            for i, line in enumerate(text.splitlines(), 1):
                if rx.search(line):
                    hits.append(f"{rel}:{i}: {line.strip()[:160]}")
                    if len(hits) >= max_hits:
                        return self._clip("\n".join(hits))
        return self._clip("\n".join(hits))

    def semgrep(self, config: str = "auto") -> list[dict]:
        """Deterministic candidate generation. Returns raw semgrep results.

        Fails loudly: a crashed or misconfigured scan must not look like "no candidates",
        which would silently zero out recall."""
        if config.startswith("-"):
            raise ValueError(f"suspicious semgrep config: {config!r}")
        if shutil.which("semgrep") is None:
            raise RuntimeError("semgrep not installed")
        out = subprocess.run(
            ["semgrep", "--config", config, "--json", "--quiet", "--metrics=off",
             str(self.guard.source_root)],
            capture_output=True, text=True, timeout=600, check=False,
        )
        if out.returncode != 0:
            raise RuntimeError(f"semgrep exited {out.returncode}: {out.stderr.strip()[-300:]}")
        try:
            return json.loads(out.stdout).get("results", [])
        except json.JSONDecodeError as e:
            raise RuntimeError(f"semgrep produced invalid JSON: {e}") from e

    def candidates(self, config: str = "auto") -> list[dict]:
        """Candidate sinks. config="builtin" uses a few regex rules (no Semgrep needed),
        so the pipeline is reproducible on any machine; anything else goes to Semgrep."""
        if config == "builtin":
            return self._builtin_candidates()
        return self.semgrep(config)

    def _builtin_candidates(self) -> list[dict]:
        out: list[dict] = []
        for p in self._iter_files("*.py"):
            for i, line in enumerate(p.read_text("utf-8", errors="ignore").splitlines(), 1):
                for rule_id, rx in BUILTIN_RULES:
                    if rx.search(line):
                        out.append({"check_id": rule_id, "path": str(p), "start": {"line": i}})
        return out

    def http(self, method: str, url: str, **kwargs) -> str:
        status, body, _ = fetch(self.guard, method, url, **kwargs)
        return self._clip(f"{status}\n{body}")
