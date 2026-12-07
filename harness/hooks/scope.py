"""Hooks that run before tool calls and before findings are accepted."""
from __future__ import annotations

from pathlib import Path
from urllib.parse import urlparse

from ..memory import Finding


class HookDenied(Exception):
    pass


class ScopeGuard:
    """Confines file access to the target source tree and HTTP to allowlisted hosts."""

    def __init__(self, source_root: Path, allowed_hosts: set[str]):
        self.source_root = Path(source_root).resolve()
        self.allowed_hosts = allowed_hosts

    def check_path(self, path: str | Path) -> Path:
        resolved = (self.source_root / path).resolve()
        if not resolved.is_relative_to(self.source_root):
            raise HookDenied(f"path outside source root: {path}")
        return resolved

    def check_url(self, url: str) -> str:
        host = urlparse(url).hostname
        if host not in self.allowed_hosts:
            raise HookDenied(f"host not in allowlist: {host}")
        return url


def require_oracle_confirmation(finding: Finding) -> None:
    """No finding is reported unless the oracle executed its PoC successfully."""
    if not (finding.poc and finding.oracle_confirmed):
        raise HookDenied(f"finding {finding.id} has no oracle-confirmed PoC")
