"""Hooks that run before tool calls and before findings are accepted."""
from __future__ import annotations

from pathlib import Path

import httpx

from ..memory import Finding

ALLOWED_SCHEMES = {"http", "https"}


class HookDenied(Exception):
    pass


class ScopeGuard:
    """Confines file access to the target source tree and HTTP to allowlisted hosts."""

    def __init__(self, source_root: Path, allowed_hosts: set[str]):
        self.source_root = Path(source_root).resolve()
        self.allowed_hosts = {h.lower() for h in allowed_hosts}

    def check_path(self, path: str | Path) -> Path:
        """Resolve `path` (following symlinks) and require it to stay under the source root."""
        if "\x00" in str(path):
            raise HookDenied(f"invalid path: {path!r}")
        try:
            resolved = (self.source_root / path).resolve()
        except (OSError, ValueError) as e:  # e.g. embedded NUL byte
            raise HookDenied(f"invalid path: {path!r}") from e
        if not resolved.is_relative_to(self.source_root):
            raise HookDenied(f"path outside source root: {path}")
        return resolved

    def check_url(self, url: str) -> str:
        """Validate with the same parser that will make the request (no parser differential),
        and return the normalised URL, which is the only form callers may request."""
        try:
            u = httpx.URL(url)
        except (httpx.InvalidURL, ValueError) as e:
            raise HookDenied(f"malformed url: {url!r}") from e
        if u.scheme not in ALLOWED_SCHEMES:
            raise HookDenied(f"scheme not allowed: {u.scheme!r}")
        if u.userinfo:
            raise HookDenied("credentials in url are not allowed")
        if not u.host or u.host.lower() not in self.allowed_hosts:
            raise HookDenied(f"host not in allowlist: {u.host!r}")
        return str(u)


def require_oracle_confirmation(finding: Finding) -> None:
    """No finding is reported unless the oracle executed its PoC successfully."""
    if not (finding.poc and finding.oracle_confirmed):
        raise HookDenied(f"finding {finding.id} has no oracle-confirmed PoC")
