"""The only place the harness makes HTTP requests. Every request is scope-checked, uses an
allowlisted method, never follows redirects, and has a time and size limit."""
from __future__ import annotations

import httpx

from .hooks import HookDenied, ScopeGuard

ALLOWED_METHODS = {"GET", "POST", "HEAD", "PUT", "DELETE"}


def fetch(
    guard: ScopeGuard, method: str, url: str, *, data: dict | None = None,
    timeout: float = 10.0, max_bytes: int = 1_000_000,
) -> tuple[int, str, bool]:
    """Return (status, body_text, truncated). Raises HookDenied for out-of-scope requests and
    httpx.HTTPError for network failures; callers handle both."""
    method = method.upper()
    if method not in ALLOWED_METHODS:
        raise HookDenied(f"method not allowed: {method!r}")
    safe_url = guard.check_url(url)
    with httpx.stream(method, safe_url, data=data, timeout=timeout,
                      follow_redirects=False) as r:
        buf = bytearray()
        truncated = False
        for chunk in r.iter_bytes():
            buf += chunk
            if len(buf) > max_bytes:
                del buf[max_bytes:]
                truncated = True
                break
        return r.status_code, bytes(buf).decode("utf-8", errors="replace"), truncated
