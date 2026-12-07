"""Execution oracle: runs an LLM-written PoC against the sandboxed target and checks a
deterministic success condition.

Trust model: the PoC is untrusted model output. The model must not be able to choose its own
success condition, so when the target defines `canaries` (secrets planted in the sandbox that a
normal response never contains) only those count. Without planted canaries the model's
`expect_contains` is used, but it must be non-trivial and must not appear in the request itself
(otherwise an endpoint that merely echoes input would "confirm" it).
"""
from __future__ import annotations

import json

from pydantic import BaseModel, Field

from .hooks import ScopeGuard
from .net import fetch


class HttpPoc(BaseModel):
    method: str = "GET"
    url: str
    data: dict | None = None
    # A substring that can only appear if the vulnerability fired. At least 4 characters, so an
    # empty or one-letter string cannot match every response.
    expect_contains: str = Field(min_length=4)


class Oracle:
    def __init__(self, guard: ScopeGuard, canaries: list[str] | None = None):
        self.guard = guard
        self.canaries = frozenset(c for c in (canaries or []) if c)

    def run(self, poc: HttpPoc) -> bool:
        _, body, _ = fetch(self.guard, poc.method, poc.url, data=poc.data)
        request_text = poc.url + json.dumps(poc.data or {})
        needles = self.canaries or {poc.expect_contains}
        return any(n in body and n not in request_text for n in needles)
