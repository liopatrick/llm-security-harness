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


class FormField(BaseModel):
    name: str
    value: str


class HttpPoc(BaseModel):
    method: str = "GET"
    url: str
    # Form body as name/value pairs rather than a free-form dict: strict structured-output
    # backends (Claude) cannot express an open-ended object, and one schema must serve all.
    data: list[FormField] | None = None
    # A substring that can only appear if the vulnerability fired. At least 4 characters, so an
    # empty or one-letter string cannot match every response.
    expect_contains: str = Field(min_length=4)


    def form(self) -> dict[str, str] | None:
        return {f.name: f.value for f in self.data} if self.data else None


class Oracle:
    def __init__(self, guard: ScopeGuard, canaries: list[str] | None = None):
        self.guard = guard
        self.canaries = frozenset(c for c in (canaries or []) if c)

    def run(self, poc: HttpPoc) -> bool:
        form = poc.form()
        _, body, _ = fetch(self.guard, poc.method, poc.url, data=form)
        request_text = poc.url + json.dumps(form or {})
        needles = self.canaries or {poc.expect_contains}
        return any(n in body and n not in request_text for n in needles)
