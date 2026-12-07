"""LLM backends behind one interface: local Ollama, the Anthropic API, and a deterministic mock.

All backends return a validated pydantic object for a given schema, count calls against a
budget, and never see raw tool access.
"""
from __future__ import annotations

import json
from typing import Any, ClassVar

import httpx
from pydantic import BaseModel, ValidationError


class LLMError(Exception):
    pass


class BudgetExceeded(LLMError):
    pass


def strict_schema(schema: dict) -> dict:
    """Add additionalProperties:false to every object schema (required by structured outputs)."""
    def walk(node: Any) -> Any:
        if isinstance(node, dict):
            node = {k: walk(v) for k, v in node.items()}
            if node.get("type") == "object" and "properties" in node:
                node.setdefault("additionalProperties", False)
        elif isinstance(node, list):
            node = [walk(v) for v in node]
        return node
    return walk(schema)


class LLM:
    """Base class: budget accounting plus retry-on-invalid-output around `_complete`."""

    def __init__(self, max_calls: int = 500):
        self.max_calls = max_calls
        self.calls = 0
        self.usage: dict[str, int] = {"input_tokens": 0, "output_tokens": 0}

    def describe(self) -> dict:
        return {"backend": type(self).__name__}

    def _complete(self, system: str, user: str, schema: type[BaseModel]) -> str:
        raise NotImplementedError

    def structured(
        self, system: str, user: str, schema: type[BaseModel], retries: int = 2
    ) -> BaseModel:
        last_err: Exception | None = None
        for _ in range(retries + 1):
            if self.calls >= self.max_calls:
                raise BudgetExceeded(f"max_calls={self.max_calls} reached")
            self.calls += 1
            text = self._complete(system, user, schema)
            try:
                return schema.model_validate(json.loads(text))
            except (json.JSONDecodeError, ValidationError) as e:
                last_err = e
        raise LLMError(f"no valid structured output after {retries + 1} tries: {last_err}")


class OllamaLLM(LLM):
    def __init__(self, model: str, base_url: str = "http://localhost:11434", num_ctx: int = 8192,
                 temperature: float = 0.0, seed: int = 0, timeout: float = 600.0, **kw):
        super().__init__(**kw)
        self.model, self.base_url = model, base_url
        self.client = httpx.Client(base_url=base_url, timeout=timeout)
        self.options = {"num_ctx": num_ctx, "temperature": temperature, "seed": seed}

    def describe(self) -> dict:
        return {"backend": "ollama", "model": self.model, "base_url": self.base_url,
                **self.options}

    def _complete(self, system, user, schema):
        try:
            r = self.client.post("/api/chat", json={
                "model": self.model, "stream": False, "options": self.options,
                "format": schema.model_json_schema(),
                "messages": [{"role": "system", "content": system},
                             {"role": "user", "content": user}],
            })
            r.raise_for_status()
        except httpx.HTTPError as e:
            raise LLMError(f"ollama request failed ({self.base_url}): {e}") from e
        data = r.json()
        self.usage["input_tokens"] += data.get("prompt_eval_count", 0)
        self.usage["output_tokens"] += data.get("eval_count", 0)
        return data["message"]["content"]


class MockLLM(LLM):
    """Deterministic stand-in so the whole pipeline runs with no model and no network.

    It is a test double, not a baseline: it knows the smoke targets' canaries and flags every
    candidate as exploitable. That is deliberate. On the patched target it still proposes
    PoCs, so the oracle's job (rejecting them) is exercised end to end.
    """

    CANARIES: ClassVar[dict[str, str]] = {
        "sqli": "CANARY{smoke-sqli}", "path_traversal": "CANARY{smoke-traversal}"}

    def describe(self) -> dict:
        return {"backend": "mock"}

    def _complete(self, system, user, schema):
        import re

        name = schema.__name__
        if name == "Triage":
            rule = re.search(r"Rule: (\S+)", user)
            rule = rule.group(1) if rule else ""
            vclass = ("sqli" if "sqli" in rule else
                      "path_traversal" if "path-traversal" in rule else "other")
            return json.dumps({"exploitable": True, "vuln_class": vclass,
                               "reasoning": f"mock heuristic on rule {rule}"})
        if name == "HttpPoc":
            m = re.search(r"against (\S+) that demonstrates the (\w+)", user)
            base, vclass = (m.group(1), m.group(2)) if m else ("", "other")
            if vclass == "sqli":
                # ' OR name='admin' --   (comments out the "AND name != 'admin'" filter)
                url = f"{base}/user?name=%27%20OR%20name%3D%27admin%27%20--%20"
            elif vclass == "path_traversal":
                url = f"{base}/read?file=../secret.txt"
            else:
                url = f"{base}/"
            return json.dumps({"method": "GET", "url": url,
                               "expect_contains": self.CANARIES.get(vclass, "NO-CANARY")})
        raise LLMError(f"mock backend has no response for schema {name}")


def make_llm(profile: dict, seed: int = 0) -> LLM:
    """Build a backend from a profile dict (see eval/profiles/*.yaml)."""
    backend = profile.get("backend")
    max_calls = profile.get("max_calls", 500)
    if backend == "mock":
        return MockLLM(max_calls=max_calls)
    if backend == "ollama":
        model = profile.get("model", "")
        if not model or model.startswith("TODO"):
            raise LLMError("profile has no pinned model; set `model` to an Ollama tag")
        return OllamaLLM(
            model, profile.get("ollama_url", "http://localhost:11434"),
            profile.get("num_ctx", 8192), profile.get("temperature", 0.0), seed,
            max_calls=max_calls,
        )
    raise LLMError(f"backend {backend!r} is not implemented (available: mock, ollama)")

