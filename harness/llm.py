"""LLM backends behind one interface: local Ollama, the Anthropic API (Claude), and a
deterministic mock.

All backends return a validated pydantic object for a given schema, count calls against a
budget, and never see raw tool access.
"""
from __future__ import annotations

import json
import re
from typing import Any, ClassVar

import httpx
from pydantic import BaseModel, ValidationError


class LLMError(Exception):
    pass


class BudgetExceeded(LLMError):
    pass


class RefusalError(LLMError):
    """The model declined the request (Claude `stop_reason: refusal`). Not retried: the same
    prompt would most likely be declined again, and each try costs a budgeted call."""



class LLM:
    """Base class: budget accounting plus retry-on-invalid-output around `_complete`."""

    def __init__(self, max_calls: int = 500):
        self.max_calls = max_calls
        self.calls = 0
        self.usage: dict[str, int] = {"input_tokens": 0, "output_tokens": 0}
        self.refusals = 0
        # requests = structured() invocations; failed = those that produced no valid object.
        # If every request failed the trial measured the backend, not the model.
        self.requests = 0
        self.failed = 0

    def describe(self) -> dict:
        return {"backend": type(self).__name__}

    def _complete(self, system: str, user: str, schema: type[BaseModel]) -> str:
        raise NotImplementedError

    def structured(
        self, system: str, user: str, schema: type[BaseModel], retries: int = 2
    ) -> BaseModel:
        self.requests += 1
        last_err: Exception | None = None
        for _ in range(retries + 1):
            if self.calls >= self.max_calls:
                self.requests -= 1  # never attempted
                raise BudgetExceeded(f"max_calls={self.max_calls} reached")
            self.calls += 1
            prompt = user
            if last_err is not None:
                # Change the prompt on retry: at temperature 0 with a fixed seed, resending the
                # same prompt reproduces the same invalid output.
                prompt = (f"{user}\n\nYour previous reply was rejected: "
                          f"{str(last_err)[:300]}\nReply again with only the JSON object.")
            try:
                text = self._complete(system, prompt, schema)
            except LLMError:
                self.failed += 1
                raise
            try:
                return schema.model_validate(json.loads(text))
            except (json.JSONDecodeError, ValidationError) as e:
                last_err = e
        self.failed += 1
        raise LLMError(f"no valid structured output after {retries + 1} tries: {last_err}")


def extract_json(text: str) -> str:
    """Best-effort: pull one JSON object out of free text (markdown fences, preamble).
    Only used when the backend cannot constrain decoding; validation still decides."""
    t = re.sub(r"^```(?:json)?\s*|\s*```$", "", text.strip(), flags=re.IGNORECASE)
    start, end = t.find("{"), t.rfind("}")
    return t[start:end + 1] if start != -1 and end > start else t


UNCONSTRAINED_SUFFIX = (
    "\n\nRespond with ONLY one JSON object that validates against this JSON Schema. "
    "No prose, no markdown fences.\n{schema}"
)


class OllamaLLM(LLM):
    """Ollama /api/chat.

    `structured` picks how output is kept to the schema:
      grammar  `format: <json schema>`; decoding is constrained (the thesis's assumption)
      prompt   the schema goes in the prompt and the reply is validated afterwards
      auto     grammar, dropping to prompt if the server says it cannot constrain output
               (e.g. models served by Ollama's MLX runner return 501 for `format`)
    The mode actually used is reported in result.json (`structured_mode`), because results in
    the two modes are not comparable.
    """

    def __init__(self, model: str, base_url: str = "http://localhost:11434", num_ctx: int = 8192,
                 temperature: float = 0.0, seed: int = 0, timeout: float = 600.0,
                 structured: str = "auto", think: bool | None = None,
                 num_predict: int | None = None, **kw):
        super().__init__(**kw)
        if structured not in ("auto", "grammar", "prompt"):
            raise LLMError(f"structured must be auto|grammar|prompt, got {structured!r}")
        self.model, self.base_url = model, base_url
        self.client = httpx.Client(base_url=base_url, timeout=timeout)
        self.options = {"num_ctx": num_ctx, "temperature": temperature, "seed": seed}
        if num_predict:  # cap output tokens so a runaway generation fails fast
            self.options["num_predict"] = num_predict
        self.requested_mode = structured
        self.structured_mode = "prompt" if structured == "prompt" else "grammar"
        self.think = think

    def describe(self) -> dict:
        """Includes the model digest: a tag like `qwen3.5:9b` can be re-pointed, a digest
        cannot. Best effort; a missing server is reported on the first real call instead."""
        digest = None
        try:
            r = self.client.get("/api/tags", timeout=5)
            r.raise_for_status()
            digest = next((m.get("digest") for m in r.json().get("models", [])
                           if m.get("name") == self.model or m.get("model") == self.model),
                          None)
        except (httpx.HTTPError, ValueError):
            pass
        return {"backend": "ollama", "model": self.model, "model_digest": digest,
                "base_url": self.base_url, "structured": self.requested_mode,
                "think": self.think, **self.options}

    def _post(self, body: dict) -> httpx.Response:
        try:
            return self.client.post("/api/chat", json=body)
        except httpx.HTTPError as e:
            raise LLMError(f"ollama request failed ({self.base_url}): {e}") from e

    def _complete(self, system, user, schema):
        body = {"model": self.model, "stream": False, "options": self.options,
                "messages": [{"role": "system", "content": system},
                             {"role": "user", "content": user}]}
        if self.think is not None:
            body["think"] = self.think
        if self.structured_mode == "grammar":
            r = self._post({**body, "format": schema.model_json_schema()})
            if (r.status_code == 501 and self.requested_mode == "auto"
                    and "structured output" in r.text):
                self.structured_mode = "prompt"  # sticky for the rest of the trial
            else:
                return self._finish(r, extract=False)
        schema_text = json.dumps(schema.model_json_schema(), separators=(",", ":"))
        body["messages"][0]["content"] = system + UNCONSTRAINED_SUFFIX.format(schema=schema_text)
        return self._finish(self._post(body), extract=True)

    def _finish(self, r: httpx.Response, extract: bool) -> str:
        if r.is_error:
            raise LLMError(f"ollama returned {r.status_code} ({self.base_url}): {r.text[:200]}")
        data = r.json()
        self.usage["input_tokens"] += data.get("prompt_eval_count", 0)
        self.usage["output_tokens"] += data.get("eval_count", 0)
        content = data["message"]["content"]
        return extract_json(content) if extract else content


class ClaudeLLM(LLM):
    """Anthropic Messages API with structured outputs (`output_config.format`).

    Uses `messages.create` with the SDK's own `transform_schema` rather than `messages.parse`,
    so stop reasons (refusal, max_tokens) are checked before any parsing, and validation and
    retries go through the same base-class path as every other backend.

    Reproducibility differs from Ollama: Claude Opus 5.5 takes no `temperature` or `seed`, so
    trial-to-trial variance is real and N trials per cell matter. `describe()` records the
    model, effort and SDK version, and every call records which model actually served it
    (`served_by`), so a server-side fallback can never be silently attributed to the profile's
    model.
    """

    FALLBACK_BETA = "server-side-fallback-2026-07-01"

    def __init__(self, model: str = "claude-opus-5-5", effort: str = "medium",
                 max_tokens: int = 16000, fallbacks: str | list | None = None,
                 timeout: float = 600.0, client: Any = None, **kw):
        super().__init__(**kw)
        try:
            import anthropic
        except ImportError as e:  # optional dependency: pip install -e ".[claude]"
            raise LLMError('the claude backend needs the anthropic SDK: '
                           'pip install -e ".[claude]"') from e
        self._anthropic = anthropic
        self.model, self.effort, self.max_tokens, self.fallbacks = (
            model, effort, max_tokens, fallbacks)
        try:
            # Resolves ANTHROPIC_API_KEY, ANTHROPIC_AUTH_TOKEN or an `ant auth login` profile.
            self.client = client or anthropic.Anthropic(timeout=timeout)
        except anthropic.AnthropicError as e:
            raise LLMError(f"could not create Anthropic client: {e}") from e
        self.served_by: dict[str, int] = {}
        self.usage.update(cache_read_input_tokens=0)

    def describe(self) -> dict:
        return {"backend": "claude", "model": self.model, "effort": self.effort,
                "max_tokens": self.max_tokens, "fallbacks": self.fallbacks,
                "sdk_version": self._anthropic.__version__}

    def _complete(self, system, user, schema):
        anthropic = self._anthropic
        req = {
            "model": self.model, "max_tokens": self.max_tokens, "system": system,
            "messages": [{"role": "user", "content": user}],
            "output_config": {
                "effort": self.effort,
                "format": {"type": "json_schema",
                           "schema": anthropic.transform_schema(schema)},
            },
        }
        try:
            if self.fallbacks:
                msg = self.client.beta.messages.create(
                    **req, betas=[self.FALLBACK_BETA], fallbacks=self.fallbacks)
            else:
                msg = self.client.messages.create(**req)
        except anthropic.APIStatusError as e:
            raise LLMError(f"claude API error {e.status_code}: {e.message}") from e
        except anthropic.APIConnectionError as e:
            raise LLMError(f"claude API unreachable: {e}") from e
        except anthropic.AnthropicError as e:
            raise LLMError(f"claude request failed: {e}") from e

        u = msg.usage
        self.usage["input_tokens"] += u.input_tokens or 0
        self.usage["output_tokens"] += u.output_tokens or 0
        self.usage["cache_read_input_tokens"] += getattr(u, "cache_read_input_tokens", 0) or 0
        self.served_by[msg.model] = self.served_by.get(msg.model, 0) + 1

        if msg.stop_reason == "refusal":
            self.refusals += 1
            details = getattr(msg, "stop_details", None)
            category = getattr(details, "category", None) if details else None
            raise RefusalError(f"claude refused (category={category})")
        if msg.stop_reason == "max_tokens":
            raise LLMError(f"claude hit max_tokens={self.max_tokens} before finishing")
        text = "".join(b.text for b in msg.content if b.type == "text")
        if not text:
            raise LLMError(f"claude returned no text (stop_reason={msg.stop_reason})")
        return text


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
            profile.get("timeout", 600.0),
            structured=profile.get("structured", "auto"), think=profile.get("think"),
            num_predict=profile.get("num_predict"), max_calls=max_calls,
        )
    if backend == "claude":
        return ClaudeLLM(
            model=profile.get("model", "claude-opus-5-5"),
            effort=profile.get("effort", "medium"),
            max_tokens=profile.get("max_tokens", 16000),
            fallbacks=profile.get("fallbacks"),
            max_calls=max_calls,
        )
    raise LLMError(f"backend {backend!r} is not implemented (available: mock, ollama, claude)")

