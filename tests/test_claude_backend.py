"""Claude backend, offline: the real Anthropic SDK talking to a mock HTTP transport.

This checks the request we send (model, structured-output schema, effort, no sampling params)
and how responses are handled (parsing, usage, refusals, fallbacks, errors) without network
access or credentials.
"""
import json

import pytest

anthropic = pytest.importorskip("anthropic")
httpx2 = pytest.importorskip("httpx2")

from harness.llm import ClaudeLLM, LLMError, RefusalError, make_llm  # noqa: E402
from harness.loop import Triage  # noqa: E402
from harness.oracle import HttpPoc  # noqa: E402


def _message(text: str | None, stop_reason="end_turn", model="claude-opus-5-5", **extra):
    content = [{"type": "thinking", "thinking": "", "signature": "sig"}]
    if text is not None:
        content.append({"type": "text", "text": text})
    return {
        "id": "msg_test", "type": "message", "role": "assistant", "model": model,
        "content": content, "stop_reason": stop_reason, "stop_sequence": None,
        "usage": {"input_tokens": 120, "output_tokens": 30, "cache_read_input_tokens": 0},
        **extra,
    }


class Recorder:
    """Mock transport that replies with queued bodies and records each request."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.requests: list[dict] = []
        self.headers: list = []

    def __call__(self, request):
        self.requests.append(json.loads(request.content))
        self.headers.append(request.headers)
        status, body = self.responses.pop(0)
        return httpx2.Response(status, json=body)


def _llm(rec: Recorder, **kw) -> ClaudeLLM:
    client = anthropic.Anthropic(
        api_key="test-key", max_retries=0,
        http_client=anthropic.DefaultHttpxClient(transport=httpx2.MockTransport(rec)))
    return ClaudeLLM(client=client, **kw)


TRIAGE_JSON = json.dumps({"exploitable": True, "vuln_class": "sqli", "reasoning": "f-string"})


def test_structured_output_request_and_parse():
    rec = Recorder((200, _message(TRIAGE_JSON)))
    llm = _llm(rec, effort="low")
    out = llm.structured("sys", "Rule: x", Triage)

    assert isinstance(out, Triage) and out.exploitable and out.vuln_class == "sqli"
    body = rec.requests[0]
    assert body["model"] == "claude-opus-5-5"
    assert body["system"] == "sys"
    assert body["output_config"]["effort"] == "low"
    fmt = body["output_config"]["format"]
    assert fmt["type"] == "json_schema"
    assert fmt["schema"]["additionalProperties"] is False
    # Opus 5.5 rejects sampling params and explicit thinking budgets.
    for banned in ("temperature", "top_p", "top_k", "thinking"):
        assert banned not in body
    assert llm.calls == 1
    assert llm.usage["input_tokens"] == 120 and llm.usage["output_tokens"] == 30
    assert llm.served_by == {"claude-opus-5-5": 1}


def test_poc_schema_allows_form_fields():
    """HttpPoc.data must survive the strict-schema transform with usable fields."""
    poc = {"method": "POST", "url": "http://127.0.0.1:1/login",
           "data": [{"name": "user", "value": "' OR 1=1 --"}], "expect_contains": "CANARY"}
    rec = Recorder((200, _message(json.dumps(poc))))
    out = _llm(rec).structured("sys", "write a poc", HttpPoc)
    assert out.form() == {"user": "' OR 1=1 --"}
    data_schema = rec.requests[0]["output_config"]["format"]["schema"]["properties"]["data"]
    item = next(s for s in data_schema["anyOf"] if s.get("type") == "array")["items"]
    item = rec.requests[0]["output_config"]["format"]["schema"].get("$defs", {}).get(
        item.get("$ref", "").rsplit("/", 1)[-1], item)
    assert set(item["properties"]) == {"name", "value"}


def test_refusal_is_counted_and_not_retried():
    rec = Recorder((200, _message(None, stop_reason="refusal",
                                  stop_details={"type": "refusal", "category": "cyber",
                                                "explanation": "declined"})))
    llm = _llm(rec)
    with pytest.raises(RefusalError, match="cyber"):
        llm.structured("sys", "u", Triage, retries=2)
    assert llm.refusals == 1 and llm.calls == 1 and len(rec.requests) == 1


def test_max_tokens_stop_is_an_error():
    rec = Recorder((200, _message('{"exploitable": tr', stop_reason="max_tokens")))
    with pytest.raises(LLMError, match="max_tokens"):
        _llm(rec, max_tokens=50).structured("sys", "u", Triage, retries=0)


def test_api_error_becomes_llm_error():
    rec = Recorder((401, {"type": "error", "error": {"type": "authentication_error",
                                                     "message": "invalid x-api-key"}}))
    with pytest.raises(LLMError, match="401"):
        _llm(rec).structured("sys", "u", Triage, retries=0)


def test_fallbacks_use_beta_and_record_serving_model():
    rec = Recorder((200, _message(TRIAGE_JSON, model="claude-opus-4-8")))
    llm = _llm(rec, fallbacks="default")
    llm.structured("sys", "u", Triage)
    assert rec.requests[0]["fallbacks"] == "default"
    assert "server-side-fallback" in rec.headers[0].get("anthropic-beta", "")
    assert llm.served_by == {"claude-opus-4-8": 1}


def test_make_llm_builds_claude_from_profile(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    llm = make_llm({"backend": "claude", "effort": "high", "max_calls": 7})
    assert isinstance(llm, ClaudeLLM)
    d = llm.describe()
    assert d["backend"] == "claude" and d["model"] == "claude-opus-5-5" and d["effort"] == "high"
    assert llm.max_calls == 7
