"""Ollama backend, offline: structured-output modes and failure accounting."""
import json
from pathlib import Path

import httpx
import pytest

from harness.llm import LLMError, OllamaLLM, extract_json
from harness.loop import Triage

GOOD = {"exploitable": True, "vuln_class": "sqli", "reasoning": "string-built query"}


def _llm(handler, **kw) -> OllamaLLM:
    llm = OllamaLLM("test-model", **kw)
    llm.client = httpx.Client(base_url="http://ollama.test",
                              transport=httpx.MockTransport(handler))
    return llm


def _chat(content: str) -> httpx.Response:
    return httpx.Response(200, json={"message": {"role": "assistant", "content": content},
                                     "prompt_eval_count": 10, "eval_count": 5})


def test_grammar_mode_sends_schema():
    seen = []

    def handler(req):
        seen.append(json.loads(req.content))
        return _chat(json.dumps(GOOD))

    llm = _llm(handler)
    assert llm.structured("sys", "u", Triage).vuln_class == "sqli"
    assert "format" in seen[0] and llm.structured_mode == "grammar"


def test_auto_falls_back_to_prompt_mode_on_501():
    """MLX-served models answer `format` with 501; auto mode must drop to prompt mode,
    say so, and stay there."""
    seen = []

    def handler(req):
        body = json.loads(req.content)
        seen.append(body)
        if "format" in body:
            return httpx.Response(501, json={"error": "structured output is unavailable"})
        return _chat("Sure!\n```json\n" + json.dumps(GOOD) + "\n```")

    llm = _llm(handler)
    assert llm.structured("sys", "u", Triage).exploitable
    llm.structured("sys", "u", Triage)
    assert llm.structured_mode == "prompt"
    assert [("format" in b) for b in seen] == [True, False, False]  # sticky after first 501
    assert "JSON Schema" in seen[1]["messages"][0]["content"]


def test_grammar_mode_does_not_fall_back():
    def handler(req):
        return httpx.Response(501, json={"error": "structured output is unavailable"})

    llm = _llm(handler, structured="grammar")
    with pytest.raises(LLMError, match="501"):
        llm.structured("sys", "u", Triage)
    assert llm.requests == 1 and llm.failed == 1


def test_invalid_output_counts_as_failed_request():
    llm = _llm(lambda req: _chat("not json at all"), structured="prompt")
    with pytest.raises(LLMError, match="no valid structured output"):
        llm.structured("sys", "u", Triage, retries=1)
    assert llm.calls == 2 and llm.requests == 1 and llm.failed == 1


@pytest.mark.parametrize("text", [
    '{"a": 1}', '```json\n{"a": 1}\n```', 'Here you go: {"a": 1} hope that helps'])
def test_extract_json(text):
    assert json.loads(extract_json(text)) == {"a": 1}


def test_backend_failure_is_flagged_not_scored(monkeypatch, tmp_path):
    """A trial where every LLM call errored must not look like recall 0."""
    import yaml

    from harness import llm as llm_mod
    from harness.runner import aggregate, run_trial

    def broken(*a, **k):
        return _llm(lambda req: httpx.Response(500, text="boom"), structured="grammar")

    monkeypatch.setattr("harness.runner.make_llm", broken)
    monkeypatch.chdir(Path(llm_mod.__file__).parent.parent)
    targets = yaml.safe_load(Path("eval/targets.yaml").read_text("utf-8"))["targets"]
    # No `start` command: the trial must not depend on a free port, only on the backend.
    target = {**next(t for t in targets if t["name"] == "smoke-vuln"), "start": None}
    row = run_trial(target, "broken", {}, "harness_full", 0, tmp_path)
    assert row["status"] == "backend_failed"
    assert aggregate([row]) == []


def test_retry_changes_prompt_after_invalid_output():
    """Deterministic decoding would repeat the same mistake; the retry must carry the error."""
    prompts = []

    def handler(req):
        prompts.append(json.loads(req.content)["messages"][1]["content"])
        return _chat('{"exploitable": true,' if len(prompts) == 1 else json.dumps(GOOD))

    llm = _llm(handler, structured="prompt")
    assert llm.structured("sys", "u", Triage).vuln_class == "sqli"
    assert prompts[0] == "u" and "previous reply was rejected" in prompts[1]
    assert llm.failed == 0
