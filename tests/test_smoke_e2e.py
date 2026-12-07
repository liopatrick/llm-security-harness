"""End to end with the mock backend: real HTTP server, real oracle, no model."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def _cwd(monkeypatch):
    monkeypatch.chdir(ROOT)


def _run(monkeypatch, target, tmp_path, capsys):
    from harness.__main__ import main

    monkeypatch.setattr(sys, "argv", ["harness", "run", "--target", target,
                                      "--profile", "mock", "--out", str(tmp_path)])
    assert main() == 0
    out = capsys.readouterr().out
    results = list(tmp_path.glob(f"{target}/mock/trial0/result.json"))
    return out, json.loads(results[0].read_text("utf-8"))


def test_vulnerable_target_confirms_both_bugs(monkeypatch, tmp_path, capsys):
    _, r = _run(monkeypatch, "smoke-vuln", tmp_path, capsys)
    assert set(r["classes"]) == {"sqli", "path_traversal"}


def test_fixed_target_has_no_confirmed_findings(monkeypatch, tmp_path, capsys):
    _, r = _run(monkeypatch, "smoke-fixed", tmp_path, capsys)
    assert r["confirmed"] == 0


def test_unpinned_ollama_profile_is_rejected():
    from harness.llm import LLMError, make_llm

    with pytest.raises(LLMError):
        make_llm({"backend": "ollama", "model": "TODO-pinned-model-tag"})


def test_unknown_backend_is_rejected():
    from harness.llm import LLMError, make_llm

    with pytest.raises(LLMError):
        make_llm({"backend": "anthropic"})
