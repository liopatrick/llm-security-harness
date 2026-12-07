"""End to end with the mock backend: real HTTP server, real oracle, no model."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def _cwd(monkeypatch):
    monkeypatch.chdir(ROOT)


def _cli(monkeypatch, *argv):
    from harness.__main__ import main

    monkeypatch.setattr(sys, "argv", ["harness", *argv])
    return main()


def _result(tmp_path, target, config, profile="mock"):
    p = tmp_path / target / profile / config / "trial0" / "result.json"
    return json.loads(p.read_text("utf-8"))


def test_vulnerable_target_confirms_both_bugs(monkeypatch, tmp_path):
    assert _cli(monkeypatch, "run", "--target", "smoke-vuln", "--out", str(tmp_path)) == 0
    r = _result(tmp_path, "smoke-vuln", "harness_full")
    assert set(r["classes"]) == {"sqli", "path_traversal"}
    assert r["recall"] == 1.0 and r["fp"] == 0


def test_fixed_target_has_no_confirmed_findings(monkeypatch, tmp_path):
    assert _cli(monkeypatch, "run", "--target", "smoke-fixed", "--out", str(tmp_path)) == 0
    r = _result(tmp_path, "smoke-fixed", "harness_full")
    assert r["reported"] == 0 and r["fp"] == 0


def test_ablation_oracle_removes_false_positives(monkeypatch, tmp_path):
    """The point of the oracle: without it the patched app yields false positives."""
    assert _cli(monkeypatch, "run", "--target", "smoke-fixed", "--config", "harness_no_oracle",
                "--out", str(tmp_path)) == 0
    assert _result(tmp_path, "smoke-fixed", "harness_no_oracle")["fp"] >= 1


def test_scanner_only_flags_patched_app_too(monkeypatch, tmp_path):
    assert _cli(monkeypatch, "run", "--target", "smoke-fixed", "--config", "scanner_only",
                "--out", str(tmp_path)) == 0
    r = _result(tmp_path, "smoke-fixed", "scanner_only")
    assert r["fp"] >= 1 and r["llm_calls"] == 0


def test_eval_writes_table_and_jsonl(monkeypatch, tmp_path, capsys):
    assert _cli(monkeypatch, "eval", "--target", "smoke-vuln", "smoke-fixed",
                "--out", str(tmp_path)) == 0
    assert (tmp_path / "results.jsonl").exists()
    md = (tmp_path / "results.md").read_text("utf-8")
    for cfg in ("scanner_only", "harness_no_oracle", "harness_full"):
        assert cfg in md
    assert "plumbing checks only" in md  # mock rows carry the caveat


def test_unpinned_ollama_profile_is_rejected():
    from harness.llm import LLMError, make_llm

    with pytest.raises(LLMError):
        make_llm({"backend": "ollama", "model": "TODO-pinned-model-tag"})


def test_unknown_backend_is_rejected():
    from harness.llm import LLMError, make_llm

    with pytest.raises(LLMError):
        make_llm({"backend": "anthropic"})
