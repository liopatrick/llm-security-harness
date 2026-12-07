import pytest

from harness.hooks import HookDenied, ScopeGuard, require_oracle_confirmation
from harness.memory import Finding


def test_path_escape_denied(tmp_path):
    g = ScopeGuard(tmp_path, {"localhost"})
    with pytest.raises(HookDenied):
        g.check_path("../secret.txt")


def test_path_inside_ok(tmp_path):
    (tmp_path / "a.py").write_text("x")
    assert ScopeGuard(tmp_path, {"localhost"}).check_path("a.py").name == "a.py"


def test_url_allowlist():
    g = ScopeGuard(".", {"localhost"})
    g.check_url("http://localhost:8080/x")
    with pytest.raises(HookDenied):
        g.check_url("http://example.com/")


def test_unconfirmed_finding_rejected():
    f = Finding(id="F1", vuln_class="sqli", file="a.py", line=1, summary="s", poc="{}")
    with pytest.raises(HookDenied):
        require_oracle_confirmation(f)
    f.oracle_confirmed = True
    require_oracle_confirmation(f)
