import sys

import pytest
from pydantic import ValidationError

from harness.hooks import HookDenied, ScopeGuard
from harness.net import fetch
from harness.oracle import HttpPoc, Oracle
from harness.tools import Toolbox


@pytest.fixture
def guard(tmp_path):
    return ScopeGuard(tmp_path, {"127.0.0.1", "LocalHost"})


# ---- URL allowlist -------------------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "http://127.0.0.1:8080/x",
    "http://localhost/x",          # allowlist entry was given as "LocalHost"
    "HTTP://LOCALHOST:9/x",
])
def test_allowed_urls(guard, url):
    assert guard.check_url(url)


@pytest.mark.parametrize("url", [
    "http://example.com/",
    "http://127.0.0.1.evil.com/",               # allowlisted name as a prefix
    "http://evil.com/?h=127.0.0.1",             # allowlisted name in the query
    "http://127.0.0.1@evil.com/",               # userinfo trick: real host is evil.com
    "http://evil.com#@127.0.0.1/",
    "http://127.0.0.1:80@evil.com/",
    "file:///etc/passwd",
    "ftp://127.0.0.1/",
    "gopher://127.0.0.1/",
    "http:///nohost",
    "not a url",
    "",
])
def test_denied_urls(guard, url):
    with pytest.raises(HookDenied):
        guard.check_url(url)


def test_credentials_in_url_denied_even_for_allowed_host(guard):
    with pytest.raises(HookDenied):
        guard.check_url("http://user:pw@127.0.0.1/")


def test_fetch_rejects_odd_methods(guard):
    for m in ("TRACE", "CONNECT", "PATCH ", ""):
        with pytest.raises(HookDenied):
            fetch(guard, m, "http://127.0.0.1:1/")


# ---- paths ---------------------------------------------------------------------------------

@pytest.mark.parametrize("p", [
    "../x", "a/../../x", "/etc/passwd",
    # Absolute only on Windows; on POSIX it is a legal (in-root) file name.
    pytest.param("C:\\Windows\\win.ini", marks=pytest.mark.skipif(
        sys.platform != "win32", reason="drive paths are absolute only on Windows")),
])
def test_path_escapes_denied(guard, p):
    with pytest.raises(HookDenied):
        guard.check_path(p)


def test_nul_byte_path_denied(guard):
    with pytest.raises(HookDenied):
        guard.check_path("a\x00b")


def test_symlink_escape_denied(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("top secret")
    root = tmp_path / "root"
    root.mkdir()
    try:
        (root / "link").symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not permitted on this system")
    g = ScopeGuard(root, {"127.0.0.1"})
    with pytest.raises(HookDenied):
        g.check_path("link/secret.txt")
    # and the file walkers must not follow it either
    assert "top secret" not in Toolbox(g).grep("secret")


# ---- toolbox limits ------------------------------------------------------------------------

def test_read_file_caps_range_and_size(tmp_path):
    (tmp_path / "big.py").write_text("\n".join(f"line{i}" for i in range(5000)))
    t = Toolbox(ScopeGuard(tmp_path, set()), max_output=10**9)
    assert len(t.read_file("big.py", 1, 10**6).splitlines()) <= 400
    (tmp_path / "huge.txt").write_text("x" * 1_100_000)
    assert "not read" in t.read_file("huge.txt")


def test_grep_skips_vendor_dirs(tmp_path):
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "m.js").write_text("NEEDLE")
    (tmp_path / "a.py").write_text("NEEDLE")
    out = Toolbox(ScopeGuard(tmp_path, set())).grep("NEEDLE")
    assert "a.py" in out and "node_modules" not in out


def test_semgrep_rejects_option_like_config(tmp_path):
    with pytest.raises(ValueError):
        Toolbox(ScopeGuard(tmp_path, set())).semgrep("--exclude-everything")


# ---- oracle --------------------------------------------------------------------------------

def test_poc_rejects_trivial_success_condition():
    for bad in ("", "a", "abc"):
        with pytest.raises(ValidationError):
            HttpPoc(url="http://127.0.0.1/", expect_contains=bad)


def test_oracle_rejects_echoed_input(monkeypatch, guard):
    """A page that just echoes the request must not confirm a self-chosen string."""
    monkeypatch.setattr("harness.oracle.fetch",
                        lambda g, m, u, **k: (200, f"you asked for {u}", False))
    poc = HttpPoc(url="http://127.0.0.1/?q=PWNED-MARKER", expect_contains="PWNED-MARKER")
    assert Oracle(guard).run(poc) is False


def test_oracle_with_canaries_ignores_model_chosen_string(monkeypatch, guard):
    monkeypatch.setattr("harness.oracle.fetch",
                        lambda g, m, u, **k: (200, "hello world", False))
    poc = HttpPoc(url="http://127.0.0.1/", expect_contains="hello")
    assert Oracle(guard, ["CANARY{real}"]).run(poc) is False


def test_oracle_confirms_real_canary(monkeypatch, guard):
    monkeypatch.setattr("harness.oracle.fetch",
                        lambda g, m, u, **k: (200, "data: CANARY{real}", False))
    poc = HttpPoc(url="http://127.0.0.1/x", expect_contains="whatever")
    assert Oracle(guard, ["CANARY{real}"]).run(poc) is True
