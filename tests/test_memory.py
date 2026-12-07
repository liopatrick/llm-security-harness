from harness.memory import Finding, Memory


def test_finding_roundtrip(tmp_path):
    m = Memory(tmp_path)
    m.save_finding(Finding(id="F1", vuln_class="sqli", file="a.py", line=3, summary="s"))
    m.save_finding(Finding(id="F1", vuln_class="sqli", file="a.py", line=3, summary="updated"))
    items = m.findings()
    assert len(items) == 1 and items[0].summary == "updated"


def test_render_truncates(tmp_path):
    m = Memory(tmp_path)
    for i in range(500):
        m.add_note(f"note {i}")
    assert len(m.render(max_chars=100)) <= 100
