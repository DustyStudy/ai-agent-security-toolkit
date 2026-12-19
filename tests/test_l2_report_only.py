from agentsec.middleware.validators import Action, OutputGuard, ProtectedStringValidator


def test_report_only_never_changes_text_and_marks_would_block():
    text = "canary-7f3a9 and ![x](https://evil.example/?d=1) <script>alert(1)</script>"
    enforcing = OutputGuard.default(egress_allowlist=["ok.com"], protected=["canary-7f3a9"])
    assert enforcing.process(text).text != text
    g = OutputGuard.default(
        egress_allowlist=["ok.com"], protected=["canary-7f3a9"], report_only=True
    )
    r = g.process(text)
    assert r.allowed and r.text == text
    assert r.violations and all(v.action == Action.WARN for v in r.violations)
    assert all(v.detail and v.detail.get("would_block") for v in r.violations)
    names = {v.validator for v in r.violations}
    assert {"egress_allowlist", "protected_string"} <= names


def test_report_only_clean_text():
    g = OutputGuard([ProtectedStringValidator(["canary-7f3a9"])], report_only=True)
    assert g.process("nothing to see").violations == []


LINK = "see [docs](https://other.example/a) and https://ok.com/b"


def test_profile_strict_egress_balanced_markup(monkeypatch):
    monkeypatch.delenv("AGENTSEC_PROFILE", raising=False)
    # strict: egress allowlist [] plus allowed_hosts, links_action ignored; balanced: links warn
    kw = {"allowed_hosts": ["ok.com"], "links_action": Action.WARN}
    strict = OutputGuard.default(**kw, profile="strict").process(LINK)
    assert "other.example" not in strict.text and "https://ok.com/b" in strict.text
    assert OutputGuard.default(**kw, profile="balanced").process(LINK).text == LINK
    monkeypatch.setenv("AGENTSEC_PROFILE", "strict")
    assert "other.example" not in OutputGuard.default(**kw).process(LINK).text


def test_profile_monitor_reports_only_and_explicit_wins():
    m = OutputGuard.default(profile="monitor").process(LINK)
    assert m.allowed and m.text == LINK
    assert m.violations and all(v.detail["would_block"] for v in m.violations)
    warn = {"links_action": Action.WARN}
    assert (
        OutputGuard.default(**warn, egress_allowlist=None, profile="strict").process(LINK).text
        == LINK
    )
    assert OutputGuard.default(report_only=False, profile="monitor").process(LINK).text != LINK
