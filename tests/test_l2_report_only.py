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
