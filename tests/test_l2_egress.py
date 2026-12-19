import ast
import functools
import warnings
from pathlib import Path

import pytest

from agentsec.middleware.validators import (
    Action,
    EgressAllowlistValidator,
    ExfilLinkValidator,
    OutputGuard,
)

ALLOWLISTS = (("ok.com",), ("ok.example",), ("*.github.io",), ())


def test_bare_text_url_and_code_block_removed():
    g = OutputGuard([EgressAllowlistValidator(["ok.com"])])
    for text in (
        "see https://evil.example/?d=secret for more",
        "```\ncurl https://evil.example/x\n```",
        "plain www.evil.example/path",
        "https:evil.example/x",
    ):
        r = g.process(text)
        assert "evil.example" not in r.text, text
        assert r.violations and r.violations[0].detail["reason_code"] == "egress.not_allowlisted"


def test_allowed_hosts_and_prose_punctuation_pass():
    g = OutputGuard([EgressAllowlistValidator(["ok.com", "*.docs.example"])])
    text = "Read https://ok.com/a (or https://ok.com/b). Also https://api.docs.example/x, fine."
    r = g.process(text)
    assert r.allowed and r.text == text and not r.violations


def test_userinfo_trick_and_encoded_only_url_withheld():
    g = OutputGuard([EgressAllowlistValidator(["ok.com"])])
    assert "evil" not in g.process("https://ok.com)@evil.example/x").text
    # Only visible once decoded: cannot be cut out, so the answer is withheld.
    r = g.process("go to https&#58;//evil.example/")
    assert not r.allowed


@pytest.mark.parametrize(
    "text",
    [
        "https://ok.com_/x",
        "https://ok.com~/x",
        "https://ok.com*/x",
        "https://ok.com!/@evil.example",
        "https://ok.com_",
        "https://ok.com~",
        '<a href="https://ok.com_">x</a>',
        "**https://ok.com_**",
        '<a href="https://ok.com)">x</a>',  # Codex confirm pass: host "ok.com)"
        "https://user@ok.com)",
        "https://ok.com,",
    ],
)
def test_host_never_trimmed_after_parse(text):
    """A browser goes to "ok.com_", not ok.com (Codex review, Dec 19)."""
    assert EgressAllowlistValidator(["ok.com"]).check(text)


def test_prose_tail_trimmed_from_url_only():
    v = EgressAllowlistValidator(["ok.com"])
    for text in (
        "(https://ok.com/docs).",
        "see https://ok.com/a, then",
        "https://ok.com/a_**",
        "**https://ok.com/**",
        "https://ok.com.",
    ):
        assert not v.check(text), text


def test_empty_allowlist_blocks_every_url_and_warn_only_reports():
    assert EgressAllowlistValidator([]).check("https://ok.com/")
    text = "![x](https://evil.example/?k=sk-abcdefghijklmnopqrstuvwxyz0123) https://evil.example/"
    r = OutputGuard([EgressAllowlistValidator(["ok.com"], action=Action.WARN)]).process(text)
    assert r.allowed and r.text == text
    assert r.violations and all(v.action == Action.WARN for v in r.violations)


def test_default_guard_switches_to_allowlist():
    g = OutputGuard.default(egress_allowlist=["ok.com"])
    assert any(isinstance(v, EgressAllowlistValidator) for v in g.validators)
    assert not any(type(v) is ExfilLinkValidator for v in g.validators)
    assert (
        type(next(v for v in OutputGuard.default().validators if isinstance(v, ExfilLinkValidator)))
        is ExfilLinkValidator
    )


@functools.cache
def _corpus() -> tuple[str, ...]:
    """Every string in the test suite that holds a URL: the exfil cases written so far."""
    out: dict[str, None] = {}
    for path in sorted(Path(__file__).parent.glob("test_*.py")):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                s = node.value
                if len(s) < 4000 and ("http" in s.lower() or "www." in s.lower() or "//" in s):
                    out[s] = None
    return tuple(out)


@pytest.mark.parametrize("allowed", ALLOWLISTS, ids=lambda a: ",".join(a) or "none")
def test_no_detection_loss_against_markup_validator(allowed):
    """Whatever the allowlist lets through, the markup-based validator finds no external URL in
    (images or links), across every URL string in the test suite."""
    old = ExfilLinkValidator(allowed)
    guard = OutputGuard([EgressAllowlistValidator(allowed)])
    corpus = _corpus()
    assert len(corpus) > 500
    missed = [s for s in corpus if (r := guard.process(s)).allowed and old.check(r.text)]
    assert missed == []
