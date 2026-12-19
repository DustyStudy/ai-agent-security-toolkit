import math

import pytest

from agentsec.types import RISK_TIERS, Action, Outcome, action_for_risk, check_tiers, strictest


@pytest.mark.parametrize(
    ("risk", "action"),
    [
        (0.0, "allow"),
        (0.29, "allow"),
        (0.3, "log"),
        (0.59, "log"),
        (0.6, "ask"),
        (0.849, "ask"),
        (0.85, "block"),
        (1.0, "block"),
    ],
)
def test_default_tiers(risk, action):
    assert action_for_risk(risk) == action


def test_nan_and_non_number_block():
    assert action_for_risk(math.nan) == Action.BLOCK
    assert action_for_risk("0.1") == Action.BLOCK  # type: ignore[arg-type]
    assert action_for_risk(False) == Action.BLOCK
    for bad in (-1, -math.inf, math.inf, 1.5):
        assert action_for_risk(bad) == Action.BLOCK
    assert Outcome.from_risk(-1, "injection.pattern").action is Action.BLOCK


def test_custom_tiers_validated():
    assert action_for_risk(0.5, check_tiers((0.1, 0.2, 0.4))) == Action.BLOCK
    for bad in [(0.5, 0.4, 0.9), (0, 0.5, 0.9), (0.3, 0.6, 1.5), (0.3, 0.6)]:
        with pytest.raises(ValueError):
            check_tiers(bad)  # type: ignore[arg-type]
    assert check_tiers(RISK_TIERS) == RISK_TIERS


def test_outcome_requires_reason_code_unless_allow():
    Outcome(Action.ALLOW)
    with pytest.raises(ValueError):
        Outcome(Action.BLOCK)
    for bad in ["Injection.Pattern", "injection", "injection.", ".x", "a.b\n"]:
        with pytest.raises(ValueError):
            Outcome(Action.BLOCK, bad)
        with pytest.raises(ValueError):
            Outcome(Action.ALLOW, bad)
    assert Outcome("block", "flow.untrusted_to_sink").action is Action.BLOCK  # type: ignore[arg-type]


def test_risk_clamped_and_nan_is_max():
    assert Outcome(Action.LOG, "a.b", risk=7).risk == 1.0
    assert Outcome(Action.LOG, "a.b", risk=-1).risk == 0.0
    assert Outcome(Action.LOG, "a.b", risk=math.nan).risk == 1.0


def test_from_risk_and_monitor():
    o = Outcome.from_risk(0.9, "injection.classifier", "tune or allowlist")
    assert o.action is Action.BLOCK and o.blocks
    m = o.monitored()
    assert m.action is Action.LOG and m.would_block and not m.blocks
    assert m.to_dict() == {
        "action": "log",
        "reason_code": "injection.classifier",
        "risk": 0.9,
        "remediation": "tune or allowlist",
        "would_block": True,
    }
    low = Outcome.from_risk(0.4, "injection.classifier")
    assert low.monitored() is low and not low.would_block
    assert Outcome.from_risk(0.7, "x.y").monitored().would_block  # ask also counts


def test_strictest():
    a = Outcome(Action.LOG, "a.b", risk=0.5)
    b = Outcome(Action.ASK, "c.d", risk=0.6)
    c = Outcome(Action.ASK, "e.f", risk=0.8)
    assert strictest([a, b, c]) is c
    assert strictest(iter([a])) is a
    assert strictest([]).action is Action.ALLOW
