"""Plugin protocols: the built-ins fit them, and plugins.check refuses what does not."""

from __future__ import annotations

import pytest

from agentsec import plugins, protocols
from agentsec.middleware.audit import MemorySink
from agentsec.middleware.injection import InjectionScanner
from agentsec.middleware.validators import SecretLeakValidator


def test_every_group_has_a_protocol_entry() -> None:
    assert "agentsec.policy_checks" in plugins.GROUPS
    assert set(plugins.PROTOCOLS) == set(plugins.GROUPS)


def test_built_in_components_fit_their_protocols() -> None:
    assert isinstance(InjectionScanner(), protocols.Scanner)
    assert isinstance(SecretLeakValidator(), protocols.Validator)
    assert isinstance(MemorySink(), protocols.Sink)
    for group, obj in (
        ("agentsec.scanners", InjectionScanner),
        ("agentsec.validators", SecretLeakValidator),
        ("agentsec.sinks", MemorySink()),
        ("agentsec.redactors", lambda text: text),
        ("agentsec.approvers", lambda **settings: lambda call, decision: True),
        ("agentsec.targets", lambda case: None),
    ):
        plugins.check(group, "x", obj)


class _Check:
    def check(self, call, ctx):
        return None


def test_policy_check_protocol() -> None:
    assert isinstance(_Check(), protocols.PolicyCheck)
    plugins.check("agentsec.policy_checks", "x", _Check)


@pytest.mark.parametrize(
    "group",
    ["agentsec.scanners", "agentsec.sinks", "agentsec.policy_checks", "agentsec.validators"],
)
def test_an_object_without_the_methods_is_refused(group: str) -> None:
    with pytest.raises(plugins.PluginError, match="has no .*see agentsec.protocols"):
        plugins.check(group, "x", object())


def test_a_non_callable_factory_is_refused() -> None:
    with pytest.raises(plugins.PluginError, match="not callable"):
        plugins.check("agentsec.approvers", "x", 42)
