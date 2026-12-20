"""Every place that builds a scanner takes the profile's classifier setting (strict on, balanced off).

Long-lived components (gateway, PDP, LiteLLM plugin) use the profile; helpers that run once per
call or per process (hook, MCP helpers, the screening fallback) use a classifier service only.
"""

from __future__ import annotations

import threading
import warnings
from typing import Any

import pytest

from agentsec.middleware import classifier as clf
from agentsec.middleware.classifier import EnsembleScanner
from agentsec.middleware.injection import InjectionScanner


@pytest.fixture
def service(monkeypatch):
    srv = clf.serve(lambda texts: [0.01] * len(texts), "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv(clf.URL_ENV, f"http://127.0.0.1:{srv.server_address[1]}")
    yield srv
    srv.shutdown()
    srv.server_close()


@pytest.fixture
def no_service(monkeypatch):
    monkeypatch.delenv(clf.URL_ENV, raising=False)


def kind(scanner: Any) -> type:
    return type(getattr(scanner, "inner", scanner))


def test_gateway(tmp_path, service):
    from agentsec.gateway import Gateway
    from tests.test_gateway import FakeUpstream, write_config

    strict = Gateway(
        write_config(tmp_path, "profile: strict\n"),
        transport=FakeUpstream(),
        allow_unprotected_header_identity=True,
    )
    assert kind(strict._scanner) is EnsembleScanner
    balanced = Gateway(
        write_config(tmp_path, "profile: balanced\n"),
        transport=FakeUpstream(),
        allow_unprotected_header_identity=True,
    )
    assert kind(balanced._scanner) is InjectionScanner


def test_pdp_engine(tmp_path, service):
    from agentsec.pdp.engine import Engine
    from agentsec.policy import Policy
    from tests.test_l5_pdp import POLICY

    strict = Engine(Policy.from_dict(POLICY), tmp_path / "s", profile="strict")
    assert kind(strict.scanner) is EnsembleScanner
    balanced = Engine(Policy.from_dict(POLICY), tmp_path / "b", profile="balanced")
    assert kind(balanced.scanner) is InjectionScanner


def test_litellm_plugin(tmp_path, service):
    from agentsec.integrations.litellm_policy import Checker, PluginConfig
    from tests.test_litellm_policy import POLICY

    (tmp_path / "policy.yaml").write_text(POLICY, encoding="utf-8")

    def build(profile: str) -> Any:
        return Checker(
            PluginConfig.from_params(
                {
                    "agentsec_policy": str(tmp_path / "policy.yaml"),
                    "agentsec_audit_log": str(tmp_path / f"{profile}.jsonl"),
                    "agentsec_single_worker": True,
                    "agentsec_profile": profile,
                }
            )
        )

    assert kind(build("strict").scanner.inner) is EnsembleScanner
    assert kind(build("balanced").scanner.inner) is InjectionScanner


def test_strict_without_a_service_or_extra_warns_once_and_uses_the_regex(tmp_path, no_service):
    from agentsec.gateway import Gateway
    from tests.test_gateway import FakeUpstream, write_config

    with pytest.warns(RuntimeWarning, match="regex scanner"):
        app = Gateway(
            write_config(tmp_path, "profile: strict\n"),
            transport=FakeUpstream(),
            allow_unprotected_header_identity=True,
        )
    assert kind(app._scanner) is InjectionScanner


@pytest.mark.parametrize(
    "target",
    [
        "agentsec.gateway.app.screening",
        "agentsec.integrations.claude_code",
        "agentsec.integrations.mcp",
    ],
)
def test_per_call_sites_use_a_service_only_scanner(target, monkeypatch, no_service):
    import importlib

    module = importlib.import_module(target)
    assert module.build_scanner is clf.build_scanner  # the site calls build_scanner
    assert "InjectionScanner()" not in open(module.__file__, encoding="utf-8").read()
    # With no service named, a profile-derived preference is silently regex-only, never a model.
    monkeypatch.setattr(clf, "HFClassifier", lambda *a, **k: pytest.fail("loaded a model"))
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        scanner = clf.build_scanner(service_only=True)
    assert type(scanner) is InjectionScanner


def test_per_call_sites_pick_up_a_service(service):
    scanner = clf.build_scanner(profile="strict", service_only=True)
    assert type(scanner) is EnsembleScanner
    assert type(clf.build_scanner(profile="balanced", service_only=True)) is InjectionScanner
