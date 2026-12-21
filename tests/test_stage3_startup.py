"""Stage 3: a classifier that is installed but cannot be built stops the gateway, the PDP and
the LiteLLM guardrail at start-up with a usage error, never a traceback or an unguarded start."""

from __future__ import annotations

import pytest

from agentsec.middleware.classifier import ClassifierStartupError
from tests.test_gateway import HDR_OK, IDENTITY_OK, write_config


def _broken(*_a: object, **_k: object) -> object:
    raise ClassifierStartupError("the injection classifier cannot be built: model is corrupt")


def test_gateway_serve_exits_2_when_the_classifier_cannot_be_built(
    tmp_path, capsys, monkeypatch
) -> None:
    from agentsec.cli import main
    from agentsec.gateway.app import core

    monkeypatch.setenv("AGENTSEC_TEST_HDR_OK", HDR_OK)
    monkeypatch.setattr(core, "build_scanner", _broken)
    write_config(tmp_path, extra=IDENTITY_OK)
    assert main(["serve", "--config", str(tmp_path / "gateway.yaml")]) == 2
    assert "classifier cannot be built" in capsys.readouterr().err


def test_pdp_serve_exits_2_when_the_classifier_cannot_be_built(
    tmp_path, capsys, monkeypatch
) -> None:
    from agentsec.cli import main
    from agentsec.pdp import engine

    monkeypatch.setattr(engine, "build_scanner", _broken)
    (tmp_path / "p.yaml").write_text("version: 2\nprofile: strict\ntools: {}\n")
    (tmp_path / "t").write_text("ci " + "k" * 40 + "\n")
    argv = ["pdp", "serve", "--policy", str(tmp_path / "p.yaml"), "--state-dir", str(tmp_path)]
    assert main([*argv, "--tokens-file", str(tmp_path / "t")]) == 2
    assert "classifier cannot be built" in capsys.readouterr().err


def test_litellm_guardrail_refuses_to_start_when_the_classifier_cannot_be_built(
    tmp_path, monkeypatch
) -> None:
    pytest.importorskip("litellm.integrations.custom_guardrail")
    from agentsec.integrations import litellm as plugin
    from agentsec.integrations.litellm_policy import scanning
    from tests.test_integration_litellm import _params

    monkeypatch.setattr(scanning, "build_scanner", _broken)
    params = _params(tmp_path, guardrail_name="agentsec-startup-test")
    with pytest.raises(plugin.AgentsecConfigError, match="classifier cannot be built"):
        plugin.AgentsecGuardrail(**params)
