"""The Helm chart renders a config the gateway accepts, and refuses unsafe shapes.

Needs the helm binary (preinstalled on GitHub's Ubuntu runners); skipped without it.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from agentsec.gateway import load_config

CHART = Path(__file__).resolve().parent.parent / "deploy" / "helm" / "agentsec-gateway"
HELM = shutil.which("helm")
pytestmark = pytest.mark.skipif(HELM is None, reason="helm is not installed")


def render(*sets: str) -> list[dict]:
    args = [HELM, "template", "t", str(CHART)]
    for s in sets:
        args += ["--set", s]
    out = subprocess.run(args, capture_output=True, text=True, check=True, timeout=60).stdout
    return [d for d in yaml.safe_load_all(out) if d]


def kind(docs: list[dict], k: str, suffix: str = "") -> dict:
    return next(d for d in docs if d["kind"] == k and d["metadata"]["name"].endswith(suffix))


def test_the_rendered_config_loads(tmp_path, monkeypatch):
    docs = render("replicaCount=2", "redis.existingSecret=gw-redis")
    cfg = yaml.safe_load(kind(docs, "ConfigMap", "gateway")["data"]["gateway.yaml"])
    policy = kind(docs, "ConfigMap", "-policy")["data"]["policy.yaml"]
    assert cfg["shared_state"] == {"redis": "env:AGENTSEC_REDIS_URL"}
    (tmp_path / "policy.yaml").write_text(policy)
    cfg["policy"] = "policy.yaml"  # mounted at /etc/agentsec/policy in the pod
    cfg["audit"]["file"] = str(tmp_path / "audit-{replica_id}.jsonl")
    (tmp_path / "gateway.yaml").write_text(yaml.safe_dump(cfg))
    monkeypatch.setenv("AGENTSEC_REPLICA_ID", "t-agentsec-gateway-1")
    loaded = load_config(tmp_path / "gateway.yaml")
    assert loaded.identity_mode == "header" and loaded.shared_state is not None
    assert loaded.audit_file.endswith("audit-t-agentsec-gateway-1.jsonl")


def test_pods_are_locked_down_and_named_replicas():
    sts = kind(render(), "StatefulSet")
    pod = sts["spec"]["template"]["spec"]
    gw = pod["containers"][0]
    assert pod["automountServiceAccountToken"] is False
    assert pod["securityContext"]["runAsNonRoot"] is True
    assert gw["securityContext"] == {
        "allowPrivilegeEscalation": False,
        "readOnlyRootFilesystem": True,
        "capabilities": {"drop": ["ALL"]},
    }
    env = {e["name"]: e for e in gw["env"]}
    assert env["AGENTSEC_REPLICA_ID"]["valueFrom"]["fieldRef"]["fieldPath"] == "metadata.name"
    assert "AGENTSEC_REDIS_URL" not in env  # no secret given
    # /readyz is on the loopback admin listener: probed from inside the pod.
    assert "exec" in gw["readinessProbe"]
    assert sts["spec"]["volumeClaimTemplates"][0]["metadata"]["name"] == "data"


def test_more_than_one_replica_needs_redis():
    with pytest.raises(subprocess.CalledProcessError) as e:
        render("replicaCount=2")
    assert "redis.existingSecret" in e.value.stderr


@pytest.mark.parametrize(
    "state", ["config.mcp_upstreams.docs.url=https://d/mcp", "config.risk.threshold=5"]
)
def test_per_replica_state_needs_user_affinity(state):
    # MCP taint and the risk window live in one pod: a user spread across pods sheds them.
    shape = ("replicaCount=2", "redis.existingSecret=r", state)
    with pytest.raises(subprocess.CalledProcessError) as e:
        render(*shape)
    assert "userAffinity" in e.value.stderr
    assert kind(render(*shape, "userAffinity=true"), "StatefulSet")["spec"]["replicas"] == 2
    assert kind(render(state), "StatefulSet")["spec"]["replicas"] == 1  # one pod: nothing split


def test_a_replica_count_that_is_not_a_whole_number_is_refused():
    # " 2" reads as 0 to the guards (int) but as 2 to Kubernetes: no guard may be skipped.
    args = [HELM, "template", "t", str(CHART), "--set-string", "replicaCount= 2"]
    out = subprocess.run(args, capture_output=True, text=True, timeout=60)
    assert out.returncode != 0 and "whole number" in out.stderr
    with pytest.raises(subprocess.CalledProcessError) as e:
        render(
            "replicaCount=2",
            "redis.existingSecret=r",
            "config.risk.threshold=5",
            "userAffinity=yes",
        )  # a string is not the flag
    assert "userAffinity" in e.value.stderr


def test_a_network_policy_must_name_its_peers():
    with pytest.raises(subprocess.CalledProcessError) as e:
        render("networkPolicy.enabled=true")
    assert "ingressFrom" in e.value.stderr


def test_mtls_probes_need_no_client_certificate():
    gw = kind(render("config.identity.mode=mtls"), "StatefulSet")["spec"]["template"]["spec"][
        "containers"
    ][0]
    assert gw["livenessProbe"]["tcpSocket"] == {"port": "gateway"}
    assert "exec" in gw["readinessProbe"]
    with pytest.raises(subprocess.CalledProcessError) as e:
        render("config.identity.mode=mtls", "config.admin=null")
    assert "admin.port" in e.value.stderr
