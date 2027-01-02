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


# What every install must name: the header-mode sidecar and its secret, and the peers of the
# default-on NetworkPolicy. Tests drop entries (base=...) to check each refusal.
SIDECAR = ("sidecars[0].name=oauth2-proxy", "sidecars[0].image=proxy")
SECRET = ("config.identity.header_secret=env:AGENTSEC_PROXY_SECRET",)
PEERS = (
    "networkPolicy.ingressFrom[0].namespaceSelector.matchLabels.ns=ingress",
    "networkPolicy.egress.upstreams[0].ipBlock.cidr=10.0.0.0/8",
)
REDIS = (
    "redis.existingSecret=r",
    "networkPolicy.egress.redis[0].podSelector.matchLabels.app=redis",
)
BASE = SIDECAR + SECRET + PEERS
PDP_BASE = ("tokens.existingSecret=t", "tls.existingSecret=c", PEERS[0])


def render(*sets: str, base: tuple[str, ...] = BASE, chart: Path = CHART) -> list[dict]:
    args = [HELM, "template", "t", str(chart)]
    for s in (*base, *sets):
        args += ["--set", s]
    out = subprocess.run(args, capture_output=True, text=True, check=True, timeout=60).stdout
    return [d for d in yaml.safe_load_all(out) if d]


def refused(*sets: str, base: tuple[str, ...] = BASE) -> str:
    with pytest.raises(subprocess.CalledProcessError) as e:
        render(*sets, base=base)
    return e.value.stderr


def kind(docs: list[dict], k: str, suffix: str = "") -> dict:
    return next(d for d in docs if d["kind"] == k and d["metadata"]["name"].endswith(suffix))


def test_the_rendered_config_loads(tmp_path, monkeypatch):
    docs = render("replicaCount=2", *REDIS)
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
    assert loaded.header_secret_ref == "env:AGENTSEC_PROXY_SECRET"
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
    assert "redis.existingSecret" in refused("replicaCount=2")


@pytest.mark.parametrize(
    "state", ["config.mcp_upstreams.docs.url=https://d/mcp", "config.risk.threshold=5"]
)
def test_per_replica_state_needs_user_affinity(state):
    # MCP taint and the risk window live in one pod: a user spread across pods sheds them.
    shape = ("replicaCount=2", *REDIS, state)
    assert "userAffinity" in refused(*shape)
    assert kind(render(*shape, "userAffinity=true"), "StatefulSet")["spec"]["replicas"] == 2
    assert kind(render(state), "StatefulSet")["spec"]["replicas"] == 1  # one pod: nothing split


def test_a_replica_count_that_is_not_a_whole_number_is_refused():
    # " 2" reads as 0 to the guards (int) but as 2 to Kubernetes: no guard may be skipped.
    args = [HELM, "template", "t", str(CHART), "--set-string", "replicaCount= 2"]
    for s in BASE:
        args += ["--set", s]
    out = subprocess.run(args, capture_output=True, text=True, timeout=60)
    assert out.returncode != 0 and "whole number" in out.stderr
    err = refused(
        "replicaCount=2", *REDIS, "config.risk.threshold=5", "userAffinity=yes"
    )  # a string is not the flag
    assert "userAffinity" in err


def test_the_network_policy_is_on_by_default_and_must_name_its_peers():
    assert "ingressFrom" in refused(base=SIDECAR + SECRET)
    assert "egress.upstreams" in refused(PEERS[0], base=SIDECAR + SECRET)
    assert "egress.redis" in refused("redis.existingSecret=r")
    jwt = ("config.identity.mode=proxy_jwt", "config.identity.proxy_jwt.jwks_url=https://j/k")
    assert "egress.jwks" in refused(*jwt, base=PEERS)
    # A list was the old shape (raw egress rules): refused rather than silently dropped.
    args = [HELM, "template", "t", str(CHART)]
    for s in (*SIDECAR, *SECRET, PEERS[0]):
        args += ["--set", s]
    args += ["--set-json", 'networkPolicy.egress=[{"to":[]}]']
    out = subprocess.run(args, capture_output=True, text=True, timeout=60)
    assert out.returncode != 0 and "egress.extra" in out.stderr


def test_the_network_policy_denies_by_default_and_allows_the_named_peers():
    np = kind(render(*REDIS, "networkPolicy.egress.extra[0].ports[0].port=6514"), "NetworkPolicy")
    spec = np["spec"]
    assert spec["policyTypes"] == ["Ingress", "Egress"]
    assert spec["ingress"] == [
        {
            "from": [{"namespaceSelector": {"matchLabels": {"ns": "ingress"}}}],
            "ports": [{"port": 8443, "protocol": "TCP"}],
        }
    ]
    egress = spec["egress"]
    assert {p["port"] for p in egress[0]["ports"]} == {53}  # DNS to kube-dns
    assert egress[0]["to"][0]["podSelector"] == {"matchLabels": {"k8s-app": "kube-dns"}}
    assert egress[1] == {
        "to": [{"ipBlock": {"cidr": "10.0.0.0/8"}}],
        "ports": [{"port": 443, "protocol": "TCP"}],
    }
    assert egress[2]["to"] == [{"podSelector": {"matchLabels": {"app": "redis"}}}]
    assert egress[2]["ports"] == [{"port": 6379, "protocol": "TCP"}]
    assert egress[3] == {"ports": [{"port": 6514}]}  # extra, as given
    assert len(egress) == 4  # nothing else: no allow-all
    jwt = ("config.identity.mode=proxy_jwt", "config.identity.proxy_jwt.jwks_url=https://j/k")
    docs = render(*jwt, "networkPolicy.egress.jwks[0].ipBlock.cidr=203.0.113.7/32", base=PEERS)
    assert kind(docs, "NetworkPolicy")["spec"]["egress"][-1] == {
        "to": [{"ipBlock": {"cidr": "203.0.113.7/32"}}],
        "ports": [{"port": 443, "protocol": "TCP"}],
    }
    off = render("networkPolicy.enabled=false", base=SIDECAR + SECRET)
    assert not [d for d in off if d["kind"] == "NetworkPolicy"]


def test_header_mode_needs_the_sidecar_and_its_secret():
    # kubectl port-forward connects as loopback: header mode without the secret lets anyone
    # with pods/portforward name any user.
    assert "sidecars" in refused(base=SECRET + PEERS)
    err = refused(base=SIDECAR + PEERS)
    assert "header_secret" in err and "port-forward" in err
    # 1.0: the gateway refuses to start in header mode without the secret, so there is no opt-out.
    # Helm ignores unknown values, so a leftover 0.26 opt-out must fail loudly, even with the secret.
    err = refused("headerMode.allowAnyLoopbackPeer=true", base=SIDECAR + SECRET + PEERS)
    assert "was removed in 1.0" in err
    # 0.26's default values carried the safe value: a copy of it still renders.
    assert render("headerMode.allowAnyLoopbackPeer=false", base=SIDECAR + SECRET + PEERS)
    # Other modes have no loopback trust: no sidecar or secret asked for.
    mtls = kind(render("config.identity.mode=mtls", base=PEERS), "StatefulSet")
    assert len(mtls["spec"]["template"]["spec"]["containers"]) == 1


def test_mtls_probes_need_no_client_certificate():
    gw = kind(render("config.identity.mode=mtls", base=PEERS), "StatefulSet")["spec"]["template"][
        "spec"
    ]["containers"][0]
    assert gw["livenessProbe"]["tcpSocket"] == {"port": "gateway"}
    assert "exec" in gw["readinessProbe"]
    assert "admin.port" in refused("config.identity.mode=mtls", "config.admin=null", base=PEERS)


@pytest.mark.parametrize(
    "peers",
    [
        "networkPolicy.ingressFrom=[{}]",
        "networkPolicy.egress.upstreams=[{}]",
        'networkPolicy.ingressFrom=[{"namespaceSelector":{}}]',
        "networkPolicy.egress.dns=[{}]",
        # Selectors with no labels and no expressions select all, written out or not.
        'networkPolicy.ingressFrom=[{"namespaceSelector":{"matchLabels":{}}}]',
        'networkPolicy.egress.upstreams=[{"namespaceSelector":{"matchExpressions":[]},'
        '"podSelector":{"matchLabels":{}}}]',
    ],
)
def test_a_peer_that_matches_everything_is_refused(peers):
    # An empty NetworkPolicy peer allows every source (or destination): a typo, not a peer.
    args = [HELM, "template", "t", str(CHART)]
    key = peers.split("=")[0]
    for s in BASE:  # --set wins over --set-json: leave out the key under test
        args += [] if s.startswith(key) else ["--set", s]
    out = subprocess.run([*args, "--set-json", peers], capture_output=True, text=True, timeout=60)
    assert out.returncode != 0 and "matches every pod or address" in out.stderr
    # namespaceSelector {} with a podSelector (those pods in any namespace) is a real peer.
    ok = '[{"namespaceSelector":{},"podSelector":{"matchLabels":{"app":"proxy"}}}]'
    good = [HELM, "template", "t", str(CHART), "--set-json", "networkPolicy.ingressFrom=" + ok]
    for s in (*SIDECAR, *SECRET, PEERS[1]):
        good += ["--set", s]
    assert subprocess.run(good, capture_output=True, text=True, timeout=60).returncode == 0


def test_extra_volumes_reach_the_pod():
    """A sidecar's config file (oauth2-proxy's alpha config) is mounted from extraVolumes."""
    sts = kind(
        render(
            "extraVolumes[0].name=proxy-config",
            "extraVolumes[0].configMap.name=oauth2-proxy-alpha",
            "sidecars[0].volumeMounts[0].name=proxy-config",
            "sidecars[0].volumeMounts[0].mountPath=/etc/oauth2-proxy",
        ),
        "StatefulSet",
    )
    pod = sts["spec"]["template"]["spec"]
    vols = {v["name"]: v for v in pod["volumes"]}
    assert vols["proxy-config"]["configMap"]["name"] == "oauth2-proxy-alpha"
    assert {"config", "policy", "tmp"} <= set(vols)  # the chart's own stay
    assert pod["containers"][1]["volumeMounts"][0]["mountPath"] == "/etc/oauth2-proxy"


@pytest.mark.parametrize("chart", ["agentsec-gateway", "agentsec-pdp"])
def test_a_remount_leaves_the_audit_chain_key_0600(chart):
    # Without the policy the kubelet adds group bits to every file on each mount, and a key
    # file the group can read is refused: the pod would not start a second time.
    base = BASE if chart == "agentsec-gateway" else PDP_BASE
    pod = kind(render(chart=CHART.parent / chart, base=base), "StatefulSet")["spec"]["template"]
    context = pod["spec"]["securityContext"]
    assert context["fsGroup"] == 10001
    assert context["fsGroupChangePolicy"] == "OnRootMismatch"
