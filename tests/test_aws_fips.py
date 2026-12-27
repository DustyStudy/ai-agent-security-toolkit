"""AWS_USE_FIPS_ENDPOINT for the S3 and KMS clients: real boto3 clients, dummy credentials, and
every request answered before it is sent. No network."""

from __future__ import annotations

import base64
import json
import logging
import os
import sys
import threading

import pytest

boto3 = pytest.importorskip("boto3")

from botocore.awsrequest import AWSResponse  # noqa: E402
from botocore.exceptions import ClientError, EndpointConnectionError  # noqa: E402
from botocore.stub import Stubber  # noqa: E402

from agentsec import _aws  # noqa: E402
from agentsec.cli import main  # noqa: E402
from agentsec.keys import kms  # noqa: E402
from agentsec.middleware.anchor import (  # noqa: E402
    S3ObjectLockAnchor,
    anchoring_from_env,
    load_chain_key,
)

GOV = "us-gov-west-1"
CHECKPOINT = {"seq": 1, "hash": "h", "replica_id": "r"}


@pytest.fixture
def aws(tmp_path, monkeypatch):
    """Set the AWS variables a test needs, and only those; ``.urls`` holds every URL called."""
    for name in (
        "AWS_PROFILE",
        "AWS_REGION",
        "AWS_DEFAULT_REGION",
        "AWS_USE_FIPS_ENDPOINT",
        "AWS_USE_DUALSTACK_ENDPOINT",
        "AWS_ENDPOINT_URL",
        "AWS_ENDPOINT_URL_S3",
        "AWS_ENDPOINT_URL_KMS",
        "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS",
    ):
        monkeypatch.delenv(name, raising=False)
    config = tmp_path / "aws-config"
    config.write_text("")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "absent"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    urls: list[str] = []

    class Raw:
        def __init__(self, body):
            self.body = body

        def stream(self, *_a, **_k):
            yield self.body

    def answer(request, **_):
        urls.append(request.url)
        plaintext = b'{"Plaintext": "%s"}' % base64.b64encode(b"k" * 32)
        return AWSResponse(request.url, 200, {}, Raw(plaintext if "kms" in request.url else b""))

    def session():
        made = boto3.Session()
        made.events.register("before-send", answer)
        return made

    class Aws:
        def __init__(self):
            self.urls = urls
            self.config = config

        def __call__(self, region=None, fips=None, **more):
            for name, value in {
                "AWS_DEFAULT_REGION": region,
                "AWS_USE_FIPS_ENDPOINT": fips,
                **more,
            }.items():
                if value is not None:
                    monkeypatch.setenv(name, value)
            monkeypatch.setattr(boto3, "DEFAULT_SESSION", session())

    return Aws()


@pytest.fixture
def kms_file(tmp_path):
    path = tmp_path / "chain.kms"
    path.write_text(base64.b64encode(b"ciphertext").decode())
    return path


@pytest.mark.parametrize(
    ("region", "suffix"),
    [
        (GOV, "amazonaws.com"),
        ("us-gov-east-1", "amazonaws.com"),
        ("us-east-1", "amazonaws.com"),  # S3 shows s3-fips.aws-global but calls s3-fips.us-east-1
        ("us-west-2", "amazonaws.com"),
        ("ca-west-1", "amazonaws.com"),
        ("us-iso-east-1", "c2s.ic.gov"),
    ],
)
def test_fips_on_calls_the_fips_endpoints(aws, kms_file, region, suffix):
    aws(region, "true")
    for bucket in ("audit-bkt", "audit.bkt.x/p/"):  # a dotted bucket name goes in the path
        anchoring_from_env({"AGENTSEC_AUDIT_ANCHOR_S3": bucket}).anchors[0].put(CHECKPOINT)
    assert load_chain_key(f"kms:{kms_file}") == b"k" * 32
    assert [u.split("/")[2] for u in aws.urls] == [
        f"audit-bkt.s3-fips.{region}.{suffix}",
        f"s3-fips.{region}.{suffix}",
        f"kms-fips.{region}.{suffix}",
    ]


@pytest.mark.parametrize("service", ["s3", "kms"])
@pytest.mark.parametrize("value", ["1", "yes", "on", " true ", "treu"])
def test_a_value_boto3_does_not_read_as_true_is_refused(aws, service, value):
    aws(GOV, value)
    with pytest.raises(_aws.AwsError, match="AWS_USE_FIPS_ENDPOINT is .*only the value true"):
        _aws.client(service)


@pytest.mark.parametrize("service", ["s3", "kms"])
def test_fips_on_without_a_region_is_refused(aws, service):
    aws(None, "true", AWS_REGION=GOV)  # which boto3 does not read
    with pytest.raises(_aws.AwsError, match="set AWS_DEFAULT_REGION"):
        _aws.client(service)


@pytest.mark.parametrize("service", ["s3", "kms"])
@pytest.mark.parametrize(
    "endpoint",
    [
        "https://{s}.us-gov-west-1.amazonaws.com",
        "https://vpce-1a2b-5e6f.{s}.us-gov-west-1.vpce.amazonaws.com",
        "http://{s}-fips.us-gov-west-1.amazonaws.com",
        "https://{s}-fips.us-gov-east-1.amazonaws.com",
        "https://{s}-fips.us-gov-west-1.amazonaws.com.example.test",
        "https://{s}-fips.us-gov-west-1.example.test",
        "https://{s}-fips.us-gov-west-1xamazonaws.com",
        "https://not{s}-fips.us-gov-west-1.amazonaws.com",
        "https://{s}-fips.aws-global.amazonaws.com",
        "https://{s}-fips.us-gov-west-1.amazonaws.com@proxy.example.test",
    ],
)
def test_an_endpoint_override_that_is_not_fips_is_refused(aws, service, endpoint):
    aws(GOV, "true", AWS_ENDPOINT_URL=endpoint.format(s=service))
    with pytest.raises(_aws.AwsError, match="not a FIPS endpoint in us-gov-west-1"):
        _aws.client(service)


def test_the_s3_anchor_has_both_the_fips_check_and_its_timeouts(aws, monkeypatch):
    aws(GOV, "true")
    client = S3ObjectLockAnchor("audit-bkt")._client
    assert client.meta.endpoint_url == f"https://s3-fips.{GOV}.amazonaws.com"
    config = client.meta.config
    assert (config.connect_timeout, config.read_timeout) == (3, 5)
    assert config.retries["total_max_attempts"] == 2
    monkeypatch.setenv("AWS_ENDPOINT_URL_S3", f"https://s3.{GOV}.amazonaws.com")
    aws()  # a new session, which reads the override
    with pytest.raises(_aws.AwsError, match="not a FIPS endpoint in us-gov-west-1"):
        S3ObjectLockAnchor("audit-bkt")


@pytest.mark.parametrize("service", ["s3", "kms"])
@pytest.mark.parametrize("prefix", ["", "bucket."])
def test_a_fips_vpc_endpoint_is_accepted(aws, service, prefix):
    host = f"{prefix}vpce-1a2b-5e6f.{service}-fips.{GOV}.vpce.amazonaws.com"
    aws(GOV, "true", AWS_ENDPOINT_URL=f"https://{host}")
    assert _aws.client(service).meta.endpoint_url == f"https://{host}"


@pytest.mark.parametrize("service", ["s3", "kms"])
def test_dual_stack_and_any_case_of_true_are_accepted(aws, service):
    aws(GOV, "TRUE", AWS_USE_DUALSTACK_ENDPOINT="true")
    assert f"{service}-fips." in _aws.client(service).meta.endpoint_url


@pytest.mark.parametrize(
    ("service", "region"), [("s3", "eu-west-1"), ("s3", "cn-north-1"), ("kms", "cn-north-1")]
)
def test_a_region_without_a_fips_endpoint_is_refused(aws, service, region):
    aws(region, "true")
    with pytest.raises(_aws.AwsError, match=f"no {service} FIPS endpoint in {region}"):
        _aws.client(service)


@pytest.mark.parametrize("service", ["s3", "kms"])
@pytest.mark.parametrize(
    ("region", "fips", "warns"),
    [
        (GOV, None, True),
        ("us-gov-east-1", "", True),
        (GOV, "false", False),  # said on purpose
        (GOV, "False", False),
        ("us-east-1", None, False),
    ],
)
def test_fips_off_never_refuses_and_warns_in_govcloud(aws, caplog, service, region, fips, warns):
    aws(region, fips)
    with caplog.at_level(logging.WARNING, "agentsec.aws"):
        made = _aws.client(service)
    assert "fips" not in made.meta.endpoint_url
    assert [region in r.getMessage() for r in caplog.records] == [True] * warns


def test_fips_from_the_aws_config_file_needs_no_warning(aws, caplog):
    aws.config.write_text("[default]\nuse_fips_endpoint = true\n")
    aws(GOV)
    assert "s3-fips" in _aws.client("s3").meta.endpoint_url
    assert not caplog.records


def test_a_client_boto3_cannot_make_is_a_clean_error(aws, monkeypatch):
    aws()
    with pytest.raises(ValueError, match="cannot make the AWS kms client: You must specify a"):
        _aws.client("kms")
    aws(GOV, "true")
    monkeypatch.setenv("AWS_PROFILE", "absent")
    monkeypatch.setattr(boto3, "DEFAULT_SESSION", None)
    with pytest.raises(ValueError, match="cannot make the AWS s3 client: .*absent"):
        _aws.client("s3")


@pytest.mark.parametrize(("service", "extra"), [("s3", "audit"), ("kms", "aws-kms")])
def test_without_boto3_the_error_names_the_extra(monkeypatch, service, extra):
    monkeypatch.setitem(sys.modules, "boto3", None)
    with pytest.raises(ValueError, match=rf"needs boto3: .*\[{extra}\]"):
        _aws.client(service)


def test_a_failed_kms_call_is_a_clean_error():
    client = boto3.client(
        "kms", region_name=GOV, aws_access_key_id="testing", aws_secret_access_key="testing"
    )
    blob = base64.b64encode(b"CT").decode()
    stub = Stubber(client)
    stub.add_client_error("encrypt", "AccessDeniedException")
    stub.add_client_error("decrypt", "AccessDeniedException")
    stub.add_client_error("decrypt", "InvalidCiphertextException")
    stub.add_client_error("decrypt", "AccessDeniedException")  # the retry without the context
    with stub:
        with pytest.raises(ValueError, match="KMS Encrypt failed: .*AccessDenied"):
            kms.wrap("alias/k", b"s", "signing-key", kms_client=client)
        with pytest.raises(ValueError, match="KMS Decrypt failed: .*AccessDenied"):
            kms.unwrap(blob, "signing-key", kms_client=client)
        with pytest.raises(ValueError, match="KMS Decrypt failed: .*AccessDenied"):
            kms.unwrap(blob, "audit-chain", kms_client=client, legacy_no_context=True)

    class Down:
        def decrypt(self, **_):
            raise EndpointConnectionError(endpoint_url="https://user:PLACE/HOLDER@kms.example.test")

    with pytest.raises(ValueError, match="KMS Decrypt failed: Could not connect") as caught:
        kms.unwrap(blob, "signing-key", kms_client=Down())
    assert '"https://kms.example.test"' in str(caught.value)  # without the user and password


# -- what each component does with it at start -------------------------------------------------
@pytest.fixture
def pdp_args(tmp_path):
    (tmp_path / "p.yaml").write_text("version: 1\ntools: {}\n")
    (tmp_path / "t").write_text("ci " + "k" * 40 + "\n")
    policy, tokens = str(tmp_path / "p.yaml"), str(tmp_path / "t")
    # A file as the state directory: a start that should have been refused fails, not serves.
    return [*("pdp", "serve", "--policy", policy, "--tokens-file", tokens), "--state-dir", policy]


@pytest.mark.parametrize("setting", ["anchor", "key"])
def test_components_refuse_to_start_without_a_traceback(
    aws, kms_file, pdp_args, tmp_path, monkeypatch, capsys, setting
):
    from agentsec.integrations.litellm_policy import AgentsecConfigError, PluginConfig
    from tests.test_gateway import HDR_OK, IDENTITY_OK, write_config

    aws(GOV, "1")
    if setting == "anchor":
        monkeypatch.setenv("AGENTSEC_AUDIT_ANCHOR_S3", "audit-bkt")
    else:
        monkeypatch.setenv("AGENTSEC_AUDIT_KEY", f"kms:{kms_file}")
    monkeypatch.setenv("AGENTSEC_TEST_HDR_OK", HDR_OK)
    write_config(tmp_path, extra=IDENTITY_OK)
    serve = ["serve", "--config", str(tmp_path / "gateway.yaml")]
    for argv in ([*serve, "--check"], serve, [*pdp_args, "--audit", str(tmp_path / "pdp.jsonl")]):
        assert main(argv) == 2, argv
        assert "AWS_USE_FIPS_ENDPOINT is '1', but boto3 has FIPS" in capsys.readouterr().err, argv
    params = {
        "agentsec_policy": str(tmp_path / "p.yaml"),
        "agentsec_audit_log": str(tmp_path / "litellm.jsonl"),
        "agentsec_single_worker": True,
    }
    with pytest.raises(AgentsecConfigError, match="AWS_USE_FIPS_ENDPOINT"):
        PluginConfig.from_params(params)
    assert aws.urls == []


def test_key_commands_refuse_without_a_traceback(aws, kms_file, pdp_args, tmp_path, capsys):
    pytest.importorskip("cryptography")
    aws(GOV, "1")
    out = tmp_path / "new.kms"
    for argv in (
        [*pdp_args, "--signing-key", f"kms:{kms_file}"],
        ["pdp", "keygen", "--out", str(out), "--kms-key-id", "alias/k"],
        ["pdp", "mint-session", "--key", f"kms:{kms_file}", "--caller", "ci"],
        ["audit", "verify", str(tmp_path / "t"), "--key", f"kms:{kms_file}"],
    ):
        assert main(argv) == 2, argv
        assert "AWS_USE_FIPS_ENDPOINT is '1'" in capsys.readouterr().err, argv
    assert not out.exists()
    assert aws.urls == []


def test_clear_session_clears_nothing_if_it_cannot_record_it(
    aws, kms_file, tmp_path, monkeypatch, capsys
):
    from tests.test_pdp_cli_tenants import _taint

    monkeypatch.delenv("AGENTSEC_STATE_URL", raising=False)
    _taint(tmp_path, "ci")
    aws(GOV, "1")
    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", f"kms:{kms_file}")
    argv = ["pdp", "clear-session", "--state-dir", str(tmp_path), "--caller", "ci"]
    assert main([*argv, "--audit", str(tmp_path / "audit.jsonl")]) == 2
    assert "AWS_USE_FIPS_ENDPOINT is '1'" in capsys.readouterr().err
    assert main(argv) == 0  # the session was still there to clear


@pytest.mark.parametrize("userinfo", ["user:PLACEHOLDER", "user:PLACE HOLDER", "user:PL@CE@HOLDER"])
def test_an_aws_error_does_not_repeat_a_password_in_an_endpoint(aws, userinfo):
    aws(GOV, AWS_ENDPOINT_URL=f"https://{userinfo}@bad host/")
    with pytest.raises(_aws.AwsError, match="Invalid endpoint: https://bad host/") as caught:
        _aws.client("s3")
    assert "HOLDER" not in str(caught.value)


# -- a KMS failure while the PDP serves ---------------------------------------------------------
def test_a_kms_failure_on_a_request_is_a_500_explained_only_in_the_pdp_log(
    kms_file, tmp_path, monkeypatch, capsys
):
    pytest.importorskip("cryptography")
    from agentsec.pdp.engine import Engine
    from agentsec.pdp.server import PdpServer
    from agentsec.sandbox import Policy
    from tests.test_l5_pdp import AUTH, ENVOY, POLICY, TOKEN, req, rpc

    denied: list[str] = []

    class Kms:
        def decrypt(self, **_):
            if denied:
                error = {"Code": "AccessDeniedException", "Message": denied[0]}
                raise ClientError({"Error": error}, "Decrypt")
            return {"Plaintext": b"k" * 32}

    monkeypatch.setattr(_aws, "client", lambda _service: Kms())
    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", f"kms:{kms_file}")
    engine = Engine(Policy.from_dict(POLICY), tmp_path / "state", audit=tmp_path / "pdp.jsonl")
    server = PdpServer(("127.0.0.1", 0), engine, {TOKEN: "ci"}, envoy_identity_header="x-user")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    calls = [
        ("/v1/check/input", {"text": "hello"}, AUTH),
        ("/v1/check/tool-call", {"tool": "lookup", "session_id": "s"}, AUTH),
        ("/envoy/ext_authz/mcp", rpc("lookup"), ENVOY),
    ]
    try:
        assert [req(server, "POST", *call)[0] for call in calls] == [200, 200, 200]
        denied.append("role/pdp-role may not kms:Decrypt")
        os.utime(kms_file, ns=(1, 1))  # a re-wrapped key file: the next request asks KMS again
        capsys.readouterr()
        for call in calls:
            status, _, body = req(server, "POST", *call)
            answer = json.loads(body)
            fault = 403 if call[2] is ENVOY else 500
            assert (status, answer["action"], answer["reason_code"]) == (
                fault,
                "block",
                "pdp.error",
            )
            assert answer["reasons"] == ["internal error"]
            err = capsys.readouterr().err
            assert "AwsError: KMS Decrypt failed: " in err and "pdp-role" in err
    finally:
        server.shutdown()
        server.server_close()
