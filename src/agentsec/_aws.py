"""The boto3 clients agentsec makes itself: S3 (checkpoint anchors) and KMS (wrapped keys).

Region, credentials and endpoint are boto3's own settings. boto3 can ignore
``AWS_USE_FIPS_ENDPOINT`` without an error (a value other than ``true``, an endpoint override,
a region with no FIPS endpoint), so when it is set the client is checked and refused at start
unless its endpoint is a FIPS one (docs/KEYS.md, "FIPS endpoints").
"""

from __future__ import annotations

import logging
import os
import re
from typing import Any
from urllib.parse import urlsplit

_LOG = logging.getLogger("agentsec.aws")

ENV_FIPS = "AWS_USE_FIPS_ENDPOINT"  # boto3's variable; agentsec adds none of its own


class AwsError(ValueError, RuntimeError):
    """An AWS client that cannot be used, or a KMS call that failed. A ValueError, so every
    start-up path reports it as it does a bad setting; a RuntimeError as the missing-boto3
    error of ``keys.kms`` always was. The text can name accounts, roles and keys: for the
    operator, never for a caller of a server."""

    def __init__(self, message: str) -> None:
        # boto3 repeats an endpoint override whole: drop its user:password@.
        super().__init__(re.sub(r"(?s)://.*@", "://", message))


def client(service: str, **config: Any) -> Any:
    """A boto3 client for ``service`` (``s3`` or ``kms``), with ``config`` as its botocore
    ``Config``; AwsError if it cannot be made, or if ``AWS_USE_FIPS_ENDPOINT`` is set and it
    would not call a FIPS endpoint."""
    try:
        import boto3
    except ImportError as exc:
        raise AwsError(
            f"AWS {service} needs boto3: pip install "
            f'"ai-agent-security-toolkit[{"aws-kms" if service == "kms" else "audit"}]"'
        ) from exc
    switch = os.environ.get(ENV_FIPS, "")
    required = switch.lower() not in ("", "false")
    try:
        options = {}
        if config:
            from botocore.config import Config

            options["config"] = Config(**config)
        # boto3 sends S3 calls to us-east-1 when no region is set, so ask before it picks one.
        region = (boto3.DEFAULT_SESSION or boto3.Session()).region_name if required else None
        made = None if required and not region else boto3.client(service, **options)
    except Exception as exc:
        raise AwsError(f"cannot make the AWS {service} client: {exc}") from exc
    if made is None:
        raise AwsError(
            f"{ENV_FIPS} is set but no AWS region is: set AWS_DEFAULT_REGION or the profile's "
            "region (boto3 does not read AWS_REGION)"
        )
    if required:
        problem = _not_fips(service, made)
        if problem:
            raise AwsError(f"{ENV_FIPS} is {switch[:40]!r}, but {problem}")
    elif not switch and str(made.meta.region_name).startswith("us-gov-"):
        problem = _not_fips(service, made)
        if problem:
            _LOG.warning(
                "AWS %s in %s: %s; set %s=true to require a FIPS endpoint (false: no warning)",
                service,
                made.meta.region_name,
                problem,
                ENV_FIPS,
            )
    return made


def _not_fips(service: str, made: Any) -> str | None:
    """Why ``made`` does not call a FIPS endpoint, or None if it does."""
    meta = made.meta
    if meta.config.use_fips_endpoint is not True:
        return "boto3 has FIPS endpoints off (it reads only the value true as on)"
    from botocore.session import get_session

    region = meta.region_name
    data = get_session().get_component("data_loader").load_data("endpoints")
    part = next(p for p in data["partitions"] if p["partition"] == meta.partition)
    known = part["services"].get(service, {}).get("endpoints", {}).get(region, {})
    # boto3 builds an s3-fips.<region> name for any region, also where AWS has no such host.
    if not any("fips" in v["tags"] for v in known.get("variants", ())):
        return f"boto3 lists no {service} FIPS endpoint in {region}"
    suffixes = {part["dnsSuffix"]}
    suffixes |= {v["dnsSuffix"] for v in part["defaults"]["variants"] if "dnsSuffix" in v}
    # For us-east-1 the S3 client shows s3-fips.aws-global but calls s3-fips.us-east-1.
    names = [region, "aws-global"] if (service, region) == ("s3", "us-east-1") else [region]
    # Also dual-stack, and an interface endpoint: [bucket.]vpce-ID.s3-fips.REGION.vpce.SUFFIX
    fips_host = (
        rf"(?:[a-z0-9-]+\.)*{service}-fips\.(?:dualstack\.)?(?:{'|'.join(map(re.escape, names))})"
        rf"\.(?:vpce\.)?(?:{'|'.join(map(re.escape, sorted(suffixes)))})"
    )
    url = urlsplit(meta.endpoint_url)
    if url.scheme != "https" or not re.fullmatch(fips_host, url.hostname or ""):
        return (
            f"the {service} endpoint is {url.scheme}://{url.hostname}, not a FIPS endpoint in "
            f"{region} (check AWS_ENDPOINT_URL and endpoint_url in the AWS config file)"
        )
    return None
