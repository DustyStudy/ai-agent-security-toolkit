"""Out-of-process policy decision point (PDP): HTTP API, fail-closed client, scoped credentials.

See docs/PDP.md. The server needs only the core install; scoped credentials need the
``cryptography`` package.
"""

from agentsec.pdp.client import PdpClient, allowed
from agentsec.pdp.credentials import (
    CredentialError,
    ReplayCache,
    args_digest,
    canonical_json,
    mint_credential,
    verify_credential,
)

__all__ = [
    "CredentialError",
    "PdpClient",
    "ReplayCache",
    "allowed",
    "args_digest",
    "canonical_json",
    "mint_credential",
    "verify_credential",
]
