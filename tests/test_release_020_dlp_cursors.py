"""0.20.0 release review: DLP tool-argument scan must not block paging cursors or numbers
under token/secret keys (the CHANGELOG says neither is a secret)."""

import pytest

from agentsec.middleware.dlp import DlpPolicy


@pytest.mark.parametrize(
    "key",
    [
        "NextToken",
        "ContinuationToken",
        "pageToken",
        "nextPageToken",
        "next_token",
        "PaginationToken",
        "StartingToken",
    ],
)
def test_paging_cursor_is_not_a_secret(key):
    assert DlpPolicy().scan_args({key: "eyJidWNr" + "ZXQiOiJ4In0="}, "s3").action is None


@pytest.mark.parametrize("args", [{"token": 1024}, {"apiToken": 3600}, {"secret": 2.5}])
def test_number_under_token_or_secret_key_is_not_a_secret(args):
    assert DlpPolicy().scan_args(args, "t").action is None


@pytest.mark.parametrize(
    "args",
    [
        {"password": "hunter2xyz"},
        {"sessionToken": "abcd" + "1234efgh"},
        {"password": 12345678},
        {"headers": {"Authorization": "Basic dXNlcjpwYXNz"}},
        {"accessToken": "abcd" + "1234efgh"},
        {"nextSecret": "abcd" + "1234efgh"},
    ],
)
def test_credentials_still_block(args):
    assert DlpPolicy().scan_args(args, "t").action is not None
