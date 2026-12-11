"""Regressions for the Dec 10 Codex review: gateway group (SCIM race, holdback, outbound)."""

from __future__ import annotations

import asyncio
import json
import threading
import time

import pytest

from agentsec.gateway.holdback import unclosed
from agentsec.gateway.outbound import screen, upstream_policy
from agentsec.middleware.dlp import DlpPolicy
from tests.test_gateway_outbound import SECRET
from tests.test_gateway_scim import (  # noqa: F401 - _secret is an autouse fixture
    PATCH,
    SCIM_BEARER,
    _secret,
    create,
    scim,
    scim_gateway,
)

# 1. A SCIM write and its token-store effect are atomic against other SCIM writes.


async def _scim_async(app, method, path, body):
    scope = {
        "type": "http",
        "method": method,
        "path": "/scim/v2" + path,
        "query_string": b"",
        "headers": [(b"authorization", f"Bearer {SCIM_BEARER}".encode())],
        "client": ("127.0.0.1", 5555),
    }
    raw = json.dumps(body).encode()
    sent = []

    async def receive():
        return {"type": "http.request", "body": raw, "more_body": False}

    async def send(message):
        sent.append(message)

    await app(scope, receive, send)
    return sent[0]["status"]


def test_scim_rename_racing_a_reactivation_keeps_the_old_name_disabled(tmp_path):
    app, _ = scim_gateway(tmp_path)
    rid = create(app, "alice")[1]["id"]
    off = {"schemas": [PATCH], "Operations": [{"op": "replace", "value": {"active": False}}]}
    assert scim(app, "PATCH", f"/Users/{rid}", off)[0] == 200
    assert app._tokens.is_user_disabled("alice")

    entered, release = threading.Event(), threading.Event()
    real_enable = app._tokens.enable_user

    def slow_enable(*args, **kwargs):
        entered.set()
        release.wait(5)
        return real_enable(*args, **kwargs)

    app._tokens.enable_user = slow_enable
    on = {"schemas": [PATCH], "Operations": [{"op": "replace", "value": {"active": True}}]}
    rename = {"schemas": [PATCH], "Operations": [{"op": "replace", "value": {"userName": "bob"}}]}

    async def race():
        reactivate = asyncio.ensure_future(_scim_async(app, "PATCH", f"/Users/{rid}", on))
        await _until(entered)  # the reactivation committed, its enable is pending
        renaming = asyncio.ensure_future(_scim_async(app, "PATCH", f"/Users/{rid}", rename))
        await asyncio.wait({renaming}, timeout=0.5)  # unserialized, the rename finishes here
        release.set()
        return await asyncio.wait_for(asyncio.gather(reactivate, renaming), 5)

    try:
        assert asyncio.run(race()) == [200, 200]
    finally:
        release.set()  # never leave the worker thread parked
    # The rename was the last write, so the old name ends up disabled.
    assert app._tokens.is_user_disabled("alice")


async def _until(event, timeout=5.0):
    """Wait for a thread-side event; fail instead of hanging if it never comes."""
    deadline = time.monotonic() + timeout
    while not event.is_set():
        assert time.monotonic() < deadline, "timed out waiting for the token-store call"
        await asyncio.sleep(0.01)


def test_a_cancelled_scim_write_holds_the_lock_until_its_effect_finishes(tmp_path):
    app, _ = scim_gateway(tmp_path)
    rid = create(app, "alice")[1]["id"]
    off = {"schemas": [PATCH], "Operations": [{"op": "replace", "value": {"active": False}}]}
    assert scim(app, "PATCH", f"/Users/{rid}", off)[0] == 200

    entered, release = threading.Event(), threading.Event()
    real_enable = app._tokens.enable_user

    def slow_enable(*args, **kwargs):
        entered.set()
        release.wait(5)
        return real_enable(*args, **kwargs)

    app._tokens.enable_user = slow_enable
    on = {"schemas": [PATCH], "Operations": [{"op": "replace", "value": {"active": True}}]}
    rename = {"schemas": [PATCH], "Operations": [{"op": "replace", "value": {"userName": "bob"}}]}

    async def race():
        reactivate = asyncio.ensure_future(_scim_async(app, "PATCH", f"/Users/{rid}", on))
        await _until(entered)
        reactivate.cancel()  # the client went away; the enable is still running in the pool
        renaming = asyncio.ensure_future(_scim_async(app, "PATCH", f"/Users/{rid}", rename))
        done, _ = await asyncio.wait({renaming}, timeout=0.5)
        release.set()
        status = await asyncio.wait_for(renaming, 5)
        return bool(done), status

    try:
        finished_early, status = asyncio.run(race())
    finally:
        release.set()
    assert status == 200
    assert not finished_early  # the rename waited for the cancelled write's enable
    assert app._tokens.is_user_disabled("alice")


# 2. unclosed() looks up the ")" once per "](", not once per "[" before it.


def test_unclosed_many_openers_on_one_long_link_is_linear():
    text = "[" * 150_000 + "](" + "a" * 150_000 + ")"
    start = time.process_time()
    assert unclosed(text, False) == 0  # the "](" closes the last "[" only: the rest are open
    assert time.process_time() - start < 0.5


@pytest.mark.parametrize(
    "text",
    ["[] " * 200_000, "[]x " * 200_000],
    ids=["empty-brackets", "brackets-then-text"],
)
def test_unclosed_many_closers_without_a_paren_is_linear(text):
    start = time.process_time()
    unclosed(text, False)
    assert time.process_time() - start < 0.5


# 3. on_secret beats a group's per-kind upstream override, as on_pii already does.


def test_on_secret_overrides_a_kind_level_upstream_mode():
    group = DlpPolicy.from_dict(
        {"categories": {"nhi": {"kinds": {"aws_access_key_id": {"upstream": "monitor"}}}}}
    )
    assert group.mode("aws_access_key_id", "upstream") == "monitor"
    policy = upstream_policy(group, "block", "off")
    assert policy.mode("aws_access_key_id", "upstream") == "block"
    hits = []
    screen({"content": f"key {SECRET}"}, "request", policy, hits)
    assert hits and {h.action for h in hits} == {"block"}
    # "off" keeps the group's own override.
    assert upstream_policy(group, "off", "off").mode("aws_access_key_id", "upstream") == "monitor"
