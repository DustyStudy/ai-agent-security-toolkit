"""scripts/local_relay.py: the relay used to try the gateway container with a local model."""

from __future__ import annotations

import asyncio
import importlib.util
from pathlib import Path

import pytest

# Live loopback sockets: Windows retries a dropped SYN after 3 s, so loaded runners need room.
LIVE_S = 30.0

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("local_relay", ROOT / "scripts" / "local_relay.py")
assert _spec and _spec.loader
local_relay = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(local_relay)


def test_parse_reads_listen_and_target():
    assert local_relay.parse("127.0.0.1:11434=host.docker.internal:11434") == (
        "127.0.0.1",
        11434,
        "host.docker.internal",
        11434,
    )


@pytest.mark.parametrize("bad", ["127.0.0.1:1", "a:1=b", "a:x=b:2"])
def test_parse_rejects_malformed_specs(bad):
    with pytest.raises(ValueError):
        local_relay.parse(bad)


def test_relay_carries_bytes_both_ways_and_survives_a_dead_target():
    async def scenario():
        async def echo(reader, writer):
            writer.write(b"echo:" + await reader.read(100))
            await writer.drain()
            writer.close()

        target = await asyncio.start_server(echo, "127.0.0.1", 0)
        port = target.sockets[0].getsockname()[1]
        dead = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
        dead_port = dead.sockets[0].getsockname()[1]
        dead.close()
        await dead.wait_closed()
        relays = await local_relay.serve(
            [f"127.0.0.1:0=127.0.0.1:{port}", f"127.0.0.1:0=127.0.0.1:{dead_port}"]
        )
        live_port, dead_relay_port = (s.sockets[0].getsockname()[1] for s in relays)

        reader, writer = await asyncio.open_connection("127.0.0.1", live_port)
        writer.write(b"hello")
        await writer.drain()
        reply = await asyncio.wait_for(reader.read(100), LIVE_S)
        writer.close()

        reader, writer = await asyncio.open_connection("127.0.0.1", dead_relay_port)
        # The relay closes, it does not hang. Windows takes about 2 s to refuse a loopback
        # connect (SYN retries), so 5 s left little room on a loaded machine.
        closed = await asyncio.wait_for(reader.read(100), 20)
        writer.close()

        for s in [*relays, target]:
            s.close()
        return reply, closed

    reply, closed = asyncio.run(scenario())
    assert reply == b"echo:hello"
    assert closed == b""
