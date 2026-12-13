"""TCP relay for trying the gateway container against a model server on your own machine.

Run it in the gateway container's network namespace (``--network container:<gateway>``),
from the gateway image itself, so the gateway sees a loopback upstream:

    python /relay/local_relay.py 127.0.0.1:11434=host.docker.internal:11434 0.0.0.0:9091=127.0.0.1:9090

Each argument is ``listen_host:port=target_host:port``. Local trials only: it carries plain
HTTP off the container, and ``0.0.0.0:9091=127.0.0.1:9090`` puts the unauthenticated admin
listener, which the gateway keeps on loopback, within reach of every other container on the
gateway's network (it must listen there for the published port to reach it). Keep that network
to the gateway alone, or leave that argument out. In production use an HTTPS upstream (see
docs/GATEWAY.md, "Upstream TLS").
"""

from __future__ import annotations

import asyncio
import sys


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    finally:
        writer.close()


def _handler(host: str, port: int):  # noqa: ANN202 - asyncio callback
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            up_reader, up_writer = await asyncio.open_connection(host, port)
        except OSError:
            writer.close()
            return
        await asyncio.gather(
            _pipe(reader, up_writer), _pipe(up_reader, writer), return_exceptions=True
        )

    return handle


def parse(spec: str) -> tuple[str, int, str, int]:
    src, dst = spec.split("=")
    listen_host, listen_port = src.rsplit(":", 1)
    target_host, target_port = dst.rsplit(":", 1)
    return listen_host, int(listen_port), target_host, int(target_port)


async def serve(specs: list[str]) -> list[asyncio.Server]:
    servers = []
    for spec in specs:
        listen_host, listen_port, target_host, target_port = parse(spec)
        servers.append(
            await asyncio.start_server(_handler(target_host, target_port), listen_host, listen_port)
        )
    return servers


async def _main(specs: list[str]) -> None:
    await serve(specs)
    await asyncio.Event().wait()


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    asyncio.run(_main(sys.argv[1:]))
