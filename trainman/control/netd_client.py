"""The control daemon's narrow interface to the privileged watcher (netd).

JSON lines over a unix socket. Requests carry an ``id`` and get one answer each. A second
connection subscribes to the watcher's event stream.
"""
from __future__ import annotations

import asyncio
import itertools
import json
from pathlib import Path
from typing import Protocol


class NetdError(RuntimeError):
    pass


class Netd(Protocol):
    async def call(self, op: str, **kw) -> dict: ...


class NetdClient:
    def __init__(self, socket_path: Path):
        self.path = str(socket_path)
        self._reader = self._writer = None
        self._ids = itertools.count(1)
        self._lock = asyncio.Lock()

    async def _connect(self):
        if self._writer is None or self._writer.is_closing():
            self._reader, self._writer = await asyncio.open_unix_connection(self.path, limit=1 << 22)

    async def call(self, op: str, **kw) -> dict:
        async with self._lock:
            try:
                await self._connect()
                rid = next(self._ids)
                self._writer.write(json.dumps({"id": rid, "op": op, **kw}).encode() + b"\n")
                await self._writer.drain()
                line = await asyncio.wait_for(self._reader.readline(), timeout=15)
            except (OSError, asyncio.TimeoutError) as exc:
                self._writer = None
                raise NetdError(f"watcher unreachable: {exc}") from exc
            if not line:
                self._writer = None
                raise NetdError("watcher closed the connection")
            reply = json.loads(line)
            if not reply.get("ok"):
                raise NetdError(reply.get("error", "watcher refused the request"))
            return reply

    async def events(self):
        """Yield the watcher's events; reconnect when the connection drops."""
        while True:
            try:
                reader, writer = await asyncio.open_unix_connection(self.path, limit=1 << 22)
                writer.write(b'{"op": "subscribe"}\n')
                await writer.drain()
                while line := await reader.readline():
                    yield json.loads(line)
            except OSError:
                pass
            yield {"ev": "disconnected"}
            await asyncio.sleep(1)
