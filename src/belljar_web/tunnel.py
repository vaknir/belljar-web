"""Multiplexed public-only TCP tunnels over a JSON-lines pipe (shared by fetch and sessions).

One `Valve` serves one container. It owns the host side of the `open`/`data`/`close`
tunnel ops: per-connection public-IP validation is delegated to the injected `connect`
coroutine (online.open_public_connection), and this class adds the accounting around it
(wire bytes, total connections, concurrent connections, optional host filter).

It never interprets any other op. `online.run_transport` (one-shot fetch, 64 connections,
24 MB) and `session.SessionTransport` (budgets from session_limits) differ only in the
limits they pass in and in what they do with the non-tunnel ops.
"""

import asyncio
import base64
import contextlib

from .network import Blocked


class BudgetExhausted(Blocked):
    """A hard per-run budget is spent. `kind` is one of wire_bytes / connections."""

    def __init__(self, kind, message):
        super().__init__(message)
        self.kind = kind


class Valve:
    """The host relay for the container's tunnels, the only way out of the jar: every tunnel is dialled by the host's
    `connect` (public addresses, port 443 only) and counted against the run's budgets."""

    TUNNEL_OPS = frozenset({'open', 'data', 'close'})

    def __init__(self, send, connect, *, wire_limit, connection_limit,
                 concurrent_limit=None, host_filter=None, on_exhausted=None):
        self._send = send
        self._connect = connect
        self._wire_limit = wire_limit
        self._connection_limit = connection_limit
        self._concurrent_limit = concurrent_limit
        self._host_filter = host_filter
        self._on_exhausted = on_exhausted
        self.writers, self.tasks, self.seen = {}, set(), set()
        self._outboxes: dict = {}    # tunnel id -> asyncio.Queue of outbound bytes
        self._writer_tasks: dict = {}
        self._ident_of: dict = {}  # task -> tunnel id, so a tunnel still connecting can be ended too
        self.wire_bytes = 0
        self.blocked_connections = 0
        self.exhausted = None  # sticky: first budget kind that ran out
        self.peak = 0  # most tunnels open at once

    def _exhaust(self, kind, message):
        if self.exhausted is None:
            self.exhausted = kind
            if self._on_exhausted:
                self._on_exhausted(kind)
        return BudgetExhausted(kind, message)

    def charge(self, count):
        self.wire_bytes += count
        if self.wire_bytes > self._wire_limit:
            raise self._exhaust('wire_bytes', "Online network byte budget exhausted")

    async def _pump_outbound(self, ident, writer, queue):
        try:
            while True:
                payload = await queue.get()
                if payload is None:
                    break
                writer.write(payload)
                await writer.drain()
        except (OSError, asyncio.CancelledError):
            with contextlib.suppress(OSError):
                writer.close()

    async def _tunnel(self, message):
        ident = message['id']
        writer = None
        writer_task = None
        try:
            host = message['host']
            if not isinstance(host, str):
                raise Blocked('Invalid tunnel hostname')
            if self._host_filter:
                self._host_filter(host)
            reader, writer = await self._connect(host, message['port'])
            queue = asyncio.Queue(maxsize=64)
            self.writers[ident] = writer
            self._outboxes[ident] = queue
            writer_task = asyncio.create_task(self._pump_outbound(ident, writer, queue))
            self._writer_tasks[ident] = writer_task
            await self._send({'op': 'opened', 'id': ident})
            while chunk := await reader.read(32768):
                self.charge(len(chunk))
                await self._send({'op': 'data', 'id': ident, 'data': base64.b64encode(chunk).decode()})
        except (OSError, TimeoutError, Blocked, ValueError):
            self.blocked_connections += 1
        finally:
            self.writers.pop(ident, None)
            queue = self._outboxes.pop(ident, None)
            self._writer_tasks.pop(ident, None)
            if queue is not None:
                with contextlib.suppress(asyncio.QueueFull):
                    queue.put_nowait(None)
            if writer_task is not None and not writer_task.done():
                writer_task.cancel()
                with contextlib.suppress(asyncio.CancelledError, OSError):
                    await writer_task
            if writer:
                with contextlib.suppress(OSError):
                    writer.close()
                    await writer.wait_closed()
            with contextlib.suppress(OSError):
                await self._send({'op': 'closed', 'id': ident})

    def _reap(self, task):
        self.tasks.discard(task)
        self._ident_of.pop(task, None)
        if not task.cancelled():
            task.exception()  # mark retrieved; _tunnel's own handler already counted the failure

    async def handle(self, message):
        """Process one tunnel op. Returns False when `op` is not a tunnel op."""
        op, ident = message.get('op'), message.get('id')
        if op not in self.TUNNEL_OPS:
            return False
        if op == 'open':
            if not isinstance(ident, int) or ident in self.seen or len(self.seen) >= self._connection_limit:
                raise self._exhaust('connections', "Online connection budget exhausted")
            self.seen.add(ident)
            if self._concurrent_limit is not None and len(self.tasks) >= self._concurrent_limit:
                # Refuse this one connection; the browser retries or fails that resource.
                self.blocked_connections += 1
                await self._send({'op': 'closed', 'id': ident})
                return True
            task = asyncio.create_task(self._tunnel(message))
            self.tasks.add(task)
            self._ident_of[task] = ident
            self.peak = max(self.peak, len(self.tasks))
            task.add_done_callback(self._reap)
        elif op == 'data':
            payload = base64.b64decode(message['data'], validate=True)
            self.charge(len(payload))
            queue = self._outboxes.get(ident)
            if queue is not None:
                try:
                    queue.put_nowait(payload)
                except asyncio.QueueFull:
                    writer = self.writers.get(ident)
                    if writer is not None:
                        with contextlib.suppress(OSError):
                            writer.close()
        elif ident in self.writers:  # close
            with contextlib.suppress(OSError):
                self.writers[ident].close()
        return True

    def mark(self) -> frozenset:
        """The tunnels opened so far: pass it to ``close_since`` to end every tunnel opened after this point."""
        return frozenset(self.seen)

    def close_since(self, mark: frozenset) -> int:
        """Close every tunnel still open that was opened after ``mark`` (a payment handoff's window: nothing the page opened
        then, a stream or a worker's connection, outlives it). Returns how many were closed."""
        closed = 0
        for ident, writer in list(self.writers.items()):
            if ident not in mark:
                writer.close()
                closed += 1
        for task, ident in list(self._ident_of.items()):
            if ident not in mark and ident not in self.writers and not task.done():
                task.cancel()   # still connecting: it never gets to open
                closed += 1
        return closed

    async def aclose(self):
        tasks = list(self.tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
