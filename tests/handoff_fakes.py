"""Shared fakes for the handoff tests: a fake clock, a fake container engine, a fake viewer sink and a fake listener."""

import asyncio
import base64
import json

from belljar_web.handoff import FrameQueue

ORIGIN = 'https://www.example.com'
ARMING = 1.5


class FakeClock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def jpeg(size=2_000, fill=b'x'):
    """Bytes that pass the SOI check; the manager never decodes them."""
    return b'\xff\xd8\xff\xe0' + fill * max(0, size - 6) + b'\xff\xd9'


def frame(n=1, w=1050, h=793, target='page', size=2_000, b64=False, **extra):
    data = jpeg(size)
    out = {'op': 'hv_frame', 'n': n, 'target': target, 'meta': {'w': w, 'h': h, 'scale': 1, 'offset_top': 0}}
    out['jpeg_b64' if b64 else 'jpeg'] = base64.b64encode(data).decode() if b64 else data
    return {**out, **extra}


class FakeEngine:
    """The container side as the manager sees it. `queue` is what `recv_frame` yields."""

    def __init__(self):
        self.queue = FrameQueue()
        self.started = []
        self.inputs = []
        self.credits = []
        self.refreshes = 0
        self.allowed = []
        self.ended = []
        self.fail = set()          # method names that raise
        self.summary = {'frames': 3, 'sensitive_typed': False}

    def _maybe_fail(self, name):
        if name in self.fail:
            raise RuntimeError('boom ' + name)

    async def start(self, hid, reason, params):
        self._maybe_fail('start')
        self.started.append((hid, reason, dict(params)))
        return {'w': 1050, 'h': 793}

    async def send_input(self, hid, seq, event):
        self._maybe_fail('send_input')
        self.inputs.append((hid, seq, dict(event)))

    async def send_credit(self, hid, n):
        self._maybe_fail('send_credit')
        self.credits.append((hid, n))

    async def refresh(self, hid):
        self.refreshes += 1

    async def allow(self, hid, idp):
        self._maybe_fail('allow')
        self.allowed.append((hid, idp))

    async def recv_frame(self):
        return await self.queue.recv_frame()

    async def end(self, reason):
        self._maybe_fail('end')
        self.ended.append(reason)
        self.queue.close()
        return self.summary

    def push(self, message):
        self.queue.push(message)


class FakeSink:
    def __init__(self):
        self.json = []
        self.binary = []
        self.closed = []
        self.fail_send = False

    async def send_json(self, message):
        if self.fail_send:
            raise ConnectionResetError
        self.json.append(json.loads(json.dumps(message)))

    async def send_bytes(self, data):
        if self.fail_send:
            raise ConnectionResetError
        self.binary.append(data)

    async def close(self, code=1000):
        self.closed.append(code)

    def kinds(self):
        return [m['t'] for m in self.json]

    def last(self, kind):
        return next((m for m in reversed(self.json) if m['t'] == kind), None)


class FakeServer:
    """Stands in for `HandoffServer` so the manager is tested without a socket."""

    def __init__(self, manager):
        self.manager = manager
        self.stopped = False

    async def start(self):
        return 'http://127.0.0.1:1'

    async def stop(self):
        self.stopped = True


async def settle(times=5):
    for _ in range(times):
        await asyncio.sleep(0)
