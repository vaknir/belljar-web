"""Session transport + manager, with a fake container (no Docker): spec AC 3-6, 32, 34.

The fake speaks the container side of the protocol through the same asyncio streams the real
`docker run -i` process exposes, so framing, caps and EOF handling are exercised for real.
"""

import asyncio
import json
import os
import random
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path

import pytest

from belljar_web import config, online, session, session_limits
from belljar_web.network import Blocked
from belljar_web.session import (
    DockerCLI,
    FrameTooLarge,
    NeedsDecision,
    SessionBudgetExhausted,
    SessionBusy,
    SessionExpired,
    SessionHooks,
    SessionManager,
    SessionNotFound,
    SessionOpenFailed,
    SessionTransport,
    SessionUnavailable,
    pid_alive,
    plan_sweep,
)
from belljar_web.session_limits import ShelfLife

URL = 'https://example.com/'


def result_frame(op='act_result', seq=None, **overrides):
    frame = {'op': op, 'outcome': 'done', 'navigated': False, 'challenge': False, 'url': URL,
             'snapshot': {'title': 'Example', 'url': URL, 'nodes': [], 'truncated': False,
                          'omitted': 0, 'html': '<p>hello</p>'},
             'network': {'requests': 3, 'blocked_requests': 0}}
    if seq is not None:
        frame['seq'] = seq
    return {**frame, **overrides}


class FakeStdin:
    def __init__(self, proc):
        self.proc, self.closed = proc, False

    def write(self, data):
        assert data.endswith(b'\n') and b'\n' not in data[:-1], 'one JSON object per line'
        self.proc.raw.append(len(data))
        message = json.loads(data)
        self.proc.frames.append(message)
        self.proc.on_frame(message)

    async def drain(self):
        pass

    def close(self):
        self.closed = True
        self.proc.on_eof()


class FakeProc:
    """Scripted container. Override `reply` per test to misbehave."""

    def __init__(self, *, respond=True, exit_on_eof=True, reply=None):
        self.stdout = asyncio.StreamReader(limit=session_limits.STREAM_READER_LIMIT)
        self.stdin = FakeStdin(self)
        self.returncode = None
        self.frames, self.raw = [], []
        self.respond, self.exit_on_eof, self._reply = respond, exit_on_eof, reply
        self.killed = False

    def push(self, message):
        self.stdout.feed_data(json.dumps(message).encode() + b'\n')

    def on_frame(self, message):
        if message['op'] == 'session_close' and self.respond:
            self.push({'op': 'session_closed', 'network': {'requests': 3}})
            return
        if self._reply is not None:
            self._reply(self, message)
            return
        if not self.respond:
            return
        op = message['op']
        if op == 'session_start':
            self.push({'op': 'ready', 'v': 6, 'capabilities': ['payment_handoff', 'navigate']})
            self.push(result_frame('session_opened'))
        elif op in {'act', 'snapshot'}:
            self.push(result_frame(seq=message['seq']))
        elif op == 'session_close':
            self.push({'op': 'session_closed', 'network': {'requests': 3}})

    def on_eof(self):
        if self.exit_on_eof and self.returncode is None:
            self.returncode = 0
            self.stdout.feed_eof()

    def kill(self):
        self.killed = True
        if self.returncode is None:
            self.returncode = -9
            self.stdout.feed_eof()

    async def wait(self):
        while self.returncode is None:
            await asyncio.sleep(0.01)
        return self.returncode


class FakeDocker:
    def __init__(self, rows=(), memory_mb=16_000):
        self.rows, self.removed = list(rows), []
        self.memory_mb, self.probes = memory_mb, []

    async def available_memory_mb(self, image):
        self.probes.append(image)
        return self.memory_mb

    async def session_containers(self):
        return list(self.rows)

    async def remove(self, ident):
        self.removed.append(ident)
        return True


def small_limits(**overrides):
    return replace(ShelfLife(), **overrides)


async def open_transport(proc=None, **kwargs):
    proc = proc or FakeProc()
    transport = SessionTransport(proc, limits=kwargs.pop('limits', small_limits()), **kwargs)
    opened = await transport.start(URL)
    return transport, proc, opened


@pytest.fixture
def image(monkeypatch):
    monkeypatch.setattr(online, 'pinned_image', lambda: 'sha256:' + '0' * 64)


def make_manager(tmp_path, *, proc_factory=FakeProc, docker=None, **kwargs):
    commands, procs = [], []

    async def spawn(command):
        commands.append(command)
        procs.append(proc_factory())
        return procs[-1]

    kwargs.setdefault('hooks', SessionHooks())  # these tests use raw container snapshots
    manager = SessionManager(spawn=spawn, docker=docker or FakeDocker(),
                             lock_path=tmp_path / 'session.lock', **kwargs)
    return manager, commands, procs


# ---------------------------------------------------------------------------------- limits

def test_default_limits_match_spec_table():
    limits = ShelfLife()
    assert (limits.wall_s, limits.idle_s, limits.requests, limits.wire_bytes) == (600, 300, 2000, 120_000_000)
    assert (limits.connections, limits.concurrent_tunnels) == (400, 96)
    assert (limits.actions, limits.typed_chars, limits.secrets, limits.memory_mb, limits.slots) == (120, 2000, 6, 2048, 2)
    assert (session_limits.CALL_CAP_S, session_limits.ACTION_CAP_S) == (75, 25)
    assert config.session_limits() == limits, 'with no slot setting the server runs exactly these'


def test_container_limits_frame_shape():
    assert session_limits.container_limits(ShelfLife()) == {
        'requests': 2000, 'connections': 400, 'concurrent_tunnels': 96, 'wall_ms': 600_000}


def test_fetch_docker_flags_are_pinned_and_sessions_only_add_labels():
    """docker_command is shared by fetch and sessions: the flags may not drift apart."""
    base = online.docker_command('n', 'img')
    assert base == ['docker', 'run', '--rm', '-i', '--name', 'n', '--network=none', '--read-only',
                    '--cap-drop=ALL', '--security-opt=no-new-privileges:true',
                    '--security-opt=seccomp=' + str(online.ROOT / 'sandbox/seccomp.json'),
                    '--user=pwuser', '--memory=1024m', '--memory-swap=1024m', '--cpus=2', '--pids-limit=256',
                    '--log-driver=none', '--shm-size=128m', '--tmpfs=/tmp:rw,nosuid,nodev,size=192m', 'img']
    labelled = online.docker_command('n', 'img', labels=['a=1'], memory_mb=1536)
    assert labelled[-1] == 'img'
    assert sorted(a for a in labelled if a not in base) == sorted(
        ['--label', 'a=1', '--memory=1536m', '--memory-swap=1536m'])


# ------------------------------------------------------------------------------- transport

async def test_open_returns_placeholder_snapshot_and_sends_session_start():
    transport, proc, opened = await open_transport()
    start = proc.frames[0]
    assert start['op'] == 'session_start' and start['url'] == URL and start['v'] == session_limits.PROTOCOL_VERSION
    assert start['limits'] == session_limits.container_limits(transport.limits)
    assert start['deny_hosts'] == {'payment': [], 'sso': [], 'consent': []}
    assert opened['snapshot']['html'] == '<p>hello</p>' and opened['snapshot']['title'] == 'Example'
    assert transport.state == 'open' and transport.startup_ms is not None
    await transport.close()


async def test_act_is_seq_correlated_and_strictly_increasing():
    transport, proc, _ = await open_transport()
    first = await transport.act({'type': 'scroll', 'direction': 'down'})
    second = await transport.act({'type': 'back'})
    shot = await transport.snapshot()
    assert (first['seq'], second['seq'], shot['seq']) == (1, 2, 3)
    assert [f['seq'] for f in proc.frames if f['op'] in {'act', 'snapshot'}] == [1, 2, 3]
    await transport.close()


@pytest.mark.parametrize('make', [
    lambda msg: result_frame(seq=msg['seq'] + 1),                    # wrong seq
    lambda msg: {**result_frame(seq=msg['seq']), 'outcome': 'maybe'},  # enum violation
    lambda msg: {k: v for k, v in result_frame(seq=msg['seq']).items() if k != 'snapshot'},
    lambda msg: result_frame(seq=msg['seq'], snapshot='<html>'),
    lambda msg: result_frame(seq=msg['seq'], error_kind='boom <script>'),
    lambda msg: {'op': 'teleport'},                                  # unknown op
    lambda msg: result_frame('session_opened'),                      # unsolicited opened
])
async def test_protocol_violations_terminate_the_session(make):
    def reply(proc, message):
        if message['op'] == 'session_start':
            proc.push({'op': 'ready', 'v': 6, 'capabilities': ['payment_handoff', 'navigate']})
            proc.push(result_frame('session_opened'))
        elif message['op'] == 'act':
            proc.push(make(message))

    transport, proc, _ = await open_transport(FakeProc(reply=reply))
    with pytest.raises(SessionUnavailable):
        await transport.act({'type': 'back'})
    assert transport.state == 'ended' and proc.killed
    with pytest.raises(SessionUnavailable):  # and it stays dead
        await transport.act({'type': 'back'})


async def test_duplicate_ready_and_container_error_terminate():
    ready = {'op': 'ready', 'v': 6, 'capabilities': ['payment_handoff', 'navigate']}
    for frames in ([ready, ready], [{'op': 'error'}]):
        proc = FakeProc(reply=lambda p, m, frames=frames: [p.push(f) for f in frames])
        transport = SessionTransport(proc, limits=small_limits())
        with pytest.raises(SessionUnavailable):
            await transport.start(URL)
        assert transport.end_reason in {'duplicate_ready', 'container_error', 'protocol_mismatch'}


@pytest.mark.parametrize('ready', [
    {'op': 'ready'},                                                           # a v4 image
    {'op': 'ready', 'v': 4, 'capabilities': ['payment_handoff', 'navigate']},
    {'op': 'ready', 'v': 5, 'capabilities': ['payment_handoff', 'navigate']},  # a v5 image: without the 2026-12-05 audit fixes
    {'op': 'ready', 'v': 7, 'capabilities': ['payment_handoff', 'navigate']},
    {'op': 'ready', 'v': '6', 'capabilities': ['payment_handoff', 'navigate']},
    {'op': 'ready', 'v': 6},                                                   # granted nothing
    {'op': 'ready', 'v': 6, 'capabilities': []},
    {'op': 'ready', 'v': 6, 'capabilities': ['payment_handoff', 'evaluate']},  # more than was asked for
    {'op': 'ready', 'v': 6, 'capabilities': ['payment_handoff']},              # an image older than `navigate`
    {'op': 'ready', 'v': 6, 'capabilities': ['navigate', 'payment_handoff']},  # not the exact echo
])
async def test_protocol_v5_a_container_that_does_not_echo_the_version_and_capabilities_is_refused(ready):
    proc = FakeProc(reply=lambda p, m: p.push(ready))
    transport = SessionTransport(proc, limits=small_limits())
    with pytest.raises(SessionUnavailable):
        await transport.start(URL)
    assert transport.end_reason == 'protocol_mismatch' and transport.capabilities == frozenset()


def test_the_container_protocol_constants_are_pinned_to_session_limits():
    import json
    import subprocess

    script = ("const s=require(process.argv[1]+'/sandbox/session.cjs');"
              "console.log(JSON.stringify({v:s.PROTOCOL_VERSION,c:s.CAPABILITIES}))")
    root = Path(__file__).resolve().parents[1]
    out = json.loads(subprocess.run(['node', '-e', script, str(root)], capture_output=True, text=True, check=True).stdout)
    assert out == {'v': session_limits.PROTOCOL_VERSION, 'c': list(session_limits.CAPABILITIES)} == {'v': 6, 'c': ['payment_handoff', 'navigate']}


async def test_concurrent_act_is_session_busy_never_queued():
    def reply(proc, message):
        if message['op'] == 'session_start':
            proc.push({'op': 'ready', 'v': 6, 'capabilities': ['payment_handoff', 'navigate']})
            proc.push(result_frame('session_opened'))
        elif message['op'] == 'act':
            proc.pending = message['seq']

    proc = FakeProc(reply=reply)
    transport, _, _ = await open_transport(proc)
    first = asyncio.create_task(transport.act({'type': 'back'}))
    await asyncio.sleep(0.05)
    with pytest.raises(SessionBusy):
        await transport.act({'type': 'back'})
    with pytest.raises(SessionBusy):
        await transport.snapshot()
    proc.push(result_frame(seq=proc.pending))
    assert (await first)['seq'] == 1
    assert sum(1 for f in proc.frames if f['op'] == 'act') == 1
    await transport.close()


async def test_silent_container_times_out_and_is_killed(monkeypatch):
    monkeypatch.setattr(session, 'ACTION_CAP_S', 0.05)
    monkeypatch.setattr(session, 'HOST_FRAME_GRACE_S', 0.05)

    def reply(proc, message):
        if message['op'] == 'session_start':
            proc.push({'op': 'ready', 'v': 6, 'capabilities': ['payment_handoff', 'navigate']})
            proc.push(result_frame('session_opened'))

    transport, proc, _ = await open_transport(FakeProc(reply=reply))
    with pytest.raises(SessionUnavailable) as caught:
        await transport.act({'type': 'back'})
    assert caught.value.reason == 'frame_timeout' and proc.killed


async def test_open_timeout_kills_container(monkeypatch):
    monkeypatch.setattr(session, 'OPEN_CAP_S', 0.05)
    proc = FakeProc(respond=False)
    transport = SessionTransport(proc, limits=small_limits())
    with pytest.raises(SessionUnavailable):
        await transport.start(URL)
    assert proc.killed


# ----------------------------------------------------------------------------- frame caps

async def test_oversized_host_frame_is_refused_before_it_reaches_the_container():
    transport, proc, _ = await open_transport()
    sent = len(proc.frames)
    with pytest.raises(FrameTooLarge):
        await transport.act({'type': 'type', 'ref': 'e1', 'text': 'x' * 100_001})
    assert len(proc.frames) == sent and transport.state == 'open'
    await transport.close()


def test_max_size_host_frames_stay_under_the_container_line_cap():
    """AC 34 property: every host->container frame fits online.cjs's 100,000-byte cap."""
    rng = random.Random(34)
    texts = ['x' * 256, 'ש' * 256, '\U0001f600' * 256, ''.join(chr(rng.randrange(0x20, 0xD7FF)) for _ in range(256))]
    longest = 0
    for text in texts:
        for action in ({'type': 'type', 'ref': 'e99999', 'text': text, 'clear': True, 'submit': True, 'keys': True},
                       {'type': 'type_secret', 'ref': 'e1', 'secret_file': '/' + 'a' * 128,
                        'decision_id': 'd_' + 'A' * 16},
                       {'type': 'wait_for_text', 'text': text[:200], 'timeout_ms': 20000}):
            frame = {'op': 'act', 'seq': 10**9, 'action': action,
                     'expect': {'role': 'textbox', 'name': text[:200], 'sensitive': None, 'form_sensitive': False},
                     'settle': {'quiet_cap_s': 5}}
            longest = max(longest, len(json.dumps(frame, separators=(',', ':'))) + 1)
    secret = {'op': 'act', 'seq': 1, 'action': {'type': 'type_secret', 'ref': 'e1',
              'secret_b64': 'QUJD' * 342}}  # 1,368 b64 chars ~ 1,024 raw bytes
    longest = max(longest, len(json.dumps(secret, separators=(',', ':'))) + 1)
    assert longest < session_limits.HOST_FRAME_MAX_BYTES
    assert session_limits.HOST_FRAME_MAX_BYTES == 100_000  # == online.cjs line cap


async def test_container_frame_over_reader_limit_terminates_without_crash():
    def reply(proc, message):
        if message['op'] == 'session_start':
            proc.push({'op': 'ready', 'v': 6, 'capabilities': ['payment_handoff', 'navigate']})
            proc.push(result_frame('session_opened'))
        elif message['op'] == 'act':
            proc.stdout.feed_data(b'{"op":"act_result","pad":"' + b'x' * 2_600_000 + b'"}\n')

    transport, proc, _ = await open_transport(FakeProc(reply=reply))
    with pytest.raises(SessionUnavailable) as caught:
        await transport.act({'type': 'back'})
    assert caught.value.reason == 'frame_too_large' and proc.killed


async def test_container_truncated_result_is_accepted_not_a_crash():
    """The container reports output_limit + truncated snapshot (spec 2.1); host just passes it on."""
    def reply(proc, message):
        if message['op'] == 'session_start':
            proc.push({'op': 'ready', 'v': 6, 'capabilities': ['payment_handoff', 'navigate']})
            proc.push(result_frame('session_opened'))
        elif message['op'] == 'act':
            proc.push(result_frame(seq=message['seq'], error_kind='output_limit',
                                   snapshot={'title': 't', 'url': URL, 'nodes': [], 'truncated': True,
                                             'omitted': 40, 'html': 'x' * 1_900_000}))

    transport, _, _ = await open_transport(FakeProc(reply=reply))
    result = await transport.act({'type': 'scroll', 'direction': 'down'})
    assert result['error_kind'] == 'output_limit' and result['snapshot']['truncated'] is True
    assert result['snapshot']['omitted'] == 40
    await transport.close()


# ------------------------------------------------------------------------------- budgets

async def test_action_budget_exhaustion_ends_the_session():
    transport, proc, _ = await open_transport(limits=small_limits(actions=2))
    await transport.act({'type': 'back'})
    await transport.act({'type': 'back'})
    with pytest.raises(SessionBudgetExhausted) as caught:
        await transport.act({'type': 'back'})
    assert caught.value.kind == 'actions' and proc.killed
    assert sum(1 for f in proc.frames if f['op'] == 'act') == 2  # the refused one never went out


async def test_typed_chars_and_secret_budgets():
    transport, _, _ = await open_transport(limits=small_limits(typed_chars=10, secrets=1))
    await transport.act({'type': 'type', 'ref': 'e1', 'text': 'abcdef'})
    with pytest.raises(SessionBudgetExhausted) as caught:
        await transport.act({'type': 'type', 'ref': 'e1', 'text': 'ghijk'})  # 6 + 5 > 10
    assert caught.value.kind == 'typed_chars'

    transport, _, _ = await open_transport(limits=small_limits(secrets=1))
    await transport.act({'type': 'type_secret', 'ref': 'e1', 'secret_b64': 'eA=='})
    with pytest.raises(SessionBudgetExhausted) as caught:
        await transport.act({'type': 'type_secret', 'ref': 'e1', 'secret_b64': 'eA=='})
    assert caught.value.kind == 'secrets'


async def test_snapshot_does_not_spend_action_budget():
    transport, _, _ = await open_transport(limits=small_limits(actions=1))
    for _ in range(5):
        await transport.snapshot()
    await transport.act({'type': 'back'})
    await transport.close()


async def test_request_budget_exceeded_in_container_counters_ends_session_with_last_result():
    def reply(proc, message):
        if message['op'] == 'session_start':
            proc.push({'op': 'ready', 'v': 6, 'capabilities': ['payment_handoff', 'navigate']})
            proc.push(result_frame('session_opened'))
        elif message['op'] == 'act':
            proc.push(result_frame(seq=message['seq'], network={'requests': 51}))

    transport, proc, _ = await open_transport(FakeProc(reply=reply), limits=small_limits(requests=50))
    with pytest.raises(SessionBudgetExhausted) as caught:
        await transport.act({'type': 'back'})
    assert caught.value.kind == 'requests' and caught.value.result['network']['requests'] == 51
    assert proc.killed


async def test_container_budget_frame_ends_session():
    def reply(proc, message):
        if message['op'] == 'session_start':
            proc.push({'op': 'ready', 'v': 6, 'capabilities': ['payment_handoff', 'navigate']})
            proc.push(result_frame('session_opened'))
        elif message['op'] == 'act':
            proc.push({'op': 'budget_exhausted', 'kind': 'requests'})

    transport, proc, _ = await open_transport(FakeProc(reply=reply))
    with pytest.raises(SessionBudgetExhausted) as caught:
        await transport.act({'type': 'back'})
    assert caught.value.kind == 'requests' and proc.killed


class Pipe:
    """A localhost echo upstream standing in for a public server."""

    def __init__(self):
        self.received = []
        self.server = None

    async def start(self, payload=b'r' * 1000):
        async def handle(reader, writer):
            self.received.append(await reader.read(10))
            writer.write(payload)
            await writer.drain()
            await reader.read()
            writer.close()

        self.server = await asyncio.start_server(handle, '127.0.0.1', 0)
        self.port = self.server.sockets[0].getsockname()[1]

    async def connect(self, host, port):
        return await asyncio.open_connection('127.0.0.1', self.port)

    async def stop(self):
        self.server.close()
        await self.server.wait_closed()


def tunnel_proc(opens, when='session_start'):
    def reply(proc, message):
        op = message['op']
        if op == 'session_start':
            proc.push({'op': 'ready', 'v': 6, 'capabilities': ['payment_handoff', 'navigate']})
            proc.push(result_frame('session_opened'))
        if op == when:
            for ident, host in opens:
                proc.push({'op': 'open', 'id': ident, 'host': host, 'port': 443})
        if op == 'snapshot':
            proc.push(result_frame(seq=message['seq']))
        elif op == 'opened':
            proc.push({'op': 'data', 'id': message['id'], 'data': 'aGVsbG8='})  # "hello"
    return FakeProc(reply=reply)


async def test_tunnels_relay_through_the_shared_mux_and_count_wire_bytes():
    pipe = Pipe()
    await pipe.start()
    proc = tunnel_proc([(1, 'example.com')])
    transport, _, _ = await open_transport(proc, connect=pipe.connect)
    for _ in range(100):
        if transport.mux.wire_bytes >= 1005:
            break
        await asyncio.sleep(0.02)
    assert pipe.received == [b'hello'] and transport.mux.wire_bytes == 5 + 1000
    assert transport.wire_summary()['wire_bytes'] == 1005
    assert transport.remaining()['wire_bytes'] == transport.limits.wire_bytes - 1005
    await transport.close()
    await pipe.stop()


async def test_wire_byte_budget_ends_session():
    pipe = Pipe()
    await pipe.start(payload=b'r' * 5000)
    transport, proc, _ = await open_transport(tunnel_proc([(1, 'example.com')]), connect=pipe.connect,
                                              limits=small_limits(wire_bytes=2000))
    for _ in range(100):
        if transport.state == 'ended':
            break
        await asyncio.sleep(0.02)
    assert transport.state == 'ended' and transport.end_reason == 'budget:wire_bytes' and proc.killed
    with pytest.raises(SessionBudgetExhausted) as caught:
        await transport.snapshot()
    assert caught.value.kind == 'wire_bytes'
    await pipe.stop()


async def test_total_connection_budget_ends_session_and_concurrent_limit_refuses_one():
    pipe = Pipe()
    await pipe.start()
    transport, proc, _ = await open_transport(
        tunnel_proc([(i, 'example.com') for i in range(1, 6)], when='snapshot'),
        connect=pipe.connect, limits=small_limits(connections=3))
    await asyncio.gather(transport.snapshot(), return_exceptions=True)
    for _ in range(100):
        if transport.state == 'ended':
            break
        await asyncio.sleep(0.02)
    assert transport.end_reason == 'budget:connections' and proc.killed
    await pipe.stop()

    pipe = Pipe()
    await pipe.start()
    gate = asyncio.Event()

    async def slow(host, port):
        await gate.wait()
        return await pipe.connect(host, port)

    transport, proc, _ = await open_transport(tunnel_proc([(1, 'a.example.com'), (2, 'b.example.com')]),
                                              connect=slow, limits=small_limits(concurrent_tunnels=1))
    await asyncio.sleep(0.1)
    assert transport.state == 'open' and transport.mux.blocked_connections == 1
    assert {'op': 'closed', 'id': 2} in proc.frames  # the second was refused, the first still pending
    gate.set()
    await transport.close()
    await pipe.stop()


async def test_connect_guard_denies_host_before_any_connection_is_made():
    dialed = []

    async def connect(host, port):
        dialed.append(host)
        raise AssertionError('guard must run first')

    def guard(host):
        if host.endswith('stripe.com'):
            raise Blocked('payment host')

    transport, proc, _ = await open_transport(tunnel_proc([(1, 'js.stripe.com')]), connect=connect,
                                              hooks=SessionHooks(connect_guard=guard))
    await asyncio.sleep(0.1)
    assert dialed == [] and transport.mux.blocked_connections == 1
    assert {'op': 'closed', 'id': 1} in proc.frames and not any(f['op'] == 'opened' for f in proc.frames)
    await transport.close()


async def test_default_connect_uses_public_ip_validation_and_rejects_private_hosts():
    """Sessions reuse online.open_public_connection: loopback/private destinations never connect."""
    transport, proc, _ = await open_transport(tunnel_proc([(1, '127.0.0.1'), (2, '169.254.169.254')]))
    await asyncio.sleep(0.1)
    assert transport.mux.blocked_connections == 2
    assert not any(f['op'] == 'opened' for f in proc.frames)
    await transport.close()


# ------------------------------------------------------------------------------------ hooks

async def test_classify_hook_stops_before_any_frame_is_sent():
    seen = []

    def classify(action, snapshot):
        seen.append((action['type'], snapshot['title']))
        return {'reason': 'payment'} if action['type'] == 'click' else None

    transport, proc, _ = await open_transport(hooks=SessionHooks(classify_fn=classify))
    sent = len(proc.frames)
    with pytest.raises(NeedsDecision) as caught:
        await transport.act({'type': 'click', 'ref': 'e1'})
    assert caught.value.decision == {'reason': 'payment'} and len(proc.frames) == sent
    assert seen == [('click', 'Example')]
    assert (await transport.act({'type': 'back'}))['seq'] == 1  # refused action did not use a seq
    await transport.close()


async def test_snapshot_hook_output_replaces_the_snapshot_and_failures_terminate():
    transport, _, opened = await open_transport(
        hooks=SessionHooks(snapshot_fn=lambda payload: {'text': 'rendered', 'nodes': len(payload['nodes'])}))
    assert opened['snapshot'] == {'text': 'rendered', 'nodes': 0}
    assert transport.last_snapshot == {'text': 'rendered', 'nodes': 0}
    await transport.close()

    def broken(payload):
        raise ValueError('schema')

    proc = FakeProc()
    transport = SessionTransport(proc, limits=small_limits(), hooks=SessionHooks(snapshot_fn=broken))
    with pytest.raises(SessionUnavailable):
        await transport.start(URL)
    assert proc.killed


# ------------------------------------------------------------------------------------ close

async def test_close_sends_session_close_then_eof_and_is_idempotent():
    transport, proc, _ = await open_transport()
    network = await transport.close()
    assert proc.frames[-1] == {'op': 'session_close'} and proc.stdin.closed
    assert proc.returncode == 0 and not proc.killed  # exited on EOF by itself
    assert network == {'requests': 3}
    assert await transport.close() == {'requests': 3}


async def test_container_that_ignores_eof_is_killed(monkeypatch):
    monkeypatch.setattr(session, 'CLOSE_GRACE_S', 0.1)
    monkeypatch.setattr(session, 'KILL_WAIT_S', 0.1)
    proc = FakeProc(exit_on_eof=False, respond=True)
    transport, _, _ = await open_transport(proc)
    original = transport.proc.wait

    async def short_wait():
        await asyncio.sleep(10)

    proc.wait = short_wait
    started = time.monotonic()
    task = asyncio.create_task(transport.close())
    done, _ = await asyncio.wait({task}, timeout=15)
    assert task in done and proc.killed
    assert time.monotonic() - started < 15
    proc.wait = original


async def test_unexpected_session_closed_or_exit_marks_session_ended():
    def reply(proc, message):
        if message['op'] == 'session_start':
            proc.push({'op': 'ready', 'v': 6, 'capabilities': ['payment_handoff', 'navigate']})
            proc.push(result_frame('session_opened'))
        elif message['op'] == 'act':
            proc.push({'op': 'session_closed', 'network': {}})

    transport, _, _ = await open_transport(FakeProc(reply=reply))
    with pytest.raises(SessionUnavailable):
        await transport.act({'type': 'back'})
    assert transport.end_reason == 'container_closed'

    proc = FakeProc()
    transport, _, _ = await open_transport(proc)
    proc.kill()  # container dies between calls
    await asyncio.sleep(0.05)
    assert transport.state == 'ended' and transport.end_reason == 'container_exited'


# ------------------------------------------------------------------------------ manager

async def test_open_builds_labelled_isolated_container_and_session_id(tmp_path, image):
    manager, commands, _ = make_manager(tmp_path)
    live, opened = await manager.open(URL, site='example.com')
    command = commands[0]
    assert command[:3] == ['docker', 'run', '--rm'] and command[-1] == 'sha256:' + '0' * 64
    for flag in ('--network=none', '--read-only', '--cap-drop=ALL', '--user=pwuser',
                 '--security-opt=no-new-privileges:true'):
        assert flag in command
    labels = [command[i + 1] for i, a in enumerate(command) if a == '--label']
    keyed = dict(label.split('=', 1) for label in labels)
    assert keyed['belljar-web.session'] == '1' and keyed['belljar-web.owner-pid'] == str(os.getpid())
    assert keyed['belljar-web.owner-token'] == manager.token
    # the longest this session could live (600 s wall + 600 s of handoff allowance), not the wall it starts with
    assert int(keyed['belljar-web.expires']) - int(keyed['belljar-web.created']) == 1200 + 60
    assert command[command.index('--name') + 1] == live.name
    assert len(live.id) == 24 and live.id.startswith('s_') and opened['outcome'] == 'done'
    assert set(live.id[2:]) <= set('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_')
    await manager.close(live.id)


async def test_open_validates_url_and_image_before_touching_docker(tmp_path, monkeypatch):
    manager, commands, _ = make_manager(tmp_path)
    for bad in ('http://example.com/', 'https://127.0.0.1/', 'https://user:p@example.com/', 'ftp://x.com/'):
        with pytest.raises(Blocked):
            await manager.open(bad)
    monkeypatch.setattr(online, 'pinned_image', lambda: None)
    with pytest.raises(SessionUnavailable) as caught:
        await manager.open(URL)
    assert caught.value.reason == 'image_missing' and commands == []


async def test_second_open_in_same_process_is_session_busy_with_owner_id(tmp_path, image):
    manager, commands, _ = make_manager(tmp_path)
    live, _ = await manager.open(URL)
    with pytest.raises(SessionBusy) as caught:
        await manager.open(URL)
    assert caught.value.session_id == live.id and len(commands) == 1
    await manager.close(live.id)
    again, _ = await manager.open(URL)  # lock was released by close
    await manager.close(again.id)


async def test_second_manager_sharing_the_lock_file_is_busy_without_leaking_the_id(tmp_path, image):
    first, _, _ = make_manager(tmp_path, limits=small_limits(slots=1))
    second, commands, _ = make_manager(tmp_path, limits=small_limits(slots=1))
    live, _ = await first.open(URL)
    with pytest.raises(SessionBusy) as caught:
        await second.open(URL)
    assert caught.value.session_id is None and caught.value.why == 'no_slot' and commands == []
    await first.close(live.id)
    other, _ = await second.open(URL)
    await second.close(other.id)


def spawn_lock_holder(lock):
    """A throwaway process that holds the session flock until it is killed."""
    return subprocess.Popen([sys.executable, '-c', (
        'import fcntl,os,sys,time\n'
        f'fd=os.open({str(lock)!r}, os.O_RDWR|os.O_CREAT, 0o600)\n'
        'fcntl.flock(fd, fcntl.LOCK_EX|fcntl.LOCK_NB)\n'
        'print("locked", flush=True); time.sleep(60)')], stdout=subprocess.PIPE, text=True)


async def test_lock_is_held_by_another_real_process_and_released_when_it_dies(tmp_path, image):
    holder = spawn_lock_holder(tmp_path / 'session.lock')
    try:
        assert holder.stdout.readline().strip() == 'locked'
        manager, commands, _ = make_manager(tmp_path, limits=small_limits(slots=1))
        with pytest.raises(SessionBusy) as caught:
            await manager.open(URL)
        assert caught.value.session_id is None and commands == []
    finally:
        holder.kill()  # SIGKILL: the kernel must release the lock
        holder.wait()
    live, _ = await manager.open(URL)
    await manager.close(live.id)


async def test_idle_timer_expires_session_removes_container_and_releases_lock(tmp_path, image):
    docker = FakeDocker()
    manager, _, procs = make_manager(tmp_path, docker=docker, limits=small_limits(idle_s=0.2, wall_s=30))
    live, _ = await manager.open(URL)
    started = time.monotonic()
    while manager.session is not None and time.monotonic() - started < 3:
        await asyncio.sleep(0.02)
    assert manager.session is None and 0.15 < time.monotonic() - started < 1.5
    assert procs[0].killed or procs[0].returncode is not None
    assert live.name in docker.removed
    with pytest.raises(SessionExpired) as caught:
        manager.get(live.id)
    assert caught.value.reason == 'idle'
    result = await manager.close(live.id)
    assert result['already_expired'] is True and result['session_id'] == live.id
    nxt, _ = await manager.open(URL)  # lock free again
    await manager.close(nxt.id)


class _Quiet:
    """Just enough of a session for `SessionManager._reap`, driven by a fake clock."""

    def __init__(self, now, wall_s):
        self.last_activity, self.wall_deadline, self.in_flight = now, now + wall_s, False
        self.ended = None
        outer = self

        class Transport:
            async def terminate(self, reason):
                outer.ended = reason
        self.transport = Transport()


async def _tick(manager, clock, now):
    clock[0] = now
    manager._changed.set()
    for _ in range(5):
        await asyncio.sleep(0)


async def test_the_reaper_uses_the_configured_idle_time_not_120_s(tmp_path):
    clock = [1000.0]
    manager, _, _ = make_manager(tmp_path, clock=lambda: clock[0], limits=ShelfLife(wall_s=600, idle_s=300))
    quiet = _Quiet(1000.0, 600)
    reaper = asyncio.create_task(manager._reap(quiet))
    await _tick(manager, clock, 1000.0 + 121)       # past the old 120 s cliff
    assert quiet.ended is None and not reaper.done()
    await _tick(manager, clock, 1000.0 + 299)
    assert quiet.ended is None
    await _tick(manager, clock, 1000.0 + 301)
    assert quiet.ended == 'idle' and reaper.done()


async def test_activity_pushes_the_idle_expiry_out_and_the_wall_still_wins(tmp_path):
    clock = [1000.0]
    manager, _, _ = make_manager(tmp_path, clock=lambda: clock[0], limits=ShelfLife(wall_s=600, idle_s=300))
    quiet = _Quiet(1000.0, 600)
    reaper = asyncio.create_task(manager._reap(quiet))
    for now in (1200.0, 1400.0, 1580.0):    # a call every 200 s: never idle for 300 s
        quiet.last_activity = now
        await _tick(manager, clock, now)
        assert quiet.ended is None
    quiet.last_activity = 1599.0
    await _tick(manager, clock, 1601.0)     # fresh activity, but the 600 s wall has passed
    assert quiet.ended == 'wall' and reaper.done()


async def test_a_call_in_flight_suppresses_idle_but_not_the_wall(tmp_path):
    clock = [1000.0]
    manager, _, _ = make_manager(tmp_path, clock=lambda: clock[0], limits=ShelfLife(wall_s=600, idle_s=300))
    quiet = _Quiet(1000.0, 600)
    quiet.in_flight = True
    reaper = asyncio.create_task(manager._reap(quiet))
    await _tick(manager, clock, 1500.0)     # 500 s without finishing: not idle while in flight
    assert quiet.ended is None
    await _tick(manager, clock, 1601.0)
    assert quiet.ended == 'wall' and reaper.done()


async def test_a_real_session_call_restarts_idle_and_leaves_the_wall_alone(tmp_path, image):
    clock = [5000.0]
    manager, _, _ = make_manager(tmp_path, clock=lambda: clock[0], limits=ShelfLife(wall_s=600, idle_s=300))
    live, _ = await manager.open(URL)
    wall = live.wall_deadline
    clock[0] += 250
    assert live.remaining()['idle_s'] == 50
    await live.snapshot()                    # a read-only inspection is a call: it restarts idle
    assert live.remaining()['idle_s'] == 300 and live.wall_deadline == wall
    assert live.remaining()['wall_s'] == 350
    await manager.close(live.id)


async def test_wall_timer_expires_even_while_active(tmp_path, image):
    manager, _, _ = make_manager(tmp_path, limits=small_limits(idle_s=0.5, wall_s=0.6))
    live, _ = await manager.open(URL)
    started = time.monotonic()
    while manager.session is not None and time.monotonic() - started < 4:
        await live.snapshot()  # constant activity keeps idle alive; wall must still win
        await asyncio.sleep(0.1)
    assert manager.session is None and time.monotonic() - started < 2
    with pytest.raises(SessionExpired) as caught:
        manager.get(live.id)
    assert caught.value.reason == 'wall'


async def test_activity_resets_idle_and_an_inflight_call_is_not_idle(tmp_path, image):
    def reply(proc, message):
        if message['op'] == 'session_start':
            proc.push({'op': 'ready', 'v': 6, 'capabilities': ['payment_handoff', 'navigate']})
            proc.push(result_frame('session_opened'))
        elif message['op'] == 'act':
            asyncio.get_running_loop().call_later(0.5, proc.push, result_frame(seq=message['seq']))
        elif message['op'] == 'snapshot':
            proc.push(result_frame(seq=message['seq']))

    manager, _, _ = make_manager(tmp_path, proc_factory=lambda: FakeProc(reply=reply),
                                 limits=small_limits(idle_s=0.3, wall_s=30))
    live, _ = await manager.open(URL)
    for _ in range(4):  # 0.8 s of activity > idle_s, spaced under it
        await asyncio.sleep(0.15)
        await live.snapshot()
    assert manager.session is live
    result = await live.act({'type': 'back'})  # takes 0.5 s > idle_s but is in flight
    assert result['seq'] == 5 and manager.session is live
    await manager.close(live.id)


async def test_session_call_lock_and_expired_id_memory(tmp_path, image):
    clock = [1000.0]
    manager, _, _ = make_manager(tmp_path, clock=lambda: clock[0])
    live, _ = await manager.open(URL)
    assert manager.get(live.id) is live
    with pytest.raises(SessionNotFound):
        manager.get('s_' + 'x' * 22)
    await manager.close(live.id)
    clock[0] += 14 * 60
    assert (await manager.close(live.id))['already_expired'] is False  # idempotent, agent-closed
    with pytest.raises(SessionExpired):
        manager.get(live.id)
    clock[0] += 2 * 60  # past the 15-minute memory
    with pytest.raises(SessionNotFound):
        manager.get(live.id)
    with pytest.raises(SessionNotFound):
        await manager.close(live.id)


async def test_failed_open_tears_down_and_frees_the_lock(tmp_path, image):
    docker = FakeDocker()
    # (1) navigation failure reported by the container
    def refuse(proc, message):
        if message['op'] == 'session_start':
            proc.push({'op': 'ready', 'v': 6, 'capabilities': ['payment_handoff', 'navigate']})
            proc.push(result_frame('session_opened', outcome='failed', error_kind='http_error', http_status=403))

    manager, _, procs = make_manager(tmp_path, docker=docker, proc_factory=lambda: FakeProc(reply=refuse))
    with pytest.raises(SessionOpenFailed) as caught:
        await manager.open(URL)
    assert caught.value.frame['error_kind'] == 'http_error' and caught.value.frame['http_status'] == 403
    assert manager.session is None and procs[0].killed and docker.removed
    # (2) container dies before it ever answers
    manager2, _, _ = make_manager(tmp_path, docker=docker,
                                  proc_factory=lambda: FakeProc(reply=lambda p, m: p.kill()))
    with pytest.raises(SessionUnavailable):
        await manager2.open(URL)
    # (3) docker itself is missing
    async def no_docker(command):
        raise FileNotFoundError('docker')

    manager3 = SessionManager(spawn=no_docker, docker=docker, lock_path=tmp_path / 'session.lock')
    with pytest.raises(SessionUnavailable) as unavailable:
        await manager3.open(URL)
    assert unavailable.value.reason == 'docker_unavailable'
    ok, _ = await make_manager(tmp_path)[0].open(URL)  # lock never leaked
    assert ok


async def test_budget_exhaustion_through_manager_closes_session_and_container(tmp_path, image):
    docker = FakeDocker()
    manager, _, procs = make_manager(tmp_path, docker=docker, limits=small_limits(actions=1))
    live, _ = await manager.open(URL)
    await live.act({'type': 'back'})
    with pytest.raises(SessionBudgetExhausted):
        await live.act({'type': 'back'})
    assert manager.session is None and procs[0].killed and live.name in docker.removed
    with pytest.raises(SessionExpired) as caught:
        manager.get(live.id)
    assert caught.value.reason == 'budget:actions'
    assert (await manager.close(live.id))['already_expired'] is True


async def test_remaining_reports_every_budget(tmp_path, image):
    manager, _, _ = make_manager(tmp_path, limits=small_limits(wall_s=100, idle_s=50))
    live, _ = await manager.open(URL)
    await live.act({'type': 'type', 'ref': 'e1', 'text': 'abc'})
    remaining = live.remaining()
    assert remaining['actions'] == 119 and remaining['typed_chars'] == 1997
    assert remaining['requests'] == 2000 - 3 and 90 <= remaining['wall_s'] <= 100
    assert remaining['idle_s'] <= 50
    await manager.close(live.id)


async def test_shutdown_closes_live_session(tmp_path, image):
    docker = FakeDocker()
    manager, _, procs = make_manager(tmp_path, docker=docker)
    live, _ = await manager.open(URL)
    await manager.shutdown()
    assert manager.session is None and live.name in docker.removed and procs[0].stdin.closed


# -------------------------------------------------------------------------------- sweep

NOW = 1_000_000


IMG = 'sha256:' + '0' * 64
PREFIX = 'belljar-web-session-'


def row(name, pid, created, expires=None, token='t', image=IMG):
    name = name if name.startswith(PREFIX) else PREFIX + name
    return {'id': 'id-' + name, 'name': name, 'image': image, 'pid': str(pid), 'created': str(created),
            'expires': str(expires if expires is not None else created + 660), 'token': token}


def test_sweep_plan_never_kills_a_live_sibling_but_removes_dead_and_stale():
    alive = {100, 200, 300}.__contains__
    rows = [
        row('live-fresh', 100, NOW - 30),                       # keep: owner alive, young
        row('dead-owner', 999, NOW - 30),                       # remove: owner dead
        row('live-but-old', 200, NOW - 700),                    # remove: past its expires (pid reuse guard)
        row('forged-expiry', 300, NOW - 5000, expires=NOW + 10**9),  # remove: hard ceiling beats label
    ]
    plan = {c['name'][len(PREFIX):]: why for c, why in plan_sweep(rows, now=NOW, alive=alive, image=IMG)}
    assert plan == {'dead-owner': 'owner_dead', 'live-but-old': 'expired', 'forged-expiry': 'expired'}


def test_l1_sweep_only_ever_removes_containers_that_are_provably_ours():
    """L1: prefix AND pinned image; unparseable or missing labels are skipped, never removed."""
    dead = lambda pid: False
    eligible = row('ours', 7, NOW - 30)
    others = [
        row('ours-but-other-image', 7, NOW - 30, image='sha256:' + '1' * 64),   # not the pinned image
        {**row('x', 7, NOW - 30), 'name': 'someones-redis'},                    # not our prefix, our label
        {**row('bad-pid', 7, NOW - 30), 'pid': 'abc'},                          # unparseable label
        {**row('no-created', 7, NOW - 30), 'created': ''},                      # missing label
        {'id': 'x', 'name': PREFIX + 'missing', 'image': IMG, 'pid': '', 'created': '', 'expires': ''},
    ]
    assert [c['name'] for c, _ in plan_sweep([eligible, *others], now=NOW, alive=dead, image=IMG)] == [eligible['name']]
    assert plan_sweep(others, now=NOW, alive=dead, image=IMG) == []


def test_containers_a_phylax_build_left_are_swept_by_the_same_rules():
    """One release after the rename: the old name prefix is ours too, with the same image and label checks."""
    dead = lambda pid: False
    old = {**row('x', 7, NOW - 30), 'name': 'phylax-web-session-old'}
    old_other_image = {**old, 'name': 'phylax-web-session-other', 'image': 'sha256:' + '1' * 64}
    old_bad_label = {**old, 'name': 'phylax-web-session-bad', 'pid': 'abc'}
    lookalike = {**old, 'name': 'phylax-web-sessionX'}
    planned = [c['name'] for c, _ in plan_sweep([old, old_other_image, old_bad_label, lookalike], now=NOW, alive=dead,
                                                 image=IMG)]
    assert planned == ['phylax-web-session-old']


def test_pid_alive_never_signals_process_groups():
    assert pid_alive(os.getpid())
    for bad in (0, 1, -1, -os.getpid(), 'x', None, 2**31 + 99999):
        assert pid_alive(bad) is False


async def test_manager_sweep_removes_orphans_but_keeps_own_and_sibling_sessions(tmp_path, image):
    docker = FakeDocker()
    manager, _, _ = make_manager(tmp_path, docker=docker, wall_clock=lambda: NOW,
                                 alive=lambda pid: pid in {os.getpid(), 4242})
    live, _ = await manager.open(URL)
    docker.rows = [row(live.name, os.getpid(), NOW), row('sibling', 4242, NOW - 100),
                   row('orphan', 7, NOW - 100)]
    assert await manager.sweep() == [PREFIX + 'orphan']
    assert docker.removed.count('id-' + PREFIX + 'orphan') == 1 and 'id-' + PREFIX + 'sibling' not in docker.removed
    assert 'id-' + live.name not in docker.removed
    await manager.close(live.id)


async def test_open_sweeps_orphans_after_taking_the_lock(tmp_path, image):
    docker = FakeDocker([row('crashed', 7, NOW - 100)])
    manager, _, _ = make_manager(tmp_path, docker=docker, wall_clock=lambda: NOW, alive=lambda pid: False)
    live, _ = await manager.open(URL)
    assert 'id-' + PREFIX + 'crashed' in docker.removed
    await manager.close(live.id)


async def test_l1_manager_sweep_skips_foreign_images_and_does_nothing_without_a_pinned_image(tmp_path, image, monkeypatch):
    docker = FakeDocker([row('foreign', 7, NOW - 100, image='sha256:' + '9' * 64), row('mine', 7, NOW - 100)])
    manager, _, _ = make_manager(tmp_path, docker=docker, wall_clock=lambda: NOW, alive=lambda pid: False)
    assert await manager.sweep() == [PREFIX + 'mine']
    docker.removed.clear()
    monkeypatch.setattr(online, 'pinned_image', lambda: None)
    assert await manager.sweep() == [] and docker.removed == []


async def test_docker_cli_parses_ps_rows(monkeypatch):
    cli = DockerCLI()
    out = {'belljar-web.': 'abc123\tbelljar-web-session-1\tsha256:aa\t42\t1700000000\t1700000660\ttok\nmalformed line\n',
           'phylax-web.': ('def456\tphylax-web-session-2\tsha256:aa\t43\t1700000000\t1700000660\told\n'
                           'aaa111\tbelljar-web-session-mixed\tsha256:aa\t44\t1700000000\t1700000660\tx\n')}
    asked = []

    async def run(*args, timeout=15):
        [namespace] = [ns for ns in out if f'label={ns}session=1' in args]
        assert '{{.Label "' + namespace + 'owner-pid"}}' in args[-1], 'each set of containers is read with its own labels'
        asked.append(namespace)
        return out[namespace]

    monkeypatch.setattr(cli, '_run', run)
    assert await cli.session_containers() == [
        {'id': 'abc123', 'name': 'belljar-web-session-1', 'image': 'sha256:aa', 'pid': '42',
         'created': '1700000000', 'expires': '1700000660', 'token': 'tok'},
        {'id': 'def456', 'name': 'phylax-web-session-2', 'image': 'sha256:aa', 'pid': '43',
         'created': '1700000000', 'expires': '1700000660', 'token': 'old'}]
    assert asked == ['belljar-web.', 'phylax-web.'], 'a new name under the old labels is not read: names and labels pair'
    monkeypatch.setattr(cli, '_run', lambda *a, **k: asyncio.sleep(0, result=None))
    assert await cli.session_containers() == []  # docker down: sweep is best effort


async def test_idle_timer_does_not_run_while_the_session_is_still_opening(tmp_path, image):
    """Live bug: container startup + navigation (~8 s) must not count as idle time."""
    def slow_open(proc, message):
        if message['op'] == 'session_start':
            proc.push({'op': 'ready', 'v': 6, 'capabilities': ['payment_handoff', 'navigate']})
            asyncio.get_running_loop().call_later(0.5, proc.push, result_frame('session_opened'))

    manager, _, _ = make_manager(tmp_path, proc_factory=lambda: FakeProc(reply=slow_open),
                                 limits=small_limits(idle_s=0.2, wall_s=30))
    live, _ = await manager.open(URL)  # takes 0.5 s > idle_s
    assert manager.session is live
    await asyncio.sleep(0.1)
    assert manager.session is live  # idle clock restarted at open completion
    await manager.close(live.id)


async def test_every_sender_is_capped_not_just_act():
    """Tunnel data/closed frames and any other send path hit the same 100,000-byte cap."""
    transport, proc, _ = await open_transport()
    sent = len(proc.frames)
    with pytest.raises(FrameTooLarge):
        await transport._send({'op': 'data', 'id': 1, 'data': 'A' * 100_001})
    assert len(proc.frames) == sent
    await transport.close()


@pytest.mark.parametrize('frame,reason', [
    ({'op': 'teleport'}, 'unknown_op'),
    ({'op': 'start'}, 'unknown_op'),            # host->container ops are not valid in this direction
    ({'op': 'act'}, 'unknown_op'),
    ('"just a string"', 'unknown_op'),
    ({'noop': 1}, 'unknown_op'),
])
async def test_unknown_container_ops_are_named_and_terminate(frame, reason):
    def reply(proc, message):
        if message['op'] == 'session_start':
            proc.push({'op': 'ready', 'v': 6, 'capabilities': ['payment_handoff', 'navigate']})
            proc.push(result_frame('session_opened'))
        elif message['op'] == 'snapshot':
            if isinstance(frame, str):
                proc.stdout.feed_data(frame.encode() + b'\n')
            else:
                proc.push(frame)

    transport, proc, _ = await open_transport(FakeProc(reply=reply))
    with pytest.raises(SessionUnavailable):
        await transport.snapshot()
    assert transport.end_reason == reason and proc.killed


# ================================================================================ human handoff (H2)
# docs/design/session-seams.md "Handoff frames" is the single source of truth for these shapes.

import base64

from belljar_web.session import (
    HandoffActive,
    HandoffStartFailed,
    ProtocolViolation,
    validate_frame,
)
from belljar_web.session_limits import (
    HANDOFF_TOTAL_WALL_CEILING_S,
    HandoffLimits,
)

HID = 'h_' + 'A' * 22
JPEG = b'\xff\xd8\xff\xe0' + b'\x00' * 2000
SUMMARY = {'frames': 2, 'frame_bytes': 4000, 'inputs': 3, 'sensitive_typed': False, 'main_commits': 1, 'popups': 0,
           'blocked_state_changes': 0, 'blocked_navigations': 0, 'idp_cleared': 0}
START_ARGS = {'max_fps': 10, 'quality': 55, 'max_frame_bytes': 600_000, 'gesture_window_ms': 5000}


def hv_frame(n=1, jpeg=JPEG, hid=HID, **extra):
    return {'op': 'hv_frame', 'hid': hid, 'n': n, 'target': 'page', 'jpeg_b64': base64.b64encode(jpeg).decode(),
            'meta': {'w': 1050, 'h': 793, 'scale': 1, 'offset_top': 0}, **extra}


def handoff_proc(*, on_start=None, on_stop=None, **kwargs):
    """A scripted container that also speaks the handoff ops."""
    def reply(proc, message):
        op = message['op']
        if op == 'session_start':
            proc.push({'op': 'ready', 'v': 6, 'capabilities': ['payment_handoff', 'navigate']})
            proc.push(result_frame('session_opened'))
        elif op in {'act', 'snapshot'}:
            proc.push(result_frame(seq=message['seq']))
        elif op == 'hv_start':
            (on_start or (lambda p, m: p.push({'op': 'hv_started', 'hid': m['hid'], 'viewport': {'w': 1050, 'h': 793}})))(proc, message)
        elif op == 'hv_stop':
            (on_stop or (lambda p, m: p.push({'op': 'hv_stopped', 'hid': m['hid'], 'why': 'stop', 'summary': SUMMARY})))(proc, message)
        elif op == 'session_close':
            proc.push({'op': 'session_closed', 'network': {'requests': 3}})
    return FakeProc(reply=reply, **kwargs)


async def started_handoff(proc=None, **callbacks):
    transport, proc, _ = await open_transport(proc or handoff_proc())
    viewport = await transport.hv_start(HID, 'captcha', **START_ARGS, **callbacks)
    return transport, proc, viewport


async def push_and_settle(proc, message):
    proc.push(message)
    await asyncio.sleep(0.05)


# ---- flag-off byte-identical -----------------------------------------------------------------------------------------

async def test_session_start_is_byte_identical_without_handoff_and_carries_the_flag_only_when_on():
    _, proc, _ = await open_transport(handoff_proc())
    start = proc.frames[0]
    assert set(start) == {'op', 'v', 'capabilities', 'url', 'site', 'deny_hosts', 'limits'}, 'flag off: no handoff key at all'
    assert (start['v'], start['capabilities']) == (6, ['payment_handoff', 'navigate'])
    transport = SessionTransport(handoff_proc(), limits=small_limits())
    flagged = transport.proc
    await transport.start(URL, handoff=True)
    assert flagged.frames[0]['handoff'] is True and set(flagged.frames[0]) == {'op', 'v', 'capabilities', 'url', 'site', 'deny_hosts',
                                                                                'limits', 'handoff'}


async def test_manager_follows_the_handoff_setting_and_an_explicit_override(tmp_path, image, use_settings):
    use_settings(BELLJAR_SESSIONS='1')
    manager, _, procs = make_manager(tmp_path, proc_factory=handoff_proc)
    assert manager.handoff is False
    live, _ = await manager.open(URL)
    assert 'handoff' not in procs[0].frames[0]
    await manager.close(live.id)
    use_settings(BELLJAR_LOGIN='handoff')
    flagged, _, procs2 = make_manager(tmp_path, proc_factory=handoff_proc)
    assert flagged.handoff is True
    live2, _ = await flagged.open(URL)
    assert procs2[0].frames[0]['handoff'] is True
    await flagged.close(live2.id)
    explicit, _, _ = make_manager(tmp_path, proc_factory=handoff_proc, handoff=False)
    assert explicit.handoff is False


# ---- limits ---------------------------------------------------------------------------------------------------------------

def test_handoff_limits_are_the_documented_constants():
    d = HandoffLimits()
    assert (d.ttl_s, d.open_s, d.viewer_lost_s, d.max_fps, d.quality, d.max_frame_bytes) == (300, 180, 30, 10, 55, 600_000)
    assert (d.gesture_window_ms, d.wall_allowance_s, d.count) == (5000, 600, 3)
    assert session_limits.HANDOFF_TTL_CEILING_S == 600
    assert session_limits.handoff_wall_ceiling_s(600, 600) == 1200
    assert session_limits.handoff_wall_ceiling_s(900, 900) == session_limits.HANDOFF_WALL_FLOOR_S == 1500
    # A long session (BELLJAR_SESSION_MAX_S) is never shortened by a handoff, and the handoff adds nothing past its ceiling.
    assert session_limits.handoff_wall_ceiling_s(2000, 600) == 2000
    assert session_limits.handoff_wall_ceiling_s(3600, 600) == 3600 == HANDOFF_TOTAL_WALL_CEILING_S
    assert session_limits.handoff_wall_ceiling_s(1200, 600) == 1500


# ---- frames and routing ---------------------------------------------------------------------------------------------------

async def test_hv_start_stream_input_stop_roundtrip_with_decoded_jpeg_bytes_and_events():
    frames, events = [], []
    transport, proc, viewport = await started_handoff(on_frame=frames.append, on_event=events.append)
    assert viewport == {'w': 1050, 'h': 793} and transport.handoff.phase == 'active'
    sent = proc.frames[-1]
    assert sent == {'op': 'hv_start', 'hid': HID, 'reason': 'captcha', 'mode': 'auth', 'max_fps': 10, 'quality': 55, 'max_frame_bytes': 600_000,
                    'gesture_window_ms': 5000, 'captcha_post': []}
    await transport.hv_credit(2)
    await transport.hv_input(1, {'kind': 'char', 'ch': 'a'})
    await transport.hv_allow('google', ['accounts.google.com'], ['accounts.google.com'])
    await transport.hv_refresh()
    assert [f['op'] for f in proc.frames[-4:]] == ['hv_credit', 'hv_input', 'hv_allow', 'hv_refresh']
    assert proc.frames[-2] == {'op': 'hv_allow', 'hid': HID, 'idp': 'google', 'main_hosts': ['accounts.google.com'],
                               'post_hosts': ['accounts.google.com']}
    proc.push(hv_frame(1)); proc.push(hv_frame(2, JPEG + b'x'))
    proc.push({'op': 'hv_event', 'hid': HID, 'kind': 'nav', 'origin': 'https://www.example.com'})
    await asyncio.sleep(0.05)
    assert [f['n'] for f in frames] == [1, 2] and frames[0]['jpeg'] == JPEG and 'jpeg_b64' not in frames[0]
    assert frames[0]['meta'] == {'w': 1050, 'h': 793, 'scale': 1, 'offset_top': 0} and frames[0]['target'] == 'page'
    assert events == [{'op': 'hv_event', 'hid': HID, 'kind': 'nav', 'origin': 'https://www.example.com'}]
    assert transport.handoff.frames == 2 and transport.handoff.frame_bytes == len(JPEG) * 2 + 1
    assert transport.wire_summary()['handoff_frame_bytes'] == len(JPEG) * 2 + 1, 'frame bytes are not wire bytes'
    summary = await transport.hv_stop('done')
    assert summary == SUMMARY and transport.handoff is None
    assert transport.state == 'open' and (await transport.act({'type': 'back'}))['seq'] == 1
    assert await transport.hv_stop('done') == SUMMARY, 'idempotent once ended'


async def test_wire_summary_has_no_handoff_key_unless_a_frame_was_streamed():
    transport, _, _ = await open_transport(handoff_proc())
    assert 'handoff_frame_bytes' not in transport.wire_summary()
    await transport.hv_start(HID, 'login', **START_ARGS)
    assert 'handoff_frame_bytes' not in transport.wire_summary()


async def test_private_credentials_use_only_the_handoff_pipe_and_return_no_values():
    events = []
    transport, proc, _ = await started_handoff(on_event=events.append)
    await transport.hv_credentials_request()
    values = {'username': 'synthetic-user', 'password': 'synthetic-password'}
    request_id = 'c_' + 'A' * 32
    await transport.hv_credentials_fill(request_id, values)
    assert proc.frames[-2]['op'] == 'hv_credentials_request'
    assert proc.frames[-1] == {'op': 'hv_credentials_fill', 'hid': HID, 'request_id': request_id, 'values': values}
    proc.push({'op': 'hv_credentials', 'hid': HID, 'status': 'offer', 'request_id': request_id,
               'origin': 'https://www.example.com', 'fields': ['username', 'password']})
    await asyncio.sleep(0.05)
    assert events[-1]['status'] == 'offer' and 'values' not in events[-1]
    assert 'synthetic-password' not in repr(transport.wire_summary())


async def test_act_and_snapshot_are_refused_with_handoff_active_while_it_runs():
    transport, proc, _ = await started_handoff()
    before = len(proc.frames)
    for call in (lambda: transport.act({'type': 'back'}), transport.snapshot):
        with pytest.raises(HandoffActive) as caught:
            await call()
        assert caught.value.status == 'handoff_active'
    assert len(proc.frames) == before, 'no act/snapshot frame was sent and no budget was spent'
    assert transport.counts['actions'] == 0
    await transport.hv_stop('agent_closed')
    await transport.act({'type': 'back'})


async def test_hv_start_refusals_while_busy_or_already_active_or_malformed():
    transport, _, _ = await open_transport(handoff_proc())
    with pytest.raises(FrameTooLarge):
        await transport.hv_start('nope', 'captcha', **START_ARGS)
    with pytest.raises(FrameTooLarge):
        await transport.hv_start(HID, 'banking', **START_ARGS)
    granted, transport.capabilities = transport.capabilities, frozenset()
    with pytest.raises(SessionUnavailable) as caught:   # a payment handoff only where the container granted it
        await transport.hv_start(HID, 'payment', **START_ARGS)
    assert caught.value.reason == 'payment_handoff_unsupported'
    transport.capabilities = granted
    await transport.hv_start(HID, 'captcha', **START_ARGS)
    with pytest.raises(SessionUnavailable):
        await transport.hv_start('h_' + 'B' * 22, 'captcha', **START_ARGS)


async def test_handoff_ops_need_a_live_handoff_and_valid_arguments():
    transport, proc, _ = await open_transport(handoff_proc())
    for call in (lambda: transport.hv_credit(1), lambda: transport.hv_input(1, {}), transport.hv_refresh,
                 lambda: transport.hv_allow('google', ['a'], ['a'])):
        with pytest.raises(SessionUnavailable):
            await call()
    with pytest.raises(SessionUnavailable):
        await transport.hv_stop('done')
    await transport.hv_start(HID, 'login', **START_ARGS)
    for n in (0, 3, True, 1.5):
        with pytest.raises(FrameTooLarge):
            await transport.hv_credit(n)
    await transport.hv_input(5, {'kind': 'char', 'ch': 'x'})
    for seq in (5, 4, 0, 'x'):
        with pytest.raises(FrameTooLarge):
            await transport.hv_input(seq, {'kind': 'char', 'ch': 'x'})
    with pytest.raises(FrameTooLarge):
        await transport.hv_input(6, {'kind': 'text', 'text': 'x' * 3000})
    with pytest.raises(FrameTooLarge):
        await transport.hv_stop('because')
    with pytest.raises(FrameTooLarge):
        await transport.wall_extend(HANDOFF_TOTAL_WALL_CEILING_S * 1000 + 1)
    with pytest.raises(FrameTooLarge):
        await transport.wall_extend(0)
    await transport.wall_extend(1_200_000)
    assert proc.frames[-1] == {'op': 'wall_extend', 'wall_ms': 1_200_000}
    assert all(len(json.dumps(f)) < 2100 for f in proc.frames if f['op'] == 'hv_input')


@pytest.mark.parametrize('message,reason', [
    (hv_frame(1), 'hv_unsolicited'),                                             # no handoff at all
])
async def test_handoff_frames_outside_a_handoff_end_the_session(message, reason):
    transport, proc, _ = await open_transport(handoff_proc())
    proc.push(message)
    await asyncio.sleep(0.1)
    assert transport.state == 'ended' and transport.end_reason == reason


@pytest.mark.parametrize('name,mutate,reason', [
    ('wrong hid', lambda m: {**m, 'hid': 'h_' + 'B' * 22}, 'hv_unsolicited'),
    ('n not increasing', lambda m: {**m, 'n': 1}, 'hv_frame_order'),
    ('over max_frame_bytes', lambda m: hv_frame(9, b'\xff\xd8' + b'\x00' * 3000), 'hv_frame_too_large'),
    ('not a jpeg', lambda m: {**m, 'n': 9, 'jpeg_b64': base64.b64encode(b'GIF89a' + b'\x00' * 100).decode()}, 'schema:hv_frame.jpeg_b64'),
    ('bad base64', lambda m: {**m, 'n': 9, 'jpeg_b64': '!!!not base64!!!'}, 'schema:hv_frame.jpeg_b64'),
    ('huge frame', lambda m: hv_frame(9, b'\xff\xd8' + b'\x00' * 700_000), 'schema:hv_frame.jpeg_b64'),
    ('missing meta', lambda m: {k: v for k, v in {**m, 'n': 9}.items() if k != 'meta'}, 'schema:hv_frame.meta'),
    ('meta zero width', lambda m: {**m, 'n': 9, 'meta': {'w': 0, 'h': 5, 'scale': 1, 'offset_top': 0}}, 'schema:hv_frame.meta'),
    ('unknown target', lambda m: {**m, 'n': 9, 'target': 'tab'}, 'schema:hv_frame.target'),
    ('unknown event kind', lambda m: {'op': 'hv_event', 'hid': HID, 'kind': 'keystroke'}, 'schema:hv_event.kind'),
    ('event origin not https', lambda m: {'op': 'hv_event', 'hid': HID, 'kind': 'nav', 'origin': 'http://x.com'}, 'schema:hv_event.origin'),
    ('event host with a slash', lambda m: {'op': 'hv_event', 'hid': HID, 'kind': 'nav', 'host': 'a/b'}, 'schema:hv_event.host'),
    ('second hv_started', lambda m: {'op': 'hv_started', 'hid': HID, 'viewport': {'w': 1, 'h': 1}}, 'hv_unsolicited'),
])
async def test_a_hostile_handoff_frame_terminates_the_session(name, mutate, reason):
    frames = []
    transport, proc, _ = await started_handoff(on_frame=frames.append)
    await push_and_settle(proc, hv_frame(1, b'\xff\xd8' + b'\x00' * 100))
    assert transport.state == 'open' and len(frames) == 1, 'a good frame is fine'
    transport._handoff.max_frame_bytes = 2000
    await push_and_settle(proc, mutate(hv_frame(1, b'\xff\xd8' + b'\x00' * 100)))
    assert transport.state == 'ended' and transport.end_reason == reason, (name, transport.end_reason)
    assert len(frames) == 1, 'the bad frame never reached the viewer'


async def test_hv_stopped_frame_with_a_bad_summary_or_why_ends_the_session():
    for bad in ({'frames': -1}, {'extra': 1}, {'sensitive_typed': 'yes'}):
        transport, proc, _ = await started_handoff()
        await push_and_settle(proc, {'op': 'hv_stopped', 'hid': HID, 'why': 'stop', 'summary': {**SUMMARY, **bad}})
        assert transport.state == 'ended' and transport.end_reason.startswith('schema:hv_stopped'), bad
    transport, proc, _ = await started_handoff()
    await push_and_settle(proc, {'op': 'hv_stopped', 'hid': HID, 'why': 'whatever', 'summary': SUMMARY})
    assert transport.end_reason == 'schema:hv_stopped.why'


async def test_validate_frame_accepts_the_documented_container_shapes():
    assert validate_frame({'op': 'hv_started', 'hid': HID, 'viewport': {'w': 1050, 'h': 793}, 'blocked_state_changes': 3})['blocked_state_changes'] == 3
    assert validate_frame({'op': 'hv_stopped', 'hid': HID, 'why': 'start_failed', 'summary': {**SUMMARY, 'ended_off_site': True}})
    for kind in ('nav', 'popup_opened', 'popup_closed', 'popup_refused', 'blocked_navigation', 'credential_visible',
                 'idp_rejected_browser', 'allow_rejected'):
        assert validate_frame({'op': 'hv_event', 'hid': HID, 'kind': kind, 'host': 'accounts.google.com'})
    with pytest.raises(ProtocolViolation):
        validate_frame({'op': 'hv_started', 'hid': 'bad', 'viewport': {'w': 1, 'h': 1}})


async def test_a_large_frame_goes_through_the_pipe_and_the_reader_limit():
    frames = []
    transport, proc, _ = await started_handoff(on_frame=frames.append)
    big = b'\xff\xd8' + bytes(random.getrandbits(8) for _ in range(40)) * 14_000   # ~560 KB
    assert 540_000 < len(big) <= 600_000
    await push_and_settle(proc, hv_frame(1, big))
    assert transport.state == 'open' and frames and frames[0]['jpeg'] == big


async def test_a_failing_viewer_callback_does_not_end_the_session():
    def boom(frame):
        raise RuntimeError('viewer bug')
    transport, proc, _ = await started_handoff(on_frame=boom, on_event=boom)
    proc.push(hv_frame(1)); proc.push({'op': 'hv_event', 'hid': HID, 'kind': 'nav'})
    await asyncio.sleep(0.05)
    assert transport.state == 'open' and transport.handoff.frames == 1


async def test_async_callbacks_are_awaited_in_order():
    seen = []

    async def on_frame(frame):
        await asyncio.sleep(0.01)
        seen.append(frame['n'])
    _, proc, _ = await started_handoff(on_frame=on_frame)
    for n in (1, 2, 3):
        proc.push(hv_frame(n))
    await asyncio.sleep(0.2)
    assert seen == [1, 2, 3]


# ---- start failure, blocked counts, termination ---------------------------------------------------------------------------------

async def test_a_container_that_cannot_stream_fails_the_start_but_not_the_session():
    def fail(proc, message):
        proc.push({'op': 'hv_stopped', 'hid': message['hid'], 'why': 'start_failed', 'summary': SUMMARY})
    transport, _proc, _ = await open_transport(handoff_proc(on_start=fail))
    with pytest.raises(HandoffStartFailed) as caught:
        await transport.hv_start(HID, 'login', **START_ARGS)
    assert caught.value.reason == 'handoff_start_failed' and transport.state == 'open' and transport.handoff is None
    assert (await transport.act({'type': 'back'}))['seq'] == 1


async def test_hv_started_hands_over_the_unread_guard_blocks():
    def started_with_blocks(proc, message):
        proc.push({'op': 'hv_started', 'hid': message['hid'], 'viewport': {'w': 1050, 'h': 793}, 'blocked_state_changes': 3})
    transport, _, _ = await open_transport(handoff_proc(on_start=started_with_blocks))
    await transport.hv_start(HID, 'captcha', **START_ARGS)
    assert transport.handoff.blocked_state_changes == 3


async def test_a_cancelled_hv_start_ends_the_session_it_does_not_leave_the_handoff_starting():
    """B1: the caller was cancelled while the container had not answered. A `starting` handoff would refuse every later call."""
    transport, _, _ = await open_transport(handoff_proc(on_start=lambda p, m: None))
    task = asyncio.ensure_future(transport.hv_start(HID, 'login', **START_ARGS))
    await asyncio.sleep(0.1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert transport.handoff is None and transport.state == 'ended'
    with pytest.raises(session.SessionError):
        await transport.hv_start(HID, 'login', **START_ARGS)


async def test_silent_container_times_out_the_start_and_the_stop(monkeypatch):
    monkeypatch.setattr(session, 'HV_START_WAIT_S', 0.2)
    transport, _, _ = await open_transport(handoff_proc(on_start=lambda p, m: None))
    with pytest.raises(SessionUnavailable) as caught:
        await transport.hv_start(HID, 'login', **START_ARGS)
    assert caught.value.reason == 'handoff_start_timeout' and transport.state == 'ended'
    monkeypatch.setattr(session, 'HV_STOP_WAIT_S', 0.2)
    t2, _, _ = await open_transport(handoff_proc(on_stop=lambda p, m: None))
    await t2.hv_start(HID, 'login', **START_ARGS)
    with pytest.raises(SessionUnavailable) as caught2:
        await t2.hv_stop('done')
    assert caught2.value.reason == 'handoff_stop_timeout' and t2.state == 'ended'


async def test_the_container_dying_during_a_handoff_fails_the_waiters():
    transport, _proc, _ = await open_transport(handoff_proc(on_stop=lambda p, m: p.kill()))
    await transport.hv_start(HID, 'login', **START_ARGS)
    with pytest.raises(SessionUnavailable):
        await transport.hv_stop('done')
    assert transport.state == 'ended' and transport.handoff is None


# ---- session accounting: idle pause, wall extension, limits ----------------------------------------------------------------------

def timed_manager(tmp_path, clock, **kwargs):
    return make_manager(tmp_path, proc_factory=handoff_proc, clock=lambda: clock[0],
                        limits=small_limits(wall_s=600, idle_s=120), handoff=True, **kwargs)


async def test_a_handoff_pauses_idle_and_extends_the_wall_within_the_allowance(tmp_path, image):
    clock = [1000.0]
    manager, _, procs = timed_manager(tmp_path, clock)
    live, _ = await manager.open(URL)
    assert live.can_handoff() is None
    live.begin_handoff()
    assert live.in_flight is True, 'idle is paused: the session counts as busy'
    with pytest.raises(SessionBusy):
        await live.act({'type': 'back'})
    await live.transport.hv_start(HID, 'login', **START_ARGS)
    clock[0] += 200
    await live.transport.hv_stop('done')
    added = await live.end_handoff()
    assert added == 200 and live.wall_deadline == 1000 + 600 + 200 and live.in_flight is False
    assert procs[0].frames[-1] == {'op': 'wall_extend', 'wall_ms': 800_000}
    assert live.last_activity == clock[0], 'idle restarts when the handoff ends'
    clock[0] += 119
    manager._prune()
    assert manager.session is live
    await manager.close(live.id)


async def test_the_wall_allowance_and_the_1500_s_ceiling_cap_the_extension(tmp_path, image):
    clock = [0.0]
    manager, _, procs = timed_manager(tmp_path, clock, handoff_limits=HandoffLimits(wall_allowance_s=600, count=5))
    live, _ = await manager.open(URL)
    live.begin_handoff(); clock[0] += 5000
    assert await live.end_handoff() == 600, 'never more than the allowance'
    assert live.wall_deadline == 1200 and live.can_handoff() == 'wall_budget'
    assert procs[0].frames[-1]['wall_ms'] == 1_200_000
    await manager.close(live.id)
    big, _, procs2 = make_manager(tmp_path, proc_factory=handoff_proc, clock=lambda: clock[0], limits=small_limits(wall_s=900),
                                  handoff=True, handoff_limits=HandoffLimits(wall_allowance_s=900, count=5))
    live2, _ = await big.open(URL)
    live2.begin_handoff(); clock[0] += 5000
    assert await live2.end_handoff() == 600, 'wall 900 + allowance 900 is capped at 1,500'
    assert live2.wall_deadline - live2.opened_at == session_limits.HANDOFF_WALL_FLOOR_S
    assert procs2[0].frames[-1]['wall_ms'] == 1_500_000
    await big.close(live2.id)
    # A session whose ceiling is already past 1,500 s keeps it: the handoff neither shortens nor extends it.
    long, _, _procs3 = make_manager(tmp_path, proc_factory=handoff_proc, clock=lambda: clock[0], limits=small_limits(wall_s=3000),
                                   handoff=True, handoff_limits=HandoffLimits(wall_allowance_s=600, count=5))
    live3, _ = await long.open(URL)
    assert live3.can_handoff() is None, 'a ceiling past 1,500 s needs no extension: the handoff runs inside it'
    live3.begin_handoff(); clock[0] += 5000
    assert await live3.end_handoff() == 0
    assert live3.wall_deadline - live3.opened_at == 3000
    await long.close(live3.id)


async def test_at_most_three_handoffs_per_session_by_default(tmp_path, image):
    clock = [0.0]
    manager, _, _ = timed_manager(tmp_path, clock)
    live, _ = await manager.open(URL)
    for _ in range(3):
        assert live.can_handoff() is None
        live.begin_handoff(); clock[0] += 1
        await live.end_handoff()
    assert live.can_handoff() == 'handoff_limit' and live.handoffs == 3
    await manager.close(live.id)


async def test_a_session_without_a_handoff_never_moves_its_wall(tmp_path, image):
    clock = [0.0]
    manager, _, procs = timed_manager(tmp_path, clock)
    live, _ = await manager.open(URL)
    assert live.wall_deadline == 600
    assert not any(f['op'] == 'wall_extend' for f in procs[0].frames)
    await manager.close(live.id)


async def test_a_handoff_that_adds_no_time_sends_no_wall_extension(tmp_path, image):
    clock = [0.0]
    manager, _, procs = timed_manager(tmp_path, clock, handoff_limits=HandoffLimits(wall_allowance_s=0))
    live, _ = await manager.open(URL)
    assert live.can_handoff() == 'wall_budget'
    live.begin_handoff()
    assert await live.end_handoff() == 0
    assert not any(f['op'] == 'wall_extend' for f in procs[0].frames)
    await manager.close(live.id)


def test_the_protocol_version_was_bumped_with_the_network_guards_so_a_stale_image_fails_loudly():
    """Version 3: the guards under route() (net_guard.cjs). A container built before them looks the same and enforces less.

    Version 2: every snapshot carries `shadow`. A container image built before that cannot be told apart by its output (the host would read
    the missing fact as false and a card field inside a shadow root would pass), so it must refuse the host's session_start instead."""
    import re
    from pathlib import Path

    assert session_limits.PROTOCOL_VERSION == 6   # 6: the audit fixes on top of 5 (capabilities and the payment handoff, docs/design/payment-handoff.md)
    source = (Path(__file__).resolve().parent.parent / 'sandbox/session.cjs').read_text()
    assert re.search(r"m\.v !== PROTOCOL_VERSION\b", source), 'the container checks its own constant'
    assert re.search(rf"const PROTOCOL_VERSION = {session_limits.PROTOCOL_VERSION};", source), 'and it is the same number'


async def test_an_error_before_ready_is_a_protocol_mismatch_a_stale_image_and_after_ready_a_container_error():
    """A container image older than this server refuses the start request (generic error, no `ready`): the host names the likely cause."""
    proc = FakeProc(reply=lambda p, m: p.push({'op': 'error'}))
    transport = SessionTransport(proc, limits=small_limits())
    with pytest.raises(SessionUnavailable) as caught:
        await transport.start(URL)
    assert caught.value.reason == 'protocol_mismatch' and transport.end_reason == 'protocol_mismatch'

    def after_ready(p, m):
        p.push({'op': 'ready', 'v': 6, 'capabilities': ['payment_handoff', 'navigate']})
        p.push({'op': 'error'})
    proc = FakeProc(reply=after_ready)
    transport = SessionTransport(proc, limits=small_limits())
    with pytest.raises(SessionUnavailable):
        await transport.start(URL)
    assert transport.end_reason == 'container_error'


async def test_session_start_carries_the_suffix_rules_below_the_site_only_when_there_are_any():
    """Every same-site test in the container excludes them (design note: every redirect hop is judged by the exact eTLD+1)."""
    from belljar_web import guards

    transport = SessionTransport(FakeProc(), limits=small_limits())
    await transport.start('https://www.amazonaws.com/', site='amazonaws.com')
    start = transport.proc.frames[0]
    assert 's3.amazonaws.com' in start['site_suffixes'] and start['site_suffixes'] == list(guards.site_suffixes('amazonaws.com'))
    plain = SessionTransport(FakeProc(), limits=small_limits())
    await plain.start(URL, site='example.com')
    assert 'site_suffixes' not in plain.proc.frames[0]


async def test_observation_refuses_an_image_without_the_capability():
    ready = {'op':'ready', 'v':6, 'capabilities':['payment_handoff', 'navigate']}
    proc = FakeProc(reply=lambda p, m: p.push(ready))
    transport = SessionTransport(proc, limits=small_limits())
    with pytest.raises(SessionUnavailable):
        await transport.start(URL, read_only=True)
    assert transport.end_reason == 'protocol_mismatch'
