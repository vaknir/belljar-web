"""Remote viewer mode on THIS machine's real tailnet address (opt-in: BELLJAR_TEST_TAILSCALE=1, and skipped cleanly when Tailscale is absent).

No container, no Docker, no phone: a fake engine behind the REAL listener, bound for a moment to loopback and to the machine's own Tailscale
address, reached from this same machine with aiohttp. The tailnet address is read at runtime and is never written to a file, a log or a message.
"""

import asyncio
import json
import os
import re
import socket

import aiohttp
import pytest
from handoff_fakes import ARMING, ORIGIN, FakeClock, FakeEngine, frame
from test_handoff_server import raw_request, recv_json, recv_until

from belljar_web.handoff import HandoffError, HandoffManager, ViewerPolicy
from belljar_web.handoff_remote import (
    RemoteRuntime,
    TailscaleCli,
    remote_config,
)
from belljar_web.handoff_server import HandoffServer
from belljar_web.session_limits import HandoffLimits

pytestmark = pytest.mark.skipif(os.environ.get('BELLJAR_TEST_TAILSCALE') != '1', reason='Explicit test: binds this machine\'s real tailnet address for a moment')


def own_address():
    """This machine's tailnet address, or a clean skip."""
    cli = TailscaleCli()
    if cli.locate() is None:
        pytest.skip('tailscale is not installed')
    address = asyncio.run(cli.own_ipv4())
    if address is None:
        pytest.skip('tailscale is not running or has no IPv4 address')
    return address


@pytest.fixture
def tailnet():
    return own_address()


def refused(host, port):
    with socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET) as probe:
        probe.settimeout(1)
        return probe.connect_ex((host, port)) != 0


def can_bind_v6(address, port):
    with socket.socket(socket.AF_INET6) as probe:
        probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        try:
            probe.bind((address, port))
        except OSError as error:
            assert error.errno in {48, 98}, error                   # only "address in use" counts as bound
            return False
        return True


STAND_IN = '100.64.0.77'          # the pinned "phone" of these tests


def stand_in_for(phone):
    """The real server, told that every connection comes from the pinned phone: this machine is never let in as itself, so
    this is how the tests reach the viewer from here. The sockets, Host, Origin and token rules stay real."""
    class StandIn(HandoffServer):
        def _peer_host(self, request):
            return phone

    return StandIn


def make_runtime(phone=STAND_IN, *, cli=None):
    """What BELLJAR_TAILSCALE_PHONE builds."""
    return RemoteRuntime(remote_config(phone), cli)


async def start(factory=None, phone=STAND_IN, *, cli=None):
    runtime = make_runtime(phone, cli=cli)
    engine, clock = FakeEngine(), FakeClock()
    factory = factory or stand_in_for(phone)
    mgr = HandoffManager(engine, reason='login', decision_origin=ORIGIN, clock=clock, remote=runtime, limits=HandoffLimits(),
                         policy=ViewerPolicy(tick_s=0), server_factory=lambda m: factory(m, remote=runtime))
    info = await mgr.start()
    match = re.fullmatch(r'http://(.+):(\d+)/h/([A-Za-z0-9_-]+)', info.url)
    return mgr, engine, clock, match.group(1), int(match.group(2)), match.group(3)


async def raw_to(connect_host, port, path, host):
    """One GET over a plain socket to `connect_host` (the tailnet address or loopback), returning (status, body, lower-cased headers)."""
    reader, writer = await asyncio.open_connection(connect_host, port)
    writer.write(f'GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n'.encode())
    await writer.drain()
    data = await asyncio.wait_for(reader.read(), 5)
    writer.close()
    head, _, body = data.partition(b'\r\n\r\n')
    lines = head.decode('latin-1').split('\r\n')
    headers = {k.strip().lower(): v.strip() for k, _, v in (line.partition(':') for line in lines[1:])}
    return int(lines[0].split()[1]), body.decode('utf-8', 'replace'), headers


async def round_trip(mgr, engine, clock, connect_host, host_header, port, token):
    """Page, WebSocket, hello, arming, a frame to the viewer and input back, over one real socket to `connect_host`."""
    async with aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True)) as session:
        async with session.get(f'http://{connect_host}:{port}/h/{token}', headers={'Host': f'{host_header}:{port}'}) as page:
            assert page.status == 200
            body = await page.text()
        boot = json.loads(re.search(r'id="hv-boot">(.*?)</script>', body, re.DOTALL).group(1))
        ws = await session.ws_connect(f'http://{connect_host}:{port}/h/{token}/ws',
                                      headers={'Host': f'{host_header}:{port}', 'Origin': f'http://{host_header}:{port}'})
        await ws.send_json({'t': 'hello', 'nonce': boot['nonce']})
        ready = await recv_json(ws)
        assert ready['t'] == 'ready'
        clock.advance(ARMING)
        await mgr.tick()
        state = await recv_json(ws)
        assert state['t'] == 'state' and state['input_enabled'] is True
        sent = frame(1)
        engine.push(sent)
        await recv_until(ws, 'meta')
        message = await asyncio.wait_for(ws.receive(), 3)
        assert message.type == aiohttp.WSMsgType.BINARY and message.data == sent['jpeg']
        await ws.send_json({'t': 'in', 'hid': boot['hid'], 'seq': 1, 'ev': {'kind': 'char', 'ch': 'x'}})
        await asyncio.sleep(0.1)
        assert [(i[1], i[2]['kind']) for i in engine.inputs] == [(1, 'char')]
        await ws.send_json({'t': 'done'})
        assert (await recv_until(ws, 'end'))['outcome'] == 'done'
        return boot


async def test_the_full_round_trip_works_over_the_tailnet_address_and_over_loopback(tailnet):
    # over the tailnet address (the URL the phone would open)
    mgr, engine, clock, host, port, token = await start()
    assert host == tailnet
    try:
        boot = await round_trip(mgr, engine, clock, tailnet, tailnet, port, token)
        assert boot['remote']['peer']                                # the bar names the device the server believes is connected
        assert (await mgr.wait(3)).outcome == 'done'
    finally:
        await mgr.end()
    assert refused('127.0.0.1', port) and refused(tailnet, port)     # the listener is gone on BOTH addresses
    # over loopback with the loopback Host (the URL with the host swapped)
    mgr, engine, clock, host, port, token = await start()
    try:
        await round_trip(mgr, engine, clock, '127.0.0.1', '127.0.0.1', port, token)
        assert (await mgr.wait(3)).outcome == 'done'
    finally:
        await mgr.end()
    assert refused('127.0.0.1', port) and refused(tailnet, port)


async def test_both_sockets_exist_during_the_handoff_and_only_those_two(tailnet):
    mgr, _, _, _, port, _ = await start()
    try:
        assert not refused('127.0.0.1', port) and not refused(tailnet, port)
        sockets = {(item[0], item[1]) for item in mgr._server._runner.addresses}
        assert sockets == {('127.0.0.1', port), (tailnet, port)}
    finally:
        await mgr.end()


async def test_a_wrong_host_or_origin_is_refused_over_the_real_tailnet_socket(tailnet):
    mgr, _, _, _, port, token = await start()
    try:
        for host in (f'{tailnet}:{port + 1}', tailnet, f'evil.example:{port}', f'localhost:{port}', f'0.0.0.0:{port}', f'[::1]:{port}'):
            reader, writer = await asyncio.open_connection(tailnet, port)
            writer.write(f'GET /h/{token} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n'.encode())
            await writer.drain()
            assert b' 421 ' in (await reader.readuntil(b'\r\n'))
            writer.close()
        async with aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True)) as session:
            async with session.get(f'http://{tailnet}:{port}/h/{token}') as page:
                assert page.status == 200
            for origin in ('http://evil.example', f'http://evil.example:{port}', f'https://{tailnet}:{port}', f'http://localhost:{port}', 'null'):
                with pytest.raises(aiohttp.WSServerHandshakeError) as caught:
                    await session.ws_connect(f'http://{tailnet}:{port}/h/{token}/ws', headers={'Origin': origin})
                assert caught.value.status == 403
        status, body, _ = await raw_request(port, 'GET', '/h/wrong', host=f'{tailnet}:{port}')
        assert (status, body) == (404, 'not found')
    finally:
        await mgr.end()


async def test_only_the_simulated_phone_is_accepted_over_both_sockets(tailnet):
    class Pretend(HandoffServer):
        peer = STAND_IN

        def _peer_host(self, request):
            return type(self).peer

    mgr, _, _, _, port, token = await start(Pretend)
    try:
        status, _, _ = await raw_request(port, 'GET', f'/h/{token}', host=f'127.0.0.1:{port}')
        assert status == 200                                         # the phone, whichever socket carries it
        Pretend.peer = '127.0.0.1'                                   # a loopback peer is not the phone
        status, _, _ = await raw_request(port, 'GET', f'/h/{token}', host=f'127.0.0.1:{port}')
        assert status == 404
        Pretend.peer = '100.64.0.250'                                # a tailnet peer the policy knows nothing about
        status, body, headers = await raw_to(tailnet, port, f'/h/{token}', f'{tailnet}:{port}')
        assert (status, body) == (404, 'not found') and headers.get('connection', '').lower() == 'close'
        Pretend.peer = '10.9.9.9'                                    # a LAN address can never be a remote viewer
        status, _, _ = await raw_request(port, 'GET', f'/h/{token}', host=f'127.0.0.1:{port}')
        assert status == 404
        assert mgr.stats['remote_rejected'] == 3 and mgr.stats['strikes'] == 0
    finally:
        await mgr.end()


async def test_pinning_a_phone_address_accepts_only_that_address(tailnet):
    class Pretend(HandoffServer):
        peer = '100.64.0.77'

        def _peer_host(self, request):
            return type(self).peer

    mgr, _, _, _, port, token = await start(Pretend, '100.64.0.77')
    try:
        status, _, headers = await raw_to(tailnet, port, f'/h/{token}', f'{tailnet}:{port}')
        assert status == 200                                         # the pinned address is accepted (its name falls back to the address)
        assert 'content-security-policy' in headers
        Pretend.peer = '100.64.0.78'
        assert (await raw_to(tailnet, port, f'/h/{token}', f'{tailnet}:{port}'))[0] == 404
    finally:
        await mgr.end()


async def test_with_a_pinned_phone_this_machine_is_refused_on_both_addresses(tailnet):
    """No pretend peer: the real connections from this machine arrive from 127.0.0.1 and from the machine's own tailnet address."""
    mgr, _, _, _, port, token = await start(HandoffServer, STAND_IN)       # the real peer address, no stand-in
    try:
        for connect_host, host in (('127.0.0.1', f'127.0.0.1:{port}'), (tailnet, f'{tailnet}:{port}')):
            assert (await raw_to(connect_host, port, f'/h/{token}', host))[0] == 404, connect_host
        wrong = await raw_to(tailnet, port, '/h/not-the-token', f'{tailnet}:{port}')
        right = await raw_to(tailnet, port, f'/h/{token}', f'{tailnet}:{port}')
        assert wrong[0] == right[0] == 404 and wrong[1] == right[1]
        assert mgr.stats['strikes'] == 0 and mgr.stats['remote_rejected'] >= 3
    finally:
        await mgr.end()


async def test_an_ipv6_phone_is_served_on_this_nodes_ipv6_address_only(tailnet):
    v6 = await TailscaleCli().own_ipv6()
    if v6 is None:
        pytest.skip('this node has no tailnet IPv6 address')
    mgr, _, _, host, port, token = await start(phone='fd7a:115c:a1e0::77')
    try:
        assert host == f'[{v6}]'
        assert not can_bind_v6(v6, port)
        assert (await raw_to(v6, port, f'/h/{token}', f'[{v6}]:{port}'))[0] == 200
        assert refused(tailnet, port)                  # the IPv4 address is not bound
    finally:
        await mgr.end()
    assert can_bind_v6(v6, port)
    assert refused('127.0.0.1', port)


async def test_a_refused_start_binds_nothing(tailnet):
    class NotATailnetAddress(TailscaleCli):
        async def own_ipv4(self):
            return '10.0.0.1'

    with pytest.raises(HandoffError) as caught:
        await start(phone='100.64.0.77', cli=NotATailnetAddress())
    assert str(caught.value) == 'remote_unavailable'


@pytest.mark.skipif(not os.environ.get('BELLJAR_TEST_CHROME'), reason='BELLJAR_TEST_CHROME not set')
async def test_real_chrome_runs_the_viewer_from_the_tailnet_origin_which_is_not_a_secure_context(tailnet, tmp_path):
    """http://<tailnet address> is NOT a secure context (unlike http://127.0.0.1): cookies, the WebSocket, paste, the canvas and the buttons must
    still work with no secure-context API in sight. Same scripted run as tests/test_handoff_browser.py, against the tailnet URL."""
    from test_handoff_browser import node

    jpeg_path = tmp_path / 'frame.jpg'
    await node('jpeg', str(jpeg_path))
    jpeg = jpeg_path.read_bytes()
    meta = {'w': 400, 'h': 300, 'scale': 1, 'offset_top': 0}
    runtime = make_runtime()
    engine = FakeEngine()
    factory = stand_in_for(STAND_IN)
    manager = HandoffManager(engine, reason='captcha', decision_origin=ORIGIN, remote=runtime, limits=HandoffLimits(), policy=ViewerPolicy(tick_s=0.05),
                             server_factory=lambda m: factory(m, remote=runtime))
    info = await manager.start()
    assert info.url.startswith(f'http://{tailnet}:')

    async def feed():
        seen = 0
        while True:
            await asyncio.sleep(0.02)
            if engine.refreshes > seen:
                seen = engine.refreshes
                engine.push({'op': 'hv_frame', 'n': seen, 'target': 'page', 'meta': meta, 'jpeg': jpeg})

    feeder = asyncio.ensure_future(feed())
    try:
        out, err = await node('drive', info.url)
        report = json.loads(out)
        result = await manager.wait(10)
    finally:
        feeder.cancel()
        await manager.end()
    assert 'fatal' not in report, (report.get('fatal'), err[:200])
    # Chrome ignores Cross-Origin-Opener-Policy on an untrustworthy (plain http, non-loopback) origin and says so once: the only console line allowed
    # (the page still cannot be framed: X-Frame-Options and frame-ancestors are honoured everywhere). No CSP violation, no script error.
    assert all('Cross-Origin-Opener-Policy' in line for line in report['console']) and len(report['console']) <= 1, report['console']
    assert report['errors'] == []
    assert report['canvas'] == [400, 300]
    assert report['final'] == 'Done \u2014 control returned to the agent. You can close this tab.'
    assert result.outcome == 'done'
    assert any(i[2]['kind'] == 'char' for i in engine.inputs)
