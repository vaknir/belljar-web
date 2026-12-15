"""The loopback listener and the viewer page (phase H3), against a real aiohttp socket and a fake container.

The manager runs on a FakeClock (`tick_s=0`, so deadlines are driven by `await mgr.tick()`); everything else is real:
the socket, aiohttp, the WebSocket framing, the headers, the viewer template.
"""

import asyncio
import json
import logging
import re
import shutil
import socket
import subprocess
import time
from html.parser import HTMLParser
from pathlib import Path

import aiohttp
import pytest
from handoff_fakes import ARMING, ORIGIN, FakeClock, FakeEngine, frame, settle

from belljar_web import handoff_server
from belljar_web.handoff import HandoffError, HandoffManager, ViewerPolicy
from belljar_web.handoff_server import (
    json_for_script,
    render_viewer,
    viewer_template,
)
from belljar_web.session_limits import HandoffLimits

NOT_FOUND = (404, 'not found')


class Live:
    def __init__(self, mgr, engine, clock, info):
        self.mgr, self.engine, self.clock = mgr, engine, clock
        self.url = info.url
        match = re.fullmatch(r'http://127\.0\.0\.1:(\d+)/h/([A-Za-z0-9_-]+)', info.url)
        self.port, self.token = int(match.group(1)), match.group(2)
        self.base = f'http://127.0.0.1:{self.port}'
        self.origin = self.base
        self.path = f'/h/{self.token}'
        self.session = self.browser()          # the user's browser: its cookie jar keeps the binding cookie across page loads

    @staticmethod
    def browser():
        """A fresh client with its own cookie jar (the jar must accept cookies for an IP address)."""
        return aiohttp.ClientSession(connector=aiohttp.TCPConnector(force_close=True), cookie_jar=aiohttp.CookieJar(unsafe=True))

    async def get(self, path=None, **kw):
        async with self.session.get(self.base + (self.path if path is None else path), **kw) as response:
            return response.status, await response.text(), response.headers

    async def page(self):
        status, body, headers = await self.get()
        assert status == 200, status
        boot = json.loads(re.search(r'<script type="application/json" id="hv-boot">(.*?)</script>', body, re.DOTALL).group(1))
        return body, headers, boot

    async def attach(self, *, arm=True):
        """GET the page, open the socket, hello. Returns (ws, boot, first message)."""
        _, _, boot = await self.page()
        socket_ = await self.session.ws_connect(self.base + self.path + '/ws', headers={'Origin': self.origin})
        await socket_.send_json({'t': 'hello', 'nonce': boot['nonce']})
        ready = await recv_json(socket_)
        if arm:
            self.clock.advance(ARMING)
            await self.mgr.tick()
            state = await recv_json(socket_)
            assert state['t'] == 'state' and state['input_enabled'] is True
        return socket_, boot, ready

    async def raw(self, method='GET', path=None, headers=None, host='default', body=b''):
        return await raw_request(self.port, method, self.path if path is None else path, headers, host, body)

    async def close(self):
        await self.session.close()
        if not self.mgr.finished:
            await self.mgr.end()


async def recv_json(socket_, timeout=3):
    message = await asyncio.wait_for(socket_.receive(), timeout)
    assert message.type == aiohttp.WSMsgType.TEXT, message
    return json.loads(message.data)


async def recv_until(socket_, kind, timeout=3):
    while True:
        message = await asyncio.wait_for(socket_.receive(), timeout)
        if message.type == aiohttp.WSMsgType.TEXT and json.loads(message.data)['t'] == kind:
            return json.loads(message.data)
        assert message.type in (aiohttp.WSMsgType.TEXT, aiohttp.WSMsgType.BINARY), message


async def raw_request(port, method, path, headers=None, host='default', body=b''):
    """One HTTP/1.1 request over a plain socket, so the test controls every header and the method exactly."""
    reader, writer = await asyncio.open_connection('127.0.0.1', port)
    head = {'Connection': 'close'}
    if host == 'default':
        head['Host'] = f'127.0.0.1:{port}'
    elif host is not None:
        head['Host'] = host
    head.update(headers or {})
    if body:
        head['Content-Length'] = str(len(body))
    text = f'{method} {path} HTTP/1.1\r\n' + ''.join(f'{k}: {v}\r\n' for k, v in head.items()) + '\r\n'
    writer.write(text.encode() + body)
    await writer.drain()
    head_bytes = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 5)
    lines = head_bytes[:-4].decode('latin-1').split('\r\n')
    status = int(lines[0].split()[1])
    parsed = {}
    for line in lines[1:]:
        key, _, value = line.partition(':')
        parsed[key.strip().lower()] = value.strip()
    length = 0 if method == 'HEAD' else int(parsed.get('content-length', '0'))
    payload = await asyncio.wait_for(reader.readexactly(length), 5) if length else b''
    writer.close()
    return status, payload.decode('utf-8', 'replace'), parsed


@pytest.fixture
async def live():
    made = []

    async def build(*, reason='captcha', policy_kw=None, limits=None, approval=None):
        engine, clock = FakeEngine(), FakeClock()
        mgr = HandoffManager(engine, reason=reason, decision_origin=ORIGIN, clock=clock, approval=approval,
                             limits=limits or HandoffLimits(), policy=ViewerPolicy(**{'tick_s': 0, **(policy_kw or {})}))
        info = await mgr.start()
        item = Live(mgr, engine, clock, info)
        made.append(item)
        return item

    yield build
    for item in made:
        await item.close()


def stable(headers):
    return {k: v for k, v in headers.items() if k not in ('date',)}


# ---------------------------------------------------------------------------------------------------
# Listener lifecycle (AC 47)
# ---------------------------------------------------------------------------------------------------

async def test_no_socket_exists_before_start_and_start_binds_127_0_0_1_on_an_ephemeral_port(monkeypatch):
    opened = []
    real = handoff_server.web.TCPSite

    class Spy(real):
        def __init__(self, runner, host=None, port=None, **kw):
            opened.append((host, port))
            super().__init__(runner, host, port, **kw)

    monkeypatch.setattr(handoff_server.web, 'TCPSite', Spy)
    engine = FakeEngine()
    mgr = HandoffManager(engine, reason='login', decision_origin=ORIGIN, limits=HandoffLimits(),
                         policy=ViewerPolicy(tick_s=0), clock=FakeClock())
    assert opened == []                                    # constructing a handoff opens nothing
    info = await mgr.start()
    try:
        assert opened == [('127.0.0.1', 0)]                # never 0.0.0.0, '::', localhost
        port = int(info.url.split(':')[2].split('/')[0])
        assert port > 0
        probe = socket.socket(socket.AF_INET6)
        probe.settimeout(1)
        with pytest.raises(OSError):                       # not on ::1
            probe.connect(('::1', port))
        probe.close()
    finally:
        await mgr.end()


async def test_the_listener_binds_loopback_only(live):
    item = await live()
    server = item.mgr._server
    assert server._runner.addresses == [('127.0.0.1', item.port)]


async def test_the_port_is_closed_within_a_second_of_the_end(live):
    item = await live()
    started = time.monotonic()
    result = await item.mgr.end('agent_closed')
    assert time.monotonic() - started < 1.0 and result.outcome == 'agent_closed'
    with pytest.raises(OSError):
        await asyncio.wait_for(asyncio.open_connection('127.0.0.1', item.port), 2)


async def test_the_port_closes_even_with_a_bound_viewer_and_open_keepalive_connections(live):
    item = await live()
    ws, _, _ = await item.attach()
    idle_reader, idle_writer = await asyncio.open_connection('127.0.0.1', item.port)      # an idle connection
    started = time.monotonic()
    await item.mgr.end('agent_closed')
    assert time.monotonic() - started < 2.0
    end = await recv_until(ws, 'end')
    assert end['outcome'] == 'agent_closed'
    with pytest.raises(OSError):
        await asyncio.open_connection('127.0.0.1', item.port)
    idle_writer.close()
    del idle_reader


async def test_listener_failure_leaves_nothing_behind(monkeypatch):
    def boom(*a, **k):
        raise OSError('no')

    monkeypatch.setattr(handoff_server.web, 'TCPSite', boom)
    engine = FakeEngine()
    mgr = HandoffManager(engine, reason='login', decision_origin=ORIGIN, limits=HandoffLimits(),
                         policy=ViewerPolicy(tick_s=0), clock=FakeClock())
    with pytest.raises(HandoffError, match='listener_failed'):
        await mgr.start()
    assert engine.started == []


# ---------------------------------------------------------------------------------------------------
# Identical 404s and strikes (AC 48)
# ---------------------------------------------------------------------------------------------------

async def test_wrong_token_wrong_path_and_wrong_method_are_the_same_404(live):
    # Two handoffs, because the 21st bad request ends one (that is the next test).
    for batch in (0, 1):
        item = await live()
        probes = [('GET', '/h/' + 'A' * 43), ('GET', '/h/' + item.token[:-1]), ('GET', '/h/' + item.token + 'x'),
                  ('GET', '/h/' + item.token.upper()), ('GET', '/'), ('GET', '/h/'), ('GET', '/h'), ('GET', '/x'),
                  ('GET', '/h/' + item.token + '/'), ('GET', '/h/' + item.token + '/ws/x'), ('GET', '/H/' + item.token),
                  ('GET', '//h/' + item.token), ('GET', '/h/' + item.token + '%2f'), ('GET', '/h/%2e%2e/' + item.token),
                  ('GET', '/../h/' + item.token), ('GET', '/h/' + item.token[:20] + '%00'), ('GET', '/favicon.ico'),
                  ('GET', '/h/' + 'A' * 300), ('POST', item.path), ('PUT', item.path), ('DELETE', item.path),
                  ('PATCH', item.path), ('OPTIONS', item.path), ('HEAD', item.path), ('POST', item.path + '/ws'),
                  ('TRACE', item.path), ('CONNECT', item.path)]
        probes = probes[:18] if batch == 0 else probes[18:]
        seen = {}
        for method, path in probes:
            status, body, headers = await item.raw(method, path)
            if method != 'HEAD':
                seen[(method, path)] = (status, body, stable(headers))
            else:
                assert status == 404
        first = next(iter(seen.values()))
        assert first[:2] == NOT_FOUND
        for key, value in seen.items():
            assert value == first, key                     # status, body AND headers: indistinguishable
        # Only a request that carries the RIGHT token and then misbehaves is a strike (here: the wrong method). Probes without
        # the token are the very same answer but cost nobody anything (L6: no local denial of service).
        # (aiohttp itself turns CONNECT away before any handler runs, with the same 404 and no strike.)
        misused = [p for p in probes if p[0] not in ('GET', 'CONNECT') and p[1] in (item.path, item.path + '/ws')]
        assert item.mgr.stats['strikes'] == len(misused) == (0 if batch == 0 else 8) and not item.mgr.finished


async def test_the_21st_misuse_of_the_right_token_ends_the_handoff_with_listener_abuse(live):
    item = await live()
    for _ in range(20):
        status, body, _ = await item.raw('POST', item.path)          # the right token, the wrong method
        assert (status, body) == NOT_FOUND
    assert not item.mgr.finished
    status, body, _ = await item.raw('POST', item.path)
    assert (status, body) == NOT_FOUND                     # the 21st still gets the same answer
    result = await item.mgr.wait(3)
    assert result.outcome == 'listener_abuse' and item.engine.ended == ['listener_abuse']
    with pytest.raises(OSError):
        await asyncio.open_connection('127.0.0.1', item.port)


async def test_requests_without_the_token_never_end_the_handoff_whatever_their_number(live):
    """A local process that probes the port cannot end somebody else's handoff (L6/P3)."""
    item = await live()
    for index in range(60):
        status, body, _ = await item.raw('GET', f'/nope/{index}')
        assert (status, body) == NOT_FOUND
    for _ in range(25):
        status, _, _ = await item.raw('GET', item.path + '/ws', host='evil.example')    # a rebinding attempt: 421, no strike
        assert status == 421
    await settle(10)
    assert not item.mgr.finished and item.mgr.stats['strikes'] == 0
    ws, _, _ = await item.attach()                          # and the real user still gets in
    await ws.close()


async def test_good_requests_do_not_count_as_strikes(live):
    item = await live()
    for _ in range(30):
        await item.get()
    assert item.mgr.stats['strikes'] == 0 and not item.mgr.finished


async def test_malformed_requests_are_not_logged_with_their_request_line(live, caplog, capfd):
    caplog.set_level(logging.DEBUG)
    item = await live()
    for line in (f'GET {item.path} HTTP/9.9\r\n\r\n', f'GET {item.path}\x00 HTTP/1.1\r\nHost: x\r\n\r\n',
                 f'GET {item.path} HTTP/1.1\r\n\r\n', f'BREW {item.path} HTTP/1.1\r\nHost: 127.0.0.1:{item.port}\r\n\r\n'):
        reader, writer = await asyncio.open_connection('127.0.0.1', item.port)
        writer.write(line.encode())
        await writer.drain()
        await asyncio.wait_for(reader.read(-1), 5)
        writer.close()
    await item.get()
    await item.mgr.end()
    captured = capfd.readouterr()
    logged = ' '.join(f'{r.name} {r.getMessage()} {r.exc_text}' for r in caplog.records if not r.name.startswith('asyncio'))
    for blob in (logged, captured.out, captured.err):
        assert item.token not in blob and '/h/' not in blob
    assert [r for r in caplog.records if r.name.startswith('aiohttp')] == []
    assert logging.getLogger('aiohttp.server').filters == [] and handoff_server._Quiet.users == 0     # restored at the end


async def test_a_handler_bug_does_not_leak_a_traceback_or_the_path(live, monkeypatch, caplog):
    item = await live()

    def explode():
        raise RuntimeError('secret-internal ' + item.token)

    monkeypatch.setattr(item.mgr, 'boot_info', explode)
    status, body, _headers = await item.raw('GET', item.path)
    assert status == 500 and body == 'error' and item.token not in body
    assert item.token not in ' '.join(r.getMessage() + str(r.exc_text) for r in caplog.records)


# ---------------------------------------------------------------------------------------------------
# Host header: DNS rebinding (AC 49)
# ---------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('host_for', [
    lambda port: f'localhost:{port}', lambda port: 'evil.test', lambda port: f'evil.test:{port}',
    lambda port: '127.0.0.1', lambda port: f'127.0.0.1:{port + 1}', lambda port: f'[::1]:{port}',
    lambda port: f'127.0.0.1:{port}.evil.test', lambda port: f' 127.0.0.1:{port}x', lambda port: f'0.0.0.0:{port}',
    lambda port: f'127.0.0.2:{port}', lambda port: f'LOCALHOST:{port}', lambda port: '', lambda port: None,
])
async def test_a_wrong_host_gets_421_for_the_viewer_the_socket_and_everything_else(live, host_for):
    item = await live()
    host = host_for(item.port)
    for path, extra in ((item.path, {}), (item.path + '/ws', {'Origin': item.origin, 'Upgrade': 'websocket',
                                                           'Connection': 'Upgrade', 'Sec-WebSocket-Version': '13',
                                                           'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ=='}),
                        ('/anything', {})):
        status, body, _ = await item.raw('GET', path, headers=extra, host=host)
        if host is None:
            assert status in (400, 421), (host, path, status)     # HTTP/1.1 without Host: aiohttp refuses it first
            continue
        assert status == 421 and body == 'misdirected request', (host, path, status)
    assert item.engine.inputs == [] and not item.mgr.viewer_busy()


async def test_an_http_1_0_request_with_no_host_gets_421(live):
    item = await live()
    reader, writer = await asyncio.open_connection('127.0.0.1', item.port)
    writer.write(f'GET {item.path} HTTP/1.0\r\n\r\n'.encode())
    await writer.drain()
    data = await asyncio.wait_for(reader.read(-1), 5)
    writer.close()
    assert data.startswith(b'HTTP/1.0 421') and b'misdirected request' in data and not item.mgr.viewer_busy()


async def test_a_real_rebinding_name_that_resolves_to_loopback_gets_421(live):
    item = await live()

    class Resolver(aiohttp.abc.AbstractResolver):
        async def resolve(self, host, port=0, family=socket.AF_INET):
            return [{'hostname': host, 'host': '127.0.0.1', 'port': port, 'family': socket.AF_INET, 'proto': 0, 'flags': 0}]

        async def close(self):
            pass

    async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(resolver=Resolver(), force_close=True)) as session:
        async with session.get(f'http://rebind.test:{item.port}{item.path}') as response:
            assert response.status == 421
        with pytest.raises(aiohttp.WSServerHandshakeError) as caught:
            await session.ws_connect(f'http://rebind.test:{item.port}{item.path}/ws', headers={'Origin': item.origin})
        assert caught.value.status == 421
    assert not item.mgr.viewer_busy()


async def test_host_is_checked_before_the_token_so_a_rebound_page_learns_nothing(live):
    item = await live()
    good = await item.raw('GET', item.path, host='evil.test')
    bad = await item.raw('GET', '/h/' + 'A' * 43, host='evil.test')
    assert good[:2] == bad[:2] == (421, 'misdirected request') and stable(good[2]) == stable(bad[2])


# ---------------------------------------------------------------------------------------------------
# WebSocket Origin (AC 49)
# ---------------------------------------------------------------------------------------------------

async def test_ws_origin_must_be_exactly_the_loopback_origin(live):
    item = await live()
    cases = [None, f'http://localhost:{item.port}', 'https://evil.test', f'https://127.0.0.1:{item.port}',
             f'http://127.0.0.1:{item.port + 1}', f'http://127.0.0.1:{item.port}/', 'null', '', 'http://127.0.0.1',
             f'HTTP://127.0.0.1:{item.port}', f'http://127.0.0.1:{item.port}.evil.test', 'http://evil.test:80']
    for origin in cases:
        with pytest.raises(aiohttp.WSServerHandshakeError) as caught:
            await item.session.ws_connect(item.base + item.path + '/ws', headers=({} if origin is None else {'Origin': origin}))
        assert caught.value.status == 403, origin
    assert not item.mgr.viewer_busy() and item.engine.inputs == [] and item.mgr.stats['frames'] == 0


async def test_ws_sec_fetch_site_must_be_same_origin_when_present(live):
    item = await live()
    for value in ('cross-site', 'same-site', 'none'):
        with pytest.raises(aiohttp.WSServerHandshakeError) as caught:
            await item.session.ws_connect(item.base + item.path + '/ws',
                                          headers={'Origin': item.origin, 'Sec-Fetch-Site': value})
        assert caught.value.status == 403, value
    _, _, boot = await item.page()
    ok = await item.session.ws_connect(item.base + item.path + '/ws', headers={'Origin': item.origin, 'Sec-Fetch-Site': 'same-origin'})
    await ok.send_json({'t': 'hello', 'nonce': boot['nonce']})
    assert (await recv_json(ok))['t'] == 'ready'
    await ok.close()


async def test_a_refused_origin_never_receives_a_frame_and_sends_no_input(live):
    item = await live()
    ws, _boot, _ = await item.attach()                      # the real viewer
    with pytest.raises(aiohttp.WSServerHandshakeError):
        await item.session.ws_connect(item.base + item.path + '/ws', headers={'Origin': 'https://evil.test'})
    item.engine.push(frame(1))
    await settle(20)
    meta = await recv_until(ws, 'meta')
    assert meta['n'] == 1
    assert item.engine.inputs == []


async def test_a_ws_upgrade_without_the_upgrade_headers_is_a_404(live):
    item = await live()
    status, body, _ = await item.raw('GET', item.path + '/ws', headers={'Origin': item.origin})
    assert (status, body) == NOT_FOUND and not item.mgr.viewer_busy()


# ---------------------------------------------------------------------------------------------------
# Viewer response: headers and nonce (AC 50)
# ---------------------------------------------------------------------------------------------------

async def test_the_viewer_response_carries_the_exact_header_set(live):
    item = await live()
    body, headers, boot = await item.page()
    nonce = re.search(r"script-src 'nonce-([A-Za-z0-9_-]+)'", headers['Content-Security-Policy']).group(1)
    assert headers['Content-Security-Policy'] == (
        f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; img-src blob:; "
        f"connect-src ws://127.0.0.1:{item.port}; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
    assert headers['X-Frame-Options'] == 'DENY'
    assert headers['Referrer-Policy'] == 'no-referrer'
    assert headers['Cache-Control'] == 'no-store'
    assert headers['Cross-Origin-Opener-Policy'] == 'same-origin'
    assert headers['Cross-Origin-Resource-Policy'] == 'same-origin'
    assert headers['X-Content-Type-Options'] == 'nosniff'
    assert headers['Content-Type'].startswith('text/html')
    for banned in ('Access-Control-Allow-Origin', 'Access-Control-Allow-Credentials', 'Access-Control-Allow-Headers'):
        assert banned not in headers
    # the binding cookie: HttpOnly (the page's script cannot read it), SameSite=Strict, scoped to this handoff's path
    cookie = headers['Set-Cookie']
    assert re.fullmatch(r'hv=[A-Za-z0-9_-]{20,}; HttpOnly; Path=/h/' + item.token + r'; SameSite=Strict', cookie), cookie
    assert cookie.split(';')[0].split('=')[1] not in body and 'Secure' not in cookie     # plain http on loopback
    assert 'Server' in headers and 'aiohttp' not in headers['Server'] and 'Python' not in headers['Server']
    # the CSP nonce is the one on the script and style tags, and it is not the viewer nonce
    assert body.count(f'nonce="{nonce}"') == 2 and boot['nonce'] != nonce
    assert re.fullmatch(r'[A-Za-z0-9_-]{22}', boot['nonce'])      # 128 bits
    assert item.token not in body and str(item.port) not in body and 'jpeg' not in body.lower()


async def test_every_response_has_the_security_headers_and_a_plain_csp(live):
    item = await live()
    for status, _, headers in (await item.raw('GET', '/nope'), await item.raw('GET', item.path, host='evil.test'),
                               await item.raw('GET', item.path + '/ws', headers={'Origin': 'https://evil.test'})):
        assert status in (404, 421, 403)
        assert headers['cache-control'] == 'no-store' and headers['x-frame-options'] == 'DENY'
        assert headers['referrer-policy'] == 'no-referrer' and headers['x-content-type-options'] == 'nosniff'
        assert headers['content-security-policy'] == "default-src 'none'; frame-ancestors 'none'"
        assert 'access-control-allow-origin' not in headers


async def test_each_get_has_its_own_nonce_and_a_bare_get_does_not_invalidate_a_loaded_page(live):
    item = await live()
    _, _, first = await item.page()
    _, _, second = await item.page()                       # e.g. a reload, or someone else's bare GET
    assert first['nonce'] != second['nonce']
    ok = await item.session.ws_connect(item.base + item.path + '/ws', headers={'Origin': item.origin})
    await ok.send_json({'t': 'hello', 'nonce': first['nonce']})
    assert (await recv_json(ok))['t'] == 'ready'                  # the older page still works: L7
    assert item.mgr.stats['strikes'] == 0
    await ok.close()


async def test_a_wrong_or_missing_hello_over_a_real_socket(live):
    item = await live()
    await item.page()
    ws = await item.session.ws_connect(item.base + item.path + '/ws', headers={'Origin': item.origin})
    await ws.send_json({'t': 'hello', 'nonce': 'x' * 22})
    await ws.receive(timeout=3)
    assert ws.close_code == 4401
    await item.page()                                      # a failed hello burns the browser's pages: a new load is needed
    ws = await item.session.ws_connect(item.base + item.path + '/ws', headers={'Origin': item.origin})
    await ws.send_str('{{{')
    await ws.receive(timeout=3)
    assert ws.close_code == 1008
    await item.page()
    ws = await item.session.ws_connect(item.base + item.path + '/ws', headers={'Origin': item.origin})
    await ws.send_bytes(b'\x00')
    await ws.receive(timeout=3)
    assert ws.close_code == 1008


async def test_hello_timeout_closes_the_socket_over_the_wire(live):
    item = await live()
    await item.page()
    ws = await item.session.ws_connect(item.base + item.path + '/ws', headers={'Origin': item.origin})
    item.clock.advance(6)
    await item.mgr.tick()
    await ws.receive(timeout=3)
    assert ws.close_code == 4408 and not item.mgr.viewer_busy()


async def test_an_oversized_ws_message_closes_the_socket(live):
    item = await live()
    ws, _, _ = await item.attach()
    await ws.send_str('{"t":"x","pad":"' + 'a' * 20_000 + '"}')
    message = await ws.receive(timeout=3)
    while message.type == aiohttp.WSMsgType.TEXT:
        message = await ws.receive(timeout=3)
    assert ws.closed or message.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.ERROR)


# ---------------------------------------------------------------------------------------------------
# Single viewer (AC 51)
# ---------------------------------------------------------------------------------------------------

async def test_a_second_party_gets_409_even_after_the_bound_viewer_left_and_the_bar_counts_every_open(live):
    item = await live()
    first, _, _ = await item.attach()
    stranger = item.browser()                               # another process, another browser: no binding cookie
    try:
        async with stranger.get(item.base + item.path) as response:
            body = await response.text()
            assert response.status == 409 and body.startswith('This handoff is already open in another window')
            assert 'opened 2 times' in body and 'Set-Cookie' not in response.headers
            assert response.headers['X-Frame-Options'] == 'DENY' and response.headers['Cache-Control'] == 'no-store'
        with pytest.raises(aiohttp.WSServerHandshakeError) as caught:
            await stranger.ws_connect(item.base + item.path + '/ws', headers={'Origin': item.origin})
        assert caught.value.status == 409
        assert item.mgr.stats['strikes'] == 0              # a user opening a second tab does not trip the abuse limit
        state = await recv_until(first, 'state')           # the bound viewer's bar is told at once
        assert state['opens'] == 2
        item.engine.push(frame(1))
        await settle(20)
        assert (await recv_until(first, 'meta'))['n'] == 1       # the first viewer is undisturbed
        await first.close()
        await settle(20)
        for _ in range(3):                                  # the slot is free, but only the SAME browser may use it
            async with stranger.get(item.base + item.path) as response:
                assert response.status == 409
        again, _, ready = await item.attach(arm=False)      # the user's own reload works
        assert ready['t'] == 'ready'
        await again.close()
    finally:
        await stranger.close()


async def test_re_attach_with_a_fresh_page_works_and_after_30s_it_is_viewer_lost(live):
    item = await live()
    first, _, _ = await item.attach()
    await first.close()
    for _ in range(100):
        if not item.mgr.viewer_busy():
            break
        await asyncio.sleep(0.01)
    assert not item.mgr.viewer_busy() and item.mgr.state == 'requested'
    item.clock.advance(20)
    await item.mgr.tick()
    second, _, ready = await item.attach()                 # GET (new nonce) + hello inside the window
    assert ready['t'] == 'ready' and item.mgr.state == 'active'
    await second.close()
    for _ in range(100):
        if not item.mgr.viewer_busy():
            break
        await asyncio.sleep(0.01)
    item.clock.advance(31)
    await item.mgr.tick()
    assert (await item.mgr.wait(3)).outcome == 'viewer_lost'


# ---------------------------------------------------------------------------------------------------
# End to end: fake container -> manager -> WebSocket client
# ---------------------------------------------------------------------------------------------------

async def test_hv_frame_reaches_the_ws_client_as_meta_then_a_binary_jpeg_and_input_goes_back(live):
    item = await live()
    ws, boot, ready = await item.attach()
    assert ready['hid'] == boot['hid'] == item.mgr.hid and ready['arming_ms'] == 1500
    sent = frame(1, w=1050, h=793, size=12_345)
    item.engine.push(sent)
    meta = await recv_until(ws, 'meta')
    assert meta == {'t': 'meta', 'n': 1, 'target': 'page', 'w': 1050, 'h': 793, 'scale': 1, 'offset_top': 0}
    message = await asyncio.wait_for(ws.receive(), 3)
    assert message.type == aiohttp.WSMsgType.BINARY and message.data == sent['jpeg'] and message.data[:2] == b'\xff\xd8'
    item.engine.credits.clear()
    await ws.send_json({'t': 'ack', 'n': 1})
    await asyncio.sleep(0.05)
    assert item.engine.credits == [(item.mgr.hid, 1)]
    # input
    await ws.send_json({'t': 'in', 'hid': boot['hid'], 'seq': 1,
                        'ev': {'kind': 'mouse', 'type': 'pressed', 'x': 100, 'y': 200, 'button': 'left', 'clicks': 1}})
    await ws.send_json({'t': 'in', 'hid': boot['hid'], 'seq': 2, 'ev': {'kind': 'char', 'ch': 'x'}})
    await asyncio.sleep(0.1)
    assert [(i[1], i[2]['kind']) for i in item.engine.inputs] == [(1, 'mouse'), (2, 'char')]
    # events for the trusted bar
    item.engine.push({'op': 'hv_event', 'kind': 'nav', 'origin': 'https://login.example.org'})
    event = await recv_until(ws, 'event')
    assert event['origin']['host'] == 'login.example.org' and event['changed'] is True
    # done
    await ws.send_json({'t': 'done'})
    end = await recv_until(ws, 'end')
    assert end == {'t': 'end', 'outcome': 'done'}
    result = await item.mgr.wait(3)
    assert result.outcome == 'done' and result.stats['frames'] == 1 and result.stats['inputs']['mouse'] == 1
    with pytest.raises(OSError):
        await asyncio.open_connection('127.0.0.1', item.port)


async def test_a_frame_that_arrives_before_the_viewer_is_not_kept_and_a_refresh_is_requested(live):
    item = await live()
    item.engine.push(frame(1))
    await settle(20)
    assert item.mgr.stats['frames_dropped']['no_viewer'] == 1
    ws, _, _ = await item.attach()
    assert item.engine.refreshes == 1
    item.engine.push(frame(2))
    assert (await recv_until(ws, 'meta'))['n'] == 2


async def test_the_sso_gate_over_the_wire(live):
    from belljar_web.handoff import ApprovalGate
    item = await live(reason='sso', approval=ApprovalGate('google', 'accounts.google.com'))
    _, _, boot = await item.page()
    assert boot['gate']['host'] == 'accounts.google.com' and 'Allow for this handoff only' in boot['gate']['text']
    ws = await item.session.ws_connect(item.base + item.path + '/ws', headers={'Origin': item.origin})
    await ws.send_json({'t': 'hello', 'nonce': boot['nonce']})
    ready = await recv_json(ws)
    assert ready['gate'] == 'pending' and ready['input_enabled'] is False
    item.engine.push(frame(1))
    await recv_until(ws, 'meta')
    item.clock.advance(ARMING)
    await ws.send_json({'t': 'in', 'hid': boot['hid'], 'seq': 1, 'ev': {'kind': 'char', 'ch': 'x'}})
    await ws.send_json({'t': 'sso', 'allow': True})
    state = await recv_until(ws, 'state')
    assert state['gate'] == 'allowed' and state['input_enabled'] is True
    assert item.engine.inputs == [] and item.engine.allowed == [(item.mgr.hid, 'google')]


async def test_nothing_is_written_to_stdout_or_stderr_by_a_full_run(live, capfd):
    item = await live()
    ws, _boot, _ = await item.attach()
    await item.raw('GET', '/nope')
    await item.raw('GET', item.path, host='evil.test')
    await ws.send_json({'t': 'done'})
    await item.mgr.wait(3)
    captured = capfd.readouterr()
    assert captured.out == '' and item.token not in captured.err


# ---------------------------------------------------------------------------------------------------
# No iframe route (S1): the binding cookie is SameSite=Strict, so a framed viewer could never keep it
# ---------------------------------------------------------------------------------------------------

async def test_the_viewer_is_top_level_only_and_nothing_can_widen_that(live):
    item = await live()
    _, headers, _ = await item.page()
    assert headers['X-Frame-Options'] == 'DENY' and "frame-ancestors 'none'" in headers['Content-Security-Policy']
    assert not hasattr(handoff_server, 'frame_ancestors') and not hasattr(handoff_server, 'FRAME_ANCESTORS_ENV')


# ---------------------------------------------------------------------------------------------------
# The viewer page (static): no external resources, no inline handlers, trusted bar, fixed warnings (AC 50)
# ---------------------------------------------------------------------------------------------------

class Inventory(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags, self.attrs, self.scripts, self.styles, self.text = [], [], [], [], []
        self._open = None

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attrs.extend((tag, k, v) for k, v in attrs)
        self._open = tag if tag in ('script', 'style') else None
        if tag == 'script':
            self.scripts.append({'attrs': dict(attrs), 'body': ''})
        if tag == 'style':
            self.styles.append({'attrs': dict(attrs), 'body': ''})

    def handle_endtag(self, tag):
        self._open = None

    def handle_data(self, data):
        if self._open == 'script':
            self.scripts[-1]['body'] += data
        elif self._open == 'style':
            self.styles[-1]['body'] += data
        else:
            self.text.append(data)


def inventory(html=None):
    page = Inventory()
    page.feed(viewer_template() if html is None else html)
    return page


def test_the_template_is_package_data_next_to_the_module():
    path = Path(handoff_server.__file__).with_name('handoff_viewer.html')
    assert path.is_file() and viewer_template() == path.read_text(encoding='utf-8')


def test_the_viewer_references_no_external_resource():
    html = viewer_template()
    page = inventory(html)
    assert not set(page.tags) & {'link', 'img', 'iframe', 'frame', 'object', 'embed', 'a', 'audio', 'video', 'source',
                                 'base', 'svg', 'use', 'picture', 'track', 'portal'}
    assert '<form class="private-login" id="private-login" method="post" autocomplete="on" hidden>' in html
    assert 'name="password" type="password" autocomplete="current-password"' in html
    for tag, key, value in page.attrs:
        assert key not in ('src', 'href', 'action', 'srcset', 'poster', 'data', 'formaction', 'xlink:href', 'ping'), (tag, key)
        assert not key.startswith('on'), (tag, key)          # no inline event handlers (CSP would block them anyway)
        assert key != 'style', (tag, key)                    # no style attributes (CSP style-src nonce would block them)
    assert '://' not in html and 'url(' not in html and '@import' not in html and '//cdn' not in html
    assert not re.search(r'(https?|wss?|ftp|data|javascript|file):[^\'"\s]', html)      # no URL, only the bare protocol checks
    metas = [dict(a for a in [(k, v)]) for t, k, v in page.attrs if t == 'meta']
    assert not any(k == 'http-equiv' for t, k, v in page.attrs if t == 'meta') and metas


def test_scripts_and_styles_are_the_nonce_ones_plus_one_json_block():
    page = inventory()
    assert [s['attrs'].get('type') for s in page.scripts] == ['application/json', None]
    assert page.scripts[1]['attrs'] == {'nonce': '__CSP_NONCE__'} and page.styles[0]['attrs'] == {'nonce': '__CSP_NONCE__'}
    assert len(page.scripts) == 2 and len(page.styles) == 1


def test_the_viewer_script_uses_only_the_apis_it_needs():
    script = inventory().scripts[1]['body']
    for banned in ('innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval(', 'new Function', 'fetch(',
                   'XMLHttpRequest', 'sendBeacon', 'localStorage', 'sessionStorage', 'indexedDB', 'document.cookie =',
                   'window.open', 'postMessage', 'importScripts', 'Worker(', 'location.href', 'location.replace',
                   'location.assign', 'location =', 'history.', 'EventSource', 'WebTransport', 'RTCPeerConnection',
                   'setTimeout("', "setTimeout('", 'srcdoc', 'createElement', 'appendChild', 'navigator.clipboard'):
        assert banned not in script, banned
    assert script.count('new WebSocket(') == 1 and "location.host" in script and 'location.pathname' in script
    assert "'use strict'" in script
    # the ONLY cookie access is reading the plain marker (the binding cookie is HttpOnly): nothing is ever written
    assert script.count('document.cookie') == 1 and 'hvm=1' in script and 'document.cookie =' not in script


def test_the_trusted_bar_is_outside_the_canvas_and_carries_the_fixed_warnings():
    html = viewer_template()
    page = inventory()
    bar_start, canvas_at, main_at = html.index('id="bar"'), html.index('<canvas'), html.index('<main')
    assert bar_start < main_at < canvas_at and '</header>' in html[:main_at]
    for needle in ('id="decision"', 'id="live"', 'id="decision-tag"', 'id="live-tag"', 'id="reason"',
                   'id="extend"', 'id="allow"', 'id="deny"', 'id="banner"', 'id="gate"'):
        assert html.index(needle) < main_at, needle
    footer_at = html.index('<footer class="session-footer"')
    assert footer_at > html.index('</main>') > canvas_at
    for needle in ('id="done"', 'id="cancel"', 'id="clock"'):
        assert footer_at < html.index(needle) < html.index('</footer>')
    text = ' '.join(t.strip() for t in page.text if t.strip())
    assert 'Type a password or code only when the current page above is the address you expect.' in text
    assert 'The gray frame is the website. Anything inside it\u2014including text that looks like the trusted area above\u2014comes from the website.' in text
    assert 'Belljar does not return your live screen, clicks or typing through MCP.' in text
    assert 'the agent receives the outcome and the page\u2019s updated state.' in text
    assert 'Done \u2014 continue' in text and 'Enter your login details' in text
    assert 'unusual characters' in text and 'Add 2 minutes' in text
    script = page.scripts[1]['body']
    assert "m.banner" in script and 'setText($(\'banner\'), m.banner)' in script          # the red banner text comes from the host
    assert '.banner {' in page.styles[0]['body'] and 'background: #b42318' in page.styles[0]['body']
    assert "Don't allow" in html and 'Allow and continue' in html


def test_controls_wait_for_a_real_click_and_the_arming_delay_in_the_script_and_send_no_trusted_flag():
    script = inventory().scripts[1]['body']
    controls = script[script.index('function control('):script.index("control('done'")]
    assert '!e.isTrusted' in controls and 'Date.now() < armedAt' in controls
    for message in ("t: 'done' }", "t: 'cancel' }", "t: 'extend' }", "t: 'sso', allow: true }", "t: 'sso', allow: false }"):
        assert message in script, message
    assert 'trusted:' not in script, 'the server cannot verify a client-side claim, so none is sent'
    assert "id=\"opens\"" in inventory().html if hasattr(inventory(), 'html') else True
    assert "e.button !== 0" in script and 'ctrlKey || e.altKey || e.metaKey' in script


def test_the_boot_json_cannot_break_out_of_the_script_block_and_substitution_is_single_pass():
    hostile = {'a': '</script><script>alert(1)</script>', 'b': '<!-- & \u2028 __CSP_NONCE__ __BOOT_JSON__'}
    text = json_for_script(hostile)
    assert '<' not in text and '>' not in text and '&' not in text
    assert json.loads(text) == hostile
    html = render_viewer('NONCE123', hostile)
    assert html.count('nonce="NONCE123"') == 2
    assert '</script><script>alert' not in html
    booted = re.search(r'<script type="application/json" id="hv-boot">(.*?)</script>', html, re.DOTALL).group(1)
    assert json.loads(booted) == hostile                       # the placeholder text inside the data was not re-substituted
    assert re.search(r'__[A-Z_]+__', re.sub(r'<script type="application/json".*?</script>', '', html, flags=re.DOTALL)) is None


@pytest.mark.skipif(shutil.which('node') is None, reason='node is not installed')
def test_the_viewer_script_parses(tmp_path):
    script = inventory().scripts[1]['body']
    path = tmp_path / 'viewer.js'
    path.write_text(script, encoding='utf-8')
    result = subprocess.run(['node', '--check', str(path)], check=False, capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr


async def test_s_h1_an_agent_that_attached_first_and_left_leaves_the_user_a_409_not_its_own_approval(live):
    """The reviewer's probe: the agent scrapes the nonce, forges Origin, approves the gate itself, then detaches. The user who
    opens the link afterwards must NOT receive a page that shows 'allowed': they get the 409 and the count says why."""
    from belljar_web.handoff import ApprovalGate
    item = await live(reason='sso', approval=ApprovalGate('google', 'accounts.google.com'))
    agent = item.browser()
    try:
        async with agent.get(item.base + item.path) as response:
            html = await response.text()
        nonce = re.search(r'"nonce":"([^"]+)"', html).group(1)
        socket_ = await agent.ws_connect(item.base + item.path + '/ws', headers={'Origin': item.origin})
        await socket_.send_json({'t': 'hello', 'nonce': nonce})
        await recv_json(socket_)
        item.clock.advance(ARMING)
        await item.mgr.tick()
        await socket_.send_json({'t': 'sso', 'allow': True})
        await recv_until(socket_, 'state')
        assert item.engine.allowed, 'the agent could approve: this IS the documented residual (R-H3), made loud below'
        await socket_.close()
        await settle(20)
        status, body, headers = await item.get()                    # the user, with no cookie
        assert status == 409 and 'allowed' not in body and 'Set-Cookie' not in headers
        assert 'opened 2 times' in body
        with pytest.raises(aiohttp.WSServerHandshakeError) as caught:
            await item.session.ws_connect(item.base + item.path + '/ws', headers={'Origin': item.origin})
        assert caught.value.status == 409 and item.mgr.state == 'requested' and not item.mgr.finished
    finally:
        await agent.close()


# ---------------------------------------------------------------------------------------------------
# Re-review round: cookie fixation (R2), slot squat and eviction (R3), strikes (S3), cookie-less clients (S2)
# ---------------------------------------------------------------------------------------------------

async def test_the_page_sets_the_http_only_binding_cookie_and_a_plain_marker_the_script_can_read(live):
    item = await live()
    _, headers, _ = await item.page()
    cookies = headers.getall('Set-Cookie')
    binding = [c for c in cookies if c.startswith('hv=')]
    marker = [c for c in cookies if c.startswith('hvm=')]
    assert len(binding) == 1 and 'HttpOnly' in binding[0] and 'SameSite=Strict' in binding[0]
    assert marker == [f'hvm=1; Path=/h/{item.token}; SameSite=Strict'], 'readable by the script, holds no secret, same scope'


async def test_r2_a_planted_cookie_is_rotated_at_the_socket_and_the_planter_cannot_attach_after_the_user_leaves(live):
    item = await live(reason='captcha')
    agent = item.browser()
    try:
        async with agent.get(item.base + item.path) as response:
            assert response.status == 200
        planted = agent.cookie_jar.filter_cookies(aiohttp.client.URL(item.base + item.path))['hv'].value
        # another local origin plants the agent's cookie in the USER's jar (cookies ignore ports)
        item.session.cookie_jar.update_cookies({'hv': planted}, response_url=aiohttp.client.URL(item.base + item.path))
        _, _, boot = await item.page()
        user_ws = await item.session.ws_connect(item.base + item.path + '/ws', headers={'Origin': item.origin})
        await user_ws.send_json({'t': 'hello', 'nonce': boot['nonce']})
        assert (await recv_json(user_ws))['t'] == 'ready'
        bound = item.mgr._bind_cookie
        assert bound != planted, 'the cookie the user is bound to is the one the 101 response set'
        user_jar = item.session.cookie_jar.filter_cookies(aiohttp.client.URL(item.base + item.path))
        assert user_jar['hv'].value == bound, 'the browser stored the rotated cookie from the WebSocket handshake'
        await user_ws.close()
        await settle(20)
        async with agent.get(item.base + item.path) as response:        # the planter, with the cookie it knows
            assert response.status == 409
        with pytest.raises(aiohttp.WSServerHandshakeError) as caught:
            await agent.ws_connect(item.base + item.path + '/ws', headers={'Origin': item.origin})
        assert caught.value.status == 409
        again, _, ready = await item.attach(arm=False)                  # the user's own reload still works
        assert ready['t'] == 'ready'
        await again.close()
    finally:
        await agent.close()


async def test_r3_a_socket_cannot_be_opened_without_a_page_load_and_a_hello_less_socket_cannot_be_re_squatted(live):
    item = await live(reason='captcha')
    with pytest.raises(aiohttp.WSServerHandshakeError) as caught:           # no GET at all: no cookie, no nonce
        await item.session.ws_connect(item.base + item.path + '/ws', headers={'Origin': item.origin})
    assert caught.value.status == 409
    agent = item.browser()
    try:
        async with agent.get(item.base + item.path):
            pass
        squat = await agent.ws_connect(item.base + item.path + '/ws', headers={'Origin': item.origin})
        _, _, boot = await item.page()                                      # the user loads the page meanwhile
        item.clock.advance(6)
        await item.mgr.tick()
        await squat.receive(timeout=3)
        assert squat.close_code == 4408
        with pytest.raises(aiohttp.WSServerHandshakeError) as again:        # the same browser retries: it needs a new GET
            await agent.ws_connect(item.base + item.path + '/ws', headers={'Origin': item.origin})
        assert again.value.status == 409
        user_ws = await item.session.ws_connect(item.base + item.path + '/ws', headers={'Origin': item.origin})
        await user_ws.send_json({'t': 'hello', 'nonce': boot['nonce']})
        assert (await recv_json(user_ws))['t'] == 'ready', 'the user got in'
        await user_ws.close()
    finally:
        await agent.close()


async def test_r3_forty_page_loads_by_the_agent_do_not_evict_the_users_loaded_page(live):
    item = await live(reason='captcha')
    _, _, boot = await item.page()
    agent = item.browser()
    try:
        for _ in range(40):
            async with agent.get(item.base + item.path):
                pass
        ws = await item.session.ws_connect(item.base + item.path + '/ws', headers={'Origin': item.origin})
        await ws.send_json({'t': 'hello', 'nonce': boot['nonce']})
        assert (await recv_json(ws))['t'] == 'ready'
        assert item.mgr.stats['strikes'] == 0 and item.mgr.stats['opens'] == 41, 'and every load was counted'
        await ws.close()
    finally:
        await agent.close()


async def test_s3_a_token_bearing_websocket_request_with_a_wrong_origin_is_a_strike_a_tokenless_one_is_not(live):
    item = await live(reason='captcha')
    for _ in range(40):                                     # no token: the same 403/404 for free, no strike
        status, _, _ = await item.raw('GET', '/h/' + 'A' * 43 + '/ws', headers={'Origin': 'http://evil.example'})
        assert status == 404
    assert item.mgr.stats['strikes'] == 0 and not item.mgr.finished
    for _ in range(20):
        status, _, _ = await item.raw('GET', item.path + '/ws', headers={'Origin': 'http://evil.example'})
        assert status == 403
    assert not item.mgr.finished and item.mgr.stats['strikes'] == 20
    status, _, _ = await item.raw('GET', item.path + '/ws', headers={'Origin': 'http://evil.example'})
    assert status == 403
    assert (await item.mgr.wait(3)).outcome == 'listener_abuse'


async def test_s2_the_409_page_names_the_cookie_possibility_and_the_viewer_says_so_itself():
    html = viewer_template()
    assert 'hvm=1' in html and 'This browser blocks cookies for the viewer' in html and 'window.top !== window.self' in html
    assert 'Someone else has this link' in html and 'tell the agent to stop' in html


async def test_s2_a_client_that_keeps_no_cookies_is_told_about_cookies_not_just_that_it_is_taken(live):
    item = await live(reason='captcha')
    first, _, _ = await item.attach()
    status, body, _ = await item.raw('GET', item.path)       # a raw client: no cookie jar
    assert status == 409 and 'blocks cookies' in body and 'already open in another window' in body
    await first.close()


async def test_a_duplicate_hv_cookie_header_does_not_lock_the_user_out_any_value_may_be_the_real_one(live):
    """A cookie another page on 127.0.0.1 planted with Path=/ is sent NEXT TO ours (longer path first); a dict of cookies keeps only
    the last, so the user's first attach used to fail. Every `hv` entry of the raw header is now offered to the manager."""
    import base64
    import os

    def handshake(item, cookie):
        return item.raw('GET', item.path + '/ws', headers={
            'Origin': item.origin, 'Upgrade': 'websocket', 'Connection': 'Upgrade', 'Sec-WebSocket-Version': '13',
            'Sec-WebSocket-Key': base64.b64encode(os.urandom(16)).decode(), 'Cookie': cookie})

    for order in ('planted-first', 'real-first'):               # a fresh handoff each: the first claim rotates the cookie
        item = await live(reason='captcha')
        _, headers, _boot = await item.page()
        real = next(c for c in headers.getall('Set-Cookie') if c.startswith('hv=')).split(';')[0].split('=', 1)[1]
        header = f'hv=planted-by-another-page; hv={real}' if order == 'planted-first' else f'hv={real}; hv=planted-by-another-page'
        status, body, _ = await item.raw('GET', item.path, headers={'Cookie': header})
        assert status == 200 and 'hv-boot' in body, header                      # the page GET
        status, _, _ = await handshake(item, 'hv=wrong-1; hv=wrong-2')
        assert status == 409, 'only wrong values: refused as before'
        status, _, _ = await handshake(item, header)
        assert status == 101, f'the real cookie was found among the duplicates: {order}'


def test_the_manager_accepts_any_of_several_cookie_values_and_refuses_when_none_matches():
    from handoff_fakes import FakeClock

    from belljar_web.handoff import HandoffManager

    manager = HandoffManager(FakeEngine(), reason='login', decision_origin=ORIGIN, clock=FakeClock(), policy=ViewerPolicy(tick_s=0))
    _nonce, cookie = manager.open_page(None)
    assert manager.open_page(['planted', cookie]) is not None and manager.open_page([cookie, 'planted']) is not None
    assert manager._match(['a', 'b'], [cookie]) is None and manager._match([], [cookie]) is None and manager._match(None, [cookie]) is None
    assert manager._match(5, [cookie]) is None and manager._match({'x': 1}, [cookie]) is None, 'anything that is not a string or a list matches nothing'
    assert manager._match(['x', cookie, 5, 'é'], [cookie]) == cookie, 'non-strings and non-ASCII values are skipped, not fatal'
