"""Loopback listener for ONE human handoff (addendum 1.1, 1.2, 8.7, 8.9).

Bound to 127.0.0.1 on an ephemeral port, only between `HandoffManager.start()` and the end of the handoff. The
capability token lives in the manager: this module only asks `manager.check_token()`. Optionally (remote viewer mode, `handoff_remote.py`,
off by default) the SAME app is also bound to one validated Tailscale address on the SAME port: both binds or neither. Rules, in order, for
every request:

0. (Remote mode only) the peer address must be the one pinned phone: loopback and this machine's own tailnet address are refused like
   any other device. Any other peer gets the same status, body and headers as the unknown-token 404
   plus `Connection: close` (no strike, no log of the peer, one aggregate counter). It can still see that a listener is open on that port
   (and `Server: handoff`): the check runs after the request headers are read, so it cannot hide the port.
1. The `Host` header must be exactly one of the allowed values (421 otherwise: DNS rebinding): `127.0.0.1:<port>`, and in remote mode
   also `<tailnet address>:<port>` (no host name, ever). One Host header, origin-form request target. Checked before any routing.
2. ONE catch-all route for every method and path decides everything, so a wrong token, a wrong path, a wrong method
   and aiohttp's own 404/405 are the very same response (status, body and headers). Only a request that carries the
   RIGHT token and then misbehaves (wrong method, wrong Origin, bad hello) counts as a strike: a process that merely
   probes the port without the token can annoy nobody (no local denial of service, S-H1/L6).
3. `GET /h/<token>` serves the viewer (a fresh nonce and, before the first hello, a fresh binding cookie);
   `GET /h/<token>/ws` upgrades. A WebSocket needs an exact `Origin` (`http://` + the request's own allowed Host; 403) and, when present,
   `Sec-Fetch-Site: same-origin`. The first browser to complete hello is bound by an HttpOnly, SameSite=Strict cookie scoped to
   `/h/<token>`: any other opener gets 409 (and the bound viewer's bar shows how many times the link was opened).

Nothing is logged here: access log off, no print (stdout is the MCP protocol), no exception text, never the path.
"""

from __future__ import annotations

import functools
import json
import logging
import re
import secrets
from importlib import resources

from aiohttp import WSMsgType, web

from .handoff_remote import PeerVerdict, RemotePlan, RemoteRuntime, RemoteUnavailable

HOST = '127.0.0.1'
NOT_FOUND_BODY = 'not found'
ALREADY_OPEN_BODY = 'This handoff is already open in another window'
HEADER_DEADLINE_S = 10.0      # a connection that has not completed one request in this long is closed (pre-header slowloris)
HOST_KEY = web.RequestKey('allowed_host', str)
PEER_KEY = web.RequestKey('peer_verdict', PeerVerdict)
COOKIE_NAME = 'hv'
MARKER_NAME = 'hvm'
VIEWER_TEMPLATE = 'handoff_viewer.html'
_ROUTE = re.compile(r'/h/([A-Za-z0-9_-]{1,128})(/ws)?')
_PLACEHOLDER = re.compile(r'__([A-Z_]+)__')

log = logging.getLogger('belljar_web.handoff')


class _Quiet(logging.Filter):
    """aiohttp logs a malformed request with its raw request line, which can carry the token. While a listener is
    alive its server loggers are silenced (our own lifecycle lines go through `belljar_web.handoff`)."""

    loggers = ('aiohttp.server', 'aiohttp.web', 'aiohttp.access')
    users = 0
    instance: _Quiet | None = None

    def filter(self, record):
        return False

    @classmethod
    def acquire(cls):
        if cls.users == 0:
            cls.instance = cls()
            for name in cls.loggers:
                logging.getLogger(name).addFilter(cls.instance)
        cls.users += 1

    @classmethod
    def release(cls):
        cls.users = max(0, cls.users - 1)
        if cls.users == 0 and cls.instance is not None:
            for name in cls.loggers:
                logging.getLogger(name).removeFilter(cls.instance)
            cls.instance = None


@functools.cache
def viewer_template() -> str:
    return resources.files('belljar_web').joinpath(VIEWER_TEMPLATE).read_text(encoding='utf-8')


def json_for_script(value) -> str:
    """JSON that is safe inside a `<script type="application/json">` block."""
    text = json.dumps(value, separators=(',', ':'), ensure_ascii=True)
    return text.replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026')


def render_viewer(csp_nonce: str, boot: dict) -> str:
    values = {'CSP_NONCE': csp_nonce, 'BOOT_JSON': json_for_script(boot)}
    # One pass: a substituted value is never scanned for placeholders again.
    return _PLACEHOLDER.sub(lambda m: values[m.group(1)], viewer_template())


def binding_cookies(request: web.Request) -> list[str]:
    """EVERY `hv` value in the raw Cookie header(s). A cookie another page on 127.0.0.1 planted with `Path=/` is sent next to ours
    (browsers send the longer path first, and a dict keeps only the last), so the manager must see all of them and accept if ANY
    is the real one: otherwise a planter could make the user's first attach fail."""
    values = []
    for header in request.headers.getall('Cookie', []):
        for part in header.split(';'):
            name, _, value = part.strip().partition('=')
            if name == COOKIE_NAME:
                values.append(value)
    return values


def set_binding_cookies(response, cookie: str, token: str) -> None:
    """The binding cookie (HttpOnly, SameSite=Strict, scoped to this handoff) and a plain marker the viewer's script can read to
    tell "this browser keeps the cookie" from "it blocks cookies" (it holds no secret)."""
    path = f'/h/{token}'
    response.set_cookie(COOKIE_NAME, cookie, httponly=True, samesite='Strict', path=path)
    response.set_cookie(MARKER_NAME, '1', samesite='Strict', path=path)


class WsSink:
    """Adapts an aiohttp WebSocket to the manager's `ViewerSink`."""

    def __init__(self, ws: web.WebSocketResponse):
        self._ws = ws

    async def send_json(self, message) -> None:
        await self._ws.send_str(json.dumps(message, separators=(',', ':')))

    async def send_bytes(self, data: bytes) -> None:
        await self._ws.send_bytes(data)

    async def close(self, code: int = 1000) -> None:
        await self._ws.close(code=code)


class HandoffServer:
    def __init__(self, manager, remote: RemoteRuntime | None = None):
        self._manager = manager
        self._remote = remote
        self._plan: RemotePlan | None = None
        self._runner: web.AppRunner | None = None
        self.port = 0
        self._host_header = ''
        self._origin = ''
        self._hosts: frozenset = frozenset()
        self._quiet = False

    # ------------------------------------------------------------------ lifecycle

    async def start(self) -> str:
        """Bind 127.0.0.1:0 and return the base URL (`http://127.0.0.1:<port>`).

        In remote mode the same app is then bound to ONE validated tailnet address on the SAME port and the returned URL uses the tailnet
        host the phone opens. Both binds or neither: a failure of either closes both and raises `RemoteUnavailable`."""
        plan = None
        if self._remote is not None:
            plan = await self._remote.prepare()            # raises RemoteUnavailable before anything is bound
            self._plan = plan
        _Quiet.acquire()
        self._quiet = True
        app = web.Application(client_max_size=1024, middlewares=[self._host_guard])
        app.router.add_route('*', '/{tail:.*}', self._handle)
        # aiohttp arms its keep-alive timer when a connection opens and only disarms it when a whole request has been parsed: with a short
        # one a client that trickles header bytes (or sends none) is cut off after HEADER_DEADLINE_S. A running handler (the WebSocket) is untouched.
        self._runner = web.AppRunner(app, access_log=None, shutdown_timeout=1.0, handler_cancellation=True,
                                     keepalive_timeout=HEADER_DEADLINE_S)
        await self._runner.setup()
        try:
            await web.TCPSite(self._runner, HOST, 0, backlog=8).start()
            addresses = self._runner.addresses
            if len(addresses) != 1 or addresses[0][0] != HOST:
                raise RuntimeError('unexpected_bind')
            self.port = addresses[0][1]
            if plan is not None:
                await self._bind_remote(plan)
                if self._bound() != {(HOST, self.port), *((str(address), self.port) for address in plan.addresses)}:   # exactly these, nothing else
                    raise RuntimeError('unexpected_bind')
        except BaseException as error:
            await self.stop()
            if plan is not None and isinstance(error, Exception):
                raise RemoteUnavailable from error
            raise
        self._host_header = f'{HOST}:{self.port}'
        self._hosts = frozenset([self._host_header, *(plan.hosts(self.port) if plan is not None else [])])
        self._origin = f'http://{self._host_header}'
        if plan is not None:
            return f'http://{plan.url_host()}:{self.port}'
        return self._origin

    async def _bind_remote(self, plan: RemotePlan) -> None:
        """The tailnet socket: each planned address on the SAME port. Never a wildcard (the address objects were validated by `prepare`)."""
        for address in plan.addresses:
            await web.TCPSite(self._runner, str(address), self.port, backlog=8).start()

    def _bound(self) -> set:
        return {(item[0], item[1]) for item in self._runner.addresses}

    @staticmethod
    def _peer_host(request: web.Request):
        peer = request.transport.get_extra_info('peername') if request.transport is not None else None
        return peer[0] if isinstance(peer, tuple) and peer else None

    async def stop(self) -> None:
        runner, self._runner = self._runner, None
        try:
            if runner is not None:
                await runner.cleanup()
        finally:
            if self._quiet:
                self._quiet = False
                _Quiet.release()

    # ------------------------------------------------------------------ responses

    def _base_headers(self) -> dict:
        headers = {
            'Cache-Control': 'no-store',
            'Referrer-Policy': 'no-referrer',
            'X-Content-Type-Options': 'nosniff',
            'Cross-Origin-Opener-Policy': 'same-origin',
            'Cross-Origin-Resource-Policy': 'same-origin',
            'Server': 'handoff',
            'X-Frame-Options': 'DENY',            # top-level only: the binding cookie is SameSite=Strict (no iframe route)
        }
        return headers

    def _csp_plain(self) -> str:
        return "default-src 'none'; frame-ancestors 'none'"

    def _csp_viewer(self, nonce: str, host: str) -> str:
        return (f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; img-src blob:; "
                f"connect-src ws://{host}; frame-ancestors 'none'; base-uri 'none'; "
                "form-action 'none'")

    def _plain(self, status: int, body: str) -> web.Response:
        headers = {**self._base_headers(), 'Content-Security-Policy': self._csp_plain()}
        return web.Response(status=status, text=body, content_type='text/plain', charset='utf-8', headers=headers)

    def _not_found(self, *, strike: bool = False) -> web.Response:
        if strike:
            self._manager.strike()
        return self._plain(404, NOT_FOUND_BODY)

    def _already_open(self, host: str = HOST) -> web.Response:
        """`host` is the request's own allowed Host (validated), so the hint names the site the browser really is on."""
        opens = self._manager.stats['opens']
        name = host.rpartition(':')[0] or HOST
        return self._plain(409, f'{ALREADY_OPEN_BODY}. This link has been opened {opens} times. If this is your own browser and '
                                f'it blocks cookies for {name}, allow them for this page and reload.')

    # ------------------------------------------------------------------ request handling

    def _allowed_host(self, request: web.Request) -> str | None:
        """The request's Host (lower-cased) when it is exactly one of the allowed values, else None. One Host header, and an origin-form
        request target (an absolute-URI request line is refused: it could carry a different authority than the Host header)."""
        hosts = request.headers.getall('Host', [])
        if len(hosts) != 1 or not request.raw_path.startswith('/'):
            return None
        host = hosts[0].lower()
        return host if host in self._hosts else None

    @web.middleware
    async def _host_guard(self, request: web.Request, handler):
        if self._plan is not None:
            # Remote mode: who is on the other end of this connection, before anything else is said (not even "wrong host").
            verdict = await self._plan.policy.check(self._peer_host(request))
            if verdict is None:
                self._manager.note_remote_rejected()
                response = self._not_found()                  # the unknown-token 404, byte for byte: no strike, no log of the peer
                response.force_close()
                return response
            request[PEER_KEY] = verdict
        host = self._allowed_host(request)
        if host is None:
            return self._plain(421, 'misdirected request')      # no token seen yet: never a strike
        request[HOST_KEY] = host
        try:
            return await handler(request)
        except web.HTTPException:
            return self._not_found()
        except Exception as error:  # noqa: BLE001 - a handler bug must not leak a traceback or the request path
            log.warning('handoff listener error: %s', type(error).__name__)
            return self._plain(500, 'error')

    async def _handle(self, request: web.Request):
        match = _ROUTE.fullmatch(request.rel_url.raw_path)
        if match is None or not self._manager.check_token(match.group(1)):
            return self._not_found()                              # same answer for every kind of miss, never a strike
        if request.method != 'GET':
            return self._not_found(strike=True)                   # the right token, misused
        if match.group(2):
            return await self._websocket(request, match.group(1))
        return self._viewer(request, match.group(1))

    def _viewer(self, request: web.Request, token: str):
        offer = self._manager.open_page(binding_cookies(request))
        if offer is None:
            return self._already_open(request[HOST_KEY])
        nonce, cookie = offer
        csp_nonce = secrets.token_urlsafe(16)
        boot = {**self._manager.boot_info(), 'nonce': nonce}
        verdict: PeerVerdict | None = request.get(PEER_KEY)
        if verdict is not None:                  # remote mode: whoever got this far is the phone
            boot['remote'] = {'peer': verdict.name}      # host-supplied text: cleaned and capped, shown with textContent
        headers = {**self._base_headers(), 'Content-Security-Policy': self._csp_viewer(csp_nonce, request[HOST_KEY])}
        response = web.Response(text=render_viewer(csp_nonce, boot), content_type='text/html', charset='utf-8',
                                headers=headers)
        set_binding_cookies(response, cookie, token)
        return response

    async def _websocket(self, request: web.Request, token: str):
        if request.headers.get('Origin') != f"http://{request[HOST_KEY]}":
            self._manager.strike()
            return self._plain(403, 'forbidden')
        site = request.headers.get('Sec-Fetch-Site')
        if site is not None and site != 'same-origin':
            self._manager.strike()
            return self._plain(403, 'forbidden')
        ws = web.WebSocketResponse(max_msg_size=self._manager.policy.max_msg_bytes, heartbeat=20.0)
        if not ws.can_prepare(request).ok:
            return self._not_found(strike=True)
        sink = WsSink(ws)
        fresh = self._manager.claim_viewer(sink, binding_cookies(request))
        if fresh is None:
            return self._already_open(request[HOST_KEY])
        set_binding_cookies(ws, fresh, token)             # rotated before the bind: a planted cookie is worthless
        try:
            await ws.prepare(request)
            async for message in ws:
                if message.type == WSMsgType.TEXT:
                    await self._manager.on_viewer_message(sink, message.data)
                elif message.type == WSMsgType.BINARY:
                    await self._manager.on_viewer_message(sink, message.data)   # refused as malformed
                else:
                    break
        finally:
            await self._manager.release_viewer(sink)
        return ws
