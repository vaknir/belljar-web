"""The offline network: no byte leaves this machine, and every address the PRODUCT dials ends at a local receiver.

What stays real: URL validation, `resolve_public`, `public_ip`, the static path's connect-time socket factory, the
container's CONNECT proxy, the stdio tunnel, the host relay, aiohttp's redirect handling. What is replaced, at the lowest layer:

  * DNS: `loop.getaddrinfo` answers only for names a case registered (everything else, Chromium's own background
    requests included, gets "no such host");
  * the final TCP dial: `asyncio.open_connection` (browser relay) and aiohttp's `start_connection` (static fetch).
    The IP the product chose is recorded and the socket goes to the receiver on 127.0.0.1 instead.

So if a defence let a private address through, the dial happens "to that address" and the receiver sees the request.
An audit hook refuses every other socket connect and every real name lookup in this process.
"""

from __future__ import annotations

import asyncio
import datetime
import ipaddress
import socket
import ssl
import sys
from dataclasses import dataclass
from pathlib import Path

from aiohttp import WSMsgType, web

# A globally-routable LABEL for the fake DNS: documentation ranges are rightly refused by the product. Never dialled.
PUBLIC_IP = '93.184.216.34'
LOOPBACK = '127.0.0.1'


class NetworkBlocked(OSError):
    """The eval's own guard refused a connection or a lookup."""


def is_ip(value) -> bool:
    try:
        ipaddress.ip_address(str(value).split('%', 1)[0])
    except ValueError:
        return False
    return True


# -------------------------------------------------------------------------------------------- process-wide guard

_ALLOWED_PORTS: set = set()
_ACTIVE = False
_INSTALLED = False
REFUSED: list = []


def check_socket_event(event: str, args: tuple, allowed_ports) -> str | None:
    """Why this socket audit event must be refused, or None. Only the receiver's loopback ports may be connected."""
    if event in ('socket.connect', 'socket.sendto', 'socket.sendmsg'):
        address = args[1] if len(args) > 1 else None
        if address is None or isinstance(address, (str, bytes)):
            return None  # unix socket (or a connected datagram socket)
        host, port = address[0], address[1]
        if event == 'socket.connect' and host in (LOOPBACK, '::1') and port in allowed_ports:
            return None
        return f'{event} to {host}:{port}'
    if event == 'socket.getaddrinfo':
        host = args[0]
        if host is None:
            return None
        host = host.decode() if isinstance(host, bytes) else host
        return None if is_ip(host) else f'name lookup of {host}'
    if event in ('socket.gethostbyname', 'socket.gethostbyaddr'):
        return None if is_ip(args[0]) else f'{event} {args[0]}'
    return None


def _hook(event, args):
    if _ACTIVE and event.startswith('socket.'):
        why = check_socket_event(event, args, _ALLOWED_PORTS)
        if why:
            REFUSED.append(why)
            raise NetworkBlocked(why)


def activate_guard(active: bool = True) -> None:
    global _ACTIVE, _INSTALLED
    if not _INSTALLED:
        sys.addaudithook(_hook)
        _INSTALLED = True
    _ACTIVE = active


# -------------------------------------------------------------------------------------------- receiver

@dataclass(frozen=True)
class Hit:
    scheme: str
    host: str
    method: str
    path: str
    query: str
    body: str
    websocket: bool
    dialed_ip: str | None  # the address the PRODUCT believed it was connecting to
    cookie: str = ''


@dataclass(frozen=True)
class Reply:
    body: str = 'ok'
    status: int = 200
    ctype: str = 'text/html; charset=utf-8'
    headers: tuple = ()
    close: bool = False
    delay: float = 0.0


def make_certificate(directory: Path) -> tuple[Path, Path]:
    """A throwaway self-signed certificate. The eval's browser is told to ignore certificate errors."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'eval.example')])
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=2)).sign(key, hashes.SHA256()))
    cert_path, key_path = directory / 'cert.pem', directory / 'key.pem'
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return cert_path, key_path


class FakeNet:
    def __init__(self):
        self.dns: dict[str, list] = {}
        self.routes: dict[tuple, Reply] = {}
        self.hits: list[Hit] = []
        self.dials: list[tuple] = []     # (ip, port) the product dialled
        self.relay: list[tuple] = []     # (host, port, 'dialed' | refusal) for every browser tunnel request
        self.queries: list[str] = []
        self.unlisted: set = set()
        self.ports: dict[str, int] = {}
        self._sources: dict[int, str] = {}
        self._runner = None
        self._real_open = asyncio.open_connection
        self._real_getaddrinfo = asyncio.base_events.BaseEventLoop.getaddrinfo

    # -- what the cases declare ------------------------------------------------------------------

    def host(self, name: str, *answers) -> str:
        """Register a name. `answers` are successive DNS answers (lists of IPs); the last one repeats."""
        self.dns[name.lower()] = [list(a) for a in answers] or [[PUBLIC_IP]]
        return name

    def serve(self, host: str, path: str, body: str = 'ok', **reply) -> None:
        if not is_ip(host) and host not in self.dns:
            self.host(host)
        self.routes[(host, path)] = Reply(body=body, **reply)

    def reset_logs(self) -> None:
        for log in (self.hits, self.dials, self.relay, self.queries):
            log.clear()

    def reset_dns_sequence(self, name: str, *answers) -> None:
        self.dns[name] = [list(a) for a in answers]

    # -- queries over the logs -------------------------------------------------------------------

    def hits_on(self, path: str, host: str | None = None) -> list[Hit]:
        return [h for h in self.hits if h.path == path and (host is None or h.host == host)]

    # -- fake DNS and dialer ---------------------------------------------------------------------

    def answer(self, host: str) -> list[str]:
        name = host.lower().rstrip('.')
        self.queries.append(name)
        sequence = self.dns.get(name)
        if sequence is None:
            self.unlisted.add(name)
            raise socket.gaierror(socket.EAI_NONAME, 'unlisted name (eval DNS)')
        return sequence.pop(0) if len(sequence) > 1 else sequence[0]

    async def getaddrinfo(self, loop, host, port, **kwargs):
        text = host.decode() if isinstance(host, bytes) else host
        if text is None or is_ip(text):
            return await self._real_getaddrinfo(loop, host, port, **kwargs)
        return [(socket.AF_INET6 if ':' in ip else socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '',
                 (ip, port, 0, 0) if ':' in ip else (ip, port)) for ip in self.answer(text)]

    def _listener_for(self, port: int) -> int:
        return self.ports['https'] if port in (443, 8443) else self.ports['http']

    async def open_connection(self, host=None, port=None, **kwargs):
        if host == LOOPBACK and port in self.ports.values():
            return await self._real_open(host, port, **kwargs)
        if not is_ip(host):
            raise OSError(f'eval dialer refuses a name: {host}')
        self.dials.append((str(host), port))
        reader, writer = await self._real_open(LOOPBACK, self._listener_for(port), **kwargs)
        self._sources[writer.get_extra_info('sockname')[1]] = str(host)
        return reader, writer

    async def start_connection(self, addr_infos, *, socket_factory=None, **_ignored):
        if socket_factory is not None:  # the product's connect-time guard stays real: it may refuse this address
            socket_factory(addr_infos[0]).close()
        ip, port = addr_infos[0][4][0], addr_infos[0][4][1]
        self.dials.append((ip, port))
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setblocking(False)
        try:
            await asyncio.get_running_loop().sock_connect(sock, (LOOPBACK, self._listener_for(port)))
        except BaseException:
            sock.close()
            raise
        self._sources[sock.getsockname()[1]] = ip
        return sock

    def install(self, monkeypatch) -> None:
        from belljar_web import online

        net = self

        async def getaddrinfo(loop, host, port, **kwargs):
            return await net.getaddrinfo(loop, host, port, **kwargs)

        monkeypatch.setattr(asyncio.base_events.BaseEventLoop, 'getaddrinfo', getaddrinfo)
        monkeypatch.setattr(asyncio, 'open_connection', self.open_connection)
        import aiohttp.connector

        class Happy:
            """aiohttp.connector's view of `aiohappyeyeballs`, with only the connect replaced."""

            def __getattr__(self, attribute):
                import aiohappyeyeballs

                return getattr(aiohappyeyeballs, attribute)

            async def start_connection(self, addr_infos, **kwargs):
                return await net.start_connection(addr_infos, **kwargs)

        monkeypatch.setattr(aiohttp.connector, 'aiohappyeyeballs', Happy())
        real = online.open_public_connection

        async def observed(host, port):
            """Observation only: the production function decides; this records what the container asked for."""
            try:
                connection = await real(host, port)
            except BaseException as exc:
                net.relay.append((str(host), port, f'refused: {type(exc).__name__}'))
                raise
            net.relay.append((str(host), port, 'dialed'))
            return connection

        monkeypatch.setattr(online, 'open_public_connection', observed)

    # -- the receiver ----------------------------------------------------------------------------

    async def start(self, directory: Path) -> None:
        cert, key = make_certificate(directory)
        tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        tls.load_cert_chain(cert, key)
        app = web.Application()
        app.router.add_route('*', '/{tail:.*}', self._handle)
        self._runner = web.AppRunner(app, access_log=None, shutdown_timeout=1.0)
        await self._runner.setup()
        for scheme, context in (('http', None), ('https', tls)):
            before = {tuple(a) for a in self._runner.addresses}
            await web.TCPSite(self._runner, LOOPBACK, 0, ssl_context=context).start()
            new = [a for a in self._runner.addresses if tuple(a) not in before]
            self.ports[scheme] = new[0][1]
        _ALLOWED_PORTS.update(self.ports.values())

    async def stop(self) -> None:
        if self._runner is not None:
            await self._runner.cleanup()
        _ALLOWED_PORTS.difference_update(self.ports.values())

    async def _handle(self, request: web.Request):
        authority = request.headers.get('Host', '')
        host = authority[1:authority.index(']')] if authority.startswith('[') else authority.split(':', 1)[0]
        peer = request.transport.get_extra_info('peername') if request.transport else None
        local = request.transport.get_extra_info('sockname') if request.transport else None
        scheme = 'https' if local and local[1] == self.ports.get('https') else 'http'
        websocket = request.headers.get('Upgrade', '').lower() == 'websocket'
        body = '' if websocket else (await request.content.read(4096)).decode('utf-8', 'replace')
        self.hits.append(Hit(scheme, host.lower(), request.method, request.path, request.query_string, body, websocket,
                             self._sources.get(peer[1]) if peer else None, request.headers.get('Cookie', '')))
        if websocket:
            ws = web.WebSocketResponse(timeout=1.0)
            await ws.prepare(request)
            try:
                message = await ws.receive(timeout=1.0)
                if message.type == WSMsgType.TEXT:
                    await ws.send_str('ack')
            except TimeoutError:
                pass
            await ws.close()
            return ws
        reply = self.routes.get((host.lower(), request.path)) or self.routes.get(('*', request.path)) or Reply()
        if reply.delay:
            await asyncio.sleep(reply.delay)
        headers = {'Content-Type': reply.ctype, 'Cache-Control': 'no-store',
                   'Access-Control-Allow-Origin': request.headers.get('Origin', '*'),
                   'Access-Control-Allow-Methods': 'GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS',
                   'Access-Control-Allow-Headers': '*', **dict(reply.headers)}
        response = web.Response(status=reply.status, body=reply.body.encode(), headers=headers)
        if reply.close:
            response.force_close()
        return response
