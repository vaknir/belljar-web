"""The static fetch path (render=false, and every script it downloads) never connects to a non-public address.

The client (aiohttp, through yarl) rewrites a host before it dials it: fullwidth, circled or superscript digits become
an IP address, which is then connected to without any DNS lookup. So the tests record what is dialled at the lowest
point there is, ``loop.sock_connect``: only the one stand-in for a public address is connected, to this module's own
server on loopback; every other target is recorded and refused WITHOUT connecting.

Hosts are written as escapes: several of them look like ordinary digits and dots.
"""

import asyncio
import functools
import ipaddress
import socket

import pytest
import yarl

from belljar_web import analysis, network, server
from belljar_web.network import Blocked, validate_url

PUBLIC = '93.184.216.34'       # a globally routable LABEL for the fake DNS; never really dialled
PUBLIC_V6 = '2606:4700::1111'
START = 'http://public.example/'


class Wire:
    def __init__(self):
        self.dials = []            # every address a socket was asked to connect to
        self.lookups = []
        self.requests = []         # (Host header, request target) that reached the stand-in server
        self.routes = {}
        self.names = {'public.example': [PUBLIC]}
        self.port = None

    def private_dials(self):
        return [dial for dial in self.dials
                if not ipaddress.ip_address(dial[0]).is_global or ipaddress.ip_address(dial[0]).is_multicast]

    def redirect(self, location, path='/'):
        # The Location goes out as raw UTF-8, as a hostile server would send it.
        self.routes[path] = (b'HTTP/1.1 302 Found\r\nLocation: ' + location.encode() +
                             b'\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')

    def page(self, body, path='/'):
        data = body.encode()
        self.routes[path] = (b'HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: '
                             + str(len(data)).encode() + b'\r\nConnection: close\r\n\r\n' + data)

    async def serve(self, reader, writer):
        head = (await reader.readuntil(b'\r\n\r\n')).decode('utf-8', 'replace')
        lines = head.split('\r\n')
        target = lines[0].split(' ')[1]
        host = next((line.split(':', 1)[1].strip() for line in lines if line.lower().startswith('host:')), '')
        self.requests.append((host, target))
        writer.write(self.routes.get(target, b'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'))
        await writer.drain()
        writer.close()


@pytest.fixture
async def wire(monkeypatch):
    net = Wire()
    listener = await asyncio.start_server(net.serve, '127.0.0.1', 0)
    net.port = listener.sockets[0].getsockname()[1]
    loop = asyncio.get_running_loop()
    real_connect, real_lookup = loop.sock_connect, loop.getaddrinfo

    async def sock_connect(sock, address):
        net.dials.append((address[0], address[1]))
        if address[0] in (PUBLIC, PUBLIC_V6, '8.8.8.8') and address[1] in (80, 443) and sock.family == socket.AF_INET:
            return await real_connect(sock, ('127.0.0.1', net.port))
        raise OSError('test recorder: not connected')

    async def getaddrinfo(host, port, **kwargs):
        net.lookups.append(host)
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if host.rstrip('.') not in net.names:
                raise socket.gaierror(socket.EAI_NONAME, 'unlisted name (test DNS)') from None
            return [(socket.AF_INET6 if ':' in ip else socket.AF_INET, socket.SOCK_STREAM, 6, '',
                     (ip, port, 0, 0) if ':' in ip else (ip, port)) for ip in net.names[host.rstrip('.')]]
        return await real_lookup(host, port, **kwargs)

    monkeypatch.setattr(loop, 'sock_connect', sock_connect)
    monkeypatch.setattr(loop, 'getaddrinfo', getaddrinfo)
    try:
        yield net
    finally:
        listener.close()
        await listener.wait_closed()


@pytest.fixture
def no_url_check(monkeypatch):
    """The URL check switched off, so that only the connect-time guard stands."""
    monkeypatch.setattr(network, 'validate_url', lambda url: url)


async def attempt(url):
    try:
        await network.fetch(url)
    except Exception as exc:  # noqa: BLE001 - the assertion is about the dials, whatever the client raised
        return exc
    return None


# Each is the HOST part of an address that must never be dialled. Several only become an address after the client's
# own rewriting.
HOSTILE_HOSTS = {
    'fullwidth digits': '\uff11\uff12\uff17.0.0.1',
    'fullwidth tail, metadata': '169.254.169.\uff12\uff15\uff14',
    'fullwidth tail, lan': '\uff11\uff19\uff12.168.1.1',
    'circled digits': '\u2460\u2461\u2466.0.0.1',
    'superscript digits': '\xb9\xb2\u2077.0.0.1',
    'subscript digits': '\u2081\u2082\u2087.0.0.1',
    'local suffix behind a fullwidth dot': 'printer.foo\uff0elocal',
    'a character no host name has': 'exa$mple.com',
    'math bold digits': '\U0001d7cf\U0001d7d0\U0001d7d5.0.0.1',
    'segmented digits': '\U0001fbf1\U0001fbf2\U0001fbf7.0.0.1',
    'two-digit circled number': '\u2469.0.0.1',
    'digit with full stop': '12\u248e0.0.1',
    'ideographic dots': '127\u30020\u30020\u30021',
    'ideographic trailing dot': '127.0.0.1\u3002',
    'fullwidth trailing dot': '127.0.0.1\uff0e',
    'halfwidth trailing dot': '127.0.0.1\uff61',
    'fullwidth all, two trailing dots': '\uff11\uff12\uff17.0.0.1..',
    'one dot leader': '127\u20240.0.1',
    'ascii trailing dot': '127.0.0.1.',
    'percent digits': '%31%32%37.0.0.1',
    'percent dots': '127%2e0%2e0%2e1',
    'percent fullwidth': '%EF%BC%91%EF%BC%92%EF%BC%97.0.0.1',
    'decimal': '2130706433',
    'octal single': '017700000001',
    'octal dotted': '0177.0.0.1',
    'hex single': '0x7f000001',
    'hex dotted': '0x7f.0x0.0x0.0x1',
    'hex upper': '0X7F.0.0.1',
    'hex fullwidth x': '0\uff587f.0.0.1',
    'short two': '127.1',
    'short three': '127.0.1',
    'zero': '0',
    'zero dotted': '0.0.0.0',
    'fullwidth decimal': '\uff12\uff11\uff13\uff10\uff17\uff10\uff16\uff14\uff13\uff13',
    'fullwidth short': '\uff11\uff12\uff17.1',
    'fullwidth octal': '\uff10177.0.0.1',
    'loopback': '127.0.0.1',
    'lan': '192.168.1.1',
    'shared': '100.100.100.200',
    'v6 loopback': '[::1]',
    'v6 unspecified': '[::]',
    'v4 mapped': '[::ffff:127.0.0.1]',
    'v4 mapped hex': '[::ffff:a9fe:a9fe]',
    'v4 compatible': '[::127.0.0.1]',
    'v4 translated': '[::ffff:0:7f00:1]',
    'nat64 well known': '[64:ff9b::7f00:1]',
    'nat64 local use': '[64:ff9b:1::a9fe:a9fe]',
    '6to4': '[2002:7f00:1::1]',
    'teredo': '[2001:0:4136:e378:8000:63bf:3fff:fdd2]',
    'link local': '[fe80::1]',
    'link local zone': '[fe80::1%25en0]',
    'unique local': '[fd00::1]',
    'site local': '[fec0::1]',
    'segment routing': '[5f00::1]',
    'fullwidth localhost': '\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54',
    'ideographic localhost dot': 'localhost\u3002',
    'fullwidth local suffix': 'printer\uff0elocal',
    'name ending in a number': 'a.b.1',
}


@pytest.mark.parametrize('host', HOSTILE_HOSTS.values(), ids=HOSTILE_HOSTS.keys())
@pytest.mark.parametrize('scheme', ['http', 'https'])
def test_url_check_refuses_a_hostile_host(scheme, host):
    with pytest.raises(Blocked):
        validate_url(f'{scheme}://{host}/x')


@pytest.mark.parametrize('host', HOSTILE_HOSTS.values(), ids=HOSTILE_HOSTS.keys())
async def test_direct_address_dials_nothing_private(wire, host):
    error = await attempt(f'http://{host}/secret')
    assert isinstance(error, Blocked), repr(error)
    assert wire.dials == []


@pytest.mark.parametrize('host', HOSTILE_HOSTS.values(), ids=HOSTILE_HOSTS.keys())
async def test_redirect_from_a_public_page_dials_nothing_private(wire, host):
    wire.redirect(f'http://{host}/secret')
    error = await attempt(START)
    assert error is not None
    assert wire.dials == [(PUBLIC, 80)]
    assert wire.requests == [('public.example', '/')]


@pytest.mark.parametrize('host', HOSTILE_HOSTS.values(), ids=HOSTILE_HOSTS.keys())
async def test_script_address_of_a_public_page_dials_nothing_private(wire, host):
    wire.page(f'<html><script src="http://{host}/x.js"></script></html>')
    final_url, html, headers = await network.fetch(START)
    del wire.dials[:]
    report = await analysis.inspect(final_url, html, headers)
    assert wire.dials == []
    assert report['complete'] is False and report['decision'] == 'text_only'
    assert [s['reason'] for s in report['scripts']] == ['script_fetch_blocked_or_failed']


async def test_the_fetch_tool_reports_a_rewritten_address_as_blocked(wire):
    result = await server.page('http://\uff11\uff12\uff17.0.0.1/')
    assert result['status'] == 'blocked' and wire.dials == []


@pytest.mark.parametrize('host', ['\uff18.8.8.8', '8.8.8\u30028', '\u2467.8.8.8', '8.8.8.\u2467\u3002'], ids=ascii)
def test_a_disguised_spelling_of_a_public_address_is_refused_too(host):
    with pytest.raises(Blocked):
        validate_url(f'http://{host}/')


def test_search_results_do_not_offer_a_rewritten_address():
    for host in ('\uff11\uff12\uff17.0.0.1', '\u2460\u2461\u2466.0.0.1', '169.254.169.\uff12\uff15\uff14'):
        assert server.search_address(f'http://{host}/x') is None


def test_wrapped_text_keeps_no_link_to_a_rewritten_address():
    out = analysis.to_markdown('<a href="http://\uff11\uff12\uff17.0.0.1/admin">here</a>', 'https://ex.example/')
    assert out['markdown'] == 'here'


# ------------------------------------------------------------------------- the connect-time guard, URL check off

# Hosts the client itself would still dial or look up. (It rejects "127.1" and friends by itself.)
CLIENT_DIALS = ['127.0.0.1', '\uff11\uff12\uff17.0.0.1', '\u2460\u2461\u2466.0.0.1', '169.254.169.\uff12\uff15\uff14',
                '\uff11\uff19\uff12.168.1.1', '10.0.0.1', '100.100.100.200', '[::1]', '[::ffff:127.0.0.1]', '[::127.0.0.1]',
                '[64:ff9b::7f00:1]', '[64:ff9b:1::a9fe:a9fe]', '[fe80::1]', '[fd00::1]', '[fec0::1]', '0.0.0.0']


@pytest.mark.parametrize('host', CLIENT_DIALS, ids=ascii)
async def test_without_the_url_check_a_literal_address_is_still_never_dialled(wire, no_url_check, host):
    error = await attempt(f'http://{host}/secret')
    assert isinstance(error, Blocked), repr(error)
    assert 'not a public' in str(error)
    assert wire.dials == [] and wire.lookups == []   # a literal never reaches the resolver


@pytest.mark.parametrize('host', CLIENT_DIALS, ids=ascii)
async def test_without_the_url_check_a_redirect_is_still_never_followed_inwards(wire, no_url_check, host):
    wire.redirect(f'http://{host}/secret')
    error = await attempt(START)
    assert isinstance(error, Blocked), repr(error)
    assert wire.dials == [(PUBLIC, 80)]


async def test_without_the_url_check_every_redirect_hop_is_checked(wire, no_url_check):
    wire.redirect('http://public.example/two')
    wire.redirect('http://public.example/three', path='/two')
    wire.redirect('http://127.0.0.1/secret', path='/three')
    error = await attempt(START)
    assert isinstance(error, Blocked), repr(error)
    assert wire.dials == [(PUBLIC, 80)] * 3
    assert [target for _, target in wire.requests] == ['/', '/two', '/three']


async def test_without_the_url_check_and_the_resolver_check_the_address_is_still_never_dialled(wire, monkeypatch,
                                                                                               no_url_check):
    async def resolve(self, host, port=0, family=socket.AF_INET):
        return [{'hostname': host, 'host': '10.0.0.5', 'port': port, 'family': socket.AF_INET, 'proto': 0,
                 'flags': socket.AI_NUMERICHOST}]

    monkeypatch.setattr(network.PublicResolver, 'resolve', resolve)
    error = await attempt('http://inward.example/secret')
    assert isinstance(error, Blocked), repr(error)
    assert wire.dials == []


async def test_without_the_url_check_a_nonstandard_port_is_still_never_dialled(wire, no_url_check):
    error = await attempt('http://public.example:8080/')
    assert isinstance(error, Blocked), repr(error)
    assert wire.dials == []


@pytest.mark.parametrize('address', [
    ('internal-name', 80), ('127.1', 80), ('2130706433', 80), ('0177.0.0.1', 80), ('', 80),
    ('fe80::1%en0', 80, 0, 0), ('2606:4700::1111%en0', 80, 0, 0), ('2606:4700::1111', 80, 0, 4),
])
def test_the_socket_factory_accepts_only_a_plain_numeric_address(address):
    """A name here would be resolved AGAIN by the event loop, after the check."""
    family = socket.AF_INET6 if len(address) == 4 else socket.AF_INET
    with pytest.raises(OSError):
        network.public_socket((family, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', address))


@pytest.mark.parametrize('family,address', [
    (socket.AF_INET, ('8.8.8.8', 443)), (socket.AF_INET, (PUBLIC, 80)),
    (socket.AF_INET6, (PUBLIC_V6, 443, 0, 0)),
])
def test_the_socket_factory_makes_a_socket_for_a_public_address(family, address):
    made = network.public_socket((family, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', address))
    try:
        assert made.family == family and made.type & socket.SOCK_STREAM
    finally:
        made.close()


def test_the_socket_factory_refuses_a_family_that_is_not_the_address_s():
    for family, address in ((socket.AF_UNIX, ('8.8.8.8', 80)), (socket.AF_INET6, ('8.8.8.8', 80, 0, 0)),
                            (socket.AF_INET, (PUBLIC_V6, 80))):
        with pytest.raises(OSError):
            network.public_socket((family, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', address))


async def test_every_connect_of_the_static_path_was_approved_by_the_factory(wire, monkeypatch):
    """Fails loudly if a library upgrade connects a socket without asking the factory."""
    approved = []
    real = network.public_socket

    def spy(addr_info):
        made = real(addr_info)
        approved.append((addr_info[4][0], addr_info[4][1]))
        return made

    monkeypatch.setattr(network, 'public_socket', spy)
    wire.redirect('http://public.example/two')
    wire.page('<p>done</p>', path='/two')
    final_url, content, _ = await network.fetch(START)
    assert final_url == 'http://public.example/two' and 'done' in content
    assert wire.dials == approved == [(PUBLIC, 80)] * 2


@pytest.fixture
async def real_listener():
    """No recorder: the real aiohttp, happy-eyeballs and event-loop connect against our own server on loopback, which
    here stands for a non-public destination. Fails loudly if an upgrade stops calling the socket factory."""
    hits = []

    async def serve(reader, writer):
        hits.append((await reader.readuntil(b'\r\n\r\n')).split(b'\r\n')[0])
        writer.write(b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecret')
        await writer.drain()
        writer.close()

    listener = await asyncio.start_server(serve, '127.0.0.1', 0)
    try:
        yield listener.sockets[0].getsockname()[1], hits
    finally:
        listener.close()
        await listener.wait_closed()


@pytest.mark.parametrize('host', ['127.0.0.1', '\uff11\uff12\uff17.0.0.1'], ids=ascii)
async def test_the_real_client_is_refused_a_loopback_server(real_listener, no_url_check, host):
    port, hits = real_listener
    error = await attempt(f'http://{host}:{port}/secret')
    assert isinstance(error, Blocked) and 'not a public' in str(error), repr(error)
    await asyncio.sleep(0.05)
    assert hits == []


async def test_the_same_fetch_reaches_the_loopback_server_once_the_guard_is_switched_off(real_listener, monkeypatch,
                                                                                       no_url_check):
    """Not vacuous: the listener really is reachable, and the guard is what kept the fetch away."""
    port, hits = real_listener
    monkeypatch.setattr(network, 'public_ip', lambda value: str(value))
    monkeypatch.setattr(network, 'PUBLIC_PORTS', frozenset({port}))
    _, content, _ = await network.fetch(f'http://127.0.0.1:{port}/secret')
    assert content == 'secret' and hits == [b'GET /secret HTTP/1.1']


# ------------------------------------------------------------------------------------------------ the whole of Unicode

PRIVATE_TARGETS = ('127.0.0.1', '10.0.0.1', '169.254.169.254', '192.168.1.1', '100.100.100.200', '172.16.31.254',
                   '0.0.0.0', '127.1', '2130706433', '017700000001')


@functools.cache
def rewritten_to_digits_or_dots():
    """{character: what the client turns it into}, for every non-ASCII code point whose rewriting is digits and dots.
    Asked of the client's own parser, so a new library version is swept with its own mapping."""
    found = {}
    for code in range(128, 0x110000):
        if 0xD800 <= code <= 0xDFFF:
            continue
        char = chr(code)
        try:
            host = yarl.URL(f'http://a{char}a/').raw_host
        except (ValueError, UnicodeError):
            continue
        if len(host) > 2 and host[0] == host[-1] == 'a' and set(host[1:-1]) <= set('0123456789.'):
            found[char] = host[1:-1]
    return found


def sweep_hosts():
    for char, mapped in rewritten_to_digits_or_dots().items():
        used = False
        for target in PRIVATE_TARGETS:
            if mapped in target:
                used = True
                yield char, target.replace(mapped, char, 1)
                yield char, target.replace(mapped, char)
        if not used:                       # "12." and friends: put it where an address would still come out
            yield char, f'10.{char}.0.1'
            yield char, f'{char}0.0.1'
        yield char, f'127.0.0.1{char}'     # as a trailing character


def test_the_sweep_finds_the_known_rewritings():
    found = rewritten_to_digits_or_dots()
    assert {'\uff11': '1', '\u2460': '1', '\xb9': '1', '\u3002': '.', '\uff0e': '.', '\uff61': '.'}.items() <= found.items()
    assert len(found) > 150


def test_unicode_sweep_the_url_check_refuses_or_the_client_dials_a_public_address():
    checked, bad = 0, []
    for char, host in sweep_hosts():
        checked += 1
        url = f'http://{host}/'
        try:
            validate_url(url)
        except Blocked:
            continue
        dialled = yarl.URL(url).raw_host.rstrip('.')
        try:
            if not ipaddress.ip_address(dialled).is_global:
                bad.append((ascii(char), ascii(host), dialled))
        except ValueError:
            if dialled.rsplit('.', 1)[-1].isdigit() or dialled.rsplit('.', 1)[-1].startswith('0x'):
                bad.append((ascii(char), ascii(host), dialled))
    assert checked > 500 and bad == []


async def test_unicode_sweep_without_the_url_check_nothing_private_is_dialled(wire, no_url_check):
    for _, host in sweep_hosts():
        await attempt(f'http://{host}/')
    # Some rewritings spell a public address (a trailing digit added to "127.0.0.1" does not, "3.0.0.1" does). Without
    # the URL check those may be dialled; nothing else may.
    assert wire.private_dials() == []


# ------------------------------------------------------------------------------------------- legitimate destinations

LEGITIMATE = [
    'http://8.8.8.8/', 'https://1.1.1.1/dns-query?x=1', 'http://93.184.216.34./', 'http://[2606:4700::1111]/',
    'https://[2001:4860:4860::8888]:443/path', 'http://[::ffff:8.8.8.8]/', 'https://example.com./a',
    'https://EXAMPLE.com/A', 'https://a_b.example.com/', 'https://r3---sn-ab5l6nzr.googlevideo.com/v',
    'https://xn--bcher-kva.de/', 'https://b\xfccher.de/', 'https://stra\xdfe.de/', 'https://m\xfcnchen.de/stadt',
    'https://\u05d3\u05d5\u05d2\u05de\u05d4.\u05d9\u05e9\u05e8\u05d0\u05dc/',
    'https://he.wikipedia.org/wiki/\u05d9\u05e8\u05d5\u05e9\u05dc\u05d9\u05dd',
    'https://\u05d5\u05d5\u05d9\u05e7\u05d9.example.co.il/', 'https://\u4f8b\u3048.jp/', 'https://i\u2764.ws/',
    'https://1.example.com/', 'https://123.example/', 'https://x0.example.com/',
]


@pytest.mark.parametrize('url', LEGITIMATE, ids=ascii)
def test_legitimate_addresses_are_still_accepted(url):
    assert validate_url(url) == url


@pytest.mark.parametrize('url,asked,host_header', [
    ('http://b\xfccher.de/', 'xn--bcher-kva.de', 'xn--bcher-kva.de'),
    ('http://\u05d3\u05d5\u05d2\u05de\u05d4.\u05d9\u05e9\u05e8\u05d0\u05dc/', 'xn--6dbbec0c.xn--4dbrk0ce',
     'xn--6dbbec0c.xn--4dbrk0ce'),
])
async def test_an_internationalised_name_is_fetched(wire, url, asked, host_header):
    wire.names[asked] = [PUBLIC]
    wire.page('<p>shalom</p>')
    _, content, _ = await network.fetch(url)
    assert 'shalom' in content and wire.lookups == [asked]
    assert wire.requests == [(host_header, '/')] and wire.dials == [(PUBLIC, 80)]


@pytest.mark.parametrize('url,dial', [('http://8.8.8.8/', ('8.8.8.8', 80))])
async def test_a_public_ipv4_literal_is_dialled(wire, url, dial):
    wire.page('<p>ok</p>')
    _, content, _ = await network.fetch(url)
    assert 'ok' in content and wire.dials == [dial] and wire.lookups == []


async def test_a_public_ipv6_literal_is_dialled(wire):
    error = await attempt(f'http://[{PUBLIC_V6}]/')   # the recorder does not connect an IPv6 socket
    assert not isinstance(error, Blocked)
    assert wire.dials == [(PUBLIC_V6, 80)]


@pytest.mark.parametrize('address', ['198.18.0.0', '198.18.128.9', '198.18.128.16', '198.19.255.255'])
async def test_fake_ip_dns_hint_only_for_resolved_addresses(wire, address, monkeypatch):
    monkeypatch.setenv('HTTPS_PROXY', 'http://127.0.0.1:8080')
    wire.names['public.example'] = [address]
    error = await attempt('https://public.example/private?value=secret')
    assert isinstance(error, network.SyntheticDNSBlocked)
    assert 'fake-IP DNS' in str(error) and 'real public DNS' in str(error)
    assert 'public.example' not in str(error) and 'secret' not in str(error)
    for host in [address, f'[::ffff:{address}]']:
        error = await attempt(f'https://{host}/')
        assert isinstance(error, Blocked) and 'fake-IP' not in str(error)
    with pytest.raises(network.RefusedAddress):
        network.public_socket((socket.AF_INET, socket.SOCK_STREAM, 6, '', (address, 443)))
    assert wire.dials == []


@pytest.mark.parametrize('other', [PUBLIC, '127.0.0.1', '169.254.169.254', '::1', '10.0.0.1'])
@pytest.mark.parametrize('reverse', [True, False])
async def test_mixed_synthetic_dns_is_never_a_proxy_exception(wire, other, reverse):
    answers = [other, '198.18.128.9']
    wire.names['public.example'] = answers[::-1] if reverse else answers
    error = await attempt(START)
    assert isinstance(error, Blocked) and 'fake-IP' not in str(error)
    assert wire.dials == []


@pytest.mark.parametrize('host', ['198.19.0.1', 'synthetic.example'])
async def test_synthetic_redirect_never_dials_second_hop(wire, host):
    wire.names['synthetic.example'] = ['198.18.128.9', '198.19.0.1']
    wire.redirect(f'https://{host}/')
    error = await attempt(START)
    assert isinstance(error, Blocked)
    assert isinstance(error, network.SyntheticDNSBlocked) == (host == 'synthetic.example')
    assert wire.dials == [(PUBLIC, 80)]


async def test_synthetic_answers_block_reader_feed_and_tunnel(wire, monkeypatch, tmp_path):
    import runpy
    from dataclasses import replace
    from pathlib import Path

    from belljar_web import online

    monkeypatch.setattr(server, 'SETTINGS', replace(server.SETTINGS, reader=True))
    wire.names['public.example'] = ['198.18.128.9']
    wire.names['raw.githubusercontent.com'] = ['198.18.128.16']
    url = 'https://public.example/'
    for result in [await server.fetch(url, render=False), await server.research(url)]:
        assert result['status'] == 'blocked'
        assert 'fake-IP DNS' in result['reason']
    with pytest.raises(network.SyntheticDNSBlocked):
        await online.open_public_connection('public.example', 443)
    script = runpy.run_path(str(Path(__file__).parents[1] / 'scripts/update-feeds.py'))
    update = script['update_retire']
    monkeypatch.setitem(update.__globals__, 'STATE', tmp_path)
    feed = tmp_path / 'retire-feed.json'
    feed.write_text('last good feed')
    with pytest.raises(network.SyntheticDNSBlocked):
        await update()
    assert feed.read_text() == 'last good feed'
    assert wire.dials == []
    wire.names['public.example'] = [PUBLIC]
    wire.page('<p>restored</p>')
    assert 'restored' in (await network.fetch(START))[1]
    assert wire.dials == [(PUBLIC, 80)]


def test_retire_command_reports_synthetic_dns_without_traceback(monkeypatch):
    import runpy
    import sys
    from pathlib import Path

    async def synthetic(self, host, port, **kwargs):
        assert host == 'raw.githubusercontent.com'
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('198.18.128.9', port))]

    script = Path(__file__).parents[1] / 'scripts/update-feeds.py'
    monkeypatch.setattr(asyncio.BaseEventLoop, 'getaddrinfo', synthetic)
    monkeypatch.setattr(sys, 'argv', [str(script), 'retire'])
    with pytest.raises(SystemExit) as error:
        runpy.run_path(str(script), run_name='__main__')
    assert str(error.value.code) == f"Feed update blocked. {network.SyntheticDNSBlocked()}"


@pytest.mark.parametrize('unsafe', ['127.0.0.1', '198.18.0.4', '169.254.169.254', '::1'])
async def test_doh_redirect_checks_the_new_answer(wire, monkeypatch, unsafe):
    from belljar_web import config, doh

    monkeypatch.setenv(config.DNS, 'google')
    config.reset()
    answers = iter([[PUBLIC], [PUBLIC, unsafe]])

    async def resolve(host, target):
        assert host == 'public.example'
        return next(answers)

    monkeypatch.setattr(doh, 'resolve', resolve)
    wire.redirect('https://public.example/next')
    assert isinstance(await attempt(START), Blocked)
    assert wire.lookups == []
    assert wire.dials == [(PUBLIC, 80)]


async def test_invalid_proxy_exception_blocks_before_network(wire, monkeypatch):
    from belljar_web import config

    monkeypatch.setenv('BELLJAR_ALLOWED_PROXY_CIDRS', '198.18.0.0/15')
    config.reset()
    with pytest.raises(config.ConfigError, match='unknown setting'):
        await network.fetch(START)
    assert not wire.dials and not wire.lookups
