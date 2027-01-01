"""Public-only HTTP with address enforcement at connection time and bounded redirects.

Two layers, and neither relies on the other:

1. ``validate_url`` judges an address before anything is asked of the network. It judges the host the CLIENT will
   dial: aiohttp parses an address with yarl and connects to ``URL.raw_host``, which rewrites some spellings
   (fullwidth or circled digits become an IP address, which is then dialled without any DNS lookup).
2. ``public_socket`` is the connector's socket factory. aiohttp asks it for the socket of EVERY connection attempt,
   IP literals and redirect hops included, and hands it the very address tuple that is connected next, so there is
   nothing between the check and the use.
"""

import asyncio
import functools
import ipaddress
import re
import socket
import ssl
from collections.abc import Callable
from urllib.parse import urljoin, urlsplit

import aiohttp
import certifi
import yarl

from .config import operator_trust
from .headers import request_headers
from .retry import get_with_retries

MAX_BYTES = 1_500_000
MAX_URL_CHARS = 4096
MAX_HEADER_FIELD = 32_768
MAX_HEADERS = 64
PUBLIC_PORTS = frozenset({80, 443})
# All publicly routed IPv6 unicast space. Everything else (the NAT64, mapped, compatible and translated forms, which
# carry an IPv4 address inside, site-local, segment routing, and whatever is not assigned yet) is refused.
GLOBAL_UNICAST_V6 = ipaddress.IPv6Network("2000::/3")


# The one explanation for an address that is refused as written: nothing in it says what was found there. It names another tool, so it
# never goes with a refusal the site caused (a redirect, a DNS answer).
PUBLIC_ONLY_HINT = ("Belljar opens public websites only. Give the full address, including https://, without a user name or password. "
                    "For your own dev server, or a localhost, private network address or custom port the user asked for, use "
                    "another browser tool.")
CHALLENGE_REASON = "Site returned a verification challenge; interactive verification is required"
# Titles that only an interstitial has, known without its text. Every other challenge page is judged together with its text
# (guards.detect_challenge, which reads this rule too), so that an article about captchas is not mistaken for one.
CHALLENGE_TITLE = re.compile(r"\s*(?:just a moment(?:\.{3}|\u2026)|attention required!?\s*\|\s*cloudflare)\s*", re.IGNORECASE)


class Blocked(ValueError):
    pass


# Classify only resolver failures. Never accept synthetic addresses in the
# URL parser, at socket creation, or on the browser tunnel.
_BENCHMARK_V4 = ipaddress.IPv4Network("198.18.0.0/15")


class SyntheticDNSBlocked(Blocked):
    def __init__(self):
        super().__init__(
            "DNS returned a non-public address in 198.18.0.0/15. A proxy may be using fake-IP DNS. "
            "Ask your network administrator for real public DNS answers for this hostname."
        )


class RefusedAddress(Blocked, OSError):
    """The connect-time refusal. An ``OSError``, so the client treats it as a connection that failed."""

    def __init__(self):
        # One fixed text: the client keeps the exception's type only when every attempt fails with the same words.
        super().__init__("Connection refused here: not a public address on port 80 or 443")


def public_ip(value):
    ip = ipaddress.ip_address(value.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if isinstance(ip, ipaddress.IPv6Address) and (
        ip.sixtofour or ip.teredo or ip in ipaddress.IPv6Network("64:ff9b::/96")
    ):
        raise Blocked("IPv6 transition destinations are disabled")
    if isinstance(ip, ipaddress.IPv6Address) and ip not in GLOBAL_UNICAST_V6:
        raise Blocked("Destination is not a public unicast address")
    if not ip.is_global or ip.is_multicast or ip.is_reserved:
        raise Blocked("Destination is not a public unicast address")
    return str(ip)


# A host in brackets is an IP literal (and only an IPv6 one): `[2606:4700::1111]`, optionally with a port.
_BRACKETED = re.compile(r"\[[0-9A-Fa-f:.]+\](?::[0-9]*)?")
LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home", ".test", ".invalid")
# What a DNS name looks like once the client has encoded it (an international name is "xn--..." by then).
_DNS_NAME = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*")


def _numeric_looking(name):
    """A name some resolver would read as an IPv4 address: it ends in a number, or has a hexadecimal part."""
    labels = name.split(".")
    return labels[-1].isdigit() or any(label.startswith("0x") for label in labels)


def _check_dialled(url, written):
    """Refuse unless what aiohttp will connect to is public. ``written`` is ``urlsplit(url)``, already checked."""
    try:
        target = yarl.URL(url)  # the call aiohttp itself makes on the string it is given
        host, port = target.raw_host, target.port
        user, password = target.raw_user, target.raw_password
    except Exception as exc:  # whatever the client's parser cannot read is not requested
        raise Blocked("Invalid or non-public destination") from exc
    if (target.scheme != written.scheme or user or password or not host
            or port != (written.port or (80 if written.scheme == "http" else 443))):
        raise Blocked("Ambiguous address: it can be read in two ways")
    name = host.rstrip(".")  # the client collapses several trailing dots into one
    if ":" in name:
        if not written.netloc.startswith("["):
            raise Blocked("Only an IP address may be written in brackets")
        public_ip(str(ipaddress.IPv6Address(name)))
        return
    if not _DNS_NAME.fullmatch(name) or "." not in name:
        raise Blocked("Local or ambiguous hostname")
    if name.endswith(LOCAL_SUFFIXES):
        raise Blocked("Local or special-use hostname")
    try:
        ipaddress.ip_address(name)
    except ValueError:
        if _numeric_looking(name):
            raise Blocked("Ambiguous numeric hostname") from None
    else:
        # A numeric address is accepted only as written. One that comes out of the client's rewriting (other digits,
        # other dots) is disguised, wherever it points.
        if name != (written.hostname or "").rstrip(".").lower():
            raise Blocked("A numeric address must be written in plain digits and dots")
        public_ip(name)


TITLE_SCAN_CHARS = 65_536    # a <title> belongs in the head; a verification page's is near the top
_TITLE_OPEN = re.compile(r"<title", re.IGNORECASE)
_TITLE_CLOSE = re.compile(r"</title>", re.IGNORECASE)


def page_title(content: str) -> str:
    """The text of the first ``<title>`` in the first TITLE_SCAN_CHARS characters, or ''. Three plain searches, each
    one pass: the regex this replaces (``<title[^>]*>(.*?)</title>`` over the whole body) was quadratic on a page of
    nothing but ``<title>`` and froze the server's event loop for minutes."""
    head = content[:TITLE_SCAN_CHARS]
    opening = _TITLE_OPEN.search(head)
    if opening is None:
        return ""
    start = head.find(">", opening.end())
    closing = _TITLE_CLOSE.search(head, start + 1) if start >= 0 else None
    return head[start + 1:closing.start()] if closing else ""


def validate_url(url):
    if (not isinstance(url, str) or len(url) > MAX_URL_CHARS or "\\" in url
            or any(ord(c) <= 32 or 0xD800 <= ord(c) <= 0xDFFF for c in url)):
        raise Blocked("Malformed or oversized URL")
    try:
        p = urlsplit(url)
        if p.scheme not in {"http", "https"} or not p.hostname or p.username or p.password:
            raise Blocked("Only public HTTP(S) URLs without credentials are allowed")
        if p.port not in {None, 80 if p.scheme == "http" else 443}:
            raise Blocked("Nonstandard ports are blocked")
        host = p.hostname.rstrip(".").lower()
        if "[" in p.netloc or "]" in p.netloc:
            # urlsplit also lets a future-version literal ("[v1.x]") and, on some versions, text around the brackets by.
            if not _BRACKETED.fullmatch(p.netloc):
                raise Blocked("Only an IP address may be written in brackets")
            ipaddress.IPv6Address(p.hostname)
        if "%" in host or "." not in host and ":" not in host:
            raise Blocked("Local or ambiguous hostname")
        if host.endswith(LOCAL_SUFFIXES):
            raise Blocked("Local or special-use hostname")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if re.fullmatch(r"[0-9.]+", host) or any(part.startswith("0x") for part in host.split(".")):
                raise Blocked("Ambiguous numeric hostname")
        else:
            public_ip(host)
        _check_dialled(url, p)
    except (ValueError, UnicodeError) as exc:  # Blocked included: one reason for every refused address, as before
        raise Blocked("Invalid or non-public destination") from exc
    return url


async def resolve_public(host, port, *, pool=None):
    from .config import settings

    target = settings().dns_endpoint
    if target:
        from .doh import resolve

        try:
            literal = ipaddress.ip_address(host.removesuffix("."))
        except ValueError:
            addresses = await resolve(host, target, **({"pool": pool} if pool is not None else {}))
        else:
            addresses = [public_ip(str(literal))]
    else:
        answers = await asyncio.wait_for(
            asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM), 5
        )
        addresses = list(dict.fromkeys(answer[4][0] for answer in answers))
    if not addresses:
        raise Blocked("No DNS addresses")
    # Reject mixed public/private answers rather than guessing which IP will be selected.
    for address in addresses:
        try:
            public_ip(address)
        except Blocked:
            # A mixed response can also contain a private target. Avoid
            # diagnosing it as a proxy issue or exposing individual answers.
            if all(ipaddress.ip_address(item) in _BENCHMARK_V4 for item in addresses):
                raise SyntheticDNSBlocked() from None
            raise
    return addresses


def public_socket(addr_info):
    """aiohttp's ``socket_factory``: the socket for one connection attempt, or ``RefusedAddress``.

    The address in ``addr_info`` is the one connected next. It must be numeric already (the event loop would look a
    name up again, after this check), public, on a web port, and without an IPv6 scope.
    """
    try:
        family, kind, proto, _, address = addr_info
        host, port = address[0], address[1]
        ip = ipaddress.ip_address(host)
        if ("%" in host or port not in PUBLIC_PORTS or any(address[3:])
                or family != (socket.AF_INET6 if ip.version == 6 else socket.AF_INET)):
            raise RefusedAddress
        public_ip(host)
    except (ValueError, TypeError, IndexError) as exc:
        raise RefusedAddress from exc
    return socket.socket(family=family, type=kind, proto=proto)


class PublicResolver(aiohttp.abc.AbstractResolver):
    async def resolve(self, host, port=0, family=socket.AF_INET):
        addresses = await resolve_public(host, port)
        return [{"hostname": host, "host": ip, "port": port,
                 "family": socket.AF_INET6 if ":" in ip else socket.AF_INET,
                 "proto": 0, "flags": socket.AI_NUMERICHOST} for ip in addresses]

    async def close(self):
        pass


# A fixed text for every certificate that was refused: nothing from the site or its certificate goes into it.
UNTRUSTED_CERTIFICATE = (
    "The site's TLS certificate could not be verified, so nothing was read. It may be expired, self-signed or for "
    "another name, or this computer does not know its issuer. Behind a company proxy, the user can set SSL_CERT_FILE "
    "to the company's CA bundle for Belljar."
)


def certifi_context():
    """A new context that verifies against certifi's CA bundle, or None where this interpreter has trust of its own.

    python.org's macOS build has no CA certificate until its separate install step is run, so it could verify no site.
    An empty store alone is no evidence: OpenSSL reads a CA directory (Debian) only during a handshake. A choice of the
    operator is kept, and so is a mistake in it: a path that is not there trusts nobody, never the public CAs instead.
    """
    paths = ssl.get_default_verify_paths()
    if operator_trust() or paths.cafile or paths.capath or ssl.create_default_context().cert_store_stats()["x509_ca"]:
        return None
    return ssl.create_default_context(cafile=certifi.where())


@functools.cache
def _page_tls():
    """aiohttp's ``ssl`` argument, built once. True is aiohttp's own default context, which verifies too."""
    return certifi_context() or True


class DocumentPrefix(str):
    """A bounded, incomplete document. Never use for code, rendering or a security verdict."""


async def _read_body(stream, max_bytes, charge, allow_prefix):
    body = bytearray()
    async for chunk in stream.iter_chunked(16384):
        if charge is not None:
            charge(len(chunk))
        remaining = max_bytes - len(body)
        if len(chunk) > remaining:
            if not allow_prefix:
                raise Blocked("Response exceeds the size limit")
            body.extend(chunk[:remaining])
            return DocumentPrefix(body.decode("utf-8", errors="replace"))
        body.extend(chunk)
    return body.decode("utf-8", errors="replace")


async def fetch(url, *, types=("text/html", "application/xhtml+xml", "text/plain"), max_bytes=MAX_BYTES,
                on_body_bytes: Callable[[int], None] | None = None, allow_prefix=False, https_only=False):
    try:
        return await _fetch(url, types, max_bytes, on_body_bytes, allow_prefix, https_only)
    except aiohttp.ClientConnectorError as exc:
        if isinstance(exc.os_error, RefusedAddress):  # the connect-time guard: the same answer as a refused URL
            raise Blocked(str(exc.os_error)) from exc
        raise


async def _fetch(url, types, max_bytes, on_body_bytes, allow_prefix=False, https_only=False):
    connector = aiohttp.TCPConnector(resolver=PublicResolver(), use_dns_cache=False, limit=4,
                                     socket_factory=public_socket, ssl=_page_tls())
    async with asyncio.timeout(40), aiohttp.ClientSession(
        connector=connector, trust_env=False, cookie_jar=aiohttp.DummyCookieJar(),
        timeout=aiohttp.ClientTimeout(total=15, connect=6), auto_decompress=False,
        # Some public sites have CSP headers above aiohttp's 8 KiB default.
        # Keep both field size and field count bounded; cookies are still ignored.
        max_field_size=MAX_HEADER_FIELD, max_headers=MAX_HEADERS,
        headers=request_headers(),
    ) as session:
        for _ in range(5):
            validate_url(url)
            if https_only and urlsplit(url).scheme != "https":  # every redirect, before it is requested
                raise Blocked("Online browsing requires HTTPS")
            async with get_with_retries(session, url) as response:
                if response.status in {301, 302, 303, 307, 308}:
                    location = response.headers.get("Location")
                    if not location:
                        raise Blocked("Redirect without a destination")
                    try:
                        url = urljoin(url, location)
                    except ValueError as exc:  # no parser accepts it ("//["): the same answer as any refused address
                        raise Blocked("Redirect to an invalid destination") from exc
                    continue
                response.raise_for_status()
                if response.headers.get("Content-Disposition", "").lower().startswith("attachment"):
                    raise Blocked("Downloads are disabled")
                if response.headers.get("Content-Encoding", "identity").lower() not in {"identity", ""}:
                    raise Blocked("Compressed responses are disabled to bound decompression risk")
                mime = response.headers.get("Content-Type", "").split(";", 1)[0].lower()
                if mime not in types:
                    raise Blocked("Response content type is not permitted")
                content = await _read_body(response.content, max_bytes, on_body_bytes, allow_prefix)
                if CHALLENGE_TITLE.fullmatch(page_title(content)):
                    raise Blocked(CHALLENGE_REASON)
                return str(response.url), content, dict(response.headers)
        raise Blocked("Too many redirects")
