"""Opt-in DNS over HTTPS. Only the host process speaks to the pinned resolver."""

import asyncio
import os
import re
import ssl
import sys
from contextlib import nullcontext

import httpcore2

from .network import LOCAL_SUFFIXES, Blocked, certifi_context, public_ip

PROVIDERS = {
    "cloudflare": ("cloudflare-dns.com", "1.1.1.1"),
    "google": ("dns.google", "8.8.8.8"),
    "quad9": ("dns.quad9.net", "9.9.9.9"),
}
_ERROR = "DNS over HTTPS failed. Check the configured resolver and network policy."
_UNTRUSTED = ("DNS over HTTPS failed. The resolver's certificate could not be verified. "
              "Check the configured resolver and any proxy on this network.")
_MEDIA = "application/dns-message"
_LABEL = re.compile(r"[a-zA-Z0-9_-]{1,63}")


def endpoint(value):
    if value == "system":
        return None
    if value in PROVIDERS:
        return PROVIDERS[value]
    if value.startswith("custom:"):
        parts = value.split(":", 2)
        if len(parts) == 3:
            _, host, ip = parts
            host = host.lower()
            if (len(host) <= 253 and "." in host and not host.endswith(LOCAL_SUFFIXES)
                    and host.split(".")[-1].isalpha() and "%" not in ip
                    and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in host.split("."))):
                try:
                    return host, public_ip(ip)
                except ValueError:
                    pass
    raise ValueError("Use system, cloudflare, google, quad9 or custom:hostname:public-IP")


def _decode(query, wire):
    import dns.flags
    import dns.message
    import dns.rcode
    import dns.rdatatype

    reply = dns.message.from_wire(wire)
    if (reply.rcode() != dns.rcode.NOERROR or not query.is_response(reply)
            or reply.flags & dns.flags.TC or reply.question != query.question):
        raise Blocked(_ERROR)
    for rrset in reply.answer:
        if rrset.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
            for record in rrset:
                public_ip(record.address)
    # Ignore unrelated records and glue. Only follow aliases within this answer.
    rrset = reply.resolve_chaining().answer
    return [r.address for r in rrset] if rrset else []


async def _query(session, target, host, kind):
    import dns.message

    name, ip = target
    authority = f"[{ip}]" if ":" in ip else ip
    query = dns.message.make_query(host + ".", kind, id=0)
    # The transport only sees a numeric public address. SNI, certificate
    # verification and HTTP authority all refer to the configured DNS name.
    async with session.stream(
        "POST", f"https://{authority}/dns-query", content=query.to_wire(),
        extensions={"sni_hostname": name},
        headers={"Host": name, "Accept": _MEDIA, "Content-Type": _MEDIA, "Accept-Encoding": "identity"},
    ) as response:
        headers = {k.lower(): v.lower() for k, v in response.headers}
        if (response.status != 200 or headers.get(b"content-type", b"").split(b";")[0].strip() != _MEDIA.encode()
                or headers.get(b"content-encoding", b"identity") != b"identity"):
            raise Blocked(_ERROR)
        wire = bytearray()
        async for chunk in response.aiter_stream():
            if len(wire) + len(chunk) > 65535:
                raise Blocked(_ERROR)
            wire.extend(chunk)
        return _decode(query, bytes(wire))


def _system_ca_directory():
    """Does httpcore2 trust a CA directory (Debian)? OpenSSL reads it only during a handshake, so its certificates are not counted."""
    path = ssl.get_default_verify_paths().openssl_capath
    return os.path.isdir(path) and any(re.fullmatch(r"[0-9a-fA-F]{8}\.\d", name) for name in os.listdir(path))


def new_pool():
    # On macOS httpcore2 asks the system keychain. Elsewhere it looks for the system's CA bundles itself, so certifi is only for a
    # computer where that finds none. Never a shared context: each client sets its own ALPN on it.
    context = None if sys.platform == "darwin" else certifi_context()
    if context and (httpcore2.default_ssl_context().cert_store_stats()["x509_ca"] or _system_ca_directory()):
        context = None
    return httpcore2.AsyncConnectionPool(
        ssl_context=context,
        http2=True, max_connections=4, max_keepalive_connections=2, keepalive_expiry=10, retries=0,
    )


async def resolve(host, target, *, pool=None):
    import dns.exception

    host = host.removesuffix(".")
    if (host.split(".")[-1].isdigit() or len(host) > 253 or "." not in host or host.lower().endswith(LOCAL_SUFFIXES)
            or not all(_LABEL.fullmatch(x) for x in host.split("."))):
        raise Blocked("Invalid DNS name")
    try:
        # No system DNS bootstrap, proxy inheritance, cookies or fallback.
        public_ip(target[1])
        async with asyncio.timeout(5), (new_pool() if pool is None else nullcontext(pool)) as session:
            results = await asyncio.gather(*(_query(session, target, host, k) for k in ("A", "AAAA")),
                                           return_exceptions=True)
        for result in results:
            if isinstance(result, BaseException):
                raise result
        return list(dict.fromkeys(ip for result in results for ip in result))
    except Blocked:
        raise
    except (httpcore2.NetworkError, httpcore2.ProtocolError, httpcore2.TimeoutException,
            OSError, TimeoutError, dns.exception.DNSException, ValueError) as exc:
        untrusted = any(isinstance(e, ssl.SSLCertVerificationError) for e in (exc, exc.__cause__))
        raise Blocked(_UNTRUSTED if untrusted else _ERROR) from None
