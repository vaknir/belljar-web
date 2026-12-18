"""Real TLS and HTTP/2 using only a temporary loopback server and test trust root."""

import asyncio
import datetime
import ssl

import dns.message
import dns.rrset
import h2.config
import h2.connection
import h2.events
import httpcore2
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from belljar_web import doh, network


@pytest.fixture
def contexts(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "dns.example")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("dns.example")]), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    path = tmp_path / "test.pem"
    path.write_bytes(
        cert.public_bytes(pem)
        + key.private_bytes(
            pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.set_alpn_protocols(["h2"])
    server.load_cert_chain(path)
    client = ssl.create_default_context(cadata=cert.public_bytes(pem).decode())
    return server, client


@pytest.mark.parametrize("case", ["ok", "wrong-name", "redirect", "oversize", "ipv6"])
async def test_authenticated_transport(contexts, case, monkeypatch):
    server, client = contexts
    sni, requests, dials = [], [], []
    server.set_servername_callback(lambda sock, name, ctx: sni.append(name))
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.setenv(key, "http://127.0.0.1:1")

    async def handler(reader, writer):
        conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=False)
        )
        conn.initiate_connection()
        writer.write(conn.data_to_send())
        data = bytearray()
        try:
            while chunk := await reader.read(65536):
                for event in conn.receive_data(chunk):
                    if isinstance(event, h2.events.RequestReceived):
                        requests.append(dict(event.headers))
                    if isinstance(event, h2.events.DataReceived):
                        data.extend(event.data)
                    if isinstance(event, h2.events.StreamEnded):
                        reply = dns.message.make_response(
                            dns.message.from_wire(bytes(data))
                        )
                        reply.answer.append(
                            dns.rrset.from_text(
                                "example.com.", 30, "IN", "A", "1.1.1.1"
                            )
                        )
                        body = reply.to_wire()
                        if case == "oversize":
                            body = body.ljust(65536, b"x")
                        headers = [
                            (":status", "302" if case == "redirect" else "200"),
                            ("content-type", "application/dns-message"),
                            ("location", "https://dns.example/other"),
                        ]
                        conn.send_headers(event.stream_id, headers)
                        for offset in range(0, len(body), 16384):
                            conn.send_data(
                                event.stream_id,
                                body[offset : offset + 16384],
                                end_stream=offset + 16384 >= len(body),
                            )
                writer.write(conn.data_to_send())
                await writer.drain()
        except ConnectionError:
            pass
        finally:
            writer.close()

    ip = "2606:4700:4700::1111" if case == "ipv6" else "1.1.1.1"
    hostname = "wrong.example" if case == "wrong-name" else "dns.example"
    backend = httpcore2.AnyIOBackend.connect_tcp
    async with await asyncio.start_server(
        handler, "127.0.0.1", 0, ssl=server
    ) as listener:
        local_port = listener.sockets[0].getsockname()[1]

        async def loopback(self, host, port, *args, **kwargs):
            dials.append((host, port))
            return await backend(self, "127.0.0.1", local_port, *args, **kwargs)

        monkeypatch.setattr(httpcore2.AnyIOBackend, "connect_tcp", loopback)
        async with (
            asyncio.timeout(5),
            httpcore2.AsyncConnectionPool(ssl_context=client, http2=True) as pool,
        ):
            query = doh._query(pool, (hostname, ip), "example.com", "A")
            if case == "wrong-name":
                with pytest.raises(
                    httpcore2.ConnectError, match="CERTIFICATE_VERIFY_FAILED"
                ):
                    await query
            elif case in ("redirect", "oversize"):
                with pytest.raises(network.Blocked):
                    await query
            else:
                assert await query == ["1.1.1.1"]
    assert dials == [(ip, 443)]
    assert sni == [hostname]
    if case == "wrong-name":
        assert not requests
    else:
        assert len(requests) == 1
        assert requests[0][b":authority"] == b"dns.example"
        assert requests[0][b":path"] == b"/dns-query"
