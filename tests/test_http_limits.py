import asyncio
import socket
from types import SimpleNamespace

import aiohttp
import pytest

from belljar_web import network
from belljar_web.network import Blocked, PublicResolver, fetch
from belljar_web.retry import HTTPFailure


class Response:
    def __init__(self, *, status=200, headers=None, chunks=(b"<p>hello</p>",)):
        self.status = status
        self.headers = headers or {"Content-Type": "text/html"}
        self.url = "https://example.com/"
        self.chunks = chunks
        self.content = SimpleNamespace(iter_chunked=self.parts)

    async def parts(self, size):
        for part in self.chunks:
            yield part

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        pass

    def raise_for_status(self):
        pass


def session(monkeypatch, response):
    import aiohttp

    calls = []

    class Session:
        def __init__(self, **kwargs):
            assert not kwargs["trust_env"] and not kwargs["auto_decompress"]
            assert "Chrome/" in kwargs["headers"]["User-Agent"]
            assert kwargs["headers"]["Accept-Encoding"] == "identity"
            self.connector = kwargs["connector"]

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            await self.connector.close()

        def get(self, url, **kwargs):
            assert not kwargs["allow_redirects"]
            calls.append(url)
            return response

    monkeypatch.setattr(aiohttp, "ClientSession", Session)
    return calls


@pytest.mark.asyncio
@pytest.mark.parametrize('status', [301, 302, 303, 307, 308])
@pytest.mark.parametrize('target', ['http://169.254.169.254/latest/meta-data/',
                                    'http://127.0.0.1/', 'http://192.168.1.1/'])
async def test_redirect_to_metadata_is_blocked_before_second_request(monkeypatch, status, target):
    calls = session(monkeypatch, Response(status=status, headers={
        "Location": target
    }))
    with pytest.raises(Blocked):
        await fetch("https://example.com/")
    assert calls == ["https://example.com/"]


@pytest.mark.asyncio
@pytest.mark.parametrize("response", [
    Response(headers={"Content-Type": "application/octet-stream"}),
    Response(headers={"Content-Type": "text/html", "Content-Encoding": "gzip"}),
    Response(headers={"Content-Type": "text/html", "Content-Disposition": "attachment; filename=run.exe"}),
    Response(chunks=(b"a" * 20, b"b" * 20)),
])
async def test_download_compression_and_size_limits(monkeypatch, response):
    session(monkeypatch, response)
    with pytest.raises(Blocked):
        await fetch("https://example.com/", max_bytes=30)


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 403, 404])
async def test_restricted_responses_are_reported_without_retry(monkeypatch, status):
    calls = session(monkeypatch, Response(status=status))
    with pytest.raises(HTTPFailure, match=f"HTTP {status}"):
        await fetch("https://example.com/")
    assert len(calls) == 1


@pytest.mark.asyncio
async def test_challenge_page_not_mistaken_for_real_content(monkeypatch):
    session(monkeypatch, Response(chunks=(b"<title>Just a moment...</title><p>Checking your browser</p>",)))
    with pytest.raises(Blocked, match="verification challenge"):
        await fetch("https://example.com/")


@pytest.mark.parametrize(("field_bytes", "extra_headers", "allowed"), [
    (12_000, 0, True),  # A real public-site CSP can exceed aiohttp's default 8 KiB.
    (33_000, 0, False),
    (100, 65, False),
])
async def test_real_http_parser_keeps_bounded_large_header_support(
    monkeypatch, field_bytes, extra_headers, allowed,
):
    response = (
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 12\r\n"
        b"Connection: close\r\nContent-Security-Policy: " + b"x" * field_bytes + b"\r\n"
        + b"".join(f"X-Test-{i}: x\r\n".encode() for i in range(extra_headers))
        + b"\r\n<p>hello</p>"
    )

    async def serve(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(response)
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(serve, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    async def resolve(self, host, port=0, family=socket.AF_INET):
        # Route only this test's public-shaped URL to its local fixture server.
        assert host == "headers.example.com"
        return [{"hostname": host, "host": "127.0.0.1", "port": test_port,
                 "family": socket.AF_INET, "proto": 0, "flags": socket.AI_NUMERICHOST}]

    test_port = port
    monkeypatch.setattr(PublicResolver, "resolve", resolve)
    # Here loopback on a random port STANDS for a public site, so the connect-time guard is switched off too
    # (tests/test_static_ssrf.py proves what it refuses).
    monkeypatch.setattr(network, "public_socket", lambda info: socket.socket(*info[:3]))
    async with server:
        if allowed:
            _, html, _ = await fetch("http://headers.example.com/")
            assert html == "<p>hello</p>"
        else:
            with pytest.raises(aiohttp.ClientResponseError):
                await fetch("http://headers.example.com/")


@pytest.mark.parametrize("failure", ["disconnect", "oversized"])
async def test_script_reads_charge_failed_bodies_against_the_shared_budget(monkeypatch, failure):
    from belljar_web import analysis

    class Partial(Response):
        async def parts(self, size):
            for _ in range(30):
                yield b"x" * size
            if failure == "disconnect":
                raise aiohttp.ClientPayloadError()
            yield b"x" * size

    calls = session(monkeypatch, Partial(headers={"Content-Type": "text/javascript"}))
    html = "".join(f'<script src="/{i}.js"></script>' for i in range(8))
    report = await analysis.inspect("https://example.com/", html, {})
    assert len(calls) == (4 if failure == "disconnect" else 3)
    assert not report["complete"] and len(report["scripts"]) == 8


async def test_inline_utf8_bytes_reduce_the_allowance_for_external_scripts(monkeypatch):
    from belljar_web import analysis

    calls = session(monkeypatch, Response(headers={"Content-Type": "text/javascript"}, chunks=[b"x" * 20]))
    batch = []

    async def analyze(sources):
        batch.extend(sources)
        return [{"complete": True, "findings": []} for _ in sources]

    monkeypatch.setattr(analysis, "analyze_js_batch", analyze)
    html = ("<script>" + "א" * 249999 + "</script>") * 3 + '<script src="/a"></script><script src="/b"></script>'
    report = await analysis.inspect("https://example.com/", html, {})
    assert len(calls) == 1 and not report["complete"]
    assert sum(len(s.encode()) for s in batch) == 1_499_994


async def test_batched_script_report_preserves_document_order_on_partial_failure(monkeypatch):
    from belljar_web import analysis

    session(monkeypatch, Response(headers={"Content-Type": "text/javascript"}))
    html = '<script src="/a.js"></script><script src="//["></script><script src="/b.js"></script>'
    report = await analysis.inspect("https://example.com/", html, {}, include_sources=True)
    assert [d['url'] for d in report['scripts']] == ['https://example.com/a.js', '//[', 'https://example.com/b.js']
    assert [d['index'] for d in report['_render_scripts']] == [0, 2]


async def test_parallel_scripts_preserve_order_and_bound_concurrency(monkeypatch):
    from belljar_web import analysis

    active = peak = 0
    ready = asyncio.Event()

    async def get(url, *, max_bytes, on_body_bytes, **kwargs):
        nonlocal active, peak
        assert max_bytes <= 500_000
        active += 1
        peak = max(active, peak)
        if active == 3:
            ready.set()
        if url.endswith('/0'):
            await asyncio.wait_for(ready.wait(), timeout=0.5)
        await asyncio.sleep(0)
        active -= 1
        on_body_bytes(1)
        return url, url[-1], {}

    async def analyze(sources):
        assert sources == list('01234567')
        return [{'complete': True, 'findings': []} for _ in sources]

    monkeypatch.setattr(analysis, 'fetch', get)
    monkeypatch.setattr(analysis, 'analyze_js_batch', analyze)
    html = ''.join(f'<script src="/{i}"></script>' for i in range(8))
    result = await analysis.inspect('https://example.com/', html, {}, include_sources=True)
    assert peak == 3 and result['complete']
    assert [x['index'] for x in result['_render_scripts']] == list(range(8))


async def test_cancelling_inspection_drains_all_inflight_scripts(monkeypatch):
    from belljar_web import analysis

    active = set()
    ready = asyncio.Event()

    async def get(url, **kwargs):
        active.add(url)
        try:
            if len(active) == 3:
                ready.set()
            await asyncio.Event().wait()
        finally:
            active.remove(url)

    monkeypatch.setattr(analysis, 'fetch', get)
    html = ''.join(f'<script src="/{n}"></script>' for n in range(8))
    pending = asyncio.create_task(analysis.inspect('https://example.com/', html, {}))
    await asyncio.wait_for(ready.wait(), timeout=2)
    pending.cancel()
    with pytest.raises(asyncio.CancelledError):
        await pending
    assert not active
