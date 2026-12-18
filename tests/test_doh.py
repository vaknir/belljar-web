"""Offline resolver, policy and provider tests. No network access."""

import asyncio
import json
import ssl
from contextlib import asynccontextmanager

import dns.flags
import dns.message
import dns.rcode
import dns.rrset
import httpcore2
import pytest

from belljar_web import config, doh, network, online
from belljar_web.installer import cli


@pytest.fixture
async def active(monkeypatch):
    monkeypatch.setenv(config.DNS, "cloudflare")
    config.reset()

    async def fail(*args, **kwargs):
        pytest.fail("unexpected system DNS or destination connection")

    loop = asyncio.get_running_loop()
    monkeypatch.setattr(loop, "getaddrinfo", fail)
    monkeypatch.setattr(loop, "sock_connect", fail)
    monkeypatch.setattr(asyncio, "open_connection", fail)


@pytest.mark.parametrize(
    "value",
    [
        "",
        "auto",
        "custom",
        "custom:127.0.0.1:1.1.1.1",
        "custom:a.internal:8.8.8.8",
        "custom:a.example:127.0.0.1",
        "custom:a.example:198.18.0.1",
        "custom:a.example:10.0.0.1",
        "custom:a.example:::1",
        "custom:a.example:::ffff:169.254.169.254",
        "custom:a.example:1.1.1.1%0",
        "custom:a.example:8.8.8.8:80",
        "custom:user@a.example:8.8.8.8",
        "custom:a.example/path:1.1.1.1",
    ],
)
def test_bad_provider(value):
    with pytest.raises(config.ConfigError):
        config.load({config.DNS: value})


def test_default_and_custom():
    assert config.load({}).dns_endpoint is None
    assert config.load({config.DNS: "system"}).dns_endpoint is None
    assert doh.endpoint("custom:dns.example:2606:4700:4700::1111") == (
        "dns.example",
        "2606:4700:4700::1111",
    )


def test_cli_reader(capsys):
    assert (
        cli.main(
            ["config", "--client", "claude", "--profile", "reader", "--dns", "quad9"]
        )
        == 0
    )
    env = json.loads(capsys.readouterr().out)["mcpServers"]["belljar_web"]["env"]
    assert config.load(env).dns_endpoint == ("dns.quad9.net", "9.9.9.9")
    assert cli.main(["setup", "--prepare-only", "--dry-run", "--dns", "bad"]) == 1


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "192.168.1.1",
        "10.0.0.1",
        "172.16.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "198.18.128.9",
        "198.19.255.255",
        "::1",
        "fd00::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "64:ff9b::a00:1",
        "ff02::1",
    ],
)
def test_dns_wire_answers(address):
    kind = "AAAA" if ":" in address else "A"
    q = dns.message.make_query("example.com.", kind)
    r = dns.message.make_response(q)
    r.answer.append(dns.rrset.from_text("example.com.", 30, "IN", kind, address))
    with pytest.raises(network.Blocked):
        doh._decode(q, r.to_wire())


def test_dns_alias_and_unrelated_records():
    q = dns.message.make_query("example.com.", "A")
    r = dns.message.make_response(q)
    r.answer.extend(
        [
            dns.rrset.from_text("example.com.", 30, "IN", "CNAME", "alias.example."),
            dns.rrset.from_text("alias.example.", 30, "IN", "A", "1.1.1.1"),
            dns.rrset.from_text("other.example.", 30, "IN", "A", "8.8.8.8"),
        ]
    )
    assert doh._decode(q, r.to_wire()) == ["1.1.1.1"]
    r.answer.append(dns.rrset.from_text("other.example.", 30, "IN", "AAAA", "::1"))
    with pytest.raises(network.Blocked):
        doh._decode(q, r.to_wire())


@pytest.mark.parametrize("problem", ["id", "name", "tc", "servfail", "nxdomain"])
def test_bad_reply(problem):
    q = dns.message.make_query("example.com.", "AAAA", id=0)
    r = dns.message.make_response(q)
    if problem == "id":
        r.id = 1
    elif problem == "name":
        r = dns.message.make_response(
            dns.message.make_query("elsewhere.example.", "AAAA", id=0)
        )
    elif problem == "tc":
        r.flags |= dns.flags.TC
    else:
        r.set_rcode(dns.rcode.from_text(problem.upper()))
    with pytest.raises(network.Blocked):
        doh._decode(q, r.to_wire())


@pytest.mark.parametrize(
    "problem",
    [
        "redirect",
        "large",
        "broken",
        "wrong_mime",
        "compressed",
        "tls",
        "timeout",
        "connect",
    ],
)
async def test_transport_errors_never_fall_back(active, monkeypatch, problem):
    seen = []

    @asynccontextmanager
    async def request(self, method, url, **kwargs):
        seen.append(url)
        assert method == "POST" and url == "https://1.1.1.1/dns-query"
        assert (
            kwargs["headers"]["Host"]
            == kwargs["extensions"]["sni_hostname"]
            == "cloudflare-dns.com"
        )
        if problem == "tls":
            raise ssl.SSLCertVerificationError()
        if problem == "timeout":
            raise TimeoutError()
        if problem == "connect":
            raise httpcore2.ConnectError()
        q = dns.message.from_wire(kwargs["content"])
        body = dns.message.make_response(q).to_wire()
        headers = [
            (
                b"content-type",
                b"text/plain"
                if problem == "wrong_mime"
                else b"application/dns-message",
            )
        ]
        if problem == "compressed":
            headers.append((b"content-encoding", b"gzip"))
        if problem == "redirect":
            headers.append((b"location", b"https://127.0.0.1/"))

        async def chunks():
            yield {"large": bytes(65536), "broken": b"x"}.get(problem, body)

        yield httpcore2.Response(
            302 if problem == "redirect" else 200, headers=headers, content=chunks()
        )

    monkeypatch.setattr(httpcore2.AsyncConnectionPool, "stream", request)
    with pytest.raises(network.Blocked, match="DNS over HTTPS failed"):
        await network.fetch("https://example.com/")
    assert len(seen) == 2


async def test_public_then_rebind(active, monkeypatch):
    replies = iter([["1.1.1.1"], ["1.1.1.1", "127.0.0.1"], ["169.254.169.254"]])

    async def answer(*args):
        return next(replies)

    monkeypatch.setattr(doh, "resolve", answer)
    assert await network.resolve_public("example.com", 443) == ["1.1.1.1"]
    with pytest.raises(network.Blocked):
        await network.fetch("https://example.com/")
    with pytest.raises(network.Blocked):
        await online.open_public_connection("example.com", 443)


async def test_broken_ipv6_does_not_use_ipv4(active, monkeypatch):
    async def query(session, target, host, kind):
        if kind == "AAAA":
            raise TimeoutError()
        return ["8.8.8.8"]

    monkeypatch.setattr(doh, "_query", query)
    with pytest.raises(network.Blocked):
        await network.resolve_public("example.com", 443)


async def test_literal_never_sent_to_resolver(active, monkeypatch):
    async def refused(*args):
        pytest.fail("no DNS query expected")

    monkeypatch.setattr(doh, "resolve", refused)
    assert await network.resolve_public("8.8.8.8", 443) == ["8.8.8.8"]
    with pytest.raises(network.Blocked):
        await network.fetch("https://198.18.0.4/")


async def test_dual_stack_succeeds_when_one_family_is_nodata(active, monkeypatch):
    seen = []

    @asynccontextmanager
    async def request(self, method, url, **kwargs):
        q = dns.message.from_wire(kwargs["content"])
        question = q.question[0]
        seen.append(question.rdtype)
        response = dns.message.make_response(q)
        if question.rdtype == dns.rdatatype.A:
            response.answer.append(
                dns.rrset.from_text("example.com.", 20, "IN", "A", "1.1.1.1")
            )

        async def chunks():
            yield response.to_wire()

        yield httpcore2.Response(
            200,
            headers=[(b"content-type", b"application/dns-message")],
            content=chunks(),
        )

    monkeypatch.setattr(httpcore2.AsyncConnectionPool, "stream", request)
    assert await network.resolve_public("example.com", 443) == ["1.1.1.1"]
    assert set(seen) == {dns.rdatatype.A, dns.rdatatype.AAAA}


def test_setup_forwards_dns_to_feed_and_client(monkeypatch):
    from belljar_web.installer import clients, setup, upgrades

    observed = []
    monkeypatch.setattr(upgrades, "active", lambda: None)
    monkeypatch.setattr(
        setup, "run", lambda *a, **kw: observed.append(("feed", kw["dns"]))
    )
    monkeypatch.setattr(
        clients,
        "configure",
        lambda names, env, **kw: observed.append(
            ("preview" if kw["dry"] else "client", env[config.DNS])
        ),
    )
    assert (
        cli.main(
            ["setup", "--profile", "reader", "--client", "claude", "--dns", "google"]
        )
        == 0
    )
    assert observed == [("preview", "google"), ("feed", "google"), ("client", "google")]


async def test_absolute_literal_skips_dns(active, monkeypatch):
    monkeypatch.setattr(doh, "resolve", lambda *args: pytest.fail("literal sent to resolver"))
    assert await network.resolve_public("1.1.1.1.", 443) == ["1.1.1.1"]
    with pytest.raises(network.Blocked):
        await network.resolve_public("127.0.0.1.", 443)


def test_provider_redacted():
    value = "custom:private-name.example:1.1.1.1"
    assert "private-name" not in repr(config.load({config.DNS: value}))
    with pytest.raises(config.ConfigError) as exc:
        config.load({config.DNS: value + "/secret"})
    assert "private-name" not in str(exc.value)


async def test_pool_scoped_to_session_and_answers_rechecked(active, monkeypatch):
    from unittest.mock import AsyncMock

    opened = []
    seen = []

    def pool():
        obj = AsyncMock()
        opened.append(obj)
        return obj

    async def resolve(host, target, *, pool):
        seen.append(pool)
        return ["127.0.0.1"] if len(seen) == 2 else ["1.1.1.1"]

    monkeypatch.setattr(doh, "new_pool", pool)
    monkeypatch.setattr(doh, "resolve", resolve)
    dial = AsyncMock(return_value=("reader", "writer"))
    monkeypatch.setattr(asyncio, "open_connection", dial)
    first = online.BrowserConnector()
    second = online.BrowserConnector()
    await first("example.com", 443)
    with pytest.raises(network.Blocked):
        await first("example.com", 443)
    await second("example.com", 443)
    assert dial.await_count == 2
    assert len(opened) == 2
    assert seen == [opened[0], opened[0], opened[1]]
    await first.aclose()
    opened[0].aclose.assert_awaited_once()
    opened[1].aclose.assert_not_awaited()
    await second.aclose()
    opened[1].aclose.assert_awaited_once()
