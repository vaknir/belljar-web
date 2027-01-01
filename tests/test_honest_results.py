"""Results that say so when something did not work: bot walls, empty static pages, cancelled downloads, stopped requests and refused
addresses. Everything told to the agent is a fixed text."""

import json
import time
from types import SimpleNamespace

import pytest

from belljar_web import guards, network, online, reader, server, session_tools
from belljar_web.analysis import to_markdown
from tests import test_session_tools as fixtures
from tests.test_compact import call, client_for
from tests.test_session_tools import (
    URL,
    finish_with_viewer,
    reason_action,
    snap,
    text,
)

harness = fixtures.harness

WALL_BODY = ("We\u2019re committed to safety and security. But not for bots. Complete the challenge below and let us know "
             "you\u2019re a real person.")
ARTICLE = "A CAPTCHA is a test that tells people and programs apart. " * 60      # 3,480 characters: content, not a wall


# ------------------------------------------------------------------------------------------- B1: bot walls

WALLS = [
    ("Reddit - Prove your humanity", ""),
    ("Reddit - Prove your humanity", "Prove your humanity " + WALL_BODY),
    ("Reddit", WALL_BODY),                                                  # a curly apostrophe
    ("Reddit", WALL_BODY.replace("\u2019", "'")),
    ("Shop", "Please confirm you are a human to continue."),
    ("Shop", "Press and hold to prove that you're not a bot"),
    ("Shop", "Let's make sure you're a human"),
    ("Just a moment...", ""),
    ("Just a moment\u2026", ""),
    ("Attention Required! | Cloudflare", ""),
    ("Attention Required\\! | Cloudflare", ""),                             # the static path escapes Markdown
    ("Verifying you are human", ""),
    ("www.shop.example | Verify you are human", ""),
    ("Robot or human?", ""),
    ("Are you a robot?", ""),
    ("Captcha", ""),
    ("Captcha Interception", "Please slide to verify"),
    ("ShieldSquare Captcha", ""),
    ("Radware Captcha Page", "We apologize for the inconvenience, but your activity and behavior on this site made us think that you are a bot."),
    ("Captcha Page", ""),
    ("Shop", "Please solve this CAPTCHA to request unblock to the website"),
    ("Please solve the captcha | Shop", ""),
    ("Complete the CAPTCHA", ""),
    ("Client Challenge", "JavaScript is disabled in your browser. Please enable JavaScript to proceed."),    # PyPI, January 2027
    ("https://search.example/?q=lamp", "Our systems have detected unusual traffic from your computer network."),
    ("Shop", "[Log in](https://shop.example/login?next=" + "a" * 3_000 + ") Verify you are human"),   # an address is not text
]
CONTENT = [
    ("CAPTCHA - Wikipedia", ARTICLE),
    ("CAPTCHA - Wikipedia", ""),
    ("What is a CAPTCHA? | Vendor", "It asks people to click pictures."),
    ("reCAPTCHA | Google for Developers", "Protect your site from spam and abuse."),
    ("Proof of Humanity", "A registry of humans. Submit a profile and get vouched for."),
    ("How to prove your humanity online - The Paper", "Proof of humanity is the next big thing."),
    ("How to verify you are human without a CAPTCHA", "Five alternatives."),
    ("Just a moment of your time: our survey", "Ten questions."),
    ("Bot walls explained", "Sites say \u201cverify you are human\u201d. " + ARTICLE),      # the phrase is at the top of an article
    ("Forum", "Posts of the day. " * 100 + "Prove your humanity"),                       # far down a short page
    ("Contact us", "Our offices. " * 200 + "Please verify you are human before sending."),
    ("Contact us", "Call 555-0100 or write to us. " * 12 + "Please confirm you are a human."),            # a short page, form at its end
    ("Contact us", "Name Email Message Please prove you are human by selecting the star. Send"),          # a form plugin's label
    ("Complete the CAPTCHA | Help Center", "Click every picture with a bridge, then press the button."),
    ("Client Challenge | Ostrel Agency", "Our client wanted a faster shop."),
    ("Get the file", "Solve the captcha to download the file. It has 20 MB."),
    ("Are You Human? | The Paper", "A short review of the new play. It runs for ninety minutes."),
]


@pytest.mark.parametrize("title,body", WALLS)
def test_a_bot_wall_is_recognised(title, body):
    assert guards.detect_challenge(title, body) is True


@pytest.mark.parametrize("title,body", CONTENT)
def test_a_page_about_captchas_or_with_such_words_far_down_is_not_a_wall(title, body):
    assert guards.detect_challenge(title, body) is False


def test_a_page_cannot_make_the_judgement_slow():
    """It runs on the event loop, so a page built to stall it would stop every other call and session."""
    started = time.perf_counter()
    for piece in ("](", "](a", "[a](b", "](()", "captcha "):
        guards.detect_challenge("Page", piece * (400_000 // len(piece)))
    assert time.perf_counter() - started < 2


def static_page(monkeypatch, html, *, reader_mode=False):
    """The static path over `html`: everything but the request itself is real. Returns what the browser was asked for."""
    rendered = []

    async def fetched(url):
        return url, html, {}

    async def render(url, compact=False):
        rendered.append(url)
        return {"status": "ok", "source_url": url, "title": "Loaded", "markdown": "Text from the browser"}

    monkeypatch.setattr(server, "fetch_public", fetched)
    monkeypatch.setattr(server, "render_page", render)
    monkeypatch.setattr(server, "SETTINGS", SimpleNamespace(reader=reader_mode, compact=not reader_mode))
    monkeypatch.setattr(online, "pinned_image", lambda: "sha256:" + "0" * 64)
    reader._pages.clear()
    return rendered


STATIC_READS = {
    "reader": (True, lambda: server.research(URL)),
    "static_only": (False, lambda: server.research(URL, static_only=True)),
    "static_terms": (False, lambda: server.research(URL, terms=["humanity"])),
    "fetch": (False, lambda: server.fetch(URL, render=False)),
    "agent_fetch": (False, lambda: server.agent_fetch(URL, render=False)),
}


@pytest.fixture(params=STATIC_READS)
def static_read(request, monkeypatch):
    """Every way to a final static answer."""
    reader_mode, read = STATIC_READS[request.param]

    async def run(html):
        rendered = static_page(monkeypatch, html, reader_mode=reader_mode)
        result = await read()
        assert rendered == [], "a static read never starts the browser"
        return result

    run.reader_mode = reader_mode
    return run


async def test_the_static_path_refuses_the_same_walls(static_read):
    result = await static_read(f"<title>Reddit - Prove your humanity</title><body><h1>Prove your humanity</h1><p>{WALL_BODY}</p></body>")
    assert result["status"] == "blocked" and "verification challenge" in result["reason"]
    assert set(result) == {"status", "reason"}
    assert "committed" not in json.dumps(result)


async def test_the_static_path_reads_an_article_about_captchas(static_read):
    result = await static_read(f"<title>CAPTCHA - Wikipedia</title><body><h1>CAPTCHA</h1><p>{ARTICLE} Prove your humanity.</p></body>")
    assert result["status"] == "ok" and "humanity" in json.dumps(result)


@pytest.mark.parametrize("title,refused", [
    ("Just a moment...", True), ("Attention Required! | Cloudflare", True),
    ("CAPTCHA - Wikipedia", False), ("Just a moment of your time", False),
])
async def test_the_title_rule_of_the_request_itself_has_no_false_positives(monkeypatch, title, refused):
    from tests.test_http_limits import Response
    from tests.test_http_limits import session as fake_http

    fake_http(monkeypatch, Response(chunks=(f"<title>{title}</title><p>{ARTICLE}</p>".encode(),)))
    if refused:
        with pytest.raises(network.Blocked, match="verification challenge"):
            await network.fetch(URL)
    else:
        assert ARTICLE in (await network.fetch(URL))[1]


async def test_a_session_on_a_bot_wall_is_blocked_and_one_on_an_article_is_not(harness):
    service, _ = harness(opened=snap([text("t1", "Prove your humanity"), text("t2", WALL_BODY)], title="Reddit - Prove your humanity"))
    opened = await service.open(URL)
    assert (opened["status"], opened["reason"]) == ("blocked", "captcha")
    service, _ = harness(opened=snap([text("t1", "CAPTCHA"), text("t2", ARTICLE)], title="CAPTCHA - Wikipedia"))
    assert (await service.open(URL))["status"] == "ok"


# ------------------------------------------------------------------------------------------- B2: empty static pages

SHELL = "<title>Shop</title><body><div id='root'></div><script src='/app.js'></script></body>"


async def test_a_page_without_text_is_unavailable_and_says_what_it_needs(static_read):
    result = await static_read(SHELL)
    assert (result["status"], result["reason"]) == ("unavailable", "No readable page content")
    assert result["hint"] == (server.NO_TEXT_READER_HINT if static_read.reader_mode else server.NO_TEXT_HINT)
    assert "JavaScript" in result["hint"] and "isolated browser" in result["hint"]
    assert "markdown" not in result and "snapshot" not in result
    assert "Shop" not in json.dumps(result), "nothing of the page, its title included"


@pytest.mark.parametrize("pin", [b"", b"garbage", b"\xff\xfe\x00bad"])
async def test_a_damaged_image_pin_never_breaks_a_static_read(monkeypatch, tmp_path, pin):
    """A browser with a problem, which the browser path explains: a static read neither fails nor calls it missing."""
    real = online.pinned_image
    static_page(monkeypatch, SHELL)
    monkeypatch.setattr(online, "pinned_image", real)
    monkeypatch.setattr(online, "ROOT", tmp_path)
    monkeypatch.setattr(online.runtime, "INSTALLED", False)
    (tmp_path / "state").mkdir()
    (tmp_path / "state/online-image.txt").write_bytes(pin)
    with pytest.raises(online.InvalidPin):
        online.pinned_image()
    result = await server.fetch(URL, render=False)
    assert result["hint"] == server.NO_TEXT_HINT and "notice" not in result


def test_the_hint_only_names_a_tool_the_server_has():
    assert "render=true" in server.NO_TEXT_HINT                  # fetch is in every profile with a browser
    assert "render" not in server.NO_TEXT_READER_HINT and "fetch" not in server.NO_TEXT_READER_HINT


@pytest.mark.parametrize("html", [SHELL, "<title>Shop</title><body></body>", "<body><hr><ul><li></li></ul></body>"])
async def test_auto_mode_still_goes_to_the_browser_first(monkeypatch, html):
    rendered = static_page(monkeypatch, html)
    result = await server.research(URL)
    assert rendered == [URL] and result["status"] == "ok" and "Text from the browser" in result["markdown"]


async def test_a_wall_without_the_browser_marks_still_reaches_the_browser_when_it_is_a_shell(monkeypatch):
    rendered = static_page(monkeypatch, "<title>Prove your humanity</title><body><div id='root'></div><script src='/a.js'></script></body>")
    assert (await server.research(URL))["status"] == "ok" and rendered == [URL], "the browser judges the page it sees"


async def test_navigation_labels_are_text_and_a_title_alone_is_not(static_read):
    result = await static_read("<title>Docs</title><body><nav><a href='/guide'>Read the guide</a></nav></body>")
    assert result["status"] == "ok"
    result = await static_read("<title>A title and nothing else</title><body><img src='/a.png'></body>")
    assert result["status"] == "unavailable"


async def test_links_without_a_word_still_answer_a_request_for_links(monkeypatch):
    page = "<title>Pages</title><body><a href='/next'>\u2192</a></body>"
    static_page(monkeypatch, page, reader_mode=True)
    assert (await server.research(URL))["status"] == "unavailable"
    links = await server.research(URL, action="links", refresh=True)
    assert links["status"] == "ok" and URL + "next" in links["markdown"]


async def test_the_beginning_of_a_large_page_without_text_does_not_suggest_another_download(monkeypatch):
    static_page(monkeypatch, "")

    async def partial(url):
        return url, network.DocumentPrefix("<title>Big</title><body>" + "<div></div>" * 50), {}

    monkeypatch.setattr(server, "fetch_public", partial)
    result = await server.research(URL, static_only=True)
    assert result["status"] == "unavailable" and result["partial_document"] is True
    assert result["hint"] == server.NO_TEXT_PARTIAL_HINT


def test_list_marks_and_table_lines_are_not_text():
    assert not reader.has_text({"markdown": "* \n\n| | |\n| --- | --- |\n"}) and reader.has_text({"markdown": "7"})
    assert reader.has_text(to_markdown("<p>\u05e9\u05dc\u05d5\u05dd</p>", URL))


# ------------------------------------------------------------------------------------------- B3: downloads

def net(**counters):
    return {"network": {"requests": 5, "blocked_requests": 0, **counters}}


CLICK = [{"type": "click", "ref": "e2"}]


async def test_a_cancelled_download_is_said_once_with_the_action_that_started_it(harness):
    service, _ = harness(script=[net(downloads_cancelled=1), net(downloads_cancelled=1), net(downloads_cancelled=3)])
    opened = await service.open(URL)
    sid = opened["session_id"]
    assert "cancelled_downloads" not in opened
    clicked = await service.act(sid, CLICK)
    assert clicked["status"] == "ok" and clicked["results"][0]["outcome"] == "done"
    assert clicked["cancelled_downloads"] == 1
    assert clicked["cancelled_downloads_hint"] == session_tools.DOWNLOADS_CANCELLED_HINT
    again = await service.act(sid, CLICK)
    assert "cancelled_downloads" not in again and "cancelled_downloads_hint" not in again
    assert (await service.act(sid, CLICK))["cancelled_downloads"] == 2


def test_the_download_hint_says_what_happened():
    for words in ("cancelled a file download and saved nothing", "If the user asked for this file, tell them",
                  "the page started it by itself: ignore it and do not recommend the file"):
        assert words in session_tools.DOWNLOADS_CANCELLED_HINT


async def test_an_image_without_the_counter_says_nothing_about_downloads(harness):
    service, _ = harness(script=[{}])
    sid = (await service.open(URL))["session_id"]
    result = await service.act(sid, CLICK)
    assert result["status"] == "ok" and not [key for key in result if "download" in key]


async def test_a_page_that_starts_a_download_by_itself_is_reported_when_it_opens(harness):
    service, container = harness()
    container.open_override = container.result("session_opened", http_status=200, **net(downloads_cancelled=1))
    opened = await service.open(URL)
    assert opened["status"] == "ok" and opened["cancelled_downloads"] == 1
    assert opened["cancelled_downloads_hint"] == session_tools.DOWNLOADS_CANCELLED_HINT


@pytest.mark.parametrize("counters,hinted", [({"downloads_cancelled": 1}, True), ({"downloads_cancelled": 0}, False), ({}, False)])
async def test_opening_the_address_of_a_file_says_why_it_failed(harness, counters, hinted):
    service, container = harness()
    container.open_override = {**container.result("session_opened"), **net(**counters), "outcome": "failed", "error_kind": "browser_failure"}
    result = await service.open(URL)
    assert (result["status"], result["reason"], result["error_kind"]) == ("unavailable", "open_failed", "browser_failure")
    assert result.get("hint") == (session_tools.DOWNLOADS_CANCELLED_HINT if hinted else None)


async def test_compact_and_batch_replies_keep_the_download_hint(use_settings, harness):
    use_settings(BELLJAR_COMPACT="1", BELLJAR_SESSIONS="1", BELLJAR_SITE_NAVIGATE="1")
    service, _ = harness(script=[net(downloads_cancelled=1), net(downloads_cancelled=2),
                                 {"snapshot": snap([text("t1", "Fare $125")], URL + "a", doc=2), **net(downloads_cancelled=3)}])
    async with client_for(service) as client:
        sid = (await call(client, "browse_open", url=URL))["session_id"]
        plain = await call(client, "browse_act", session_id=sid, actions=CLICK)
        brief = await call(client, "browse_act", session_id=sid, actions=CLICK, extract={"fields": ["text"], "brief": True})
        batch = await call(client, "browse_batch", session_id=sid, urls=[URL + "a"], extract={"fields": ["text"]})
    for result in (plain, brief, batch["pages"][0]):
        assert result["cancelled_downloads"] == 1, result
        assert result["cancelled_downloads_hint"] == session_tools.DOWNLOADS_CANCELLED_HINT


async def test_a_batch_that_stops_for_the_user_still_says_what_was_cancelled(use_settings, harness):
    """A notice is given once per session, so the result that ends the batch must carry it."""
    use_settings(BELLJAR_COMPACT="1", BELLJAR_SESSIONS="1", BELLJAR_SITE_NAVIGATE="1")
    service, _ = harness(script=[{"snapshot": snap([text("t1", "Thank you")], URL + "a", doc=2), "blocked_state_changes": 1,
                                  **net(downloads_cancelled=1, stale_state_changes=2)}])
    async with client_for(service) as client:
        sid = (await call(client, "browse_open", url=URL))["session_id"]
        batch = await call(client, "browse_batch", session_id=sid, urls=[URL + "a", URL + "b"], extract={"fields": ["text"]})
    assert batch["status"] == "needs_user_decision" and batch["pages"] == []
    assert batch["cancelled_downloads"] == 1 and batch["cancelled_downloads_hint"] == session_tools.DOWNLOADS_CANCELLED_HINT
    assert batch["dropped_state_changes"] == 2 and batch["dropped_state_changes_hint"] == session_tools.DROPPED_STATE_CHANGES_HINT


# ------------------------------------------------------------------------------------------- B4: a stopped request

async def test_a_stopped_request_never_offers_an_approval(harness):
    service, _ = harness(script=[{"blocked_state_changes": 1}])
    sid = (await service.open(URL))["session_id"]
    decision = (await service.act(sid, CLICK))["decision"]
    assert decision["reason"] == "commit" and decision["message"] == guards.DECISION_MESSAGES["commit"]
    assert "whether to proceed" not in decision["message"] and "Ask the user" not in decision["message"]
    for words in ("was not sent", "cannot send a stopped request, even if the user approves", "repeating the action will not help",
                  "Tell the user what was filled in", "themselves"):
        assert words in decision["message"]


@pytest.mark.parametrize("mode", ["readonly", "standard"])
async def test_the_message_is_true_no_path_takes_a_commit_decision_back(harness, monkeypatch, mode):
    """A yes from the user changes nothing: the decision is no grant, starts no handoff, and the same click is stopped again."""
    monkeypatch.setattr(guards, "session_auth_mode", lambda: mode)
    service, container = harness(script=[{"blocked_state_changes": 1}, {"blocked_state_changes": 1}], handoff=True)
    sid, origin = (await service.open(URL))["session_id"], guards.origin_of(URL)
    decision = (await service.act(sid, CLICK))["decision"]
    ident = decision["decision_id"]
    assert decision["reason"] == "commit" and "handoff_available" not in decision
    issued = service.decisions.issue(session_id=sid, reason="commit", origin=origin, field_refs={"button": "e2"})["decision_id"]
    for token in (ident, issued):
        assert service.decisions.check(token, session_id=sid, ref="e2", origin=origin) is None
        assert service.decisions.consume(token, session_id=sid, ref="e2", origin=origin) is None
        assert service.decisions.peek_handoff(token, session_id=sid) is None
        refused = await service.act(sid, [{"type": "handoff", "decision_id": token}])
        assert refused["status"] != "handoff_active" and "handoff" not in refused
    assert not [f for f in container.frames if f["op"] == "hv_start"]
    assert (await service.act(sid, CLICK))["decision"]["reason"] == "commit"


# ------------------------------------------------------------------------------------------- B5: addresses that are not public

NOT_PUBLIC = ["http://localhost:3000/", "https://localhost/", "http://127.0.0.1/", "http://192.168.1.1/", "https://10.0.0.7:8443/",
              "https://printer.local/", "http://169.254.169.254/latest/meta-data/", "https://example.com:8443/", "http://[::1]/"]


async def test_browse_open_gives_every_refused_address_the_same_explained_answer(harness):
    service, container = harness()
    answers = [await service.open(url) for url in NOT_PUBLIC]
    assert all((a["status"], a["reason"]) == ("blocked", "invalid_url") for a in answers)
    assert {json.dumps(a, sort_keys=True) for a in answers} == {json.dumps(answers[0], sort_keys=True)}, "nothing tells them apart"
    assert answers[0]["hint"] == session_tools.INVALID_URL_HINT and answers[0]["hint"].startswith(network.PUBLIC_ONLY_HINT)
    assert container.frames == []


@pytest.mark.parametrize("read", [server.research, server.fetch, lambda url: server.fetch(url, render=False), server.agent_fetch])
async def test_the_reading_tools_give_every_refused_address_the_same_explained_answer(monkeypatch, read):
    monkeypatch.setattr(online, "pinned_image", lambda: "sha256:" + "0" * 64)
    answers = [await read(url) for url in NOT_PUBLIC]
    expected = {"status": "blocked", "reason": "Invalid or non-public destination", "hint": network.PUBLIC_ONLY_HINT}
    assert answers == [expected] * len(NOT_PUBLIC)


def test_the_explanation_names_the_cases_and_no_address():
    for words in ("public websites only", "localhost", "private network address", "custom port", "dev server", "another browser tool"):
        assert words in network.PUBLIC_ONLY_HINT


async def test_a_site_cannot_make_belljar_recommend_another_browser(monkeypatch):
    """The hint answers the address the tool was given. A DNS answer and a redirect are the site's doing."""
    async def resolved(*_args, **_kwargs):
        return [(2, 1, 6, "", ("192.168.1.1", 443))]

    monkeypatch.setattr("asyncio.base_events.BaseEventLoop.getaddrinfo", resolved)
    result = await server.fetch("https://intranet.example.com/", render=False)
    assert result == {"status": "blocked", "reason": "Destination is not a public unicast address"}

    from tests.test_http_limits import Response
    from tests.test_http_limits import session as fake_http

    for target in ("http://192.168.1.1/admin", "https://blog.example:8443/", "http://localhost/"):
        fake_http(monkeypatch, Response(status=302, headers={"Location": target}))
        result = await server.fetch(URL, render=False)
        assert result == {"status": "blocked", "reason": "Invalid or non-public destination"}


async def test_a_server_starts_with_a_damaged_image_pin(use_settings, harness, monkeypatch):
    """Through the lifespan, which sweeps old containers first: reading still works and browse_open says what is wrong."""
    use_settings(BELLJAR_COMPACT="1", BELLJAR_SESSIONS="1")
    service, _ = harness()

    def damaged():
        raise online.InvalidPin("Invalid pinned online image")

    monkeypatch.setattr(online, "pinned_image", damaged)
    monkeypatch.setattr(session_tools, "get_service", lambda: service)
    async with session_tools.session_lifespan(server.mcp):
        assert (await service.open(URL))["reason"] == "image_invalid"


@pytest.mark.parametrize("reason,words", [
    ("image_missing", ("no isolated browser is set up for this Belljar version", "belljar setup --prepare-only", "static HTML", "after an upgrade",
                       "from source: sh scripts/setup-render.sh && sh scripts/setup-online.sh")),
    ("image_invalid", ("is damaged", "belljar setup --prepare-only")),
])
async def test_browse_open_without_a_usable_image_says_what_to_do(harness, monkeypatch, reason, words):
    service, container = harness()

    def damaged():
        raise online.InvalidPin("Invalid pinned online image")

    monkeypatch.setattr(online, "pinned_image", damaged if reason == "image_invalid" else lambda: None)
    result = await service.open(URL)
    assert (result["status"], result["reason"]) == ("unavailable", reason) and container.frames == []
    assert all(word in result["hint"] for word in words) and "localhost" not in result["hint"]


# ------------------------------------------------------------------------------------------- B6: documentation on refused hosts

@pytest.mark.parametrize("url,reason", [
    ("https://docs.stripe.com/", "payment_host"), ("https://developer.paypal.com/", "payment_host"), ("https://auth0.com/docs", "sso_host"),
])
@pytest.mark.parametrize("compact,tools", [(None, "with fetch instead"), ("1", "with research or fetch instead")])
async def test_a_refused_vendor_host_names_the_reading_tools_this_server_has(use_settings, harness, url, reason, compact, tools):
    use_settings(BELLJAR_SESSIONS="1", BELLJAR_COMPACT=compact)
    service, container = harness()
    result = await service.open(url)
    assert (result["status"], result["reason"]) == ("blocked", reason) and container.frames == []
    assert "public documentation" in result["hint"] and tools in result["hint"]
    assert ("research" in result["hint"]) == bool(compact)


async def test_a_consent_host_has_no_documentation_hint(harness):
    service, _ = harness()
    result = await service.open("https://consent.google.com/")
    assert result["reason"] == "consent_host" and "hint" not in result


async def test_a_handoff_reports_the_downloads_it_cancelled(harness, monkeypatch):
    service, container = harness(handoff=True, opened=snap([text("t1", WALL_BODY)], title="Prove your humanity"))
    opened = await service.open(URL)
    sid = opened["session_id"]
    assert opened["decision"]["reason"] == "captcha" and opened["decision"]["handoff_available"] is True
    started = await service.act(sid, [reason_action(service, sid, "captcha")])
    container.current = container.after_handoff = fixtures.HOME
    original = container.result
    monkeypatch.setattr(container, "result", lambda op, seq=None, **kw: original(op, seq, **{**net(downloads_cancelled=1), **kw}))
    ended = await finish_with_viewer(service, sid, started)
    assert ended["cancelled_downloads"] == 1 and ended["cancelled_downloads_hint"] == session_tools.DOWNLOADS_CANCELLED_HINT
    await service.close(sid)
