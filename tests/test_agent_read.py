from belljar_web.analysis import to_markdown

URL = "https://example.org/"


def test_repeated_cards_preserve_context():
    html = (
        "<aside>Travel</aside><article>Alpha £51</article><article>Beta £53</article>"
    )
    text = to_markdown(html, URL)["markdown"]
    assert all(s in text for s in ("Travel", "Alpha £51", "Beta £53"))


def test_single_article_still_focuses():
    html = "<aside>Ads</aside><article>Story</article>"
    assert to_markdown(html, URL)["markdown"] == "Story"


def test_compact_keeps_label_and_valid_destination_only():
    html = """<main><a href="/guide">Read guide</a><a href="javascript:bad()">Danger</a>
    <a hidden href="/private">Hidden</a><a href="/empty"></a></main>"""
    result = to_markdown(html, URL, True)
    assert result["_links"] == [("Read guide", URL + "guide")]
    assert "Read guide" in result["markdown"] and "https:" not in result["markdown"]
    assert "Hidden" not in result["markdown"]


async def test_reuse_for_links_and_later_text(monkeypatch):
    from belljar_web import server

    calls = []

    async def render(url, compact):
        calls.append(url)
        return dict(
            status="ok",
            source_url=url,
            **to_markdown(
                "<main><a href='/other'>Next chapter</a>"
                + "hello " * 9000
                + "Final evidence</main>",
                url,
                compact,
            ),
        )

    monkeypatch.setattr(server, "render_page", render)
    first = await server.agent_fetch(URL)
    assert first["truncated"] and "Final evidence" not in first["markdown"]
    assert "_links" not in first and "/other" not in first["markdown"]
    token = first["snapshot"]
    nxt = await server.agent_fetch(URL, snapshot=token, offset=first["next_offset"])
    assert "Final evidence" in nxt["markdown"] and not nxt["truncated"]
    result = await server.agent_fetch(URL, snapshot=token, links="chapter")
    assert URL + "other" in result["markdown"] and "hello" not in result["markdown"]
    result = await server.agent_fetch(URL, snapshot=token, find="FINAL evidence")
    assert "Final evidence" in result["markdown"]
    assert (await server.agent_fetch(URL + "wrong", snapshot=token))[
        "status"
    ] == "unavailable"
    assert (await server.agent_fetch(URL, snapshot="bogus"))["status"] == "unavailable"
    assert calls == [URL]


async def test_auto_escalation_is_bounded_and_explicit(monkeypatch):
    from belljar_web import server

    calls = []

    async def static(url, compact):
        calls.append("static")
        return dict(
            status="ok",
            source_url=url,
            **to_markdown(
                "<div id='root'></div><script src='app.js'></script>", url, compact
            ),
        )

    async def render(url, compact):
        calls.append("render")
        return {"status": "ok", "source_url": url, "markdown": "Loaded"}

    monkeypatch.setattr(server, "page", static)
    monkeypatch.setattr(server, "render_page", render)
    assert "Loaded" in (await server.agent_fetch(URL, mode="auto"))["markdown"]
    assert calls == ["static", "render"]
    await server.agent_fetch(URL, mode="auto", render=False)
    assert calls == ["static", "render", "static"]


async def test_read_keeps_warnings_with_diagnostics_on_request():
    from belljar_web import reader

    page = {
        "markdown": "hi",
        "security": {
            "decision": "text_only",
            "complete": False,
            "scripts": [{"url": URL}],
            "findings": [
                {"severity": "high", "rule": "important"},
                {"severity": "info"},
            ],
        },
        "network": {"failed_requests": 1, "ready_early": False, "commit_ms": 400},
    }
    token = reader.remember(URL, page)
    short = reader.excerpt(URL, token, 0, None, "")
    assert short["security"]["decision"] == "text_only"
    assert short["security"]["findings"] == [{"severity": "high", "rule": "important"}]
    assert short["network"] == {"failed_requests": 1}
    assert reader.excerpt(URL, token, 0, None, "", True)["security"] == page["security"]


async def test_first_query_stays_local_and_does_not_return_whole_page(monkeypatch):
    from belljar_web import server

    sent = []

    async def render(url, compact):
        sent.append(url)
        html = '<a href="/start">Guide</a>' + "Other " * 9000 + "rare evidence"
        return {"status": "ok", "source_url": url, **to_markdown(html, url, compact)}

    monkeypatch.setattr(server, "render_page", render)
    detail = await server.agent_fetch(URL, find="rare evidence")
    assert detail["found"] and "rare evidence" in detail["markdown"]
    assert len(detail["markdown"]) < 3500 and detail["offset"] > 40000
    link = await server.agent_fetch(URL, links="Guide")
    assert link["matched_links"] == 1 and "Other" not in link["markdown"]
    assert sent == [URL, URL]
    assert (await server.agent_fetch(URL, mode="full", find="rare"))[
        "status"
    ] == "blocked"


async def test_expiry_and_eviction_do_not_trigger_network(monkeypatch):
    import asyncio

    from belljar_web import reader, server

    monkeypatch.setattr(reader, "TTL", 0.01)
    monkeypatch.setattr(reader, "CAPACITY", 1)
    from collections import OrderedDict

    monkeypatch.setattr(reader, "_pages", OrderedDict())
    first = reader.remember(URL, {"markdown": "first"})
    last = reader.remember(URL, {"markdown": "last"})
    assert (await server.agent_fetch(URL, snapshot=first))["status"] == "unavailable"
    await asyncio.sleep(0.04)
    assert (await server.agent_fetch(URL, snapshot=last))["status"] == "unavailable"


def test_no_invented_link_for_named_anchor():
    result = to_markdown('<a name="section">Section</a>', URL, True)
    assert not result["_links"]


async def test_auto_carries_forward_passive_warnings(monkeypatch):
    from belljar_web import server

    warning = {"severity": "high", "rule": "warning"}

    async def static(url, compact):
        return {
            "status": "ok",
            "markdown": "empty",
            "_dynamic": True,
            "security": {
                "decision": "text_only",
                "complete": False,
                "findings": [warning],
            },
        }

    async def rendered(url, compact):
        return {
            "status": "ok",
            "markdown": "page",
            "security": {"decision": "isolated_execution"},
        }

    monkeypatch.setattr(server, "page", static)
    monkeypatch.setattr(server, "render_page", rendered)
    page = await server.agent_fetch(URL, mode="auto")
    assert page["static_inspection"]["severity_counts"] == {"high": 1}
    assert page["security"]["decision"] == "isolated_execution"
    full = await server.agent_fetch(URL, snapshot=page["snapshot"], details=True)
    assert full["static_inspection"]["findings"] == [warning]


async def test_snapshot_pages_and_links_are_bounded():
    from belljar_web import reader

    text = ("important\n" * 7000) + "end"
    page = {
        "markdown": text,
        "_links": [(f"link {i}", URL + str(i)) for i in range(30)],
    }
    token = reader.remember(URL, page)
    a = reader.excerpt(URL, token, 0, None, "")
    b = reader.excerpt(URL, token, a["next_offset"], None, "")
    assert a["markdown"] + b["markdown"] == text
    links = reader.excerpt(URL, token, 0, "", "")
    assert links["matched_links"] == 30 and links["next_offset"] == 25
    last = reader.excerpt(URL, token, 25, "", "")
    assert last["markdown"].count("https://") == 5 and not last["truncated"]


def test_auto_does_not_reload_a_long_article_for_a_secondary_table():
    row = "<tr><td>April</td><td>900</td></tr>"
    table = "<table>" + row * 20 + "</table><script src='/grid.js'></script>"
    assert to_markdown(table, URL, True)["_dynamic"]
    article = "<main><p>" + "Long article paragraph. " * 80 + "</p>" + table + "</main>"
    assert not to_markdown(article, URL, True)["_dynamic"]


async def test_auto_retries_only_for_missing_requested_evidence(monkeypatch):
    from belljar_web import server

    html = (
        "<main>" + "Visible article " * 50 + "<script src='/bundle.js'></script></main>"
    )
    calls = []

    async def static(url, compact):
        return {"status": "ok", "source_url": url, **to_markdown(html, url, compact)}

    async def live(url, compact):
        calls.append(url)
        loaded = html.replace("</main>", "<a href='/new'>Late detail</a></main>")
        return {"status": "ok", "source_url": url, **to_markdown(loaded, url, compact)}

    monkeypatch.setattr(server, "page", static)
    monkeypatch.setattr(server, "render_page", live)
    hit = await server.agent_fetch(URL, mode="auto", find="Visible article")
    assert hit["found"] and not calls
    assert (await server.agent_fetch(URL, mode="auto", find="Late detail"))["found"]
    assert (await server.agent_fetch(URL, mode="auto", links="Late detail"))[
        "matched_links"
    ] == 1
    assert not (
        await server.agent_fetch(URL, snapshot=hit["snapshot"], find="Late detail")
    )["found"]
    assert calls == [URL, URL]


def test_busy_region_on_mixed_page():
    html = (
        "<main>"
        + "Static section " * 40
        + '<div aria-busy="true">Loading</div><script src="/app.js"></script></main>'
    )
    assert to_markdown(html, URL, True)["_dynamic"]
    assert not to_markdown(
        html.replace('aria-busy="true"', 'hidden aria-busy="true"'), URL, True
    )["_dynamic"]


async def test_reader_cannot_render(monkeypatch):
    from belljar_web import server

    async def page(url, compact):
        return {
            "status": "ok",
            "source_url": url,
            **to_markdown("<script src='app'></script>", url, compact),
        }

    monkeypatch.setattr(server, "page", page)
    monkeypatch.setattr(server, "render_page", lambda *a: 1 / 0)
    result = await server.static_read(URL)
    assert result["rendering"] == "static" and result["may_need_javascript"]


def test_auto_recognizes_header_only_ajax_table_without_site_selectors():
    intro = "<p>" + "A fully readable introduction. " * 20 + "</p>"
    table = "<table><thead><tr><th>Name</th><th>Office</th></tr></thead><tbody></tbody></table>"
    script = "<script src='/list.js'></script>"
    assert to_markdown(intro + table + script, URL, True)["_dynamic"]
    filled = table.replace("<tbody>", "<tbody><tr><td>Ann</td><td>London</td></tr>")
    assert not to_markdown(intro + filled + script, URL, True)["_dynamic"]
    assert not to_markdown(intro + table, URL, True)["_dynamic"]


async def test_repeated_inspection_findings_are_recoverable():
    from belljar_web import reader

    items = [{"severity": "medium", "rule": "warning", "line": i} for i in range(20)]
    items.append({"severity": "high", "rule": "warning", "line": 1})
    page = {
        "markdown": "text",
        "security": {"decision": "text_only", "findings": items},
    }
    token = reader.remember(URL, page)
    result = reader.excerpt(URL, token, 0, None, "")
    assert result["security"]["findings"] == [
        {"rule": "warning", "severity": "medium", "count": 20},
        items[-1],
    ]
    assert (
        reader.excerpt(URL, token, 0, None, "", True)["security"]["findings"] == items
    )


def test_compact_navigation_is_discoverable_without_mixing_into_article():
    page = to_markdown(
        '<nav><a href="/chapter">Hello, Cargo!</a><a hidden href="/hidden">Secret</a>'
        '<a href="javascript:noop()">Bad</a><a href="/next">Next</a></nav>'
        '<main>Article <a href="/next">Next</a></main>', URL, True
    )
    assert page["markdown"] == "Article Next"
    assert page["_links"] == [("Next", URL + "next"), ("Hello, Cargo!", URL + "chapter")]


async def test_short_passages_keep_long_matches_and_support_continuation():
    from belljar_web import reader

    phrase = "x" * 300
    text = "a" * 1200 + phrase + "b" * 4000
    token = reader.remember(URL, {"markdown": text})
    result = reader.excerpt(URL, token, 0, None, phrase)
    assert phrase in result["markdown"]
    assert len(result["markdown"]) <= 1200
    assert result["match_offset"] == 1200
    assert result["markdown"] + reader.excerpt(
        URL, token, result["next_offset"], None, ""
    )["markdown"] == text[result["offset"]:]


async def test_find_pagination_does_not_skip_a_nearby_match():
    from belljar_web import reader

    text = "Item one, Item two " + "a" * 4000
    token = reader.remember(URL, {"markdown": text})
    result = reader.excerpt(URL, token, 0, None, "Item")
    assert result["next_match_offset"] == text.index("Item", 1)
    again = reader.excerpt(URL, token, result["next_match_offset"], None, "Item")
    assert again["match_offset"] == text.index("Item", 1)
