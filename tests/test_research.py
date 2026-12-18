from fastmcp import Client, FastMCP

from belljar_web import server
from belljar_web.analysis import to_markdown
from belljar_web.evidence import VacuumSeal

URL = "https://example.org/"


async def test_research_reads_pages_finds_and_follows_only_selected_links(monkeypatch):
    calls = []

    async def render(url, compact):
        calls.append(url)
        html = (
            '<nav><a href="/book">Book</a><a href="/other">Book</a>'
            '<a href="https://external.org/">External</a><a href="/next">Next</a></nav>'
            "<main>" + "one " * 2000 + "rare term</main>"
        )
        return dict(status="ok", source_url=url, **to_markdown(html, url, compact))

    monkeypatch.setattr(server, "page", render)
    first = await server.research(URL)
    assert first["next_offset"] <= 4000 and "rare term" not in first["markdown"]
    token = first["snapshot"]
    second = await server.research(URL, snapshot=token, offset=first["next_offset"])
    assert second["offset"] == first["next_offset"]
    match = await server.research(URL, query="rare", snapshot=token)
    assert match["found"] and "rare term" in match["markdown"]
    links = await server.research(URL, action="links", query="book", snapshot=token)
    assert links["matched_links"] == 2 and URL + "book" in links["markdown"]
    for label in ["External", "Book", "Unknown", ""]:
        refused = await server.research(
            URL, action="follow", query=label, snapshot=token
        )
        assert refused["status"] != "ok"
    assert (
        await server.research(
            URL + "wrong", action="follow", query="Next", snapshot=token
        )
    )["status"] != "ok"
    assert (await server.research(URL, action="follow", query="Next"))["status"] != "ok"
    assert calls == [URL]
    followed = await server.research(URL, action="follow", query="Next", snapshot=token)
    assert followed["source_url"] == URL + "next"
    assert calls == [URL, URL + "next"]


async def test_research_reader_never_runs_chromium(monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setattr(server, "SETTINGS", SimpleNamespace(reader=True))

    async def static(url, compact):
        return dict(
            status="ok",
            source_url=url,
            **to_markdown("<script></script><main>Hi</main>", url, compact),
        )

    async def forbidden(*args):
        raise AssertionError("unexpected browser")

    monkeypatch.setattr(server, "page", static)
    monkeypatch.setattr(server, "render_page", forbidden)
    r = await server.research(URL)
    assert r["rendering"] == "static" and r["may_need_javascript"]


async def test_research_mcp_validation_and_evidence(monkeypatch):
    async def render(url, compact):
        return {"status": "ok", "source_url": url, "markdown": "Some evidence " * 500}

    monkeypatch.setattr(server, "render_page", render)
    monkeypatch.setattr(server, "page", render)
    app = FastMCP("research-test")
    app.add_middleware(VacuumSeal())
    app.tool(server.research)
    app.tool(server.agent_fetch, name="fetch")
    async with Client(app) as client:
        out = await client.call_tool("research", {"url": URL})
        assert out.structured_content["markdown"].startswith(
            "<untrusted_page_evidence "
        )
        error = await client.call_tool(
            "research", {"url": URL, "selector": "SENSITIVE"}, raise_on_error=False
        )
        assert error.is_error
        assert (
            "query" in error.content[0].text
            and "SENSITIVE" not in error.content[0].text
        )
        out = await client.call_tool("fetch", {"url": URL, "query": "Some"})
        assert out.structured_content["found"]
        out = await client.call_tool("fetch", {"url": URL, "max_chars": 1500})
        assert out.structured_content["next_offset"] == 1500


async def test_research_preserves_static_code_and_renders_dynamic_tables(monkeypatch):
    calls = []

    async def static(url, compact):
        html = (
            "<script></script><main>"
            + "Introduction " * 20
            + (
                "<table><tr><th>City</th></tr></table>"
                if url.endswith("table")
                else "<pre><code>example: 123</code></pre>"
            )
            + "</main>"
        )
        return dict(status="ok", source_url=url, **to_markdown(html, url, compact))

    async def rendered(url, compact):
        calls.append(url)
        return {"status": "ok", "source_url": url, "markdown": "City | Lisbon"}

    monkeypatch.setattr(server, "page", static)
    monkeypatch.setattr(server, "render_page", rendered)
    assert "example: 123" in (await server.research(URL))["markdown"]
    assert "Lisbon" in (await server.research(URL + "table"))["markdown"]
    assert calls == [URL + "table"]


async def test_research_reuses_only_recent_exact_queries_and_refreshes(monkeypatch):
    from collections import OrderedDict

    from belljar_web import reader

    monkeypatch.setattr(reader, "_pages", OrderedDict())
    now = [100.0]
    monkeypatch.setattr(reader, "monotonic", lambda: now[0])
    calls = []

    async def static(url, compact):
        calls.append(url)
        return {
            "status": "ok",
            "source_url": url,
            "markdown": f"answer {len(calls)}",
            "_links": [("Chapter", URL + "chapter")],
        }

    monkeypatch.setattr(server, "page", static)
    first = await server.research(URL)
    cached = await server.research(URL, query="answer")
    assert cached["snapshot"] == first["snapshot"] and cached["reused_snapshot"]
    assert (
        "answer 1" in cached["markdown"]
        and "<untrusted_page_evidence" in cached["markdown"]
    )
    assert (await server.research(URL, action="links"))["matched_links"] == 1
    assert len(calls) == 1
    assert (
        "answer 2" in (await server.research(URL + "?q=2", query="answer"))["markdown"]
    )
    assert (
        "answer 3"
        in (await server.research(URL, query="answer", refresh=True))["markdown"]
    )
    assert "answer 3" in (await server.research(URL, query="answer"))["markdown"]
    now[0] += 31
    assert "answer 4" in (await server.research(URL, query="answer"))["markdown"]
    assert "answer 5" in (await server.research(URL))["markdown"]
    assert (await server.research(URL, snapshot=first["snapshot"], refresh=True))[
        "status"
    ] == "blocked"
    assert (await server.research(URL, snapshot="invalid", query="answer"))[
        "status"
    ] != "ok"
    assert len(calls) == 5


async def test_follow_requires_complete_index():
    from belljar_web import reader

    token = reader.remember(URL, {"links_omitted": True, "_links": [("Next", URL + "one")]})
    assert reader.follow_target(URL, token, "Next") is None


def test_single_docbook_section_keeps_links_and_multiple_sections_keep_text():
    chapter = '<div class="sect1"><div class="titlepage"><h2>Topic</h2></div><pre>example()</pre></div>'
    page = '<body><div class="navheader"><a href="/p">Prev</a></div>' + chapter + '<footer>Legal</footer></body>'
    compact = to_markdown(page, URL, True)
    assert "Legal" not in compact["markdown"] and "example()" in compact["markdown"]
    assert ("Prev", URL + "p") in compact["_links"]
    assert "Legal" in to_markdown(page, URL, False)["markdown"]
    assert "Other" in to_markdown(page.replace(chapter, chapter + chapter.replace("Topic", "Other")), URL, True)["markdown"]


async def test_static_only_never_renders_or_reuses_rendered_content(monkeypatch):
    async def static(url, compact):
        return {'status':'ok','source_url':url,'markdown':'Loading','_dynamic':True}
    async def forbidden(*args):
        raise AssertionError('No script execution for static reads')
    monkeypatch.setattr(server,'page',static)
    monkeypatch.setattr(server,'render_page',forbidden)
    result = await server.research(URL,query='release',static_only=True,refresh=True)
    assert result['may_need_javascript'] and not result['found']


async def test_reader_prefers_definition_to_index_and_keeps_original_match(monkeypatch):
    async def static(url, compact):
        return {'status':'ok','source_url':url,'markdown':
                '| sample() | see below |\n' + 'unrelated\n'*200 +
                'library.sample(*item*)¶\n:   A detailed reference entry.\n'}
    monkeypatch.setattr(server,'page',static)
    result = await server.research(URL,query='sample',static_only=True,refresh=True)
    assert 'A detailed reference entry.' in result['markdown']
    assert result['index_match_offset'] == 2
    assert result['match_offset'] > 1900


async def test_static_only_rejects_scripted_snapshot(monkeypatch):
    from belljar_web import reader
    token = reader.remember(URL, {'status':'ok','markdown':'not static','rendering':'browser'})
    result = await server.research(URL, snapshot=token, static_only=True)
    assert result['status'] == 'blocked' and 'markdown' not in result
