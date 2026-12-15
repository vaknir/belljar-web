from fastmcp import Client

from belljar_web import server


async def test_only_search_and_fetch_are_exposed():
    async with Client(server.mcp) as client:
        tools = await client.list_tools()
    tools = {tool.name: tool for tool in tools}
    assert set(tools) == {"fetch", "web_search"}
    assert tools["fetch"].input_schema["required"] == ["url"]
    assert tools["fetch"].input_schema["properties"]["render"]["default"] is True
    assert tools["web_search"].input_schema["required"] == ["query"]


async def test_invalid_search_never_contacts_backend(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("No network request for invalid queries")

    monkeypatch.setattr(server.aiohttp, "ClientSession", fail)
    async with Client(server.mcp) as client:
        for arguments in ({"query": " "}, {"query": "x" * 501}, {"query": "MSCI", "limit": 11}):
            result = await client.call_tool("web_search", arguments)
            assert result.data["status"] == "blocked"


async def test_fetch_defaults_to_online_with_explicit_static_option(monkeypatch):
    calls = []

    async def static(url):
        calls.append(("static", url))
        return {"status": "ok", "markdown": "static"}

    async def rendered(url):
        calls.append(("online", url))
        return {"status": "ok", "markdown": "rendered"}

    monkeypatch.setattr(server, "page", static)
    monkeypatch.setattr(server, "render_page", rendered)
    async with Client(server.mcp) as client:
        result = await client.call_tool("fetch", {"url": "https://example.com/"})
        assert "\nrendered\n" in result.data["markdown"]
        result = await client.call_tool("fetch", {"url": "https://example.com/", "render": False})
        assert "\nstatic\n" in result.data["markdown"]
    assert calls == [("online", "https://example.com/"), ("static", "https://example.com/")]


async def test_fetch_still_blocks_private_destinations():
    async with Client(server.mcp) as client:
        result = await client.call_tool("fetch", {"url": "http://169.254.169.254/"})
    assert result.data["status"] == "blocked"
