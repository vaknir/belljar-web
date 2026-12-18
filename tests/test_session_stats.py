import json

import pytest
from fastmcp import Client, FastMCP

from belljar_web.evidence import VacuumSeal
from belljar_web.session_stats import SessionStats


@pytest.mark.asyncio
@pytest.mark.parametrize('failure', ['unavailable', 'action_failed'])
@pytest.mark.parametrize('text_only', [False, True])
@pytest.mark.parametrize('initial', ['ok', 'needs_user_decision'])
async def test_session_stats(monkeypatch, text_only, request, failure, initial):
    from belljar_web import config
    monkeypatch.setenv('BELLJAR_SESSIONS', '1')
    monkeypatch.setenv('BELLJAR_COMPACT', '1')
    monkeypatch.setenv('BELLJAR_TEXT_ONLY', str(int(text_only)))
    request.addfinalizer(config.reset)
    config.reset()
    server = FastMCP('test')
    stats = SessionStats()
    server.add_middleware(stats)
    server.add_middleware(VacuumSeal())
    stats.register(server)
    options = {'output_schema': None} if text_only else {}

    @server.tool(**options)
    async def browse_open() -> dict:
        return {'status': initial, 'session_id': 's_test', 'text': '4 travelers, Economy'}

    @server.tool(**options)
    async def browse_act(session_id: str) -> dict:
        return {'status': failure}

    @server.tool(**options)
    async def browse_close(session_id: str) -> dict:
        return {'status': 'closed', 'session_id': session_id}

    async with Client(server) as client:
        opened = await client.call_tool('browse_open', {})
        args = {'session_id': 's_test'}
        failed = await client.call_tool('browse_act', args)
        report = await client.call_tool('session_stats', {})
        assert report.data['tool_calls'] == 2
        assert report.data['failed_calls'] == 1
        assert report.data['reply_chars'] == sum(len(r.content[0].text) for r in (opened, failed))
        closed = await client.call_tool('browse_close', args)
        payload = json.loads(closed.content[0].text)
        assert payload['session_stats']['tool_calls'] == 3
        assert payload['session_stats']['failed_calls'] == 1
        assert payload['session_stats']['session_duration_ms'] >= 0
        assert payload['session_stats']['estimated_reply_tokens'] > 0
        assert (closed.structured_content is None) == text_only
        if not text_only:
            assert closed.structured_content == payload
        assert (await client.call_tool('session_stats', {})).data['tool_calls'] == 3


@pytest.mark.asyncio
async def test_research_and_errors_are_process_local(monkeypatch):
    from fastmcp.exceptions import ToolError

    monkeypatch.setenv('TIKTOKEN_CACHE_DIR', '')
    server = FastMCP('research')
    stats = SessionStats()
    server.add_middleware(stats)
    server.add_middleware(VacuumSeal())
    stats.register(server)

    @server.tool
    async def research(url: str) -> dict:
        if not url:
            raise ToolError('missing url')
        return {'status': 'ok', 'text': 'four adults'}

    async with Client(server) as client:
        assert (await client.call_tool('session_stats', {})).data['tool_calls'] == 0
        result = await client.call_tool('research', {'url': 'https://example.org'})
        error = await client.call_tool('research', {'url': ''}, raise_on_error=False)
        assert error.is_error
        report = (await client.call_tool('session_stats', {})).data
        assert report['tool_calls'] == 2
        assert report['failed_calls'] == 1
        assert report['tokenizer'] == 'chars_div_4'
        assert report['estimated_reply_tokens'] == (len(result.content[0].text) + 3) // 4
        assert SessionStats().total is None


@pytest.mark.parametrize("unsafe", ["symlink", "writable"])
def test_reject_shared_or_linked_vocab(tmp_path, monkeypatch, unsafe):
    from belljar_web import session_stats
    cache = tmp_path / "cache"
    cache.mkdir(mode=0o700)
    path = cache / "fb374d419588a4632f3f557e76b4b70aebbca790"
    if unsafe == "symlink":
        path.symlink_to(tmp_path / "missing")
    else:
        path.write_bytes(b"x" * 3613922)
        path.chmod(0o666)
    monkeypatch.setenv("TIKTOKEN_CACHE_DIR", str(cache))
    monkeypatch.setattr(session_stats.Path, "read_bytes", lambda _: pytest.fail("untrusted cache read"))
    assert session_stats._cached_encoder() is None
