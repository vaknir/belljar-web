from collections import OrderedDict

import pytest
from fastmcp import Client, FastMCP

from belljar_web import reader, server
from belljar_web.evidence import CLOSE_TAG, VacuumSeal

URL = 'https://example.org/policy'


@pytest.fixture
def reads(monkeypatch):
    monkeypatch.setattr(reader, '_pages', OrderedDict())
    calls = []

    async def static(url, compact):
        calls.append(url)
        return {'status': 'ok', 'source_url': url, '_scripted': True, '_dynamic': True,
                    'markdown': '- [Retention](#id)\n' + 'A' * 5000 + '\n## Retention\nKeep for 30 days.\n'
                    + 'B' * 9500 + '\nC++ export is free. ' + CLOSE_TAG + '\n' + 'Z' * 2000 + 'Final note.'}

    async def forbidden(*args):
        pytest.fail('unexpected browser')

    monkeypatch.setattr(server, 'page', static)
    monkeypatch.setattr(server, 'render_page', forbidden)
    return calls


async def test_multi_term_local_bounded_and_sealed(reads):
    app = FastMCP('passages')
    app.add_middleware(VacuumSeal())
    app.tool(server.research)
    async with Client(app) as client:
        reply = await client.call_tool('research', {'url': URL, 'terms': ['C++', 'retention', 'final note', 'unknown']})
    result = reply.structured_content
    body = result['markdown']
    assert body.index('30 days') < body.index('export is free') < body.index('Final note')
    assert body.count(CLOSE_TAG) == 1
    assert result['may_need_javascript'] and result['term_offsets'][-1] == []
    assert result['term_offsets'][1][0] > 5000
    assert len(result['passage_ranges']) == 3
    cached = await server.research(URL, terms=['export', 'free'])
    assert cached['reused_snapshot'] and len(cached['passage_ranges']) == 1
    assert (await server.research(URL, query='Retention', snapshot=result['snapshot']))['found']
    assert (await server.research(URL + '/other', snapshot=result['snapshot'], terms=['export']))['status'] != 'ok'
    assert reads == [URL]
    await server.research(URL, terms=['final'], refresh=True)
    assert reads == [URL, URL]


async def test_miss_expiry_and_static_guard(reads):
    token = reader.remember(URL, {'status': 'ok', 'rendering': 'browser', 'markdown': 'example'})
    assert (await server.research(URL, terms=['example'], static_only=True, snapshot=token))['status'] == 'blocked'
    reader._pages.clear()
    assert (await server.research(URL, terms=['example'], snapshot=token))['status'] == 'unavailable'
    assert not reads
    result = await server.research(URL, terms=['.*', 'no match'])
    assert not result['found'] and result['term_offsets'] == [[], []]
    assert reads == [URL]


async def test_invalid_combinations_never_fetch(reads):
    for terms in ([], ['x'] * 13, [' '], ['x' * 101]):
        assert (await server.research(URL, terms=terms))['status'] == 'blocked'
    for extra in ({'query': 'x'}, {'offset': 1}, {'action': 'links'}, {'action': 'follow'}):
        assert (await server.research(URL, terms=['word'], **extra))['status'] == 'blocked'
    assert not reads


async def test_frequent_terms_cannot_starve_rare_ones(reads):
    terms = ['xy' + str(i) for i in range(6)]
    text = ''.join((term + ' ' * 1100) * 3 for term in terms)
    token = reader.remember(URL, {'status': 'ok', 'markdown': text})
    result = reader.passage_data(*reader.passage_inputs(URL, token, terms))
    assert len(result['markdown']) <= 3600 and all(term in result['markdown'] for term in terms)
    assert not reads
