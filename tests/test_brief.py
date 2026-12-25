import json
from collections import OrderedDict

import pytest
from fastmcp import Client, FastMCP

from belljar_web import reader
from belljar_web.discovery import register_help
from belljar_web.evidence import VacuumSeal
from belljar_web.session_tools import register_session_tools
from tests import test_session_tools as fixtures

harness = fixtures.harness


async def test_brief_listing_never_changes_call_validation_or_permissions(use_settings, harness):
    use_settings(BELLJAR_SESSIONS='1', BELLJAR_COMPACT='1')
    service, container = harness()
    app = FastMCP('brief')
    app.add_middleware(VacuumSeal())
    register_session_tools(app, service)
    original = {t.name: t for t in await app.list_tools()}
    register_help(app)
    async with Client(app) as client:
        listed = {t.name: t for t in await client.list_tools()}
        assert original.keys() == listed.keys()
        for name, entry in listed.items():
            assert original[name].annotations == entry.annotations
        raw = original['browse_act']
        assert len(listed['browse_act'].description) < len(raw.description)
        full = json.loads((await client.read_resource('belljar://help/browse_act'))[0].text)
        # FastMCP resolves local refs for the wire listing. Help returns the original JSON Schema.
        registered = {t.name: t for t in await app.list_tools(run_middleware=False)}
        assert full['inputSchema'] == registered['browse_act'].parameters
        assert full['description'] == raw.description
        options = listed['browse_act'].input_schema['properties']['actions']['items']['oneOf']
        assert not any('handoff' in str(v) for v in options)
        reply = await client.call_tool('browse_open', {'url': fixtures.URL, 'extract': {
            'fields': ['text'], 'terms': ['word'] * 13}}, raise_on_error=False)
        assert reply.is_error and not container.acts()
        with pytest.raises(Exception, match='Unknown help topic'):
            await client.read_resource('belljar://help/browse_connect')


async def test_topic_and_supporting_fact_do_not_lose_their_offsets(monkeypatch):
    monkeypatch.setattr(reader, '_pages', OrderedDict())
    doc = ('Monthly fee: 20\n' + 'a'*5000 + '\n## Household plans\n' +
           'b'*310 + '\nMonthly fee: 30\n' + 'c'*1900)
    token = reader.remember(fixtures.URL, {'status': 'ok', 'markdown': doc})
    result = reader.passage_data(*reader.passage_inputs(fixtures.URL, token, ['Household plans', 'Monthly fee']))
    assert 'Monthly fee: 30' in result['markdown'] and 'Monthly fee: 20' not in result['markdown']
    assert result['term_offsets'][1][0] == doc.index('Monthly fee: 30')


async def test_related_context_cannot_claim_a_literal_match(monkeypatch):
    monkeypatch.setattr(reader, '_pages', OrderedDict())
    doc = 'x'*4000 + '\ntransform(*values*)\n:   Convert the arguments to an array.\n'
    token = reader.remember(fixtures.URL, {'status': 'ok', 'markdown': doc})
    result = reader.passage_data(*reader.passage_inputs(fixtures.URL, token, ['transform(values)']))
    assert not result['found'] and result['term_offsets'] == [[]]
    assert 'Convert the arguments' in result['markdown'] and result['match_note']


async def test_close_help_is_available_for_registered_tools(use_settings, harness):
    use_settings(BELLJAR_SESSIONS="1", BELLJAR_COMPACT="1")
    service, _ = harness()
    app = FastMCP("guide")
    register_session_tools(app, service)
    register_help(app)
    async with Client(app) as client:
        topic = json.loads((await client.read_resource("belljar://help/browse_close"))[0].text)
        assert "session_id" in topic["inputSchema"]["properties"]


async def test_sections_keep_distinct_values_and_linked_cells(monkeypatch):
    monkeypatch.setattr(reader, "_pages", OrderedDict())
    doc = "## North\nFee 12\n" + "x"*5000 + "\n## South\nFee 34"
    token = reader.remember(fixtures.URL, {"status":"ok", "markdown":doc})
    data = reader.passage_inputs(fixtures.URL, token, ["North", "South", "Fee"])
    reader._pages.clear()
    result = reader.passage_data(*data)
    assert result["term_offsets"][2] == [doc.index("Fee"), doc.rindex("Fee")]
    assert len(result["markdown"]) <= 3600
    table = "| [Ref](/ref) | Total |\n" + "x"*100 + "\nTotal"
    assert reader._anchors(table, "Total")[0] == table.index("Total")
