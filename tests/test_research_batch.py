import json

import pytest

from belljar_web import session_tools
from tests import test_session_tools as fixtures
from tests.test_compact import call, client_for
from tests.test_session_tools import URL, node, snap, text

harness = fixtures.harness


@pytest.fixture
def no_navigation_pause(monkeypatch):
    """The real 2 s between two navigations is covered by test_site_navigate.py; a batch need not sit through it here."""
    monkeypatch.setattr(session_tools, 'NAVIGATE_INTERVAL_S', 0)


async def test_full_label_and_safe_records(use_settings, harness):
    use_settings(BELLJAR_COMPACT='1', BELLJAR_SESSIONS='1')
    name = 'Depart ' + 'Wizz ' * 48 + 'Return 09:55'
    service, container = harness(opened=snap([node('e1', 'button', 'button', name),
                                               node('e2', 'input', 'textbox', 'Name', value='PRIVATE')]))
    async with client_for(service) as client:
        opened = await call(client, 'browse_open', url=URL)
        reply = await call(client, 'browse_extract', session_id=opened['session_id'],
                           extract={'fields':['controls'], 'refs':['e1'], 'records':True})
        body = reply['snapshot']['text']
        assert 'Return 09:55' in body and 'PRIVATE' not in body and 'e2' not in body
        assert json.loads(body.splitlines()[1])['ref'] == 'e1'
        assert not container.acts()


async def test_no_stale_click_replay(use_settings, harness):
    use_settings(BELLJAR_COMPACT='1', BELLJAR_SESSIONS='1')
    service, container = harness(script=[{'outcome':'failed', 'error_kind':'ref_changed',
                                          'snapshot':snap([node('e9','button','button','Search')])}])
    opened = await service.open(URL)
    result = await service.act(opened['session_id'], [{'type':'click','ref':'e2'}])
    assert result['status'] == 'action_failed' and len(container.acts()) == 1
    assert result['recovery']['replayed'] is False and 'e9' in result['snapshot']['text']


async def test_batch_stops_at_boundary(use_settings, harness, no_navigation_pause):
    use_settings(BELLJAR_COMPACT='1', BELLJAR_SESSIONS='1', BELLJAR_SITE_NAVIGATE='1')
    service, container = harness(script=[{'snapshot':snap([text('t1','Fare $125')], URL+'a', doc=2)}])
    service.navigate_flag = True
    async with client_for(service) as client:
        sid = (await call(client, 'browse_open', url=URL))['session_id']
        result = await call(client, 'browse_batch', session_id=sid,
                            urls=[URL+'a','https://other.example/b',URL+'c'],extract={'fields':['text']})
        assert result['completed'] == 1 and result['status'] != 'ok'
        assert 'Fare $125' in result['pages'][0]['snapshot']['text']
        assert len(container.acts()) == 1 and result['next_index'] == 1


def test_batch_evidence_boundary():
    from belljar_web.evidence import CLOSE_TAG, seal_result
    from belljar_web.snapshot import _wrap
    page = {'snapshot': {'text': _wrap(URL, ['price ' + CLOSE_TAG + ' injected'])}}
    sealed = seal_result('browse_batch', {'pages': [page, page], 'other': page})
    for result in sealed['pages']:
        assert result['snapshot']['text'].count(CLOSE_TAG) == 1
    assert CLOSE_TAG not in sealed['other']['snapshot']['text']


async def test_batch_refuses_connected_and_payment_states(use_settings, harness):
    use_settings(BELLJAR_COMPACT='1', BELLJAR_SESSIONS='1', BELLJAR_SITE_NAVIGATE='1')
    service, container = harness()
    service.navigate_flag = True
    async with client_for(service) as client:
        sid = (await call(client, 'browse_open', url=URL))['session_id']
        for flag in ('connected','payment_context','values_masked','readonly_forced'):
            setattr(service._states[sid], flag, True)
            result = await call(client, 'browse_batch', session_id=sid, urls=[URL+'a'], extract={'fields':['text']})
            assert result['reason'] == 'anonymous_research_only'
            setattr(service._states[sid], flag, False)
        assert not container.acts()


async def test_batch_progress_preserves_budget_and_session_guard(use_settings, harness, no_navigation_pause):
    from unittest.mock import AsyncMock

    from belljar_web.session_output import Extract
    use_settings(BELLJAR_COMPACT='1', BELLJAR_SESSIONS='1', BELLJAR_SITE_NAVIGATE='1')
    service, container = harness(script=[{'snapshot':snap([text('t1','Fare $125')], URL+'a', doc=2)},
                                         {'snapshot':snap([text('t2','Fare $144')], URL+'b', doc=3)}])
    service.navigate_flag = True
    opened = await service.open(URL)
    ctx = AsyncMock()
    result = await service.batch_read(opened['session_id'], [URL+'a', URL+'b'], Extract(fields=['text']), ctx)
    assert result['completed'] == 2 and result['next_index'] is None
    assert [r.kwargs['progress'] for r in ctx.report_progress.await_args_list] == [1, 2]
    assert all(r.kwargs['total'] == 2 for r in ctx.report_progress.await_args_list)
    assert len(container.acts()) == 2
    assert result['pages'][1]['remaining']['navigations'] == opened['remaining']['navigations'] - 2
    assert '$144' in result['pages'][1]['snapshot']['text']


async def test_background_advice_does_not_override_a_decision(use_settings, harness):
    from belljar_web.session_tools import SessionService, _State
    for status in ('ok', 'needs_user_decision', 'blocked'):
        out = {'status': status, 'network': {'background_posts_dropped': 1}}
        SessionService._say_dropped_state_changes(_State('shop.example'), out)
        assert ('background_policy' in out) == (status == 'ok')


async def test_decision_prevents_batch_replay(use_settings, harness):
    use_settings(BELLJAR_COMPACT='1', BELLJAR_SESSIONS='1', BELLJAR_SITE_NAVIGATE='1')
    service, container = harness(script=[{'blocked_state_changes': 2}])
    service.navigate_flag = True
    async with client_for(service) as client:
        sid = (await call(client, 'browse_open', url=URL))['session_id']
        args = {'session_id': sid, 'urls': [URL+'a', URL+'b'], 'extract': {'fields':['text']}}
        result = await call(client, 'browse_batch', **args)
        assert result['status'] == 'needs_user_decision' and result['decision']['reason'] == 'commit'
        assert result['completed'] == 0 and 'snapshot' not in result
        again = await call(client, 'browse_batch', **args)
        assert again['reason'] == 'batch_stopped_for_decision'
        assert len(container.acts()) == 1


async def test_empty_text_points_to_matching_controls_only(use_settings, harness):
    use_settings(BELLJAR_COMPACT='1', BELLJAR_SESSIONS='1')
    service, container = harness(opened=snap([node('e1', 'button', 'button', '$838 total Select'),
                                               node('e2', 'input', 'textbox', 'Name', value='PRIVATE')]))
    async with client_for(service) as client:
        sid = (await call(client, 'browse_open', url=URL))['session_id']
        for needle in ('$', 'PRIVATE', 'absent'):
            result = await call(client, 'browse_extract', session_id=sid,
                                extract={'fields': ['text'], 'contains': needle})
            view = result['snapshot']
            assert view['rows'] == 0 and '$838' not in view['text']
            assert ('controls' in view.get('hint', '')) == (needle == '$')
        matched = await call(client, 'browse_extract', session_id=sid, query='$')
        assert '$838 total' in matched['snapshot']['text']
        assert not container.acts()


async def test_anonymous_navigation_can_only_drop_already_blocked_frame_posts(use_settings, harness):
    use_settings(BELLJAR_COMPACT='1', BELLJAR_SESSIONS='1', BELLJAR_SITE_NAVIGATE='1')
    service, container = harness(script=[{'blocked_state_changes': 1}])
    service.navigate_flag = True
    sid = (await service.open(URL))['session_id']
    out = await service.act(sid, [{'type': 'navigate', 'url': URL+'next'}])
    frame = container.acts()[0]
    assert frame.get('post_guard') and frame.get('background_ok')
    assert out['status'] == 'needs_user_decision'


async def test_results_and_text_can_be_requested_together(use_settings, harness):
    use_settings(BELLJAR_COMPACT='1', BELLJAR_SESSIONS='1')
    service, _ = harness(opened=snap([text('t1', 'Visible result')]))
    async with client_for(service) as client:
        out = await call(client, 'browse_open', url=URL, extract={'fields': ['results', 'text']})
        assert 'Visible result' in out['snapshot']['text']


async def test_observation_rejects_interaction_before_any_action(use_settings, harness):
    use_settings(BELLJAR_COMPACT='1', BELLJAR_SESSIONS='1', BELLJAR_SITE_NAVIGATE='1')
    service, container = harness()
    service.navigate_flag = True
    async with client_for(service) as client:
        opened = await call(client, 'browse_open', url=URL, read_only=True)
        assert opened['read_only'] and 'research_only' in container.frames[0]['capabilities']
        sid = opened['session_id']
        result = await service.act(sid, [{'type':'scroll','direction':'down'}, {'type':'click','ref':'e1'}])
        assert result['reason'] == 'research_read_only'
        assert not container.acts()
        result = await service.act(sid, [{'type':'navigate','url':URL+'next'}])
        assert result['status'] == 'ok' and len(container.acts()) == 1


def test_plan_limits_next_batch_and_never_grants_a_retry():
    from belljar_web.session_tools import _read_plan
    out = {'status':'ok', 'remaining':{'requests':390,'navigations':25,'actions':31},
           'network':{'requests':1610}}
    assert _read_plan(out, 4)['next_batch_max'] == 0
    out['remaining']['requests'] = 498
    assert _read_plan(out, 4)['next_batch_max'] == 0
    out['remaining']['requests'] = 950
    assert _read_plan(out, 4)['next_batch_max'] == 1
    for status in ('needs_user_decision', 'budget_exhausted', 'blocked'):
        assert _read_plan(dict(out,status=status), 4) is None


async def test_grouped_rows_keep_short_complete_secondary_values(use_settings,harness):
    use_settings(BELLJAR_COMPACT='1', BELLJAR_SESSIONS='1')
    from tests import test_tool_synth as fx
    raw = fx.flight_page()
    label = 'Updated 14 July, version 2.17'
    raw['nodes'].extend([{**node('e'+str(i),'button','button',label if i == 90 else 'X'*78),
                          'cg':[0,0]} for i in range(90,106)])
    service,_ = harness(opened=raw)
    service.site_tools_flag = True
    async with client_for(service) as client:
        result = await call(client,'browse_open',url=fx.FLIGHT_URL,extract={'fields':['results'],'limit':1})
        assert label in result['snapshot']['text']


def test_row_spends_spare_room_on_whole_labels_before_long_names():
    from belljar_web.snapshot import Node, _row_refs
    label = 'Published July 2026, v2.17'
    nodes = [Node(f'e{i}',tag='button',role='button',name=s)
             for i,s in enumerate(['View',label,'A'*75,'B'*75],1)]
    row = _row_refs(nodes, URL, limit=155)
    assert label in row and 'e4' in row and len(row) <= 155


async def test_observation_batch_returns_first_unchecked_index_without_reopening(use_settings, harness):
    use_settings(BELLJAR_COMPACT='1', BELLJAR_SESSIONS='1', BELLJAR_SITE_NAVIGATE='1')
    service, container = harness(script=[{'network': {'requests': 1750, 'blocked_requests': 0},
                                          'snapshot': snap([text('t1','Version A')], URL+'a', doc=2)}],
                                 requests=2000)
    service.navigate_flag = True
    async with client_for(service) as client:
        opened = await call(client,'browse_open',url=URL,read_only=True)
        reply = await call(client,'browse_batch',session_id=opened['session_id'],
                           urls=[URL+'a', URL+'b'],extract={'fields':['text']})
        assert reply['status'] == 'partial' and reply['reason'] == 'session_capacity'
        assert reply['completed'] == reply['next_index'] == 1
        assert reply['plan']['next_batch_max'] == 0
        assert 'Version A' in reply['pages'][0]['snapshot']['text']
        assert len(container.acts()) == 1
        assert sum(frame['op'] == 'session_start' for frame in container.frames) == 1


async def test_filter_on_label_tail_and_include_selected_state(use_settings, harness):
    use_settings(BELLJAR_COMPACT='1', BELLJAR_SESSIONS='1')
    service, container = harness(opened=snap([
        node('e1', 'button', 'button', 'Sort by rating', state={'selected': True}),
        node('e2', 'button', 'button', 'description ' * 25 + 'Limited Edition'),
        node('e3', 'input', 'textbox', 'Comment', value='PRIVATE')]))
    service.navigate_flag = True
    async with client_for(service) as client:
        sid = (await call(client, 'browse_open', url=URL, read_only=True))['session_id']
        result = await call(client, 'browse_extract', session_id=sid,
                            extract={'fields': ['controls'], 'any_of': ['SELECTED', 'limited', 'PRIVATE']})
        body = result['snapshot']['text']
        assert 'Limited Edition' in body and 'Sort by rating' in body and 'PRIVATE' not in body
        assert result['plan']['next_batch_max'] > 0
        assert not container.acts()


async def test_changed_detail_refs_after_click(use_settings, harness):
    from belljar_web.session_output import Extract
    use_settings(BELLJAR_COMPACT='1', BELLJAR_SESSIONS='1')
    service, container = harness(script=[{'snapshot': snap([node('e9', 'button', 'button', 'description ' * 26)])}])
    sid = (await service.open(URL))['session_id']
    out = await service.act(sid, [{'type': 'click', 'ref': 'e2'}], extract=Extract(fields=['text']))
    assert out['snapshot']['changed_control_refs'] == ['e9']
    assert 'description' not in out['snapshot']['text']
    assert len(container.acts()) == 1


async def test_changed_detail_refs_do_not_cross_document(use_settings, harness):
    from belljar_web.session_output import Extract
    use_settings(BELLJAR_COMPACT='1', BELLJAR_SESSIONS='1')
    service, _ = harness(script=[{'snapshot': snap([node('e9', 'button', 'button', 'description ' * 26)], doc=2)}])
    sid = (await service.open(URL))['session_id']
    out = await service.act(sid, [{'type': 'click', 'ref': 'e2'}], extract=Extract(fields=['text']))
    assert out['status'] == 'ok'
    assert 'changed_control_refs' not in out['snapshot']


def test_positive_capacity_reuses_session_and_filters_are_bounded():
    import pytest
    from pydantic import ValidationError

    from belljar_web.session_output import Extract
    from belljar_web.session_tools import _read_plan
    plan = _read_plan({'status': 'ok', 'remaining': {'navigations': 1}}, 1)
    assert plan['next_batch_max'] == 1 and 'Keep this session' in plan['hint']
    for invalid in ([''], ['x'] * 6, ['x' * 81]):
        with pytest.raises(ValidationError):
            Extract(fields=['text'], any_of=invalid)


async def test_read_only_navigation_keeps_post_guard(use_settings, harness):
    use_settings(BELLJAR_COMPACT='1', BELLJAR_SESSIONS='1', BELLJAR_SITE_NAVIGATE='1')
    service, container = harness(script=[{'blocked_state_changes': 1}])
    service.navigate_flag = True
    sid = (await service.open(URL, read_only=True))['session_id']
    out = await service.act(sid, [{'type': 'navigate', 'url': URL+'next'}])
    frame = container.acts()[0]
    assert frame.get('post_guard') and frame.get('background_ok')
    assert out['status'] == 'needs_user_decision'


async def test_extract_reports_unmatched_and_omitted_indexes(use_settings, harness):
    use_settings(BELLJAR_COMPACT='1', BELLJAR_SESSIONS='1')
    service, _ = harness(opened=snap([text('t1', 'Red'), text('t2', 'Blue')]))
    async with client_for(service) as client:
        item = await call(client, 'browse_open', url=URL,
                          extract={'fields':['text'], 'terms':['Red','Blue','Green'], 'limit':1})
    assert item['snapshot']['missing_term_indexes'] == [2]
    assert item['snapshot']['omitted_term_indexes'] == [1]


async def test_batch_timeout_keeps_progress_and_warning(use_settings, harness, monkeypatch):
    from unittest.mock import AsyncMock

    from belljar_web.session_output import Extract

    use_settings(BELLJAR_COMPACT='1', BELLJAR_SESSIONS='1', BELLJAR_SITE_NAVIGATE='1')
    service, _ = harness()
    service.navigate_flag = True
    sid = (await service.open(URL, read_only=True))['session_id']
    first = {'status':'ok', 'network':{'content_may_be_incomplete':True}, 'content_warning':'Provisional'}
    monkeypatch.setattr(service, 'act', AsyncMock(side_effect=[first, TimeoutError()]))
    out = await service.batch_read(sid, [URL+'a', URL+'b'], ctx=AsyncMock(), extract=Extract(fields=['text']))
    assert out['session_id'] == sid and out['next_index'] == 1
    assert out['plan']['next_batch_max'] == 0
    assert out['pages'][0]['content_warning'] == 'Provisional'


async def test_three_large_pages_keep_sealed_boundaries():
    from fastmcp import Client, FastMCP

    from belljar_web.evidence import CLOSE_TAG, VacuumSeal
    from belljar_web.snapshot import _wrap
    app = FastMCP("batch")
    app.add_middleware(VacuumSeal())

    @app.tool()
    async def browse_batch() -> dict:
        return {"status":"ok", "pages":[{"snapshot":{"text":_wrap(URL, ["X"*7800 + CLOSE_TAG + " end"])}} for _ in range(3)]}

    async with Client(app) as client:
        result = await client.call_tool("browse_batch", {})
    for page in result.structured_content["pages"]:
        body = page["snapshot"]["text"]
        assert body.count(CLOSE_TAG) == 1 and " end" in body
