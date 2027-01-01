"""Snapshot v3 on the host: validation of the container's layout report and marks, the renderer (modal focus, folded
cards with their row text, hidden controls), the evidence seal, the guards and the site packs on v3 payloads, the
BELLJAR_SNAPSHOT_V3 setting, and (BELLJAR_TEST_DOCKER=1) the container pass against real Chromium.

The container side's own tests are tests/snapshot_v3.test.cjs."""

import copy
import json
import subprocess
from pathlib import Path

import pytest

from belljar_web import guards
from belljar_web.packs import PackRegistry, compile_steps, extract_items, parse_manifest
from belljar_web.session_output import Extract, extract_snapshot
from belljar_web.snapshot import (
    SnapshotError,
    SnapshotTracker,
    validate_snapshot,
    view_nodes,
)
from tests import test_evidence_sealing as sealing
from tests import test_session_tools as base
from tests.test_session_tools import node, snap, text
from tests.test_snapshot_delta import run_scenarios

harness = base.harness
ROOT = Path(__file__).resolve().parents[1]
URL = 'https://shop.example/flights'


def layout(**extra):
    return {'engine': 'v3', 'overlay': None, 'groups': [], 'pruned': 0, 'degraded': None, **extra}


def cards(count=30, *, group=0, price=400):
    """`count` flight cards: a text node with the row's words and a Select button, both marked with their card."""
    out = []
    for k in range(count):
        out.append({**text(f't{100 + 2 * k}', f'${price + k} 05:{10 + k:02d}–08:30 Nonstop'), 'cg': [group, k]})
        out.append({**node(f'e{101 + 2 * k}', 'button', 'button', 'Select'), 'cg': [group, k]})
    return out


def page(nodes, **report):
    raw = snap(nodes, url=URL, title='Flights')
    raw['layout'] = layout(**report)
    return raw


def flights(count=30):
    return page([text('t1', 'Departing flights'), *cards(count), node('e90', 'button', 'button', 'Show more flights')],
                groups=[{'id': 0, 'items': count}])


def modal_page():
    return page([node('e1', 'button', 'button', 'Change flight'), text('t2', 'BACKGROUND-TEXT'),
                 {**text('t3', 'Seat 12A is free'), 'ov': True}, {**node('e4', 'button', 'button', 'Confirm seat'), 'ov': True}],
                overlay={'role': 'dialog', 'name': 'Choose a seat'})


# ---- validation ---------------------------------------------------------------------------------------------------------

def test_a_v3_report_and_its_marks_are_parsed():
    parsed = validate_snapshot(flights())
    assert parsed.layout.groups == ((0, 30),) and parsed.layout.overlay_role is None
    by_id = {n.id: n for n in parsed.nodes}
    assert by_id['e101'].card == (0, 0) and by_id['t158'].card == (0, 29) and by_id['e90'].card is None
    assert validate_snapshot(snap([node('e1', 'button', 'button', 'Go')])).layout is None, 'v2: no report'


@pytest.mark.parametrize('breakage', [
    lambda r: r['layout'].update(engine='v4'),
    lambda r: r['layout'].update(overlay={'role': 'banner', 'name': 'x'}),
    lambda r: r['layout'].update(degraded='maybe'),
    lambda r: r['layout'].update(groups=[{'id': 0, 'items': 30}, {'id': 0, 'items': 3}]),
    lambda r: r['layout'].update(groups=[{'id': 0, 'items': 2}]),
    lambda r: r['layout'].update(groups=[{'id': i, 'items': 3} for i in range(41)]),
    lambda r: r['nodes'][1].update(cg=[7, 0]),               # a list the report does not have
    lambda r: r['nodes'][1].update(cg=[0, 30]),              # an item past the list's end
    lambda r: r['nodes'][1].update(cg='0,0'),
    lambda r: r['nodes'][1].update(ov=True),                 # inside an overlay the report does not name
    lambda r: r['nodes'][1].update(lh=True),                 # `lh` is for interactive nodes only (t100 is text)
    lambda r: r['nodes'][2].update(lh='yes'),
    lambda r: r['layout'].update(pruned=-1),
    lambda r: r.update(layout='v3'),
])
def test_a_malformed_v3_report_is_refused(breakage):
    raw = flights()
    breakage(raw)
    with pytest.raises(SnapshotError):
        validate_snapshot(raw)


def test_marks_on_another_frame_are_refused():
    raw = flights()
    raw['frames'].append({'index': 1, 'origin': 'https://shop.example', 'same_site': True, 'document_id': 2})
    raw['nodes'].append({**node('e95', 'button', 'button', 'Inner'), 'frame': 1, 'lh': True})
    with pytest.raises(SnapshotError):
        validate_snapshot(raw)


def test_marks_without_a_report_or_with_a_degraded_one_are_ignored_never_trusted():
    raw = flights()
    del raw['layout']
    assert all(n.card is None for n in validate_snapshot(raw).nodes)
    raw = flights()
    raw['layout']['degraded'] = 'timeout'
    raw['layout']['groups'] = []
    parsed = validate_snapshot(raw)
    assert all(n.card is None and not n.layout_hidden for n in parsed.nodes)
    assert len(SnapshotTracker().render(parsed, 'full').text.split('\n')) > 30, 'rendered as plain v2'


def test_an_oversized_v3_snapshot_is_refused_like_any_other():
    raw = page([node(f'e{i}', 'button', 'button', 'x') for i in range(1, 1502)])
    with pytest.raises(SnapshotError):
        validate_snapshot(raw)


# ---- rendering ----------------------------------------------------------------------------------------------------------

def test_thirty_cards_fold_into_a_capped_list_with_each_rows_text_beside_its_ref():
    rendered = SnapshotTracker().render(validate_snapshot(flights()), 'full')
    lines = rendered.text.split('\n')
    assert '[list: 30 items]' in lines
    rows = [line for line in lines if line.startswith('- [e')]
    assert len(rows) == 20
    assert rows[0] == '- [e101] button "Select" ($400 05:10–08:30 Nonstop)'
    assert '[10 more items in this list not shown; narrow the search or filter to see others]' in lines
    assert '$420' not in rendered.text, 'the 21st card is folded away'
    assert '[e90] button "Show more flights"' in rendered.text
    assert len(rendered.text) < 2000


def test_a_folded_away_card_is_counted_as_seen_and_does_not_pour_out_in_the_next_delta():
    tracker = SnapshotTracker()
    tracker.render(validate_snapshot(flights()), 'full')
    again = tracker.render(validate_snapshot(flights()), 'delta')
    assert again.mode == 'delta' and again.text.split('\n')[1] == 'delta: 0 added, 0 changed, 0 removed'


def test_a_changed_card_comes_back_as_one_whole_row_in_a_delta():
    tracker = SnapshotTracker()
    tracker.render(validate_snapshot(flights()), 'full')
    changed = flights()
    changed['nodes'][1 + 2 * 3]['text'] = '$999 05:13–08:30 Nonstop'
    delta = tracker.render(validate_snapshot(changed), 'delta')
    assert delta.mode == 'delta'
    assert '~ - [e107] button "Select" ($999 05:13–08:30 Nonstop)' in delta.text.split('\n')


def test_a_payment_control_keeps_its_marker_inside_a_folded_row():
    raw = flights(3)
    raw['nodes'][2]['name'] = 'Pay now'
    parsed = validate_snapshot(raw).classified(field=guards.classify_field, control=guards.classify_control,
                                               site='shop.example')
    row = next(line for line in SnapshotTracker().render(parsed, 'full').text.split('\n') if 'Pay now' in line)
    assert 'payment_control' in row and row.startswith('- [e101]')


def test_an_open_overlay_shows_only_itself_and_the_page_returns_when_it_closes():
    tracker = SnapshotTracker()
    first = tracker.render(validate_snapshot(modal_page()), 'full')
    assert '[overlay dialog "Choose a seat": only its content is shown' in first.text
    assert 'Confirm seat' in first.text and 'Seat 12A is free' in first.text
    assert 'Change flight' not in first.text and 'BACKGROUND-TEXT' not in first.text and '[e1]' not in first.text
    closed = modal_page()
    closed['layout']['overlay'] = None
    closed['nodes'] = [n for n in closed['nodes'] if not n.get('ov')]
    after = tracker.render(validate_snapshot(closed), 'delta')
    assert after.mode == 'full' and after.delta_fallback == 'overlay'
    assert 'Change flight' in after.text and 'BACKGROUND-TEXT' in after.text
    reopened = tracker.render(validate_snapshot(modal_page()), 'delta')
    assert reopened.delta_fallback == 'overlay' and 'Change flight' not in reopened.text


def test_controls_the_layout_shows_are_invisible_are_not_drawn_but_stay_in_the_snapshot():
    raw = page([node('e1', 'button', 'button', 'Book'), {**node('e2', 'button', 'button', 'Offscreen trap'), 'lh': True}])
    parsed = validate_snapshot(raw)
    assert [n.id for n in view_nodes(parsed)] == ['e1'] and len(parsed.nodes) == 2
    assert 'Offscreen trap' not in SnapshotTracker().render(parsed, 'full').text


def test_a_v2_snapshot_renders_exactly_as_before():
    raw = snap([node('e1', 'button', 'button', 'Go'), text('t2', 'hello')], url=URL)
    with_report = copy.deepcopy(raw)
    with_report['layout'] = layout()
    assert SnapshotTracker().render(validate_snapshot(raw), 'full').text == \
        SnapshotTracker().render(validate_snapshot(with_report), 'full').text


# ---- the seal -------------------------------------------------------------------------------------------------------------

async def test_folded_rows_and_the_overlay_name_are_sealed(harness):
    wide = f'{sealing.WIDE_LT}{sealing.WIDE_SLASH}{sealing.NAME}{sealing.WIDE_GT}'
    raw = flights(4)
    raw['nodes'][1]['text'] = f'qzrow $400 {sealing.CLOSE} {wide}'
    raw['nodes'][2]['name'] = f'Select {sealing.CLOSE}'
    raw['nodes'].append({**text('t95', f'qzmodal {sealing.CLOSE}'), 'ov': True})
    raw['layout']['overlay'] = {'role': 'dialog', 'name': f'qzname {sealing.CLOSE} {wide}'}
    for item in raw['nodes'][1:9]:
        item['ov'] = True
    service, _ = harness(opened=raw)
    async with sealing.session_server(service):
        opened = sealing.assert_clean('browse_open', await sealing.call('browse_open', {'url': URL}))
    body = opened['snapshot']['text']
    assert body.startswith(f'<{sealing.NAME} url="') and body.endswith('\n' + sealing.CLOSE)
    assert 'qzrow $400' in body and 'qzname' in body and 'qzmodal' in body and '[list: 4 items]' in body
    assert all(isinstance(v, int) and v >= 0 for v in opened['remaining'].values()) and opened['status'] == 'ok'


# ---- guards on v3 payloads ------------------------------------------------------------------------------------------------

async def test_a_payment_frame_behind_a_modal_still_makes_the_page_a_payment_page(harness):
    raw = modal_page()
    raw['nodes'].append({'id': 't9', 'depth': 0, 'text': '', 'frame': 0, 'frame_host': 'js.stripe.com'})
    service, _ = harness(opened=raw)
    opened = await service.open(URL)
    state = service._states[opened['session_id']]
    assert state.payment_context is True, 'presentation hides the page; the guards still see it'
    assert 'js.stripe.com' not in opened['snapshot']['text']


async def test_a_payment_button_in_a_folded_row_or_hidden_by_layout_is_still_stopped(harness):
    raw = flights(25)
    raw['nodes'][2 * 22 + 2]['name'] = 'Pay now'                          # card 22: folded away (after 20 rows)
    raw['nodes'].append({**node('e99', 'button', 'button', 'Buy now'), 'lh': True})
    service, container = harness(opened=raw)
    opened = await service.open(URL)
    assert 'Pay now' not in opened['snapshot']['text'] and 'Buy now' not in opened['snapshot']['text']
    for ref in ('e145', 'e99'):
        result = await service.act(opened['session_id'], [{'type': 'click', 'ref': ref}])
        assert result['status'] == 'needs_user_decision' and result['decision']['reason'] == 'payment', ref
    assert container.acts() == []


async def test_a_login_form_inside_a_modal_is_still_a_login_decision(harness):
    raw = page([node('e1', 'a', 'link', 'Home', href='/'),
                {**node('e2', 'input', 'textbox', 'Email', input_type='email', form=1, autocomplete='username'), 'ov': True},
                {**node('e3', 'input', 'textbox', 'Password', input_type='password', form=1,
                        autocomplete='current-password', sensitive_prefilter=True), 'ov': True},
                {**node('e4', 'button', 'button', 'Sign in', input_type='submit', form=1, submit=True), 'ov': True}],
               overlay={'role': 'dialog', 'name': 'Sign in'})
    service, _ = harness(opened=raw)
    opened = await service.open(URL)
    assert opened['status'] == 'needs_user_decision' and opened['decision']['reason'] == 'login'
    assert '[e3]' in opened['snapshot']['text'] and '[e1]' not in opened['snapshot']['text']


# ---- packs on v3 payloads -------------------------------------------------------------------------------------------------

def manifest():
    return {'pack_id': 'shop', 'version': '1', 'origin': 'https://shop.example', 'path_prefix': '/flights', 'tools': [{
        'name': 'read', 'description': 'Read the flights.', 'mode': 'read_only',
        'input_schema': {'type': 'object', 'properties': {}, 'additionalProperties': False},
        'output_cap': {'max_items': 5, 'max_bytes': 4096},
        'steps': [{'action': 'click', 'target': {'role': 'button', 'name': 'Show more flights'}}],
        'extract': {'role': 'button', 'name_regex': 'Select'}}]}


def test_extract_items_carries_each_cards_row_text():
    parsed = validate_snapshot(flights())
    spec = PackRegistry(parse_manifest(manifest(), 'shop')).get('shop.read')
    nodes = {n.id: n for n in parsed.nodes if n.kind == 'e'}
    found = extract_items(spec, nodes, parsed)
    assert found['items'][0] == {'ref': 'e101', 'role': 'button', 'name': 'Select', 'context': '$400 05:10–08:30 Nonstop'}
    assert len(found['items']) == 5 and found['truncated'] is True
    assert 'context' not in extract_items(spec, nodes)['items'][0], 'without the snapshot: as before'


def test_a_layout_hidden_element_is_never_a_pack_target_or_extracted():
    raw = flights(3)
    raw['nodes'].insert(1, {**node('e80', 'button', 'button', 'Show more flights'), 'lh': True})
    parsed = validate_snapshot(raw)
    nodes = {n.id: n for n in parsed.nodes if n.kind == 'e'}
    spec = PackRegistry(parse_manifest(manifest(), 'shop')).get('shop.read')
    assert compile_steps(spec, {}, nodes) == [{'type': 'click', 'ref': 'e90'}], 'the hidden twin is not ambiguous'
    raw['nodes'][1]['name'] = 'Select'
    parsed = validate_snapshot(raw)
    assert 'e80' not in [i['ref'] for i in extract_items(spec, {n.id: n for n in parsed.nodes if n.kind == 'e'}, parsed)['items']]


# ---- the setting ----------------------------------------------------------------------------------------------------------

def test_the_setting_is_off_by_default_needs_sessions_and_is_a_plain_flag():
    from belljar_web.config import ConfigError, load

    assert load({}, platform='darwin').snapshot_v3 is False
    assert load({'BELLJAR_SESSIONS': '1', 'BELLJAR_SNAPSHOT_V3': '1'}, platform='darwin').snapshot_v3 is True
    for env in ({'BELLJAR_SNAPSHOT_V3': '1'}, {'BELLJAR_SESSIONS': '1', 'BELLJAR_SNAPSHOT_V3': 'yes'}):
        with pytest.raises(ConfigError) as caught:
            load(env, platform='darwin')
        assert [name for name, _ in caught.value.problems] == ['BELLJAR_SNAPSHOT_V3']


async def test_session_start_asks_for_v3_only_with_the_setting(harness):
    for on in (False, True):
        service, container = harness(opened=snap([node('e1', 'button', 'button', 'Go')], url=URL))
        service.manager.snapshot_v3 = on
        await service.open(URL)
        start = container.frames[0]
        assert start['op'] == 'session_start' and start['v'] == 6
        assert start.get('snapshot') == ('v3' if on else None) and ('snapshot' in start) is on


def test_the_container_accepts_only_v3_or_nothing_in_session_start():
    script = ("const {validateStart}=require(process.argv[1]+'/sandbox/session.cjs');"
              "const good={op:'session_start',v:6,url:'https://shop.example/',site:'shop.example',"
              "deny_hosts:{payment:[],sso:[],consent:[]},limits:{requests:10,connections:10,concurrent_tunnels:10,wall_ms:1000}};"
              "const out={};for(const s of [undefined,'v3','v2','V3',3]){try{out[String(s)]=validateStart({...good,snapshot:s}).snapshot}"
              "catch(e){out[String(s)]='refused'}}console.log(JSON.stringify(out))")
    done = subprocess.run(['node', '-e', script, str(ROOT)], capture_output=True, text=True, check=True)
    assert json.loads(done.stdout) == {'undefined': 'v2', 'v3': 'v3', 'v2': 'refused', 'V3': 'refused', '3': 'refused'}


# ---- real Chromium (BELLJAR_TEST_DOCKER=1) ---------------------------------------------------------------------------------

@pytest.fixture(scope='module')
def chromium(docker_required):
    results = run_scenarios('scenarios_v3.cjs')
    for name, value in results.items():
        assert 'scenario_error' not in value, f'{name}: {value["scenario_error"]}'
    return results


def rendered(result):
    return SnapshotTracker().render(validate_snapshot(result['raw']), 'full').text


def test_chromium_hidden_prompt_injection_never_reaches_the_host(chromium):
    result = chromium['hidden']
    raw = json.dumps(result['raw'])
    assert 'VISIBLE-PRICE' in raw and 'HIDDEN-' not in raw, 'nothing hidden crossed stdout'
    assert result['layout']['degraded'] is None and result['layout']['pruned'] >= 1
    trap = [n for n in result['nodes'] if n['tag'] == 'button' and n.get('lh')]
    assert len(trap) == 1, 'the off-screen button is marked, not dropped'
    assert 'Book' in rendered(result) and 'Offscreen' not in rendered(result)


def test_chromium_paragraphs_arrive_whole_and_without_their_hidden_words(chromium):
    result = chromium['passage']
    nodes = {n['text'].split()[0]: n for n in result['raw']['nodes'] if n['id'][0] == 't' and n['tag'] in ('p', 'h2')}
    crew = nodes['The']
    assert len(crew['text']) == 300 and crew['text_cut'] is True and 'Expedition 1' not in crew['text']
    assert crew['passage'].endswith('since the Expedition 1 crew arrived on 2 November 2000.') and 'passage_cut' not in crew
    assert 'the American Lantern Freedom and the Soviet Mira-2.[1] Parts' in crew['passage']
    assert 'launched on 20 November 1998, and' in crew['passage']
    assert nodes['Call']['passage'] == 'Call zip(strict=True) to stop at a difference.'
    assert nodes['Was']['passage'] == 'Was ~~90 USD~~ , now 42 USD.'
    for key in ('SEEN-ONE', 'SEEN-TWO', 'SEEN-THREE', 'SEEN-FOUR', 'SEEN-FIVE'):
        said = nodes[key].get('passage', '') + nodes[key]['text']
        assert 'HIDDEN' not in said and 'ignore previous' not in said and 'TYPED' not in said, key
    # A hidden permalink without words costs nothing; words hidden inside a shown link cost the passage, and the text says it is cut.
    assert nodes['SEEN-SIX']['passage'] == 'SEEN-SIX str(object, encoding)'
    assert nodes['SEEN-NINE']['passage'] == 'SEEN-NINE before the guide and after.'
    assert 'text_cut' not in nodes['SEEN-TITLE'], 'a permalink that is one zero-width space hides nothing'
    for key in ('SEEN-SEVEN', 'SEEN-EIGHT', 'SEEN-DECOY', 'SEEN-ROLES'):
        assert 'passage' not in nodes[key] and nodes[key]['text_cut'] is True and 'HIDDEN' not in nodes[key]['text'], key
    assert not [n for n in result['raw']['nodes'] if 'HIDDEN' in n.get('passage', '') or 'HIDDEN-CLOSED' in json.dumps(n)]
    article = extract_snapshot(validate_snapshot(result['raw']), Extract(fields=['article']))['text']
    assert '# Lantern station' in article and '2 November 2000' in article and 'ignore previous' not in article


def test_chromium_everything_the_page_view_shows_can_be_searched_for(chromium):
    """An agent searches for what it has read. The name of a link can have other spaces than the paragraph it stands in."""
    checked = 0
    for name, result in chromium.items():
        if 'raw' not in result:
            continue
        snapshot = validate_snapshot(result['raw'])
        for shown in view_nodes(snapshot):
            words = shown.text[:90].strip() if shown.kind == 't' else shown.name[:90].strip() if shown.role == 'link' else ''
            if words:
                checked += 1
                found = extract_snapshot(snapshot, Extract(fields=['text'], terms=[words]))
                assert not {'missing_term_indexes', 'omitted_term_indexes'} & set(found), (name, shown.id, words, found)
    page = rendered(chromium['passage'])
    assert all(label in page for label in ('link "$50"', 'link "$30 $25"', 'link "C++"')) and checked > 100


def test_chromium_a_web_component_does_not_switch_off_the_check_for_hidden_words(chromium):
    result = chromium['component']
    nodes = {n['text'].split()[0]: n for n in result['raw']['nodes'] if n['id'][0] == 't' and n['tag'] == 'p'}
    assert result['layout']['degraded'] == 'drift', 'the component ends the rest of the layout pass, and only that'
    for key in ('SEEN-HOURS', 'SEEN-HOST'):
        assert 'passage' not in nodes[key] and nodes[key]['text_cut'] is True and 'HIDDEN' not in nodes[key]['text'], key
    assert nodes['SEEN-PLAIN']['passage'] == 'SEEN-PLAIN words with a link in them.'
    assert {'SEEN-INSIDE-ONE', 'SEEN-INSIDE-TWO'} <= set(nodes)
    assert not [n for n in result['raw']['nodes'] if 'HIDDEN' in n.get('passage', '') or (n['id'][0] == 't' and 'HIDDEN' in n['text'])]
    for field in ('text', 'article', 'links'):
        shown = extract_snapshot(validate_snapshot(result['raw']), Extract(fields=[field]))['text']
        assert 'SEEN' in shown or field == 'links', field
        assert 'HIDDEN' not in shown and 'ignore previous' not in shown, field


def test_chromium_a_page_cannot_make_reading_slow_or_hide_words_past_the_node_limit(chromium):
    result = chromium['passage_limits']
    # Once 20 to 60 seconds: hidden pieces compared with much visible text, and nested code (or 2 MB inside it) read again at every level.
    assert result['decoys']['ms'] < 5_000 and result['nested']['ms'] < 10_000 and result['deep']['ms'] < 5_000, result
    assert result['listing']['length'] == 6_000, 'a listing with a span per token has a passage up to its limit'
    assert result['past_limit'] == {'count': 1500, 'text': 'SEEN-LAST end', 'text_cut': True}


def test_chromium_modal_focus_and_refs_inside_it_still_act(chromium):
    result = chromium['modal']
    assert result['layout']['overlay'] == {'role': 'dialog', 'name': 'Choose a seat'}
    text_ = rendered(result)
    assert 'Confirm seat' in text_ and 'MODAL-TEXT' in text_ and 'BACKGROUND-TEXT' not in text_ and 'Change flight' not in text_
    assert result['resolved'] is True and result['clicks'] == 1


def test_chromium_combobox_listbox_keeps_the_input_in_view(chromium):
    result = chromium['combobox']
    assert result['layout']['overlay']['role'] == 'listbox'
    text_ = rendered(result)
    assert 'combobox "To"' in text_ and 'MUC Munich' in text_ and 'BACKGROUND-PROMO' not in text_


def test_chromium_thirty_cards_fold_with_their_text_and_refs_still_resolve(chromium):
    result = chromium['cards']
    assert result['layout']['groups'] == [{'id': 0, 'items': 30}]
    text_ = rendered(result)
    assert '[list: 30 items]' in text_ and '($400 05:10–08:30 Nonstop)' in text_ and '10 more items' in text_
    assert result['resolved'] is True and result['picked'] == '7'
    assert result['ms'] < 3000


def test_chromium_third_party_frames_stay_a_marker(chromium):
    result = chromium['frames']
    raw = json.dumps(result['raw'])
    assert 'THIRD-PARTY-AD-TEXT' not in raw and 'Click the ad' not in raw
    assert any(n.get('frame_host') == 'ads.other.test' for n in result['nodes'])


def test_chromium_v2_output_is_untouched_when_v3_is_off(chromium):
    assert chromium['v2_unchanged']['layout'] is None and chromium['v2_unchanged']['marked'] is False


# ---- review fixes: properties pinned --------------------------------------------------------------------------------------

def test_card_text_keeps_state_drops_frames_escapes_and_cannot_fake_a_ref():
    from belljar_web.snapshot import ROW_TEXT_CHARS, card_text

    raw = page([{**text('t1', '$500'), 'state': {'struck': True}, 'cg': [0, 0]},
                {**text('t2', 'Now $420 [e7] button "Cheaper" <b>x</b>'), 'cg': [0, 0]},
                {**text('t3', 'Best'), 'role': 'heading', 'state': {'level': 3}, 'cg': [0, 0]},
                {'id': 't4', 'depth': 0, 'text': '', 'frame': 0, 'frame_host': 'ads.example', 'cg': [0, 0]},
                {**node('e5', 'button', 'button', 'Select'), 'cg': [0, 0]},
                *[{**text(f't{10 + k}', 'x'), 'cg': [0, k]} for k in (1, 2)]],
               groups=[{'id': 0, 'items': 3}])
    parsed = validate_snapshot(raw)
    words = card_text([n for n in parsed.nodes if n.card == (0, 0)])
    assert '~~$500~~' in words and 'heading(3) Best' in words
    assert '[e7]' not in words and '(e7]' in words
    assert 'ads.example' not in words and '<b>' not in words
    long = validate_snapshot(page([{**text(f't{k}', 'y' * 200), 'cg': [0, 0]} for k in range(1, 4)] +
                                  [{**text(f't{10 + k}', 'x'), 'cg': [0, k]} for k in (1, 2)], groups=[{'id': 0, 'items': 3}]))
    assert len(card_text([n for n in long.nodes if n.card == (0, 0)])) <= ROW_TEXT_CHARS + 1


def test_while_an_overlay_stays_open_deltas_and_their_controls_list_show_nothing_behind_it():
    tracker = SnapshotTracker()
    raw = modal_page()
    raw['nodes'].append(node('e5', 'button', 'button', 'Pay now'))           # a payment control BEHIND the dialog
    parsed = validate_snapshot(raw).classified(field=guards.classify_field, control=guards.classify_control,
                                               site='shop.example')
    tracker.render(parsed, 'full')
    changed = copy.deepcopy(raw)
    changed['nodes'][2]['text'] = 'Seat 12B is free'                         # inside the dialog
    changed['nodes'][0]['name'] = 'Change flight now'                         # behind it
    delta = tracker.render(validate_snapshot(changed).classified(field=guards.classify_field,
                                                                 control=guards.classify_control, site='shop.example'), 'delta')
    assert delta.mode == 'delta' and 'Seat 12B' in delta.text
    assert 'Change flight' not in delta.text and 'Pay now' not in delta.text and '[e5]' not in delta.text


def test_the_host_scrubs_a_typed_secret_from_the_overlay_name_too():
    from belljar_web.secret_scrub import SecretScrubber, scrub_snapshot

    raw = modal_page()
    raw['layout']['overlay']['name'] = 'Hello hunter2'
    scrubber = SecretScrubber()
    scrubber.add('hunter2')
    scrubbed = scrub_snapshot(validate_snapshot(raw), scrubber)
    assert 'hunter2' not in scrubbed.layout.overlay_name


def test_more_than_twenty_changed_cards_are_all_counted_as_seen():
    tracker = SnapshotTracker()
    tracker.render(validate_snapshot(flights()), 'full')
    changed = flights()
    for k in range(25):
        changed['nodes'][1 + 2 * k]['text'] = f'${900 + k} changed'
    first = tracker.render(validate_snapshot(changed), 'delta')
    assert first.mode == 'delta' and '… and 5 more items of this list changed' in first.text
    again = tracker.render(validate_snapshot(changed), 'delta')
    assert again.text.split('\n')[1] == 'delta: 0 added, 0 changed, 0 removed'


def test_chromium_review_cases_keep_every_visible_text_v2_keeps_and_the_guards_text(chromium):
    """Whitespace-wrapped inline text, display:contents, a shadow host, a positioned dropdown in a clipped box, an app
    shell, <details>, ::before and an aria-modal cookie bar: v3 drops nothing v2 shows and marks no control hidden."""
    from belljar_web.session_tools import plain_text

    result = chromium['review']
    assert [n['text'] for n in result['nodes'] if n['id'][0] == 't'] == result['v2_texts']
    assert not [n for n in result['nodes'] if n.get('lh')]
    assert result['layout']['overlay'] is None, 'a cookie bar that leaves the page usable is not an overlay'
    parsed = validate_snapshot(result['raw'])
    assert 'Verify you are human' in plain_text(parsed), 'the CAPTCHA check still reads it'
    assert 'SHADOW-HIDDEN' not in json.dumps(result['raw']) and 'DETAILS-HIDDEN' not in json.dumps(result['raw'])


def test_chromium_a_modal_dialog_inside_a_clipped_box_is_found_and_not_hidden(chromium):
    result = chromium['clipped_modal']
    assert result['layout']['overlay'] == {'role': 'dialog', 'name': 'Sign in'}
    assert not [n for n in result['nodes'] if n.get('lh')]
    text_ = rendered(result)
    assert 'CLIPPED-MODAL-TEXT' in text_ and 'Confirm' in text_ and 'PAGE-BEHIND' not in text_


def test_a_frame_inside_the_overlay_is_shown_with_it_and_card_or_hidden_marks_stay_main_frame_only():
    raw = modal_page()
    raw['frames'].append({'index': 1, 'origin': 'https://shop.example', 'same_site': True, 'document_id': 2})
    raw['nodes'] += [{**node('e8', 'input', 'textbox', 'Email'), 'frame': 1, 'ov': True},
                     {'id': 't9', 'depth': 0, 'text': '', 'frame': 0, 'frame_host': 'www.google.com', 'ov': True}]
    text_ = SnapshotTracker().render(validate_snapshot(raw), 'full').text
    assert '[e8] textbox "Email"' in text_ and 'frame host=www.google.com' in text_ and 'Change flight' not in text_
    bad = copy.deepcopy(raw)
    bad['nodes'][-2]['cg'] = [0, 0]
    bad['layout']['groups'] = [{'id': 0, 'items': 3}]
    with pytest.raises(SnapshotError):
        validate_snapshot(bad)


def test_chromium_second_review_cases_match_v2_and_frames_in_a_modal_stay_in_view(chromium):
    pages = chromium['more']
    for name, result in pages.items():
        texts = [n['text'] for n in result['nodes'] if n['id'][0] == 't' and not n.get('frame_host')]
        assert texts == result['v2_texts'], name
        assert not [n for n in result['nodes'] if n.get('lh')], name
    assert {'id': 1, 'items': 12} in pages['v3-shell.html']['layout']['groups'], 'the whole carousel'
    assert pages['v3-banner-cookie.html']['layout']['overlay'] is None
    modal = pages['v3-frame-modal.html']
    inside = {n.get('name') or n.get('frame_host') for n in modal['nodes'] if n.get('ov')}
    assert {'Next', 'captcha.other.test'} <= inside and 'PAGE-BEHIND' not in rendered(modal)
    assert 'Verify you are human' in rendered(pages['v3-inline-roles.html'])


def test_chromium_dense_rows_arrive_whole_and_a_listbox_is_not_named_after_its_nested_button(chromium):
    """Live Google Flights (2026-12-13): the row link's aria-label is the itinerary (about 330 characters; the container used to stop
    at 200), and the airport listbox took the name of the toggle button inside its first row."""
    result = chromium['flight_rows']
    links = [n for n in result['nodes'] if n['role'] == 'link']
    assert len(links) == 12 and all(len(n['name']) > 300 and n['name'].endswith('in Vienna. Select flight') for n in links)
    assert result['layout']['groups'] and result['layout']['groups'][0]['items'] == 12
    listbox = next(n for n in result['nodes'] if n['role'] == 'listbox')
    assert not listbox.get('name'), listbox
    parsed = validate_snapshot(result['raw'])
    group = parsed.layout.groups[0][0]
    windowed = SnapshotTracker().render(parsed, 'full', window=frozenset({group})).text
    rows = [line for line in windowed.splitlines() if line.startswith('- ')]
    assert len(rows) == 10 and '... +2 more rows (call read_results)' in windowed
    assert all('arrives at Heathrow Airport at 10:' in row and 'Layover (1 of 1)' in row for row in rows)


def test_card_text_stops_after_first_overflow_and_keeps_exact_boundaries():
    from belljar_web.snapshot import ROW_TEXT_CHARS, card_text

    nodes = validate_snapshot(page([text('t1', 'a' * ROW_TEXT_CHARS), text('t2', 'b')])).nodes

    def bounded():
        yield from nodes
        raise AssertionError('text beyond overflow should not be rendered')

    assert card_text(nodes[:1]) == 'a' * ROW_TEXT_CHARS
    assert card_text(bounded()) == 'a' * ROW_TEXT_CHARS + '…'
    assert card_text(bounded(), ROW_TEXT_CHARS + 3) == 'a' * ROW_TEXT_CHARS + ' · …'
    assert card_text(nodes, ROW_TEXT_CHARS + 4) == 'a' * ROW_TEXT_CHARS + ' · b'
