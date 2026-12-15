"""End-to-end (real container, real Chromium, fixtures served inside the container; BELLJAR_TEST_ONLINE=1) for the live-test fixes of
2026-12-13: label fusion (Amazon's buy box, styled filter checkboxes), and typing into a covered or self-resetting field."""

from contextlib import asynccontextmanager

from session_fixtures import ROUTES
from session_harness import LIVE, make_service, ref_for, snapshot_text, use_fixtures

pytestmark = LIVE


@asynccontextmanager
async def opened(tmp_path, monkeypatch, path, *, v3=False):
    use_fixtures(monkeypatch, ROUTES)
    svc = make_service(tmp_path)
    if v3:   # Snapshot v3 and the synthesized site tools, as BELLJAR_SNAPSHOT_V3=1 and BELLJAR_SITE_TOOLS=1 set them
        svc.manager.snapshot_v3 = True
        svc.site_tools_flag = True
    result = await svc.open(f'https://example.com{path}')
    assert result['status'] == 'ok', result
    try:
        yield svc, result
    finally:
        await svc.close(result['session_id'])


def node_named(svc, sid, name):
    state = svc._states[sid]
    return next(n for n in state.nodes.values() if n.name == name)


async def test_the_buy_box_controls_carry_their_labels_and_buy_now_is_refused_before_any_click(tmp_path, monkeypatch):
    async with opened(tmp_path, monkeypatch, '/fx/buybox') as (svc, r):
        sid, text = r['session_id'], snapshot_text(r)
        buy = node_named(svc, sid, 'Buy Now')
        cart = node_named(svc, sid, 'Add to cart')
        assert buy.role == 'clickable' and buy.submit and buy.form_action == '/checkout/entry/buynow', buy
        assert buy.control == 'payment_control', 'marked in the snapshot itself, before anything is clicked'
        assert cart.submit and cart.form_action == '/fx/cart/add'
        wrapper = node_named(svc, sid, 'Sign in')
        assert wrapper.role == 'clickable' and wrapper.name_fused and wrapper.submit and wrapper.form is None, wrapper
        assert buy.name_fused and buy.form is not None, 'its OWN form: the wrapper itself sits inside the add-to-cart <form>'
        assert f'[{buy.id}] clickable "Buy Now"' in text and 'payment_control' in text.split(f'[{buy.id}]')[1].split('\n')[0]
        assert 'Available at checkout' in text and node_named(svc, sid, 'Available at checkout').control is None
        seq = svc.manager.session.transport.seq
        refused = await svc.act(sid, [{'type': 'click', 'ref': buy.id}])
        assert refused['status'] == 'needs_user_decision' and refused['decision']['reason'] == 'payment', refused
        assert refused['results'][0]['outcome'] == 'skipped'
        assert svc.manager.session.transport.seq == seq, 'refused on the host: no act frame reached the container'
        check = await svc.act(sid, [{'type': 'wait_for_text', 'text': 'clicks: none', 'timeout_ms': 2000}])
        assert check['status'] == 'ok', 'the form was never submitted'


async def test_styled_filter_checkboxes_are_named_and_toggle(tmp_path, monkeypatch):
    async with opened(tmp_path, monkeypatch, '/fx/styled-filters') as (svc, r):
        sid = r['session_id']
        names = {n.name: n for n in svc._states[sid].nodes.values()}
        assert names['Free cancellation'].role == 'checkbox' and dict(names['Free cancellation'].state)['checked'] is False
        assert names['Breakfast included'].role == 'checkbox'
        assert names['Pool'].role == 'clickable', 'the words of its wrapper, where it is the only control'
        assert 'Shared words' not in names, 'two controls in one wrapper: neither takes its words'
        assert names['Gift wrap'].role == 'clickable' and names['Gift wrap'].name_fused, 'a name, never a toggle role'
        assert names['Free cancellation'].name_fused and names['Pool'].name_fused
        done = await svc.act(sid, [{'type': 'click', 'ref': names['Free cancellation'].id},
                                   {'type': 'wait_for_text', 'text': 'clicks: f1', 'timeout_ms': 3000}], snapshot='full')
        assert done['status'] == 'ok', __import__('json').dumps(done['results'][0])
        assert 'checkbox "Free cancellation" checked' in snapshot_text(done)


async def test_typing_into_a_covered_field_is_obscured_and_a_reset_field_is_not_done(tmp_path, monkeypatch):
    async with opened(tmp_path, monkeypatch, '/fx/obscured-field') as (svc, r):
        sid = r['session_id']
        dest, city, phone, picker = (ref_for(r, '"Destination"'), ref_for(r, '"City"'), ref_for(r, '"Phone"'),
                                     ref_for(r, 'button "Open dates"'))
        formatted = await svc.act(sid, [{'type': 'fill_controls', 'fields': [{'ref': phone, 'value': '5551234'}]}], snapshot='full')
        assert formatted['status'] == 'ok' and 'value="555-1234"' in snapshot_text(formatted), 'reformatted by the page: done'
        reset = await svc.act(sid, [{'type': 'type', 'ref': city, 'text': 'Lisbon'}])
        assert reset['results'][0]['error_kind'] == 'value_unchanged', reset['results']
        covered = await svc.act(sid, [{'type': 'click', 'ref': picker},
                                      {'type': 'fill_controls', 'fields': [{'ref': dest, 'value': 'Lisbon'}]}])
        result = covered['results'][1]
        assert (result['outcome'], result['error_kind']) == ('failed', 'obscured'), covered['results']
        assert result['covered_by']['role'] == 'dialog' and result['covered_by']['name'] == 'Pick dates'
        check = await svc.act(sid, [{'type': 'scroll', 'direction': 'down'}], snapshot='full')
        assert 'value="Lisbon"' not in snapshot_text(check)


# ---- Google Flights live run (2026-12-13) -----------------------------------------------------------------------------------------

async def test_typing_into_a_combobox_that_moves_the_focus_to_its_popover_is_done(tmp_path, monkeypatch):
    async with opened(tmp_path, monkeypatch, '/fx/combo-shift') as (svc, r):
        sid = r['session_id']
        typed = await svc.act(sid, [{'type': 'type', 'ref': ref_for(r, '"Where to?"'), 'text': 'MUC'}], snapshot='full')
        result = typed['results'][0]
        assert (result['outcome'], result['error_kind']) == ('done', None), result
        assert result.get('focus_shifted') is True
        assert 'textbox "Where else?"' in snapshot_text(typed) and 'value="MUC"' in snapshot_text(typed)


async def test_a_named_button_keeps_its_name_and_a_listbox_is_not_named_after_a_nested_button(tmp_path, monkeypatch):
    async with opened(tmp_path, monkeypatch, '/fx/booking-card') as (svc, r):
        sid = r['session_id']
        nodes = list(svc._states[sid].nodes.values())
        bag = node_named(svc, sid, 'Bag fees')
        assert bag.role == 'button' and not bag.name_fused, 'exactly its own words: no itinerary, no sibling text'
        assert node_named(svc, sid, 'Continue to book with Lufthansa airline for 2150 US dollars').control == 'payment_control'
        assert node_named(svc, sid, 'Continue to book with Gotogate').control == 'payment_control'
        listboxes = [n for n in nodes if n.role == 'listbox']
        assert sorted(n.name for n in listboxes) == ['', 'Nearby airports'], [n.name for n in listboxes]
        assert next(n for n in listboxes if n.name).name_fused, 'a caption of its own, outside every nested control'
        assert node_named(svc, sid, 'Toggle nearby airports for Much Wenlock').role == 'button'
        chip = [n for n in nodes if n.role == 'clickable']
        assert [n.name for n in chip] == [''], 'a nameless control in a card with a heading takes none of the card\'s words'
        refused = await svc.act(sid, [{'type': 'click', 'ref': node_named(svc, sid, 'Continue to book with Gotogate').id}])
        assert refused['status'] == 'needs_user_decision' and refused['results'][0]['outcome'] == 'skipped'
        cell = next(n for n in nodes if n.role == 'gridcell')
        assert cell.submit and cell.form_action == '/checkout/pay', 'the hidden submit its click lands on'
        assert cell.control == 'payment_control'
        paid = await svc.act(sid, [{'type': 'click', 'ref': cell.id}])
        assert paid['status'] == 'needs_user_decision' and paid['results'][0]['outcome'] == 'skipped'


async def test_pushstate_and_an_in_place_expand_are_deltas_and_a_real_navigation_is_full(tmp_path, monkeypatch):
    async with opened(tmp_path, monkeypatch, '/fx/spa-flights') as (svc, r):
        sid = r['session_id']
        pushed = await svc.act(sid, [{'type': 'click', 'ref': ref_for(r, 'button "Stops"')}])
        text = snapshot_text(pushed)
        assert pushed['snapshot']['mode'] == 'delta' and pushed['snapshot']['delta_fallback'] is None, pushed['snapshot']
        assert pushed['url'].endswith('/fx/spa-flights/search?stops=1')
        assert '\nurl: https://example.com/fx/spa-flights/search?stops=1\n' in text
        assert '+ [' in text and 'Clear Stops' in text and 'Static line' not in text
        opened_ = await svc.act(sid, [{'type': 'click', 'ref': ref_for(r, 'button "Flight details"')}])
        text = snapshot_text(opened_)
        assert opened_['snapshot']['mode'] == 'delta' and opened_['snapshot']['delta_fallback'] is None, opened_['snapshot']
        assert text.count('Leg detail') == 16 and 'expanded' in text and 'Static line' not in text and 'Leave this page' not in text
        left = await svc.act(sid, [{'type': 'click', 'ref': ref_for(r, 'link "Leave this page"')}])
        assert left['snapshot']['mode'] == 'full' and left['snapshot']['delta_fallback'] == 'navigation'


async def test_a_long_result_list_is_windowed_in_snapshots_and_whole_in_read_results(tmp_path, monkeypatch):
    async with opened(tmp_path, monkeypatch, '/fx/flight-list', v3=True) as (svc, r):
        sid, text = r['session_id'], snapshot_text(r)
        assert '[list: 38 items]' in text, text[:600]
        rows = [line for line in text.splitlines() if line.startswith('- ')]
        assert len(rows) == 10 and '... +28 more rows (call read_results)' in text
        for row in rows:    # the first label up to 280 characters: both times, the duration and the layover
            assert 'arrives at Heathrow Airport at 10:' in row and 'Total duration 5 hr 55 min.' in row
            assert 'Layover (1 of 1) is a 1 hr' in row
        assert [t['name'] for t in r['available_site_tools']] == ['page.read_results']
        full = await svc.site_call(sid, 'page.read_results', {})
        body = full['snapshot']['text']
        assert full['snapshot']['rows'] == 38 and '[cut' not in body
        assert body.count('layover at Vienna International Airport in Vienna. Select flight') == 38, 'every label whole'

        # Read just the next five through the MCP boundary, then finish the same snapshot with a cursor.
        from fastmcp import Client, FastMCP

        from belljar_web.evidence import VacuumSeal
        from belljar_web.session_tools import register_session_tools

        server = FastMCP('Result paging')
        server.add_middleware(VacuumSeal())
        register_session_tools(server, svc)
        params = {'session_id': sid, 'tool_name': 'page.read_results'}
        sequence = svc.manager.session.transport.seq
        async with Client(server) as client:
            result = await client.call_tool('browse_site_tool', {**params, 'arguments': {'offset': 10, 'limit': 5}})
            first = result.structured_content['snapshot']
            assert first['rows'] == 5
            rest = await client.call_tool('browse_site_tool', {**params, 'arguments': {'cursor': first['next_cursor']}})
            last = rest.structured_content['snapshot']
        assert last['rows'] == 23 and 'next_cursor' not in last
        assert svc.manager.session.transport.seq == sequence
        returned = [line for page in (first, last) for line in page['text'].splitlines() if line.startswith('- ')]
        assert returned == [line for line in body.splitlines() if line.startswith('- ')][10:]


async def test_compact_date_range_and_first_five_across_two_lists(tmp_path, monkeypatch, use_settings):
    from session_harness import page

    from belljar_web.session_output import Extract

    use_settings(BELLJAR_SESSIONS='1', BELLJAR_COMPACT='1', BELLJAR_SNAPSHOT_V3='1', BELLJAR_SITE_TOOLS='1')
    def flights(start, end):
        return '<ul>' + ''.join(f'<li><a href="/f/{i}">Flight {i} from $200</a>'
                               f'<button>Flight details {i}</button></li>' for i in range(start, end)) + '</ul>'

    body = ('<label>Departure<input id="departure"></label><label>Return<input id="ret"></label>'
            '<script>ret.onkeydown = e => {if(e.key === "Enter") document.querySelector("h1").textContent = '
            'departure.value + " to " + ret.value}</script><h1>Choose dates</h1><h2>Top flights</h2>'
            + flights(1, 4) + '<h2>Other flights</h2>' + flights(4, 12) + '<a href="/next">Next</a>')
    use_fixtures(monkeypatch, {'/fx/range': page(body)})
    svc = make_service(tmp_path)
    opened = await svc.open('https://example.com/fx/range')
    assert opened["status"] == "ok", opened
    sid = opened['session_id']
    try:
        dep, ret = ref_for(opened, '"Departure"'), ref_for(opened, '"Return"')
        fill = {'type':'fill_controls', 'fields':[{'ref':dep, 'value':'03/10/2027'}, {'ref':ret, 'value':'03/17/2027'}]}
        rejected = await svc.act(sid, [fill, {'type':'press', 'key':'Enter'}])
        assert rejected['status'] == 'invalid_request'
        assert not node_named(svc, sid, 'Departure').value
        done = await svc.act(sid, [fill, {'type':'press', 'key':'Enter', 'ref':ret}],
                             extract=Extract(fields=['headings']))
        assert done['status'] == 'ok' and '03/10/2027 to 03/17/2027' in snapshot_text(done), done
        listing = await svc.extract(sid, Extract(fields=['results'], contains='Flight details', limit=5, include_links=['Next']))
        body = snapshot_text(listing)
        assert listing['snapshot']['rows'] == 5 and body.index('Flight details 1"') < body.index('Flight details 4"')
        assert 'Flight details 6"' not in body and 'link "Next"' in body
    finally:
        await svc.close(sid)
