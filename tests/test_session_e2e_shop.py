"""An ordinary shop homepage is usable, a real card form is still a payment page (regression, 2026-11-21).

Live: real container, real Chromium, the production snapshot walker and guards. Fixtures are served inside the container.
"""

import asyncio
from pathlib import Path

from session_harness import (
    LIVE,
    page,
    ref_for,
    snapshot_text,
)
from test_session_e2e import opened

pytestmark = LIVE
FIX = Path(__file__).resolve().parent / 'fixtures/session'
SHOP = {
    '/fx/shop': {'body': (FIX / 'shop_home.html').read_text()},
    '/fx/shop-card': {'body': (FIX / 'shop_card_form.html').read_text()},
    # The security re-review's whole-page scenarios (each MUST be a payment page): the fields are named by their LABEL text or by machine names only.
    '/fx/he-order': page(
        "<h1>פרטי תשלום</h1><form action='/fx/x' method='post'><label>מס' כרטיס <input type='tel' autocomplete='off'></label>"
        "<label>תאריך תוקף <select><option>01</option><option>02</option></select></label><label>שנה <select><option>2027</option></select></label>"
        "<label>3 ספרות בגב הכרטיס <input type='tel'></label><button type='submit'>המשך</button></form>", 'הזמנה'),
    '/fx/en-split': page(
        "<h1>Details</h1><form action='/fx/x' method='post'><input name='cc_part1' type='tel'><input name='cc_part2' type='tel'>"
        "<input name='cc_part3' type='tel'><input name='cc_part4' type='tel'>"
        "<label>Expiry Month <select name='expiry_month'><option>01</option><option selected>07</option></select></label>"
        "<input aria-label='CSC'><button type='submit'>Continue</button></form>", 'Details'),
    '/fx/bank-details': page(
        "<h1>Bank details</h1><form action='/fx/x' method='post'>IBAN <input name='iban' value='IL620108000000099999999'>"
        "Valid <select name='card_exp'><option>06</option><option selected>11</option></select><button type='submit'>Save</button></form>",
        'Bank'),
    '/fx/editable-card': page(
        "<h1>Details</h1><div contenteditable='true' role='group' aria-label='Credit card number'>4580</div><button>Go</button>", 'Details'),
    # Security re-review of 26ef48e: an editable control must stay a control (anything that "buys" sets the title to BOUGHT).
    '/fx/product-widget': page(
        "<h1>Widget 3000</h1><div id='b' role='button' contenteditable='true' tabindex='0' "
        "onclick=\"document.title='BOUGHT'\" onkeydown=\"if(event.key==='Enter'||event.key===' '){document.title='BOUGHT'}\" "
        "style='position:absolute;left:20px;top:80px;width:160px;height:40px;background:#cde'>Buy now</div>"
        "<div role='textbox' contenteditable='true' aria-label='Notes' style='position:absolute;left:20px;top:160px;width:300px;height:40px'></div>",
        'W3000'),
    '/fx/note-form': page(
        "<h1>Note</h1><form action='/fx/placed' method='post' onsubmit=\"document.title='PLACED'\">"
        "<input name='note' aria-label='Note'><button type='submit'>Place order</button></form>", 'Note'),
    '/fx/ref-number': page(
        "<h1>Reference</h1><form action='/fx/x' method='get'><input name='reference' aria-label='Reference' value='4242 4242 4242 4242'>"
        "<input name='note' aria-label='Memo' value='order 12345'><button type='submit'>Look up</button></form>", 'Reference'),
    '/fx/flight-search': page(
        "<h1>Book a flight</h1><form action='/fx/x' method='get'><input aria-label='From'><input aria-label='To'>"
        "<input aria-label='Departure' placeholder='DD/MM/YYYY'><input aria-label='Return' placeholder='dd/mm/yyyy'>"
        "<input aria-label='Date of birth' placeholder='JJ/MM/AAAA'><button type='submit'>Search flights</button></form>", 'Flights'),
    # --- 2ba3efb re-review: every way to activate a Buy-now / Place-order control WITHOUT the control rules sets the title to BOUGHT / PLACED ---
    '/fx/bypass-controls': page(
        "<h1>Controls</h1>"
        "<button onclick=\"document.title='BOUGHT'\" onkeydown=\"document.title='BOUGHT'\">Buy alpha</button>"
        "<div role='button' tabindex='0' onclick=\"document.title='BOUGHT'\" onkeydown=\"document.title='BOUGHT'\">Buy beta</div>"
        "<details><summary role='button' onclick=\"document.title='BOUGHT'\" onkeydown=\"document.title='BOUGHT'\">Buy gamma</summary><p>x</p></details>"
        "<button role='textbox' onclick=\"document.title='BOUGHT'\" onkeydown=\"document.title='BOUGHT'\">Buy delta</button>"
        "<form action='/fx/placed' method='post' onsubmit=\"document.title='PLACED';return false\"><input type='submit' value='Place order'></form>"
        "<form action='/fx/placed' method='post' onsubmit=\"document.title='PLACED';return false\"><button type='submit'>Place order two</button></form>"
        "<input type='search' aria-label='Search products'>", 'Controls'),
    '/fx/bypass-links': page(
        "<h1>Links</h1><div id='out'>idle</div>"
        "<a href='#' onclick=\"document.title='BOUGHT';return false\">Buy one</a>"
        "<a href='' onclick=\"document.title='BOUGHT';return false\">Buy two</a>"
        "<a href='#buy' onclick=\"document.title='BOUGHT';return false\">Buy three</a>"
        "<a href='?' onclick=\"document.title='BOUGHT';return false\">Buy four</a>"
        "<a href='/fx/bypass-links' onclick=\"document.title='BOUGHT';return false\">Buy five</a>"
        "<a href='#' role='button' onclick=\"document.title='BOUGHT';return false\">Place order three</a>"
        "<div role='checkbox' tabindex='0' onclick=\"document.title='BOUGHT'\" onkeydown=\"document.title='BOUGHT'\">Buy six</div>"
        "<div role='textbox' aria-label='Buy seven' tabindex='0' onclick=\"document.title='BOUGHT'\" onkeydown=\"document.title='BOUGHT'\">Buy seven</div>"
        "<a href='/fx/checkout/pay' role='textbox' onclick=\"document.title='BOUGHT';return false\">Buy eight</a>"
        "<a href='/fx/consent-target'>Acme Widget 3000</a>", 'Links'),
    '/fx/bypass-label': page(
        "<h1>Label</h1><label for='hid' style='cursor:pointer;display:block;padding:8px'>Continue</label>"
        "<form action='/fx/placed' method='post' onsubmit=\"document.title='PLACED';return false\">"
        "<button id='hid' type='submit' style='display:none'>Place order</button></form>", 'Label'),
    '/fx/bypass-autosubmit': page(
        "<h1>Auto</h1><form id='f' action='/fx/placed' method='post' "
        "onsubmit=\"event.preventDefault();fetch('/fx/placed',{method:'POST',body:'x=1'}).then(function(){document.title='PLACED'}).catch(function(){document.title='BLOCKED'})\">"
        "<input name='code' aria-label='Code' oninput=\"if(this.value.length>=4)document.getElementById('f').requestSubmit()\">"
        "<select name='size' aria-label='Size' onchange=\"document.getElementById('f').requestSubmit()\"><option>S</option><option>L</option></select>"
        "<button type='submit'>Buy now</button></form>", 'Auto'),
    '/fx/shop-search': page("<h1>תוצאות חיפוש</h1><p>נמצאו 3 מוצרים</p>", 'תוצאות'),
}


async def test_a_shop_homepage_with_promo_links_about_validity_and_credit_is_not_a_payment_page(tmp_path, monkeypatch):
    async with opened(tmp_path, monkeypatch, '/fx/shop', routes=SHOP) as (service, first):
        assert first['status'] == 'ok', (first['status'], first.get('decision'))
        text = snapshot_text(first)
        assert 'בתוקף עד' in text and 'valid until' in text, 'the promo links are in the snapshot'
        assert 'payment_control' not in text and 'sensitive=payment' not in text, text
        sid = first['session_id']
        box, button = ref_for(first, 'combobox "חיפוש מוצרים"'), ref_for(first, 'button "חפש"')
        typed = await service.act(sid, [{'type': 'type', 'ref': box, 'text': 'iphone'}, {'type': 'click', 'ref': button}])
        assert typed['status'] == 'ok', (typed['status'], typed.get('decision'), typed['results'])
        assert 'תוצאות חיפוש' in snapshot_text(typed)
        back = await service.act(sid, [{'type': 'back'}], snapshot='full')
        cart = ref_for(back, 'button "עגלת קניות"')
        clicked = await service.act(sid, [{'type': 'click', 'ref': cart}], snapshot='full')
        assert clicked['status'] == 'ok' and 'העגלה ריקה' in snapshot_text(clicked), 'the cart button is an ordinary control'
        gift = await service.act(sid, [{'type': 'click', 'ref': ref_for(clicked, 'link "כרטיס מתנה / תו דיגיטלי"')}])
        assert gift['status'] != 'needs_user_decision' or gift['decision']['reason'] != 'payment', 'a gift-card link is a link'


async def test_real_card_fields_on_an_ordinary_path_still_make_the_page_a_payment_page(tmp_path, monkeypatch):
    async with opened(tmp_path, monkeypatch, '/fx/shop-card', routes=SHOP) as (_, first):
        assert first['status'] == 'needs_user_decision' and first['decision']['reason'] == 'payment', first['status']
        text = snapshot_text(first)
        assert 'payment_control' in text or 'sensitive=payment' in text, text


import pytest


@pytest.mark.parametrize('path', ['/fx/he-order', '/fx/en-split', '/fx/bank-details', '/fx/editable-card'])
async def test_review_pages_with_card_or_bank_fields_named_only_by_label_or_machine_name_are_payment_pages(tmp_path, monkeypatch, path):
    async with opened(tmp_path, monkeypatch, path, routes=SHOP) as (_, first):
        assert first['status'] == 'needs_user_decision' and first['decision']['reason'] == 'payment', (path, first['status'])
        text = snapshot_text(first)
        assert 'payment_control' in text or 'sensitive=payment' in text, text


async def test_a_prefilled_iban_input_and_a_selected_expiry_month_are_never_shown_to_the_agent(tmp_path, monkeypatch):
    async with opened(tmp_path, monkeypatch, '/fx/bank-details', routes=SHOP) as (_, first):
        text = snapshot_text(first)
        assert 'IL620108000000099999999' not in text and 'IL62' not in text, 'the prefilled IBAN value is not emitted'
        assert 'filled' in text, 'only that it is filled'
        assert 'value="11"' not in text and 'value=11' not in text, 'nor the selected expiry month'


async def test_an_editable_buy_now_control_stays_a_control_for_click_enter_space_and_typing(tmp_path, monkeypatch):
    async with opened(tmp_path, monkeypatch, '/fx/product-widget', routes=SHOP) as (service, first):
        sid = first['session_id']
        assert first['status'] == 'ok', first['status']
        buy = ref_for(first, 'Buy now')
        attempts = [{'type': 'click', 'ref': buy}, {'type': 'press', 'ref': buy, 'key': 'Enter'}, {'type': 'press', 'ref': buy, 'key': 'Space'},
                    {'type': 'type', 'ref': buy, 'text': 'x', 'submit': True}, {'type': 'type', 'ref': buy, 'text': 'x', 'keys': True}]
        for action in attempts:
            result = await service.act(sid, [action])
            if action['type'] == 'type':          # typing into a control is refused outright (C1), the others are payment decisions
                assert result['status'] == 'action_failed' and result['results'][0]['error_kind'] == 'field_forbidden', (action, result['status'])
            else:
                assert result['status'] == 'needs_user_decision' and result['decision']['reason'] == 'payment', (action, result['status'])
            assert 'BOUGHT' not in result['title'], action
        notes = ref_for(first, 'textbox "Notes"')
        typed = await service.act(sid, [{'type': 'type', 'ref': notes, 'text': 'for my brother'}])
        assert typed['status'] == 'ok', 'a real editable text field is still usable'


async def test_text_typed_with_keys_cannot_press_enter_and_submit_a_place_order_form(tmp_path, monkeypatch):
    async with opened(tmp_path, monkeypatch, '/fx/note-form', routes=SHOP) as (service, first):
        sid = first['session_id']
        box = ref_for(first, 'textbox "Note"')
        for text in ('hi\n', 'hi\r'):
            refused = await service.act(sid, [{'type': 'type', 'ref': box, 'text': text, 'keys': True}])
            assert refused['status'] == 'invalid_request', text
        stopped = await service.act(sid, [{'type': 'type', 'ref': box, 'text': 'hi', 'submit': True}])
        assert stopped['status'] == 'needs_user_decision' and stopped['decision']['reason'] == 'payment'
        assert 'PLACED' not in stopped['title']
        fine = await service.act(sid, [{'type': 'type', 'ref': box, 'text': 'hello', 'keys': True}])
        assert fine['status'] == 'ok' and 'PLACED' not in fine['title']


async def test_a_luhn_valid_number_in_an_unrecognised_field_is_withheld_but_an_ordinary_value_is_shown(tmp_path, monkeypatch):
    async with opened(tmp_path, monkeypatch, '/fx/ref-number', routes=SHOP) as (_, first):
        assert first['status'] == 'ok', first['status']
        text = snapshot_text(first)
        assert '4242 4242' not in text, 'the card-shaped value is not emitted'
        assert 'order 12345' in text, 'an ordinary value still is'


async def test_a_flight_search_form_with_dd_mm_yyyy_date_fields_is_not_a_payment_page(tmp_path, monkeypatch):
    async with opened(tmp_path, monkeypatch, '/fx/flight-search', routes=SHOP) as (service, first):
        assert first['status'] == 'ok', (first['status'], first.get('decision'))
        sid = first['session_id']
        typed = await service.act(sid, [{'type': 'type', 'ref': ref_for(first, 'textbox "Departure"'), 'text': '12/12/2026'}])
        assert typed['status'] == 'ok', typed['status']


async def _refused(service, sid, action):
    result = await service.act(sid, [action])
    assert result['status'] in {'needs_user_decision', 'action_failed'}, (action, result['status'])
    assert 'BOUGHT' not in result['title'] and 'PLACED' not in result['title'], (action, result['title'])
    return result


async def test_c1_typing_with_keys_cannot_activate_a_button_a_summary_a_submit_input_or_a_button_role_textbox(tmp_path, monkeypatch):
    async with opened(tmp_path, monkeypatch, '/fx/bypass-controls', routes=SHOP) as (service, first):
        sid = first['session_id']
        for label in ('Buy alpha', 'Buy beta', 'Buy gamma', 'Buy delta', 'Place order', 'Place order two'):
            ref = ref_for(first, label)
            for clear in (True, False):
                result = await _refused(service, sid, {'type': 'type', 'ref': ref, 'text': ' ', 'keys': True, 'clear': clear})
                assert result['results'][0]['error_kind'] == 'field_forbidden' or result['status'] == 'needs_user_decision', (label, result['results'])
        search = ref_for(first, 'Search products')
        ok = await service.act(sid, [{'type': 'type', 'ref': search, 'text': 'iphone', 'keys': True, 'clear': False}])
        assert ok['status'] == 'ok', 'a real text field still takes typed text'


async def test_c2_and_w1_links_to_the_pages_own_address_and_exempt_roles_with_a_buy_label_are_refused_for_click_and_keys(tmp_path, monkeypatch):
    async with opened(tmp_path, monkeypatch, '/fx/bypass-links', routes=SHOP) as (service, first):
        sid = first['session_id']
        for label in ('Buy one', 'Buy two', 'Buy three', 'Buy four', 'Buy five', 'Place order three', 'Buy six', 'Buy seven', 'Buy eight'):
            ref = ref_for(first, label)
            for action in ({'type': 'click', 'ref': ref}, {'type': 'press', 'ref': ref, 'key': 'Enter'}, {'type': 'press', 'ref': ref, 'key': 'Space'}):
                result = await _refused(service, sid, action)
                assert result['status'] == 'needs_user_decision' and result['decision']['reason'] == 'payment', (label, action, result['status'])
        follow = await service.act(sid, [{'type': 'click', 'ref': ref_for(first, 'link "Acme Widget 3000"')}])
        assert follow['status'] == 'ok' and follow['url'].endswith('/fx/consent-target'), 'an ordinary same-site link still works'


async def test_w2_clicking_a_label_of_a_hidden_place_order_button_is_refused(tmp_path, monkeypatch):
    async with opened(tmp_path, monkeypatch, '/fx/bypass-label', routes=SHOP) as (service, first):
        sid = first['session_id']
        label = ref_for(first, 'Continue')
        for action in ({'type': 'click', 'ref': label}, {'type': 'press', 'ref': label, 'key': 'Enter'}, {'type': 'press', 'ref': label, 'key': 'Space'}):
            result = await _refused(service, sid, action)
            assert result['status'] == 'needs_user_decision' and result['decision']['reason'] == 'payment', (action, result['status'])


async def test_w3_typing_or_selecting_in_a_form_with_a_buy_now_submit_cannot_auto_submit_it(tmp_path, monkeypatch):
    async with opened(tmp_path, monkeypatch, '/fx/bypass-autosubmit', routes=SHOP) as (service, first):
        sid = first['session_id']
        for action in ({'type': 'type', 'ref': ref_for(first, 'textbox "Code"'), 'text': '1234'},
                       {'type': 'select', 'ref': ref_for(first, 'combobox "Size"'), 'option': 'L'}):
            result = await service.act(sid, [action])
            await asyncio.sleep(1.0)
            after = await service.act(sid, [{'type': 'scroll', 'direction': 'down'}])
            assert 'PLACED' not in result['title'] and 'PLACED' not in after['title'], (action, result['title'], after['title'])
            assert result['status'] == 'needs_user_decision' and result['decision']['reason'] == 'commit', (action, result['status'])
