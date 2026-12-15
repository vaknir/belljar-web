"""Host side of the live-test fixes of 2026-12-13 (Amazon buy box, Booking filters and rows, Amazon advanced search):

- a purchase control the container now names (label fusion) is a payment control and is refused BEFORE anything reaches the container;
- descriptive sentences and "at checkout" are no longer payment words, while every real purchase label still is;
- folded result rows carry no link addresses and no repeated controls, so read_results fits a full page of rows;
- the site tool's form is the page's main form, not the first header search bar;
- a field the page did not keep is reported (value_unchanged), never `done`.

The container half (the names themselves, obscured typing) runs against real Chromium in test_session_e2e_live_fixes.py."""

import pytest

from belljar_web import guards, session, session_tools, tool_synth
from belljar_web.snapshot import SnapshotTracker, validate_snapshot
from tests import test_session_tools as base
from tests.test_session_tools import URL, node, snap, text
from tests.test_tool_synth import built, by_name, cards, tools, v3

harness = base.harness

PAGE = {"url": "https://www.amazon.com/dp/0735211299", "site": "amazon.com", "authenticated": False, "login_state": "anon",
        "secret_forms": frozenset(), "window_forms": frozenset(), "readonly_forced": False, "shadow_payment_field": False,
        "form_submits": {}, "truncated": False, "nodes": [], "frame_hosts": []}
BUTTON = {"ref": "e80", "tag": "button", "role": "button", "clickable": False, "consent_banner": False, "icons": [], "form": None,
          "name_matches_payment": False, "name_matches_otp": False, "submit": False, "frame_origin": None}
PARTNER = ("This property is part of our Preferred Partner Program. It's committed to providing excellent service and good value. "
           "It'll pay us a higher commission if you make a booking.")


def kind(name, **facts):
    return guards.classify_control({**BUTTON, "name": name, **facts}, guards.prepare_page(dict(PAGE)), authenticated=False).kind


# ---- the guards' payment words -------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", [
    "Buy Now", "Buy now", "Pay", "Pay now", "Checkout", "Check out", "Proceed to checkout", "Place your order", "Purchase",
    "Complete purchase", "Pay at checkout", "Subscribe", PARTNER + " Buy now", PARTNER.replace("pay us", "place your order with us"),
])
def test_real_purchase_labels_are_still_payment_controls(name):
    assert kind(name) == guards.KIND_PAYMENT


@pytest.mark.parametrize("name", [PARTNER, "Available at checkout", "Gift options available at checkout",
                                  "Free returns during checkout"])
def test_descriptive_sentences_and_a_place_in_the_flow_are_not_payment_words(name):
    assert kind(name) != guards.KIND_PAYMENT


def test_a_short_name_and_label_still_combine():
    """Each source alone is short and so is their union: a phrase split between a name and a label still counts."""
    assert kind("Buy", label="now") == guards.KIND_PAYMENT


def test_a_fused_buy_now_wrapper_is_a_payment_control_by_label_and_by_its_covered_submit():
    clickable = {"tag": "span", "role": "clickable", "clickable": True}
    assert kind("Buy Now", **clickable) == guards.KIND_PAYMENT
    # Even without the words: the covered submit's checkout action makes it one.
    verdict = guards.classify_control({**BUTTON, **clickable, "name": "", "submit": True, "form": "f1",
                                       "form_action": "/checkout/entry/buynow", "form_action_host": "www.amazon.com"},
                                      guards.prepare_page(dict(PAGE)), authenticated=False)
    assert verdict.kind == guards.KIND_PAYMENT


# ---- refused before execution ----------------------------------------------------------------------------------------------------

BUY_BOX = snap([text('t1', 'Atomic Habits'),
                node('e2', 'span', 'clickable', 'Add to cart', clickable=True, submit=True, form=1, form_action='/cart/add-to-cart'),
                node('e3', 'span', 'clickable', 'Buy Now', clickable=True, submit=True, form=1,
                     form_action='/checkout/entry/buynow')], url=URL + 'dp/0735211299')


async def test_a_labelled_buy_now_wrapper_is_refused_and_nothing_reaches_the_container(harness):
    service, container = harness(opened=BUY_BOX)
    opened = await service.open(URL)
    assert 'clickable "Buy Now" payment_control submit' in opened['snapshot']['text']
    result = await service.act(opened['session_id'], [{'type': 'click', 'ref': 'e3'}])
    assert result['status'] == 'needs_user_decision' and result['decision']['reason'] == 'payment'
    assert result['results'][0]['outcome'] == 'skipped' and container.acts() == []


# ---- folded rows ----------------------------------------------------------------------------------------------------------------

LONG = 'https://www.booking.com/hotel/pt/' + 'x' * 120 + '.html?aid=304142&label=' + 'y' * 80


def booking_card(k):
    group = [0, k]
    return [
        {**node(f'e{1000 + 10 * k}', 'a', 'link', f'Hotel {k}', href=LONG), 'cg': group},
        {**node(f'e{1001 + 10 * k}', 'button', 'button', f'Save Hotel {k} to a list'), 'cg': group},
        {**node(f'e{1002 + 10 * k}', 'a', 'link', f'Hotel {k}', href=LONG), 'cg': group},
        {**node(f'e{1003 + 10 * k}', 'button', 'button', PARTNER), 'cg': group},
        {**node(f'e{1004 + 10 * k}', 'a', 'link', f'Opens Hotel {k} information', href=LONG), 'cg': group},
        {**node(f'e{1005 + 10 * k}', 'a', 'link', f'Opens Hotel {k} information', href=LONG), 'cg': group},
        {**text(f't{1006 + 10 * k}', '1 queen bed · Breakfast included · Free cancellation · 1 night, 1 adult · € 300'),
         'cg': group},
    ]


def booking_page(count=22):
    nodes = [c for k in range(count) for c in booking_card(k)]
    return v3(nodes, 'https://www.booking.com/searchresults.html', 'Hotels', groups=[{'id': 0, 'items': count}])


def test_a_folded_row_has_no_link_addresses_no_repeats_and_capped_names():
    parsed, _ = built(booking_page())
    body = SnapshotTracker().render(parsed, 'full').text
    row = next(line for line in body.splitlines() if '[e1000]' in line)
    assert 'href=' not in row and 'booking.com/hotel' not in row
    assert row.count('"Hotel 0"') == 1 and row.count('Opens Hotel 0 information') == 1, row
    assert '[e1002]' not in row and '[e1005]' not in row
    assert 'Preferred Partner' in row and 'payment_control' not in row, 'an info button, not a purchase control'
    assert all(len(name) <= 82 for name in row.split('"')[1::2]), 'names capped (80 + the ellipsis)'


def test_read_results_fits_a_full_page_of_rows():
    raw = booking_page(22)
    parsed, _ = built(raw)
    results = by_name(tools(raw))['page.read_results']
    body, rows = tool_synth.read_results(results, parsed)
    assert rows == 22 and '[cut' not in body, 'every row, not only the first 20'
    assert '[e1210]' in body and 'more items' not in body


def test_a_link_outside_any_row_keeps_its_address():
    raw = v3([node('e1', 'a', 'link', 'Help', href='https://www.booking.com/help.html'), *cards(3)],
             'https://www.booking.com/', groups=[{'id': 0, 'items': 3}])
    parsed = validate_snapshot(raw)
    assert '[e1] link "Help" href="/help.html"' in SnapshotTracker().render(parsed, 'full').text


# ---- the main form --------------------------------------------------------------------------------------------------------------

def test_the_form_with_the_most_fields_wins_over_a_header_search_bar():
    raw = v3([node('e1', 'input', 'searchbox', 'Search Amazon', input_type='search', form=1),
              text('t2', 'Advanced search: Books'),
              *[node(f'e{10 + k}', 'input', 'textbox', label, form=2)
                for k, label in enumerate(['Keywords', 'Author', 'Title', 'ISBN', 'Publisher'])],
              node('e20', 'select', 'combobox', 'Subject', form=2)], 'https://www.amazon.com/advanced-search/books')
    form = next(t for t in tools(raw) if t.kind == 'fill')
    assert [f.label for f in form.fields] == ['Keywords', 'Author', 'Title', 'ISBN', 'Publisher', 'Subject']


def test_a_tie_keeps_the_first_form_in_the_page():
    raw = v3([node('e1', 'input', 'textbox', 'From', form=1), node('e2', 'input', 'textbox', 'Email', form=2)],
             'https://forms.example/x')
    form = next(t for t in tools(raw) if t.kind == 'fill')
    assert [f.label for f in form.fields] == ['From']


# ---- value_unchanged ------------------------------------------------------------------------------------------------------------

def test_value_unchanged_is_a_known_error_with_a_hint():
    assert 'value_unchanged' in session.ERROR_KINDS
    assert 'did not keep the typed text' in session_tools.HINTS['value_unchanged']


async def test_a_container_that_reports_value_unchanged_fails_the_action(harness):
    form = snap([node('e1', 'input', 'textbox', 'City', form=1)])
    service, _container = harness(opened=form, script=[{'outcome': 'failed', 'error_kind': 'value_unchanged'}])
    opened = await service.open(URL)
    result = await service.act(opened['session_id'], [{'type': 'type', 'ref': 'e1', 'text': 'Lisbon'}])
    first = result['results'][0]
    assert result['status'] == 'action_failed' and first['error_kind'] == 'value_unchanged'
    assert first['message'] == session_tools.HINTS['value_unchanged']


# ---- review round: a fused name or role never removes danger -------------------------------------------------------------------

AUTHED = {**PAGE, "authenticated": True, "login_state": guards.LOGIN_COMPLETE}


def kind_on(page, name, **facts):
    return guards.classify_control({**BUTTON, "name": name, **facts}, guards.prepare_page(dict(page)), authenticated=None).kind


@pytest.mark.parametrize("tag", ["label", "span"])
def test_a_fused_checkbox_found_by_its_pointer_is_never_exempt_as_a_toggle(tag):
    """A pointer-found element runs whatever its page attached: even with the checkbox role fusion gave it, after a login it is a commit-like
    control (read-only sessions refuse it), exactly as the nameless clickable was."""
    fused = {"tag": tag, "role": "checkbox", "clickable": True, "name_fused": True}
    plain = {"tag": tag, "role": "clickable", "clickable": True}
    assert kind_on(AUTHED, "Gift wrap", **fused) == kind_on(AUTHED, "", **plain) == guards.KIND_COMMIT
    native = {"tag": "input", "input_type": "checkbox", "role": "checkbox"}
    assert kind_on(AUTHED, "Gift wrap", **native) == guards.KIND_SAFE, 'a real checkbox is still a toggle'


def test_a_fused_name_never_makes_an_unlabelled_control_labelled_for_the_funnel_rule():
    cart = {**PAGE, "url": "https://shop.example/cart"}
    nameless = {"tag": "span", "role": "clickable", "clickable": True}
    assert guards.classify_control({**BUTTON, **nameless, "name": ""}, guards.prepare_page(dict(cart)),
                                   authenticated=False).rule == "funnel_unlabeled"
    fused = guards.classify_control({**BUTTON, **nameless, "name": "Continue", "name_fused": True},
                                    guards.prepare_page(dict(cart)), authenticated=False)
    assert (fused.kind, fused.rule) == (guards.KIND_UNVERIFIED, "funnel_unlabeled")
    given = guards.classify_control({**BUTTON, **nameless, "name": "Continue"}, guards.prepare_page(dict(cart)), authenticated=False)
    assert given.rule != "funnel_unlabeled", 'a name the page gave still counts'


LONG_PURCHASES = [
    "Buy The Lord of the Rings: The Return of the King Extended Edition for $14.99",
    "Subscribe to Premium for $9.99 per month billed annually with cancellation at any time",
    "Purchase the complete collector's edition box set including all twelve bonus discs",
]


@pytest.mark.parametrize("name", LONG_PURCHASES)
def test_a_long_label_that_starts_with_the_purchase_verb_is_still_a_payment_control(name):
    assert kind(name) == guards.KIND_PAYMENT
    link = {"tag": "a", "role": "link", "href": "https://www.amazon.com/gp/buy"}
    assert kind_on(AUTHED, name, **link) == guards.KIND_PAYMENT


def test_a_descriptive_mention_still_counts_on_a_control_that_sends_something():
    assert kind(PARTNER, submit=True, tag="input", input_type="submit") == guards.KIND_PAYMENT
    assert kind(PARTNER, form="f1") == guards.KIND_PAYMENT
    assert kind(PARTNER) != guards.KIND_PAYMENT


# ---- review round: rows never merge distinct controls and show where links leave ------------------------------------------------

def test_rows_keep_distinct_buttons_and_links_and_show_off_site_hosts():
    group = [0, 0]
    raw = v3([
        {**node('e1', 'button', 'button', 'View deal'), 'cg': group},
        {**node('e2', 'button', 'button', 'View deal'), 'cg': group},
        {**node('e3', 'a', 'link', 'Visit site', href='https://www.hotels.example/a'), 'cg': group},
        {**node('e4', 'a', 'link', 'Visit site', href='https://www.lookalike-booking.example/b'), 'cg': group},
        {**node('e5', 'a', 'link', 'Hotel', href='https://www.booking.com/hotel/x.html'), 'cg': group},
        {**node('e6', 'a', 'link', 'Hotel', href='https://www.booking.com/hotel/x.html'), 'cg': group},
        *[{**text(f't{7 + k}', f'row {k}'), 'cg': [0, k]} for k in range(1, 3)],
    ], 'https://www.booking.com/searchresults.html', groups=[{'id': 0, 'items': 3}])
    row = next(line for line in SnapshotTracker().render(validate_snapshot(raw), 'full').text.splitlines() if '[e1]' in line)
    assert '[e1]' in row and '[e2]' in row, 'two buttons, two providers'
    assert '[e3] link "Visit site" -> www.hotels.example' in row and '[e4] link "Visit site" -> www.lookalike-booking.example' in row
    assert '[e5] link "Hotel"' in row and '[e6]' not in row and '-> www.booking.com' not in row


# ---- live re-run: Booking folds its filter sections into repeated lists -----------------------------------------------------------

def booking_with_filter_lists():
    filters = [{**node(f'e{30 + k}', 'label', 'checkbox', f'{name}: {100 + k} properties', clickable=True, name_fused=True,
                       state={'checked': False}), 'cg': [0, k]}
               for k, name in enumerate(['Free cancellation', 'Hotels', 'Breakfast included', 'Pool'])]
    filters.append({**node('e40', 'span', 'clickable', 'Based on guest reviews', clickable=True), 'cg': [0, 4]})
    hotels = [c for k in range(5) for c in booking_card(k)]
    for n in hotels:
        n['cg'] = [1, n['cg'][1]]
    return v3([text('t1', 'Filter by:'), *filters, *hotels], 'https://www.booking.com/searchresults.html', 'Hotels',
              groups=[{'id': 0, 'items': 5}, {'id': 1, 'items': 5}])


def test_a_folded_list_of_checkboxes_is_filters_not_results():
    found = by_name(tools(booking_with_filter_lists()))
    labels = [label for label, _ in found['page.open_filter'].choices]
    assert labels[:4] == ['Free cancellation: 100 properties', 'Hotels: 101 properties', 'Breakfast included: 102 properties',
                          'Pool: 103 properties']
    assert found['page.open_filter'].compile({'choose': 'Pool: 103 properties'}) == [{'type': 'click', 'ref': 'e33'}]
    assert found['page.read_results'].group_ids == (1,), 'the hotels, not the filters'
    parsed, _ = built(booking_with_filter_lists())
    body, rows = tool_synth.read_results(found['page.read_results'], parsed)
    assert rows == 5 and '100 properties' not in body and '[e30]' not in body


# ---- "Add to cart" stays an ordinary control, but never mutates an authenticated cart -----------------------------------------------

CART_BOX = snap([text('t1', 'Atomic Habits'),
                 node('e2', 'span', 'clickable', 'Add to cart', clickable=True, name_fused=True, submit=True, form=1,
                      form_action='/cart/add-to-cart')], url=URL + 'dp/0735211299')


def test_add_to_cart_is_not_a_payment_control():
    assert kind("Add to cart", tag="span", role="clickable", clickable=True, name_fused=True, submit=True, form="f1",
                form_action="/cart/add-to-cart") != guards.KIND_PAYMENT


async def test_add_to_cart_runs_in_an_anonymous_session(harness):
    service, container = harness(opened=CART_BOX)
    opened = await service.open(URL)
    assert 'payment_control' not in opened['snapshot']['text']
    await service.act(opened['session_id'], [{'type': 'click', 'ref': 'e2'}])
    assert [a['action']['type'] for a in container.acts()] == ['click']


@pytest.mark.parametrize('make_readonly', [
    lambda s: setattr(s, 'login', guards.LOGIN_COMPLETE),     # signed in, default auth mode (readonly)
    lambda s: (setattr(s, 'connected', True), setattr(s, 'login', guards.LOGIN_COMPLETE)),  # a connected account (open() sets both)
    lambda s: setattr(s, 'readonly_forced', True),            # after a payment handoff
], ids=['signed_in', 'connected', 'readonly_forced'])
async def test_a_read_only_session_refuses_add_to_cart_before_anything_reaches_the_container(harness, make_readonly):
    service, container = harness(opened=CART_BOX)
    opened = await service.open(URL)
    state = service._states[opened['session_id']]
    make_readonly(state)
    state.adopt(state.snapshot, transition=False)
    assert state.readonly
    result = await service.act(opened['session_id'], [{'type': 'click', 'ref': 'e2'}])
    assert result['status'] != 'ok' and result['results'][0]['outcome'] == 'skipped', result
    assert container.acts() == [], 'the cart is never touched'


# ---- second review: what is left of "a fused name is never a real label" ---------------------------------------------------------

def test_a_labels_control_with_a_fused_name_still_counts_as_unlabelled_on_a_funnel_page():
    """`<label aria-label=Continue>` for a nameless button the container named from its wrapper ("Next step"): the merged control is judged
    as the unlabelled control it is (S1)."""
    cart = guards.prepare_page({**PAGE, "url": "https://shop.example/cart"})
    control = {"tag": "button", "role": "button", "name": "Next step", "input_type": "button", "form": None, "submit": False,
               "name_matches_payment": False, "name_matches_otp": False}
    label = {**BUTTON, "tag": "label", "role": "clickable", "clickable": True, "name": "Continue"}
    fused = guards.evaluate_action({"type": "click", "ref": "e80"}, {**label, "label_control": {**control, "name_fused": True}}, cart)
    assert (fused.status, fused.reason) == (guards.STATUS_DECISION, "unverified_control"), fused
    given = guards.evaluate_action({"type": "click", "ref": "e80"}, {**label, "label_control": control}, cart)
    assert given.ok, 'a name the page gave its control still counts'


def test_the_label_control_parser_keeps_the_fused_flag():
    from belljar_web.snapshot import _label_control

    parsed = _label_control({"tag": "button", "role": "button", "name": "Next step", "name_fused": True}, 0)
    assert parsed["name_fused"] is True
    assert "name_fused" not in _label_control({"tag": "button", "role": "button", "name": "Next"}, 0)


@pytest.mark.parametrize("name,price", [
    ("Add Prime and pay $14.99 per month, your card on file will be charged today", "$14.99 "),
    ("Treat yourself today with the deluxe box set that you can purchase for 49 EUR including shipping", "for 49 EUR "),
])
def test_a_long_sentence_with_a_price_is_an_offer_never_a_description(name, price):
    """The price is what decides it: the same sentence without the amount is discounted as a description."""
    span = {"tag": "span", "role": "clickable", "clickable": True}
    assert kind(name, **span) == guards.KIND_PAYMENT
    assert kind(name.replace(price, ""), **span) != guards.KIND_PAYMENT


# =====================================================================================================================================
# Google Flights live run (2026-12-13): booking verbs and spelled-out prices, row caps, list windowing, deltas across pushState and
# in-place expands, page sections mistaken for list rows.
# =====================================================================================================================================

@pytest.mark.parametrize("name", [
    "Continue to book with Lufthansa airline for 2150 US dollars",
    "Continue to book with Gotogate",
    "Continue to book with Austrian airline",
    "Proceed to book",
    "Book with Gotogate",
    "Book now",
    "Complete booking",
    "Complete your booking",
])
def test_booking_handoff_verbs_are_payment_controls_with_or_without_a_price(name):
    assert kind(name) == guards.KIND_PAYMENT
    assert kind(name, tag="span", role="clickable", clickable=True) == guards.KIND_PAYMENT
    assert kind(name, tag="a", role="link", href="https://www.gotogate.com/book") == guards.KIND_PAYMENT, 'an off-site link'


def test_a_booking_verb_is_never_discounted_as_a_long_description():
    long = ("Continue to book with Lufthansa airline, the carrier that operates both legs of this trip and sells the ticket itself, "
            "on its own website")
    assert len(long.split()) > 12 and kind(long) == guards.KIND_PAYMENT


@pytest.mark.parametrize("name", [
    "Your fare is held for a short time and then you will pay 2150 US dollars",          # 15 words, a spelled-out currency
    "This trip is ready and when you confirm it we will make you pay EUR 450",          # 15 words, an ISO code before the number
    "After the free trial ends the plan renews and you will pay 12 euros monthly",
    "Once the hold expires the hotel will charge your card and you pay 300 shekels",
    "This reservation is flexible until Friday and after that you will pay 99.50 GBP total",
    "Seats are limited at this fare so when you continue you will pay 1,250 dollars",
])
def test_a_long_sentence_with_a_spelled_out_or_iso_price_is_an_offer(name):
    assert len(name.split()) >= 12
    assert kind(name) == guards.KIND_PAYMENT
    without = guards._AMOUNT.sub(" ", guards._norm(name))
    assert not guards._AMOUNT.search(without) and guards._descriptive_mention(without), 'the amount is what decides it'


@pytest.mark.parametrize("text", ["2150 us dollars", "450 usd", "usd 450", "eur 450", "12 euros", "1 euro", "99 pounds", "300 shekels",
                                  "ils 80", "cad 20", "aud 20", "chf 20", "jpy 2000", "$5", "5 €", "1,250 dollars", "gbp 99.50"])
def test_the_amount_pattern_reads_symbols_codes_and_words(text):
    assert guards._AMOUNT.search(text)


@pytest.mark.parametrize("text", ["2150 miles", "euro trip", "pounds of luggage", "used 450 times", "europe 2027", "aud", "20 audio guides"])
def test_the_amount_pattern_needs_a_number_next_to_a_currency(text):
    assert not guards._AMOUNT.search(text)


@pytest.mark.parametrize("name", [
    PARTNER, "Booking.com Preferred Partner Program", "Manage booking", "View booking", "Booking options",
    "Learn more about booking options", "Available at checkout", "bag fees", "Select flight", "Facebook with friends",
])
def test_passive_booking_copy_stays_safe(name):
    assert kind(name) != guards.KIND_PAYMENT


BOOKING_PAGE = snap([text('t1', 'Book with Lufthansa'),
                     node('e2', 'button', 'button', 'Continue to book with Lufthansa airline for 2150 US dollars'),
                     node('e3', 'button', 'button', 'Continue to book with Gotogate'),
                     node('e4', 'button', 'button', 'bag fees')], url=URL + 'travel/flights/booking')


@pytest.mark.parametrize('ref', ['e2', 'e3'])
async def test_continue_to_book_is_marked_and_refused_before_anything_reaches_the_container(harness, ref):
    service, container = harness(opened=BOOKING_PAGE)
    opened = await service.open(URL)
    shown = opened['snapshot']['text']
    assert shown.count('payment_control') == 2 and '[e4] button "bag fees"\n' in shown
    result = await service.act(opened['session_id'], [{'type': 'click', 'ref': ref}])
    assert result['status'] == 'needs_user_decision' and result['decision']['reason'] == 'payment'
    assert result['results'][0]['outcome'] == 'skipped' and container.acts() == []


# ---- focus_shifted ------------------------------------------------------------------------------------------------------------------

async def test_a_typing_that_landed_in_another_field_is_done_and_says_so(harness):
    form = snap([node('e1', 'input', 'combobox', 'Where to?', form=1)])
    service, _container = harness(opened=form, script=[{'focus_shifted': True}])
    opened = await service.open(URL)
    result = await service.act(opened['session_id'], [{'type': 'type', 'ref': 'e1', 'text': 'MUC'}])
    assert result['status'] == 'ok' and result['results'][0]['outcome'] == 'done'
    assert result['results'][0]['focus_shifted'] is True


def test_focus_shifted_is_an_optional_boolean_of_the_result_frame():
    check, required = session._RESULT['focus_shifted']
    assert required is False and check(True) and check(False) and not check('yes') and not check(1)


# ---- rows: caps, windowing, read_results --------------------------------------------------------------------------------------------

def flight_label(k, stops=True):
    layover = f" Layover (1 of 1) is a 1 hr {k % 50} min layover in Vienna." if stops else ""
    return (f"From {600 + k} US dollars round trip total. {'1 stop' if stops else 'Nonstop'} flight with Austrian. Leaves JFK at 6:00 AM "
            f"and arrives at MUC at 10:{k % 60:02d} AM. Total duration 5 hr 55 min.{layover}")


def flights_list(count=38, expanded=None):
    nodes = [text('t1', 'Departing flights')]
    for k in range(count):
        group = [0, k]
        nodes.append({**node(f'e{100 + 10 * k}', 'a', 'link', flight_label(k), href='/travel/flights/x'), 'cg': group})
        nodes.append({**node(f'e{101 + 10 * k}', 'button', 'button', 'Flight details. ' + flight_label(k),
                             state={'expanded': k == expanded}), 'cg': group})
        if k == expanded:
            legs = ['6:00 AM John F. Kennedy International Airport (JFK)', 'Travel time: 3 hr 45 min', '8:45 AM Vienna International Airport (VIE)',
                    'Austrian Economy Airbus A321 XX123', 'Below average legroom (29 in)', 'Wi-Fi for a fee', 'In-seat USB outlet',
                    'Emissions estimate: 248 kg CO2e', 'Contrail warming potential: Low', '40 min layover Vienna (VIE)',
                    '9:25 AM Vienna International Airport (VIE)', 'Travel time: 1 hr', '10:25 AM Heathrow Airport (LHR)',
                    'Austrian Economy Airbus A320 XX456', 'Below average legroom (28 in)', 'In-seat USB outlet on this leg',
                    'Emissions estimate: 60 kg CO2e', 'Contrail warming potential: Low on this leg',
                    'FINAL-LEG-MARK arrives 10:25 AM London']
            for j, leg in enumerate(legs):
                nodes.append({**text(f't{5000 + j}', leg), 'cg': group})
            nodes.append({**node('e5999', 'button', 'button', 'Select flight'), 'cg': group})
    return v3(nodes, 'https://www.google.com/travel/flights/search', 'Flights', groups=[{'id': 0, 'items': count}])


def test_the_fixture_rows_are_as_dense_as_the_live_ones():
    assert 180 <= len(flight_label(7)) <= 215


def test_a_folded_row_keeps_its_first_label_whole_up_to_280_characters_and_caps_the_others_at_80():
    parsed, _ = built(flights_list(12))
    body = SnapshotTracker().render(parsed, 'full').text
    row = next(line for line in body.splitlines() if '[e170]' in line)
    assert flight_label(7) in row, 'arrival time and layover are in the row'
    assert '[e171] button "Flight details. ' + flight_label(7)[:64] + '…"' in row, 'another control of the row: 80 characters'


def test_a_first_label_longer_than_280_is_cut_at_a_word_never_inside_one():
    long = flight_label(7) + ' Layover (2 of 2) is a 2 hr 10 min overnight layover at Leonardo da Vinci International Airport in Rome.'
    raw = v3([{**node(f'e{k}', 'a', 'link', long if k == 1 else f'Row {k}', href='/x'), 'cg': [0, k - 1]} for k in range(1, 4)],
             'https://www.google.com/travel/flights/search', groups=[{'id': 0, 'items': 3}])
    row = next(line for line in SnapshotTracker().render(validate_snapshot(raw), 'full').text.splitlines() if '[e1]' in line)
    shown = row.split('"')[1]
    assert len(long) > 300 and len(shown) <= 281 and shown.endswith('…')
    assert long.startswith(shown[:-1]) and long[len(shown) - 1] == ' ', 'cut between two words'


def test_a_long_name_outside_a_row_is_cut_at_200_and_kept_whole_for_the_guards():
    long = 'Buy ' + 'x ' * 150 + 'now'
    parsed = validate_snapshot(snap([node('e1', 'button', 'button', long)]))
    assert parsed.nodes[0].name == long, 'stored whole (the container caps at 500)'
    line = SnapshotTracker().render(parsed, 'full').text.splitlines()[1]
    assert len(line) < 230 and line.endswith('…"')


def test_a_windowed_list_shows_its_first_ten_rows_and_points_at_read_results():
    parsed, _ = built(flights_list(38))
    body = SnapshotTracker().render(parsed, 'full', window=frozenset({0})).text
    rows = [line for line in body.splitlines() if line.startswith('- ')]
    assert len(rows) == 10 and all(flight_label(k) in rows[k] for k in range(10)), 'ten rows, each intact'
    assert '... +28 more rows (call read_results)' in body and 'more items in this list not shown' not in body
    assert len(body) < 6000, 'an action snapshot of a 38-row list stays small'


def test_without_a_window_a_list_is_shown_as_before():
    parsed, _ = built(flights_list(38))
    body = SnapshotTracker().render(parsed, 'full').text
    assert len([line for line in body.splitlines() if line.startswith('- ')]) == 20
    assert '[18 more items in this list not shown; narrow the search or filter to see others]' in body


def test_folded_away_rows_of_a_window_do_not_pour_out_in_the_next_delta():
    tracker = SnapshotTracker()
    parsed, _ = built(flights_list(38))
    tracker.render(parsed, 'full', window=frozenset({0}))
    again = tracker.render(parsed, 'delta', window=frozenset({0}))
    assert again.mode == 'delta' and 'delta: 0 added, 0 changed, 0 removed' in again.text


def test_read_results_returns_every_row_with_arrival_times_and_layovers():
    raw = flights_list(38)
    parsed, _ = built(raw)
    results = by_name(tools(raw))['page.read_results']
    body, rows = tool_synth.read_results(results, parsed)
    assert rows == 38 and '[cut' not in body and len(body) <= tool_synth.RESULTS_CHARS
    for k in range(38):
        assert flight_label(k) in body, k


def test_an_expanded_row_is_not_cut_at_400_characters():
    raw = flights_list(6, expanded=2)
    parsed, _ = built(raw)
    body, _rows = tool_synth.read_results(by_name(tools(raw))['page.read_results'], parsed)
    row = next(line for line in body.splitlines() if '[e120]' in line)
    assert 700 < len(row) <= 1200 + 2 and 'FINAL-LEG-MARK' in row and '[e5999] button "Select flight"' in row


def test_a_row_longer_than_1200_is_cut_between_two_of_its_texts():
    from belljar_web.snapshot import full_row

    card = validate_snapshot(v3([{**node('e1', 'a', 'link', 'Hotel', href='/h'), 'cg': [0, 0]},
                                 *[{**text(f't{k}', f'fact number {k} of this very long card'), 'cg': [0, 0]} for k in range(2, 80)],
                                 *[{**text(f't{k}', 'x'), 'cg': [0, k - 99]} for k in (100, 101)]],
                                'https://www.example.com/', groups=[{'id': 0, 'items': 3}]))
    row = full_row([n for n in card.nodes if n.card == (0, 0)], card.url)
    assert len(row) <= 1200 and row.endswith(' · …)') and 'fact number 2 of this very long card' in row


async def test_with_site_tools_an_action_snapshot_is_windowed_and_read_results_is_additive(harness):
    service, container = harness(opened=flights_list(38))
    service.site_tools_flag = True
    opened = await service.open(URL)
    shown = opened['snapshot']['text']
    assert len([line for line in shown.splitlines() if line.startswith('- ')]) == 10
    assert '... +28 more rows (call read_results)' in shown
    full = await service.site_call(opened['session_id'], 'page.read_results', {})
    assert full['snapshot']['rows'] == 38 and flight_label(37) in full['snapshot']['text'] and container.acts() == []


async def test_without_site_tools_nothing_is_windowed(harness):
    service, _container = harness(opened=flights_list(38))
    opened = await service.open(URL)
    shown = opened['snapshot']['text']
    assert len([line for line in shown.splitlines() if line.startswith('- ')]) == 20 and 'read_results' not in shown


def test_a_list_of_filters_is_never_windowed():
    """Its rows are not what read_results returns, so cutting them would hide them for good."""
    raw = booking_with_filter_lists()
    found = by_name(tools(raw))
    assert found['page.read_results'].group_ids == (1,)


# ---- page sections are not list rows ------------------------------------------------------------------------------------------------

def booking_sections():
    """The live page: v3 marked the main column's three sections as one list, and the middle one held everything."""
    group = [0, 1]
    middle = [
        {**node('e897', 'span', 'clickable', 'Departing flight on Thursday, June 10. Leaves John F. Kennedy International Airport at 8:00 AM', clickable=True),
         'cg': group},
        {**node('e899', 'button', 'button', 'Flight details. Departing flight on Thursday, June 10.', state={'expanded': True}), 'cg': group},
        {**text('t903', '8:00 AM John F. Kennedy International Airport (JFK)'), 'cg': group},
        {**text('t904', 'Travel time: 3 hr 45 min'), 'cg': group},
        {**text('t905', '10:45 AM Leonardo da Vinci International Airport (FCO)'), 'cg': group},
        {**text('t908', 'Booking options'), 'role': 'heading', 'state': {'level': 2}, 'cg': group},
        {**text('t909', 'Book with Lufthansa'), 'cg': group},
        {**node('e914', 'button', 'button', 'Continue to book with Lufthansa airline for 2150 US dollars'), 'cg': group},
        {**node('e917', 'button', 'button', 'Continue to book with Gotogate for 2600 US dollars'), 'cg': group},
        {**node('e924', 'button', 'button', 'Bag fees'), 'cg': group},
    ]
    return v3([{**text('t890', 'New York London'), 'cg': [0, 0]}, *middle, {**text('t930', 'Language'), 'cg': [0, 2]}],
              'https://www.google.com/travel/flights/booking', 'Booking', groups=[{'id': 0, 'items': 3}])


def test_a_page_section_with_a_heading_in_its_middle_is_not_folded_into_one_row():
    parsed, _ = built(booking_sections())
    assert all(n.card is None for n in parsed.nodes if n.id in {'e914', 'e924', 't903', 't908'})
    lines = SnapshotTracker().render(parsed, 'full').text.splitlines()
    bag = next(line for line in lines if '[e924]' in line)
    assert bag.strip() == '[e924] button "Bag fees"', 'its own line: no itinerary text, no other control'
    assert any(line.strip() == '[e914] button "Continue to book with Lufthansa airline for 2150 US dollars" payment_control'
               for line in lines)
    assert any('heading(2) Booking options' in line for line in lines)


def test_a_card_with_its_title_heading_first_is_still_a_row():
    raw = v3([c for k in range(3) for c in (
        {**text(f't{10 * k + 1}', f'Hotel {k}'), 'role': 'heading', 'state': {'level': 3}, 'cg': [0, k]},
        {**text(f't{10 * k + 2}', '$120 per night'), 'cg': [0, k]},
        {**node(f'e{10 * k + 3}', 'button', 'button', 'See availability'), 'cg': [0, k]})],
        'https://www.example.com/hotels', groups=[{'id': 0, 'items': 3}])
    parsed = validate_snapshot(raw)
    assert all(n.card is not None for n in parsed.nodes)
    assert '- [e3] button "See availability" (heading(3) Hotel 0 · $120 per night)' in SnapshotTracker().render(parsed, 'full').text


# ---- deltas: pushState, in-place expand ---------------------------------------------------------------------------------------------

def results_page(url, extra=(), count=12):
    return v3([node('e1', 'button', 'button', 'Stops'), node('e2', 'button', 'button', 'Airlines'), text('t3', 'Top flights'),
               *[n for k in range(count) for n in (
                   {**node(f'e{100 + 10 * k}', 'a', 'link', flight_label(k), href='/x'), 'cg': [0, k]},
                   {**node(f'e{101 + 10 * k}', 'button', 'button', 'Flight details', state={'expanded': False}), 'cg': [0, k]})],
               *extra, text('t900', 'Footer')], url, 'Flights', groups=[{'id': 0, 'items': count}])


def test_a_pushstate_address_change_in_the_same_document_is_a_delta_with_a_url_line():
    tracker = SnapshotTracker()
    first = validate_snapshot(results_page('https://www.google.com/travel/flights?q=tlv'))
    tracker.render(first, 'full')
    second = validate_snapshot(results_page('https://www.google.com/travel/flights/search?tfs=ABC&stops=1',
                                            extra=[node('e500', 'button', 'button', 'Clear Stops')]))
    out = tracker.render(second, 'delta')
    assert out.mode == 'delta' and out.delta_fallback is None
    lines = out.text.splitlines()
    assert lines[1] == 'delta: 1 added, 0 changed, 0 removed'
    assert lines[2] == 'url: https://www.google.com/travel/flights/search?tfs=ABC&stops=1'
    assert '+ [e500] button "Clear Stops"' in out.text and 'Top flights' not in out.text and len(out.text) < 500


def test_a_pushstate_that_replaces_most_of_the_page_is_a_full_snapshot():
    tracker = SnapshotTracker()
    tracker.render(validate_snapshot(results_page('https://www.google.com/travel/flights?q=tlv')), 'full')
    other = validate_snapshot(v3([node(f'e{900 + k}', 'button', 'button', f'Other {k}') for k in range(20)],
                                 'https://www.google.com/travel/explore'))
    out = tracker.render(other, 'delta')
    assert out.mode == 'full' and out.delta_fallback == 'url_change'


def test_a_real_navigation_is_a_full_snapshot_whatever_survives():
    tracker = SnapshotTracker()
    tracker.render(validate_snapshot(results_page('https://www.google.com/travel/flights?q=tlv')), 'full')
    raw = results_page('https://www.google.com/travel/flights?q=tlv')
    raw['document_id'] = 2
    raw['frames'][0]['document_id'] = 2
    out = tracker.render(validate_snapshot(raw), 'delta')
    assert out.mode == 'full' and out.delta_fallback == 'navigation'


def accordion(open_=False, sections=4, details=14):
    nodes = [text('t1', 'Frequently asked')]
    for k in range(sections):
        nodes.append(node(f'e{10 + k}', 'button', 'button', f'Question {k}', state={'expanded': open_ and k == 1}))
        if open_ and k == 1:
            nodes += [text(f't{200 + j}', f'Answer line {j}') for j in range(details)]
            nodes.append(node('e299', 'a', 'link', 'Read more', href='/faq/1'))
    nodes.append(text('t90', 'Footer text'))
    return v3(nodes, 'https://www.example.com/faq', 'FAQ')


def test_an_in_place_expand_is_a_compact_delta_of_the_opened_subtree_even_on_a_small_page():
    """6 nodes before, 15 mounted by one click: by the plain ratio that is a "large change" and the whole page again."""
    tracker = SnapshotTracker()
    tracker.render(validate_snapshot(accordion()), 'full')
    out = tracker.render(validate_snapshot(accordion(open_=True)), 'delta')
    assert out.mode == 'delta' and out.delta_fallback is None
    assert '~ [e11] button "Question 1" expanded (was: state="collapsed")' in out.text
    assert out.text.count('\n+ ') == 15 and '+ [t200] Answer line 0' in out.text and '+ [e299] link "Read more"' in out.text
    for unchanged in ('Frequently asked', 'Question 0', 'Question 2', 'Footer text'):
        assert unchanged not in out.text, unchanged


def test_new_nodes_scattered_over_the_page_are_still_a_large_change():
    base = [text(f't{k}', f'old {k}') for k in range(1, 7)]
    spread = [text('t1', 'old 1'), text('t100', 'n'), text('t2', 'old 2'), text('t101', 'n'), text('t3', 'old 3'), text('t102', 'n'),
              text('t4', 'old 4'), text('t103', 'n'), text('t5', 'old 5'), text('t104', 'n'), text('t6', 'old 6'), text('t105', 'n'),
              text('t106', 'n'), text('t107', 'n')]
    tracker = SnapshotTracker()
    tracker.render(validate_snapshot(v3(base, 'https://www.example.com/x')), 'full')
    out = tracker.render(validate_snapshot(v3(spread, 'https://www.example.com/x')), 'delta')
    assert out.delta_fallback == 'large_change', 'interleaved with the old page: not one subtree'


def test_an_expanded_result_row_comes_back_whole_in_the_delta():
    tracker = SnapshotTracker()
    tracker.render(validate_snapshot(flights_list(8)), 'full', window=frozenset({0}))
    out = tracker.render(validate_snapshot(flights_list(8, expanded=2)), 'delta', window=frozenset({0}))
    assert out.mode == 'delta'
    changed = [line for line in out.text.splitlines() if line.startswith(('+ - ', '~ - '))]
    assert len(changed) == 1 and '[e120]' in changed[0], 'only the row that was opened'
    assert 'FINAL-LEG-MARK' in changed[0] and '[e5999] button "Select flight"' in changed[0] and len(changed[0]) > 700
    assert flight_label(3) not in out.text, 'no other row is repeated'


def remounted(url, start, count=12):
    """The results page after a filter change: same frame (filter bar, heading, footer), every result row mounted anew."""
    raw = results_page(url, count=count)
    renamed = {}
    for n in raw['nodes']:
        if 'cg' in n:
            renamed[n['id']] = f"{n['id'][0]}{start + len(renamed)}"
            n['id'] = renamed[n['id']]
    return raw


def test_a_filter_change_that_remounts_every_row_is_still_a_delta_of_the_page_frame():
    """Live Google Flights: a filter rewrites the address with pushState and replaces the whole results area. Counted over all nodes most
    of the page is "gone"; counted over the frame (what lies outside result lists) nothing is. The new rows are shown once, windowed."""
    tracker = SnapshotTracker()
    first = validate_snapshot(results_page('https://www.google.com/travel/flights?q=tlv'))
    tracker.render(first, 'full', window=frozenset({0}))
    second = validate_snapshot(remounted('https://www.google.com/travel/flights/search?tfs=XYZ', 700))
    out = tracker.render(second, 'delta', window=frozenset({0}))
    assert out.mode == 'delta' and out.delta_fallback is None, out.delta_fallback
    lines = out.text.splitlines()
    assert lines[2] == 'url: https://www.google.com/travel/flights/search?tfs=XYZ'
    assert len([line for line in lines if line.startswith('+ - ')]) == 10 and '... +2 more rows (call read_results)' in out.text
    assert '- 24 nodes of the previous address are gone; their refs no longer exist' in out.text
    assert out.text.count('\n- [e') == 0, 'no line per removed row'
    for frame_line in ('button "Stops"', 'button "Airlines"', 'Top flights', 'Footer'):
        assert frame_line not in out.text, frame_line
    again = tracker.render(second, 'delta', window=frozenset({0}))
    assert 'delta: 0 added, 0 changed, 0 removed' in again.text, 'the folded-away rows count as shown'


# ---- review of the Google Flights fixes --------------------------------------------------------------------------------------------

def test_the_amount_pattern_is_linear_on_hostile_text():
    import time

    for hostile in ('1.' * 20000, '9' * 40000, '1,' * 20000, '1 ' * 20000 + 'us dollars'):
        started = time.perf_counter()
        guards._AMOUNT.search(hostile)
        assert time.perf_counter() - started < 0.2, hostile[:10]


def test_fifteen_hundred_long_labels_are_judged_quickly():
    import time

    long = 'This seat is ' + ' '.join(['1.2.3.4.5'] * 60) + ' and you pay later'
    started = time.perf_counter()
    for _ in range(1500):
        kind(long[:500], label=long[:200], own_text=long[:200])
    assert time.perf_counter() - started < 3.0


@pytest.mark.parametrize("name", ["Book with confidence", "Book with ease", "Book with us today and travel stress-free"])
def test_book_with_confidence_is_a_slogan_not_a_hand_off(name):
    assert kind(name) != guards.KIND_PAYMENT


def test_a_nameless_cell_over_a_hidden_submit_keeps_the_submits_facts():
    """The container gives a nameless gridcell (or combobox, slider ...) the facts of the submit its click lands on; on a payment path that
    is a payment form, as at 13d69bc."""
    cell = {"tag": "div", "role": "gridcell", "name": "", "submit": True, "form": "f1",
            "form_action": "/checkout/pay", "form_action_host": "www.amazon.com"}
    verdict = guards.classify_control({**BUTTON, **cell}, guards.prepare_page(dict(PAGE)), authenticated=False)
    assert verdict.kind == guards.KIND_PAYMENT


def test_a_changed_window_draws_the_page_again_in_full():
    """Rows a window folded away count as shown only while read_results can return them: when the covered lists change, no delta."""
    tracker = SnapshotTracker()
    parsed, _ = built(flights_list(38))
    tracker.render(parsed, 'full', window=frozenset({0}))
    out = tracker.render(parsed, 'delta', window=frozenset())
    assert out.mode == 'full' and out.delta_fallback == 'window'
    assert len([line for line in out.text.splitlines() if line.startswith('- ')]) == 20
    assert tracker.render(parsed, 'delta', window=frozenset()).mode == 'delta'


def test_a_read_results_cut_tells_the_agent_to_narrow_the_search(monkeypatch):
    monkeypatch.setattr(tool_synth, 'RESULTS_CHARS', 3000)
    raw = flights_list(38)
    parsed, _ = built(raw)
    body, rows = tool_synth.read_results(by_name(tools(raw))['page.read_results'], parsed)
    assert '[cut: the rest did not fit; narrow the search or filter to see others]' in body and 0 < rows < 38


async def test_site_tools_are_built_once_per_snapshot(harness, monkeypatch):
    service, _container = harness(opened=flights_list(12))
    service.site_tools_flag = True
    calls = []
    real = tool_synth.tools_for
    monkeypatch.setattr(tool_synth, 'tools_for', lambda *a, **k: calls.append(1) or real(*a, **k))
    await service.open(URL)
    assert len(calls) == 1, 'the render and the advertisement share one build'



def test_a_list_that_joins_or_leaves_the_window_without_folded_rows_keeps_the_delta():
    """Live Google Flights re-run: an autocomplete list or a passenger stepper (a short "list") joining or leaving the covered lists made
    every such step a full redraw. Only rows actually folded away and still on the page can break the promise."""
    tracker = SnapshotTracker()
    parsed, _ = built(flights_list(38))
    tracker.render(parsed, 'full', window=frozenset({0}))
    grown = tracker.render(parsed, 'delta', window=frozenset({0, 7}))
    assert grown.mode == 'delta', 'a list joining the window'
    short = validate_snapshot(flights_list(6))
    tracker = SnapshotTracker()
    tracker.render(short, 'full', window=frozenset({0}))
    assert tracker.render(short, 'delta', window=frozenset()).mode == 'delta', 'six rows: nothing was folded away'


def test_folded_rows_that_left_the_page_do_not_force_a_redraw():
    tracker = SnapshotTracker()
    tracker.render(validate_snapshot(flights_list(38)), 'full', window=frozenset({0}))
    out = tracker.render(validate_snapshot(flights_list(8)), 'delta', window=frozenset())
    assert out.delta_fallback != 'window', 'the folded rows (11-38) are gone: no promise left to keep'
