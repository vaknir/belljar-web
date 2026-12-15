"""Runtime and guard ergonomics: anonymous background posts, calendar-cell availability words, booking hand-off phrases, the request
budget. The container side of the background posts is pinned by tests/net_guard.test.cjs; the real browser by
tests/test_session_e2e_ergonomics.py."""

import pytest

from belljar_web import guards, session_tools
from tests import test_session_tools as base
from tests.test_session_tools import URL, node, snap

harness = base.harness


def net(**counters):
    return {'network': {'requests': 5, 'blocked_requests': sum(counters.values()), **counters}}


# ---------------------------------------------------------------------------------------------------- background posts (#1)

async def test_background_posts_are_said_once_with_their_own_hint_and_never_stop_the_action(harness):
    service, _ = harness(script=[net(background_posts_dropped=2), net(background_posts_dropped=2), net(background_posts_dropped=3)])
    sid = (await service.open(URL))['session_id']
    click = [{'type': 'click', 'ref': 'e1'}]
    results = [await service.act(sid, click) for _ in range(3)]
    assert [r['status'] for r in results] == ['ok'] * 3, results
    assert [r.get('dropped_state_changes') for r in results] == [2, None, 1]
    assert results[0]['dropped_state_changes_hint'] == session_tools.BACKGROUND_POSTS_DROPPED_HINT
    assert 'decision' not in results[0] or results[0]['decision'] is None


async def test_a_guard_change_keeps_its_own_hint_when_both_happen(harness):
    service, _ = harness(script=[net(background_posts_dropped=1, stale_state_changes=1)])
    sid = (await service.open(URL))['session_id']
    result = await service.act(sid, [{'type': 'click', 'ref': 'e1'}])
    assert result['dropped_state_changes'] == 2
    assert result['dropped_state_changes_hint'] == session_tools.DROPPED_STATE_CHANGES_HINT, 'the stronger warning wins'


async def test_a_commit_shaped_post_is_still_a_decision(harness):
    service, _ = harness(script=[{'blocked_state_changes': 1, **net(background_posts_dropped=1)}])
    sid = (await service.open(URL))['session_id']
    result = await service.act(sid, [{'type': 'click', 'ref': 'e1'}])
    assert result['status'] == 'needs_user_decision' and result['decision']['reason'] == 'commit'


# ---------------------------------------------------------------------------------------------------- calendar cells (#2a)

def cell(name, role='button', **kw):
    return {'id': 'e1', 'tag': 'button', 'role': role, 'name': name, 'input_type': 'button', 'name_matches_payment': False,
            'name_matches_otp': False, **kw}


@pytest.mark.parametrize('facts', [
    cell('Date Monday, July 12, 2027, Checkout Only'), cell('Date Monday, July 12, 2027, Check-out only'),
    cell('Sunday 27 June 2027, departure only'), cell('12', role='gridcell', own_text='Checkout only'),
    cell('Fri, Jun 18 - No check-in'), cell('2027-06-18 checkout day'),
])
def test_a_date_cells_availability_state_is_not_a_payment_control(facts):
    assert not guards._control_label_says_payment(facts)
    page = {'url': 'https://hotel.example/reservations/', 'nodes': [facts]}
    assert guards.classify_control(facts, page).kind != guards.KIND_PAYMENT


@pytest.mark.parametrize('facts', [
    cell('Checkout'), cell('Checkout Only'), cell('Proceed to checkout'),
    cell('Date Monday, July 12, 2027, Buy now'), cell('Date Monday, July 12, 2027, Pay now'),
    cell('Date Monday, July 12, 2027, Checkout Only', submit=True, form=1),
    cell('Date Monday, July 12, 2027, Checkout Only', role='link'),
    cell('Check out only', role='gridcell', submit=True, form='f1', input_type='submit'),   # a submit is never a cell
    cell('Check out only', role='gridcell', form='f1'), cell('Check out only', role='gridcell'),   # in a form; no day number
])
def test_every_other_payment_word_still_counts_on_and_off_a_date_cell(facts):
    assert guards._control_label_says_payment(facts)


# ---------------------------------------------------------------------------------------------------- booking hand-offs (#2b)

@pytest.mark.parametrize('label', [
    'Continue to book with Lufthansa airline for 2150 US dollars', 'Continue to book with Gotogate', 'Proceed to book',
    'Book with Lufthansa', 'Book now', 'Complete booking', 'Complete your booking', 'Pay ₪1,200', 'Pay 450 EUR',
    'Proceed to book for 3,400 ILS', 'Book now for USD 2,150',
])
def test_booking_hand_off_phrases_and_spelled_out_prices_are_payment_controls(label):
    facts = cell(label)
    page = {'url': 'https://www.google.com/travel/flights/booking', 'nodes': [facts]}
    assert guards._control_label_says_payment(facts) or guards.classify_control(facts, page).kind == guards.KIND_PAYMENT, label


@pytest.mark.parametrize('label', ['Book with confidence', 'Book with ease', 'Bookmarks', 'Price graph', 'Date grid',
                                   # a price alone selects a result, it does not buy it (Google Flights' result rows)
                                   'From 3203 US dollars round trip total. 1 stop flight with Etihad.', 'Select for 450 EUR'])
def test_ordinary_words_near_booking_are_not(label):
    assert not guards._control_label_says_payment(cell(label))


# ---------------------------------------------------------------------------------------------------- request budget (#3)

def test_the_request_budget_reaches_the_container_frame():
    from belljar_web.session_limits import ShelfLife, container_limits

    assert container_limits(ShelfLife(requests=4500))['requests'] == 4500
    assert container_limits(ShelfLife())['requests'] == 2000


# ---------------------------------------------------------------------------------------------------- which acts may drop (#1)

def facts_of(raw):
    from belljar_web.snapshot import validate_snapshot

    return validate_snapshot(snap([raw])).nodes[0].facts()


SUBMIT = node('e1', 'button', 'button', 'Search', input_type='submit', form=1, submit=True)


@pytest.mark.parametrize('action,raw,expected', [
    ({'type': 'click', 'ref': 'e1'}, node('e1', 'button', 'button', 'Next month'), True),
    ({'type': 'click', 'ref': 'e1'}, node('e1', 'a', 'link', 'Deals', href='/deals'), True),
    ({'type': 'scroll', 'direction': 'down'}, None, False),
    ({'type': 'wait_for_text', 'text': 'x'}, None, False),
    ({'type': 'click', 'ref': 'e1'}, SUBMIT, False),
    ({'type': 'click', 'ref': 'e1'}, node('e1', 'input', 'checkbox', 'Remember me', input_type='checkbox', form=1), False),
    ({'type': 'type', 'ref': 'e1', 'text': 'x'}, node('e1', 'input', 'textbox', 'City'), False),
    ({'type': 'press', 'key': 'Enter'}, None, False),
    ({'type': 'click', 'ref': 'e1'}, None, False),
])
def test_only_acts_that_send_no_form_may_drop_a_background_post(action, raw, expected):
    assert guards.background_post_eligible(action, facts_of(raw) if raw else None) is expected


def test_a_label_is_judged_by_the_control_it_clicks():
    label = facts_of(node('e1', 'label', 'generic', 'Pay'))
    submit = facts_of(SUBMIT)
    assert guards.background_post_eligible({'type': 'click', 'ref': 'e1'}, {**label, 'label_control': submit}) is False
    plain = facts_of(node('e2', 'button', 'button', 'Agree'))
    assert guards.background_post_eligible({'type': 'click', 'ref': 'e1'}, {**label, 'label_control': plain}) is True
    assert guards.background_post_eligible({'type': 'click', 'ref': 'e1'}, {'role': 'button'}) is False, 'unreadable facts'



async def test_the_frame_carries_background_ok_only_for_such_acts_under_the_post_only_guard(harness):
    pay = node('e3', 'button', 'button', 'Pay now', input_type='button')
    page = snap([node('e1', 'button', 'button', 'Next month'), node('e2', 'input', 'textbox', 'City'), pay])
    service, container = harness(opened=page)
    sid = (await service.open(URL))['session_id']
    await service.act(sid, [{'type': 'click', 'ref': 'e1'}])
    await service.act(sid, [{'type': 'type', 'ref': 'e2', 'text': 'Munich'}])
    frames = container.acts()
    assert frames[0].get('post_guard') is True and frames[0].get('background_ok') is True
    assert (frames[1].get('post_guard') or frames[1].get('commit_guard')) and 'background_ok' not in frames[1]


async def test_a_page_whose_only_payment_signal_was_checkout_only_days_is_no_longer_payment_capable(harness):
    """Deliberate: a neutral click on such a calendar runs without the POST-only guard (the hotel calendar's step 1); add a real payment
    control and the same click is guarded again."""
    days = [node('e1', 'button', 'button', 'Date Monday, July 12, 2027, Checkout Only'),
            node('e2', 'button', 'button', 'Date Tuesday, July 13, 2027'), node('e9', 'button', 'button', 'Next month')]
    for extra, guarded in (([], False), ([node('e8', 'button', 'button', 'Book now')], True)):
        service, container = harness(opened=snap([*days, *extra], url='https://hotel.example/reservations/'))
        opened = await service.open('https://hotel.example/reservations/')
        assert 'payment_control' not in next(ln for ln in opened['snapshot']['text'].splitlines() if 'July 12' in ln)
        await service.act(opened['session_id'], [{'type': 'click', 'ref': 'e9'}])
        assert bool(container.acts()[0].get('post_guard')) is guarded, extra
        await service.close(opened['session_id'])
