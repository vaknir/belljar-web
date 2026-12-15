"""An address no parser accepts (and a bracketed host that is no IP address).

Reading paths: a normal result, never a tool error. Payment guard: whatever acts ON the unreadable address, or inside a
form that has one, still fails closed; label and page-structure payment detection still apply to it; only controls that
have nothing to do with it are judged as if the page were readable, and the page counts as able to take a payment.
No Docker and no network.
"""

import itertools

import pytest
from test_evidence_sealing import call
from test_guards import ORIGIN, N, P, link, step

from belljar_web import analysis, network, server, snapshot
from belljar_web import guards as g
from belljar_web.network import Blocked, validate_url

# The two ValueError spellings: an unbalanced bracket and a bracketed non-address. The last two are protocol-relative
# paths, which is what the container's `url.pathname` can hand the host as a form action (`https://shop//[`).
BAD = ['http://[::1/x', '//[', 'http://[zz]/a', 'http://\u2100.example/', '//[checkout/x']
SHOP = 'https://shop.example.com/'


def shop(*nodes, authenticated=False, url=SHOP, **kw):
    return P(*nodes, url=url, site='example.com', authenticated=authenticated, **kw)


def judged(action, node, page):
    return step({'type': action, 'ref': node['ref'], **({'key': 'Enter'} if action == 'press' else {}),
                 **({'text': 'a'} if action == 'type' else {}), **({'option': 'a'} if action == 'select' else {})},
                node, page, auth_mode='readonly')


# ---------------------------------------------------------------------------- reading paths

class _Response:
    def __init__(self, location):
        self.status, self.headers = 302, {'Location': location}


@pytest.mark.parametrize('location', [*BAD[:4], 'https://a.example.com/\udcff', 'https://[v1.x]/'], ids=ascii)
async def test_a_redirect_to_an_unusable_address_is_blocked(monkeypatch, location):
    from contextlib import asynccontextmanager

    asked = []

    @asynccontextmanager
    async def get(session, url, **kwargs):
        asked.append(url)
        yield _Response(location)

    monkeypatch.setattr(network, 'get_with_retries', get)
    with pytest.raises(Blocked):
        await network.fetch(SHOP)
    assert asked == [SHOP], 'the unusable address is never requested'
    outcome = await call('fetch', {'url': SHOP, 'render': False})
    assert not outcome.is_error, outcome.content[0].text
    assert outcome.structured_content['status'] == 'blocked'


async def test_a_script_that_redirects_to_an_unusable_address_costs_only_that_script(monkeypatch):
    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def get(session, url, **kwargs):
        yield _Response('//[')

    async def page(url):
        return SHOP, '<main><p>qz body</p></main><script src="/ok.js"></script>', {}

    monkeypatch.setattr(network, 'get_with_retries', get)
    monkeypatch.setattr(server, 'fetch_public', page)
    monkeypatch.setattr(analysis, 'fetch', network.fetch)
    outcome = await call('fetch', {'url': SHOP, 'render': False})
    assert not outcome.is_error, outcome.content[0].text
    shown = outcome.structured_content
    assert shown['status'] == 'ok' and 'qz body' in shown['markdown']
    assert shown['security']['decision'] == 'text_only' and shown['security']['complete'] is False
    assert shown['security']['scripts'] == [
        {'url': 'https://shop.example.com/ok.js', 'complete': False, 'reason': 'script_fetch_blocked_or_failed'}]


async def test_a_value_error_from_the_static_path_is_a_result(monkeypatch):
    async def fail(url):
        raise UnicodeError('qzmark')

    monkeypatch.setattr(server, 'fetch_public', fail)
    outcome = await call('fetch', {'url': SHOP, 'render': False})
    assert not outcome.is_error and outcome.structured_content['status'] == 'unavailable'


def test_a_snapshot_address_with_a_lone_surrogate_is_invalid_not_a_crash():
    assert snapshot._href('https://a.example.com/' + chr(0xD800), SHOP) == (None, 'invalid')


def test_rendering_survives_a_page_address_no_parser_accepts():
    node = snapshot.Node(id='e1', tag='a', role='link', name='x', href='https://a.example.com/b', href_kind='valid')
    assert 'href="https://a.example.com/b"' in snapshot.render_node(node, page_url='http://[::1/x')
    broken = snapshot.Snapshot(title='t', url='http://[::1/x', document_id=1, nodes=(node,))
    assert snapshot.SnapshotTracker().render(broken, 'delta').mode == 'full'


# ---------------------------------------------------------------------------- bracketed hosts

@pytest.mark.parametrize('url', [
    'https://[v1.x]/', 'https://[v1.x]:443/', 'https://[vF.example.com]/a', 'http://[V7.a.b]/',
    'https://[v1.2606:4700:4700::1111]/', 'https://[example.com]/', 'https://[1.2.3.4]/', 'https://[]/',
    'https://[2606:4700:4700::1111]x.example.com/', 'https://x.example.com[2606:4700:4700::1111]/',
    'https://[2606:4700:4700::1111].example.com/', 'https://[2606:4700:4700::1111]]/',
], ids=ascii)
def test_a_bracketed_host_that_is_no_ip_address_is_rejected(url):
    with pytest.raises(Blocked):
        validate_url(url)
    assert snapshot._href(url, SHOP) == (None, 'invalid')
    assert 'href' not in str(analysis.to_markdown(f'<main><a href="{url}">x</a></main>', SHOP)) \
        and '](' not in analysis.to_markdown(f'<main><a href="{url}">x</a></main>', SHOP)['markdown']


@pytest.mark.parametrize('url', ['https://[2606:4700:4700::1111]/', 'https://[2606:4700:4700::1111]:443/a?b=[1]',
                                 'http://[2a00:1450:4001:80b::200e]:80/', 'https://[2606:4700:4700::1111]',
                                 'https://[::ffff:1.1.1.1]/', 'https://a.example.com/[x]?y=[1]#[2]'])
def test_public_ipv6_literals_and_brackets_outside_the_host_behave_as_before(url):
    assert validate_url(url) == url


@pytest.mark.parametrize('url', ['https://[::1]/', 'https://[fe80::1]/', 'https://[fd00::1]/',
                                 'https://[::ffff:127.0.0.1]/', 'https://[64:ff9b::1.1.1.1]/', 'https://[fe80::1%25en0]/'])
def test_non_public_ipv6_literals_stay_rejected(url):
    with pytest.raises(Blocked):
        validate_url(url)


# ---------------------------------------------------------------------------- payment guard: what fails closed

@pytest.mark.parametrize('bad', BAD, ids=ascii)
@pytest.mark.parametrize('authenticated', [False, True])
def test_acting_on_a_link_with_an_unreadable_address_fails_closed(bad, authenticated):
    node = link('About us', bad, ref='e4')
    page = shop(node, N('a', 'Home', ref='e9', href='/home'), authenticated=authenticated)
    assert g.classify_control(node, page).dangerous
    for action in ('click', 'press'):
        decision = judged(action, node, page)
        assert not decision.ok and decision.status == 'needs_user_decision', (action, decision)


@pytest.mark.parametrize('bad', BAD, ids=ascii)
@pytest.mark.parametrize('authenticated', [False, True])
def test_a_payment_label_still_applies_to_a_link_with_an_unreadable_address(bad, authenticated):
    node = link('Pay now', bad, ref='e2')
    page = shop(node, authenticated=authenticated)
    assert g.classify_control(node, page).kind == g.KIND_PAYMENT
    decision = judged('click', node, page)
    assert not decision.ok and decision.reason == 'payment' and decision.payment_control


@pytest.mark.parametrize('bad', BAD, ids=ascii)
@pytest.mark.parametrize('authenticated', [False, True])
@pytest.mark.parametrize('label', ['Pay now', 'Place order', 'Book now', 'Send', 'Search'])
def test_a_submit_with_an_unreadable_form_action_fails_closed(bad, authenticated, label):
    submit = N('button', label, ref='e1', form='f1', input_type='submit', form_action=bad)
    page = shop(submit, authenticated=authenticated)
    verdict = g.classify_control(submit, page)
    assert verdict.dangerous
    if label != 'Send' and label != 'Search':
        assert verdict.kind == g.KIND_PAYMENT, 'label detection still applies'
    for action in ('click', 'press'):
        assert not judged(action, submit, page).ok


@pytest.mark.parametrize('action', ['//[x/checkout', 'http://[a]/payment', '//[x/billing'])
def test_a_payment_path_in_an_unreadable_form_action_still_makes_it_a_payment_form(action):
    submit = N('button', 'Continue', ref='e1', form='f1', input_type='submit', form_action=action)
    assert g.classify_control(submit, shop(submit)) == g.Verdict(g.KIND_PAYMENT, 'payment_form')
    assert judged('click', submit, shop(submit)).reason == 'payment'


@pytest.mark.parametrize('bad', BAD, ids=ascii)
@pytest.mark.parametrize('authenticated', [False, True])
def test_every_control_of_a_form_with_an_unreadable_action_fails_closed(bad, authenticated):
    """The bad address sits on ONE member of the form; typing, Enter, selecting and clicking anywhere in it stop."""
    members = [
        N('input', 'Search', ref='e1', form='f1', input_type='text'),
        N('input', 'Remember', ref='e2', form='f1', input_type='checkbox', role='checkbox'),
        N('select', 'Country', ref='e3', form='f1'),
        N('button', 'Help', ref='e4', form='f1', input_type='button'),
        N('button', 'Go', ref='e5', form='f1', input_type='submit', form_action=bad),
        N('a', 'Terms', ref='e6', form='f1', href='/terms'),
        N('label', 'Remember me', ref='e7', label_control={'tag': 'input', 'role': 'checkbox', 'name': 'r',
                                                          'input_type': 'checkbox', 'form': 'f1'}),
    ]
    page = shop(*members, authenticated=authenticated)
    for node, action in ((members[0], 'type'), (members[0], 'press'), (members[1], 'click'), (members[2], 'select'),
                         (members[3], 'click'), (members[4], 'click'), (members[5], 'click'), (members[6], 'click')):
        assert not judged(action, node, page).ok, (node['ref'], action, judged(action, node, page))
        if node['tag'] != 'label':
            assert g.classify_control(node, page).dangerous, node['ref']


@pytest.mark.parametrize('hidden', [True, False])
def test_an_unreadable_action_on_a_submit_only_the_form_list_knows_counts_for_the_form(hidden):
    field = N('input', 'Search', ref='e1', form='f1', input_type='text')
    rows = {(ORIGIN, 'f1'): [{'text': 'Go', 'hidden': hidden, 'outside': False, 'action': '//['}]}
    page = shop(field, form_submits=rows)
    for action in ('type', 'press', 'click'):
        assert not judged(action, field, page).ok, action


def test_a_secret_is_not_typed_into_a_form_with_an_unreadable_action():
    password = N('input', 'Password', ref='e1', form='f1', input_type='password', form_action='//[')
    username = N('input', 'Email', ref='e2', form='f1', input_type='email', form_action='//[')
    page_origin = g.origin_of(SHOP)
    grant = g.Grant('d', 's', 'login', page_origin, frozenset({'e1', 'e2'}), 0.0, 2)
    for node in (password, username):
        node['frame_origin'] = page_origin
        decision = g.evaluate_action({'type': 'type_secret', 'ref': node['ref'], 'decision_id': 'd'}, node,
                                     shop(password, username), grant=grant)
        assert decision.status == g.STATUS_SECRET_NOT_ALLOWED
    # the same field in a form with a readable action accepts the secret
    ok = dict(password, form_action='/login')
    assert g.evaluate_action({'type': 'type_secret', 'ref': 'e1', 'decision_id': 'd'}, ok, shop(ok), grant=grant).ok


# ---------------------------------------------------------------------------- payment guard: what is no longer blocked

def bad_makers():
    return {
        'payment-labelled link': lambda bad: [link('Pay now', bad, ref='e90')],
        'form action': lambda bad: [N('button', 'Send', ref='e90', form='f9', input_type='submit', form_action=bad)],
        'field of another form': lambda bad: [N('input', 'q', ref='e90', form='f9', input_type='text', form_action=bad)],
    }


@pytest.mark.parametrize('bad', BAD[:4], ids=ascii)
@pytest.mark.parametrize('maker', bad_makers(), ids=list(bad_makers()))
def test_one_unreadable_address_no_longer_blocks_unrelated_controls_but_the_page_counts_as_payment_capable(bad, maker):
    search = N('button', 'Search', ref='e3')
    about = link('About', '/about', ref='e5')
    page = shop(search, about, *bad_makers()[maker](bad))
    for node in (search, about):
        decision = judged('click', node, page)
        assert decision.ok, (node['ref'], decision)
        assert decision.post_guard, 'an address nobody can read may take a payment: the POST guard is on'
    assert not judged('click', search, shop(search, about, N('button', 'Pay now', ref='e8'))).payment_control
    assert g.detect_interrupt(page) is None and not g.is_payment_context(page)


def test_a_page_with_an_unreadable_form_action_counts_a_page_declared_buy_toggle_as_payment():
    toggle = N('div', 'Pay', ref='e1', role='checkbox')
    page = shop(toggle, N('input', 'q', ref='e2', form='f9', input_type='text', form_action='//['))
    assert g.classify_control(toggle, page).kind == g.KIND_PAYMENT
    assert judged('click', toggle, page).reason == 'payment'


def test_a_bad_address_in_another_frames_form_with_the_same_id_is_not_this_form():
    field = N('input', 'Search', ref='e1', form='f1', input_type='text')
    other = N('input', 'q', ref='e2', form='f1', input_type='text', form_action='//[',
              frame_origin='https://other.example.com')
    assert judged('type', field, shop(field, other)).ok


# ---------------------------------------------------------------------------- payment guard: never less dangerous

LABELS = ['Pay now', 'Place order', 'Pay', 'Search', 'Cancel booking', 'Accept all', '', 'Sign in']


def matrix(address):
    """Controls that carry ``address`` and controls that do not, in every combination the rules read."""
    for label in LABELS:
        yield link(label, address, ref='x1')
        yield link(label, address, ref='x1', role='button')
        yield N('button', label, ref='x1', form='f1', input_type='submit', form_action=address)
        yield N('button', label, ref='x1', form='f1', input_type='button', form_action=address)
        yield N('input', label, ref='x1', form='f1', input_type='text', form_action=address)
        yield N('input', label, ref='x1', form='f1', input_type='checkbox', role='checkbox', form_action=address)
        yield N('a', label, ref='x1', form='f1', href='/ok', form_action=address)


def others():
    yield N('button', 'Search', ref='o1')
    yield N('button', 'Pay now', ref='o1')
    yield N('div', 'Pay', ref='o1', role='checkbox')
    yield link('Buy', '/deals', ref='o1')
    yield link('About', '/about', ref='o1')
    yield N('input', 'Name', ref='o1', form='f2', input_type='text')
    yield N('button', 'Send', ref='o1', form='f2', input_type='submit')
    yield N('input', 'Password', ref='o1', form='f3', input_type='password')


RANK = {'ok': 0, 'ok_guarded': 1, 'stopped': 2}


def rank(decision):
    if not decision.ok:
        return RANK['stopped']
    return RANK['ok_guarded'] if decision.commit_guard or decision.post_guard else RANK['ok']


@pytest.mark.parametrize('authenticated', [False, True])
@pytest.mark.parametrize('url', [SHOP, SHOP + 'cart', SHOP + 'login'])
def test_an_unreadable_address_never_makes_anything_less_dangerous_than_a_readable_one(authenticated, url):
    """The same page with the address replaced by a harmless readable one is the floor for every control on it."""
    checked = 0
    for (bad_node, good_node), other in itertools.product(
            zip(matrix('//[x'), matrix('/about'), strict=True), others()):
        bad_page = shop(bad_node, other, authenticated=authenticated, url=url)
        good_page = shop(good_node, other, authenticated=authenticated, url=url)
        for on_bad, on_good in ((bad_node, good_node), (other, other)):
            before = g.classify_control(on_good, good_page)
            after = g.classify_control(on_bad, bad_page)
            if before.kind == g.KIND_PAYMENT:
                assert after.kind == g.KIND_PAYMENT, (on_bad, other, before, after)
            if before.dangerous:
                assert after.dangerous, (on_bad, other, before, after)
            for action in ('click', 'press', 'type', 'select'):
                old, new = judged(action, on_good, good_page), judged(action, on_bad, bad_page)
                assert rank(new) >= rank(old), (action, on_bad, other, old, new)
                if old.payment_control:
                    assert new.payment_control or on_bad is bad_node, (action, on_bad, other, old, new)
                if on_bad is bad_node:
                    safe = action in {'type', 'select'} and not new.ok
                    assert not new.ok or safe, ('acted on the unreadable address', action, on_bad, new)
                checked += 1
    assert checked > 3_000


@pytest.mark.parametrize('label', ['Pay', 'Place order'])
def test_an_unreadable_label_control_does_not_hide_that_the_label_itself_is_a_payment(label):
    """A click judges the label's control first and the label second: the first must not end it with a lesser stop."""
    node = N('label', label, ref='e1', role='link',
             label_control={'tag': 'button', 'role': 'button', 'name': 'Confirm', 'input_type': 'submit', 'form': None,
                            'form_action': 'http://[::1/x'})
    for action in ('click', 'press'):
        decision = judged(action, node, shop(node))
        assert decision.reason == 'payment' and decision.payment_control, (action, decision)


@pytest.mark.parametrize('action', ['press', 'type'])
def test_a_submit_that_leads_to_an_unreadable_address_does_not_hide_a_later_payment_submit(action):
    field = N('input', 'q', ref='e1', form='f2', input_type='text')
    through_label = N('label', 'Next', ref='e2', role='button', form='f2',
                      label_control={'tag': 'input', 'role': 'button', 'name': 'n', 'input_type': 'button', 'form': 'f1',
                                     'form_action': '//['})
    pay = N('button', 'Pay now', ref='e3', form='f2', input_type='submit')
    request = {'type': 'press', 'ref': 'e1', 'key': 'Enter'} if action == 'press' else \
        {'type': 'type', 'ref': 'e1', 'text': 'a', 'submit': True}
    decision = step(request, field, shop(field, through_label, pay), auth_mode='readonly')
    assert decision.reason == 'payment' and decision.payment_control, decision
    # without the payment submit, the submit through the unreadable control still stops Enter
    decision = step(request, field, shop(field, through_label), auth_mode='readonly')
    assert not decision.ok and decision.rule == 'unreadable_address', decision


@pytest.mark.parametrize('shape', ['no form', 'only the form list knows'])
def test_a_secret_is_refused_where_only_the_unreadable_address_rule_stops_it(shape):
    """No other rule looks at the address here (the login-form checks read the actions of listed controls only)."""
    origin = g.origin_of(SHOP)
    grant = g.Grant('d', 's', 'login', origin, frozenset({'e1'}), 0.0, 2)
    request = {'type': 'type_secret', 'ref': 'e1', 'decision_id': 'd'}
    if shape == 'no form':
        field = N('input', 'Password', ref='e1', input_type='password', form_action='//[', frame_origin=origin)
        page, readable = shop(field), shop(dict(field, form_action='/login'))
    else:
        field = N('input', 'Password', ref='e1', form='f1', input_type='password', form_action='/login',
                  frame_origin=origin)
        row = {'text': 'Sign in', 'hidden': True, 'outside': False, 'action': '//['}
        page = shop(field, form_submits={(origin, 'f1'): [row]})
        readable = shop(field, form_submits={(origin, 'f1'): [dict(row, action='/login')]})
    assert g.evaluate_action(request, readable['nodes'][0], readable, grant=grant).ok, 'the control'
    decision = g.evaluate_action(request, field, page, grant=grant)
    assert decision.status == g.STATUS_SECRET_NOT_ALLOWED and decision.rule == 'unreadable_address', decision
