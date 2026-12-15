"""What the guards read from a form's address.

The container sends a form action as ``url.pathname``: a PATH, which for ``https://shop//pay/now`` starts with two
slashes. Resolved as a reference, that is a host ("pay") and a shorter path. It is judged both ways, and either one
that names a payment or an account action counts. The container also says which HOST a node's form posts to
(``form_action_host``); a listed payment host there makes the submit a payment. No Docker and no network.
"""

import pytest
from test_guards import ORIGIN, N, P, step
from test_snapshot_delta import e, snap

from belljar_web import guards as g

SHOP = 'https://shop.example.com/'


def shop(*nodes, **kw):
    kw.setdefault('url', SHOP)
    kw.setdefault('site', 'example.com')
    return P(*nodes, **kw)


def submit(action, label='Continue', ref='e1', **kw):
    return N('button', label, ref=ref, form='f1', input_type='submit', form_action=action, **kw)


def field(action=None, label='Search', ref='e2', **kw):
    if action is not None:
        kw['form_action'] = action
    return N('input', label, ref=ref, form='f1', input_type=kw.pop('input_type', 'text'), **kw)


def click(node, page):
    return step({'type': 'click', 'ref': node['ref']}, node, page, auth_mode='readonly')


def enter(node, page):
    return step({'type': 'press', 'ref': node['ref'], 'key': 'Enter'}, node, page, auth_mode='readonly')


PAYMENT_PATHS = ['//pay/now', '//payment', '//checkout', '//Checkout/step-2', '//purchase', '//billing/update',
                 '//payments', '//pay', '//checkout.php', '//x/../pay', '//shop/checkout']
ACTION_PATHS = ['//cancel/booking', '//cancel', '//delete', '//redeem/now', '//upgrade', '//removeCard', '//refund',
                '//unsubscribe', '//close/transfer']


@pytest.mark.parametrize('action', PAYMENT_PATHS)
def test_a_double_slash_payment_path_is_a_payment_form(action):
    button = submit(action)
    assert g.classify_control(button, shop(button)) == g.Verdict(g.KIND_PAYMENT, 'payment_form')
    decision = click(button, shop(button))
    assert not decision.ok and decision.reason == 'payment' and decision.payment_control


@pytest.mark.parametrize('action', PAYMENT_PATHS)
def test_enter_in_a_field_of_a_form_with_a_double_slash_payment_path_is_a_payment(action):
    box = field(action)
    assert enter(box, shop(box)).reason == 'payment'


@pytest.mark.parametrize('action', PAYMENT_PATHS)
def test_a_hidden_submit_with_a_double_slash_payment_path_is_a_payment(action):
    box = field()
    rows = {(ORIGIN, 'f1'): [{'text': 'Go', 'hidden': True, 'outside': False, 'action': action}]}
    assert enter(box, shop(box, form_submits=rows)).reason == 'payment'


def test_a_double_slash_payment_path_makes_the_page_payment_capable():
    other = N('button', 'Search', ref='e9')
    page = shop(other, field('//checkout'))
    decision = click(other, page)
    assert decision.ok and decision.post_guard


def login_form(action, label='Sign in'):
    password = field(action, label='Password', ref='e2', input_type='password')
    button = submit(action, label=label, ref='e1')
    return button, password


@pytest.mark.parametrize('action', ACTION_PATHS + PAYMENT_PATHS)
def test_a_double_slash_account_or_payment_action_gets_no_login_exemption(action):
    button, password = login_form(action)
    page = shop(button, password)
    assert g.form_names_account_action(button, page)
    assert not g.is_login_form(button, page)
    assert g.is_step_up_member(button, page)
    assert g.classify_control(button, page).kind in {g.KIND_ACCOUNT, g.KIND_PAYMENT}
    assert not click(button, page).ok


@pytest.mark.parametrize('action', ['//login', '//account/session', '//', '//help/reset', '/login', None])
def test_an_ordinary_login_form_keeps_its_exemption(action):
    button, password = login_form(action)
    if action is None:
        button.pop('form_action'), password.pop('form_action', None)
    page = shop(button, password)
    assert g.is_login_form(button, page)
    assert g.classify_control(button, page).kind == g.KIND_SAFE


@pytest.mark.parametrize('action', [
    '//stripe.com/continue', '//checkout.stripe.com/x',       # read as a host: what the code found before stays
    'https://www.paypal.com/x', 'https://shop.example.com//checkout', '/checkout', 'checkout',
    '//[checkout/pay', '//[x/billing',
])
def test_what_was_a_payment_form_before_still_is(action):
    button = submit(action)
    assert g.classify_control(button, shop(button)) == g.Verdict(g.KIND_PAYMENT, 'payment_form')


@pytest.mark.parametrize('action', ['//other.example/cancel', 'https://shop.example.com/cancel', '/cancel'])
def test_what_named_an_account_action_before_still_does(action):
    button, password = login_form(action)
    assert g.form_names_account_action(button, shop(button, password))


@pytest.mark.parametrize('action', ['//search', '//pages/about', '//displays', '//a/b', '//news'])
def test_an_ordinary_double_slash_path_stays_ordinary(action):
    button = submit(action)
    assert g.classify_control(button, shop(button)) == g.Verdict(g.KIND_SAFE, 'default')


# ------------------------------------------------------------------------------------------- the form's host

def from_container(host, action='/next', **button):
    """The facts as the host builds them from the container's snapshot."""
    s = snap([e(1, button.pop('name', 'Continue'), tag='button', role='button', input_type='submit', form=1,
                submit=True, form_action=action, form_action_host=host, **button)])
    page = s.guard_page(site='example.com')
    return page['nodes'][0], page


def test_the_container_s_form_host_reaches_the_guard():
    node, _ = from_container('Checkout.Stripe.COM')
    assert node['form_action_host'] == 'checkout.stripe.com'
    node, _ = from_container('')
    assert 'form_action_host' not in node


@pytest.mark.parametrize('host', ['checkout.stripe.com', 'www.paypal.com', 'secure.cardcom.solutions', 'pay.google.com',
                                  'checkout.stripe.com.'])
def test_a_continue_button_that_posts_to_a_listed_payment_host_is_a_payment(host):
    node, page = from_container(host)
    assert g.classify_control(node, page) == g.Verdict(g.KIND_PAYMENT, 'payment_form')
    for decision in (click(node, page), enter(node, page)):
        assert not decision.ok and decision.reason == 'payment' and decision.payment_control


@pytest.mark.parametrize('host', ['shop.example.com', 'accounts.google.com', 'notstripe.com',
                                  'stripe.com.example.net', '[redacted]', '[::1]', ''])
def test_another_form_host_changes_nothing(host):
    node, page = from_container(host)
    assert g.classify_control(node, page) == g.Verdict(g.KIND_SAFE, 'default')


def test_the_form_host_only_adds_danger_to_what_the_path_already_says():
    node, page = from_container('shop.example.com', action='/checkout')
    assert g.classify_control(node, page).kind == g.KIND_PAYMENT


def test_enter_in_a_field_of_a_form_that_posts_to_a_payment_host_is_a_payment():
    # The only submit is one the walker did not list: the field's own form facts carry the host.
    for rows in ({}, {(ORIGIN, 'f1'): [{'text': 'Go', 'hidden': True, 'outside': False}]}):
        box = field('/next', form_action_host='checkout.stripe.com')
        assert enter(box, shop(box, form_submits=rows)).reason == 'payment', rows


def test_a_login_form_that_posts_to_a_payment_host_gets_no_login_exemption():
    button, password = login_form('/session')
    for node in (button, password):
        node['form_action_host'] = 'www.paypal.com'
    page = shop(button, password)
    assert not g.is_login_form(button, page) and g.is_step_up_member(button, page)
    assert click(button, page).reason == 'payment'


def test_a_form_host_that_is_not_text_fails_closed():
    button = submit('/next', form_action_host=7)
    assert g.classify_control(button, shop(button)).kind == g.KIND_UNVERIFIED
    assert not click(button, shop(button)).ok


# ------------------------------------------------------------- a newly found lesser stop never hides a payment

@pytest.mark.parametrize('mode', ['readonly', 'standard'])
def test_an_account_word_in_the_first_submit_does_not_hide_that_a_later_one_pays(mode):
    box = field()
    first = submit('//cancel', label='Sign in')
    password = field('//cancel', label='Password', ref='e3', input_type='password')
    rows = {(ORIGIN, 'f1'): [{'text': 'Pay now', 'hidden': True, 'outside': False}]}
    page = shop(first, password, box, form_submits=rows)
    decision = step({'type': 'press', 'ref': 'e3', 'key': 'Enter'}, password, page, auth_mode=mode)
    assert decision.reason == 'payment' and decision.payment_control, decision


def test_read_only_after_a_login_still_names_the_payment_when_the_login_exemption_is_gone():
    password = field('//payment', label='Password', ref='e1', input_type='password')
    page = shop(password, authenticated=True, login_state='pending', secret_forms=frozenset({(ORIGIN, 'f1')}))
    decision = enter(password, page)
    assert decision.reason == 'payment' and decision.payment_control, decision


def test_a_label_that_says_pay_is_a_payment_even_when_its_control_names_an_account_action():
    password = field('//cancel', label='Password', ref='e2', input_type='password')
    label = N('label', 'Pay now', ref='e1', role='link',
              label_control={'tag': 'button', 'role': 'button', 'name': 'Sign in', 'input_type': 'submit',
                             'form': 'f1', 'form_action': '//cancel'})
    page = shop(label, password)
    decision = click(label, page)
    assert decision.reason == 'payment' and decision.payment_control, decision
