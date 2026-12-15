"""Same-site navigate and the session lifetime (docs/design/session-navigate-and-lifetime.md).

No Docker here: the real SessionService, SessionManager, guards and DecisionStore run against the scripted fake container of
test_session_tools.py. The container side is pinned by tests/session_act.test.cjs and tests/session.test.cjs, and the real
browser by tests/test_session_e2e_navigate.py.
"""

import asyncio
import json
import subprocess
import sys

import pytest

from belljar_web import guards, session_tools
from belljar_web.packs import PackError, parse_manifest
from belljar_web.session_limits import NAVIGATE_INTERVAL_S, NAVIGATE_LIMIT
from belljar_web.session_tools import (
    InvalidRequest,
    act_description,
    actions_json_schema,
    validate_actions,
)
from tests import test_session_tools as base
from tests.test_packs import manifest
from tests.test_session_tools import URL, node, snap

harness = base.harness


async def opened_with_navigate(harness, opened=None, script=()):
    service, container = harness(opened=opened, script=script)
    service.navigate_flag = True
    result = await service.open(opened['url'] if opened else URL)
    assert result['status'] == 'ok', result
    return service, container, result


def navigate(url):
    return [{'type': 'navigate', 'url': url}]


def sent(container):
    return [f['action'] for f in container.acts()]


# ---------------------------------------------------------------------------------------------------- request shape (check 1)

def test_without_the_setting_navigate_is_not_an_action():
    with pytest.raises(InvalidRequest):
        validate_actions(navigate('https://shop.example/x'))
    assert 'navigate' not in json.dumps(actions_json_schema())


@pytest.mark.parametrize('url', [
    'http://shop.example/', 'https://127.0.0.1/', 'https://localhost/', 'https://10.0.0.1/x', 'https://shop.example:8443/',
    'https://u:p@shop.example/', 'ftp://shop.example/', 'javascript:alert(1)', '', 'https://shop.example/' + 'a' * 2100, 42, None,
])
def test_the_address_must_be_a_plain_public_https_url(url):
    with pytest.raises(InvalidRequest):
        validate_actions(navigate(url), navigate=True)


def test_navigate_is_only_the_last_action_of_a_call():
    with pytest.raises(InvalidRequest, match='last action'):
        validate_actions(navigate('https://shop.example/a') + [{'type': 'click', 'ref': 'e1'}], navigate=True)
    with pytest.raises(InvalidRequest):
        validate_actions(navigate('https://shop.example/a') + navigate('https://shop.example/b'), navigate=True)
    assert validate_actions([{'type': 'click', 'ref': 'e1'}] + navigate('https://shop.example/a'), navigate=True)[-1] == {
        'type': 'navigate', 'url': 'https://shop.example/a'}


def test_a_navigate_with_extra_fields_is_refused():
    with pytest.raises(InvalidRequest):
        validate_actions([{'type': 'navigate', 'url': 'https://shop.example/', 'referer': 'https://evil.example/'}], navigate=True)


# ---------------------------------------------------------------------------------------------------- the host flow

async def test_a_same_site_address_is_sent_and_counted(harness):
    service, container, opened = await opened_with_navigate(harness)
    assert opened['remaining']['navigations'] == NAVIGATE_LIMIT
    result = await service.act(opened['session_id'], navigate('https://www.shop.example/deals?page=2'))
    assert result['status'] == 'ok', result
    assert sent(container) == [{'type': 'navigate', 'url': 'https://www.shop.example/deals?page=2'}]
    assert result['remaining']['navigations'] == NAVIGATE_LIMIT - 1


async def test_without_the_setting_the_result_has_no_navigation_count(harness):
    service, _container = harness()
    opened = await service.open(URL)
    assert 'navigations' not in opened['remaining']


@pytest.mark.parametrize('url,reason', [
    ('https://evil.example/', 'external_navigation'),
    ('https://shop.example.evil.example/', 'external_navigation'),
    ('https://checkout.stripe.com/pay', 'payment'),
    ('https://accounts.google.com/', 'external_navigation'),   # an sso host, as for a link click (host_category says so)
    ('https://consent.google.com/', 'consent'),
])
async def test_another_site_or_a_guarded_host_is_a_decision_and_nothing_is_sent(harness, url, reason):
    service, container, opened = await opened_with_navigate(harness)
    result = await service.act(opened['session_id'], navigate(url))
    assert result['status'] == 'needs_user_decision' and result['decision']['reason'] == reason, result
    assert container.acts() == []
    assert service._states[opened['session_id']].navigations == 0, 'a refused navigate does not count'


async def test_a_name_under_a_public_suffix_below_the_site_is_another_site(harness):
    """D2: the exact registrable domain. amazonaws.com has public suffixes below it (s3.amazonaws.com), so a bucket is not the
    session's site even though its name ends in .amazonaws.com."""
    page = snap([node('e1', 'a', 'link', 'Docs', href='/docs')], url='https://www.amazonaws.com/')
    service, container, opened = await opened_with_navigate(harness, opened=page)
    blocked = await service.act(opened['session_id'], navigate('https://bucket.s3.amazonaws.com/x'))
    assert blocked['status'] == 'needs_user_decision' and blocked['decision']['reason'] == 'external_navigation'
    assert container.acts() == []
    start = container.frames[0]
    assert 's3.amazonaws.com' in start['site_suffixes'], 'the container judges every redirect hop by the same rule'


async def test_the_public_suffix_list_failing_at_act_time_fails_closed(harness, monkeypatch):
    service, container, opened = await opened_with_navigate(harness)

    def unavailable(*a, **k):
        raise guards.PslUnavailable('gone')

    monkeypatch.setattr(guards, 'evaluate_site_navigate', unavailable)
    result = await service.act(opened['session_id'], navigate('https://www.shop.example/'))
    assert result['status'] == 'action_failed' and result['results'][0]['error_kind'] == 'navigation_blocked'
    assert container.acts() == []


@pytest.mark.parametrize('spelling', ['hunter2 swordfish', 'hunter2%20swordfish', 'hunter2+swordfish', 'HUNTER2%20SWORDFISH',
                                      'hunter2%2520swordfish', 'Hunter2%20Swordfish'])
async def test_nothing_typed_in_the_session_leaves_in_the_address_in_any_spelling(harness, spelling):
    service, container, opened = await opened_with_navigate(harness)
    service.scrubber.add('hunter2 swordfish')
    result = await service.act(opened['session_id'], navigate('https://www.shop.example/search?q=' + spelling))
    assert result['status'] == 'invalid_request' and 'hunter2' not in json.dumps(result).lower(), result
    assert container.acts() == []


async def test_the_link_rules_apply_after_a_sign_in(harness):
    """Check 4: judged as a nameless link on the current page, so a risky account path is refused once signed in."""
    service, container, opened = await opened_with_navigate(harness)
    sid = opened['session_id']
    state = service._states[sid]
    state.login = guards.LOGIN_COMPLETE
    state.adopt(state.snapshot, transition=False)
    assert state.readonly
    risky = await service.act(sid, navigate('https://shop.example/account/delete'))
    assert risky['status'] == 'needs_user_decision', risky
    assert container.acts() == []
    plain = await service.act(sid, navigate('https://shop.example/orders/history'))
    assert plain['status'] == 'ok', plain
    frame = container.acts()[-1]
    assert frame['action']['type'] == 'navigate' and frame['commit_guard'] is True, 'signed in: the commit guard rides along'


async def test_the_session_limit_is_enforced(harness):
    service, container, opened = await opened_with_navigate(harness)
    service._states[opened['session_id']].navigations = NAVIGATE_LIMIT
    result = await service.act(opened['session_id'], navigate('https://www.shop.example/'))
    assert result['status'] == 'action_failed' and result['results'][0]['error_kind'] == 'navigation_limit'
    assert result['remaining']['navigations'] == 0 and container.acts() == []


async def test_two_navigations_are_at_least_the_interval_apart(harness, monkeypatch):
    service, container, opened = await opened_with_navigate(harness)
    waits, real_sleep = [], asyncio.sleep

    async def recording(delay, *args, **kwargs):
        waits.append(delay)
        return await real_sleep(0)

    monkeypatch.setattr(session_tools.asyncio, 'sleep', recording)
    sid = opened['session_id']
    assert (await service.act(sid, navigate('https://www.shop.example/a')))['status'] == 'ok'
    assert (await service.act(sid, navigate('https://www.shop.example/b')))['status'] == 'ok'
    long_waits = [w for w in waits if w > 0.5]
    assert len(long_waits) == 1 and 0.5 < long_waits[0] <= NAVIGATE_INTERVAL_S, waits
    assert len(container.acts()) == 2


async def test_an_off_site_landing_after_navigate_still_stops(harness):
    """The container's redirect gate judges every hop; should a page still land elsewhere, the host's post-check stops."""
    elsewhere = snap([node('e1', 'a', 'link', 'Home', href='/')], url='https://evil.example/', doc=2)
    service, _container, opened = await opened_with_navigate(harness, script=[{'snapshot': elsewhere, 'navigated': True}])
    result = await service.act(opened['session_id'], navigate('https://www.shop.example/r'))
    assert result['status'] == 'needs_user_decision' and result['decision']['reason'] == 'external_navigation', result


async def test_a_blocked_redirect_hop_is_a_decision(harness):
    service, _container, opened = await opened_with_navigate(harness, script=[
        {'outcome': 'failed', 'error_kind': 'navigation_blocked', 'blocked_navigation': {'host': 'evil.example', 'category': None}}])
    result = await service.act(opened['session_id'], navigate('https://www.shop.example/r'))
    assert result['status'] == 'needs_user_decision' and result['decision']['blocked_host'] == 'evil.example', result


# ---------------------------------------------------------------------------------------------------- idle restarts (D4)

class Clock:
    def __init__(self):
        self.now = 1_000.0

    def __call__(self):
        return self.now


async def with_clock(service):
    clock = Clock()
    service.manager.clock = clock
    return clock


async def test_a_guard_refusal_restarts_the_idle_timer_and_the_ceiling_does_not_move(harness):
    service, container = harness()
    opened = await service.open(URL)
    clock = await with_clock(service)
    live = service.manager.session
    deadline = live.wall_deadline
    clock.now += 100
    result = await service.act(opened['session_id'], [{'type': 'click', 'ref': 'e3'}])   # "Pay now": refused on the host
    assert result['status'] == 'needs_user_decision' and container.acts() == []
    assert live.last_activity == clock.now and live.wall_deadline == deadline


async def test_an_invalid_call_does_not_restart_the_idle_timer(harness):
    service, _ = harness()
    opened = await service.open(URL)
    clock = await with_clock(service)
    live = service.manager.session
    before = live.last_activity
    clock.now += 100
    assert (await service.act(opened['session_id'], [{'type': 'evaluate'}]))['status'] == 'invalid_request'
    assert live.last_activity == before


async def test_reading_results_and_a_stale_site_tool_restart_the_idle_timer(harness):
    from tests.test_tool_synth import FLIGHT_URL, session_page

    service, container = harness(opened=session_page())
    service.site_tools_flag = True
    opened = await service.open(FLIGHT_URL)
    sid = opened['session_id']
    clock = await with_clock(service)
    live = service.manager.session
    clock.now += 50
    assert (await service.site_call(sid, 'page.read_results', {}))['status'] == 'ok'
    assert live.last_activity == clock.now and container.acts() == []
    service._states[sid].site_tools = {'flights.search_form': '0' * 16}
    clock.now += 50
    assert (await service.site_call(sid, 'flights.search_form', {'field_1': 'Munich'}))['status'] == 'site_tool_stale'
    assert live.last_activity == clock.now
    clock.now += 50
    assert (await service.site_call(sid, 'flights.search_form', 'not an object'))['status'] == 'invalid_request'
    assert live.last_activity == clock.now - 50, 'an invalid call leaves it'


# ---------------------------------------------------------------------------------------------------- packs, surface

def test_a_pack_step_cannot_navigate():
    tools = manifest()['tools']
    tools[0]['steps'] = [{'action': 'navigate', 'url': 'https://shop.example/x'}]
    with pytest.raises(PackError):
        parse_manifest(manifest(tools=tools), 'shop')


def test_with_navigate_the_schema_gains_exactly_one_variant_and_the_text_one_paragraph():
    off, on = actions_json_schema(), actions_json_schema(navigate=True)
    assert {k: v for k, v in on.items() if k != 'items'} == {k: v for k, v in off.items() if k != 'items'}
    extra = [v for v in on['items']['oneOf'] if v not in off['items']['oneOf']]
    assert len(on['items']['oneOf']) == len(off['items']['oneOf']) + 1 and len(extra) == 1
    assert extra[0]['properties']['type'] == {'const': 'navigate'} and extra[0]['required'] == ['type', 'url']
    assert extra[0]['properties']['url']['maxLength'] == guards.NAVIGATE_URL_CHARS
    text_off, text_on = act_description(), act_description(navigate=True)
    assert text_on.startswith(text_off) and str(NAVIGATE_LIMIT) in text_on[len(text_off):]


SURFACE = r'''
import asyncio, json
from fastmcp import Client
from belljar_web import server
async def main():
    async with Client(server.mcp) as client:
        tools = await client.list_tools()
        print(json.dumps({"instructions": server.mcp.instructions,
            "tools": {t.name: {"schema": t.input_schema, "description": t.description,
                               "annotations": t.annotations.model_dump() if t.annotations else None} for t in tools}}))
asyncio.run(main())
'''


def surface(**extra):
    env = base.probe_env('1') | extra
    out = subprocess.run([sys.executable, '-c', SURFACE], capture_output=True, text=True, env=env, cwd=base.ROOT, check=True,
                         timeout=120)
    return json.loads(out.stdout.strip().splitlines()[-1])


def test_the_settings_move_only_what_they_name():
    plain = surface()
    nav = surface(BELLJAR_SITE_NAVIGATE='1')
    assert nav['instructions'] == plain['instructions']
    assert {k for k in plain['tools'] if plain['tools'][k] != nav['tools'][k]} == {'browse_act'}
    assert nav['tools']['browse_act']['annotations'] == plain['tools']['browse_act']['annotations']
    longer = surface(BELLJAR_SESSION_MAX_S='1800')
    assert longer['instructions'] == plain['instructions']
    changed = {k for k in plain['tools'] if plain['tools'][k] != longer['tools'][k]}
    assert changed == {'browse_open'} and longer['tools']['browse_open']['schema'] == plain['tools']['browse_open']['schema']
    assert '1800 s total' in longer['tools']['browse_open']['description']


def test_unset_settings_keep_the_pinned_hash():
    assert base.probe_hash('1', BELLJAR_SITE_NAVIGATE='0') == base.BASELINE_HASH_SESSIONS
    assert base.probe_hash('1', BELLJAR_SESSION_MAX_S='600') == base.BASELINE_HASH_SESSIONS


def test_the_approved_limits():
    assert (NAVIGATE_LIMIT, NAVIGATE_INTERVAL_S) == (60, 2)


# ---------------------------------------------------------------------------------------------------- review round 1

def signed_in(service, sid):
    state = service._states[sid]
    state.login = guards.LOGIN_COMPLETE
    state.adopt(state.snapshot, transition=False)


@pytest.mark.parametrize('label,href,target', [
    ('Place order', '/order/place?id=1', 'https://shop.example/order/place?id=2'),
    ('Place order', '/order/place?id=1', 'https://shop.example/order/./place?id=2'),
    ('Place order', '/order/place?id=1', 'https://shop.example/order/%2e/place'),
    ('Place order', '/order/place?id=1', 'https://shop.example/order/%2E/place'),
    ('Place order', '/order/place?id=1', 'https://shop.example/order/x/../place'),
    ('Place order', '/order/place?id=1', 'https://shop.example/order/x/%2e%2e/place'),
    ('Place order', '/order/place?id=1', 'https://www.shop.example/order/place?id=1'),   # another host of the same site
    ('Place order', '/order/pl%61ce?id=1', 'https://shop.example/order/place'),
    ('Place order', '/order/place;jsessionid=AB12', 'https://shop.example/order/place'),
    ('Place order', '/order//place', 'https://shop.example/order/place'),
    ('Confirm booking', '/booking/finish?ref=AB12', 'https://shop.example/booking/finish/'),
    ('Cancel subscription', '/subs/9/end', 'https://shop.example/subs/9/END#x'),
])
async def test_signed_in_navigate_is_refused_where_a_click_on_the_pages_own_link_to_that_address_is(harness, label, href, target):
    """The tech-lead's probe: a nameless link was judged by its path alone, so typing the address of a "Place order" link reached
    what the click refuses. Every link of the page to the same address (host and path) is judged too; the worst verdict stands."""
    page = snap([node('e1', 'a', 'link', label, href=href), node('e2', 'a', 'link', 'Help', href='/help')])
    service, container, opened = await opened_with_navigate(harness, opened=page)
    sid = opened['session_id']
    signed_in(service, sid)
    click = await service.act(sid, [{'type': 'click', 'ref': 'e1'}])
    assert click['status'] == 'needs_user_decision', click
    nav = await service.act(sid, navigate(target))
    assert nav['status'] == 'needs_user_decision' and nav['decision']['reason'] == click['decision']['reason'], nav
    assert container.acts() == []
    assert (await service.act(sid, navigate('https://shop.example/help?x=1')))['status'] == 'ok'


@pytest.mark.parametrize('url', ['https://shop.example/cart/review', 'https://shop.example/checkout/payment'])
async def test_navigate_is_refused_from_a_cart_or_checkout_page(harness, url):
    page = snap([node('e1', 'a', 'link', 'Home', href='/')], url=url)
    service, container = harness(opened=page)
    service.navigate_flag = True
    opened = await service.open(url)
    sid = opened['session_id']
    if opened['status'] == 'needs_user_decision':   # a payment page stops at open already; navigate must not be the way out
        assert opened['decision']['reason'] == 'payment'
    result = await service.act(sid, navigate('https://shop.example/'))
    assert result['status'] == 'needs_user_decision' and result['decision']['reason'] in {'unverified_control', 'payment'}, result
    assert container.acts() == []


def test_evaluate_navigate_fails_closed_on_a_broken_page():
    assert not guards.evaluate_navigate('https://shop.example/', {'url': 'https://shop.example/'}).ok


async def test_a_handoff_typed_value_refused_by_the_container_is_a_fixed_failure(harness):
    service, _container, opened = await opened_with_navigate(harness, script=[{'outcome': 'failed', 'error_kind': 'secret_in_url'}])
    result = await service.act(opened['session_id'], navigate('https://www.shop.example/t?e=x'))
    assert result['status'] == 'action_failed' and result['results'][0]['error_kind'] == 'secret_in_url'
    assert result['results'][0]['message'] == session_tools.HINTS['secret_in_url']


@pytest.mark.parametrize('url', ['https://shop.example/?q=p%E4sswort9', 'https://shop.example/?q=p%u00E4sswort9',
                                 'https://xn--psswort9-0za.shop.example/'])
async def test_more_spellings_of_a_typed_value_are_refused(harness, url):
    service, container, opened = await opened_with_navigate(harness)
    service.scrubber.add('pässwort9')
    assert (await service.act(opened['session_id'], navigate(url)))['status'] == 'invalid_request'
    assert container.acts() == []


async def test_a_page_that_lands_under_a_suffix_rule_below_the_site_is_off_site(harness):
    """host_in_site is the exact registrable domain on the host too (the post-check after every action)."""
    start = snap([node('e1', 'a', 'link', 'Bucket', href='https://bucket.s3.amazonaws.com/x')], url='https://www.amazonaws.com/')
    landed = snap([node('e1', 'a', 'link', 'Home', href='/')], url='https://bucket.s3.amazonaws.com/x', doc=2)
    service, _container = harness(opened=start, script=[{'snapshot': landed, 'navigated': True}])
    opened = await service.open('https://www.amazonaws.com/')
    result = await service.act(opened['session_id'], [{'type': 'scroll', 'direction': 'down'}])
    assert result['status'] == 'needs_user_decision' and result['decision']['reason'] == 'external_navigation', result
    assert guards.host_in_site('www.amazonaws.com', 'amazonaws.com')
    assert not guards.host_in_site('bucket.s3.amazonaws.com', 'amazonaws.com')
    assert not guards.host_in_site('s3.amazonaws.com', 'amazonaws.com')


async def test_the_idle_timer_is_never_restarted_while_a_call_is_in_flight(harness):
    service, _ = harness()
    await service.open(URL)
    clock = await with_clock(service)
    live = service.manager.session
    before = live.last_activity
    live.in_flight = True
    clock.now += 30
    live.touch()
    assert live.last_activity == before
    live.in_flight = False


async def test_a_secret_in_the_address_does_not_restart_the_idle_timer(harness):
    service, _ = harness()
    service.navigate_flag = True
    opened = await service.open(URL)
    service.scrubber.add('hunter2 swordfish')
    clock = await with_clock(service)
    live = service.manager.session
    before = live.last_activity
    clock.now += 40
    result = await service.act(opened['session_id'], navigate('https://shop.example/?q=hunter2+swordfish'))
    assert result['status'] == 'invalid_request' and live.last_activity == before


@pytest.mark.parametrize('url', ['https://shop.example/order//place', 'https://shop.example/order/place;x=1',
                                 'https://shop.example/account%2Fdelete', 'https://shop.example/account%2fdelete',
                                 'https://shop.example/x%2F..%2Fcheckout', 'https://shop.example/%2Fcheckout',
                                 'https://shop.example/account%5Cdelete',
                                 'https://shop.example/a%zz', "https://shop.example/a'b\"c"])
def test_a_path_a_server_may_read_differently_is_refused(url):
    with pytest.raises(InvalidRequest):
        validate_actions(navigate(url), navigate=True)


async def test_the_address_is_judged_and_sent_in_one_canonical_spelling(harness):
    service, container, opened = await opened_with_navigate(harness)
    sid = opened['session_id']
    signed_in(service, sid)
    risky = await service.act(sid, navigate('https://shop.example/account/d%65lete'))
    assert risky['status'] == 'needs_user_decision', 'judged as /account/delete, which it is'
    assert (await service.act(sid, navigate('https://Shop.Example./deals/./today/%7Euser')))['status'] == 'ok'
    assert sent(container) == [{'type': 'navigate', 'url': 'https://shop.example/deals/today/~user'}]


async def test_a_get_form_whose_submit_a_click_would_refuse_cannot_be_reached_by_its_address(harness):
    page = snap([node('e1', 'input', 'textbox', 'Quantity', form=1),
                 node('e2', 'button', 'button', 'Place order', input_type='submit', form=1, submit=True,
                      form_action='/order/place')])
    service, container, opened = await opened_with_navigate(harness, opened=page)
    sid = opened['session_id']
    signed_in(service, sid)
    assert (await service.act(sid, [{'type': 'click', 'ref': 'e2'}]))['status'] == 'needs_user_decision'
    nav = await service.act(sid, navigate('https://shop.example/order/place?qty=1'))
    assert nav['status'] == 'needs_user_decision' and container.acts() == [], nav


async def test_a_newsletter_email_field_does_not_make_a_page_a_checkout(harness):
    page = snap([node('e1', 'a', 'link', 'Deals', href='/deals'),
                 node('e2', 'input', 'textbox', 'Email address', input_type='email', autocomplete='email', form=1)])
    service, _container, opened = await opened_with_navigate(harness, opened=page)
    assert (await service.act(opened['session_id'], navigate('https://shop.example/deals?p=2')))['status'] == 'ok'


@pytest.mark.parametrize('value,url', [('1', 'https://shop.example/p/123'), ('en', 'https://shop.example/men/shoes'),
                                       ('usd', 'https://shop.example/?currency=usd')])
async def test_a_short_value_is_scrubbed_but_does_not_refuse_addresses(harness, value, url):
    service, _container, opened = await opened_with_navigate(harness)
    service.scrubber.add(value)
    assert (await service.act(opened['session_id'], navigate(url)))['status'] == 'ok'


def test_a_connection_cookie_value_is_scrubbed_but_not_looked_for_in_addresses():
    from belljar_web.secret_scrub import SecretScrubber

    scrubber = SecretScrubber()
    scrubber.add('session-token-value', in_urls=False)
    assert not scrubber.in_url('https://shop.example/?t=session-token-value')
    assert 'session-token-value' not in scrubber.scrub('x session-token-value y')
    scrubber.add('session-token-value')
    assert scrubber.in_url('https://shop.example/?t=session-token-value')
