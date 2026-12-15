"""HandoffManager (phase H3): state machine, token, strikes, input schema, rate limits, frames, timers, logging.

No socket and no Docker: the container is `FakeEngine`, the viewer is `FakeSink`, the listener is `FakeServer`, and the
clock is `FakeClock`, so every TTL in the addendum (AC 52) is driven without sleeping.
"""

import asyncio
import json
import logging
import re
import subprocess
import sys
from dataclasses import replace

import pytest
from handoff_fakes import (
    ARMING,
    ORIGIN,
    FakeClock,
    FakeEngine,
    FakeServer,
    FakeSink,
    frame,
    jpeg,
    settle,
)

from belljar_web import handoff
from belljar_web.handoff import (
    ApprovalGate,
    HandoffError,
    HandoffManager,
    ViewerPolicy,
    display_origin,
    validate_input_event,
)
from belljar_web.session_limits import HandoffLimits

FRAME = {'w': 1050, 'h': 793}
LIMITS = HandoffLimits()


# ---------------------------------------------------------------------------------------------------
# display_origin and the input schema (tables)
# ---------------------------------------------------------------------------------------------------

def test_display_origin_ascii_idn_and_garbage():
    plain = display_origin('https://www.example.com')
    assert plain == {'origin': 'https://www.example.com', 'host': 'www.example.com', 'unicode': None, 'unusual': False}
    # Cyrillic "a": normalised to punycode by the guards, shown with its Unicode form and the unusual tag
    homograph = display_origin('https://\u0430ccounts.google.com')
    assert homograph['host'].startswith('xn--') and homograph['unusual'] is True
    assert homograph['unicode'] == '\u0430ccounts.google.com'
    # a punycode label that does not decode: still tagged, no Unicode form
    broken = display_origin('https://xn--a.example.com')
    assert broken is None or (broken['unusual'] is True and broken['unicode'] is None)
    for bad in ('http://www.example.com', 'https://127.0.0.1', 'https://a.com:8443', None, 5, '', 'about:blank'):
        assert display_origin(bad) is None


MOUSE = {'kind': 'mouse', 'type': 'pressed', 'x': 10, 'y': 20, 'button': 'left', 'clicks': 1}


@pytest.mark.parametrize('ev, normalised', [
    (MOUSE, MOUSE),
    ({'kind': 'mouse', 'type': 'released', 'x': 0, 'y': 0, 'button': 'left'},
     {'kind': 'mouse', 'type': 'released', 'x': 0, 'y': 0, 'button': 'left', 'clicks': 1}),
    ({'kind': 'mouse', 'type': 'pressed', 'x': 1049, 'y': 792, 'button': 'left', 'clicks': 3},
     {'kind': 'mouse', 'type': 'pressed', 'x': 1049, 'y': 792, 'button': 'left', 'clicks': 3}),
    ({'kind': 'mouse', 'type': 'moved', 'x': 5, 'y': 5}, {'kind': 'mouse', 'type': 'moved', 'x': 5, 'y': 5, 'button': 'none'}),
    ({'kind': 'mouse', 'type': 'moved', 'x': 5, 'y': 5, 'button': 'left'},
     {'kind': 'mouse', 'type': 'moved', 'x': 5, 'y': 5, 'button': 'left'}),
    ({'kind': 'mouse', 'type': 'wheel', 'x': 5, 'y': 5, 'dx': 0, 'dy': 120},
     {'kind': 'mouse', 'type': 'wheel', 'x': 5, 'y': 5, 'button': 'none', 'dx': 0, 'dy': 120}),
    ({'kind': 'mouse', 'type': 'wheel', 'x': 5, 'y': 5, 'dx': -99999, 'dy': 99999},
     {'kind': 'mouse', 'type': 'wheel', 'x': 5, 'y': 5, 'button': 'none', 'dx': -2000, 'dy': 2000}),
    ({'kind': 'key', 'key': 'Enter', 'type': 'down'}, {'kind': 'key', 'key': 'Enter', 'type': 'down', 'shift': False}),
    ({'kind': 'key', 'key': 'Tab', 'type': 'up', 'shift': True}, {'kind': 'key', 'key': 'Tab', 'type': 'up', 'shift': True}),
    ({'kind': 'char', 'ch': 'a'}, {'kind': 'char', 'ch': 'a'}),
    ({'kind': 'char', 'ch': '\u05e9'}, {'kind': 'char', 'ch': '\u05e9'}),
    ({'kind': 'char', 'ch': '\U0001F600'}, {'kind': 'char', 'ch': '\U0001F600'}),
    ({'kind': 'char', 'ch': ' '}, {'kind': 'char', 'ch': ' '}),
    ({'kind': 'text', 'text': 'x' * 64}, {'kind': 'text', 'text': 'x' * 64}),
    ({'kind': 'text', 'text': 'p' * 1024, 'paste': True}, {'kind': 'text', 'text': 'p' * 1024}),
])
def test_valid_events_are_normalised(ev, normalised):
    assert validate_input_event(ev, FRAME) == (normalised, None)


@pytest.mark.parametrize('ev, reason', [
    # coordinates
    ({**MOUSE, 'x': 1050}, 'out_of_bounds'), ({**MOUSE, 'y': 793}, 'out_of_bounds'),
    ({**MOUSE, 'x': -1}, 'out_of_bounds'), ({**MOUSE, 'y': -1}, 'out_of_bounds'),
    ({**MOUSE, 'x': 1.5}, 'bad_coords'), ({**MOUSE, 'x': '10'}, 'bad_coords'), ({**MOUSE, 'x': True}, 'bad_coords'),
    ({**MOUSE, 'x': None}, 'bad_coords'),
    # buttons
    ({**MOUSE, 'button': 'right'}, 'bad_button'), ({**MOUSE, 'button': 'middle'}, 'bad_button'),
    ({**MOUSE, 'button': 'none'}, 'bad_button'), ({**MOUSE, 'button': 0}, 'bad_button'),
    ({**MOUSE, 'clicks': 0}, 'bad_clicks'), ({**MOUSE, 'clicks': 4}, 'bad_clicks'), ({**MOUSE, 'clicks': True}, 'bad_clicks'),
    ({'kind': 'mouse', 'type': 'wheel', 'x': 1, 'y': 1, 'dx': 1.5, 'dy': 0}, 'bad_coords'),
    # a modifier combination, an extra field, a wrong-type field
    ({**MOUSE, 'ctrl': True}, 'bad_shape'), ({**MOUSE, 'meta': True}, 'bad_shape'), ({**MOUSE, 'alt': False}, 'bad_shape'),
    ({'kind': 'mouse', 'type': 'moved', 'x': 1, 'y': 1, 'clicks': 2}, 'bad_shape'),
    ({'kind': 'mouse', 'type': 'pressed', 'x': 1, 'y': 1, 'dx': 5}, 'bad_shape'),
    ({'kind': 'mouse', 'type': 'pressed', 'x': 1}, 'bad_shape'),
    ({'kind': 'mouse', 'type': 'contextmenu', 'x': 1, 'y': 1}, 'bad_kind'),
    ({'kind': 'key', 'key': 'Enter', 'type': 'down', 'ctrl': True}, 'bad_shape'),
    ({'kind': 'key', 'key': 'Enter', 'type': 'down', 'alt': True}, 'bad_shape'),
    ({'kind': 'key', 'key': 'Enter', 'type': 'down', 'meta': True}, 'bad_shape'),
    ({'kind': 'key', 'key': 'Enter', 'type': 'down', 'shift': 'yes'}, 'bad_shape'),
    # keys outside the allowlist
    ({'kind': 'key', 'key': 'F12', 'type': 'down'}, 'bad_key'), ({'kind': 'key', 'key': 'a', 'type': 'down'}, 'bad_key'),
    ({'kind': 'key', 'key': 'Control', 'type': 'down'}, 'bad_key'), ({'kind': 'key', 'key': 'Meta', 'type': 'down'}, 'bad_key'),
    ({'kind': 'key', 'key': 'Enter', 'type': 'press'}, 'bad_key'), ({'kind': 'key', 'key': 5, 'type': 'down'}, 'bad_key'),
    # chars: one code point, no Cc/Cf/Cs
    ({'kind': 'char', 'ch': ''}, 'bad_char'), ({'kind': 'char', 'ch': 'ab'}, 'bad_char'), ({'kind': 'char', 'ch': '\n'}, 'bad_char'),
    ({'kind': 'char', 'ch': '\x00'}, 'bad_char'), ({'kind': 'char', 'ch': '\u200d'}, 'bad_char'),
    ({'kind': 'char', 'ch': '\u202e'}, 'bad_char'), ({'kind': 'char', 'ch': '\ud800'}, 'bad_char'),
    ({'kind': 'char', 'ch': 'a', 'shift': True}, 'bad_shape'), ({'kind': 'char', 'ch': 7}, 'bad_char'),
    ({'kind': 'char'}, 'bad_shape'),
    # text: Cc/Cf, length (non-paste 64, paste 1,024, counted in UTF-16 units like the container)
    ({'kind': 'text', 'text': 'a\nb'}, 'bad_text'), ({'kind': 'text', 'text': 'a\u200db'}, 'bad_text'),
    ({'kind': 'text', 'text': 'a\u202eb', 'paste': True}, 'bad_text'), ({'kind': 'text', 'text': ''}, 'bad_text'),
    ({'kind': 'text', 'text': 'x' * 65}, 'bad_text'), ({'kind': 'text', 'text': 'x' * 1025, 'paste': True}, 'bad_text'),
    ({'kind': 'text', 'text': '\U0001F600' * 513, 'paste': True}, 'bad_text'),
    ({'kind': 'text', 'text': 'x', 'paste': 'yes'}, 'bad_shape'), ({'kind': 'text', 'text': 5}, 'bad_shape'),
    # shape
    ({'kind': 'script', 'code': 'alert(1)'}, 'bad_kind'), ({}, 'bad_kind'), ({'kind': None}, 'bad_kind'),
    ('mouse', 'bad_shape'), (None, 'bad_shape'), ([], 'bad_shape'), (5, 'bad_shape'),
])
def test_invalid_events_are_refused_with_a_fixed_reason(ev, reason):
    assert validate_input_event(ev, FRAME) == (None, reason)


def test_mouse_needs_a_frame_to_check_bounds_against():
    assert validate_input_event(MOUSE, None) == (None, 'no_frame')


def test_validation_never_echoes_a_value():
    secret = 'S3cr3t-Value\n'
    event, reason = validate_input_event({'kind': 'text', 'text': secret}, FRAME)
    assert event is None and secret not in reason and reason in handoff.DROP_REASONS


# ---------------------------------------------------------------------------------------------------
# Rig
# ---------------------------------------------------------------------------------------------------

class Rig:
    def __init__(self, reason='captcha', limits=LIMITS, policy_kw=None, approval=None, captcha_post=(), max_total_s=None):
        self.engine = FakeEngine()
        self.clock = FakeClock()
        self.servers = []
        self.cookie = None            # the browser's binding cookie, kept across page loads like a real browser would

        def factory(manager):
            server = FakeServer(manager)
            self.servers.append(server)
            return server

        self.policy = ViewerPolicy(**{'tick_s': 0, **(policy_kw or {})})
        self.mgr = HandoffManager(self.engine, reason=reason, decision_origin=ORIGIN, limits=limits, policy=self.policy,
                                  approval=approval, captcha_post=captcha_post, max_total_s=max_total_s, clock=self.clock,
                                  server_factory=factory)

    async def start(self):
        return await self.mgr.start()

    async def attach(self, *, active=True, frame_first=True):
        sink = FakeSink()
        nonce = self.load_page()
        self.cookie = self.mgr.claim_viewer(sink, self.cookie)      # the 101 response hands the browser a fresh cookie
        assert self.cookie
        await self.mgr.on_viewer_message(sink, json.dumps({'t': 'hello', 'nonce': nonce}))
        if frame_first:
            self.engine.push(frame(1))
            await settle(10)
        if active:
            self.clock.advance(ARMING)
            await self.mgr.tick()
        return sink

    async def claim(self, cookie=...):
        """Load the page and open the socket (no hello yet): `(sink, nonce)`."""
        nonce = self.load_page() if cookie is ... else None
        sink = FakeSink()
        fresh = self.mgr.claim_viewer(sink, self.cookie if cookie is ... else cookie)
        assert fresh
        if cookie is ...:
            self.cookie = fresh
        return sink, nonce

    def load_page(self):
        """A GET of the viewer page by THIS browser: returns the page's hello nonce and keeps its cookie."""
        offer = self.mgr.open_page(self.cookie)
        assert offer is not None
        nonce, self.cookie = offer
        return nonce

    async def say(self, sink, message):
        await self.mgr.on_viewer_message(sink, json.dumps(message))

    async def click(self, sink, seq, x=10, y=20):
        await self.say(sink, {'t': 'in', 'hid': self.mgr.hid, 'seq': seq,
                              'ev': {'kind': 'mouse', 'type': 'pressed', 'x': x, 'y': y, 'button': 'left', 'clicks': 1}})

    async def control(self, sink, kind, **extra):
        await self.say(sink, {'t': kind, **extra})

    async def close(self):
        if not self.mgr.finished:
            await self.mgr.end('agent_closed')


@pytest.fixture
async def rig():
    made = []

    def build(**kw):
        r = Rig(**kw)
        made.append(r)
        return r

    yield build
    for r in made:
        await r.close()


# ---------------------------------------------------------------------------------------------------
# Start, hello, arming
# ---------------------------------------------------------------------------------------------------

async def test_start_brings_up_listener_and_container_and_returns_a_capability(rig):
    r = rig(captcha_post=[{'host': '@site', 'path_prefix': '/cdn-cgi/'}])
    info = await r.start()
    assert re.fullmatch(r'h_[A-Za-z0-9_-]{22}', info.handoff_id) and info.handoff_id == r.mgr.hid
    assert re.fullmatch(r'http://127\.0\.0\.1:1/h/[A-Za-z0-9_-]{43}', info.url)      # 256-bit token
    assert info.expires_s == 300 and r.mgr.state == 'requested' and r.mgr.remaining_s() == 300
    (hid, reason, params), = r.engine.started
    assert (hid, reason) == (r.mgr.hid, 'captcha')
    assert params == {'max_fps': 10, 'quality': 55, 'max_frame_bytes': 600_000, 'gesture_window_ms': 5_000,
                      'captcha_post': [{'host': '@site', 'path_prefix': '/cdn-cgi/'}]}
    assert r.engine.credits == [], 'no credit until a viewer says hello: frames would stream to nobody'
    assert r.mgr.status() == {'state': 'active', 'remaining_s': 300}      # all the model ever sees


async def test_the_start_info_does_not_print_the_capability_url(rig):
    r = rig()
    info = await r.start()
    token = info.url.rsplit('/', 1)[1]
    assert token not in repr(info) and token not in str(info) and info.handoff_id in repr(info)


async def test_ending_a_handoff_that_never_started_does_not_hang(rig):
    r = rig()
    result = await asyncio.wait_for(r.mgr.end('session_ended'), 2)
    assert result.outcome == 'session_ended' and result.duration_s == 0 and r.engine.ended == []


async def test_two_handoffs_get_different_ids_and_tokens(rig):
    a, b = rig(), rig()
    ia, ib = await a.start(), await b.start()
    assert ia.handoff_id != ib.handoff_id and ia.url.split('/h/')[1] != ib.url.split('/h/')[1]


async def test_start_failure_leaves_nothing_running(rig):
    r = rig()
    r.engine.fail.add('start')
    with pytest.raises(HandoffError, match='engine_start_failed'):
        await r.start()
    assert r.servers[0].stopped is True


@pytest.mark.parametrize('kw', [{'reason': 'nope'}, {'approval': ApprovalGate('okta', 'x.example')}])
def test_constructor_refuses_bad_inputs(kw):
    with pytest.raises(HandoffError):
        HandoffManager(FakeEngine(), **{'reason': 'login', 'decision_origin': ORIGIN, **kw})


def test_constructor_refuses_a_decision_origin_that_is_not_an_https_origin():
    with pytest.raises(HandoffError, match='bad_origin'):
        HandoffManager(FakeEngine(), reason='login', decision_origin='http://www.example.com')


async def test_hello_binds_the_viewer_then_the_arming_delay_then_active(rig):
    r = rig()
    await r.start()
    sink = await r.attach(active=False)
    assert r.mgr.state == 'armed' and sink.last('ready')['input_enabled'] is False
    assert sink.last('ready')['arming_ms'] == 1500 and sink.last('ready')['hid'] == r.mgr.hid
    r.clock.advance(ARMING - 0.01)
    assert r.mgr.state == 'armed'
    r.clock.advance(0.01)
    assert r.mgr.state == 'active'
    await r.mgr.tick()
    assert sink.last('state')['input_enabled'] is True        # the viewer is told, once
    await r.mgr.tick()
    assert sink.kinds().count('state') == 1
    assert r.engine.refreshes == 1                           # a static page makes no frame: the viewer asks for one


async def test_hello_with_wrong_expired_or_replayed_nonce_is_refused(rig):
    r = rig()
    await r.start()
    # wrong
    sink, _ = await r.claim()
    await r.say(sink, {'t': 'hello', 'nonce': 'nope'})
    assert sink.closed == [4401] and not r.mgr.viewer_busy() and r.mgr.state == 'requested'
    # expired: a nonce older than offer_ttl_s is dead
    sink, old = await r.claim()
    r.clock.advance(r.policy.offer_ttl_s + 1)
    await r.say(sink, {'t': 'hello', 'nonce': old})
    assert sink.closed == [4401] and not r.mgr.viewer_busy()
    # a bare GET by someone else does NOT invalidate a nonce that is already loaded (S-H1 / L7)
    sink, mine = await r.claim()
    stranger = handoff.HandoffManager.open_page(r.mgr, None)
    assert stranger is not None and stranger[1] != r.cookie
    await r.say(sink, {'t': 'hello', 'nonce': mine})
    assert sink.kinds() == ['ready'] and r.mgr.viewer_busy()
    # replayed: the nonce is single use, a second socket of the same browser cannot reuse it
    await r.mgr.release_viewer(sink)
    squat = FakeSink()
    assert r.mgr.claim_viewer(squat, r.cookie) is None, 'a socket needs a live page nonce: no page load, no slot (R3)'
    r.load_page()                                           # a fresh page, but the OLD nonce is replayed on its socket
    replay = FakeSink()
    assert r.mgr.claim_viewer(replay, r.cookie)
    await r.say(replay, {'t': 'hello', 'nonce': mine})
    assert replay.closed == [4401] and r.mgr.state == 'requested'


@pytest.mark.parametrize('payload', [{'t': 'hello'}, {'t': 'hello', 'nonce': 5}, {'t': 'hello', 'nonce': 'x', 'extra': 1}])
async def test_malformed_hello_is_refused(rig, payload):
    r = rig()
    await r.start()
    sink, _ = await r.claim()
    await r.say(sink, payload)
    assert sink.closed == [4401]


async def test_any_other_message_before_hello_closes_the_socket(rig):
    r = rig()
    await r.start()
    sink, _ = await r.claim()
    await r.say(sink, {'t': 'done'})
    assert sink.closed == [1008] and not r.mgr.viewer_busy() and not r.mgr.finished


async def test_hello_timeout_frees_the_slot(rig):
    r = rig()
    await r.start()
    sink, _ = await r.claim()
    r.clock.advance(4.9)
    await r.mgr.tick()
    assert r.mgr.viewer_busy() and sink.closed == []
    r.clock.advance(0.2)
    await r.mgr.tick()
    assert not r.mgr.viewer_busy() and sink.closed == [4408]


async def test_single_viewer_slot(rig):
    r = rig()
    await r.start()
    first, _ = await r.claim()
    assert not r.mgr.claim_viewer(FakeSink(), r.cookie) and r.mgr.viewer_busy()
    await r.mgr.release_viewer(first)
    assert r.mgr.claim_viewer(FakeSink(), r.cookie)


# ---------------------------------------------------------------------------------------------------
# S-H1: the handoff belongs to the first browser that said hello
# ---------------------------------------------------------------------------------------------------

async def test_a_second_party_can_never_attach_after_the_first_viewer_said_hello(rig):
    r = rig()
    await r.start()
    first = await r.attach(active=True)
    assert r.mgr.state == 'active'
    cookie = r.cookie
    await r.mgr.release_viewer(first)                       # the bound viewer leaves (reload, tab closed)
    # another process or browser: no cookie, or a cookie it made up, or one minted for a nonce before the binding
    for bad in (None, '', 'x' * 32, cookie[::-1]):
        assert r.mgr.open_page(bad) is None, bad
        assert not r.mgr.claim_viewer(FakeSink(), bad), bad
    assert r.mgr.state == 'requested' and not r.mgr.finished
    # the same browser gets back in
    again = await r.attach(active=False)
    assert r.mgr.state in {'armed', 'active'} and again.kinds()[0] == 'ready'


async def test_the_gate_approval_is_never_carried_to_a_different_viewer(rig):
    r = rig(reason='sso', approval=ApprovalGate('google', 'accounts.google.com'))
    await r.start()
    first = await r.attach(active=True, frame_first=False)
    await r.control(first, 'sso', allow=True)
    assert r.engine.allowed and r.mgr.idp_used
    await r.mgr.release_viewer(first)
    assert r.mgr.open_page(None) is None                    # an agent that read the URL gets the 409
    assert not r.mgr.claim_viewer(FakeSink(), None)
    other = FakeSink()
    assert not r.mgr.claim_viewer(other, 'someone-elses-cookie')
    assert r.mgr.viewer_busy() is False and r.mgr.state == 'requested'


async def test_every_attempt_to_open_the_link_is_counted_and_the_bound_viewer_is_told(rig):
    r = rig()
    await r.start()
    sink = await r.attach(active=True)
    assert r.mgr.stats['opens'] == 1
    assert r.mgr.open_page(None) is None and r.mgr.open_page('forged') is None
    await settle(10)
    assert r.mgr.stats['opens'] == 3
    assert sink.last('state')['opens'] == 3, 'the trusted bar shows it'
    assert r.mgr.boot_info()['opens'] == 3
    r.load_page()                                           # the user reloads: counted too, honestly
    assert r.mgr.stats['opens'] == 4


async def test_the_first_hello_binds_even_when_a_stranger_loaded_the_page_first(rig):
    r = rig()
    await r.start()
    user = handoff.HandoffManager.open_page(r.mgr, None)          # the user's tab
    agent = handoff.HandoffManager.open_page(r.mgr, None)         # a shell-capable agent, before the user's socket opens
    sink = FakeSink()
    assert r.mgr.claim_viewer(sink, agent[1])
    await r.say(sink, {'t': 'hello', 'nonce': agent[0]})
    assert sink.kinds() == ['ready']                        # the agent is bound: it was FIRST (the documented R-H3)
    late = FakeSink()
    assert not r.mgr.claim_viewer(late, user[1]), 'and the user is the one who gets the 409: loud, not silent'
    assert r.mgr.open_page(user[1]) is None


async def test_page_nonces_are_bounded_per_browser_so_a_get_flood_only_evicts_its_own_pages(rig):
    """R3: forty GETs from the agent's browser must not evict the user's already-loaded page."""
    r = rig(policy_kw={'max_nonces': 4, 'max_cookies': 16})
    await r.start()
    user_nonce, user_cookie = r.mgr.open_page(None)
    agent_cookie = None
    for _ in range(40):
        agent_cookie = r.mgr.open_page(agent_cookie)[1] if agent_cookie else r.mgr.open_page(None)[1]
    assert len(r.mgr._offers[agent_cookie]) == 4, 'its own older pages were dropped'
    sink = FakeSink()
    fresh = r.mgr.claim_viewer(sink, user_cookie)
    assert fresh
    await r.say(sink, {'t': 'hello', 'nonce': user_nonce})
    assert sink.kinds() == ['ready'], 'the user\'s page still works after the flood'


async def test_only_a_limited_number_of_browsers_may_wait_for_the_first_hello(rig):
    r = rig(policy_kw={'max_cookies': 3})
    await r.start()
    offers = [r.mgr.open_page(None) for _ in range(5)]
    assert [o is not None for o in offers] == [True, True, True, False, False]
    assert r.mgr.open_page(offers[0][1]) is not None, 'a browser that already waits can reload'


async def test_a_socket_that_never_says_hello_needs_a_new_page_load_to_try_again(rig):
    """R3: the same browser could re-squat the slot every 5 s for the whole offer lifetime."""
    r = rig()
    await r.start()
    sink, _ = await r.claim()
    cookie = r.cookie
    r.clock.advance(6)
    await r.mgr.tick()
    assert sink.closed == [4408] and not r.mgr.viewer_busy()
    assert r.mgr.claim_viewer(FakeSink(), cookie) is None, 'no live nonce left'
    assert r.mgr.stats['opens'] == 1
    _, again = r.mgr.open_page(None)                        # a new page load (counted) is what it takes
    assert r.mgr.stats['opens'] == 2 and r.mgr.claim_viewer(FakeSink(), again)


async def test_the_cookie_is_rotated_when_the_socket_is_claimed_before_the_bind(rig):
    """R2: a cookie another local origin planted in the user's jar before the bind must not be the one that gets bound."""
    r = rig()
    await r.start()
    planted_nonce, planted = r.mgr.open_page(None)          # the agent's page load: it knows this cookie value
    sink = FakeSink()
    fresh = r.mgr.claim_viewer(sink, planted)               # the user's browser presents the planted cookie ...
    assert fresh and fresh != planted                       # ... and is handed a new one with the 101 response
    await r.say(sink, {'t': 'hello', 'nonce': planted_nonce})
    assert r.mgr._bind_cookie == fresh and sink.kinds() == ['ready']
    await r.mgr.release_viewer(sink)
    assert r.mgr.open_page(planted) is None, 'the planted cookie opens nothing any more'
    assert r.mgr.claim_viewer(FakeSink(), planted) is None
    assert r.mgr.open_page(fresh) is not None


async def test_the_ended_log_line_has_the_counts_and_never_the_token(rig, caplog):
    caplog.set_level(logging.INFO, logger='belljar_web.handoff')
    r = rig()
    info = await r.start()
    await r.attach(active=True)
    r.mgr.open_page(None)
    await r.mgr.end('agent_closed')
    line = next(rec.getMessage() for rec in caplog.records if ' ended ' in rec.getMessage())
    assert 'opens=2' in line and 'viewers=1' in line and info.url.rsplit('/', 1)[1] not in line


async def test_a_reloaded_viewer_may_send_from_seq_1_again(rig):
    r = rig()
    await r.start()
    sink = await r.attach(active=True)
    for seq in range(1, 51):
        await r.click(sink, seq)
    assert len(r.engine.inputs) == 50
    await r.mgr.release_viewer(sink)
    sink = await r.attach(active=True)                      # the page script starts again at seq 1
    for seq in range(1, 11):
        await r.click(sink, seq)
    assert len(r.engine.inputs) == 60, 'B3: the new viewer is not treated as a replay'


async def test_no_credit_is_given_and_none_given_back_while_no_viewer_is_bound(rig):
    r = rig()
    await r.start()
    assert r.engine.credits == []
    r.engine.push(frame(1))
    await settle(10)
    assert r.engine.credits == [] and r.mgr.stats['frames_dropped']['no_viewer'] == 1
    sink = await r.attach(active=False, frame_first=False)
    assert r.engine.credits and sum(n for _, n in r.engine.credits) == 2, 'the first hello grants the balance'
    assert sink.kinds()[0] == 'ready'


async def test_extend_never_outruns_the_hard_ceiling_the_caller_passed(rig):
    r = rig(max_total_s=300)
    await r.start()
    sink = await r.attach(active=True)
    assert r.mgr.remaining_s() == 299 and r.mgr._can_extend() is False
    await r.control(sink, 'extend')
    assert r.mgr.remaining_s() == 299 and sink.last('state')['can_extend'] is False
    r2 = rig(max_total_s=400)
    await r2.start()
    s2 = await r2.attach(active=True)
    await r2.control(s2, 'extend')
    await r2.control(s2, 'extend')
    assert r2.mgr.remaining_s() == 399, 'clamped to the ceiling (400 s from the start), not to ttl + 2 x 120'


async def test_cancelling_the_start_stops_the_listener_and_leaves_nothing_running(rig):
    r = rig()
    gate = asyncio.Event()
    original = r.engine.start

    async def slow(hid, reason, params):
        await gate.wait()
        return await original(hid, reason, params)

    r.engine.start = slow
    task = asyncio.ensure_future(r.mgr.start())
    await settle(10)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert r.servers and r.servers[0].stopped is True, 'B1: the port is not left bound'
    assert not r.mgr._tasks


# ---------------------------------------------------------------------------------------------------
# Input forwarding
# ---------------------------------------------------------------------------------------------------

async def test_input_is_refused_until_the_state_is_active(rig):
    r = rig()
    await r.start()
    sink = await r.attach(active=False)
    await r.click(sink, 1)                                  # inside the arming delay
    assert r.engine.inputs == [] and r.mgr.stats['inputs_dropped']['not_active'] == 1
    r.clock.advance(ARMING)
    await r.click(sink, 2)
    assert len(r.engine.inputs) == 1


async def test_input_is_forwarded_with_host_sequence_numbers_and_the_normalised_event(rig):
    r = rig()
    await r.start()
    sink = await r.attach()
    await r.click(sink, 5, x=11, y=22)
    await r.say(sink, {'t': 'in', 'hid': r.mgr.hid, 'seq': 9, 'ev': {'kind': 'char', 'ch': 'q'}})
    assert r.engine.inputs == [
        (r.mgr.hid, 1, {'kind': 'mouse', 'type': 'pressed', 'x': 11, 'y': 22, 'button': 'left', 'clicks': 1}),
        (r.mgr.hid, 2, {'kind': 'char', 'ch': 'q'})]
    assert r.mgr.stats['inputs'] == {'mouse': 1, 'key': 0, 'char': 1, 'text': 0}


async def test_wrong_hid_and_non_increasing_seq_are_dropped(rig):
    r = rig()
    await r.start()
    sink = await r.attach()
    await r.say(sink, {'t': 'in', 'hid': 'h_' + 'A' * 22, 'seq': 1, 'ev': {'kind': 'char', 'ch': 'a'}})
    await r.click(sink, 3)
    assert len(r.engine.inputs) == 1
    await r.click(sink, 3)               # equal
    await r.click(sink, 2)               # lower
    await r.click(sink, 0)
    await r.say(sink, {'t': 'in', 'hid': r.mgr.hid, 'seq': True, 'ev': {'kind': 'char', 'ch': 'a'}})
    await r.say(sink, {'t': 'in', 'hid': r.mgr.hid, 'seq': '9', 'ev': {'kind': 'char', 'ch': 'a'}})
    assert len(r.engine.inputs) == 1
    await r.click(sink, 4)
    assert len(r.engine.inputs) == 2
    drops = r.mgr.stats['inputs_dropped']
    assert drops['bad_hid'] == 1 and drops['bad_seq'] == 5


@pytest.mark.parametrize('message', [
    {'t': 'in', 'hid': 'X', 'seq': 1}, {'t': 'in', 'seq': 1, 'ev': {}}, {'t': 'in', 'hid': 'X', 'seq': 1, 'ev': {}, 'x': 1},
])
async def test_malformed_input_messages_are_dropped(rig, message):
    r = rig()
    await r.start()
    sink = await r.attach()
    await r.say(sink, message)
    assert r.engine.inputs == []


async def test_table_rejections_never_become_hv_input(rig):
    r = rig()
    await r.start()
    sink = await r.attach()
    bad = [{'kind': 'mouse', 'type': 'pressed', 'x': 5000, 'y': 1, 'button': 'left'},
           {'kind': 'mouse', 'type': 'pressed', 'x': 1, 'y': 1, 'button': 'right'},
           {'kind': 'mouse', 'type': 'pressed', 'x': 1, 'y': 1, 'button': 'middle'},
           {'kind': 'key', 'key': 'Enter', 'type': 'down', 'ctrl': True},
           {'kind': 'key', 'key': 'F5', 'type': 'down'},
           {'kind': 'text', 'text': 'a\u200db'}, {'kind': 'text', 'text': 'x' * 65},
           {'kind': 'text', 'text': 'x' * 1025, 'paste': True}, {'kind': 'char', 'ch': '\n'}]
    for seq, ev in enumerate(bad, start=1):
        await r.say(sink, {'t': 'in', 'hid': r.mgr.hid, 'seq': seq, 'ev': ev})
    assert r.engine.inputs == []


async def test_mouse_is_checked_against_the_last_frame_shown_and_the_frame_can_change(rig):
    r = rig()
    await r.start()
    sink = await r.attach(frame_first=False)
    await r.click(sink, 1)
    assert r.engine.inputs == [] and r.mgr.stats['inputs_dropped']['no_frame'] == 1     # nothing shown yet
    r.engine.push(frame(1, w=480, h=559, target='popup'))
    await settle(10)
    await r.click(sink, 2, x=500, y=10)
    assert r.engine.inputs == []                                                     # outside the popup
    await r.click(sink, 3, x=479, y=558)
    assert len(r.engine.inputs) == 1


async def test_a_paste_is_one_text_event_and_a_typed_text_is_capped(rig):
    r = rig()
    await r.start()
    sink = await r.attach()
    await r.say(sink, {'t': 'in', 'hid': r.mgr.hid, 'seq': 1, 'ev': {'kind': 'text', 'text': 'p' * 1000, 'paste': True}})
    await r.say(sink, {'t': 'in', 'hid': r.mgr.hid, 'seq': 2, 'ev': {'kind': 'text', 'text': 'p' * 1000}})
    assert [i[2]['kind'] for i in r.engine.inputs] == ['text'] and len(r.engine.inputs[0][2]['text']) == 1000
    assert 'paste' not in r.engine.inputs[0][2]


async def test_an_oversized_serialised_event_is_dropped(rig):
    r = rig(policy_kw={'event_max_bytes': 100})
    await r.start()
    sink = await r.attach()
    await r.say(sink, {'t': 'in', 'hid': r.mgr.hid, 'seq': 1, 'ev': {'kind': 'text', 'text': '\u05e9' * 60, 'paste': True}})
    assert r.engine.inputs == [] and r.mgr.stats['inputs_dropped']['too_large'] == 1


async def test_the_whole_hv_input_line_stays_under_2kb_as_the_transport_measures_it(rig):
    r = rig()
    await r.start()
    sink = await r.attach()
    hebrew = '\u05e9' * 400                                   # 6 bytes each on the wire: 2.4 KB, over the cap
    await r.say(sink, {'t': 'in', 'hid': r.mgr.hid, 'seq': 1, 'ev': {'kind': 'text', 'text': hebrew, 'paste': True}})
    assert r.engine.inputs == [] and r.mgr.stats['inputs_dropped']['too_large'] == 1 and not r.mgr.finished
    await r.say(sink, {'t': 'in', 'hid': r.mgr.hid, 'seq': 2, 'ev': {'kind': 'text', 'text': '\u05e9' * 300, 'paste': True}})
    await r.say(sink, {'t': 'in', 'hid': r.mgr.hid, 'seq': 3, 'ev': {'kind': 'text', 'text': 'p' * 1024, 'paste': True}})
    assert [len(i[2]['text']) for i in r.engine.inputs] == [300, 1024]
    for _, seq, ev in r.engine.inputs:
        line = json.dumps({'op': 'hv_input', 'hid': r.mgr.hid, 'seq': seq, 'ev': ev}, separators=(',', ':')) + '\n'
        assert len(line) <= 2048


async def test_input_after_the_state_leaves_active_is_not_forwarded(rig):
    r = rig()
    await r.start()
    sink = await r.attach()
    await r.click(sink, 1)
    r.mgr._request_finish('done')                    # state flips synchronously, before any await
    assert r.mgr.state == 'done'
    await r.click(sink, 2)
    assert len(r.engine.inputs) == 1
    await r.mgr.wait(1)


async def test_input_after_the_viewer_detaches_is_not_forwarded(rig):
    r = rig()
    await r.start()
    sink = await r.attach()
    await r.mgr.release_viewer(sink)
    await r.click(sink, 1)
    assert r.engine.inputs == [] and r.mgr.state == 'requested'


# ---------------------------------------------------------------------------------------------------
# Rate limits
# ---------------------------------------------------------------------------------------------------

async def test_event_burst_then_drops(rig):
    r = rig()
    await r.start()
    sink = await r.attach()
    for seq in range(1, 131):
        await r.click(sink, seq)
    assert len(r.engine.inputs) == 120 and r.mgr.stats['inputs_dropped']['rate'] == 10
    r.clock.advance(1)                                     # 60 tokens back
    for seq in range(131, 211):
        await r.click(sink, seq)
    assert len(r.engine.inputs) == 180


async def test_pointer_moves_are_coalesced_to_30_per_second(rig):
    r = rig()
    await r.start()
    sink = await r.attach()
    moved = {'kind': 'mouse', 'type': 'moved', 'x': 3, 'y': 3, 'button': 'none'}
    sent = 0
    for seq in range(1, 61):                               # 60 moves in one second, every 1/60 s
        await r.say(sink, {'t': 'in', 'hid': r.mgr.hid, 'seq': seq, 'ev': moved})
        r.clock.advance(1 / 60)
        sent += 1
    assert 15 <= len(r.engine.inputs) <= 30                # never more than 30 per second
    assert r.mgr.stats['inputs_dropped']['coalesced'] == sent - len(r.engine.inputs)
    assert not r.mgr.finished                              # coalescing is not a violation


async def test_five_seconds_over_the_rate_closes_the_viewer(rig):
    r = rig(policy_kw={'events_per_s': 1, 'event_burst': 1})
    await r.start()
    sink = await r.attach()
    seq = 0
    for _ in range(12):                                    # two events per half second: one is always over
        for _ in range(2):
            seq += 1
            await r.click(sink, seq)
        r.clock.advance(0.5)
        if r.mgr.finished:
            break
    result = await r.mgr.wait(1)
    assert result.outcome == 'viewer_lost' and result.state == 'cancelled'
    assert 4.0 <= result.duration_s - ARMING <= 7


async def test_a_short_burst_over_the_rate_does_not_close_the_viewer(rig):
    r = rig(policy_kw={'events_per_s': 1, 'event_burst': 1})
    await r.start()
    sink = await r.attach()
    for seq in range(1, 7):
        await r.click(sink, seq)                           # five drops inside one instant
    r.clock.advance(3)
    await r.click(sink, 7)
    r.clock.advance(3)
    await r.click(sink, 8)
    await r.click(sink, 9)
    assert not r.mgr.finished


async def test_total_event_and_text_limits(rig):
    r = rig(policy_kw={'max_events': 5, 'max_text_chars': 8, 'events_per_s': 1000, 'event_burst': 1000})
    await r.start()
    sink = await r.attach()
    for seq in range(1, 8):
        await r.click(sink, seq)
    assert len(r.engine.inputs) == 5 and r.mgr.stats['inputs_dropped']['limit'] == 2
    r2 = rig(policy_kw={'max_text_chars': 8, 'events_per_s': 1000, 'event_burst': 1000})
    await r2.start()
    sink2 = await r2.attach()
    for seq in range(1, 12):
        await r2.say(sink2, {'t': 'in', 'hid': r2.mgr.hid, 'seq': seq, 'ev': {'kind': 'char', 'ch': 'a'}})
    assert len(r2.engine.inputs) == 8 and r2.mgr.stats['inputs_dropped']['limit'] == 3
    await r2.say(sink2, {'t': 'in', 'hid': r2.mgr.hid, 'seq': 20, 'ev': {'kind': 'text', 'text': 'zz', 'paste': True}})
    assert len(r2.engine.inputs) == 8


async def test_too_many_malformed_messages_drop_the_viewer(rig):
    r = rig(policy_kw={'invalid_message_limit': 3})
    await r.start()
    sink = await r.attach()
    for _ in range(4):
        await r.mgr.on_viewer_message(sink, 'not json')
    result = await r.mgr.wait(1)
    assert result.outcome == 'viewer_lost'


@pytest.mark.parametrize('raw', ['not json', '[]', '{"t": 5}', '{"x": 1}', 'a' * 20_000, b'\x00\x01'])
async def test_malformed_messages_are_dropped_not_raised(rig, raw):
    r = rig()
    await r.start()
    sink = await r.attach()
    await r.mgr.on_viewer_message(sink, raw)
    assert r.engine.inputs == [] and not r.mgr.finished


async def test_a_message_from_a_sink_that_is_not_the_bound_viewer_is_ignored(rig):
    r = rig()
    await r.start()
    await r.attach()
    stranger = FakeSink()
    await r.click(stranger, 1)
    await r.mgr.on_viewer_message(stranger, json.dumps({'t': 'done', 'trusted': True}))
    assert r.engine.inputs == [] and not r.mgr.finished


# ---------------------------------------------------------------------------------------------------
# Controls: Done / Cancel / +2 min / Allow
# ---------------------------------------------------------------------------------------------------

async def test_done_works_only_after_the_arming_delay_and_a_client_supplied_trusted_flag_is_malformed(rig):
    r = rig()
    await r.start()
    sink = await r.attach(active=False)
    await r.control(sink, 'done')                                      # inside the delay
    assert not r.mgr.finished
    r.clock.advance(ARMING)
    # The server cannot verify an `isTrusted` claim, so none is accepted: the flag (any value) is an unknown field.
    for bad in ({'t': 'done', 'trusted': False}, {'t': 'done', 'trusted': 1}, {'t': 'done', 'trusted': True},
                {'t': 'done', 'extra': 1}):
        await r.say(sink, bad)
    assert not r.mgr.finished
    await r.control(sink, 'done')
    result = await r.mgr.wait(1)
    assert (result.outcome, result.state) == ('done', 'done')
    assert r.engine.ended == ['done'] and r.servers[0].stopped
    assert sink.last('end') == {'t': 'end', 'outcome': 'done'} and sink.closed[-1] == 1000


async def test_cancel_ends_cancelled(rig):
    r = rig()
    await r.start()
    sink = await r.attach()
    await r.control(sink, 'cancel')
    result = await r.mgr.wait(1)
    assert (result.outcome, result.state) == ('cancelled', 'cancelled') and r.engine.ended == ['cancelled']


async def test_the_arming_delay_restarts_for_a_re_attached_viewer(rig):
    r = rig()
    await r.start()
    first = await r.attach()
    await r.mgr.release_viewer(first)
    r.clock.advance(5)
    second = await r.attach(active=False)
    await r.control(second, 'done')
    assert not r.mgr.finished


async def test_extend_adds_two_minutes_up_to_the_600s_ceiling(rig):
    r = rig()
    await r.start()
    sink = await r.attach()                                    # t = 1.5 s into the handoff
    assert r.mgr.remaining_s() == 299
    await r.control(sink, 'extend')
    assert r.mgr.remaining_s() == 419 and sink.last('state')['remaining_s'] == 419 and sink.last('state')['can_extend'] is True
    await r.control(sink, 'extend')
    assert r.mgr.remaining_s() == 539
    await r.control(sink, 'extend')
    assert r.mgr.remaining_s() == 599 and sink.last('state')['can_extend'] is False      # only 60 s were added
    await r.control(sink, 'extend')
    assert r.mgr.remaining_s() == 599
    r.clock.advance(597)                                       # t = 598.5 s
    await r.mgr.tick()
    assert not r.mgr.finished
    r.clock.advance(2)                                         # t = 600.5 s
    await r.mgr.tick()
    assert (await r.mgr.wait(1)).outcome == 'expired'


async def test_extend_with_a_client_supplied_trusted_flag_or_extra_field_is_refused(rig):
    r = rig()
    await r.start()
    sink = await r.attach()
    await r.say(sink, {'t': 'extend', 'trusted': True})
    await r.say(sink, {'t': 'extend', 'trusted': False})
    await r.say(sink, {'t': 'extend', 'extra': 1})
    assert r.mgr.remaining_s() == 299


async def test_the_session_ttl_can_be_shorter_than_the_default(rig):
    r = rig(limits=replace(LIMITS, ttl_s=60))
    await r.start()
    await r.attach()
    r.clock.advance(57)                                        # 58.5 s in
    await r.mgr.tick()
    assert not r.mgr.finished
    r.clock.advance(2)
    await r.mgr.tick()
    assert (await r.mgr.wait(1)).outcome == 'expired'


# ---------------------------------------------------------------------------------------------------
# Timers (AC 52)
# ---------------------------------------------------------------------------------------------------

async def test_not_opened_after_180s(rig):
    r = rig()
    await r.start()
    r.clock.advance(179)
    await r.mgr.tick()
    assert not r.mgr.finished
    r.clock.advance(2)
    await r.mgr.tick()
    result = await r.mgr.wait(1)
    assert (result.outcome, result.state) == ('not_opened', 'expired') and r.engine.ended == ['not_opened']
    assert r.servers[0].stopped


async def test_a_bound_viewer_cancels_the_not_opened_timer_and_ttl_applies(rig):
    r = rig()
    await r.start()
    r.clock.advance(100)
    sink = await r.attach()
    r.clock.advance(100)
    await r.mgr.tick()                                    # 200 s > open_s: fine, someone opened it
    assert not r.mgr.finished
    r.clock.advance(101)                                  # 301 s since start
    await r.mgr.tick()
    assert (await r.mgr.wait(1)).outcome == 'expired' and sink.last('end')['outcome'] == 'expired'


async def test_viewer_lost_after_30s_and_re_attach_within_30s(rig):
    r = rig()
    await r.start()
    sink = await r.attach()
    await r.mgr.release_viewer(sink)
    assert r.mgr.state == 'requested'
    r.clock.advance(29)
    await r.mgr.tick()
    assert not r.mgr.finished
    sink2 = await r.attach()                              # a fresh GET + hello within the window
    assert r.mgr.state == 'active'
    await r.mgr.release_viewer(sink2)
    r.clock.advance(29)
    await r.mgr.tick()
    assert not r.mgr.finished
    r.clock.advance(2)
    await r.mgr.tick()
    assert (await r.mgr.wait(1)).outcome == 'viewer_lost'


async def test_the_watcher_task_drives_the_deadlines_in_real_time(rig):
    r = rig(limits=replace(LIMITS, open_s=10), policy_kw={'tick_s': 0.01})
    await r.start()
    r.clock.advance(11)
    result = await r.mgr.wait(2)
    assert result is not None and result.outcome == 'not_opened'


# ---------------------------------------------------------------------------------------------------
# End by the host, teardown, wait
# ---------------------------------------------------------------------------------------------------

async def test_wait_times_out_while_running_and_returns_the_result_after(rig):
    r = rig()
    await r.start()
    assert await r.mgr.wait(0.01) is None
    waiter = asyncio.ensure_future(r.mgr.wait(5))
    await settle()
    await r.mgr.end('agent_closed')
    result = await waiter
    assert result.outcome == 'agent_closed' and result.state == 'cancelled' and result.handoff_id == r.mgr.hid
    assert r.mgr.result is result and r.mgr.finished and r.mgr.remaining_s() == 0


async def test_end_is_idempotent_first_outcome_wins_and_the_viewer_is_told(rig):
    r = rig()
    await r.start()
    sink = await r.attach()
    first = await r.mgr.end('agent_closed')
    second = await r.mgr.end('session_ended')
    assert first is second and first.outcome == 'agent_closed'
    assert not r.mgr.viewer_busy() and r.mgr.state == 'cancelled'      # the slot and the binding are gone
    assert r.engine.ended == ['agent_closed'] and sink.last('end')['outcome'] == 'agent_closed'
    with pytest.raises(HandoffError):
        await r.mgr.end('because')


async def test_the_result_carries_counts_and_the_container_summary_but_no_content(rig):
    r = rig()
    await r.start()
    sink = await r.attach()
    r.engine.push(frame(2, size=3_000))
    await settle(10)
    await r.click(sink, 1)
    r.clock.advance(10)
    await r.control(sink, 'done')
    result = await r.mgr.wait(1)
    assert result.duration_s == round(10 + ARMING)
    assert result.summary == {'frames': 3, 'sensitive_typed': False} and result.idp_used is False and result.fault is None
    assert result.stats['frames'] == 2 and result.stats['inputs']['mouse'] == 1
    blob = json.dumps(result.stats)
    assert 'jpeg' not in blob and r.mgr.hid not in blob


async def test_a_token_is_revoked_the_moment_the_handoff_ends(rig):
    r = rig()
    info = await r.start()
    token = info.url.rsplit('/', 1)[1]
    assert r.mgr.check_token(token)
    await r.mgr.end()
    assert not r.mgr.check_token(token) and not r.mgr.claim_viewer(FakeSink())


async def test_check_token_is_exact_and_constant_time(rig, monkeypatch):
    r = rig()
    info = await r.start()
    token = info.url.rsplit('/', 1)[1]
    calls = []
    real = handoff.hmac.compare_digest
    monkeypatch.setattr(handoff.hmac, 'compare_digest', lambda a, b: calls.append(1) or real(a, b))
    for bad in (token[:-1], token + 'x', token.upper(), '', 'x' * 43, token.replace(token[0], '~', 1), '\u00e9' * 43, None, 5):
        assert r.mgr.check_token(bad) is False
    assert r.mgr.check_token(token) is True
    assert len(calls) >= 7                                # the comparison is the one used for every candidate that is ASCII


# ---------------------------------------------------------------------------------------------------
# Strikes
# ---------------------------------------------------------------------------------------------------

async def test_twenty_bad_requests_are_tolerated_the_21st_ends_the_handoff(rig):
    r = rig()
    await r.start()
    for _ in range(20):
        r.mgr.strike()
    await settle()
    assert not r.mgr.finished and r.mgr.stats['strikes'] == 20
    r.mgr.strike()
    result = await r.mgr.wait(1)
    assert result.outcome == 'listener_abuse' and r.servers[0].stopped and r.engine.ended == ['listener_abuse']


async def test_a_failed_hello_counts_as_a_strike(rig):
    r = rig(policy_kw={'bad_request_limit': 1})
    await r.start()
    for _ in range(2):
        sink, _ = await r.claim()
        await r.say(sink, {'t': 'hello', 'nonce': 'bad'})
    assert (await r.mgr.wait(1)).outcome == 'listener_abuse'


# ---------------------------------------------------------------------------------------------------
# Frames
# ---------------------------------------------------------------------------------------------------

async def test_a_frame_goes_to_the_viewer_as_meta_then_bytes_and_the_ack_returns_a_credit(rig):
    r = rig()
    await r.start()
    sink = await r.attach(frame_first=False)
    r.engine.credits.clear()
    data = frame(7, w=800, h=600, target='popup', size=5_000)
    r.engine.push(data)
    await settle(10)
    assert sink.last('meta') == {'t': 'meta', 'n': 7, 'target': 'popup', 'w': 800, 'h': 600, 'scale': 1, 'offset_top': 0}
    assert sink.binary == [data['jpeg']] and sink.binary[0][:2] == b'\xff\xd8'
    assert r.engine.credits == []                          # not yet: the viewer has not drawn it
    await r.say(sink, {'t': 'ack', 'n': 7})
    assert r.engine.credits == [(r.mgr.hid, 1)]
    assert r.mgr.stats['frames'] == 1 and r.mgr.stats['frame_bytes'] == 5_000


async def test_frames_may_arrive_as_base64_text(rig):
    r = rig()
    await r.start()
    sink = await r.attach(frame_first=False)
    r.engine.push(frame(1, b64=True))
    await settle(10)
    assert sink.binary == [jpeg()]


async def test_a_stalled_viewer_gets_at_most_two_frames_even_from_a_container_that_ignores_credits(rig):
    r = rig(policy_kw={'frame_burst': 100})
    await r.start()
    sink = await r.attach(frame_first=False)
    for n in range(1, 8):
        r.engine.push(frame(n))
    await settle(20)
    assert len(sink.binary) == 2 and r.mgr.stats['frames_dropped']['inflight'] == 5


async def test_acks_for_frames_never_sent_cannot_mint_credits(rig):
    r = rig()
    await r.start()
    sink = await r.attach(frame_first=False)
    before = list(r.engine.credits)
    for n in (1, 2, 3, 99, -1, True, '1'):
        await r.say(sink, {'t': 'ack', 'n': n})
    assert r.engine.credits == before
    r.engine.push(frame(1))
    await settle(10)
    await r.say(sink, {'t': 'ack', 'n': 1})
    await r.say(sink, {'t': 'ack', 'n': 1})                # a duplicate ack
    assert r.engine.credits[len(before):] == [(r.mgr.hid, 1)]


async def test_an_ack_for_a_frame_never_sent_does_not_raise_the_credit_balance_when_it_is_low(rig):
    r = rig()
    await r.start()
    sink = await r.attach(frame_first=False)
    r.engine.push(frame(1))
    r.engine.push(frame(2))
    await settle(10)
    assert r.mgr._credits == 0 and len(r.mgr._in_flight) == 2          # the container has spent both credits
    granted = len(r.engine.credits)
    await r.say(sink, {'t': 'ack', 'n': 99})
    await r.say(sink, {'t': 'ack', 'n': 3})
    assert len(r.engine.credits) == granted and r.mgr._credits == 0
    await r.say(sink, {'t': 'ack', 'n': 2})
    assert len(r.engine.credits) == granted + 1 and r.mgr._credits == 1


async def test_dropped_frames_hand_their_credit_back(rig):
    r = rig(limits=replace(LIMITS, max_frame_bytes=50_000))
    await r.start()
    sink = await r.attach(frame_first=False)
    r.engine.credits.clear()
    r.engine.push(frame(1, size=60_000))                   # over the cap
    await settle(10)
    assert sink.binary == [] and r.mgr.stats['frames_dropped']['size'] == 1
    assert r.engine.credits == [(r.mgr.hid, 1)]


async def test_a_one_megabyte_frame_is_dropped_by_default(rig):
    r = rig()
    await r.start()
    sink = await r.attach(frame_first=False)
    r.engine.push(frame(1, size=1_000_000))
    await settle(10)
    assert sink.binary == [] and r.mgr.stats['frames_dropped']['size'] == 1


@pytest.mark.parametrize('bad', [
    {'jpeg': b'GIF89a' + b'x' * 100},                      # not a JPEG
    {'jpeg': b'\xff'},                                     # too short for SOI
    {'jpeg': None, 'jpeg_b64': '!!!not base64!!!'},
    {'target': 'iframe'}, {'n': 0}, {'n': True}, {'n': '3'},
    {'meta': {'w': 0, 'h': 10, 'scale': 1, 'offset_top': 0}}, {'meta': {'w': 99999, 'h': 10, 'scale': 1, 'offset_top': 0}},
    {'meta': {'w': 10, 'h': 10, 'scale': 0, 'offset_top': 0}}, {'meta': {'w': 10, 'h': 10, 'scale': float('nan'), 'offset_top': 0}},
    {'meta': {'w': 10.5, 'h': 10, 'scale': 1, 'offset_top': 0}}, {'meta': 'big'}, {'meta': None},
])
async def test_invalid_frames_are_dropped_and_counted_not_shown(rig, bad):
    r = rig()
    await r.start()
    sink = await r.attach(frame_first=False)
    r.engine.credits.clear()
    r.engine.push({**frame(1), **bad})
    await settle(10)
    assert sink.binary == [] and r.mgr.stats['frames_dropped']['invalid'] == 1
    assert r.engine.credits == [(r.mgr.hid, 1)] and not r.mgr.finished


async def test_a_container_that_keeps_sending_garbage_ends_the_handoff(rig):
    r = rig(policy_kw={'invalid_frame_limit': 3})
    await r.start()
    await r.attach(frame_first=False)
    for _ in range(5):
        r.engine.push({'op': 'hv_frame'})
    result = await r.mgr.wait(2)
    assert result.outcome == 'session_ended' and result.fault == 'bad_frames'


async def test_a_frame_for_another_handoff_ends_it_with_a_fault(rig):
    r = rig()
    await r.start()
    await r.attach(frame_first=False)
    r.engine.push(frame(1, hid='h_' + 'B' * 22))
    result = await r.mgr.wait(2)
    assert result.outcome == 'session_ended' and result.fault == 'bad_hid'


async def test_an_unknown_op_is_a_bad_frame_and_hv_started_is_ignored(rig):
    r = rig()
    await r.start()
    await r.attach()
    r.engine.push({'op': 'hv_started', 'viewport': {'w': 1, 'h': 1}})
    r.engine.push({'op': 'act_result'})
    await settle(10)
    assert not r.mgr.finished and r.mgr.stats['frames_dropped']['invalid'] == 1


async def test_frame_rate_is_capped_at_the_container_max_fps(rig):
    r = rig(policy_kw={'credits': 1000, 'bytes_per_s': 10**9})
    await r.start()
    sink = await r.attach(frame_first=False)
    acked = set()
    for n in range(1, 301):                                # 100 fps for three seconds
        r.engine.push(frame(n, size=100))
        await settle(6)
        for m in [m for m in sink.json if m['t'] == 'meta' and m['n'] not in acked]:
            acked.add(m['n'])
            await r.say(sink, {'t': 'ack', 'n': m['n']})
        r.clock.advance(0.01)
    shown = r.mgr.stats['frames']
    assert 28 <= shown <= 40 and r.mgr.stats['frames_dropped']['rate'] >= 250       # ~10/s plus the burst


async def test_bandwidth_budget_two_mb_per_second_over_five_seconds(rig):
    r = rig(policy_kw={'credits': 1000, 'frame_burst': 1000})
    await r.start()
    sink = await r.attach(frame_first=False)
    acked = set()
    for n in range(1, 41):                                 # 40 x 600 KB = 24 MB in under a second
        r.engine.push(frame(n, size=600_000))
        await settle(6)
        for m in [m for m in sink.json if m['t'] == 'meta' and m['n'] not in acked]:
            acked.add(m['n'])
            await r.say(sink, {'t': 'ack', 'n': m['n']})
    sent = r.mgr.stats['frame_bytes']
    assert sent <= 10_000_000 and r.mgr.stats['frames_dropped']['bytes'] > 0
    r.clock.advance(6)                                     # the window rolls over
    before = r.mgr.stats['frames']
    r.engine.push(frame(99, size=600_000))
    await settle(10)
    assert r.mgr.stats['frames'] == before + 1


async def test_a_socket_that_has_not_said_hello_gets_no_frames_and_no_events(rig):
    r = rig()
    await r.start()
    pending, _ = await r.claim()                           # upgraded, Origin ok, nonce not yet verified
    r.engine.push(frame(1))
    r.engine.push({'op': 'hv_event', 'kind': 'nav', 'origin': ORIGIN})
    await settle(10)
    assert pending.json == [] and pending.binary == [] and r.mgr.stats['frames_dropped']['no_viewer'] == 1


async def test_frames_with_no_viewer_are_dropped_and_not_kept(rig):
    r = rig()
    await r.start()
    r.engine.push(frame(1))
    await settle(10)
    assert r.mgr.stats['frames_dropped']['no_viewer'] == 1 and r.mgr.stats['frames'] == 0
    assert r.mgr._meta is None


async def test_a_viewer_that_cannot_take_a_frame_is_dropped_and_the_credit_balance_is_restored(rig):
    r = rig()
    await r.start()
    sink = await r.attach(frame_first=False)
    sink.fail_send = True
    r.engine.push(frame(1))
    await settle(10)
    assert not r.mgr.viewer_busy() and r.mgr.state == 'requested' and not r.mgr.finished
    assert sum(n for _, n in r.engine.credits) >= 2


async def test_re_attach_restores_the_full_credit_balance(rig):
    r = rig()
    await r.start()
    sink = await r.attach(frame_first=False)
    r.engine.push(frame(1))
    r.engine.push(frame(2))
    await settle(10)
    assert len(sink.binary) == 2
    await r.mgr.release_viewer(sink)
    await r.attach(frame_first=False)
    assert r.mgr._credits == 2 and not r.mgr._in_flight


# ---------------------------------------------------------------------------------------------------
# Events for the trusted bar
# ---------------------------------------------------------------------------------------------------

async def test_nav_events_update_the_live_origin_and_flag_a_change(rig):
    r = rig()
    await r.start()
    sink = await r.attach()
    r.engine.push({'op': 'hv_event', 'kind': 'nav', 'origin': ORIGIN})
    r.engine.push({'op': 'hv_event', 'kind': 'nav', 'origin': 'https://\u0430ccounts.google.com'})
    await settle(10)
    first, second = [m for m in sink.json if m['t'] == 'event']
    assert first['changed'] is False and first['origin']['host'] == 'www.example.com'
    assert second['changed'] is True and second['origin']['unusual'] is True and second['origin']['unicode'] == '\u0430ccounts.google.com'
    r.engine.push({'op': 'hv_event', 'kind': 'nav', 'origin': ORIGIN})
    await settle(10)
    assert sink.last('event')['changed'] is False


async def test_event_values_are_re_validated_by_the_host(rig):
    r = rig()
    await r.start()
    sink = await r.attach()
    r.engine.push({'op': 'hv_event', 'kind': 'nav', 'origin': 'javascript:alert(1)'})
    r.engine.push({'op': 'hv_event', 'kind': 'blocked_navigation', 'host': 'ACCOUNTS.Example.com.'})
    r.engine.push({'op': 'hv_event', 'kind': 'popup_refused', 'host': '127.0.0.1'})
    r.engine.push({'op': 'hv_event', 'kind': 'run_script', 'origin': ORIGIN})
    await settle(10)
    events = [m for m in sink.json if m['t'] == 'event']
    assert len(events) == 3
    assert events[0]['origin'] is None and events[0]['changed'] is True      # an address we cannot name is a change
    assert events[1]['host']['host'] == 'accounts.example.com'
    assert events[2]['host'] is None


async def test_the_password_banner_only_appears_during_a_captcha_handoff(rig):
    for reason, expected in (('captcha', handoff.CREDENTIAL_BANNER), ('login', None), ('sso', None), ('otp', None)):
        r = rig(reason=reason)
        await r.start()
        sink = await r.attach()
        r.engine.push({'op': 'hv_event', 'kind': 'credential_visible', 'origin': ORIGIN})
        await settle(10)
        assert sink.last('event')['banner'] == expected, reason
        await r.close()


async def test_events_with_no_viewer_are_not_queued(rig):
    r = rig()
    await r.start()
    r.engine.push({'op': 'hv_event', 'kind': 'nav', 'origin': 'https://evil.example'})
    await settle(10)
    sink = await r.attach()
    assert [m for m in sink.json if m['t'] == 'event'] == []


# ---------------------------------------------------------------------------------------------------
# Approval gate (data only: the policy is H5)
# ---------------------------------------------------------------------------------------------------

GATE = ApprovalGate('google', 'accounts.google.com')


async def test_the_gate_keeps_input_off_until_allow(rig):
    r = rig(reason='sso', approval=GATE)
    await r.start()
    sink = await r.attach()                                # past the arming delay
    assert r.mgr.state == 'armed' and sink.last('ready')['gate'] == 'pending'
    await r.click(sink, 1)
    assert r.engine.inputs == []
    await r.say(sink, {'t': 'sso', 'allow': True, 'trusted': True})        # a client-side flag is not accepted
    await r.say(sink, {'t': 'sso', 'allow': 'yes'})
    await r.say(sink, {'t': 'sso'})
    assert r.engine.allowed == [] and r.mgr.idp_used is False
    await r.control(sink, 'sso', allow=True)
    assert r.engine.allowed == [(r.mgr.hid, 'google')] and r.mgr.idp_used is True
    assert r.mgr.state == 'active' and sink.last('state')['input_enabled'] is True and sink.last('state')['gate'] == 'allowed'
    await r.click(sink, 2)
    assert len(r.engine.inputs) == 1
    await r.control(sink, 'sso', allow=True)                                # one approval per handoff
    assert r.engine.allowed == [(r.mgr.hid, 'google')]
    result = await r.mgr.end('agent_closed')
    assert result.idp_used is True


async def test_allow_inside_the_arming_delay_is_ignored(rig):
    r = rig(reason='sso', approval=GATE)
    await r.start()
    sink = await r.attach(active=False)
    await r.control(sink, 'sso', allow=True)
    assert r.engine.allowed == []


async def test_dont_allow_cancels_and_a_handoff_with_no_gate_refuses_sso_messages(rig):
    r = rig(reason='sso', approval=GATE)
    await r.start()
    sink = await r.attach()
    await r.control(sink, 'sso', allow=False)
    result = await r.mgr.wait(1)
    assert result.outcome == 'cancelled' and result.idp_used is False and r.engine.allowed == []
    plain = rig(reason='captcha')
    await plain.start()
    sink = await plain.attach()
    await plain.control(sink, 'sso', allow=True)
    assert plain.engine.allowed == [] and plain.mgr.idp_used is False and not plain.mgr.finished


async def test_the_gate_text_names_the_decision_origin_and_the_idp_host(rig):
    r = rig(reason='sso', approval=GATE)
    info = r.mgr.boot_info()
    assert 'www.example.com wants to use Google sign-in (accounts.google.com)' in info['gate']['text']
    assert 'cookies are deleted when you click Done' in info['gate']['text'] and 'secondary Google account' in info['gate']['text']
    assert rig().mgr.boot_info()['gate'] is None


async def test_a_gate_that_is_never_answered_still_expires(rig):
    r = rig(reason='sso', approval=GATE)
    await r.start()
    await r.attach()
    r.clock.advance(301)
    await r.mgr.tick()
    assert (await r.mgr.wait(1)).outcome == 'expired' and r.engine.allowed == []


# ---------------------------------------------------------------------------------------------------
# Engine failures
# ---------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('method', ['send_input', 'allow', 'send_credit'])
async def test_an_engine_failure_ends_the_handoff_with_a_fault(rig, method):
    r = rig(reason='sso', approval=GATE if method == 'allow' else None)
    await r.start()
    sink = await r.attach()
    r.engine.fail.add(method)
    if method == 'send_input':
        await r.click(sink, 1)
    elif method == 'allow':
        await r.control(sink, 'sso', allow=True)
    else:
        r.engine.push(frame(2))
        await settle(10)
        await r.say(sink, {'t': 'ack', 'n': 2})
    result = await r.mgr.wait(2)
    assert result.outcome == 'session_ended' and result.fault == 'engine_error'


async def test_the_container_going_away_ends_the_handoff(rig):
    r = rig()
    await r.start()
    sink = await r.attach()
    r.engine.queue.close()
    result = await r.mgr.wait(2)
    assert result.outcome == 'session_ended' and result.fault is None
    assert sink.last('end')['outcome'] == 'session_ended'


async def test_a_container_hv_stopped_ends_the_handoff_and_keeps_its_summary(rig):
    r = rig()
    await r.start()
    await r.attach()
    r.engine.push({'op': 'hv_stopped', 'summary': {'frames': 9, 'sensitive_typed': True}})
    result = await r.mgr.wait(2)
    assert result.outcome == 'session_ended' and result.summary == {'frames': 9, 'sensitive_typed': True}
    assert r.engine.ended == []                            # nothing to stop: the container already did


async def test_a_failing_hv_stop_is_reported_as_a_fault_but_the_listener_still_closes(rig):
    r = rig()
    await r.start()
    r.engine.fail.add('end')
    result = await r.mgr.end('agent_closed')
    assert result.fault == 'engine_error' and r.servers[0].stopped


async def test_a_slow_hv_stop_does_not_hold_the_listener_or_the_result_forever(rig):
    r = rig(policy_kw={'stop_wait_s': 0.05})

    async def slow_end(reason):
        await asyncio.sleep(5)

    r.engine.end = slow_end
    await r.start()
    result = await asyncio.wait_for(r.mgr.end('agent_closed'), 2)
    assert result.fault == 'engine_error' and r.servers[0].stopped


# ---------------------------------------------------------------------------------------------------
# Logging (T-H15) and import hygiene
# ---------------------------------------------------------------------------------------------------

async def test_the_log_has_the_lifecycle_and_never_the_token_url_frames_keystrokes_or_coordinates(rig, caplog):
    caplog.set_level(logging.DEBUG)
    r = rig(reason='login')
    info = await r.start()
    token = info.url.rsplit('/', 1)[1]
    sink = await r.attach()
    secret = 'S3cr3t-Value'
    for seq, ch in enumerate(secret, start=1):
        await r.say(sink, {'t': 'in', 'hid': r.mgr.hid, 'seq': seq, 'ev': {'kind': 'char', 'ch': ch}})
    await r.say(sink, {'t': 'in', 'hid': r.mgr.hid, 'seq': 50, 'ev': {'kind': 'mouse', 'type': 'pressed', 'x': 777, 'y': 555,
                                                                         'button': 'left'}})
    await r.say(sink, {'t': 'in', 'hid': r.mgr.hid, 'seq': 51, 'ev': {'kind': 'text', 'text': 'pasted-' + secret, 'paste': True}})
    r.engine.push(frame(1, size=4_000, b64=True))
    r.engine.push({'op': 'hv_event', 'kind': 'nav', 'origin': 'https://evil-origin.example'})
    await settle(10)
    r.engine.fail.add('send_input')
    await r.say(sink, {'t': 'in', 'hid': r.mgr.hid, 'seq': 52, 'ev': {'kind': 'char', 'ch': 'Z'}})      # a failure path
    await r.mgr.wait(2)
    text = '\n'.join(f'{rec.getMessage()} {rec.exc_text or ""} {rec.args!r}' for rec in caplog.records)
    for needle in (token, info.url, '/h/', secret, 'pasted-', '777', '555', 'evil-origin', '127.0.0.1', 'jpeg', 'eHh4'):
        assert needle not in text, needle
    assert f'handoff {r.mgr.hid} started reason=login origin={ORIGIN}' in text
    assert re.search(r'ended outcome=session_ended duration_s=\d+ frames=2 frame_bytes=6000 inputs=\{"mouse": 1, "key": 0, '
                     r'"char": \d+, "text": 1\}', text)
    assert 'idp_used=False' in text


def test_importing_the_manager_does_not_load_the_listener_module():
    code = ("import sys; import belljar_web.handoff as h; "
            "assert 'belljar_web.handoff_server' not in sys.modules; print('ok')")
    out = subprocess.run([sys.executable, '-I', '-c', code], check=False, capture_output=True, text=True, timeout=60)
    assert out.stdout.strip() == 'ok', out.stderr


async def test_nothing_is_written_to_stdout(rig, capfd):
    r = rig()
    await r.start()
    sink = await r.attach()
    await r.click(sink, 1)
    await r.mgr.end()
    assert capfd.readouterr().out == ''
