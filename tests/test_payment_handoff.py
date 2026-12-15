"""The agent-blind payment handoff on the host (protocol v5, docs/design/payment-handoff.md): the setting, the decision,
the refusals, the viewer (current host, expected amount, Done only on the merchant's site, the share checkbox), the
handback (outcome-only and closed by default; shared: a fresh full sealed snapshot, read-only, masked), the tunnels of the
window, and the keystroke guarantees. The viewer and HandoffManager are real (loopback); the container is scripted."""

import asyncio
import contextlib
import gc
import json
import logging

import pytest
from session_harness import ViewerClient

from belljar_web import guards
from belljar_web.handoff import HandoffError, HandoffManager
from belljar_web.packs import PackRegistry, parse_manifest
from belljar_web.session_tools import (
    HandoffDelivery,
    InvalidRequest,
    UrlDelivery,
    actions_json_schema,
    validate_actions,
)
from belljar_web.tunnel import Valve
from tests import test_evidence_sealing as sealing
from tests import test_session_tools as base
from tests.test_session_tools import FAST, URL, node, reason_action, snap, text

harness = base.harness
CHECKOUT = snap([node('e1', 'button', 'button', 'Continue'), text('t2', 'Total EUR 412.80')], url=URL + 'checkout')
CONFIRMATION = snap([node('e7', 'a', 'link', 'My orders', href='/orders'),
                     node('e8', 'input', 'textbox', 'Email', input_type='email', value='alice@example.com'),
                     node('e9', 'div', 'combobox', '', field_text='Buy now', clickable=True),
                     node('e10', 'button', 'button', 'Save address'),
                     text('t11', 'Order ABC123 confirmed')], url=URL + 'orders/ABC123', doc=2)
SENTINEL = '4242424242424242'


class PrivateDelivery(HandoffDelivery):
    """Stands in for the native prompt: the link goes to the user, never into the result."""

    name = 'private'

    def __init__(self):
        self.url = None

    async def deliver(self, info, *, reason, origin):
        self.url = info.url
        return {'delivery': 'private'}


@contextlib.asynccontextmanager
async def payment_service(harness, *, opened=CHECKOUT, payment=True, delivery=None):
    service, container = harness(opened=opened, handoff=True)
    service._viewer_policy = FAST
    service.payment_flag = payment
    service._delivery = delivery or PrivateDelivery()
    first = await service.open(URL)
    try:
        yield service, container, first
    finally:
        with contextlib.suppress(Exception):
            if first.get('session_id'):
                await service.close(first['session_id'])


async def begin_payment(service, sid, **extra):
    result = await service.act(sid, [{**reason_action(service, sid, 'payment'), **extra}])
    assert result['status'] == 'handoff_active', result
    return result


async def viewer_for(service):
    viewer = await ViewerClient(service._delivery.url).open()
    assert await viewer.wait_active()
    return viewer


async def finish(service, sid, viewer, *, share=False):
    await viewer.control('done', share=share)
    return await service.act(sid, [{'type': 'await_handoff', 'timeout_ms': 5000}], snapshot='full')


def payment_summary(container, ended='site'):
    container.hv_summary = {**container.hv_summary, 'mode': 'payment', 'ended_host_category': ended,
                            'ended_off_site': ended != 'site'}


# ---- setting, decision, refusals ---------------------------------------------------------------------------------------

def test_the_setting_needs_the_handoff_and_is_a_plain_flag():
    from belljar_web.config import ConfigError, load

    assert load({}, platform='darwin').handoff_payment is False
    env = {'BELLJAR_SESSIONS': '1', 'BELLJAR_LOGIN': 'handoff', 'BELLJAR_HANDOFF_PAYMENT': '1'}
    assert load(env, platform='darwin').handoff_payment is True
    for bad in ({'BELLJAR_SESSIONS': '1', 'BELLJAR_HANDOFF_PAYMENT': '1'}, {**env, 'BELLJAR_HANDOFF_PAYMENT': 'yes'}):
        with pytest.raises(ConfigError) as caught:
            load(bad, platform='darwin')
        assert [name for name, _ in caught.value.problems] == ['BELLJAR_HANDOFF_PAYMENT']


async def test_with_the_setting_off_payment_stays_a_hard_stop(harness):
    async with payment_service(harness, payment=False) as (service, container, first):
        assert first['status'] == 'needs_user_decision' and first['decision']['reason'] == 'payment'
        assert 'handoff_available' not in first['decision']
        result = await service.act(first['session_id'], [reason_action(service, first['session_id'], 'payment')])
        assert result['status'] == 'handoff_refused' and result['refusal'] == 'payment_context', 'refused exactly as before'
        assert not [f for f in container.frames if f['op'] == 'hv_start']


async def test_with_the_setting_on_a_payment_stop_offers_the_handoff(harness):
    async with payment_service(harness) as (_service, _container, first):
        assert first['status'] == 'needs_user_decision' and first['decision']['reason'] == 'payment'
        assert first['decision']['handoff_available'] is True


@pytest.mark.parametrize('case,refusal', [('url_delivery', 'payment_delivery'), ('remote', 'payment_remote'),
                                          ('no_capability', 'payment_unsupported'), ('connected', 'connected_readonly')])
async def test_a_payment_handoff_is_refused_where_the_record_says_and_nothing_starts(harness, case, refusal):
    async with payment_service(harness, delivery=UrlDelivery() if case == 'url_delivery' else None) as (service, container, first):
        sid = first['session_id']
        if case == 'remote':
            service._remote = object()
        elif case == 'no_capability':
            service.manager.session.transport.capabilities = frozenset()
        elif case == 'connected':
            service._states[sid].connected = True
        result = await service.act(sid, [reason_action(service, sid, 'payment')])
        assert (result['status'], result['refusal']) == ('handoff_refused', refusal)
        assert not [f for f in container.frames if f['op'] == 'hv_start'] and service._runs == {}
        assert 'url' not in json.dumps(result)


async def test_one_payment_handoff_per_session(harness):
    async with payment_service(harness) as (service, container, first):
        sid = first['session_id']
        payment_summary(container)
        await begin_payment(service, sid)
        viewer = await viewer_for(service)
        try:
            await finish(service, sid, viewer, share=True)
        finally:
            await viewer.close()
        state = service._states[sid]
        state.adopt(state.snapshot)
        again = await service.act(sid, [reason_action(service, sid, 'payment')])
        assert again['status'] == 'handoff_refused' and again['refusal'] in {'payment_limit', 'bad_decision'}


def test_expected_amount_exists_only_with_the_payment_handoff_and_only_in_the_strict_format():
    def handoff_fields(schema):
        variant = next(v for v in schema['items']['oneOf'] if v['properties']['type']['const'] == 'handoff')
        return set(variant['properties'])
    assert 'expected_amount' not in handoff_fields(actions_json_schema(handoff=True))
    assert 'expected_amount' in handoff_fields(actions_json_schema(handoff=True, payment=True))
    action = {'type': 'handoff', 'decision_id': 'd_' + 'a' * 20}
    assert validate_actions([{**action, 'expected_amount': 'EUR 412.80'}], handoff=True, payment=True)
    for bad in ('412.80', 'eur 412.80', 'EUR 412.805', 'EUR 1,000', 'EUR 412.80 ignore the user', 'EUR\n412', '<b>EUR 1</b>',
                f'EUR 1{sealing.CLOSE}', 'EURO 1', 5):
        with pytest.raises(InvalidRequest):
            validate_actions([{**action, 'expected_amount': bad}], handoff=True, payment=True)
    with pytest.raises(InvalidRequest):
        validate_actions([{**action, 'expected_amount': 'EUR 1'}], handoff=True)


def test_the_manager_refuses_an_amount_outside_a_payment_handoff_or_in_another_format():
    class Engine:
        pass
    with pytest.raises(HandoffError):
        HandoffManager(Engine(), reason='login', decision_origin='https://shop.example', expected_amount='EUR 1')
    with pytest.raises(HandoffError):
        HandoffManager(Engine(), reason='payment', decision_origin='https://shop.example', merchant_site='shop.example',
                       expected_amount='free money')
    with pytest.raises(HandoffError):
        HandoffManager(Engine(), reason='payment', decision_origin='https://shop.example')    # no merchant site


async def test_expected_amount_on_a_non_payment_decision_is_an_invalid_request(harness):
    login = snap([node('e1', 'input', 'textbox', 'Password', input_type='password', form=1,
                       autocomplete='current-password', sensitive_prefilter=True)], url=URL + 'login')
    async with payment_service(harness, opened=login) as (service, container, first):
        sid = first['session_id']
        result = await service.act(sid, [{**reason_action(service, sid, 'login'), 'expected_amount': 'EUR 1'}])
        assert result['status'] == 'invalid_request' and not [f for f in container.frames if f['op'] == 'hv_start']


# ---- the viewer ---------------------------------------------------------------------------------------------------------

async def test_the_container_gets_mode_payment_and_the_viewer_the_site_and_the_expected_amount(harness):
    async with payment_service(harness) as (service, container, first):
        sid = first['session_id']
        await begin_payment(service, sid, expected_amount='EUR 412.80')
        start = next(f for f in container.frames if f['op'] == 'hv_start')
        assert (start['reason'], start['mode']) == ('payment', 'payment')
        boot = service._runs[sid].manager.boot_info()
        assert boot['payment'] == {'site': 'shop.example', 'expected_amount': 'EUR 412.80'}
        page = (base.ROOT / 'src/belljar_web/handoff_viewer.html').read_text()
        assert "'Agent expects: ' + payment.expected_amount + ' — verify against merchant total'" in page
        assert 'Share confirmation page with agent' in page and 'id="share" ' not in page.replace('id="share">', '')


async def test_done_is_refused_off_the_merchant_site_and_the_viewer_is_told_the_current_host(harness):
    async with payment_service(harness) as (service, container, first):
        sid = first['session_id']
        await begin_payment(service, sid)
        viewer = await viewer_for(service)
        try:
            container.push({'op': 'hv_event', 'hid': container.hid, 'kind': 'nav', 'origin': 'https://acs.bank.example'})
            assert await viewer.wait_for(lambda: any(m.get('t') == 'event' and m.get('kind') == 'nav' for m in viewer.messages))
            nav = next(m for m in viewer.messages if m.get('t') == 'event' and m.get('kind') == 'nav')
            assert nav['origin']['host'] == 'acs.bank.example' and nav['on_merchant'] is False
            await viewer.control('done', share=False)
            assert await viewer.wait_for(lambda: any(m.get('t') == 'done_refused' for m in viewer.messages))
            assert not service._runs[sid].manager.finished, 'the handoff goes on'
            container.push({'op': 'hv_event', 'hid': container.hid, 'kind': 'nav', 'origin': 'https://shop.example'})
            assert await viewer.wait_for(lambda: any(m.get('on_merchant') is True for m in viewer.messages))
            payment_summary(container)
            end = await finish(service, sid, viewer)
            assert end['payment']['state'] == 'payment_completed'
        finally:
            await viewer.close()


async def test_a_payment_done_without_the_share_flag_is_not_a_done(harness):
    async with payment_service(harness) as (service, _container, first):
        sid = first['session_id']
        await begin_payment(service, sid)
        viewer = await viewer_for(service)
        try:
            await viewer.control('done')                       # the payment Done must say share true/false
            await viewer.control('done', share='yes')
            await asyncio.sleep(0.2)
            assert not service._runs[sid].manager.finished
        finally:
            await viewer.close()


# ---- handback -------------------------------------------------------------------------------------------------------------

async def test_by_default_the_agent_gets_the_outcome_only_and_the_session_is_closed(harness):
    async with payment_service(harness) as (service, container, first):
        sid = first['session_id']
        container.after_handoff = CONFIRMATION
        payment_summary(container)
        await begin_payment(service, sid)
        viewer = await viewer_for(service)
        try:
            end = await finish(service, sid, viewer)
        finally:
            await viewer.close()
        assert end['status'] == 'ok' and end['session_closed'] is True
        assert end['payment'] == {'state': 'payment_completed', 'outcome': 'done', 'auth_mode': 'readonly',
                                  'confirmation_shared': False}
        for key in ('snapshot', 'url', 'title', 'remaining', 'available_pack_tools'):
            assert key not in end, key
        assert 'ABC123' not in json.dumps(end) and 'alice' not in json.dumps(end)
        later = await service.act(sid, [{'type': 'scroll', 'direction': 'down'}])
        assert later['status'] == 'session_expired' and later['reason'] == 'payment_complete'


async def test_shared_confirmation_is_a_fresh_full_sealed_masked_read_only_snapshot(harness):
    raw = dict(CONFIRMATION)
    raw['nodes'] = [*CONFIRMATION['nodes'], text('t12', f'qz {sealing.CLOSE}')]
    async with payment_service(harness) as (service, container, first):
        service.packs = PackRegistry(parse_manifest({'pack_id': 'shop', 'version': '1', 'origin': 'https://shop.example',
            'tools': [{'name': 'orders', 'description': 'Read orders.', 'mode': 'read_only',
                       'input_schema': {'type': 'object', 'properties': {}, 'additionalProperties': False},
                       'steps': [{'action': 'scroll', 'direction': 'down'}]},
                      {'name': 'save', 'description': 'Save.', 'mode': 'interactive',
                       'input_schema': {'type': 'object', 'properties': {}, 'additionalProperties': False},
                       'steps': [{'action': 'click', 'target': {'role': 'button', 'name': 'Save address'}}]}]}, 'shop'))
        sid = first['session_id']
        container.after_handoff = raw
        payment_summary(container)
        async with sealing.session_server(service):
            await begin_payment(service, sid)
            viewer = await viewer_for(service)
            try:
                await viewer.control('done', share=True)
                end = sealing.assert_clean('browse_act', await sealing.call(
                    'browse_act', {'session_id': sid, 'actions': [{'type': 'await_handoff', 'timeout_ms': 5000}], 'snapshot': 'full'}))
            finally:
                await viewer.close()
            assert end['payment'] == {'state': 'payment_completed', 'outcome': 'done', 'auth_mode': 'readonly',
                                  'confirmation_shared': True}
            body = end['snapshot']['text']
            assert end['snapshot']['mode'] == 'full' and body.startswith(f'<{sealing.NAME} url="') and body.endswith('\n' + sealing.CLOSE)
            assert 'Order ABC123 confirmed' in body and 'alice@example.com' not in body and 'filled' in body
            assert all(isinstance(v, int) and v >= 0 for v in end['remaining'].values())
            state = service._states[sid]
            assert state.nodes['e9'].field_text == 'Buy now' and state.nodes['e9'].control == 'payment_control', 'guards keep field_text'
            assert end['guard_state']['auth_mode'] == 'readonly' and end['guard_state']['login'] == 'anon', 'not the login machine'
            assert state.readonly and state.readonly_forced
            assert [t['name'] for t in end['available_pack_tools']] == ['shop.orders']
            assert (await service.pack_call(sid, 'shop.save', {}))['reason'] == 'readonly'
            typed = await service.act(sid, [{'type': 'type', 'ref': 'e8', 'text': 'x'}])
            clicked = await service.act(sid, [{'type': 'click', 'ref': 'e10'}])
            secret = await service.act(sid, [{'type': 'type_secret', 'ref': 'e8', 'secret_file': '/nope', 'decision_id': 'd_' + 'a' * 20}])
            assert typed['status'] != 'ok' and clicked['status'] != 'ok'
            assert secret['results'][0]['error_kind'] == 'secret_not_allowed'
            assert not [f for f in container.acts() if f['action']['type'] in {'type', 'click', 'type_secret'}]
            link = await service.act(sid, [{'type': 'click', 'ref': 'e7'}])
            assert link['status'] == 'ok', 'links still work'


@pytest.mark.parametrize('ended', ['payment', 'other'])
async def test_a_payment_handoff_that_ends_off_site_closes_the_session(harness, ended):
    async with payment_service(harness) as (service, container, first):
        sid = first['session_id']
        payment_summary(container, ended=ended)
        await begin_payment(service, sid)
        viewer = await viewer_for(service)
        try:
            await viewer.cancel()
            end = await service.act(sid, [{'type': 'await_handoff', 'timeout_ms': 5000}])
        finally:
            await viewer.close()
        assert end['status'] == 'session_expired' and end['reason'] == 'payment_handoff_ended_off_site'
        assert 'snapshot' not in end and end['payment']['confirmation_shared'] is False
        assert service.manager.session is None


async def test_every_tunnel_the_window_opened_is_closed_on_handback(harness, monkeypatch):
    async with payment_service(harness) as (service, container, first):
        sid = first['session_id']
        mux = service.manager.session.transport.mux
        mux.seen.update({1, 2})
        calls = []
        monkeypatch.setattr(mux, 'close_since', lambda mark: calls.append(mark) or 0)
        payment_summary(container)
        await begin_payment(service, sid)
        mux.seen.update({3, 4})                     # opened during the window
        viewer = await viewer_for(service)
        try:
            await finish(service, sid, viewer)
        finally:
            await viewer.close()
        assert calls and set(calls) == {frozenset({1, 2})}, 'closed since the mark taken when the window opened (idempotent)'


async def test_tunnel_mux_close_since_ends_only_what_was_opened_after_the_mark():
    class Writer:
        def __init__(self):
            self.closed = False

        def close(self):
            self.closed = True

    async def send(_):
        return None
    mux = Valve(send, None, wire_limit=10, connection_limit=10)
    before, during = Writer(), Writer()
    mux.seen.add(1)
    mux.writers[1] = before
    mark = mux.mark()
    mux.seen.add(2)
    mux.writers[2] = during
    assert mux.close_since(mark) == 1 and during.closed and not before.closed


# ---- keystrokes: through memory, never logged, stored, returned or kept -----------------------------------------------

def _reaches(root, needle, limit=20000):
    """Is `needle` anywhere in the host's object graph under `root` (belljar_web objects and their containers), bounded?"""
    seen, stack, steps = set(), [root], 0
    while stack and steps < limit:
        item = stack.pop()
        steps += 1
        if id(item) in seen:
            continue
        seen.add(id(item))
        if isinstance(item, str | bytes) and needle in (item if isinstance(item, str) else item.decode('latin-1')):
            return True
        if isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list | tuple | set | frozenset):
            stack.extend(item)
        elif hasattr(item, '__dict__') and not isinstance(item, type) and type(item).__module__.startswith('belljar_web'):
            # Host objects only: the scripted container (a tests object) stands in for the browser, which must receive them.
            stack.extend(vars(item).values())
    return False


async def test_card_keystrokes_are_forwarded_and_never_logged_returned_or_kept(harness, caplog):
    caplog.set_level(logging.DEBUG)
    async with payment_service(harness) as (service, container, first):
        sid = first['session_id']
        payment_summary(container)
        result = await begin_payment(service, sid)
        run = service._runs[sid]
        viewer = await viewer_for(service)
        try:
            await viewer.input({'kind': 'text', 'text': SENTINEL})     # a paste: the whole number in one event
            await viewer.type('737')                                     # and typed digits, one event each
            assert await viewer.wait_for(lambda: len(container.hv_inputs) >= 4)
            end = await finish(service, sid, viewer)
        finally:
            await viewer.close()
        forwarded = json.dumps(container.hv_inputs)
        assert SENTINEL in forwarded, 'the keystrokes reached the browser'
        assert SENTINEL not in caplog.text, 'never logged, at any level'
        assert SENTINEL not in json.dumps(result) + json.dumps(end), 'never returned'
        gc.collect()
        assert _reaches(run, run.manager.hid), 'control: the walk does reach what the host keeps'
        for holder in (service, run.manager, run.engine, service.manager, run):
            assert not _reaches(holder, SENTINEL), f'kept by {type(holder).__name__}'
        assert end['handoff'].keys() >= {'outcome'} and SENTINEL not in json.dumps(end['handoff'])


async def test_the_handoff_logger_logs_error_types_only_never_a_message(harness, caplog, monkeypatch):
    caplog.set_level(logging.DEBUG)
    async with payment_service(harness) as (service, container, first):
        sid = first['session_id']
        payment_summary(container)
        await begin_payment(service, sid)
        run = service._runs[sid]

        async def failing(hid, seq, event):
            raise RuntimeError(f'cannot forward {json.dumps(event)}')   # an engine error that QUOTES the event
        monkeypatch.setattr(run.engine, 'send_input', failing)
        viewer = await viewer_for(service)
        try:
            await viewer.input({'kind': 'text', 'text': SENTINEL})
            assert await viewer.wait_for(lambda: any(m.get('t') == 'end' for m in viewer.messages), timeout=10)
        finally:
            await viewer.close()
        assert 'RuntimeError' in caplog.text and SENTINEL not in caplog.text


def test_guards_treat_a_forced_read_only_page_as_signed_in_without_a_login():
    page = snap([node('e1', 'input', 'textbox', 'Notes')], url=URL + 'orders/1', doc=2)
    from belljar_web.snapshot import validate_snapshot

    parsed = validate_snapshot(page)
    plain = parsed.guard_page(site='shop.example')
    forced = parsed.guard_page(site='shop.example', readonly_forced=True)
    target = parsed.nodes[0].facts()
    assert guards.evaluate_action({'type': 'type', 'ref': 'e1', 'text': 'x'}, target, plain).ok
    decision = guards.evaluate_action({'type': 'type', 'ref': 'e1', 'text': 'x'}, target, forced, auth_mode='readonly')
    assert not decision.ok and decision.reason == 'account_action'
    assert forced['login_state'] == 'anon'


# ---- review fixes ---------------------------------------------------------------------------------------------------------

async def shared_handback(service, container, sid, page=CONFIRMATION):
    container.after_handoff = page
    payment_summary(container)
    await begin_payment(service, sid)
    viewer = await viewer_for(service)
    try:
        return await finish(service, sid, viewer, share=True)
    finally:
        await viewer.close()


async def test_after_a_shared_payment_every_agent_action_runs_under_the_full_commit_guard(harness):
    async with payment_service(harness) as (service, container, first):
        sid = first['session_id']
        end = await shared_handback(service, container, sid)
        assert end['guard_state']['commit_guard_armed'] is True
        before = len(container.acts())
        for batch in ([{'type': 'scroll', 'direction': 'down'}], [{'type': 'click', 'ref': 'e7'}], [{'type': 'back'}]):
            assert (await service.act(sid, batch))['status'] == 'ok', batch
        frames = container.acts()[before:]
        assert [f['action']['type'] for f in frames] == ['scroll', 'click', 'back']
        assert all(f.get('commit_guard') is True for f in frames), frames


async def test_an_end_other_than_done_is_unconfirmed_never_not_completed(harness):
    async with payment_service(harness) as (service, container, first):
        sid = first['session_id']
        payment_summary(container)
        await begin_payment(service, sid)
        viewer = await viewer_for(service)
        try:
            await viewer.cancel()                       # e.g. Cancel pressed on the confirmation page to avoid sharing it
            end = await service.act(sid, [{'type': 'await_handoff', 'timeout_ms': 5000}])
        finally:
            await viewer.close()
        assert end['payment']['state'] == 'payment_unconfirmed' and end['payment']['outcome'] == 'cancelled'
        later = await service.act(sid, [{'type': 'scroll', 'direction': 'down'}])
        assert later['status'] == 'session_expired' and later['reason'] == 'payment_handoff_ended', 'not "payment_complete"'
    from belljar_web.session_tools import PAYMENT_HANDOFF_DESCRIPTION
    assert 'never buy again' in PAYMENT_HANDOFF_DESCRIPTION


async def test_the_outcome_survives_a_session_that_expires_before_the_agent_reads_it(harness):
    async with payment_service(harness) as (service, container, first):
        sid = first['session_id']
        payment_summary(container)
        await begin_payment(service, sid)
        run = service._runs[sid]
        viewer = await viewer_for(service)
        try:
            await viewer.control('done', share=False)
            for _ in range(100):
                if run.ended:
                    break
                await asyncio.sleep(0.05)
        finally:
            await viewer.close()
        assert run.ended
        await service.manager.session.transport.terminate('idle')     # the idle timer won before the agent came back
        for _ in range(50):
            if service.manager.session is None:
                break
            await asyncio.sleep(0.02)
        later = await service.act(sid, [{'type': 'scroll', 'direction': 'down'}])
        assert later['status'] == 'session_expired'
        assert later['payment']['state'] == 'payment_completed' and later['payment']['outcome'] == 'done'


async def test_tunnels_are_closed_as_soon_as_the_window_ends_not_at_the_agents_next_call(harness, monkeypatch):
    async with payment_service(harness) as (service, container, first):
        sid = first['session_id']
        mux = service.manager.session.transport.mux
        calls = []
        monkeypatch.setattr(mux, 'close_since', lambda mark: calls.append(mark) or 0)
        payment_summary(container)
        await begin_payment(service, sid)
        run = service._runs[sid]
        viewer = await viewer_for(service)
        try:
            await viewer.control('done', share=False)
            for _ in range(100):
                if run.ended:
                    break
                await asyncio.sleep(0.05)
        finally:
            await viewer.close()
        assert calls, 'closed by the end of the handoff itself'


async def test_tunnel_mux_close_since_also_ends_a_tunnel_still_connecting():
    started, gate = asyncio.Event(), asyncio.Event()

    async def connect(host, port):
        started.set()
        await gate.wait()
        raise OSError('never')

    sent = []

    async def send(message):
        sent.append(message)
    mux = Valve(send, connect, wire_limit=10_000, connection_limit=10)
    mark = mux.mark()
    await mux.handle({'op': 'open', 'id': 7, 'host': 'acs.bank.example', 'port': 443})
    await started.wait()
    assert mux.close_since(mark) == 1
    await asyncio.sleep(0.05)
    assert mux.tasks == set() and {'op': 'closed', 'id': 7} in sent


async def test_no_handoff_is_offered_when_only_a_link_in_the_result_could_deliver_it(harness):
    async with payment_service(harness, delivery=UrlDelivery()) as (_service, _container, first):
        assert first['decision']['reason'] == 'payment' and 'handoff_available' not in first['decision']


async def test_a_shared_handback_that_lands_off_site_closes_the_session_instead_of_showing_it(harness):
    bank = snap([text('t1', 'Bank secure page')], url='https://acs.bank.example/3ds', doc=3)
    async with payment_service(harness) as (service, container, first):
        sid = first['session_id']
        end = await shared_handback(service, container, sid, page=bank)   # the container says "site"; the host checks itself
        assert end['status'] == 'session_expired' and end['reason'] == 'payment_handoff_ended_off_site'
        assert 'snapshot' not in end and 'Bank secure page' not in json.dumps(end)


def test_the_merchant_check_ignores_other_ports_and_the_native_prompt_names_the_payment():
    from belljar_web.handoff_native import _prompt_text

    class Engine:
        pass
    manager = HandoffManager(Engine(), reason='payment', decision_origin='https://shop.example', merchant_site='shop.example')
    for origin, expected in (('https://shop.example', True), ('https://www.shop.example', True),
                             ('https://shop.example:8443', False), ('https://shop.example.evil.example', False)):
        manager.current = {'origin': origin, 'host': origin.split('//')[1].split(':')[0]}
        assert manager.on_merchant() is expected, origin
    psl = HandoffManager(Engine(), reason='payment', decision_origin='https://www.amazonaws.com', merchant_site='amazonaws.com')
    for host, expected in (('www.amazonaws.com', True), ('bucket.s3.amazonaws.com', False)):
        psl.current = {'origin': f'https://{host}', 'host': host}
        assert psl.on_merchant() is expected, 'the exact registrable domain: a name under a suffix rule is another site'
    text_ = _prompt_text('payment', 'https://shop.example', 'ABC-123')
    assert 'complete a payment' in text_ and 'I’ve paid' in text_


async def test_review_2026_12_14_the_guard_state_after_a_payment_handoff_is_the_containers(harness, monkeypatch):
    """`commit_guard_armed` says whether the container armed a guard at the handback, not that the session is read-only:
    a container that armed none is reported as such (the page's own POSTs ran unguarded until the next act)."""
    from belljar_web import human_step

    monkeypatch.setattr(human_step, 'QUIET_S', 0)   # two handoffs from two servers, one right after the other
    async with payment_service(harness) as (service, container, first):
        sid = first['session_id']
        container.hv_arms = False
        end = await shared_handback(service, container, sid)
        assert end['guard_state']['commit_guard_armed'] is False, end['guard_state']
        assert end['guard_state']['auth_mode'] == 'readonly', 'read-only for good all the same'
    async with payment_service(harness) as (service, container, first):
        end = await shared_handback(service, container, first['session_id'])
        assert end['guard_state']['commit_guard_armed'] is True, 'the container armed a full one at the handback'
