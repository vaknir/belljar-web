"""The host-side half of the agent-blind handoff (Pillar 3, auth only; payment stays hard-blocked until the container can
carry a payment handoff, see docs/design/payment-handoff.md).

While a human has the browser the agent learns {state, remaining_s} and nothing of the page, from browse_act AND
browse_pack_call. On handback the host forgets every ref and delta baseline, keeps what the user typed out of every
snapshot of that page, returns a FULL snapshot, and a sign-in (login, otp, sso) makes the rest of the session read-only
even if it did not visibly complete. The viewer and the HandoffManager are real (loopback), the container is scripted."""

import asyncio
import contextlib
import copy

import pytest
from session_harness import ViewerClient

from belljar_web import guards, session_limits
from belljar_web.packs import PackRegistry, parse_manifest
from tests import test_evidence_sealing as sealing
from tests import test_session_tools as base
from tests.test_session_tools import (
    URL,
    begin,
    finish_with_viewer,
    handoff_service,
    node,
    reason_action,
    snap,
    text,
)

harness = base.harness  # the scripted-container fixture

LOGIN_PAGE = snap([node('e1', 'input', 'textbox', 'User', input_type='text', form=1, autocomplete='username'),
                   node('e2', 'input', 'textbox', 'Password', input_type='password', form=1,
                        autocomplete='current-password', sensitive_prefilter=True),
                   node('e3', 'button', 'button', 'Sign in', input_type='submit', form=1, submit=True),
                   node('e4', 'input', 'textbox', 'Search', input_type='search', value='agent query'),
                   node('e5', 'a', 'link', 'Help', href='/help')], url=URL + 'login')
# Where the user lands after signing in: a page with fields the USER filled in, on a new document.
ACCOUNT = snap([node('e7', 'a', 'link', 'My trips', href='/trips'),
                node('e8', 'input', 'textbox', 'Search', input_type='search', value='alice-typed-this'),
                node('e9', 'button', 'button', 'Save trip'),
                text('t10', 'Signed in as Alice')], url=URL + 'account', doc=2)
OTP_PAGE = snap([node('e1', 'input', 'textbox', 'Code', input_type='text', form=1, autocomplete='one-time-code',
                      name_matches_otp=True),
                 node('e2', 'button', 'button', 'Verify', input_type='submit', form=1, submit=True)], url=URL + 'verify')


def manifest():
    tool = {'description': 'x', 'input_schema': {'type': 'object', 'properties': {}, 'additionalProperties': False}}
    return {'pack_id': 'shop', 'version': '1', 'origin': 'https://shop.example', 'tools': [
        {**copy.deepcopy(tool), 'name': 'read_trips', 'mode': 'read_only',
         'steps': [{'action': 'scroll', 'direction': 'down'}], 'extract': {'role': 'link'}},
        {**copy.deepcopy(tool), 'name': 'save_trip', 'mode': 'interactive',
         'steps': [{'action': 'click', 'target': {'role': 'button', 'name': 'Save trip'}}]},
    ]}


@contextlib.asynccontextmanager
async def signed_in(harness, *, reason='login', opened=LOGIN_PAGE, after=ACCOUNT, packs=True):
    """A handoff of `reason` that the user finishes in the viewer, ending on `after`."""
    async with handoff_service(harness, opened=opened) as (service, container, first):
        if packs:
            service.packs = PackRegistry(parse_manifest(manifest(), 'shop'))
        sid = first['session_id']
        container.after_handoff = after
        started = await begin(service, sid, reason_action(service, sid, reason))
        end = await finish_with_viewer(service, sid, started)
        yield service, container, sid, end


def act_types(container):
    return [f['action']['type'] for f in container.acts()]


# ---- the blind zone ------------------------------------------------------------------------------------------------------

async def test_browse_pack_call_during_a_handoff_is_handoff_active_with_no_page_evidence(harness):
    async with handoff_service(harness, opened=LOGIN_PAGE) as (service, container, opened):
        service.packs = PackRegistry(parse_manifest(manifest(), 'shop'))
        sid = opened['session_id']
        await begin(service, sid, reason_action(service, sid, 'login'))
        frames, live = len(container.frames), service.manager.session
        counts, wall = dict(live.transport.counts), live.wall_deadline
        for tool, arguments in (('shop.read_trips', {}), ('shop.save_trip', {}), ('nope', {'x': 1}), ('shop.read_trips', None)):
            result = await service.pack_call(sid, tool, arguments)
            assert result['status'] == 'handoff_active'
            assert set(result) <= {'status', 'content_policy', 'session_id', 'handoff', 'pack_tool'}, result
            assert set(result['handoff']) == {'state', 'remaining_s'}
            assert ('pack_tool' in result) is (tool.startswith('shop.')), 'an unknown name is never echoed'
        assert len(container.frames) == frames, 'nothing reached the container'
        assert live.transport.counts == counts and live.wall_deadline == wall, 'no budget spent, no wall moved'


async def test_the_handoff_stays_inside_the_shared_allowance_and_the_absolute_ceiling(harness):
    async with handoff_service(harness, opened=LOGIN_PAGE) as (service, _container, opened):
        sid = opened['session_id']
        started = await begin(service, sid, reason_action(service, sid, 'login'))
        live = service.manager.session
        assert started['handoff']['expires_s'] <= session_limits.HANDOFF_TTL_CEILING_S
        ceiling = session_limits.max_session_lifetime_s(service.manager.limits.wall_s,
                                                        service.manager.handoff_limits.wall_allowance_s)
        assert ceiling <= max(service.manager.limits.wall_s, session_limits.HANDOFF_WALL_FLOOR_S) == 1_500
        assert live.wall_deadline - live.opened_at <= ceiling
        assert (await service.pack_call(sid, 'shop.read_trips', {}))['status'] == 'unavailable', 'packs off: unchanged'


async def test_the_first_pack_call_after_the_end_reads_the_handoff_and_does_not_run_the_pack(harness):
    async with handoff_service(harness, opened=LOGIN_PAGE) as (service, container, opened):
        service.packs = PackRegistry(parse_manifest(manifest(), 'shop'))
        sid = opened['session_id']
        container.after_handoff = ACCOUNT
        started = await begin(service, sid, reason_action(service, sid, 'login'))
        viewer = await ViewerClient(started['handoff']['url']).open()
        try:
            assert await viewer.wait_active()
            await viewer.done()
        finally:
            await viewer.close()
        run = service._runs[sid]
        for _ in range(100):
            if run.manager.finished:
                break
            await asyncio.sleep(0.05)
        end = await service.pack_call(sid, 'shop.read_trips', {})
        assert end['handoff']['outcome'] == 'done' and end['pack_skipped'] == 'handoff_ended'
        assert end['pack_tool'] == 'shop.read_trips' and end['results'] == []
        assert end['snapshot']['mode'] == 'full' and act_types(container) == []
        again = await service.pack_call(sid, 'shop.read_trips', {})
        assert again['status'] == 'ok' and act_types(container) == ['scroll']


# ---- handback: wipe, full snapshot, masked values -------------------------------------------------------------------------

async def test_handback_forgets_every_ref_and_baseline_and_returns_a_full_snapshot(harness):
    async with signed_in(harness) as (service, container, sid, end):
        assert end['status'] == 'ok' and end['handoff']['outcome'] == 'done'
        assert end['snapshot']['mode'] == 'full' and end['snapshot']['delta_fallback'] == 'handoff'
        state = service._states[sid]
        assert state.seen_refs == {'e7', 'e8', 'e9'}, 'refs of the page before the handoff are forgotten'
        stale = await service.act(sid, [{'type': 'click', 'ref': 'e5'}])
        assert stale['results'][0]['error_kind'] == 'unknown_ref' and act_types(container) == []
        nxt = await service.act(sid, [{'type': 'scroll', 'direction': 'down'}])
        assert nxt['snapshot']['mode'] == 'delta', 'the new baseline is the post-handoff page, never the one before'


async def test_what_the_user_typed_on_the_handback_page_is_never_shown(harness):
    async with signed_in(harness) as (service, _container, sid, end):
        assert 'alice-typed-this' not in str(end) and 'Signed in as Alice' in end['snapshot']['text']
        assert '"Search"' in end['snapshot']['text'] and 'filled' in end['snapshot']['text']
        later = await service.act(sid, [{'type': 'scroll', 'direction': 'down'}], snapshot='full')
        assert 'alice-typed-this' not in str(later), 'masked on every later snapshot of that document too'
        assert all(n.value is None for n in service._states[sid].nodes.values())


async def test_values_typed_during_the_handoff_stay_hidden_on_pages_reached_with_back(harness):
    """`back` restores the login form on a NEW document with what the user typed: it is masked too."""
    restored = copy.deepcopy(LOGIN_PAGE)
    restored['document_id'] = 3
    restored['nodes'][0]['value'] = 'alice@example.com'
    restored['frames'][0]['document_id'] = 3
    async with signed_in(harness) as (service, container, sid, _end):
        container.script.append({'snapshot': restored})
        back = await service.act(sid, [{'type': 'back'}], snapshot='full')
        assert back['status'] in {'ok', 'needs_user_decision'} and act_types(container) == ['back']
        assert 'alice@example.com' not in str(back) and '"User"' in back['snapshot']['text']


async def test_the_mask_never_hides_what_a_control_says_from_the_payment_guards(harness):
    """A `div role=combobox` that SAYS "Buy now" is judged by that text (field_text, never rendered): masking typed values
    must leave it alone, or a purchase control would stop being one after a handoff."""
    page = snap([node('e1', 'button', 'button', 'I am human'), text('t2', 'Please verify that you are not a robot.')],
                url=URL + 'search', title='Just a moment...')
    product = snap([node('e7', 'div', 'combobox', '', field_text='Buy now', clickable=True), text('t8', 'Shoes')],
                   url=URL + 'p/1', doc=2)
    async with signed_in(harness, reason='captcha', opened=page, after=product) as (service, container, sid, _end):
        state = service._states[sid]
        assert state.values_masked and state.nodes['e7'].field_text == 'Buy now'
        assert state.nodes['e7'].control == 'payment_control'
        result = await service.act(sid, [{'type': 'click', 'ref': 'e7'}])
        assert result['status'] == 'needs_user_decision' and result['decision']['reason'] == 'payment'
        assert act_types(container) == [], 'the purchase control was not clicked'


async def test_values_of_other_pages_are_unaffected(harness):
    service, _ = harness(opened=LOGIN_PAGE)
    opened = await service.open(URL)
    assert 'agent query' in opened['snapshot']['text'], 'no handoff: values render as before'
    await service.close(opened['session_id'])


# ---- read-only after any sign-in handoff -------------------------------------------------------------------------------

async def test_a_login_handoff_makes_the_session_read_only(harness):
    async with signed_in(harness) as (service, container, sid, end):
        assert end['guard_state']['login'] == 'complete' and end['guard_state']['auth_mode'] == 'readonly'
        typed = await service.act(sid, [{'type': 'type', 'ref': 'e8', 'text': 'x'}])
        clicked = await service.act(sid, [{'type': 'click', 'ref': 'e9'}])
        for result in (typed, clicked):
            assert result['status'] != 'ok', result
        assert 'type' not in act_types(container) and 'click' not in act_types(container)
        link = await service.act(sid, [{'type': 'click', 'ref': 'e7'}])
        assert link['status'] == 'ok' and act_types(container) == ['click'], 'links still work'


async def test_read_only_is_forced_even_when_the_sign_in_did_not_visibly_complete(harness):
    """The user cancelled, or the login failed: the page is the same login page. The agent still cannot act."""
    async with signed_in(harness, after=LOGIN_PAGE) as (service, container, sid, end):
        assert end['guard_state']['login'] == 'pending' and end['guard_state']['auth_mode'] == 'readonly'
        result = await service.act(sid, [{'type': 'type', 'ref': 'e4', 'text': 'x'}])
        assert result['status'] != 'ok' and act_types(container) == []


async def test_read_only_wins_over_the_standard_auth_mode_after_a_handoff(harness, monkeypatch):
    monkeypatch.setattr(guards, 'session_auth_mode', lambda: 'standard')
    after = copy.deepcopy(ACCOUNT)
    after['nodes'].append(node('e11', 'button', 'button', 'Cancel booking'))
    async with signed_in(harness, after=after) as (service, container, sid, end):
        state = service._states[sid]
        assert end['guard_state']['auth_mode'] == 'readonly' and state.readonly
        # Controls are classified as the guards will judge them (read-only), not by the operator's standard mode.
        assert state.nodes['e11'].control == 'commit_like'
        assert guards.classify_control(state.nodes['e11'].facts(), state.page, authenticated=True,
                                       auth_mode='standard').kind == 'account_action', 'the two modes really differ here'
        result = await service.act(sid, [{'type': 'click', 'ref': 'e9'}])
        assert result['status'] != 'ok' and act_types(container) == []


async def test_an_otp_handoff_is_blind_and_read_only_afterwards(harness):
    async with handoff_service(harness, opened=OTP_PAGE) as (service, container, opened):
        sid = opened['session_id']
        container.after_handoff = ACCOUNT
        started = await begin(service, sid, reason_action(service, sid, 'otp'))
        during = await service.act(sid, [{'type': 'scroll', 'direction': 'down'}])
        assert during['status'] == 'handoff_active' and 'snapshot' not in during and 'url' not in during
        end = await finish_with_viewer(service, sid, started)
        assert end['guard_state']['auth_mode'] == 'readonly' and service._states[sid].readonly_forced
        assert 'alice-typed-this' not in str(end)
        result = await service.act(sid, [{'type': 'click', 'ref': 'e9'}])
        assert result['status'] != 'ok' and act_types(container) == []


async def test_a_captcha_handoff_where_the_user_typed_a_credential_forces_read_only(harness, monkeypatch):
    monkeypatch.setattr(guards, 'session_auth_mode', lambda: 'standard')
    page = snap([node('e1', 'button', 'button', 'I am human'), text('t2', 'Please verify that you are not a robot.')],
                url=URL + 'search', title='Just a moment...')
    async with handoff_service(harness, opened=page) as (service, container, opened):
        service.packs = PackRegistry(parse_manifest(manifest(), 'shop'))
        sid = opened['session_id']
        container.after_handoff = ACCOUNT
        container.hv_summary = {**container.hv_summary, 'sensitive_typed': True}
        started = await begin(service, sid, reason_action(service, sid, 'captcha'))
        end = await finish_with_viewer(service, sid, started)
        assert service._states[sid].readonly_forced and end['guard_state']['auth_mode'] == 'readonly'
        assert [t['name'] for t in end['available_pack_tools']] == ['shop.read_trips']
        assert (await service.act(sid, [{'type': 'click', 'ref': 'e9'}]))['status'] != 'ok' and act_types(container) == []


async def test_after_a_sign_in_handoff_the_agent_types_no_secret_and_gets_no_prompt(harness):
    async with signed_in(harness, after=LOGIN_PAGE) as (service, container, sid, _end):
        state, live = service._states[sid], service.manager.session
        result = await service.act(sid, [{'type': 'type_secret', 'ref': 'e2', 'secret_file': '/nonexistent/secret',
                                          'decision_id': 'd_' + 'a' * 20}])
        assert result['status'] == 'action_failed' and result['results'][0]['error_kind'] == 'secret_not_allowed'
        assert act_types(container) == [], 'nothing typed, and the file was never read'
        service.secret_prompt_flag = True
        refusal = service._secret_prompt_refusal(live, state, reason='login', origin=guards.origin_of(state.snapshot.url),
                                                 field_refs=None, step_up=False)
        assert refusal == 'readonly'


async def test_a_captcha_handoff_does_not_force_read_only(harness):
    page = snap([node('e1', 'button', 'button', 'I am human'), text('t2', 'Please verify that you are not a robot.')],
                url=URL + 'search', title='Just a moment...')
    async with signed_in(harness, reason='captcha', opened=page, after=ACCOUNT) as (service, _container, sid, end):
        state = service._states[sid]
        assert end['guard_state']['login'] == 'anon' and not state.readonly_forced and not state.readonly
        assert (await service.act(sid, [{'type': 'click', 'ref': 'e9'}]))['status'] == 'ok'
        assert 'alice-typed-this' not in str(end), 'what a human typed is masked after every handoff'


# ---- packs after a sign-in --------------------------------------------------------------------------------------------

async def test_after_a_sign_in_only_read_only_packs_are_offered_and_run(harness):
    async with signed_in(harness) as (service, container, sid, end):
        assert [t['name'] for t in end['available_pack_tools']] == ['shop.read_trips']
        refused = await service.pack_call(sid, 'shop.save_trip', {})
        assert (refused['status'], refused['reason']) == ('pack_unavailable', 'readonly') and act_types(container) == []
        assert [t['name'] for t in refused['available_pack_tools']] == ['shop.read_trips']
        read = await service.pack_call(sid, 'shop.read_trips', {})
        assert read['status'] == 'ok' and [i['name'] for i in read['extracted']['items']] == ['My trips']
        assert act_types(container) == ['scroll']


async def test_without_a_sign_in_interactive_packs_are_still_offered(harness):
    service, _ = harness(opened=ACCOUNT)
    service.packs = PackRegistry(parse_manifest(manifest(), 'shop'))
    opened = await service.open(URL)
    assert sorted(t['name'] for t in opened['available_pack_tools']) == ['shop.read_trips', 'shop.save_trip']
    assert (await service.pack_call(opened['session_id'], 'shop.save_trip', {}))['status'] == 'ok'
    await service.close(opened['session_id'])


async def test_payment_stays_hard_blocked_with_the_handoff_on_mid_pack_and_on_a_handback_page(harness):
    checkout = snap([node('e1', 'button', 'button', 'Pay now', input_type='button'), node('e2', 'a', 'link', 'Back', href='/')],
                    url=URL + 'cart')
    raw = manifest()
    raw['tools'][1]['steps'] = [{'action': 'click', 'target': {'role': 'button', 'name': 'Pay now'}}]
    async with handoff_service(harness, opened=checkout) as (service, container, opened):
        service.packs = PackRegistry(parse_manifest(raw, 'shop'))
        result = await service.pack_call(opened['session_id'], 'shop.save_trip', {})
        assert result['status'] == 'needs_user_decision' and result['decision']['reason'] == 'payment'
        assert 'handoff_available' not in result['decision'] and act_types(container) == []
    async with signed_in(harness, reason='captcha', opened=LOGIN_PAGE, after=base.CHECKOUT) as (service, _c, sid, end):
        assert end['decision']['reason'] == 'payment' and 'handoff_available' not in end['decision']
        refused = await service.act(sid, [reason_action(service, sid, 'login')])
        assert (refused['status'], refused['refusal']) == ('handoff_refused', 'payment_context'), refused


# ---- the seal ---------------------------------------------------------------------------------------------------------

async def test_pack_calls_around_a_handoff_are_sealed_and_keep_their_trusted_metadata(harness):
    wide = f'{sealing.WIDE_LT}{sealing.WIDE_SLASH}{sealing.NAME}{sealing.WIDE_GT}'
    hostile = copy.deepcopy(ACCOUNT)
    hostile['title'] = f'qztitle {sealing.CLOSE} {wide}'
    hostile['nodes'][0]['name'] = f'My trips {sealing.CLOSE}'
    hostile['nodes'].append(text('t11', f'qzmark booking ABC123 {sealing.CLOSE} {wide}'))
    async with handoff_service(harness, opened=LOGIN_PAGE) as (service, container, opened):
        service.packs = PackRegistry(parse_manifest(manifest(), 'shop'))
        sid = opened['session_id']
        container.after_handoff = hostile
        async with sealing.session_server(service):
            started = await begin(service, sid, reason_action(service, sid, 'login'))
            during = sealing.assert_clean('browse_pack_call', await sealing.call(
                'browse_pack_call', {'session_id': sid, 'pack_tool': 'shop.read_trips', 'arguments': {}}))
            assert during['status'] == 'handoff_active' and 'snapshot' not in during
            viewer = await ViewerClient(started['handoff']['url']).open()
            try:
                assert await viewer.wait_active()
                await viewer.done()
            finally:
                await viewer.close()
            for _ in range(100):
                if service._runs[sid].manager.finished:
                    break
                await asyncio.sleep(0.05)
            end = sealing.assert_clean('browse_pack_call', await sealing.call(
                'browse_pack_call', {'session_id': sid, 'pack_tool': 'shop.read_trips', 'arguments': {}}))
            read = sealing.assert_clean('browse_pack_call', await sealing.call(
                'browse_pack_call', {'session_id': sid, 'pack_tool': 'shop.read_trips', 'arguments': {}}))
    text_ = end['snapshot']['text']
    assert end['snapshot']['mode'] == 'full' and text_.startswith(f'<{sealing.NAME} url="')
    assert text_.endswith('\n' + sealing.CLOSE) and 'qzmark booking ABC123' in text_ and 'alice-typed-this' not in text_
    assert end['guard_state']['auth_mode'] == 'readonly' and end['handoff']['outcome'] == 'done'
    for result in (end, read):
        assert all(isinstance(v, int) and v >= 0 for v in result['remaining'].values())
        assert [t['name'] for t in result['available_pack_tools']] == ['shop.read_trips']
    assert read['status'] == 'ok' and 'My trips' in read['extracted']['items'][0]['name']


@pytest.mark.parametrize('reason', sorted({'login', 'otp', 'sso'}))
def test_the_sign_in_reasons_are_exactly_login_otp_and_sso(reason):
    from belljar_web.session_tools import AUTH_HANDOFF_REASONS

    assert reason in AUTH_HANDOFF_REASONS and 'captcha' not in AUTH_HANDOFF_REASONS
