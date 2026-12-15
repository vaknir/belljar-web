"""Round 3: the explicit login state machine (anon -> pending -> complete), spec 15.

Guards-level matrices plus host flows against the scripted fake container. Every test names the review finding
it pins (F1..F7 are the security re-review's probes); each fails without its fix (mutation-checked).
"""

# ruff: noqa: F811  (the imported fixtures are used by name)
import asyncio
import json

import pytest
from test_session_tools import (  # noqa: F401  (fixtures)
    HOME2,
    URL,
    harness,
    node,
    secret,
    secrets_dir,
    snap,
    text,
)

from belljar_web import guards, human_step
from belljar_web.secret_scrub import SecretScrubber, scrub_snapshot
from belljar_web.snapshot import Icon, validate_snapshot

QUIET = {'name_matches_payment': False, 'name_matches_otp': False}
ANON, PENDING, COMPLETE = guards.LOGIN_ANON, guards.LOGIN_PENDING, guards.LOGIN_COMPLETE


def facts(ref, tag, role, name, **kw):
    return {'ref': ref, **QUIET, 'tag': tag, 'role': role, 'name': name, **kw}


def cred_page(state, *, button='Continue', action=None, field='password', url='https://www.shop.com/en/account',
              button_type='submit', extra=(), fresh=True):
    """One form: a password (or one-time-code) field and one button. `extra` adds fields to the same form. `fresh`: a
    secret was typed into the form since its last login window (the host's `secret_forms`)."""
    if field == 'password':
        entry = facts('e1', 'input', 'textbox', 'Password', input_type='password', form='f0:1',
                      autocomplete='current-password', sensitive_prefilter=True)
    else:
        entry = facts('e1', 'input', 'textbox', 'Code', input_type='text', form='f0:1',
                      autocomplete='one-time-code', maxlength=6)
    submit = facts('e2', 'button', 'button', button, input_type=button_type, form='f0:1', submit=button_type == 'submit',
                   **({'form_action': action} if action else {}))
    return guards.prepare_page({'url': url, 'site': 'shop.com', 'authenticated': state != ANON, 'login_state': state,
                                'secret_forms': frozenset({(None, 'f0:1')}) if fresh else frozenset(),
                                'frame_hosts': [], 'nodes': [entry, submit, *extra]})


def click(page, ref='e2', mode='readonly'):
    target = next(n for n in page['nodes'] if n['ref'] == ref)
    return guards.evaluate_action({'type': 'click', 'ref': ref}, target, page, auth_mode=mode)


# ---- F4: neutral wording never matters before the login is complete -------------------------------------

@pytest.mark.parametrize('state', [ANON, PENDING])
@pytest.mark.parametrize('field', ['password', 'otp'])
@pytest.mark.parametrize('button', ['Submit', 'Confirm', 'Send code', 'Continue', 'Verify', 'Log in', 'Next', 'OK'])
@pytest.mark.parametrize('action', [None, '/login/confirm', '/otp/verify', '/session/complete'])
def test_f4_neutral_button_wording_and_neutral_action_addresses_are_login_forms(state, field, button, action):
    page = cred_page(state, button=button, action=action, field=field)
    decision = click(page)
    assert decision.ok and decision.login_submit and not decision.commit_guard, (button, action)
    enter = guards.evaluate_action({'type': 'press', 'key': 'Enter', 'ref': 'e1'}, page['nodes'][0], page,
                                   auth_mode='readonly')
    assert enter.ok and enter.login_submit


# ---- F1 / F7: no exemption of any kind once the login is complete -----------------------------------------

@pytest.mark.parametrize('button', ['View trip details', 'Show seat map', 'Save', 'Apply', 'Next', 'Show password',
                                    'Submit', 'Verify'])
@pytest.mark.parametrize('button_type', ['button', 'submit'])
def test_f1_f7_after_login_every_button_in_a_credential_form_is_judged_like_any_authenticated_action(button, button_type):
    page = cred_page(COMPLETE, button=button, button_type=button_type, field='password')
    readonly = click(page)
    assert readonly.status == 'needs_user_decision' and readonly.reason == 'account_action' and not readonly.login_submit
    standard = click(page, mode='standard')
    assert not standard.login_submit
    assert (standard.ok and standard.commit_guard) or standard.status == 'needs_user_decision', 'guarded or refused'
    enter = guards.evaluate_action({'type': 'press', 'key': 'Enter', 'ref': 'e1'}, page['nodes'][0], page,
                                   auth_mode='readonly')
    assert not enter.ok and not enter.login_submit, 'Enter in a step-up field is refused too'


def test_f1_the_very_same_page_before_the_login_completes_is_a_login_form():
    for state in (ANON, PENDING):
        decision = click(cred_page(state, button='View trip details', button_type='button'))
        assert decision.ok and decision.login_submit
    assert click(cred_page(COMPLETE, button='View trip details', button_type='button')).reason == 'account_action'


def test_f3_a_second_code_form_after_the_login_is_a_step_up_whatever_its_button_says():
    page = cred_page(COMPLETE, button='Verify', field='otp', url='https://www.shop.com/manage/ABC123')
    assert guards.is_step_up_member(page['nodes'][1], page) and guards.has_credential_form(page)
    assert click(page).reason == 'account_action'
    assert not guards.is_step_up_member(cred_page(PENDING, field='otp')['nodes'][1], cred_page(PENDING, field='otp'))


# ---- rule 5 / spec 15.3: a clear account or payment ACTION is never a login form ---------------------------

@pytest.mark.parametrize('state', [ANON, PENDING])
@pytest.mark.parametrize('action', ['/do-cancel', '/cancelBooking', '/account/redeem', '/upgrade', '/api/v1/refund',
                                    '/manage/CancelTrip', '/delete_account', '/transfer-miles', '/oneclick'])
def test_rule5_a_neutral_label_with_a_clear_action_address_is_an_account_action(state, action):
    decision = click(cred_page(state, button='Verify', action=action))
    assert decision.status == 'needs_user_decision' and decision.reason == 'account_action', action
    assert not decision.login_submit


@pytest.mark.parametrize('state', [ANON, PENDING])
@pytest.mark.parametrize('label', ['Cancel booking', 'Confirm cancellation', 'Delete account', 'Upgrade now',
                                   'Redeem miles', 'Transfer'])
def test_rule5_a_clear_label_with_a_neutral_action_is_an_account_action(state, label):
    decision = click(cred_page(state, button=label, action='/session'))
    assert decision.status == 'needs_user_decision' and decision.reason in {'account_action', 'payment'}, label
    assert not decision.login_submit


def test_rule5_a_form_without_an_action_posts_to_the_page_itself():
    cancelling = cred_page(PENDING, button='Verify', url='https://www.shop.com/manage/cancel-booking')
    assert click(cancelling).reason == 'account_action'
    assert click(cred_page(PENDING, button='Verify', url='https://www.shop.com/en/book')).login_submit


# ---- an extra personal-data form with a password field is no login form --------------------------------------

def test_a_password_field_next_to_phone_and_name_fields_does_not_make_a_contact_form_a_login_form():
    extra = (facts('e3', 'input', 'textbox', 'Phone', input_type='tel', form='f0:1'),
             facts('e4', 'input', 'textbox', 'Email', input_type='email', form='f0:1', autocomplete='email'))
    page = cred_page(ANON, button='Continue', extra=extra, url='https://www.shop.com/en/welcome')
    decision = click(page, mode='standard')
    assert not decision.login_submit and decision.ok and decision.commit_guard
    login = cred_page(ANON, button='Continue', extra=(facts('e3', 'input', 'textbox', 'Email', input_type='email',
                                                           form='f0:1', autocomplete='username'),))
    assert click(login).login_submit, 'username/e-mail + password is the ordinary login'


# ---- rule 4: the login_submit flag only for a submit click, Enter, or type_secret ----------------------------

def test_rule4_login_submit_is_set_only_for_submit_enter_and_type_secret():
    username = facts('e0', 'input', 'textbox', 'Email', input_type='email', form='f0:1', autocomplete='username')
    page = cred_page(ANON, button='Sign in', extra=(username,))
    nodes = {n['ref']: n for n in page['nodes']}

    def flag(action, ref):
        return guards.evaluate_action(action, nodes[ref], page, auth_mode='standard').login_submit

    assert flag({'type': 'click', 'ref': 'e2'}, 'e2') is True
    assert flag({'type': 'press', 'key': 'Enter', 'ref': 'e0'}, 'e0') is True
    assert flag({'type': 'type', 'ref': 'e0', 'text': 'a@b.c', 'submit': True}, 'e0') is True
    assert flag({'type': 'type', 'ref': 'e0', 'text': 'a@b.c'}, 'e0') is False, 'plain typing never'
    assert flag({'type': 'select', 'ref': 'e0', 'option': 'x'}, 'e0') is False
    assert flag({'type': 'press', 'key': 'Tab', 'ref': 'e0'}, 'e0') is False
    store = guards.DecisionStore()
    issued = store.issue(session_id='s_1', reason='login', origin='https://www.shop.com',
                         field_refs={'password': 'e1', 'username': 'e0'})
    grant = store.check(issued['decision_id'], session_id='s_1', ref='e1', origin='https://www.shop.com')
    secret_step = guards.evaluate_action({'type': 'type_secret', 'ref': 'e1'}, nodes['e1'], page, grant=grant)
    assert secret_step.ok and secret_step.login_submit
    # a click on something that is not in a credential form is never a login submit
    other = facts('e7', 'button', 'button', 'Search', input_type='button', form='f0:9')
    page2 = cred_page(ANON, extra=(other,))
    assert guards.evaluate_action({'type': 'click', 'ref': 'e7'}, other, page2, auth_mode='standard').login_submit is False


def test_rule4_probe3_typing_into_a_contact_form_then_a_login_username_arms_and_drops_nothing():
    """probe3: the contact form's typing is guarded; typing the login username must not carry login_submit (which
    would disarm that guard at the container)."""
    contact = [facts('c1', 'input', 'textbox', 'Your name', input_type='text', form='f0:1', autocomplete='name'),
               facts('c2', 'input', 'textbox', 'Email', input_type='email', form='f0:1', autocomplete='email'),
               facts('c3', 'button', 'button', 'Send', input_type='submit', form='f0:1', submit=True)]
    login = [facts('l1', 'input', 'textbox', 'Email', input_type='email', form='f0:2', autocomplete='username'),
             facts('l2', 'input', 'textbox', 'Password', input_type='password', form='f0:2',
                   autocomplete='current-password', sensitive_prefilter=True),
             facts('l3', 'button', 'button', 'Sign in', input_type='submit', form='f0:2', submit=True)]
    page = guards.prepare_page({'url': 'https://www.shop.com/contact', 'site': 'shop.com', 'authenticated': False,
                                'frame_hosts': [], 'nodes': contact + login})
    typed_contact = guards.evaluate_action({'type': 'type', 'ref': 'c2', 'text': 'a@b.c'}, contact[1], page)
    assert typed_contact.ok and typed_contact.commit_guard and not typed_contact.login_submit
    typed_user = guards.evaluate_action({'type': 'type', 'ref': 'l1', 'text': 'a@b.c'}, login[0], page)
    assert typed_user.ok and not typed_user.login_submit, 'plain typing of the username disarms nothing'
    send = guards.evaluate_action({'type': 'click', 'ref': 'c3'}, contact[2], page)
    assert not send.login_submit, 'the contact submit is never a login submit'


# ---- state machine mechanics --------------------------------------------------------------------------------

def test_login_state_defaults_and_the_old_authenticated_flag():
    assert guards.login_state({}) == ANON
    assert guards.login_state({'authenticated': True}) == PENDING
    assert guards.login_state({'authenticated': True, 'login_state': COMPLETE}) == COMPLETE
    assert guards.login_state({'login_state': 'bogus'}) == ANON


LOGIN_PAGE = snap([node('e1', 'input', 'textbox', 'User', input_type='text', form=1, autocomplete='username'),
                   node('e2', 'input', 'textbox', 'Password', input_type='password', form=1,
                        autocomplete='current-password', sensitive_prefilter=True),
                   node('e3', 'button', 'button', 'Submit', input_type='submit', form=1, submit=True)],
                  url=URL + 'login')
OTP_AFTER = snap([node('e1', 'input', 'textbox', 'Code', input_type='text', form=1, autocomplete='one-time-code',
                       maxlength=6, sensitive_prefilter=True),
                  node('e2', 'button', 'button', 'Confirm', input_type='submit', form=1, submit=True)],
                 url=URL + 'login/code', doc=2)
ACCOUNT = snap([node('e9', 'a', 'link', 'Manage ABC123', href='/manage/ABC123'),
                node('e10', 'a', 'link', 'My trips', href='/trips'), text('t1', 'Welcome back')],
               url=URL + 'account', doc=3)
MANAGE = snap([node('e1', 'input', 'textbox', 'Verification code', input_type='text', form=1,
                    autocomplete='one-time-code', maxlength=6, sensitive_prefilter=True),
               node('e2', 'button', 'button', 'Verify', input_type='submit', form=1, submit=True),
               node('e3', 'button', 'button', 'Show code', input_type='button', form=1)],
              url=URL + 'manage/ABC123', doc=4)


async def login_step(service, sid, decision, directory, name, value, ref_key, submit_ref):
    return await service.act(sid, [
        {'type': 'type_secret', 'ref': decision['field_refs'][ref_key],
         'secret_file': secret(directory, name, value), 'decision_id': decision['decision_id']},
        {'type': 'click', 'ref': submit_ref}], snapshot='full')


async def test_the_legit_flow_end_to_end(harness, secrets_dir):
    """username/password -> code form -> account page (complete) -> read-only browsing -> the next code form is a
    step-up the user must approve -> the cancellation button is still an account_action."""
    service, container = harness(opened=LOGIN_PAGE, script=[{}, {'snapshot': OTP_AFTER}, {}, {'snapshot': ACCOUNT},
                                                            {'snapshot': HOME2}, {'snapshot': MANAGE}, {}, {}])
    opened = await service.open(URL + 'login')
    sid, d = opened['session_id'], opened['decision']
    state = service._states[sid]
    assert state.login == ANON and d['reason'] == 'login' and 'step_up' not in d
    first = await login_step(service, sid, d, secrets_dir, 'p', 'Correct-Horse-9', 'password', 'e3')
    assert first['status'] == 'needs_user_decision' and first['decision']['reason'] == 'otp', first
    assert 'step_up' not in first['decision'], 'a second factor before the login completes is the login'
    assert state.login == PENDING
    code = first['decision']
    second = await service.act(sid, [
        {'type': 'type_secret', 'ref': code['field_refs']['otp'], 'secret_file': secret(secrets_dir, 'o', '482913'),
         'decision_id': code['decision_id']},
        {'type': 'click', 'ref': 'e2'}], snapshot='full')
    assert second['status'] == 'ok', second
    assert state.login == COMPLETE, 'the account page has no credential form and the document moved'
    frames = container.acts()
    assert [(f['action']['type'], f.get('login_submit') is True) for f in frames] == [
        ('type_secret', True), ('click', True), ('type_secret', True), ('click', True)]
    browse = await service.act(sid, [{'type': 'click', 'ref': 'e10'}])
    assert browse['status'] == 'ok' and container.acts()[-1].get('commit_guard') is True
    assert 'login_submit' not in container.acts()[-1]
    # the next page asks for a code: a step-up, decided by the user
    stepped = await service.act(sid, [{'type': 'click', 'ref': 'e9'}], snapshot='full')
    assert stepped['status'] == 'needs_user_decision' and stepped['decision']['reason'] == 'otp'
    assert stepped['decision']['step_up'] is True and 'step-up confirmation' in stepped['decision']['message']
    approved = stepped['decision']
    typed = await service.act(sid, [{'type': 'type_secret', 'ref': approved['field_refs']['otp'],
                                     'secret_file': secret(secrets_dir, 'o2', '551177'),
                                     'decision_id': approved['decision_id']}], snapshot='full')
    assert typed['status'] == 'ok', 'the user-approved code can be typed'
    assert 'login_submit' not in container.acts()[-1], 'a step-up code is never a login submit'
    verify = await service.act(sid, [{'type': 'click', 'ref': 'e2'}])
    assert verify['status'] == 'needs_user_decision' and verify['decision']['reason'] == 'account_action'
    assert verify['decision'].get('step_up') is True, 'a control inside a step-up form says so'
    assert len(container.acts()) == 7, 'the Verify click never reached the container'


@pytest.mark.parametrize('label', ['Submit', 'Confirm', 'Send code', 'Continue', 'Verify'])
async def test_f4_neutral_wording_logins_complete_end_to_end(harness, secrets_dir, label):
    page = snap([node('e1', 'input', 'textbox', 'Password', input_type='password', form=1,
                      autocomplete='current-password', sensitive_prefilter=True),
                 node('e2', 'button', 'button', label, input_type='submit', form=1, submit=True,
                      form_action='/login/confirm')], url=URL + 'login')
    service, container = harness(opened=page, script=[{}, {'snapshot': ACCOUNT}])
    opened = await service.open(URL + 'login')
    sid, d = opened['session_id'], opened['decision']
    done = await service.act(sid, [
        {'type': 'type_secret', 'ref': 'e1', 'secret_file': secret(secrets_dir, 'p', 'Correct-Horse-9'),
         'decision_id': d['decision_id']},
        {'type': 'click', 'ref': 'e2'}])
    assert done['status'] == 'ok', (label, done)
    assert container.acts()[-1].get('login_submit') is True
    assert service._states[sid].login == COMPLETE


# ---- advance_login ----------------------------------------------------------------------------------------

async def test_pending_stays_pending_until_the_page_moves_and_the_form_is_gone(harness, secrets_dir):
    wrong = snap(LOGIN_PAGE['nodes'] + [text('t9', 'Wrong password')], url=URL + 'login?error=1', doc=2)
    spa = snap([text('t1', 'Signing you in...')], url=URL + 'login', doc=1)  # the form is gone, the page did not move
    # every attempt is: type_secret (script entry) + click (script entry)
    service, _ = harness(opened=LOGIN_PAGE, script=[{}, {'snapshot': spa}, {'snapshot': LOGIN_PAGE}, {}, {'snapshot': wrong}, {}, {'snapshot': ACCOUNT}])
    opened = await service.open(URL + 'login')
    sid, d = opened['session_id'], opened['decision']
    state = service._states[sid]

    async def attempt(decision, name, page_snap):
        return await service.act(sid, [
            {'type': 'type_secret', 'ref': 'e2', 'secret_file': secret(secrets_dir, name, 'pw-' + name),
             'decision_id': decision['decision_id']},
            {'type': 'click', 'ref': 'e3'}])

    first = await attempt(d, 'a', spa)
    assert state.login == PENDING, 'the form is gone but nothing moved (same document, same address): not complete yet'
    assert first['status'] == 'ok'
    back = await service.act(sid, [{'type': 'scroll', 'direction': 'down'}])  # the form is back (same document)
    assert state.login == PENDING and back['decision']['reason'] == 'login' and 'step_up' not in back['decision']
    retry = await attempt(back['decision'], 'b', wrong)
    assert state.login == PENDING, 'the page moved but the login form is back: a wrong password, not a login'
    assert retry['status'] == 'needs_user_decision' and retry['decision']['reason'] == 'login'
    assert 'step_up' not in retry['decision']
    final = await attempt(retry['decision'], 'c', ACCOUNT)
    assert final['status'] == 'ok' and state.login == COMPLETE
    again = await service.act(sid, [{'type': 'scroll', 'direction': 'down'}])
    assert again['status'] == 'ok' and state.login == COMPLETE, 'complete never goes back'


# ---- the session ends by itself: plaintext secrets and state go with it --------------------------------------

async def logged_in(service, secrets_dir, value='Sup3r-Secret-pw'):
    opened = await service.open(URL + 'login')
    sid, d = opened['session_id'], opened['decision']
    await service.act(sid, [{'type': 'type_secret', 'ref': 'e2', 'secret_file': secret(secrets_dir, 'p', value),
                             'decision_id': d['decision_id']}])
    assert service.scrubber and sid in service._states
    service._decision(service.manager.get(sid), service._states[sid], 'login')  # a live decision to be cleared
    assert len(service.decisions) >= 1
    return sid


async def test_idle_expiry_clears_the_scrubber_state_and_decisions(harness, secrets_dir):
    service, _ = harness(opened=LOGIN_PAGE, idle_s=1)
    sid = await logged_in(service, secrets_dir)
    for _ in range(60):
        if service.manager.session is None:
            break
        await asyncio.sleep(0.1)
    assert service.manager.session is None
    assert not service.scrubber, 'plaintext secrets are gone the moment the session expired by itself'
    assert sid not in service._states and len(service.decisions) == 0, 'state and decisions are dropped too'


async def test_container_crash_clears_the_scrubber(harness, secrets_dir):
    service, container = harness(opened=LOGIN_PAGE)
    sid = await logged_in(service, secrets_dir)
    container.close()  # the container exits on its own
    for _ in range(60):
        if service.manager.session is None:
            break
        await asyncio.sleep(0.1)
    assert service.manager.session is None and not service.scrubber and sid not in service._states
    assert len(service.decisions) == 0


async def test_manager_shutdown_clears_the_scrubber(harness, secrets_dir):
    service, _ = harness(opened=LOGIN_PAGE)
    sid = await logged_in(service, secrets_dir)
    await service.manager.shutdown()
    assert not service.scrubber and sid not in service._states and len(service.decisions) == 0


async def test_a_second_cancel_during_the_protected_terminate_still_forgets(harness, secrets_dir):
    service, container = harness(opened=LOGIN_PAGE)
    opened = await service.open(URL + 'login')
    sid, d = opened['session_id'], opened['decision']
    gate = asyncio.Event()
    original = container.write

    def slow(data):
        message = json.loads(data)
        if message['op'] == 'act':
            container.frames.append(message)
            return  # never answers: the call hangs until cancelled
        original(data)

    container.write = slow
    live = service.manager.get(sid)
    real_terminate = live.transport.terminate

    async def slow_terminate(reason):
        await gate.wait()  # the protected terminate takes a while
        await real_terminate(reason)

    live.transport.terminate = slow_terminate
    task = asyncio.create_task(service.act(sid, [{'type': 'type_secret', 'ref': 'e2',
                                                  'secret_file': secret(secrets_dir, 'p', 'Sup3r-Secret-pw'),
                                                  'decision_id': d['decision_id']}]))
    await asyncio.sleep(0.2)
    assert service.scrubber
    task.cancel()
    await asyncio.sleep(0.05)
    task.cancel()  # a SECOND cancel lands while terminate is still running
    with pytest.raises(asyncio.CancelledError):
        await task
    assert not service.scrubber and sid not in service._states, 'forgotten although terminate was interrupted'
    assert len(service.decisions) == 0
    gate.set()
    await asyncio.sleep(0.1)


# ---- icon names and hints ------------------------------------------------------------------------------------

def test_icon_names_and_hints_built_from_a_typed_secret_are_scrubbed_host_side():
    secret_value = 'Correct-Horse-9'
    raw = snap([node('e1', 'button', 'button', 'Help')], url=URL)
    raw['nodes'][0]['icons'] = [{'name': f'logo {secret_value}', 'hint': ['icon-correct-horse-9', 'arrow-right']},
                                {'name': '', 'hint': ['pay-correct-horse-9-card']}]
    parsed = validate_snapshot(raw)
    assert any('correct-horse-9' in h for icon in parsed.nodes[0].icons for h in icon.hints)
    scrubber = SecretScrubber()
    scrubber.add(secret_value)
    clean = scrub_snapshot(parsed, scrubber)
    dump = json.dumps([(i.name, list(i.hints)) for i in clean.nodes[0].icons]).lower()
    assert 'correct' not in dump and 'horse' not in dump, dump
    assert 'arrow-right' in dump, 'unrelated hints are kept'
    assert isinstance(clean.nodes[0].icons[0], Icon)


def test_icon_hint_cut_at_32_characters_is_still_caught():
    secret_value = 'zebra-quartz-juniper-mango-vivid-47'
    scrubber = SecretScrubber()
    scrubber.add(secret_value)
    token = ('icon-' + 'zebra-quartz-juniper-mango-vivid-47')[:32].rstrip('-')
    assert scrubber.scrub_hint(token) == 'redacted'
    assert scrubber.scrub_hint('arrow-right') == 'arrow-right'


async def test_end_listeners_run_once_per_session_and_a_failing_one_changes_nothing(harness):
    service, container = harness(opened=LOGIN_PAGE)
    calls = []

    def boom(session_id, reason):
        calls.append((session_id, reason))
        raise RuntimeError('listener bug')

    service.manager.add_end_listener(boom)
    opened = await service.open(URL + 'login')
    sid = opened['session_id']
    closed = await service.close(sid)
    assert closed['status'] == 'closed'
    assert calls == [(sid, 'closed')], calls
    assert service.manager.session is None and container.returncode is not None
    assert (await service.close(sid))['already_expired'] is False  # idempotent, and no second call
    assert len(calls) == 1


@pytest.mark.parametrize('path', ['/login/confirm', '/en/review/signin', '/order/login', '/account/summary'])
def test_f4_a_login_form_on_an_address_that_reads_like_a_funnel_step_is_still_a_login(path):
    page = cred_page(ANON, button='Log in', url='https://www.shop.com' + path)
    decision = click(page, mode='standard')
    assert decision.ok and decision.login_submit, (path, decision)
    other = facts('e9', 'button', 'button', 'Continue', input_type='submit', form='f0:9', submit=True)
    page2 = guards.prepare_page({'url': 'https://www.shop.com' + path, 'site': 'shop.com', 'authenticated': False,
                                 'frame_hosts': [], 'nodes': [*page['nodes'], other]})
    funnel = guards.evaluate_action({'type': 'click', 'ref': 'e9'}, other, page2)
    assert funnel.status == 'needs_user_decision' and funnel.reason == 'unverified_control', 'a plain submit stays refused'


async def test_a_step_up_is_flagged_even_when_secure_entry_is_not_enabled(harness, monkeypatch):
    monkeypatch.delenv('BELLJAR_SECRET_DIR', raising=False)
    service, _ = harness(opened=OTP_AFTER)
    opened = await service.open(URL + 'login/code')
    sid = opened['session_id']
    assert 'step_up' not in opened['decision']
    service._states[sid].login = COMPLETE
    again = await service.act(sid, [{'type': 'scroll', 'direction': 'down'}])
    assert again['decision']['reason'] == 'otp' and again['decision']['step_up'] is True
    assert 'NOT ask' in again['decision']['message'] or 'Do NOT' in again['decision']['message']


@pytest.mark.parametrize('state', [ANON, PENDING])
def test_rule5_typing_a_secret_into_a_cancellation_form_is_not_a_login_submit(state):
    """The flag decides whether the container opens a login window: never for a form that cancels something; and
    (round 4, blocker B) that secret still runs under the commit guard in EVERY state: OTP inputs auto-submit."""
    page = cred_page(state, button='Verify', action='/do-cancel', field='otp')
    store = guards.DecisionStore()
    issued = store.issue(session_id='s_1', reason='otp', origin='https://www.shop.com', field_refs={'otp': 'e1'})
    grant = store.check(issued['decision_id'], session_id='s_1', ref='e1', origin='https://www.shop.com')
    step = guards.evaluate_action({'type': 'type_secret', 'ref': 'e1'}, page['nodes'][0], page, grant=grant)
    assert step.ok and not step.login_submit and step.commit_guard
    neutral = cred_page(state, button='Verify', action='/otp/verify', field='otp')
    grant2 = store.check(issued['decision_id'], session_id='s_1', ref='e1', origin='https://www.shop.com')
    ok = guards.evaluate_action({'type': 'type_secret', 'ref': 'e1'}, neutral['nodes'][0], neutral, grant=grant2)
    assert ok.login_submit and not ok.commit_guard


# ================================================================ handoff transitions (addendum 2.3, H4)

from test_session_tools import (
    CAPTCHA_PAGE,
    CAPTCHA_PASSED,
    OTP_PAGE,
    begin,
    finish_with_viewer,
    handoff_service,
)


async def handoff_login(harness, opened_page, after, *, reason=None, summary=None):
    async with handoff_service(harness, opened=opened_page) as (service, container, opened):
        sid = opened['session_id']
        state = service._states[sid]
        before = state.login
        container.after_handoff = after
        container.hv_summary = {**container.hv_summary, **(summary or {})}
        action = ({'type': 'handoff', 'decision_id': opened['decision']['decision_id']} if reason is None
                  else {'type': 'handoff', 'reason': reason})
        started = await begin(service, sid, action)
        at_start = state.login
        mark = state.login_mark
        end = await finish_with_viewer(service, sid, started)
        return before, at_start, mark, state.login, end


async def test_a_login_handoff_is_pending_at_its_start_and_complete_once_the_page_moved_without_a_credential_form(harness):
    before, at_start, mark, after, end = await handoff_login(harness, LOGIN_PAGE, ACCOUNT)
    assert (before, at_start, after) == (ANON, PENDING, COMPLETE)
    assert mark == (LOGIN_PAGE['document_id'], LOGIN_PAGE['url']), 'the page the handoff started on'
    assert end['guard_state']['login'] == 'complete' and end['status'] == 'ok'


async def test_an_otp_handoff_follows_the_same_rule(harness):
    before, at_start, _, after, end = await handoff_login(harness, OTP_PAGE, ACCOUNT)
    assert (before, at_start, after) == (ANON, PENDING, COMPLETE) and end['guard_state']['login'] == 'complete'


async def test_a_handoff_after_which_the_login_form_is_back_stays_pending_and_asks_again(harness):
    again = snap(LOGIN_PAGE['nodes'] + [text('t9', 'Wrong password')], url=URL + 'login?error=1', doc=2)
    _, at_start, _, after, end = await handoff_login(harness, LOGIN_PAGE, again)
    assert (at_start, after) == (PENDING, PENDING)
    assert end['status'] == 'needs_user_decision' and end['decision']['reason'] == 'login'
    assert end['decision']['handoff_available'] is True and 'step_up' not in end['decision']


async def test_a_handoff_whose_page_did_not_move_stays_pending(harness):
    spa = snap([text('t1', 'Signing you in...')], url=LOGIN_PAGE['url'], doc=LOGIN_PAGE['document_id'])
    _, at_start, _, after, _ = await handoff_login(harness, LOGIN_PAGE, spa)
    assert (at_start, after) == (PENDING, PENDING)


async def test_a_captcha_handoff_leaves_the_session_anonymous_unless_a_credential_was_typed(harness, monkeypatch):
    monkeypatch.setattr(human_step, 'QUIET_S', 0)  # each handoff here is from another server, one right after another
    before, at_start, _, after, end = await handoff_login(harness, CAPTCHA_PAGE, CAPTCHA_PASSED)
    assert (before, at_start, after) == (ANON, ANON, ANON) and end['guard_state']['login'] == 'anon'
    typed = {'sensitive_typed': True}
    before, at_start, mark, after, end = await handoff_login(harness, CAPTCHA_PAGE, CAPTCHA_PASSED, summary=typed)
    assert (before, at_start) == (ANON, ANON), 'not pending at the start of a CAPTCHA handoff'
    assert after == COMPLETE, 'but a credential typed into a verification page makes it a login, and the page moved on'
    assert mark is None and end['guard_state']['login'] == 'complete'


async def test_an_sso_handoff_is_pending_at_its_start(harness):
    async with handoff_service(harness, opened=snap([text('t1', 'Sign in')], url=URL + 'signin')) as (service, container, opened):
        sid = opened['session_id']
        decision = service.decisions.issue(session_id=sid, reason='sso', origin='https://shop.example', field_refs={},
                                           extra={'idp': 'google', 'destination_host': 'accounts.google.com'}, handoff_available=True)
        container.after_handoff = ACCOUNT
        started = await begin(service, sid, {'type': 'handoff', 'decision_id': decision['decision_id']})
        assert service._states[sid].login == PENDING
        end = await finish_with_viewer(service, sid, started, sso=True)
        assert service._states[sid].login == COMPLETE and end['guard_state']['login'] == 'complete'


async def test_after_a_completed_handoff_login_the_next_credential_form_is_a_step_up_that_offers_a_handoff(harness):
    async with handoff_service(harness, opened=LOGIN_PAGE) as (service, container, opened):
        sid = opened['session_id']
        container.after_handoff = ACCOUNT
        started = await begin(service, sid, {'type': 'handoff', 'decision_id': opened['decision']['decision_id']})
        await finish_with_viewer(service, sid, started)
        container.current = OTP_PAGE
        again = await service.act(sid, [{'type': 'scroll', 'direction': 'down'}])
        d = again['decision']
        assert d['reason'] == 'otp' and d['step_up'] is True and d['handoff_available'] is True
        assert 'type_secret' not in d['message'] or 'live view' in d['message']


async def test_a_pending_session_is_read_only_during_and_after_a_handoff_that_did_not_complete(harness):
    async with handoff_service(harness, opened=LOGIN_PAGE) as (service, container, opened):
        sid = opened['session_id']
        again = snap(LOGIN_PAGE['nodes'], url=LOGIN_PAGE['url'], doc=LOGIN_PAGE['document_id'])
        container.after_handoff = again
        started = await begin(service, sid, {'type': 'handoff', 'decision_id': opened['decision']['decision_id']})
        end = await finish_with_viewer(service, sid, started)
        assert end['guard_state']['auth_mode'] == 'readonly' and end['guard_state']['commit_guard_armed'] is True


# ================================================================ review H1 / M1 (2026-12-05): a login with no secret

def ident_page(*, field=None, button='Next', url='https://www.shop.com/', action=None, extra=(), state=ANON):
    """One form: one identifier field and one submit (`extra` adds controls to the same form)."""
    field = {'input_type': 'email', **(field or {})}
    entry = facts('e1', 'input', 'textbox', field.pop('name', 'Email'), form='f0:1', **field)
    submit = facts('e2', 'button', 'button', button, input_type='submit', form='f0:1', submit=True,
                   **({'form_action': action} if action else {}))
    return guards.prepare_page({'url': url, 'site': 'shop.com', 'authenticated': state != ANON, 'login_state': state,
                                'frame_hosts': [], 'nodes': [entry, submit, *extra]})


def submits_identifier(page):
    click_step = guards.evaluate_action({'type': 'click', 'ref': 'e2'}, page['nodes'][1], page)
    enter_step = guards.evaluate_action({'type': 'press', 'key': 'Enter', 'ref': 'e1'}, page['nodes'][0], page)
    assert click_step.identifier_submit == enter_step.identifier_submit, 'a click and Enter judge the same form'
    return click_step.ok and click_step.identifier_submit


@pytest.mark.parametrize('page', [
    ident_page(field={'autocomplete': 'username', 'input_type': 'text', 'name': 'Phone or email'}),   # strong: no 2nd signal
    ident_page(field={'autocomplete': 'username webauthn'}, button='Continue'),                       # passkey
    ident_page(button='Sign in'), ident_page(button='Log in with email'), ident_page(button='Send me a sign-in link'),
    ident_page(button='Continue', url='https://www.shop.com/login'), ident_page(button='Continue', url='https://login.shop.com/'),
    ident_page(button='Next', action='/auth/identifier'), ident_page(button='Anmelden'), ident_page(button='התחברות'),
    # the page says "username": a "Create account" button in the same form changes nothing (an identifier page's layout)
    ident_page(field={'autocomplete': 'username'}, extra=[facts('e3', 'button', 'button', 'Create account',
                                                                input_type='button', form='f0:1')]),
    # Google's identifier page: "Forgot email?" and "Create account" buttons next to "Next" veto nothing
    ident_page(field={'autocomplete': 'username'}, extra=[facts('e3', 'button', 'button', 'Forgot email?', input_type='button',
                                                                form='f0:1')]),
], ids=['strong', 'webauthn', 'sign-in', 'log-in', 'link', 'login-path', 'login-host', 'auth-action', 'de', 'he',
        'strong+create', 'strong+forgot-button'])
def test_h1_an_identifier_first_sign_in_counts_as_a_login(page):
    assert submits_identifier(page)


@pytest.mark.parametrize('page', [
    ident_page(button='Subscribe'), ident_page(button='Continue'), ident_page(button='Continue', url='https://www.shop.com/checkout'),
    ident_page(button='Sign up', url='https://www.shop.com/login'), ident_page(button='Get updates', url='https://www.shop.com/account'),
    ident_page(button='Track order', url='https://www.shop.com/account'), ident_page(button='Next'),
    ident_page(field={'input_type': 'search', 'name': 'Search'}, button='Sign in'),
    ident_page(field={'autocomplete': 'username', 'name': 'Newsletter email'}),
    ident_page(button='Sign in', extra=[facts('e3', 'input', 'textbox', 'Full name', input_type='text', form='f0:1')]),
    ident_page(button='Delete account', url='https://www.shop.com/login'),
    ident_page(button='Sign in', state=PENDING), ident_page(button='Sign in', state=COMPLETE),
    # review: a password reset asks for the same one field
    ident_page(field={'autocomplete': 'username'}, button='Send reset link'),
    ident_page(button='Continue', url='https://www.shop.com/account/forgot-password'),
    ident_page(field={'autocomplete': 'username'}, button='Next', action='/password/reset'),
], ids=['newsletter', 'no-intent', 'checkout', 'sign-up', 'updates', 'track', 'next-only', 'search', 'newsletter-field',
        'two-fields', 'account-action', 'pending', 'complete', 'reset-strong', 'forgot-path', 'reset-action'])
def test_h1_other_one_field_forms_do_not(page):
    assert not submits_identifier(page)


def test_h1_typing_alone_and_a_password_form_are_not_identifier_submits():
    page = ident_page(button='Sign in')
    assert not guards.evaluate_action({'type': 'type', 'ref': 'e1', 'text': 'me@example.com'}, page['nodes'][0], page).identifier_submit
    password = cred_page(ANON, button='Sign in')
    assert not click(password).identifier_submit, 'a password form takes the ordinary path (type_secret, login window)'


# A User ID field (a bank, an enterprise sign-in): typing it is not personal data, so the Next click runs unguarded and
# its request goes out, which is what sends the push. (An e-mail field already arms the commit guard when typed into,
# which blocks that request, before and after this fix.)
IDENT = snap([node('e1', 'input', 'textbox', 'User ID', input_type='text', form=1, autocomplete='username'),
              node('e2', 'button', 'button', 'Next', input_type='submit', form=1, submit=True)], url=URL + 'signin')
APPROVE = snap([text('t1', 'Check your phone: approve the sign-in request')], url=URL + 'signin/approve', doc=2)
ACCOUNT_DELETE = snap([node('e5', 'button', 'button', 'Delete account', input_type='button'),
                       node('e6', 'a', 'link', 'My orders', href='/orders')], url=URL + 'account', doc=3)


async def test_h1_a_sign_in_approved_on_the_phone_makes_the_session_read_only(harness):
    service, container = harness(opened=IDENT, script=[{}, {'snapshot': APPROVE}, {'snapshot': ACCOUNT_DELETE}])
    opened = await service.open(URL + 'signin')
    sid = opened['session_id']
    state = service._states[sid]
    done = await service.act(sid, [{'type': 'type', 'ref': 'e1', 'text': 'jdoe42'}, {'type': 'click', 'ref': 'e2'}])
    assert done['status'] == 'ok', done
    assert not container.acts()[-1].get('commit_guard'), 'the form itself is sent as on any anonymous page'
    assert state.login == PENDING and state.login_mark is None, 'read-only from the submit on; no mark, so it stays pending'
    await service.act(sid, [{'type': 'scroll', 'direction': 'down'}])   # the user approves on the phone; the account opens
    refused = await service.act(sid, [{'type': 'click', 'ref': 'e5'}])
    assert refused['status'] == 'needs_user_decision' and refused['decision']['reason'] == 'account_action', refused


async def test_h1_a_credential_shown_during_a_captcha_handoff_counts_as_a_login(harness, monkeypatch):
    monkeypatch.setattr(human_step, 'QUIET_S', 0)
    before, at_start, _, after, end = await handoff_login(harness, CAPTCHA_PAGE, CAPTCHA_PASSED,
                                                          summary={'credential_seen': True})
    assert (before, at_start, after) == (ANON, ANON, COMPLETE), 'a sign-in in a cross-site frame is not typed into, only seen'
    assert end['guard_state']['commit_guard_armed'] is True


async def test_m1_the_guard_state_after_a_handoff_is_the_containers(harness, monkeypatch):
    monkeypatch.setattr(human_step, 'QUIET_S', 0)
    *_, end = await handoff_login(harness, LOGIN_PAGE, ACCOUNT)
    assert end['guard_state']['commit_guard_armed'] is True, 'the container armed one at the end of the login handoff'
    *_, end = await handoff_login(harness, CAPTCHA_PAGE, CAPTCHA_PASSED)
    assert end['guard_state']['commit_guard_armed'] is False, 'nothing armed, nothing claimed'


PASSWORD_NEXT = snap([node('e1', 'input', 'textbox', 'Password', input_type='password', form=1,
                           autocomplete='current-password', sensitive_prefilter=True),
                      node('e2', 'button', 'button', 'Sign in', input_type='submit', form=1, submit=True)],
                     url=URL + 'signin/challenge/pwd', doc=2)


async def test_h1_an_identifier_page_followed_by_a_password_page_is_still_an_ordinary_login(harness, secrets_dir):
    """Review B1: the identifier submit must not make the password that follows a refused step-up."""
    service, container = harness(opened=IDENT, script=[{}, {'snapshot': PASSWORD_NEXT}, {}, {'snapshot': ACCOUNT_DELETE}])
    opened = await service.open(URL + 'signin')
    sid = opened['session_id']
    state = service._states[sid]
    asked = await service.act(sid, [{'type': 'type', 'ref': 'e1', 'text': 'jdoe42'}, {'type': 'click', 'ref': 'e2'}])
    assert state.login == PENDING
    assert asked['status'] == 'needs_user_decision' and asked['decision']['reason'] == 'login', asked
    assert 'step_up' not in asked['decision']
    done = await service.act(sid, [
        {'type': 'type_secret', 'ref': 'e1', 'secret_file': secret(secrets_dir, 'p', 'Correct-Horse-9'),
         'decision_id': asked['decision']['decision_id']},
        {'type': 'click', 'ref': 'e2'}])
    assert done['status'] == 'ok', done
    assert container.acts()[-1].get('login_submit') is True
    assert state.login == COMPLETE


# ================================================================ tech-lead review (2026-12-14) B1: a push sign-in completes

# A password form with a "Confirm" button on an account settings page: the step-up a push-approved session meets later.
STEP_UP = snap([node('e1', 'input', 'textbox', 'Password', input_type='password', form=1,
                     autocomplete='current-password', sensitive_prefilter=True),
                node('e2', 'button', 'button', 'Confirm', input_type='submit', form=1, submit=True)],
               url=URL + 'settings/security/confirm', doc=4)
PUSH_DONE = snap([text('t1', 'Welcome back'), node('e6', 'a', 'link', 'Security settings', href='/settings/security')],
                 url=URL + 'home', doc=3)


@pytest.mark.parametrize('landing', [ACCOUNT_DELETE, PUSH_DONE], ids=['account-path', 'home'])
async def test_b1_a_push_sign_in_completes_on_the_first_page_past_the_sign_in_and_a_later_password_is_a_step_up(harness, landing):
    """Identifier submit -> "approve on your phone" -> a page of the account, with no login mark: the session must not stay
    `pending` for good, or a later password form is labelled an ordinary login and the step-up refusal never fires."""
    service, _container = harness(opened=IDENT, script=[{}, {'snapshot': APPROVE}, {'snapshot': landing}, {'snapshot': STEP_UP}])
    opened = await service.open(URL + 'signin')
    sid = opened['session_id']
    state = service._states[sid]
    await service.act(sid, [{'type': 'type', 'ref': 'e1', 'text': 'jdoe42'}, {'type': 'click', 'ref': 'e2'}])
    assert state.login == PENDING and state.login_mark is None, 'the approve page is still the sign-in'
    await service.act(sid, [{'type': 'scroll', 'direction': 'down'}])   # the user approved on the phone; the account opens
    assert state.login == COMPLETE, 'the first page past the sign-in with no sign-in form completes the login'
    asked = await service.act(sid, [{'type': 'click', 'ref': 'e6'}])
    assert asked['status'] == 'needs_user_decision' and asked['decision']['reason'] == 'login', asked
    assert asked['decision'].get('step_up') is True, asked['decision']
    assert not asked['decision'].get('secret_prompt_available'), 'a step-up is never answered through the prompt'
    assert asked['decision']['decision_id'] in service._step_up_decisions[sid], 'so the secret prompt refuses it as step_up'


@pytest.mark.parametrize('after', [
    snap([text('t1', 'Approve the request on your phone'), node('e6', 'a', 'link', 'Resend', href='/x')],
         url=URL + 'auth/push/wait', doc=3),
    snap(IDENT['nodes'], url=URL + 'session/expired', doc=3),
    snap(PASSWORD_NEXT['nodes'], url=URL + 'pwd', doc=3),
], ids=['auth-address', 'identifier-form-back', 'password-form'])
async def test_b1_a_page_that_is_still_the_sign_in_keeps_a_push_sign_in_pending(harness, after):
    service, _container = harness(opened=IDENT, script=[{}, {'snapshot': APPROVE}, {'snapshot': after}])
    opened = await service.open(URL + 'signin')
    sid = opened['session_id']
    state = service._states[sid]
    await service.act(sid, [{'type': 'type', 'ref': 'e1', 'text': 'jdoe42'}, {'type': 'click', 'ref': 'e2'}])
    await service.act(sid, [{'type': 'scroll', 'direction': 'down'}])
    assert state.login == PENDING, after['url']


async def test_b1_a_push_sign_in_on_a_page_that_has_not_moved_stays_pending(harness):
    home_ident = snap(IDENT['nodes'], url=URL, doc=1)
    waiting = snap([text('t1', 'Check your phone')], url=URL, doc=1)   # a single-page app swaps the form for a message
    service, _container = harness(opened=home_ident, script=[{}, {'snapshot': waiting}, {'snapshot': ACCOUNT_DELETE}])
    opened = await service.open(URL)
    sid = opened['session_id']
    state = service._states[sid]
    await service.act(sid, [{'type': 'type', 'ref': 'e1', 'text': 'jdoe42'}, {'type': 'click', 'ref': 'e2'}])
    assert state.login == PENDING, 'the page the sign-in started on, without its form, is not the account yet'
    await service.act(sid, [{'type': 'scroll', 'direction': 'down'}])
    assert state.login == COMPLETE


async def test_b1_with_a_login_mark_the_ordinary_rule_still_applies(harness):
    service, _container = harness(opened=IDENT, script=[{}, {'snapshot': APPROVE}, {'snapshot': ACCOUNT_DELETE}, {'snapshot': STEP_UP}])
    opened = await service.open(URL + 'signin')
    sid = opened['session_id']
    state = service._states[sid]
    await service.act(sid, [{'type': 'type', 'ref': 'e1', 'text': 'jdoe42'}, {'type': 'click', 'ref': 'e2'}])
    state.login_mark = ('x', 'y')
    await service.act(sid, [{'type': 'scroll', 'direction': 'down'}])
    assert state.login == COMPLETE
    asked = await service.act(sid, [{'type': 'click', 'ref': 'e6'}])
    assert asked['decision']['reason'] == 'login' and asked['decision'].get('step_up') is True


@pytest.mark.parametrize('url,expect', [
    ('https://www.shop.com/signin/approve', True), ('https://login.shop.com/', True), ('https://www.shop.com/auth/push', True),
    ('https://www.shop.com/mfa', True), ('https://www.shop.com/account', False), ('https://www.shop.com/accounts/home', False),
    ('https://www.shop.com/', False), ('https://www.shop.com/settings/security', False),
    # re-review: GitHub's and Amazon's push-approval pages
    ('https://github.com/sessions/two-factor/mobile', True), ('https://www.amazon.com/ap/cvf/approval', True),
    ('https://www.shop.com/u/approval', True), ('https://www.shop.com/cvf', True), ('https://www.shop.com/two-factor', True),
    ('https://www.shop.com/approval-pending', False),
])
def test_b1_sign_in_page_addresses(url, expect):
    page = {'url': url, 'site': 'shop.com', 'login_state': PENDING, 'authenticated': True, 'frame_hosts': [], 'nodes': []}
    assert guards.is_sign_in_page(page) is expect


@pytest.mark.parametrize('url', ['https://www.shop.com/account', 'https://www.shop.com/accounts/home',
                                 'https://www.shop.com/account/team', 'https://accounts.shop.com/'])
@pytest.mark.parametrize('button', ['Invite', 'Add', 'Save', 'Share', 'Update email', 'Continue'])
def test_b1_an_account_page_with_a_one_email_field_form_is_past_the_sign_in(url, button):
    """Re-review blocker: the address fallback of is_identifier_sign_in ("account" names a sign-in there) must not
    bring back, through a form, the words the sign-in address list leaves out on purpose."""
    assert not guards.is_sign_in_page(ident_page(button=button, url=url, state=PENDING)), (url, button)


def test_b1_sign_in_page_forms():
    assert guards.is_sign_in_page(cred_page(PENDING, url='https://www.shop.com/settings'))
    assert guards.is_sign_in_page(ident_page(field={'autocomplete': 'username'}, url='https://www.shop.com/x', state=PENDING))
    assert not guards.is_sign_in_page(ident_page(button='Subscribe', url='https://www.shop.com/x', state=PENDING)), \
        'a newsletter e-mail field on the account page is no sign-in'
    # a form that SAYS it is a sign-in: the button's words, or a form action at a sign-in address
    assert guards.is_sign_in_page(ident_page(button='Sign in', url='https://www.shop.com/account', state=PENDING))
    assert guards.is_sign_in_page(ident_page(button='Next', action='/signin/identifier', url='https://www.shop.com/account',
                                             state=PENDING))
    assert not guards.is_sign_in_page(ident_page(button='Next', action='/account/invite', url='https://www.shop.com/account',
                                                 state=PENDING)), 'an action under /account is no sign-in address'
    assert guards.is_identifier_sign_in(ident_page(button='Continue', url='https://www.shop.com/account')['nodes'][1],
                                        ident_page(button='Continue', url='https://www.shop.com/account')), \
        'the identifier-submit rule itself (anonymous sessions) keeps its address fallback'


ACCOUNT_INVITE = snap([text('t1', 'Your account'),
                       node('e7', 'input', 'textbox', 'Email', input_type='email', form=2),
                       node('e8', 'button', 'button', 'Invite', input_type='submit', form=2, submit=True),
                       node('e6', 'a', 'link', 'Security settings', href='/account/security')], url=URL + 'account', doc=3)


async def test_b1_a_push_sign_in_landing_on_an_account_page_with_an_invite_form_completes(harness):
    service, _container = harness(opened=IDENT, script=[{}, {'snapshot': APPROVE}, {'snapshot': ACCOUNT_INVITE},
                                                        {'snapshot': STEP_UP}])
    opened = await service.open(URL + 'signin')
    sid = opened['session_id']
    state = service._states[sid]
    await service.act(sid, [{'type': 'type', 'ref': 'e1', 'text': 'jdoe42'}, {'type': 'click', 'ref': 'e2'}])
    await service.act(sid, [{'type': 'scroll', 'direction': 'down'}])
    assert state.login == COMPLETE
    asked = await service.act(sid, [{'type': 'click', 'ref': 'e6'}])
    assert asked['decision']['reason'] == 'login' and asked['decision'].get('step_up') is True, asked['decision']


CHOOSER = snap([text('t1', 'Choose how to sign in'), node('e3', 'button', 'button', 'Use your password', input_type='button'),
                node('e4', 'button', 'button', 'Use a passkey', input_type='button')], url=URL + 'u/choose-method', doc=2)


async def test_b1_a_method_chooser_with_no_sign_in_word_completes_early_and_the_password_after_it_is_a_step_up(harness):
    """Pins the documented fail-safe direction: a page between the identifier and the password whose address has none of
    the sign-in words (/u/choose-method) completes the login on that page, so the password page that follows is a
    step-up (refused through the prompt; run such a sign-in as a handoff), never an unflagged login after a sign-in."""
    service, _container = harness(opened=IDENT, script=[{}, {'snapshot': CHOOSER}, {'snapshot': PASSWORD_NEXT}])
    opened = await service.open(URL + 'signin')
    sid = opened['session_id']
    state = service._states[sid]
    await service.act(sid, [{'type': 'type', 'ref': 'e1', 'text': 'jdoe42'}, {'type': 'click', 'ref': 'e2'}])
    assert state.login == COMPLETE, 'completed on the chooser'
    asked = await service.act(sid, [{'type': 'scroll', 'direction': 'down'}])   # the user picked "Use your password"
    assert asked['status'] == 'needs_user_decision' and asked['decision']['reason'] == 'login', asked
    assert asked['decision'].get('step_up') is True
