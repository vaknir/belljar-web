# ruff: noqa: F811  (the imported fixtures are used by name)
"""Round 4: login-mode bound (blocker A), unguarded secret into non-login forms (blocker B), small items.

Each test fails without its fix (mutation-checked). R4-A/B/C/D are the security review's probes.
"""

import pytest
from test_login_state_machine import (  # noqa: F401  (fixtures and helpers)
    ACCOUNT,
    ANON,
    COMPLETE,
    LOGIN_PAGE,
    PENDING,
    click,
    cred_page,
    facts,
)
from test_session_tools import (  # noqa: F401
    URL,
    harness,
    node,
    secret,
    secrets_dir,
    snap,
    text,
)

from belljar_web import guards, session_tools


def grant_for(ref, reason='login', field='password'):
    store = guards.DecisionStore()
    issued = store.issue(session_id='s_1', reason=reason, origin='https://www.shop.com', field_refs={field: ref})
    return store.check(issued['decision_id'], session_id='s_1', ref=ref, origin='https://www.shop.com')


# ---- blocker A: every login window needs a FRESH secret typed into that very form ----------------------------------

@pytest.mark.parametrize('mode', ['readonly', 'standard'])
def test_a_pending_session_without_a_fresh_secret_gets_the_ordinary_protections(mode):
    """R4-A: the landing page keeps a visible PIN form; its buttons are not login submits."""
    for button in ('View trip details', 'Show boarding pass'):
        page = cred_page(PENDING, button=button, button_type='button', fresh=False)
        decision = click(page, mode=mode)
        assert not decision.login_submit
        if mode == 'readonly':
            assert decision.status == 'needs_user_decision' and decision.reason == 'account_action'
        else:
            assert decision.ok and decision.commit_guard, 'guarded like any authenticated action'
        enter = guards.evaluate_action({'type': 'press', 'key': 'Enter', 'ref': 'e1'}, page['nodes'][0], page,
                                       auth_mode=mode)
        assert not enter.login_submit and (not enter.ok or enter.commit_guard)
    fresh = cred_page(PENDING, button='Sign in', button_type='button', fresh=True)
    assert click(fresh, mode=mode).login_submit, 'with a fresh secret the same shape IS a login window'


async def test_each_login_window_consumes_the_secret_that_opened_it(harness, secrets_dir):
    """Host flow: type_secret + click = one window; a second click needs a new approved secret."""
    pin = snap([node('e1', 'input', 'textbox', 'Trip PIN', input_type='password', form=1,
                     autocomplete='current-password', sensitive_prefilter=True),
                node('e2', 'button', 'button', 'View trip details', input_type='button', form=1),
                node('e3', 'button', 'button', 'Show boarding pass', input_type='button', form=1)],
               url=URL + 'trip', doc=2)
    service, container = harness(opened=LOGIN_PAGE, script=[{}, {'snapshot': pin}, {}, {}, {}])
    opened = await service.open(URL + 'login')
    sid, d = opened['session_id'], opened['decision']
    login = await service.act(sid, [
        {'type': 'type_secret', 'ref': 'e2', 'secret_file': secret(secrets_dir, 'p', 'Correct-Horse-9'),
         'decision_id': d['decision_id']},
        {'type': 'click', 'ref': 'e3'}])
    assert [f.get('login_submit') for f in container.acts()] == [True, True]
    assert login['decision']['reason'] == 'login' and 'step_up' not in login['decision'], 'a new document: still a login'
    assert service._states[sid].login == PENDING
    before = len(container.acts())
    for ref in ('e2', 'e3'):
        refused = await service.act(sid, [{'type': 'click', 'ref': ref}])
        assert refused['status'] == 'needs_user_decision' and refused['decision']['reason'] == 'account_action', ref
    assert len(container.acts()) == before, 'no frame left for either button: nothing could POST'
    # the user approves the PIN: ONE window
    approved = login['decision']
    await service.act(sid, [
        {'type': 'type_secret', 'ref': 'e1', 'secret_file': secret(secrets_dir, 'pin', '4821'),
         'decision_id': approved['decision_id']},
        {'type': 'click', 'ref': 'e2'}])
    sent = container.acts()[before:]
    assert [(f['action']['type'], f.get('login_submit')) for f in sent] == [('type_secret', True), ('click', True)]
    again = await service.act(sid, [{'type': 'click', 'ref': 'e3'}])
    assert again['status'] == 'needs_user_decision' and again['decision']['reason'] == 'account_action'
    assert len(container.acts()) == before + 2


# ---- blocker B: a secret that is not a login submit is guarded in ANY state ---------------------------------------------

@pytest.mark.parametrize('state', [ANON, PENDING, COMPLETE])
@pytest.mark.parametrize('shape', ['cancel-address', 'decoy-phone'])
def test_a_secret_into_a_non_login_form_runs_under_the_commit_guard_in_any_state(state, shape):
    if shape == 'cancel-address':
        page = cred_page(state, button='Verify', action='/manage/do-cancel', field='otp')
        field, reason = 'otp', 'otp'
    else:
        extra = (facts('e3', 'input', 'textbox', 'Phone', input_type='tel', form='f0:1'),)
        page = cred_page(state, button='Continue', extra=extra, url='https://www.shop.com/en/welcome')
        field, reason = 'password', 'login'
    grant = grant_for('e1', reason, field)
    step = guards.evaluate_action({'type': 'type_secret', 'ref': 'e1'}, page['nodes'][0], page, grant=grant)
    assert step.ok and step.commit_guard and not step.login_submit, (state, shape)
    assert guards.is_step_up_member(page['nodes'][0], page), 'and the decision for it is a step-up in any state'


def test_a_real_login_form_secret_is_a_login_window_not_a_plain_guard():
    page = cred_page(ANON, button='Sign in')
    step = guards.evaluate_action({'type': 'type_secret', 'ref': 'e1'}, page['nodes'][0], page, grant=grant_for('e1'))
    assert step.login_submit and not step.commit_guard
    assert not guards.is_step_up_member(page['nodes'][0], page)


@pytest.mark.parametrize('shape', ['cancel-address', 'decoy-phone'])
async def test_host_flags_the_decision_and_guards_the_frame_for_anon_non_login_forms(harness, secrets_dir, shape):
    if shape == 'cancel-address':
        page = snap([node('e1', 'input', 'textbox', 'Code', input_type='text', form=1, autocomplete='one-time-code',
                          maxlength=6, sensitive_prefilter=True),
                     node('e2', 'button', 'button', 'Verify', input_type='submit', form=1, submit=True,
                          form_action='/manage/do-cancel')], url=URL + 'manage')
        key = 'otp'
    else:
        page = snap([node('e1', 'input', 'textbox', 'Password', input_type='password', form=1,
                          autocomplete='current-password', sensitive_prefilter=True),
                     node('e4', 'input', 'textbox', 'Phone', input_type='tel', form=1),
                     node('e2', 'button', 'button', 'Continue', input_type='submit', form=1, submit=True)],
                    url=URL + 'welcome')
        key = 'password'
    service, container = harness(opened=page)
    opened = await service.open(URL)
    d = opened['decision']
    assert d.get('step_up') is True, 'cannot be approved as a mere login'
    await service.act(opened['session_id'], [{'type': 'type_secret', 'ref': d['field_refs'][key],
                                              'secret_file': secret(secrets_dir, 'c', '123456'),
                                              'decision_id': d['decision_id']}])
    frame = container.acts()[0]
    assert frame.get('commit_guard') is True and 'login_submit' not in frame, frame


# ---- should-fix 3: a SECOND request on the same page after a login window is a step-up -----------------------------------

async def test_a_second_credential_form_on_the_same_page_after_a_login_window_is_a_step_up(harness, secrets_dir):
    """R2/R4-C: an SPA logs in in place and shows 'confirm with your password' in a different form."""
    spa = snap([node('e1', 'input', 'textbox', 'Password', input_type='password', form=1,
                     autocomplete='current-password', sensitive_prefilter=True),
                node('e2', 'button', 'button', 'Sign in', input_type='submit', form=1, submit=True)], url=URL + 'spa')
    after = snap([node('e5', 'input', 'textbox', 'Password', input_type='password', form=2,
                       autocomplete='current-password', sensitive_prefilter=True),
                  node('e6', 'button', 'button', 'Confirm', input_type='submit', form=2, submit=True)], url=URL + 'spa')
    service, _ = harness(opened=spa, script=[{}, {'snapshot': after}])
    opened = await service.open(URL + 'spa')
    sid, d = opened['session_id'], opened['decision']
    assert 'step_up' not in d
    result = await service.act(sid, [
        {'type': 'type_secret', 'ref': 'e1', 'secret_file': secret(secrets_dir, 'p', 'Correct-Horse-9'),
         'decision_id': d['decision_id']},
        {'type': 'click', 'ref': 'e2'}])
    assert service._states[sid].login == PENDING, 'the page never moved: pending'
    assert result['decision']['reason'] == 'login' and result['decision']['step_up'] is True
    assert 'step-up confirmation' in result['decision']['message']


# ---- should-fix 4: the step-up text is honest --------------------------------------------------------------------------

def test_the_step_up_message_says_the_agent_cannot_submit_it_and_the_user_must_do_it_outside_the_agent():
    message = session_tools.STEP_UP_MESSAGE
    assert 'explicit approval' in message and 'step-up confirmation' in message
    assert 'outside the agent' in message and 'refused' in message
    assert 'request_secret' not in message, 'no approval path through the agent exists, so none is advertised'


async def test_a_step_up_is_flagged_with_the_exact_no_secret_text_when_secure_entry_is_not_enabled(harness, monkeypatch):
    monkeypatch.delenv('BELLJAR_SECRET_DIR', raising=False)
    otp = snap([node('e1', 'input', 'textbox', 'Code', input_type='text', form=1, autocomplete='one-time-code',
                     maxlength=6, sensitive_prefilter=True),
                node('e2', 'button', 'button', 'Confirm', input_type='submit', form=1, submit=True)], url=URL + 'login/code')
    service, _ = harness(opened=otp)
    opened = await service.open(URL + 'login/code')
    sid = opened['session_id']
    service._states[sid].login = COMPLETE
    again = await service.act(sid, [{'type': 'scroll', 'direction': 'down'}])
    assert again['decision']['step_up'] is True
    assert again['decision']['message'] == session_tools.NO_SECRET_MESSAGES['otp']


# ---- should-fix 6: M6 and M9 ----------------------------------------------------------------------------------------------

def test_m6_a_checkbox_and_a_link_in_a_credential_form_are_never_login_submits():
    remember = facts('e3', 'input', 'checkbox', 'Remember me', input_type='checkbox', form='f0:1')
    forgot = facts('e4', 'a', 'link', 'Forgot password?', href='https://www.shop.com/forgot')
    page = cred_page(PENDING, button='Sign in', extra=(remember, forgot))
    for ref, action in (('e3', {'type': 'click', 'ref': 'e3'}), ('e4', {'type': 'click', 'ref': 'e4'}),
                        ('e3', {'type': 'press', 'ref': 'e3', 'key': 'Space'})):
        target = next(n for n in page['nodes'] if n['ref'] == ref)
        assert guards.is_login_submit_action(action, target, page) is False, action


@pytest.mark.parametrize('action', ['/doCancel', '/account/doRedeem', '/trip/doUpgrade', '/x/doTransfer'])
@pytest.mark.parametrize('state', [ANON, PENDING])
def test_m9_camel_case_action_words_refuse(action, state):
    decision = click(cred_page(state, button='Verify', action=action))
    assert decision.status == 'needs_user_decision' and decision.reason == 'account_action', action


def test_the_secret_forms_set_is_per_form_and_per_frame():
    """A secret typed into form 1 does not open a window for form 2, nor for the SAME form index in another (same-site)
    frame: the group key includes the frame."""
    page = cred_page(PENDING, button='Sign in')
    other = facts('e8', 'button', 'button', 'Sign in', input_type='submit', form='f0:2', submit=True)
    entry = facts('e7', 'input', 'textbox', 'Password', input_type='password', form='f0:2', autocomplete='current-password')
    frame_entry = {**facts('e9', 'input', 'textbox', 'Password', input_type='password', form='f0:1',
                           autocomplete='current-password'), 'frame_origin': 'https://login.shop.com'}
    frame_submit = {**facts('e10', 'button', 'button', 'Sign in', input_type='submit', form='f0:1', submit=True),
                    'frame_origin': 'https://login.shop.com'}
    page2 = guards.prepare_page({**page, 'nodes': [*page['nodes'], entry, other, frame_entry, frame_submit]})
    assert guards.is_login_submit_action({'type': 'click', 'ref': 'e2'}, page2['nodes'][1], page2)
    assert not guards.is_login_submit_action({'type': 'click', 'ref': 'e8'}, other, page2)
    assert guards.is_login_form(frame_submit, page2), 'a real login form in the second frame...'
    assert not guards.is_login_submit_action({'type': 'click', 'ref': 'e10'}, frame_submit, page2), '...with no secret of its own'
