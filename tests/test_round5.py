# ruff: noqa: F811  (the imported fixtures are used by name)
"""Round 5: a step-up label must also refuse (B5-1), one window budget per secret (R-c), per-document keys."""

import pytest
from test_login_state_machine import (
    LOGIN_PAGE,
    PENDING,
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
)

from belljar_web import guards


def second_request_page(state=PENDING):
    """Form 1 had its login window (window_forms); form 2 is a NEW credential form on the same document."""
    page = cred_page(state, fresh=False)
    entry = facts('e5', 'input', 'textbox', 'Password', input_type='password', form='f0:2',
                  autocomplete='current-password', sensitive_prefilter=True)
    confirm = facts('e6', 'button', 'button', 'Confirm', input_type='submit', form='f0:2', submit=True)
    return guards.prepare_page({**page, 'nodes': [*page['nodes'], entry, confirm],
                                'window_forms': frozenset({(None, 'f0:1')}),
                                'secret_forms': frozenset({(None, 'f0:2')})})


@pytest.mark.parametrize('mode', ['readonly', 'standard'])
def test_b5_1_a_second_request_while_pending_is_never_a_login_window(mode):
    page = second_request_page()
    entry, confirm = page['nodes'][2], page['nodes'][3]
    assert guards.is_step_up_member(entry, page) and guards.is_step_up_member(confirm, page), 'the label'
    for action, target in (({'type': 'click', 'ref': 'e6'}, confirm), ({'type': 'press', 'key': 'Enter', 'ref': 'e5'}, entry),
                           ({'type': 'type', 'ref': 'e5', 'text': 'x', 'submit': True}, entry)):
        assert guards.is_login_submit_action(action, target, page) is False, 'and the refusal: ' + str(action)
    click = guards.evaluate_action({'type': 'click', 'ref': 'e6'}, confirm, page, auth_mode=mode)
    assert not click.login_submit
    assert not click.ok or click.commit_guard, 'refused, or at least guarded like any authenticated action'
    store = guards.DecisionStore()
    issued = store.issue(session_id='s_1', reason='login', origin='https://www.shop.com', field_refs={'password': 'e5'})
    grant = store.check(issued['decision_id'], session_id='s_1', ref='e5', origin='https://www.shop.com')
    secret_step = guards.evaluate_action({'type': 'type_secret', 'ref': 'e5'}, entry, page, grant=grant)
    assert secret_step.ok and secret_step.commit_guard and not secret_step.login_submit
    first = page['nodes'][1]
    assert guards.is_login_submit_action({'type': 'click', 'ref': 'e2'}, first, page) is False, 'form 1 has no fresh secret'


async def test_b5_1_host_frames_for_a_labelled_step_up_are_guarded_and_never_login_submits(harness, secrets_dir, monkeypatch):
    spa = snap([node('e1', 'input', 'textbox', 'Password', input_type='password', form=1,
                     autocomplete='current-password', sensitive_prefilter=True),
                node('e2', 'button', 'button', 'Sign in', input_type='submit', form=1, submit=True)], url=URL + 'spa')
    after = snap([node('e5', 'input', 'textbox', 'Password', input_type='password', form=2,
                       autocomplete='current-password', sensitive_prefilter=True),
                  node('e6', 'button', 'button', 'Continue', input_type='submit', form=2, submit=True)], url=URL + 'spa')
    monkeypatch.setenv('BELLJAR_SESSIONS', '1')
    monkeypatch.setenv('BELLJAR_SESSION_AUTH_MODE', 'standard')
    service, container = harness(opened=spa, script=[{}, {'snapshot': after}, {}, {}])
    opened = await service.open(URL + 'spa')
    sid, d = opened['session_id'], opened['decision']
    result = await service.act(sid, [
        {'type': 'type_secret', 'ref': 'e1', 'secret_file': secret(secrets_dir, 'p', 'Correct-Horse-9'),
         'decision_id': d['decision_id']},
        {'type': 'click', 'ref': 'e2'}])
    step = result['decision']
    assert step['step_up'] is True
    sent = len(container.acts())
    await service.act(sid, [
        {'type': 'type_secret', 'ref': 'e5', 'secret_file': secret(secrets_dir, 'q', 'whatever'),
         'decision_id': step['decision_id']},
        {'type': 'click', 'ref': 'e6'}])
    frames = container.acts()[sent:]
    assert [f['action']['type'] for f in frames] == ['type_secret', 'click']
    for frame in frames:
        assert frame.get('commit_guard') is True and 'login_submit' not in frame, frame


# ---- R-c: ONE window budget per secret ------------------------------------------------------------------------------------

PIN = snap([node('e1', 'input', 'textbox', 'Trip PIN', input_type='password', form=1,
                 autocomplete='current-password', sensitive_prefilter=True),
            node('e2', 'button', 'button', 'View trip details', input_type='button', form=1)], url=URL + 'trip', doc=2)


async def pending_on_pin(harness, secrets_dir, script):
    service, container = harness(opened=LOGIN_PAGE, script=[{}, {'snapshot': PIN}, *script])
    opened = await service.open(URL + 'login')
    sid, d = opened['session_id'], opened['decision']
    login = await service.act(sid, [
        {'type': 'type_secret', 'ref': 'e2', 'secret_file': secret(secrets_dir, 'l', 'Correct-Horse-9'),
         'decision_id': d['decision_id']},
        {'type': 'click', 'ref': 'e3'}])
    return service, container, sid, login['decision']


async def test_r_c_a_type_secret_window_that_let_a_post_through_spends_the_secret(harness, secrets_dir):
    """R5-4: the PIN field POSTs on input (the type_secret act's own window). The click needs a fresh secret."""
    service, container, sid, pin = await pending_on_pin(harness, secrets_dir, [{'login_posts': 2}, {}])
    typed = await service.act(sid, [{'type': 'type_secret', 'ref': 'e1', 'secret_file': secret(secrets_dir, 'pin', '1234'),
                                     'decision_id': pin['decision_id']}])
    assert typed['status'] in {'ok', 'needs_user_decision'}
    sent = len(container.acts())
    refused = await service.act(sid, [{'type': 'click', 'ref': 'e2'}])
    assert refused['status'] == 'needs_user_decision' and refused['decision']['reason'] == 'account_action'
    assert len(container.acts()) == sent, 'the click never reached the container'


async def test_r_c_when_the_type_secret_window_used_nothing_the_click_still_gets_its_window(harness, secrets_dir):
    service, container, sid, pin = await pending_on_pin(harness, secrets_dir, [{}, {}])
    await service.act(sid, [{'type': 'type_secret', 'ref': 'e1', 'secret_file': secret(secrets_dir, 'pin', '1234'),
                             'decision_id': pin['decision_id']}])
    sent = len(container.acts())
    await service.act(sid, [{'type': 'click', 'ref': 'e2'}])
    frame = container.acts()[sent]
    assert frame['action']['type'] == 'click' and frame.get('login_submit') is True


async def test_r_c_the_legit_flow_username_secret_password_secret_click_still_works(harness, secrets_dir):
    service, container = harness(opened=LOGIN_PAGE, script=[{}, {}, {}])
    opened = await service.open(URL + 'login')
    d = opened['decision']
    await service.act(opened['session_id'], [
        {'type': 'type_secret', 'ref': 'e1', 'secret_file': secret(secrets_dir, 'u', 'dana'), 'decision_id': d['decision_id']},
        {'type': 'type_secret', 'ref': 'e2', 'secret_file': secret(secrets_dir, 'p', 'Correct-Horse-9'),
         'decision_id': d['decision_id']},
        {'type': 'click', 'ref': 'e3'}])
    assert [(f['action']['type'], f.get('login_submit')) for f in container.acts()] == [
        ('type_secret', True), ('type_secret', True), ('click', True)]


# ---- code review: the per-document key of secret_forms -------------------------------------------------------------------

async def test_a_secret_that_auto_submitted_cannot_open_a_window_on_the_next_document(harness, secrets_dir):
    """The type_secret navigated (no click spent it); the landing page has a form with the SAME index."""
    landing = snap([node('e1', 'input', 'textbox', 'Trip PIN', input_type='password', form=1,
                         autocomplete='current-password', sensitive_prefilter=True),
                    node('e2', 'button', 'button', 'View trip details', input_type='button', form=1)],
                   url=URL + 'landing', doc=2)
    service, container = harness(opened=LOGIN_PAGE, script=[{'snapshot': landing}, {}])
    opened = await service.open(URL + 'login')
    sid, d = opened['session_id'], opened['decision']
    await service.act(sid, [{'type': 'type_secret', 'ref': 'e2', 'secret_file': secret(secrets_dir, 'p', 'pw-1-x'),
                             'decision_id': d['decision_id']}])
    sent = len(container.acts())
    refused = await service.act(sid, [{'type': 'click', 'ref': 'e2'}])
    assert refused['status'] == 'needs_user_decision' and refused['decision']['reason'] == 'account_action'
    assert len(container.acts()) == sent, '0 frames for the landing page button'
