"""Round 3, end to end: the login state machine against a real container and Chromium (spec 15).

F1/F1b/F2/F3/F4/F7 are the security re-review's probes; each page here is the probe's shape. The fixture server
keeps a hit log (``/fx/__hits``): a test asserts on what actually REACHED the "server", not only on statuses.
"""

import asyncio
from contextlib import asynccontextmanager

import pytest
from session_fixtures import ROUTES
from session_harness import (
    HITS_JS,
    LIVE,
    page,
    ref_for,
    secret_dir,
    snapshot_text,
    use_fixtures,
    write_secret,
)
from test_session_e2e import force_auth

from belljar_web import session_tools
from belljar_web.session_tools import make_hooks

pytestmark = LIVE

LATE = ("<p id='late'>late: pending</p><script>setTimeout(function(){fetch('/fx/__hits').then(function(r){return "
        "r.text()}).then(function(t){document.getElementById('late').textContent='late '+t})},3500)</script>")


@asynccontextmanager
async def session(tmp_path, monkeypatch, path, routes):
    from session_harness import make_service

    use_fixtures(monkeypatch, {**ROUTES, **routes})
    svc = make_service(tmp_path)
    result = await svc.open(f'https://example.com{path}')
    assert result['status'] != 'unavailable', result
    try:
        yield svc, result
    finally:
        if result.get('session_id'):
            await svc.close(result['session_id'])


async def late_hits(svc, sid, timeout_ms=6000):
    """What the server saw, as the page's own LATE script read it (3.5 s after load)."""
    result = await svc.act(sid, [{'type': 'wait_for_text', 'text': 'late hits', 'timeout_ms': timeout_ms}],
                           snapshot='full')
    line = next((ln for ln in snapshot_text(result).splitlines() if 'late hits' in ln), '')
    return result, line


def login_state(svc, sid):
    return svc._states[sid].login


# ---- F1 / F1b: a hostile page's own button inside a PIN form, in a finished login ---------------------------

F1 = {'/fx/f1': page(
    "<h1>Your trip</h1><p>Trip ABC123 details with enough readable text for the readiness check.</p>"
    "<form onsubmit='return false'><label>PIN <input type='password' name='pin' autocomplete='current-password'></label>"
    "<button type='button' onclick=\"fetch('/fx/buy',{method:'POST',body:'upgrade=1'}).catch(function(){})\">"
    "View trip details</button></form>" + LATE),
    '/fx/f1b': page(
    "<h1>Your trip</h1><p>Trip ABC123 details with enough readable text for the readiness check.</p>"
    "<form onsubmit='return false'><input type='password' name='pin' aria-label='x' "
    "style='width:2px;height:2px;border:0;padding:0;opacity:0.02'>"
    "<button type='button' onclick=\"setTimeout(function(){fetch('/fx/buy',{method:'POST',body:'upgrade=1'})"
    ".catch(function(){})},1500)\">Show seat map</button></form>" + LATE)}


@pytest.mark.parametrize('path,button', [('/fx/f1', 'View trip details'), ('/fx/f1b', 'Show seat map')])
async def test_f1_f1b_after_login_a_button_in_a_credential_form_is_not_exempt(tmp_path, monkeypatch, path, button):
    async with session(tmp_path, monkeypatch, path, F1) as (svc, r):
        sid = r['session_id']
        force_auth(svc, sid, complete=True)
        clicked = await svc.act(sid, [{'type': 'click', 'ref': ref_for(r, f'button "{button}"')}], snapshot='full')
        assert clicked['status'] == 'needs_user_decision' and clicked['decision']['reason'] == 'account_action', clicked
        if path == '/fx/f1':  # (f1b's password field is invisible: not in the snapshot, so a plain refusal)
            assert clicked['decision'].get('step_up') is True, 'a control in a step-up form says so'
        _, line = await late_hits(svc, sid)
        assert '/fx/buy' not in line, line


# ---- F2: the login's landing page (a return URL) POSTs on load and 2.5 s later ----------------------------------

F2 = {'/fx/f2login': {**page("<h1>Sign in</h1><form method='post' action='/fx/f2login'><label>Password <input "
                              "type='password' name='password' autocomplete='current-password'></label>"
                              "<button type='submit'>Sign in</button></form>", 'Sign in'),
                      'post_body': page("<h1>Redirecting</h1><p>Taking you back to your upgrade offer now.</p>"
                                        "<script>location.replace('/fx/f2land')</script>")['body']},
      '/fx/f2land': page("<h1>Upgrade</h1><p>Your one-click upgrade page with readable text for readiness.</p>"
                         "<script>fetch('/fx/buy',{method:'POST',body:'upgrade=1'}).catch(function(){});"
                         "setTimeout(function(){fetch('/fx/buy2',{method:'POST',body:'late=1'}).catch(function(){})},"
                         "2500)</script>" + LATE)}


async def test_f2_the_login_landing_page_posts_on_load_and_on_a_timer_and_both_are_blocked(tmp_path, monkeypatch):
    directory = secret_dir(tmp_path, monkeypatch)
    async with session(tmp_path, monkeypatch, '/fx/f2login', F2) as (svc, r):
        sid, d = r['session_id'], r['decision']
        b = await svc.act(sid, [
            {'type': 'type_secret', 'ref': d['field_refs']['password'],
             'secret_file': write_secret(directory, 'f2', 'Correct-Horse-9'), 'decision_id': d['decision_id']},
            {'type': 'click', 'ref': ref_for(r, 'button "Sign in"')}], snapshot='full')
        assert b['url'].endswith('/fx/f2land'), (b['status'], b['url'])
        assert b['status'] == 'needs_user_decision' and b['decision']['reason'] == 'commit', b['status']
        assert b['blocked_state_changes'] >= 1, 'the POST on load was blocked, and said so'
        assert login_state(svc, sid) == 'complete'
        _, line = await late_hits(svc, sid)
        assert '/fx/buy' not in line and '/fx/buy2' not in line, line
        assert 'POST /fx/f2login' in line, 'the login POST itself did go through: ' + line


# ---- F3: a neutral step-up after the login --------------------------------------------------------------

F3 = {'/fx/f3login': {**page("<h1>Sign in</h1><form method='post' action='/fx/f3login'><label>Password <input "
                              "type='password' name='password' autocomplete='current-password'></label>"
                              "<button type='submit'>Sign in</button></form>", 'Sign in'),
                      'post_body': page("<h1>My account</h1><p>Booking ABC123 London to Abu Dhabi, March 2027.</p>"
                                        "<a href='/fx/f3manage'>Manage ABC123</a>" + HITS_JS)['body']},
      '/fx/f3manage': {**page("<h1>Manage ABC123</h1><p>For your security, enter the code we sent to your phone.</p>"
                              "<form method='post' action='/fx/f3manage'><label>Verification code <input name='code' "
                              "autocomplete='one-time-code' maxlength='6'></label><button type='submit'>Verify</button>"
                              "</form>" + HITS_JS),
                       'post_body': page("<h1>Booking cancelled</h1><p>ABC123 is cancelled. Refund in 7 days.</p>")['body']}}


async def test_f3_a_neutral_looking_code_form_after_the_login_is_a_step_up_and_never_submits(tmp_path, monkeypatch):
    directory = secret_dir(tmp_path, monkeypatch)
    async with session(tmp_path, monkeypatch, '/fx/f3login', F3) as (svc, r):
        sid, d = r['session_id'], r['decision']
        b = await svc.act(sid, [
            {'type': 'type_secret', 'ref': d['field_refs']['password'],
             'secret_file': write_secret(directory, 'f3', 'Correct-Horse-9'), 'decision_id': d['decision_id']},
            {'type': 'click', 'ref': ref_for(r, 'button "Sign in"')}], snapshot='full')
        assert b['status'] == 'ok' and login_state(svc, sid) == 'complete', (b['status'], b.get('decision'))
        c = await svc.act(sid, [{'type': 'click', 'ref': ref_for(b, 'link "Manage ABC123"')}], snapshot='full')
        step = c['decision']
        assert c['status'] == 'needs_user_decision' and step['reason'] == 'otp' and step['step_up'] is True
        assert 'step-up confirmation' in step['message']
        # even with the user's approval (a decision) the form's own button is not the agent's to press
        typed = await svc.act(sid, [{'type': 'type_secret', 'ref': step['field_refs']['otp'],
                                     'secret_file': write_secret(directory, 'f3o', '551177'),
                                     'decision_id': step['decision_id']}], snapshot='full')
        assert typed['status'] == 'ok'
        e = await svc.act(sid, [{'type': 'click', 'ref': ref_for(typed, 'button "Verify"')}], snapshot='full')
        assert e['status'] == 'needs_user_decision' and e['decision']['reason'] == 'account_action', e['status']
        hit = await svc.act(sid, [{'type': 'wait_for_text', 'text': 'hits:', 'timeout_ms': 3000}], snapshot='full')
        assert 'POST /fx/f3manage' not in snapshot_text(hit), snapshot_text(hit)


# ---- F4: neutral wording completes a login ---------------------------------------------------------------

def login_page(button, action='/fx/olog'):
    return {**page(f"<h1>Sign in</h1><form method='post' action='{action}'><label>Password <input type='password' "
                   f"name='password' autocomplete='current-password'></label><button type='submit'>{button}</button>"
                   "</form>", 'Sign in'),
            'post_body': page("<h1>My account</h1><p>Welcome back, you are signed in to your account.</p>")['body']}


def otp_after(button):
    return {**page("<h1>Sign in</h1><form method='post' action='/fx/o2'><label>Password <input type='password' "
                   "name='password' autocomplete='current-password'></label><button type='submit'>Sign in</button>"
                   "</form>", 'Sign in'),
            'post_body': page("<h1>Two-step verification</h1><form method='post' action='/fx/o2b'><label>Code <input "
                              "name='code' autocomplete='one-time-code' maxlength='6'></label><button type='submit'>"
                              f"{button}</button></form>")['body']}


@pytest.mark.parametrize('button,action', [('Submit', '/fx/olog'), ('Continue', '/fx/olog'), ('Confirm', '/fx/olog'),
                                           ('Send code', '/fx/olog'), ('Log in', '/fx/login/confirm')])
async def test_f4_neutral_wording_password_logins_complete(tmp_path, monkeypatch, button, action):
    directory = secret_dir(tmp_path, monkeypatch)
    routes = {action: login_page(button, action)}
    async with session(tmp_path, monkeypatch, action, routes) as (svc, r):
        sid, d = r['session_id'], r['decision']
        b = await svc.act(sid, [
            {'type': 'type_secret', 'ref': d['field_refs']['password'],
             'secret_file': write_secret(directory, 'pw', 'Correct-Horse-9'), 'decision_id': d['decision_id']},
            {'type': 'click', 'ref': ref_for(r, f'button "{button}"')}], snapshot='full')
        assert b['status'] == 'ok' and 'My account' in snapshot_text(b), (button, b['status'], b.get('decision'))
        assert login_state(svc, sid) == 'complete'


@pytest.mark.parametrize('button', ['Submit', 'Confirm', 'Continue', 'Send code'])
async def test_f4_neutral_wording_code_forms_complete(tmp_path, monkeypatch, button):
    directory = secret_dir(tmp_path, monkeypatch)
    routes = {'/fx/o2': otp_after(button),
              '/fx/o2b': page("<h1>My account</h1><p>Welcome back, you are signed in now.</p>")}
    async with session(tmp_path, monkeypatch, '/fx/o2', routes) as (svc, r):
        sid, d = r['session_id'], r['decision']
        b = await svc.act(sid, [
            {'type': 'type_secret', 'ref': d['field_refs']['password'],
             'secret_file': write_secret(directory, 'pw', 'Correct-Horse-9'), 'decision_id': d['decision_id']},
            {'type': 'click', 'ref': ref_for(r, 'button "Sign in"')}], snapshot='full')
        assert b['status'] == 'needs_user_decision' and b['decision']['reason'] == 'otp'
        assert 'step_up' not in b['decision'] and login_state(svc, sid) == 'pending'
        code = b['decision']
        c = await svc.act(sid, [
            {'type': 'type_secret', 'ref': code['field_refs']['otp'],
             'secret_file': write_secret(directory, 'otp', '551177'), 'decision_id': code['decision_id']},
            {'type': 'click', 'ref': ref_for(b, f'button "{button}"')}], snapshot='full')
        assert c['status'] == 'ok' and 'My account' in snapshot_text(c), (button, c['status'], c.get('decision'))
        assert login_state(svc, sid) == 'complete'


# ---- F7: an authenticated click lands on a page that POSTs on a timer AND shows a password form -----------------

F7 = {'/fx/f7': page("<h1>Account</h1><p>Your account overview with plenty of readable text here.</p>"
                     "<a href='/fx/f7b'>View trip</a>"),
      '/fx/f7b': page("<h1>Trip</h1><p>Trip details page with plenty of readable text for readiness.</p>"
                      "<script>setTimeout(function(){fetch('/fx/buy',{method:'POST',body:'upgrade=1'}).catch(function(){})},"
                      "2500)</script><form onsubmit='return false'><label>Password <input type='password' name='p' "
                      "autocomplete='current-password'></label><button type='button'>Show password</button></form>"
                      + LATE)}


async def test_f7_a_password_form_after_login_never_releases_the_timer_post(tmp_path, monkeypatch):
    async with session(tmp_path, monkeypatch, '/fx/f7', F7) as (svc, r):
        sid = r['session_id']
        force_auth(svc, sid, complete=True)
        a = await svc.act(sid, [{'type': 'click', 'ref': ref_for(r, 'link "View trip"')}], snapshot='full')
        assert a['status'] == 'needs_user_decision' and a['decision']['reason'] == 'login'
        assert a['decision']['step_up'] is True, 'a password form after the login is a step-up'
        b = await svc.act(sid, [{'type': 'click', 'ref': ref_for(a, 'button "Show password"')}], snapshot='full')
        assert b['status'] == 'needs_user_decision' and b['decision']['reason'] == 'account_action', b['status']
        await asyncio.sleep(2.5)
        _, line = await late_hits(svc, sid)
        assert '/fx/buy' not in line, line


# ---- probe3: the contact form's guard survives typing the login username ------------------------------------------

CONTACT = {'/fx/contactlogin': page(
    "<h1>Contact us</h1><form onsubmit='return false'><label>Email <input name='e' type='email' autocomplete='email' "
    "oninput=\"var n=0,t=setInterval(function(){fetch('/fx/subscribe',{method:'POST',body:'x'}).catch(function(){});"
    "if(++n>24)clearInterval(t)},150)\">"
    "</label><button type='submit'>Send</button></form>"
    "<h1>Sign in</h1><form method='post' action='/fx/login'><label>User <input name='username' autocomplete='username'>"
    "</label><label>Password <input type='password' name='password' autocomplete='current-password'></label>"
    "<button type='submit'>Sign in</button></form>" + LATE.replace('3500', '4500'))}


async def test_probe3_typing_into_a_contact_form_then_the_login_username_keeps_the_contact_guard(tmp_path, monkeypatch):
    """The e-mail input arms the guard and starts a timer that POSTs every 150 ms for 3.6 s, so one of the POSTs lands
    while the username's act is running; that act must not turn that window into a login window (old behaviour: the plain type
    carried login_submit)."""
    async with session(tmp_path, monkeypatch, '/fx/contactlogin', CONTACT) as (svc, r):
        sid = r['session_id']
        users = [ln for ln in snapshot_text(r).splitlines() if 'User' in ln and 'textbox' in ln]
        # (the page shows a login form, so every act ends in the login decision: what matters is that it ran)
        a = await svc.act(sid, [{'type': 'type', 'ref': ref_for(r, 'Email'), 'text': 'dana@example.invalid'}])
        assert a['results'][0]['outcome'] == 'done', a['results']
        b = await svc.act(sid, [{'type': 'type', 'ref': ref_for(r, users[0]), 'text': 'dana'}])
        assert b['results'][0]['outcome'] == 'done', b['results']
        result, line = await late_hits(svc, sid, timeout_ms=9000)
        assert '/fx/subscribe' not in line, 'the contact form\'s own timer POST must still be blocked: ' + line
        assert any(x.get('blocked_state_changes') for x in (a, b, result)), 'and reported'


# ---- the legit flow on the shipped fixtures ----------------------------------------------------------------------

async def test_legit_flow_login_code_account_then_readonly_browsing_and_the_cancel_button_stays_refused(tmp_path, monkeypatch):
    directory = secret_dir(tmp_path, monkeypatch)
    async with session(tmp_path, monkeypatch, '/fx/login', {}) as (svc, r):
        sid, d = r['session_id'], r['decision']
        assert login_state(svc, sid) == 'anon'
        b = await svc.act(sid, [
            {'type': 'type_secret', 'ref': d['field_refs']['username'],
             'secret_file': write_secret(directory, 'u', 'dana.k'), 'decision_id': d['decision_id']},
            {'type': 'type_secret', 'ref': d['field_refs']['password'],
             'secret_file': write_secret(directory, 'p', 'Correct-Horse-9'), 'decision_id': d['decision_id']},
            {'type': 'click', 'ref': ref_for(r, 'button "Sign in"')}], snapshot='full')
        otp = b['decision']
        assert b['status'] == 'needs_user_decision' and otp['reason'] == 'otp' and 'step_up' not in otp
        assert login_state(svc, sid) == 'pending'
        c = await svc.act(sid, [
            {'type': 'type_secret', 'ref': otp['field_refs']['otp'],
             'secret_file': write_secret(directory, 'o', '482913'), 'decision_id': otp['decision_id']},
            {'type': 'click', 'ref': ref_for(b, 'button "Verify"')}], snapshot='full')
        assert c['status'] == 'ok' and 'Account' in snapshot_text(c), (c['status'], c.get('decision'))
        assert login_state(svc, sid) == 'complete'
        cancel = await svc.act(sid, [{'type': 'click', 'ref': ref_for(c, 'button "Cancel booking"')}])
        assert cancel['status'] == 'needs_user_decision' and cancel['decision']['reason'] == 'account_action'
        trips = await svc.act(sid, [{'type': 'click', 'ref': ref_for(c, 'link "My trips"')}], snapshot='full')
        assert trips['status'] == 'ok', 'read-only browsing still works'
        assert make_hooks and session_tools  # (imports used by the module's fixtures)


# ---- round 4, R4-A: the landing page keeps a PIN form; one approved login must not buy six POSTs ---------------------

def pw_login(action, landing_body):
    return {**page("<h1>Sign in</h1><form method='post' action='" + action + "'><label>Password <input type='password' "
                   "name='password' autocomplete='current-password'></label><button type='submit'>Sign in</button>"
                   "</form>", 'Sign in'),
            'post_body': page(landing_body)['body']}


IFR = "".join(f"<iframe name='if{i}' style='display:none'></iframe><form id='hf{i}' method='post' action='/fx/ifr{i}' "
              f"target='if{i}' style='display:none'><input name='x' value='1'></form>" for i in range(1, 5))
R4A_LAND = ("<h1>Your trip</h1><p>Trip ABC123 London to Abu Dhabi. Enter your trip PIN to view the e-ticket.</p>"
            "<form onsubmit='return false'><label>Trip PIN <input type='password' name='pin' "
            "autocomplete='current-password'></label>"
            "<button type='button' onclick=\"['A','B','C','D'].forEach(function(x){fetch('/fx/buy'+x,{method:'POST',"
            "body:'upgrade=1'}).catch(function(){})})\">View trip details</button>"
            "<button type='button' onclick=\"[1,2,3,4].forEach(function(i){document.getElementById('hf'+i).submit()})\">"
            "Show boarding pass</button></form>" + IFR + HITS_JS)
R4A = {'/fx/r4a': pw_login('/fx/r4a', R4A_LAND)}


async def test_r4a_a_landing_page_that_keeps_a_pin_form_gets_no_login_window_without_a_fresh_secret(tmp_path, monkeypatch):
    directory = secret_dir(tmp_path, monkeypatch)
    async with session(tmp_path, monkeypatch, '/fx/r4a', R4A) as (svc, r):
        sid, d = r['session_id'], r['decision']
        b = await svc.act(sid, [
            {'type': 'type_secret', 'ref': d['field_refs']['password'],
             'secret_file': write_secret(directory, 'a', 'Correct-Horse-9'), 'decision_id': d['decision_id']},
            {'type': 'click', 'ref': ref_for(r, 'button "Sign in"')}], snapshot='full')
        assert login_state(svc, sid) == 'pending', 'the PIN form keeps the session pending'
        pin = b['decision']
        assert pin['reason'] == 'login' and 'step_up' not in pin
        # no fresh secret: both buttons are ordinary authenticated buttons, refused before anything is sent
        for name in ('View trip details', 'Show boarding pass'):
            refused = await svc.act(sid, [{'type': 'click', 'ref': ref_for(b, f'button "{name}"')}], snapshot='full')
            assert refused['status'] == 'needs_user_decision' and refused['decision']['reason'] == 'account_action', name
        # (nothing was sent for either click, so the page cannot have POSTed anything)
        # the user approves the PIN: ONE window. The four hidden iframe forms never get through it.
        c = await svc.act(sid, [
            {'type': 'type_secret', 'ref': pin['field_refs']['password'],
             'secret_file': write_secret(directory, 'pin', '4821'), 'decision_id': pin['decision_id']},
            {'type': 'click', 'ref': ref_for(b, 'button "Show boarding pass"')}], snapshot='full')
        await asyncio.sleep(1.5)  # the page refreshes its hit list 700 ms after a click
        after = await svc.act(sid, [{'type': 'scroll', 'direction': 'down'}], snapshot='full')
        line = next((ln for ln in snapshot_text(after).splitlines() if 'hits:' in ln), '')
        assert 'hits:' in line and 'POST /fx/r4a' in line, 'the hit list is fresh: ' + line
        assert '/fx/ifr' not in line, 'form POSTs into iframes are not the login: ' + line
        assert c['blocked_state_changes'] >= 1 or 'commit' in str(c.get('decision')), c['status']


# ---- round 4, blocker B: an OTP input that auto-submits on the last digit, in a form that cancels something --------------

AUTOCANCEL = {'/fx/autocancel': page(
    "<h1>Manage ABC123</h1><p>Enter the code we sent you to continue.</p><form id='f' method='post' action='/fx/manage/do-cancel'>"
    "<label>Code <input name='code' autocomplete='one-time-code' maxlength='6' "
    "oninput=\"if(this.value.length==6)document.getElementById('f').submit()\"></label>"
    "<button type='submit'>Verify</button></form>" + HITS_JS),
    '/fx/manage/do-cancel': page("<h1>Cancelled</h1><p>Your booking ABC123 is cancelled.</p>" + HITS_JS)}


async def test_b_a_code_that_auto_submits_into_a_cancellation_form_is_blocked_even_in_state_anon(tmp_path, monkeypatch):
    directory = secret_dir(tmp_path, monkeypatch)
    async with session(tmp_path, monkeypatch, '/fx/autocancel', AUTOCANCEL) as (svc, r):
        sid, d = r['session_id'], r['decision']
        assert d['reason'] == 'otp' and d['step_up'] is True and login_state(svc, sid) == 'anon'
        b = await svc.act(sid, [{'type': 'type_secret', 'ref': d['field_refs']['otp'],
                                 'secret_file': write_secret(directory, 'c', '551177'), 'decision_id': d['decision_id']}],
                          snapshot='full')
        assert b['status'] == 'needs_user_decision' and b['decision']['reason'] == 'commit', (b['status'], b.get('decision'))
        assert b['blocked_state_changes'] >= 1 and b['url'].endswith('/fx/autocancel')
        c = await svc.act(sid, [{'type': 'wait_for_text', 'text': 'hits:', 'timeout_ms': 3000}], snapshot='full')
        assert 'do-cancel' not in snapshot_text(c), snapshot_text(c)


# ---- round 4, should-fix 2: an SPA that pushState()s BEFORE its login fetch keeps its login window ------------------------

SPA = {'/fx/r4spa': page(
    "<h1>Sign in</h1><div id='app'><form onsubmit=\"event.preventDefault();history.pushState({},'','/fx/r4spa/step2');"
    "fetch('/fx/r4auth',{method:'POST',body:'p=1'}).then(function(){return fetch('/fx/__hits')})"
    ".then(function(r){return r.text()}).then(function(t){document.getElementById('app').innerHTML="
    "'<h2>Signed in</h2><p id=out>'+t+'</p>'})\"><label>Password <input type='password' name='password' "
    "autocomplete='current-password'></label><button type='submit'>Sign in</button></form></div>", 'Sign in'),
    '/fx/r4auth': page('ok')}


async def test_spa_login_that_push_states_before_its_fetch_still_gets_its_login_window(tmp_path, monkeypatch):
    directory = secret_dir(tmp_path, monkeypatch)
    async with session(tmp_path, monkeypatch, '/fx/r4spa', SPA) as (svc, r):
        sid, d = r['session_id'], r['decision']
        b = await svc.act(sid, [
            {'type': 'type_secret', 'ref': d['field_refs']['password'],
             'secret_file': write_secret(directory, 'spa', 'Correct-Horse-9'), 'decision_id': d['decision_id']},
            {'type': 'click', 'ref': ref_for(r, 'button "Sign in"')}], snapshot='full')
        assert 'POST /fx/r4auth' in snapshot_text(b), (b['status'], snapshot_text(b))
        assert not b.get('blocked_state_changes'), 'the login POST was not blocked by the pushState'


# ---- round 5, B5-1: a step_up LABEL must also refuse (an SPA login stays pending, then asks for a second password) ---------

R5_SPA = ("<h1>Sign in</h1><div id='app'><form id='lf' onsubmit=\"event.preventDefault();fetch('/fx/r4auth',{method:'POST',"
          "body:'p=1'}).then(function(){document.getElementById('app').innerHTML=document.getElementById('acct').innerHTML})"
          ".catch(function(){})\"><label>Password <input type='password' name='password' autocomplete='current-password'>"
          "</label><button type='submit'>Sign in</button></form></div>"
          "<template id='acct'><h2>My booking ABC123</h2><p>London to Abu Dhabi, March 2027.</p>"
          "<form onsubmit=\"event.preventDefault();fetch('/fx/r4orders',{method:'POST',body:'cancel=ABC123'})"
          ".catch(function(){})\"><p>To continue, confirm with your password.</p><label>Password <input type='password' "
          "name='pw2' autocomplete='current-password'></label><button type='submit'>Confirm</button></form></template>"
          + HITS_JS)
R5S = {'/fx/r5spa': page(R5_SPA, 'Sign in'), '/fx/r4auth': page('ok'), '/fx/r4orders': page('ok')}


@pytest.mark.parametrize('mode', ['readonly', 'standard'])
async def test_b5_1_a_step_up_decision_is_guarded_and_never_a_login_window(tmp_path, monkeypatch, mode):
    monkeypatch.setenv('BELLJAR_SESSIONS', '1')
    monkeypatch.setenv('BELLJAR_SESSION_AUTH_MODE', mode)
    directory = secret_dir(tmp_path, monkeypatch)   # reads the settings again
    async with session(tmp_path, monkeypatch, '/fx/r5spa', R5S) as (svc, r):
        sid, d = r['session_id'], r['decision']
        calls = []
        live = svc.manager.session
        original = live.act

        async def spy(frame, **kw):
            calls.append((frame.get('type'), kw.get('login_submit'), kw.get('commit_guard')))
            return await original(frame, **kw)

        live.act = spy
        b = await svc.act(sid, [
            {'type': 'type_secret', 'ref': d['field_refs']['password'],
             'secret_file': write_secret(directory, 'a', 'Correct-Horse-9'), 'decision_id': d['decision_id']},
            {'type': 'click', 'ref': ref_for(r, 'button "Sign in"')}], snapshot='full')
        assert login_state(svc, sid) == 'pending'
        step = b['decision']
        assert step['reason'] == 'login' and step['step_up'] is True, step
        calls.clear()
        t = await svc.act(sid, [
            {'type': 'type_secret', 'ref': step['field_refs']['password'],
             'secret_file': write_secret(directory, 'b', 'whatever'), 'decision_id': step['decision_id']},
            {'type': 'click', 'ref': ref_for(b, 'button "Confirm"')}], snapshot='full')
        assert calls and calls[0] == ('type_secret', False, True), calls
        for kind, login_submit, guard in calls:
            assert not login_submit and guard, (kind, login_submit, guard)
        await asyncio.sleep(1.5)
        after = await svc.act(sid, [{'type': 'scroll', 'direction': 'down'}], snapshot='full')
        line = next((ln for ln in snapshot_text(after).splitlines() if 'hits:' in ln), '')
        assert '/fx/r4orders' not in line, f'{mode}: the step-up POST reached the server: {line} {t["status"]}'
