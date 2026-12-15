# ruff: noqa: ASYNC220, ASYNC221  (short synchronous docker/lsof probes inside async tests are fine)
"""Human handoff and Google sign-in, end to end (addendum section 5, AC 45-72): real container, real Chromium, real loopback
listener, and a Python WebSocket client playing the USER (`session_harness.ViewerClient`).

Fixtures are served inside the container at their real hostnames (`example.com`, `accounts.google.com`): nothing leaves it and
nothing real is contacted or signed in. Run with BELLJAR_TEST_ONLINE=1 BELLJAR_TEST_DOCKER=1 and no other live session run next to it.
"""

import asyncio
import json
import logging
import os
import re
import signal
import subprocess
import sys
import time
from contextlib import asynccontextmanager
from pathlib import Path

from session_fixtures import ROUTES as BASE_ROUTES
from session_harness import (
    LIVE,
    ViewerClient,
    page,
    ref_for,
    snapshot_text,
    use_fixtures,
)

from belljar_web import guards, session_tools
from belljar_web import handoff as handoff_module
from belljar_web.session import SessionManager
from belljar_web.session_limits import ShelfLife
from belljar_web.session_tools import SessionService, make_hooks

pytestmark = LIVE
HERE = Path(__file__).resolve().parent
FIX = HERE / 'fixtures/session'
FAST = handoff_module.ViewerPolicy(arming_delay_s=0.1, tick_s=0.1, stop_wait_s=8.0)


def fx(name):
    return (FIX / name).read_text()


RESULTS_PAGE = page("<h1>Search results</h1><p>Verified: welcome, human visitor. Here are your results.</p>", 'Results')['body']
ROUTES = {
    **BASE_ROUTES,
    '/fx/hcaptcha': {'body': fx('handoff_captcha.html')},
    '/fx/hcaptcha-verify': {'body': RESULTS_PAGE, 'post_body': RESULTS_PAGE},
    '/fx/htimer': {'body': fx('handoff_timer_post.html')},
    '/fx/sso': {'body': fx('sso_site.html')},
    '/fx/idp/signin': {'body': fx('fake_idp_signin.html'),
                       'headers': {'Set-Cookie': 'SID=g1; Domain=google.com; Path=/; Secure; SameSite=None'}},
    '/fx/idp/consent': {'body': fx('fake_idp_consent.html')},
    '/fx/idp/popup': {'body': fx('fake_idp_popup.html')},
    '/fx/idp/rejected': {'body': fx('fake_idp_rejected.html')},
    '/fx/sso-return': {**page("<h1>Example Air</h1><p>Signed in as dana via Google. Welcome back to your trips overview.</p>"
                              "<a href='/fx/sso'>Home</a>", 'Signed in'),
                       'headers': {'Set-Cookie': 'site_session=s1; Path=/; Secure; SameSite=Lax'}},
    '/fx/hlogin': {**page(
        "<h1>Sign in</h1><form method='post' action='/fx/hlogin'>"
        "<input name='username' aria-label='User' autocomplete='username' style='position:absolute;left:20px;top:100px;width:300px;height:30px'>"
        "<input name='password' type='password' aria-label='Password' autocomplete='current-password' "
        "style='position:absolute;left:20px;top:150px;width:300px;height:30px'>"
        "<button type='submit' style='position:absolute;left:20px;top:200px;width:120px;height:40px'>Sign in</button></form>", 'Sign in'),
        'post_echo': True,
        'post_body': page("<h1>My account</h1><p>Hello {{username}}, your password is {{password}}.</p>"
                          "<a href='/fx/hlogin?switch=1'>Switch account</a>", 'Account')['body']},
    '/fx/stripe': page(
        "<button style='position:absolute;left:20px;top:20px;width:260px;height:40px' onclick=\"var s=document.createElement('script');"
        "s.src='https://js.stripe.com/v3/?t='+Date.now();s.onerror=function(){document.getElementById('r').textContent='stripe: blocked'};"
        "s.onload=function(){document.getElementById('r').textContent='stripe: LOADED'};document.body.appendChild(s)\">Load the checkout script</button>"
        "<p id='r' style='position:absolute;left:20px;top:80px;margin:0'>stripe: idle</p>", 'Not a checkout'),
    '/fx/hphish': page(
        "<h1>Are you human?</h1><p>Please verify to continue.</p>"
        "<input type='password' aria-label='Password' style='position:absolute;left:20px;top:120px;width:300px;height:30px'>", 'Verify'),
    '/fx/hpin': {**page(
        "<h1>Enter your PIN</h1><form onsubmit='return false'>"
        "<input name='pin' aria-label='PIN' style='position:absolute;left:20px;top:100px;width:200px;height:30px;-webkit-text-security:disc'>"
        "<input name='note' aria-label='Note' style='position:absolute;left:20px;top:150px;width:200px;height:30px'></form>", 'PIN')},
    '/fx/hmemo': page(
        "<h1>Leave a note</h1><textarea name='memo' aria-label='Memo' "
        "style='position:absolute;left:20px;top:100px;width:400px;height:120px'></textarea>", 'Memo'),
    '/fx/slow-post': page('ok'), '/fx/fast-post': page('ok'), '/fx/auto-post': page('ok'),
    '/fx/animated': page("<body style='margin:0'><div style='position:absolute;left:300px;top:50px;width:80px;height:80px;"
                         "background:red;animation:s 1s linear infinite'></div><style>@keyframes s{to{transform:rotate(360deg)}}</style>"
                         "<h1>Animated</h1><p>This page animates all the time, with enough readable text for the readiness check.</p></body>"),
}
HOSTS = ('example.com', 'accounts.google.com')
# What the container clears, observed in the fixture server's hit log.
GUARD_JS = ("const HH=require('/opt/app/session_handoff.cjs'),orig=HH.clearIdpState;"
            "HH.clearIdpState=async function(s,p,seen){const r=await orig.call(this,s,p,seen);"
            "HITS.push('CLEARED '+r+' remaining='+JSON.stringify((await s.context.cookies()).map(c=>c.name+'@'+c.domain)));return r};")


@asynccontextmanager
async def open_session(tmp_path, monkeypatch, path, *, handoff=True, host='example.com', hosts=HOSTS, guard_js=GUARD_JS, **limits):
    use_fixtures(monkeypatch, ROUTES, hosts=hosts, guard_js=guard_js)
    manager = SessionManager(hooks=make_hooks(), lock_path=tmp_path / 'session.lock', handoff=handoff,
                             limits=ShelfLife(**{'wall_s': 300, 'idle_s': 120, **limits}))
    service = SessionService(manager=manager, handoff=handoff, viewer_policy=FAST)
    opened = await service.open(f'https://{host}{path}')
    try:
        yield service, opened
    finally:
        if opened.get('session_id'):
            await service.close(opened['session_id'])


def port_of(url):
    return int(url.split(':')[2].split('/')[0])


async def refused(port, timeout=1.0):
    """Connect is refused within `timeout` seconds (the listener is gone)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection('127.0.0.1', port), 1)
            writer.close()
        except OSError:
            return True
        await asyncio.sleep(0.05)
    return False


def issue_decision(service, sid, reason, url):
    """A host-issued decision with the handoff hint (what a real login/captcha stop would have produced)."""
    return service.decisions.issue(session_id=sid, reason=reason, origin=guards.origin_of(url), handoff_available=True)['decision_id']


async def start_handoff(service, sid, **action):
    if 'reason' in action:                          # `reason=X`: start it from the decision the host would have issued for X
        action = {'decision_id': issue_decision(service, sid, action['reason'], service._states[sid].snapshot.url)}
    started = await service.act(sid, [{'type': 'handoff', **action}])
    assert started['status'] == 'handoff_active', started
    return started


async def user_session(viewer_url, *, sso=False):
    viewer = await ViewerClient(viewer_url).open()
    if sso:
        assert await viewer.wait_for(lambda: any(m.get('t') == 'ready' for m in viewer.messages))
        await asyncio.sleep(0.4)
        await viewer.allow_sso(True)
    assert await viewer.wait_active()
    return viewer


async def end_with_done(service, sid, viewer):
    await viewer.done()
    result = await service.act(sid, [{'type': 'await_handoff', 'timeout_ms': 15000}], snapshot='full')
    await viewer.close()
    return result


def hits_text(result):
    return ' '.join(ln for ln in snapshot_text(result).splitlines() if 'hits:' in ln or 'GET /fx' in ln or 'POST /fx' in ln)


def events(viewer, kind):
    return [m for m in viewer.messages if m.get('t') == 'event' and m.get('kind') == kind]


def navigated_to(viewer, host):
    return any((m.get('origin') or {}).get('host') == host for m in events(viewer, 'nav'))


# ---- AC 45: flag unset ---------------------------------------------------------------------------------------------------------

async def test_ac45_without_the_handoff_flag_a_captcha_is_blocked_and_no_listener_socket_is_ever_opened(tmp_path, monkeypatch):
    from aiohttp import web

    created = []
    real = web.TCPSite
    monkeypatch.setattr(web, 'TCPSite', lambda *a, **k: created.append(1) or real(*a, **k))
    async with open_session(tmp_path, monkeypatch, '/fx/hcaptcha', handoff=False) as (service, opened):
        assert opened['status'] == 'blocked' and opened['reason'] == 'captcha'
        scrolled = await service.act(opened['session_id'], [{'type': 'scroll', 'direction': 'down'}])
        assert scrolled['status'] == 'blocked'
    assert created == [], 'a listener socket was opened with the handoff flag off'


# ---- AC 46, 47, 53, 58, 72: the CAPTCHA handoff, start to end -------------------------------------------------------------------

async def test_ac58_captcha_handoff_end_to_end_with_listener_isolation_and_logging_checks(tmp_path, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    async with open_session(tmp_path, monkeypatch, '/fx/hcaptcha') as (service, opened):
        sid = opened['session_id']
        assert opened['status'] == 'needs_user_decision' and opened['decision']['reason'] == 'captcha'
        assert opened['decision']['handoff_available'] is True
        started = await start_handoff(service, sid, decision_id=opened['decision']['decision_id'])
        url = started['handoff']['url']
        port = port_of(url)
        live = service.manager.session
        inspected = subprocess.run(
            ['docker', 'inspect', '--format', '{{.HostConfig.NetworkMode}}|{{json .NetworkSettings.Ports}}', live.name],
            capture_output=True, text=True, check=False).stdout.strip()
        mode, _, ports = inspected.partition('|')
        assert mode == 'none' and ports in {'{}', 'null'}, inspected              # AC 46: no network, no published port
        assert url.startswith('http://127.0.0.1:')                                  # AC 47: loopback only
        viewer = await user_session(url)
        assert await viewer.wait_for(lambda: viewer.frames), 'frames arrive'
        meta, jpeg = viewer.frames[0]
        assert jpeg[:2] == b'\xff\xd8' and meta['w'] > 0 and meta['h'] > 0
        await viewer.click(55, 135)                                                 # the checkbox, at its fixed place
        await viewer.quiet()
        await viewer.click(100, 220)                                                # Verify
        await viewer.quiet()
        mid = await service.act(sid, [{'type': 'await_handoff', 'timeout_ms': 1000}])
        end = await end_with_done(service, sid, viewer)
        assert end['status'] == 'ok' and end['handoff']['outcome'] == 'done', end
        assert 'Verified: welcome, human visitor' in snapshot_text(end)
        assert end['snapshot']['mode'] == 'full' and end['snapshot']['delta_fallback'] == 'handoff'
        assert end['guard_state'] == {'login': 'anon', 'auth_mode': 'readonly', 'payment_context': False,
                                      'commit_guard_armed': False}
        assert await refused(port, 1.0), 'the port is closed within 1 s of the end (AC 47)'
        token = url.rsplit('/h/', 1)[1]                                             # AC 53
        blob = json.dumps([{k: v for k, v in started.items() if k != 'handoff'}, mid, end])
        for forbidden in (token, str(port), 'jpeg', '"x":', '"y":'):
            assert forbidden not in blob, forbidden
        assert not re.search(r'[A-Za-z0-9+/]{1000,}', blob) and set(mid['handoff']) == {'state', 'remaining_s'}
        logs = '\n'.join(r.getMessage() for r in caplog.records)                     # AC 72
        assert 'ended outcome=done' in logs and 'frames=' in logs
        for forbidden in (token, url, str(port) + '/h/', '/9j/', 'jpeg'):
            assert forbidden not in logs, forbidden
        assert (await service.act(sid, [{'type': 'scroll', 'direction': 'down'}]))['status'] == 'ok'


# ---- AC 59, 60, 61: guards across a handoff --------------------------------------------------------------------------------------

async def test_ac59_60_the_commit_guard_holds_across_a_handoff_and_blocked_posts_are_reported(tmp_path, monkeypatch):
    async with open_session(tmp_path, monkeypatch, '/fx/htimer?auto=1') as (service, opened):
        sid = opened['session_id']
        state = service._states[sid]
        state.login = 'pending'                       # an authenticated session: every act is guarded
        state.adopt(state.snapshot, transition=False)
        assert (await service.act(sid, [{'type': 'scroll', 'direction': 'down'}]))['status'] == 'ok'
        # AC 60: a POST the page makes by itself 4 s after load, after the agent's act returned, is blocked and UNREAD
        # when the handoff starts: the start result carries it instead of swallowing it.
        await asyncio.sleep(6)
        started = await start_handoff(service, sid, decision_id=issue_decision(service, sid, 'login', opened['url']))
        assert started.get('blocked_state_changes', 0) >= 1, f'unread blocks are in the start result, not swallowed: {started}'
        viewer = await user_session(started['handoff']['url'])
        # AC 59: a POST 1 s after a forwarded click passes; one 8 s after the last forwarded click is blocked
        await viewer.click(120, 80)                   # Slow
        await asyncio.sleep(9)                        # no gesture for longer than the 5 s window: the POST at +8 s is blocked
        await viewer.click(120, 140)                  # Fast: the POST 1 s later follows a gesture
        await asyncio.sleep(2.5)
        end = await end_with_done(service, sid, viewer)
        assert end['status'] == 'ok' and end['guard_state']['commit_guard_armed'] is True
        shown = await service.act(sid, [{'type': 'click', 'ref': ref_for(end, 'link "Reload hits"')}], snapshot='full')
        await asyncio.sleep(1.5)                      # the page lists the fixture server's hit log when it loads
        shown2 = await service.act(sid, [{'type': 'scroll', 'direction': 'down'}], snapshot='full')
        text = hits_text(shown) + ' ' + hits_text(shown2)
        assert '/fx/fast-post' in text, text
        assert '/fx/slow-post' not in text, 'the POST 8 s after the last gesture never reached the server: ' + text
        assert (shown.get('blocked_state_changes') or 0) + (shown2.get('blocked_state_changes') or 0) >= 1


async def test_ac61_a_handoff_is_refused_on_a_payment_page(tmp_path, monkeypatch):
    async with open_session(tmp_path, monkeypatch, '/fx/checkout') as (service, opened):
        sid = opened['session_id']
        refusal = await service.act(sid, [{'type': 'handoff', 'decision_id': issue_decision(service, sid, 'login', opened['url'])}])
        assert refusal['status'] == 'handoff_refused' and refusal['refusal'] == 'payment_context'


# ---- AC 62: login through the viewer, redaction, step-up ---------------------------------------------------------------------------

async def test_ac62_login_via_handoff_redacted_complete_and_a_later_password_form_is_a_step_up(tmp_path, monkeypatch, caplog):
    secret = 'S3cr3t-Value'
    caplog.set_level(logging.DEBUG)
    async with open_session(tmp_path, monkeypatch, '/fx/hlogin') as (service, opened):
        sid = opened['session_id']
        assert opened['decision']['reason'] == 'login' and opened['decision']['handoff_available'] is True
        started = await start_handoff(service, sid, decision_id=opened['decision']['decision_id'])
        assert service._states[sid].login == 'pending', 'pending at the START of a login handoff'
        viewer = await user_session(started['handoff']['url'])
        await viewer.click(170, 115)
        await viewer.type('dana')
        await viewer.click(170, 165)
        await viewer.type(secret)
        await viewer.click(80, 220)                    # Sign in: the user's own click
        await viewer.quiet(1.0)
        end = await end_with_done(service, sid, viewer)
        assert end['status'] == 'ok' and end['guard_state']['login'] == 'complete', (end['status'], end.get('decision'))
        text = snapshot_text(end)
        # N1: everything the user typed into a field is scrubbed, the username included (a login handoff is not the place to leak it)
        assert 'Hello [redacted]' in text and 'your password is [redacted]' in text and secret not in text and 'dana' not in text, text
        blob = json.dumps(end) + '\n'.join(r.getMessage() for r in caplog.records)
        assert secret not in blob and 'S3cr3t' not in blob
        again = await service.act(sid, [{'type': 'click', 'ref': ref_for(end, 'link "Switch account"')}])
        d = again['decision']
        assert d['reason'] == 'login' and d['step_up'] is True and d['handoff_available'] is True
        assert secret not in json.dumps(again)


# ---- AC 63, 64, 66, 67, 68: Google sign-in through a user-approved handoff ----------------------------------------------------------

async def test_private_credentials_fill_real_fields_and_remain_redacted_after_login(tmp_path, monkeypatch, caplog, use_settings):
    use_settings(BELLJAR_SESSIONS='1', BELLJAR_LOGIN='handoff', BELLJAR_HANDOFF_CREDENTIALS='1')
    values = {'username': 'private-person', 'password': 'Private-P4ssword'}
    caplog.set_level(logging.DEBUG)
    async with open_session(tmp_path, monkeypatch, '/fx/hlogin') as (service, opened):
        sid = opened['session_id']
        started = await start_handoff(service, sid, decision_id=opened['decision']['decision_id'])
        viewer = await user_session(started['handoff']['url'])
        try:
            await viewer.ws.send_json({'t': 'credentials_request'})
            assert await viewer.wait_for(lambda: any(m.get('t') == 'credentials' and m.get('status') == 'offer'
                                                    for m in viewer.messages)), viewer.messages
            offer = next(m for m in viewer.messages if m.get('t') == 'credentials' and m.get('status') == 'offer')
            assert offer['origin'] == 'https://example.com' and offer['fields'] == ['username', 'password']
            await viewer.ws.send_json({'t': 'credentials_fill', 'request_id': offer['request_id'], 'values': values})
            assert await viewer.wait_for(lambda: any(m.get('t') == 'credentials' and m.get('status') == 'filled'
                                                    for m in viewer.messages)), viewer.messages
            assert all(value not in json.dumps(viewer.messages) for value in values.values())
            await viewer.click(80, 220)
            await viewer.quiet(1.0)
            end = await end_with_done(service, sid, viewer)
            assert end['guard_state']['login'] == 'complete'
            assert 'Hello [redacted]' in snapshot_text(end)
            assert 'your password is [redacted]' in snapshot_text(end)
            evidence = json.dumps(end) + caplog.text
            assert all(value not in evidence for value in values.values())
        finally:
            await viewer.close()

async def test_ac63_67_sso_through_the_viewer_with_the_approval_gate_cookie_clearing_and_no_persistence(tmp_path, monkeypatch):
    urls = []
    async with open_session(tmp_path, monkeypatch, '/fx/sso') as (service, opened):
        sid = opened['session_id']
        urls.append(opened['url'])
        blocked = await service.act(sid, [{'type': 'click', 'ref': ref_for(opened, 'link "Sign in with Google"')}])
        d = blocked['decision']
        assert blocked['status'] == 'needs_user_decision' and d['reason'] == 'sso'
        assert (d['origin'], d['idp'], d['destination_host'], d['handoff_available']) == (
            'https://example.com', 'google', 'accounts.google.com', True)
        urls.append(blocked['url'])
        started = await start_handoff(service, sid, decision_id=d['decision_id'])
        viewer = await ViewerClient(started['handoff']['url']).open()
        assert await viewer.wait_for(lambda: any(m.get('t') == 'ready' for m in viewer.messages))
        await viewer.quiet(0.3)
        gate = viewer.last_state()
        assert gate['gate'] == 'pending' and gate['input_enabled'] is False, 'before Allow input is disabled'
        await viewer.click(60, 28)                    # a click on the IdP link before Allow: dropped
        await viewer.quiet(0.8)
        assert not events(viewer, 'nav'), 'the page did not move before Allow'
        await viewer.allow_sso(True)
        assert await viewer.wait_active()
        await viewer.click(60, 28)                    # now the IdP is reachable
        assert await viewer.wait_for(lambda: navigated_to(viewer, 'accounts.google.com'))
        await viewer.quiet()
        await viewer.click(60, 180)                   # Next
        await viewer.quiet()
        await viewer.click(60, 120)                   # Allow (consent): back to the relying party
        assert await viewer.wait_for(lambda: navigated_to(viewer, 'example.com'))
        await viewer.quiet()
        end = await end_with_done(service, sid, viewer)
        urls.append(end['url'])
        assert end['status'] == 'ok' and end['handoff']['idp_used'] is True and end['handoff']['outcome'] == 'done'
        assert 'Signed in as dana via Google' in snapshot_text(end) and end['guard_state']['login'] == 'complete'
        home = await service.act(sid, [{'type': 'click', 'ref': ref_for(end, 'link "Home"')}], snapshot='full')
        urls.append(home['url'])
        await asyncio.sleep(1.5)                      # the page lists the fixture server's hit log when it loads
        shown = await service.act(sid, [{'type': 'scroll', 'direction': 'down'}], snapshot='full')
        cleared = re.search(r'CLEARED (\d+) remaining=(\[[^\]]*\])', snapshot_text(shown))
        assert cleared, snapshot_text(shown)
        assert int(cleared.group(1)) >= 1 and 'SID' not in cleared.group(2) and 'google.com' not in cleared.group(2), cleared.group(0)
        assert 'site_session@example.com' in cleared.group(2), "the site's own session cookie is kept"
        again = await service.act(sid, [{'type': 'click', 'ref': ref_for(shown, 'link "Sign in with Google"')}])
        assert again['decision']['reason'] == 'sso', 'the approval did not persist'
        urls.append(again['url'])
        assert not any('accounts.google.com' in (u or '') for u in urls), urls


async def test_ac64_popup_variant_is_held_relayed_and_other_popups_are_refused(tmp_path, monkeypatch):
    async with open_session(tmp_path, monkeypatch, '/fx/sso') as (service, opened):
        sid = opened['session_id']
        blocked = await service.act(sid, [{'type': 'click', 'ref': ref_for(opened, 'link "Sign in with Google"')}])
        started = await start_handoff(service, sid, decision_id=blocked['decision']['decision_id'])
        viewer = await user_session(started['handoff']['url'], sso=True)
        await viewer.click(100, 100)                  # "Open Google popup"
        assert await viewer.wait_for(lambda: events(viewer, 'popup_opened'))
        assert await viewer.wait_for(lambda: any(m.get('target') == 'popup' for m in viewer.messages if m.get('t') == 'meta'))
        await viewer.click(60, 120)                   # Done inside the popup
        assert await viewer.wait_for(lambda: events(viewer, 'popup_closed'))
        await viewer.click(100, 220)                  # a popup to a host that is not approved
        assert await viewer.wait_for(lambda: events(viewer, 'popup_refused'))
        end = await end_with_done(service, sid, viewer)
        assert end['status'] == 'ok' and end['handoff']['idp_used'] is True
        reloaded = await service.act(sid, [{'type': 'click', 'ref': ref_for(end, 'link "Reload hits"')}], snapshot='full')
        assert reloaded['status'] == 'ok'
        needle = 'GET /fx/msg/https%3A%2F%2Faccounts.google.com/signed-in'
        shown = None
        for _ in range(40):                           # poll: the page lists the hit log once its fetch completes
            shown = await service.act(sid, [{'type': 'scroll', 'direction': 'down'}], snapshot='full')
            if needle in snapshot_text(shown):
                break
            await asyncio.sleep(0.25)
        assert needle in snapshot_text(shown), 'the popup reached its opener'


async def test_ac68_a_google_rejection_page_is_reported_and_the_page_is_taken_back_to_the_site(tmp_path, monkeypatch):
    async with open_session(tmp_path, monkeypatch, '/fx/sso') as (service, opened):
        sid = opened['session_id']
        blocked = await service.act(sid, [{'type': 'click', 'ref': ref_for(opened, 'link "Sign in with Google"')}])
        started = await start_handoff(service, sid, decision_id=blocked['decision']['decision_id'])
        viewer = await user_session(started['handoff']['url'], sso=True)
        await viewer.click(60, 158)                   # "Sign in (rejected)"
        assert await viewer.wait_for(lambda: navigated_to(viewer, 'accounts.google.com'))
        await viewer.quiet(1.0)                       # the rejection page has drawn (the flake of a fixed 1 s sleep on a loaded machine)
        end = await end_with_done(service, sid, viewer)
        h = end['handoff']
        assert h['idp_rejected_browser'] is True and h['ended_off_site'] is True and h['idp_used'] is True
        assert end['url'].startswith('https://example.com/fx/sso') and 'accounts.google.com' not in end['url']


async def test_s_m1_a_password_field_on_a_verification_page_raises_the_red_banner_in_the_viewer(tmp_path, monkeypatch):
    async with open_session(tmp_path, monkeypatch, '/fx/hphish') as (service, opened):
        sid = opened['session_id']
        started = await start_handoff(service, sid, reason='captcha')
        viewer = await user_session(started['handoff']['url'])
        assert await viewer.wait_for(lambda: events(viewer, 'credential_visible'), timeout=15), 'the container noticed the field'
        assert events(viewer, 'credential_visible')[0]['banner'] == handoff_module.CREDENTIAL_BANNER
        end = await end_with_done(service, sid, viewer)
        assert end['status'] in {'ok', 'needs_user_decision'}
        assert handoff_module.CREDENTIAL_BANNER not in json.dumps(end), 'the banner is for the user, the model never sees it'


LASTGOOD_JS = GUARD_JS + ("const G=require('/opt/app/session_guards.cjs'),mf=G.mainFrameNavigated;G.mainFrameNavigated=function(u,s){const r=mf(u,s);"
                          "HITS.push('LASTGOOD '+String(s.lastGoodUrl).replace(/^https:\\/\\//,''));return r};")


async def test_n1_a_pin_typed_into_a_field_the_classifier_does_not_recognise_never_reaches_the_model(tmp_path, monkeypatch, caplog):
    async with open_session(tmp_path, monkeypatch, '/fx/hpin') as (service, opened):
        sid = opened['session_id']
        started = await start_handoff(service, sid, reason='login')
        viewer = await user_session(started['handoff']['url'])
        await viewer.click(100, 115)                    # the PIN field (masked by CSS, named "pin")
        await viewer.type('4829')
        await viewer.click(100, 165)                    # an ordinary field: also typed into
        await viewer.type('hello there')
        await viewer.quiet(0.8)
        end = await end_with_done(service, sid, viewer)
        blob = json.dumps(end)
        assert '4829' not in blob and 'hello there' not in blob, 'N1: neither the PIN nor the note is in what the model reads'
        text = snapshot_text(end)
        assert 'PIN' in text and 'filled' in text, text
        assert '4829' not in '\n'.join(r.getMessage() for r in caplog.records)
        shown = await service.act(sid, [{'type': 'scroll', 'direction': 'down'}], snapshot='full')
        assert '4829' not in json.dumps(shown) and 'hello there' not in json.dumps(shown), 'and not in later calls either'


async def test_n1_a_600_character_paste_into_an_unrecognised_textarea_shows_only_filled(tmp_path, monkeypatch):
    """The first 200 characters of a value over 512 used to reach the model: the field was skipped before it was marked."""
    pasted = 'LEAK-' + ''.join(f'{i:03d}' for i in range(200))[:595]            # 600 characters, distinctive
    assert len(pasted) == 600
    async with open_session(tmp_path, monkeypatch, '/fx/hmemo') as (service, opened):
        sid = opened['session_id']
        started = await start_handoff(service, sid, reason='login')
        viewer = await user_session(started['handoff']['url'])
        await viewer.click(100, 150)
        await viewer.input({'kind': 'text', 'text': pasted, 'paste': True})
        await viewer.quiet(0.8)
        end = await end_with_done(service, sid, viewer)
        text = snapshot_text(end)
        assert 'LEAK-' not in json.dumps(end) and pasted[:60] not in json.dumps(end), 'nothing of the paste reaches the model'
        assert 'Memo' in text and 'filled' in text, text


async def test_l1_done_while_still_on_the_identity_providers_page_ends_on_the_site_not_on_an_error_page(tmp_path, monkeypatch):
    async with open_session(tmp_path, monkeypatch, '/fx/sso', guard_js=LASTGOOD_JS) as (service, opened):
        sid = opened['session_id']
        blocked = await service.act(sid, [{'type': 'click', 'ref': ref_for(opened, 'link "Sign in with Google"')}])
        started = await start_handoff(service, sid, decision_id=blocked['decision']['decision_id'])
        viewer = await user_session(started['handoff']['url'], sso=True)
        await viewer.click(60, 28)
        assert await viewer.wait_for(lambda: navigated_to(viewer, 'accounts.google.com'))
        await viewer.quiet(1.0)
        end = await end_with_done(service, sid, viewer)        # Done while ON Google's page
        assert end['handoff']['ended_off_site'] is True and end['handoff']['idp_used'] is True
        assert end['url'].startswith('https://example.com/fx/sso'), end['url']
        assert 'chrome-error' not in end['url'] and 'Example Air' in snapshot_text(end)
        # The cause, observed directly (history can mask it): the provider's page was never remembered as the last good page.
        reloaded = await service.act(sid, [{'type': 'click', 'ref': ref_for(end, 'link "Reload hits"')}], snapshot='full')
        assert reloaded['status'] == 'ok'
        text = ''
        for _ in range(40):
            text = snapshot_text(await service.act(sid, [{'type': 'scroll', 'direction': 'down'}], snapshot='full'))
            if 'LASTGOOD' in text:
                break
            await asyncio.sleep(0.25)
        assert 'LASTGOOD example.com' in text and 'LASTGOOD accounts.google.com' not in text, text


async def test_ac66_every_handoff_needs_a_host_issued_decision_and_sso_is_refused_on_googles_own_sites(tmp_path, monkeypatch):
    async with open_session(tmp_path, monkeypatch, '/fx/sso', host='www.google.com',
                            hosts=('www.google.com', 'accounts.google.com')) as (service, opened):
        sid = opened['session_id']
        result = await service.act(sid, [{'type': 'handoff', 'decision_id': issue_decision(service, sid, 'sso', opened['url'])}])
        assert result['status'] == 'handoff_refused' and result['refusal'] == 'idp_site'
    async with open_session(tmp_path, monkeypatch, '/fx/animated') as (service, opened):
        for reason in ('sso', 'login', 'captcha'):          # hardening (a): the agent cannot start any handoff by itself
            result = await service.act(opened['session_id'], [{'type': 'handoff', 'reason': reason}])
            assert result['status'] == 'invalid_request', (reason, result['status'])


# ---- AC 61: payment hosts stay blocked while the user drives the page ----------------------------------------------------------------

async def test_ac61_a_payment_host_is_still_aborted_when_the_user_makes_the_page_request_it_during_a_handoff(tmp_path, monkeypatch):
    async with open_session(tmp_path, monkeypatch, '/fx/stripe') as (service, opened):
        sid = opened['session_id']
        before = opened['network']['blocked_requests']
        started = await start_handoff(service, sid, reason='login')
        viewer = await user_session(started['handoff']['url'])
        await viewer.click(100, 40)                    # the page now asks for https://js.stripe.com/...
        await viewer.quiet(1.0)
        end = await end_with_done(service, sid, viewer)
        assert end['status'] == 'ok' and 'stripe: blocked' in snapshot_text(end), snapshot_text(end)
        assert end['network']['blocked_requests'] > before, 'the container aborted it (counted), the viewer is no way around the rule'


# ---- AC 69, 70: frame flow, memory, timers --------------------------------------------------------------------------------------------

async def test_ac69_70_frame_flow_memory_idle_pause_wall_extension_and_the_handoff_limit(tmp_path, monkeypatch):
    async with open_session(tmp_path, monkeypatch, '/fx/animated', idle_s=4) as (service, opened):
        sid = opened['session_id']
        live = service.manager.session
        service.manager.handoff_limits = handoff_module.HandoffLimits(count=1)
        wall_before = live.wall_deadline
        started = await start_handoff(service, sid, reason='login')
        viewer = await user_session(started['handoff']['url'])
        t0, n0 = time.monotonic(), len(viewer.frames)
        await asyncio.sleep(6)
        fps = (len(viewer.frames) - n0) / (time.monotonic() - t0)
        assert 3 <= fps <= 12.5, f'{fps:.1f} fps (an animated page, max 10)'
        assert sum(len(j) for _, j in viewer.frames[n0:]) / 6 < 2_000_000, 'under 2 MB/s'
        stats = subprocess.run(['docker', 'stats', '--no-stream', '--format', '{{.MemUsage}}', live.name],
                               capture_output=True, text=True, check=False).stdout
        used = re.match(r'([\d.]+)(MiB|GiB)', stats.strip())
        mem_mib = float(used.group(1)) * (1024 if used and used.group(2) == 'GiB' else 1) if used else 0
        print('HANDOFF_MEMORY_MIB', mem_mib)                                       # recorded in the addendum (AC 69)
        assert 0 < mem_mib < 2048, stats
        viewer.ack = False                                                          # a stalled viewer
        await asyncio.sleep(0.5)
        base = len(viewer.frames)
        await asyncio.sleep(3)
        assert len(viewer.frames) - base <= 2, 'at most the credits in flight'
        viewer.ack = True
        assert service.manager.session is live, 'the idle timer (4 s) did not fire during a 10 s handoff'
        end = await end_with_done(service, sid, viewer)
        assert end['status'] == 'ok' and live.wall_deadline > wall_before, 'the wall grew by the handoff time'
        third = await service.act(sid, [{'type': 'handoff', 'decision_id': issue_decision(service, sid, 'login', end['url'])}])
        assert third['status'] == 'handoff_refused' and third['refusal'] == 'handoff_limit'


# ---- AC 71: the MCP is killed during a handoff ---------------------------------------------------------------------------------------------

async def test_ac71_sigkill_of_the_mcp_during_a_handoff_leaves_no_listener_and_no_container(tmp_path, monkeypatch):
    child = subprocess.Popen([sys.executable, str(HERE / 'handoff_sigkill_child.py'), str(tmp_path)], stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, text=True, env=dict(os.environ), cwd=HERE.parent)
    try:
        line = await asyncio.get_running_loop().run_in_executor(None, child.stdout.readline)
        info = json.loads(line)
        assert info['status'] == 'handoff_active'

        def running():
            return subprocess.run(['docker', 'ps', '--format', '{{.Names}}'], capture_output=True, text=True,
                                  check=False).stdout.split()

        assert info['name'] in running()
        os.kill(info['pid'], signal.SIGKILL)
        child.wait(timeout=10)
        killed_at = time.monotonic()
        deadline = killed_at + 10
        while time.monotonic() < deadline and info['name'] in running():
            await asyncio.sleep(0.5)
        assert info['name'] not in running(), 'the container exits within 10 s of its owner dying'
        assert time.monotonic() - killed_at <= 10.5
        assert await refused(info['port'], 2.0)
        listening = subprocess.run(['lsof', '-nP', f'-iTCP:{info["port"]}', '-sTCP:LISTEN'], capture_output=True, text=True,
                                   check=False).stdout
        assert listening.strip() == '', 'no socket remains'
        # The next MCP start sweeps cleanly: the dead owner's container is gone from `docker ps -a`, and a new session on the
        # same lock opens and works (a stale lock or a leftover container would refuse or break it).
        leftovers = subprocess.run(['docker', 'ps', '-a', '--filter', f'name={info["name"]}', '--format', '{{.Names}}'],
                                   capture_output=True, text=True, check=False).stdout.split()
        assert leftovers == [], leftovers
        async with open_session(tmp_path, monkeypatch, '/fx/animated') as (service, opened):
            assert opened['status'] == 'ok'
            assert (await service.act(opened['session_id'], [{'type': 'scroll', 'direction': 'down'}]))['status'] == 'ok'
    finally:
        if child.poll() is None:
            child.kill()


def test_the_delivery_interface_is_the_one_place_that_knows_how_the_url_travels():
    assert issubclass(session_tools.UrlDelivery, session_tools.HandoffDelivery)
    assert issubclass(session_tools.ElicitationDelivery, session_tools.HandoffDelivery)
