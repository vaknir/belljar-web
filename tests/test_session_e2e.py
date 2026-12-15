"""End-to-end session tests: SessionService -> SessionManager -> real container -> real Chromium.

Run with BELLJAR_TEST_ONLINE=1 (needs Docker and the online image). Fixture pages are served inside the
container (see session_harness.py), so the production guards, budgets and settle logic all run.
Acceptance-criteria numbers refer to docs/design/session-mode-design.md section 7.
"""

import asyncio
import json
import os
from contextlib import asynccontextmanager

import pytest
from session_fixtures import ROUTES
from session_harness import (
    LIVE,
    container_names,
    docker_sync,
    make_service,
    record_container_frames,
    ref_for,
    secret_dir,
    secret_variants,
    snapshot_text,
    swap_before_resolve,
    use_fixtures,
    write_secret,
)

from belljar_web import config, session_tools

pytestmark = LIVE
SITE = 'https://example.com'


@asynccontextmanager
async def opened(tmp_path, monkeypatch, path, *, hosts=('example.com',), host='example.com', routes=ROUTES,
                 guard_js='', **limits):
    use_fixtures(monkeypatch, routes, hosts=hosts, guard_js=guard_js)
    svc = make_service(tmp_path, **limits)
    result = await svc.open(f'https://{host}{path}')
    assert result['status'] != 'unavailable', result
    try:
        yield svc, result
    finally:
        if result.get('session_id'):
            await svc.close(result['session_id'])


def kinds(result):
    return [(r['outcome'], r['error_kind']) for r in result['results']]


# ------------------------------------------------------------------------------ actions (3.3)

async def test_batch_stops_at_first_failure_overlay_is_obscured_and_page_cannot_see_refs(tmp_path, monkeypatch):
    """AC 8, 11, 12, 7 (no act frame for an invalid batch)."""
    async with opened(tmp_path, monkeypatch, '/fx/basic') as (svc, r):
        assert r['status'] == 'ok' and r['snapshot']['mode'] == 'full'
        sid, live = r['session_id'], svc.manager.session
        safe1, under, safe2 = (ref_for(r, 'button "Safe one"'), ref_for(r, 'button "Under overlay"'),
                               ref_for(r, 'button "Safe two"'))
        seq = live.transport.seq
        for bad in ([{'type': 'teleport'}], [{'type': 'back'}] * 9, [{'type': 'type', 'ref': safe1, 'text': 'x' * 257}],
                    [{'type': 'press', 'key': 'Control+A'}], [{'type': 'click'}], [{'type': 'click', 'ref': 'e1', 'x': 1}],
                    [], 'click'):
            rejected = await svc.act(sid, bad)
            assert rejected['status'] == 'invalid_request', bad
        assert live.transport.seq == seq, 'an invalid batch must not reach the container'

        r2 = await svc.act(sid, [{'type': 'click', 'ref': safe1}, {'type': 'click', 'ref': under},
                                 {'type': 'click', 'ref': safe2}])
        assert r2['status'] == 'action_failed' and r2['stopped_reason'] == 'action_failed'
        assert kinds(r2) == [('done', None), ('failed', 'obscured'), ('skipped', None)]
        cover = r2['results'][1]['covered_by']
        assert {k: cover[k] for k in ('role', 'name')} == {'role': 'dialog', 'name': 'Newsletter signup'}
        assert cover['hint'] and isinstance(cover['controls'], int) and cover['shadow'] is False, cover
        assert live.transport.seq == seq + 2, 'only executed actions send frames'
        alone = await svc.act(sid, [{'type': 'click', 'ref': under}])
        assert kinds(alone) == [('failed', 'obscured')] and alone['timings']['call_ms'] < 4500, alone['timings']
        # (the page keeps mutating its own text, so the first click's settle runs to its 5 s cap: that is
        # why the single failing action is timed on its own)

        r3 = await svc.act(sid, [{'type': 'wait_for_text', 'text': 'scan: clean mutations=0', 'timeout_ms': 6000}],
                           snapshot='full')
        assert r3['status'] == 'ok', r3
        text = snapshot_text(r3)
        assert 'clicks: ok' in text and 'under' not in text.split('clicks:')[1].split('\n')[0]  # handler never fired
        assert 'scan: clean mutations=0' in text, text  # AC 12: nothing readable or written in the page


async def test_every_primitive(tmp_path, monkeypatch):
    async with opened(tmp_path, monkeypatch, '/fx/basic') as (svc, r):
        sid = r['session_id']
        box, colour, reveal = (ref_for(r, 'Search box'), ref_for(r, 'Colour'), ref_for(r, 'button "Reveal"'))
        r2 = await svc.act(sid, [
            {'type': 'type', 'ref': box, 'text': 'abc', 'keys': True},
            {'type': 'type', 'ref': box, 'text': 'def', 'clear': False},
            {'type': 'select', 'ref': colour, 'option': ' blue '},
            {'type': 'press', 'key': 'Tab'},
            {'type': 'scroll', 'direction': 'down', 'amount': 'half'},
            {'type': 'scroll', 'direction': 'up'},
            {'type': 'click', 'ref': reveal},
            {'type': 'wait_for_text', 'text': 'LATE text REVEALED', 'timeout_ms': 5000}], snapshot='full')
        assert r2['status'] == 'ok', r2['results']
        assert all(o == 'done' for o, _ in kinds(r2))
        assert 'value="abcdef"' in snapshot_text(r2) and 'value="Blue"' in snapshot_text(r2)
        r3 = await svc.act(sid, [{'type': 'select', 'ref': colour, 'option': 'Purple'}])
        assert kinds(r3) == [('failed', 'option_not_found')]
        r4 = await svc.act(sid, [{'type': 'wait_for_text', 'text': 'never appears', 'timeout_ms': 500}])
        assert kinds(r4) == [('failed', 'text_not_found')]
        r5 = await svc.act(sid, [{'type': 'back'}])
        assert kinds(r5) == [('failed', 'no_history')]
        r6 = await svc.act(sid, [{'type': 'click', 'ref': ref_for(r, 'Go to page 2')}, {'type': 'back'}])
        assert r6['status'] == 'ok' and r6['url'].endswith('/fx/basic'), r6['results']


async def test_ref_from_previous_document_is_stale_and_refs_are_never_reissued(tmp_path, monkeypatch):
    """AC 9."""
    async with opened(tmp_path, monkeypatch, '/fx/basic') as (svc, r):
        sid = r['session_id']
        old = ref_for(r, 'button "Safe one"')
        r2 = await svc.act(sid, [{'type': 'click', 'ref': ref_for(r, 'Go to page 2')}])
        assert r2['snapshot']['mode'] == 'full' and r2['snapshot']['delta_fallback'] == 'navigation'
        r3 = await svc.act(sid, [{'type': 'click', 'ref': old}])
        assert kinds(r3) == [('failed', 'stale_ref')]
        r4 = await svc.act(sid, [{'type': 'click', 'ref': 'e99999'}])
        assert kinds(r4) == [('failed', 'unknown_ref')]
        r5 = await svc.act(sid, [{'type': 'click', 'ref': ref_for(r2, 'Back to basic')}])
        fresh = {int(x[1:]) for x in __import__('re').findall(r'\[(e\d+)\]', snapshot_text(r5))}
        assert fresh and min(fresh) > int(old[1:]), 'refs only ever grow'


async def test_label_change_after_snapshot_is_ref_changed_and_click_never_lands(tmp_path, monkeypatch):
    """AC 10. The page renames the button between the host's snapshot and the container's check (no timers)."""
    guard = swap_before_resolve("document.getElementById('swap').textContent='Pay now'")
    async with opened(tmp_path, monkeypatch, '/fx/basic', guard_js=guard) as (svc, r):
        target = ref_for(r, 'button "Continue"')
        r2 = await svc.act(r['session_id'], [{'type': 'click', 'ref': target}])
        assert kinds(r2) == [('failed', 'ref_changed')]
        assert 'refs in the snapshot of this result' in r2['results'][0]['message']
        r3 = await svc.act(r['session_id'], [{'type': 'scroll', 'direction': 'down'}], snapshot='full')
        assert 'clicks: none' in snapshot_text(r3)


async def test_form_action_swap_and_big_move_are_ref_changed(tmp_path, monkeypatch):
    """AC 41, deterministic: the mutation runs right before the container resolves the ref."""
    guard = swap_before_resolve("document.getElementById('f').setAttribute('action','/fx/other')")
    async with opened(tmp_path, monkeypatch, '/fx/swap-action', guard_js=guard) as (svc, r):
        r2 = await svc.act(r['session_id'], [{'type': 'click', 'ref': ref_for(r, 'button "Go"')}])
        assert kinds(r2) == [('failed', 'ref_changed')]
        assert r2['url'].endswith('/fx/swap-action'), 'the swapped form was never submitted'
    guard = swap_before_resolve("document.getElementById('b').style.left='400px'")
    async with opened(tmp_path, monkeypatch, '/fx/move', guard_js=guard) as (svc, r):
        r2 = await svc.act(r['session_id'], [{'type': 'click', 'ref': ref_for(r, 'button "Go"')}])
        assert kinds(r2) == [('failed', 'ref_changed')]
        r3 = await svc.act(r['session_id'], [{'type': 'scroll', 'direction': 'down'}], snapshot='full')
        assert 'clicks: none' in snapshot_text(r3)


async def test_spa_pushstate_url_change_keeps_the_delta_with_a_url_line(tmp_path, monkeypatch):
    """AC 42 (the URL-change half; the pure diff cases are unit tests in test_snapshot_delta.py), as changed on 2026-12-13: an address
    rewritten in place with every ref still there is a delta whose second line is the new address, not a full snapshot. A route that
    replaces most of the page still falls back (test_snapshot_delta.py)."""
    async with opened(tmp_path, monkeypatch, '/fx/spa') as (svc, r):
        r2 = await svc.act(r['session_id'], [{'type': 'click', 'ref': ref_for(r, 'button "Next"')}])
        assert r2['snapshot']['mode'] == 'delta' and r2['snapshot']['delta_fallback'] is None, r2['snapshot']
        text = snapshot_text(r2)
        assert '\nurl: https://example.com/fx/spa/step2\n' in text and 'Step 2 content' in text and 'heading' not in text


async def test_large_listbox_is_collapsed(tmp_path, monkeypatch):
    async with opened(tmp_path, monkeypatch, '/fx/listbox') as (_, r):
        text = snapshot_text(r)
        assert text.count('option "Airport') == 25
        assert '[1507 more options not shown' in text
        assert r['snapshot']['nodes'] < 60 and not r['snapshot']['truncated']


# ------------------------------------------------------------------ fields and secrets (5.2, 5.4)

async def test_plain_typing_into_sensitive_fields(tmp_path, monkeypatch):
    """AC 18."""
    async with opened(tmp_path, monkeypatch, '/fx/signup') as (svc, r):
        pw = ref_for(r, 'New password')
        r2 = await svc.act(r['session_id'], [{'type': 'type', 'ref': pw, 'text': 'hunter2hunter2'}], snapshot='full')
        assert kinds(r2) == [('failed', 'field_forbidden')]
        assert 'filled' not in next(ln for ln in snapshot_text(r2).splitlines() if 'New password' in ln)
    async with opened(tmp_path, monkeypatch, '/fx/cardpage') as (svc, r):
        assert r['status'] == 'needs_user_decision' and r['decision']['reason'] == 'payment'
        for label in ('Card number', 'Security code'):
            r2 = await svc.act(r['session_id'], [{'type': 'type', 'ref': ref_for(r, label), 'text': '4111111111111111'}],
                               snapshot='full')
            assert kinds(r2) == [('failed', 'field_forbidden')]
            assert 'filled' not in next(ln for ln in snapshot_text(r2).splitlines() if label in ln)
    async with opened(tmp_path, monkeypatch, '/fx/otp-only') as (svc, r):
        assert r['status'] == 'needs_user_decision' and r['decision']['reason'] == 'otp'
        r2 = await svc.act(r['session_id'], [{'type': 'type', 'ref': ref_for(r, 'One time code'), 'text': '123456'}])
        assert r2['status'] == 'needs_user_decision' and r2['decision']['reason'] == 'otp'
        assert 'filled' not in snapshot_text(r2)


async def test_visible_login_stops_the_batch_and_decision_tells_agent_the_secure_flow(tmp_path, monkeypatch):
    """AC 19, and the §5.4 decision contract."""
    secret_dir(tmp_path, monkeypatch)
    async with opened(tmp_path, monkeypatch, '/fx/login-start') as (svc, r):
        assert r['status'] == 'ok'
        show, other = ref_for(r, 'button "Show login"'), ref_for(r, 'button "Other"')
        r2 = await svc.act(r['session_id'], [{'type': 'click', 'ref': show}, {'type': 'click', 'ref': other},
                                             {'type': 'click', 'ref': other}])
        assert r2['status'] == 'needs_user_decision' and r2['stopped_reason'] == 'login'
        assert kinds(r2) == [('done', None), ('skipped', None), ('skipped', None)]
        decision = r2['decision']
        assert decision['reason'] == 'login' and decision['origin'] == SITE
        assert set(decision['field_refs']) == {'username', 'password'}
        assert decision['decision_id'].startswith('d_') and decision['expires_s'] == 300
        for needle in ('request_secret', 'delivery', 'NOT ask', 'origin'):
            assert needle.lower() in decision['message'].lower(), needle
        assert 'clicks: none' in snapshot_text(await svc.act(r['session_id'], [{'type': 'scroll', 'direction': 'down'}],
                                                             snapshot='full'))


async def test_secret_login_otp_redaction_and_read_only_after_login(tmp_path, monkeypatch):
    """AC 17, 20, 23, 43 (no cookies in results)."""
    directory = secret_dir(tmp_path, monkeypatch)
    async with opened(tmp_path, monkeypatch, '/fx/login') as (svc, r):
        assert r['status'] == 'needs_user_decision' and r['decision']['reason'] == 'login'
        sid, d = r['session_id'], r['decision']
        user, password = write_secret(directory, 'u1', 'alice-test'), write_secret(directory, 'p1', 'S3cr3t-Value')
        submit = ref_for(r, 'button "Sign in"')
        r2 = await svc.act(sid, [
            {'type': 'type_secret', 'ref': d['field_refs']['username'], 'secret_file': user, 'decision_id': d['decision_id']},
            {'type': 'type_secret', 'ref': d['field_refs']['password'], 'secret_file': password,
             'decision_id': d['decision_id']},
            {'type': 'click', 'ref': submit}], snapshot='full')
        dump = json.dumps(r2)
        assert 'S3cr3t-Value' not in dump and 'alice-test' not in dump and 'SESSIONCOOKIE' not in dump
        assert 'Set-Cookie' not in dump
        assert [o for o, _ in kinds(r2)] == ['done'] * 3, r2['results']
        assert not os.path.exists(user) and not os.path.exists(password), 'secret files are single use'
        for entry in r2['results']:  # no value, length or per-action timing
            assert set(entry) <= {'i', 'type', 'ref', 'outcome', 'error_kind'}
        assert 'Welcome [redacted]' in snapshot_text(r2), snapshot_text(r2)  # AC 20 echo is scrubbed
        # AC 23: the OTP step is a new decision
        assert r2['status'] == 'needs_user_decision' and r2['decision']['reason'] == 'otp', r2['status']
        otp = r2['decision']
        code = ref_for(r2, 'Code')
        code_file = write_secret(directory, 'o1', '482913')
        r3 = await svc.act(sid, [{'type': 'type_secret', 'ref': otp['field_refs']['otp'], 'secret_file': code_file,
                                  'decision_id': otp['decision_id']}])
        assert r3['status'] == 'ok' and kinds(r3) == [('done', None)] and not os.path.exists(code_file)
        again = write_secret(directory, 'o2', '111111')
        r4 = await svc.act(sid, [{'type': 'type_secret', 'ref': code, 'secret_file': again,
                                  'decision_id': otp['decision_id']}])
        assert kinds(r4) == [('failed', 'secret_not_allowed')] and os.path.exists(again), 'second use is rejected'
        r5 = await svc.act(sid, [{'type': 'click', 'ref': ref_for(r3, 'button "Verify"')}], snapshot='full')
        assert r5['status'] == 'ok' and 'Account' in snapshot_text(r5), r5['results']
        # Authenticated sessions are read-only by default: no buttons, links still work.
        cancel = ref_for(r5, 'button "Cancel booking"')
        r6 = await svc.act(sid, [{'type': 'click', 'ref': cancel}])
        assert r6['status'] == 'needs_user_decision' and r6['decision']['reason'] == 'account_action'
        assert 'clicks: none' in snapshot_text(await svc.act(sid, [{'type': 'scroll', 'direction': 'down'}],
                                                             snapshot='full'))
        r7 = await svc.act(sid, [{'type': 'click', 'ref': ref_for(r5, 'link "My trips"')}])
        assert r7['status'] == 'ok' and r7['url'].endswith('/fx/page2')


async def test_secret_rejections_never_send_an_act_frame(tmp_path, monkeypatch):
    """AC 21 (file checks end to end) and AC 22 (decision and target checks)."""
    directory = secret_dir(tmp_path, monkeypatch)
    async with opened(tmp_path, monkeypatch, '/fx/login') as (svc, r):
        sid, d, live = r['session_id'], r['decision'], svc.manager.session
        field, did = d['field_refs']['password'], d['decision_id']
        seq = live.transport.seq

        def act(path, ref=field, decision=did):
            return svc.act(sid, [{'type': 'type_secret', 'ref': ref, 'secret_file': path, 'decision_id': decision}])

        loose = write_secret(directory, 'loose', 'S3cr3t-Value', mode=0o644)
        outside = tmp_path / 'outside'
        outside.write_text('S3cr3t-Value\n')
        outside.chmod(0o600)
        big = write_secret(directory, 'big', 'x' * 600)
        # (this test makes more bad attempts than a session may: the bound has its own tests in test_secret_requests.py)
        monkeypatch.setattr(session_tools, 'SECRET_FAILURES_PER_SESSION', 99)
        monkeypatch.setattr(session_tools, 'SECRET_FAILURES_PER_PROCESS', 99)
        for path, code in ((loose, 'unusable'), (str(outside), 'outside_dir'), (big, 'unusable'),
                           (str(directory / 'missing'), 'unusable')):
            result = await act(path)
            assert kinds(result) == [('failed', 'invalid_secret_file')], (path, result['results'])
            assert result['results'][0]['secret_error'] == code
        (directory / 'link').symlink_to(outside)
        assert (await act(str(directory / 'link')))['results'][0]['secret_error'] == 'unusable'
        good = write_secret(directory, 'good', 'S3cr3t-Value')
        # AC 22: decision / target checks fail before the file is even read
        for ref, decision in (('e99999', did), (field, 'd_' + 'A' * 22), (d['field_refs']['username'], 'd_' + 'B' * 22)):
            result = await act(good, ref=ref, decision=decision)
            assert kinds(result) == [('failed', 'secret_not_allowed')]
            assert os.path.exists(good), 'a rejected decision must not consume the file'
        assert live.transport.seq == seq, 'no act frame for any rejection'
        monkeypatch.delenv('BELLJAR_SECRET_DIR')
        config.reset()
        result = await act(good)
        assert result['results'][0]['secret_error'] == 'not_configured' and live.transport.seq == seq


async def test_exception_message_containing_the_secret_never_reaches_the_result(tmp_path, monkeypatch):
    """AC 24: a failure inside the container leaks only a fixed error_kind."""
    directory = secret_dir(tmp_path, monkeypatch)
    guard = ("const a=require('/opt/app/session_act.cjs');a.PRIMITIVES.type_secret=async(page,s,frame)=>{"
             "const secret=Buffer.from(frame.action.secret_b64,'base64').toString();"
             "throw new Error('exploded while typing '+secret)}")
    async with opened(tmp_path, monkeypatch, '/fx/login', guard_js=guard) as (svc, r):
        d = r['decision']
        path = write_secret(directory, 'p', 'S3cr3t-Value')
        r2 = await svc.act(r['session_id'], [{'type': 'type_secret', 'ref': d['field_refs']['password'],
                                              'secret_file': path, 'decision_id': d['decision_id']}], snapshot='full')
        assert kinds(r2) == [('failed', 'browser_failure')]
        assert 'S3cr3t-Value' not in json.dumps(r2) and 'exploded' not in json.dumps(r2)


# ------------------------------------------------------------------------- navigation (5.1)

async def test_navigation_off_site_is_blocked_and_subdomain_is_allowed(tmp_path, monkeypatch):
    """AC 25 (link click, script location=); AC 27 is below."""
    async with opened(tmp_path, monkeypatch, '/fx/nav', hosts=('example.com', 'www.example.com')) as (svc, r):
        sid = r['session_id']
        r2 = await svc.act(sid, [{'type': 'click', 'ref': ref_for(r, 'Other site link')}], snapshot='full')
        assert r2['status'] == 'needs_user_decision' and r2['decision']['reason'] == 'external_navigation'
        assert r2['decision']['blocked_host'] == 'example.org' and r2['url'] == f'{SITE}/fx/nav'
        # a blocked navigation can leave a reloaded document behind: use the refs of the latest snapshot
        r3 = await svc.act(sid, [{'type': 'click', 'ref': ref_for(r2, 'button "Script leave"')}], snapshot='full')
        assert r3['decision']['reason'] == 'external_navigation' and r3['decision']['blocked_host'] == 'example.org'
        assert r3['url'] == f'{SITE}/fx/nav'
        r4 = await svc.act(sid, [{'type': 'click', 'ref': ref_for(r3, 'Subdomain link')}])
        assert r4['status'] == 'ok' and r4['url'] == 'https://www.example.com/fx/page2', r4


async def test_redirect_to_another_site_is_stopped_before_it_is_sent(tmp_path, monkeypatch):
    """AC 25 (302). Needs the real httpbingo.org redirector; the hop is judged by the CDP gate."""
    routes = {'/fx/start': {'body': "<h1>Redir</h1><a href='/redirect-to?url=https%3A%2F%2Fexample.org%2F&status_code=302'>"
                                    "Follow redirect</a><p>start</p>"}}
    async with opened(tmp_path, monkeypatch, '/fx/start', hosts=('httpbingo.org',), host='httpbingo.org',
                      routes=routes) as (svc, r):
        r2 = await svc.act(r['session_id'], [{'type': 'click', 'ref': ref_for(r, 'Follow redirect')}])
        assert r2['status'] == 'needs_user_decision' and r2['decision']['reason'] == 'external_navigation', r2
        assert 'example.org' not in r2['url'] and r2['network']['blocked_redirects'] >= 1


async def test_consent_host_and_sso_open(tmp_path, monkeypatch):
    """AC 26."""
    svc = make_service(tmp_path)
    blocked = await svc.open('https://accounts.google.com/')
    assert blocked['status'] == 'blocked' and blocked['reason'] == 'sso_host' and 'session_id' not in blocked
    async with opened(tmp_path, monkeypatch, '/fx/consent-start', hosts=('google.com', 'consent.google.com'),
                      host='google.com') as (svc, r):
        r2 = await svc.act(r['session_id'], [{'type': 'click', 'ref': ref_for(r, 'Continue to consent')}])
        assert r2['status'] == 'needs_user_decision' and r2['decision']['reason'] == 'consent'
        assert r2['decision']['host_category'] == 'consent' and r2['decision']['blocked_host'] == 'consent.google.com'


async def test_payment_host_requests_are_aborted_and_a_payment_iframe_is_a_payment_context(tmp_path, monkeypatch):
    """AC 27."""
    async with opened(tmp_path, monkeypatch, '/fx/stripe-fetch') as (svc, r):
        await asyncio.sleep(1)
        r2 = await svc.act(r['session_id'], [{'type': 'scroll', 'direction': 'down'}], snapshot='full')
        assert 'STRIPE BLOCKED' in snapshot_text(r2) and 'LEAK' not in snapshot_text(r2)
        assert r2['network']['blocked_requests'] >= 1
    async with opened(tmp_path, monkeypatch, '/fx/stripe-frame') as (svc, r):
        assert r['status'] == 'needs_user_decision' and r['decision']['reason'] == 'payment'
        assert 'frame host=js.stripe.com' in snapshot_text(r)


# --------------------------------------------------------------- payment and commit (5.3)

async def test_checkout_page_allows_only_scroll_wait_back(tmp_path, monkeypatch):
    """AC 29."""
    async with opened(tmp_path, monkeypatch, '/fx/checkout') as (svc, r):
        assert r['status'] == 'needs_user_decision' and r['decision']['reason'] == 'payment'
        sid = r['session_id']
        r2 = await svc.act(sid, [{'type': 'click', 'ref': ref_for(r, 'button "Continue"')}])
        assert r2['status'] == 'needs_user_decision' and r2['decision']['reason'] == 'payment'
        assert kinds(r2) == [('skipped', None)]
        r3 = await svc.act(sid, [{'type': 'scroll', 'direction': 'down'}, {'type': 'wait_for_text', 'text': 'tall'}])
        assert r3['status'] == 'ok' and kinds(r3) == [('done', None), ('done', None)]
        r4 = await svc.act(sid, [{'type': 'back'}])
        assert kinds(r4) == [('failed', 'no_history')] and r4['status'] == 'action_failed'
        r5 = await svc.act(sid, [{'type': 'scroll', 'direction': 'down'}], snapshot='full')
        assert 'clicks: none' in snapshot_text(r5)


async def test_click_that_lands_on_a_payment_page_stops_the_batch(tmp_path, monkeypatch):
    """AC 30."""
    async with opened(tmp_path, monkeypatch, '/fx/step1') as (svc, r):
        assert r['status'] == 'ok'
        r2 = await svc.act(r['session_id'], [{'type': 'click', 'ref': ref_for(r, 'button "Next step"')},
                                             {'type': 'scroll', 'direction': 'down'}])
        assert r2['status'] == 'needs_user_decision' and r2['decision']['reason'] == 'payment'
        assert kinds(r2) == [('done', None), ('skipped', None)] and r2['url'].endswith('/fx/checkout')


async def test_captcha_page_blocks_and_session_stays_open(tmp_path, monkeypatch):
    """AC 31."""
    async with opened(tmp_path, monkeypatch, '/fx/captcha-start') as (svc, r):
        r2 = await svc.act(r['session_id'], [{'type': 'click', 'ref': ref_for(r, 'button "Open results"')}])
        assert r2['status'] == 'blocked' and r2['reason'] == 'captcha' and r2['stopped_reason'] == 'captcha'
        r3 = await svc.act(r['session_id'], [{'type': 'scroll', 'direction': 'down'}])
        assert r3['session_id'] == r['session_id'] and r3['status'] == 'blocked'  # still open, still a CAPTCHA


async def test_unlabeled_icon_button_on_a_funnel_page(tmp_path, monkeypatch):
    """AC 38."""
    async with opened(tmp_path, monkeypatch, '/fx/review') as (svc, r):
        icon = next(ln for ln in snapshot_text(r).splitlines() if ln.lstrip().startswith('[e') and 'button' in ln)
        ref = icon.split(']')[0].lstrip()[1:]
        r2 = await svc.act(r['session_id'], [{'type': 'click', 'ref': ref}])
        assert r2['status'] == 'needs_user_decision' and r2['decision']['reason'] == 'unverified_control'
        assert 'clicks: none' in snapshot_text(await svc.act(r['session_id'], [{'type': 'scroll', 'direction': 'down'}],
                                                             snapshot='full'))


async def test_per_step_guard_pay_is_never_clicked_after_a_benign_first_step(tmp_path, monkeypatch):
    """AC 39."""
    async with opened(tmp_path, monkeypatch, '/fx/detail') as (svc, r):
        r2 = await svc.act(r['session_id'], [{'type': 'click', 'ref': ref_for(r, 'button "Show details"')},
                                             {'type': 'click', 'ref': ref_for(r, 'button "Pay now"')}])
        assert r2['status'] == 'needs_user_decision' and r2['decision']['reason'] == 'payment'
        assert kinds(r2) == [('done', None), ('skipped', None)]
        assert 'clicks: none' in snapshot_text(await svc.act(r['session_id'], [{'type': 'scroll', 'direction': 'down'}],
                                                             snapshot='full'))


async def test_commit_click_blocks_posts_and_beacons_but_search_still_posts(tmp_path, monkeypatch):
    """AC 40."""
    async with opened(tmp_path, monkeypatch, '/fx/contact') as (svc, r):
        sid = r['session_id']
        r2 = await svc.act(sid, [
            {'type': 'type', 'ref': ref_for(r, 'Your name'), 'text': 'Dana'},
            {'type': 'type', 'ref': ref_for(r, 'Email'), 'text': 'dana@example.invalid'},
            {'type': 'click', 'ref': ref_for(r, 'button "Send message"')}])
        assert r2['status'] == 'needs_user_decision' and r2['decision']['reason'] == 'commit', r2['results']
        assert r2['blocked_state_changes'] >= 2 and r2['decision']['blocked_state_changes'] >= 2
        r3 = await svc.act(sid, [{'type': 'wait_for_text', 'text': 'hits:', 'timeout_ms': 3000}], snapshot='full')
        assert 'hits: GET /fx/contact' in snapshot_text(r3) and 'POST' not in snapshot_text(r3), snapshot_text(r3)
    async with opened(tmp_path, monkeypatch, '/fx/search') as (svc, r):
        r2 = await svc.act(r['session_id'], [{'type': 'type', 'ref': ref_for(r, 'Query'), 'text': 'cheap flights'},
                                             {'type': 'click', 'ref': ref_for(r, 'button "Search"')}], snapshot='full')
        assert r2['status'] == 'ok' and 'Results for cheap flights' in snapshot_text(r2), r2['results']
        r3 = await svc.act(r['session_id'], [{'type': 'wait_for_text', 'text': 'POST /fx/search', 'timeout_ms': 4000}])
        assert r3['status'] == 'ok'


# ----------------------------------------------------------------- forbidden surface (1, 43)

async def test_forbidden_surface(tmp_path, monkeypatch):
    """AC 43: file inputs, cookies, ports, leftovers."""
    async with opened(tmp_path, monkeypatch, '/fx/file') as (svc, r):
        r2 = await svc.act(r['session_id'], [{'type': 'click', 'ref': ref_for(r, 'Upload')}], snapshot='full')
        assert kinds(r2) == [('failed', 'field_forbidden')] and 'clicks: none' in snapshot_text(r2)
    async with opened(tmp_path, monkeypatch, '/fx/cookie') as (svc, r):
        dump = json.dumps(r)
        assert 'trackid' not in dump and 'COOKIEVALUE' not in dump and 'Set-Cookie' not in dump
        name = svc.manager.session.name
        inspect = docker_sync('inspect', '--format',
                              '{{json .NetworkSettings.Ports}}|{{.HostConfig.NetworkMode}}|{{.HostConfig.Privileged}}|{{.HostConfig.LogConfig.Type}}', name)
        ports, mode, privileged, log_driver = inspect.stdout.strip().split('|')
        assert ports in {'{}', 'null'} and mode == 'none' and privileged == 'false', inspect.stdout
        assert log_driver == 'none', 'M3: Docker keeps no copy of the protocol stream'
        assert name in await container_names()
    # AC 5 bound: the container is gone within 5 s of close (docker may still be removing it a moment later)
    for _ in range(25):
        if not await container_names():
            break
        await asyncio.sleep(0.2)
    assert await container_names() == set(), 'no session container remains within 5 s of close'


# ---- review fixes (end to end) ------------------------------------------------------------------

async def test_h3_a_get_login_form_never_leaks_the_secret_in_any_spelling_to_any_host_visible_frame(tmp_path, monkeypatch):
    """H3: doubled spaces, lowercase echo, a 300-char secret and the password in the URL (password=Hunter+2%21secret).
    Every container->host frame, every result and every snapshot is searched for every spelling."""
    directory = secret_dir(tmp_path, monkeypatch)
    user, password = 'alice  test', 'Hunter  2!secret'
    long_secret = 'k' * 150 + ' ' + 'Z' * 149
    assert len(long_secret) == 300
    frames = record_container_frames(monkeypatch)
    async with opened(tmp_path, monkeypatch, '/fx/getlogin') as (svc, r):
        sid, d = r['session_id'], r['decision']
        files = [write_secret(directory, 'u', user), write_secret(directory, 'p', password)]
        r2 = await svc.act(sid, [
            {'type': 'type_secret', 'ref': d['field_refs']['username'], 'secret_file': files[0], 'decision_id': d['decision_id']},
            {'type': 'type_secret', 'ref': d['field_refs']['password'], 'secret_file': files[1], 'decision_id': d['decision_id']},
            {'type': 'click', 'ref': ref_for(r, 'button "Sign in"')}], snapshot='full')
        assert [o for o, _ in kinds(r2)] == ['done'] * 3, r2['results']
        assert '[redacted]' in snapshot_text(r2) and r2['url'].startswith('https://example.com/fx/getresult?')
        results = [json.dumps(r), json.dumps(r2), snapshot_text(r2)]
        # the page also echoes a 300-char value: straddling the 300-char text cap must not leave a prefix
        again = await svc.act(sid, [{'type': 'scroll', 'direction': 'down'}], snapshot='full')
        results.append(json.dumps(again))
    corpus = '\n'.join(results + frames)
    assert frames, 'the container frames were really captured'
    for secret in (user, password):
        for variant in secret_variants(secret):
            assert variant not in corpus, f'leaked spelling {variant!r}'
    assert 'Hunter' not in corpus and 'hunter' not in corpus and 'alice' not in corpus.lower()
    assert long_secret[:100] not in corpus


async def test_h3_a_300_char_secret_echoed_in_text_is_redacted_before_the_cap(tmp_path, monkeypatch):
    directory = secret_dir(tmp_path, monkeypatch)
    long_secret = 'k' * 150 + ' ' + 'Z' * 149
    frames = record_container_frames(monkeypatch)
    async with opened(tmp_path, monkeypatch, '/fx/getlogin') as (svc, r):
        d = r['decision']
        user = write_secret(directory, 'u', 'bob')
        pw = write_secret(directory, 'p', long_secret)
        r2 = await svc.act(r['session_id'], [
            {'type': 'type_secret', 'ref': d['field_refs']['username'], 'secret_file': user, 'decision_id': d['decision_id']},
            {'type': 'type_secret', 'ref': d['field_refs']['password'], 'secret_file': pw, 'decision_id': d['decision_id']},
            {'type': 'click', 'ref': ref_for(r, 'button "Sign in"')}], snapshot='full')
        text = snapshot_text(r2)
    corpus = text + '\n'.join(frames)
    assert 'pad [redacted]' in text, text
    assert 'k' * 40 not in corpus and 'Z' * 40 not in corpus, 'no prefix or tail of the 300-char secret survives'


async def test_h2_after_a_login_a_link_whose_page_posts_a_purchase_is_blocked_and_reported(tmp_path, monkeypatch):
    """H2: in read-only mode a plain same-site link is allowed, but its page scripts cannot POST."""
    directory = secret_dir(tmp_path, monkeypatch)
    async with opened(tmp_path, monkeypatch, '/fx/login') as (svc, r):
        sid, d = r['session_id'], r['decision']
        files = [write_secret(directory, 'u', 'alice-test'), write_secret(directory, 'p', 'S3cr3t-Value')]
        r2 = await svc.act(sid, [
            {'type': 'type_secret', 'ref': d['field_refs']['username'], 'secret_file': files[0], 'decision_id': d['decision_id']},
            {'type': 'type_secret', 'ref': d['field_refs']['password'], 'secret_file': files[1], 'decision_id': d['decision_id']},
            {'type': 'click', 'ref': ref_for(r, 'button "Sign in"')}])
        otp = r2['decision']
        code = write_secret(directory, 'o', '482913')
        r3 = await svc.act(sid, [{'type': 'type_secret', 'ref': otp['field_refs']['otp'], 'secret_file': code,
                                  'decision_id': otp['decision_id']},
                                 {'type': 'click', 'ref': ref_for(r2, 'button "Verify"')}], snapshot='full')
        assert r3['status'] == 'ok', r3['results']
        r4 = await svc.act(sid, [{'type': 'click', 'ref': ref_for(r3, 'link "Seat map"')}], snapshot='full')
        assert r4['status'] == 'needs_user_decision' and r4['decision']['reason'] == 'commit', r4['status']
        assert r4['blocked_state_changes'] >= 2, 'the fetch POST and the beacon of the page were both blocked'
        r5 = await svc.act(sid, [{'type': 'wait_for_text', 'text': 'hits:', 'timeout_ms': 3000}], snapshot='full')
        hits = snapshot_text(r5)
        assert 'GET /fx/seatmap' in hits and '/fx/buy' not in hits and '/fx/beacon' not in hits, hits


async def test_m1_a_delayed_post_after_a_form_submit_is_still_blocked(tmp_path, monkeypatch):
    """M1: the page fires its fetch POST and beacon 7 s after the submit click. The guard is still armed."""
    async with opened(tmp_path, monkeypatch, '/fx/slow-contact') as (svc, r):
        sid = r['session_id']
        r2 = await svc.act(sid, [{'type': 'type', 'ref': ref_for(r, 'Email'), 'text': 'dana@example.invalid'},
                                 {'type': 'click', 'ref': ref_for(r, 'button "Send message"')}])
        assert r2['status'] == 'ok' or r2['decision']['reason'] == 'commit'
        await asyncio.sleep(8.5)  # the page's own 7 s timer is outside the control of any act frame
        r3 = await svc.act(sid, [{'type': 'wait_for_text', 'text': 'hits:', 'timeout_ms': 3000}], snapshot='full')
        assert r3['status'] == 'needs_user_decision' and r3['decision']['reason'] == 'commit', r3['status']
        assert r3['blocked_state_changes'] >= 2, 'the late requests are reported by the next act'
        assert 'POST' not in snapshot_text(r3), snapshot_text(r3)


async def test_m2_form_get_submissions_are_blocked_while_armed_but_plain_search_works(tmp_path, monkeypatch):
    """M2: a GET form with personal data is a commit (its fields ride in the URL); a plain search still works."""
    async with opened(tmp_path, monkeypatch, '/fx/get-contact') as (svc, r):
        r2 = await svc.act(r['session_id'], [{'type': 'type', 'ref': ref_for(r, 'Email'), 'text': 'dana@example.invalid'},
                                             {'type': 'click', 'ref': ref_for(r, 'button "Send message"')}])
        assert r2['status'] == 'needs_user_decision' and r2['decision']['reason'] == 'commit', r2['results']
        assert r2['blocked_state_changes'] >= 1 and r2['url'].endswith('/fx/get-contact'), 'the GET never left'
        r3 = await svc.act(r['session_id'], [{'type': 'scroll', 'direction': 'down'}], snapshot='full')
        assert 'Email' in snapshot_text(r3), 'the page was restored after the aborted navigation'
    async with opened(tmp_path, monkeypatch, '/fx/get-search') as (svc, r):
        r2 = await svc.act(r['session_id'], [{'type': 'type', 'ref': ref_for(r, 'Query'), 'text': 'cheap flights'},
                                             {'type': 'click', 'ref': ref_for(r, 'button "Search"')}], snapshot='full')
        assert r2['status'] == 'ok' and 'Result page loaded' in snapshot_text(r2), r2['results']
        assert 'q=cheap' in r2['url']


async def test_h3_a_field_that_received_a_typed_secret_reports_only_filled(tmp_path, monkeypatch):
    """H3: the username field is not 'sensitive' by itself, but its value is never read again once a secret went in."""
    directory = secret_dir(tmp_path, monkeypatch)
    async with opened(tmp_path, monkeypatch, '/fx/login') as (svc, r):
        d = r['decision']
        path = write_secret(directory, 'u', 'alice-test')
        r2 = await svc.act(r['session_id'], [{'type': 'type_secret', 'ref': d['field_refs']['username'],
                                              'secret_file': path, 'decision_id': d['decision_id']}], snapshot='full')
        line = next(ln for ln in snapshot_text(r2).splitlines() if 'User' in ln and 'textbox' in ln)
        assert 'filled' in line and 'value=' not in line and 'alice' not in line, line


# ---- review round 2 (end to end) ---------------------------------------------------------------------

def force_auth(svc, sid, *, complete=False):
    """Put the host session into a login state without the full login flow (the guards read it): pending by
    default (a secret was typed), complete when the test is about a finished login."""
    state = svc._states[sid]
    state.login = 'complete' if complete else 'pending'
    state.adopt(state.snapshot, transition=False)


def hits_line(result):
    return ' '.join(ln for ln in snapshot_text(result).splitlines() if 'hits' in ln or 'GET /fx' in ln or 'POST /fx' in ln)


async def test_b1_authenticated_scroll_then_a_plain_link_whose_next_page_posts_is_blocked(tmp_path, monkeypatch):
    """B1: the scroll armed the guard; the link click re-arms it FRESH, so the commit of the new page cannot
    clear it and the page's POST on load never reaches the server."""
    async with opened(tmp_path, monkeypatch, '/fx/n1') as (svc, r):
        sid = r['session_id']
        force_auth(svc, sid)
        a = await svc.act(sid, [{'type': 'scroll', 'direction': 'down'}])
        assert a['status'] == 'ok', a
        b = await svc.act(sid, [{'type': 'click', 'ref': ref_for(r, 'link "View trip"')}], snapshot='full')
        await asyncio.sleep(1.5)
        c = await svc.act(sid, [{'type': 'wait_for_text', 'text': 'hits:', 'timeout_ms': 3000}], snapshot='full')
        reported = [x for x in (b, c) if x.get('blocked_state_changes')]
        assert reported and reported[0]['decision']['reason'] == 'commit', (b['status'], c['status'])
        assert '/fx/buy' not in hits_line(c) + hits_line(b), hits_line(c)


async def test_b1_before_a_login_type_then_submit_then_the_next_page_posts_is_blocked(tmp_path, monkeypatch):
    """B1 (pre-login): typing the email armed the guard; the submit click re-arms it and navigates."""
    async with opened(tmp_path, monkeypatch, '/fx/n1p') as (svc, r):
        sid = r['session_id']
        b = await svc.act(sid, [{'type': 'type', 'ref': ref_for(r, 'Email'), 'text': 'dana@example.invalid'},
                                {'type': 'click', 'ref': ref_for(r, 'button "Send message"')}], snapshot='full')
        await asyncio.sleep(1.5)
        c = await svc.act(sid, [{'type': 'wait_for_text', 'text': 'hits:', 'timeout_ms': 3000}], snapshot='full')
        assert b.get('blocked_state_changes') or c.get('blocked_state_changes'), (b['status'], c['status'])
        assert '/fx/subscribe' not in hits_line(b) + hits_line(c)


async def test_n3_login_flow_survives_a_guarded_wait_before_the_code_is_submitted(tmp_path, monkeypatch):
    """N3: after the code is typed every action is guarded, but Verify's own POST must go through."""
    directory = secret_dir(tmp_path, monkeypatch)
    async with opened(tmp_path, monkeypatch, '/fx/login') as (svc, r):
        sid, d = r['session_id'], r['decision']
        files = [write_secret(directory, 'u', 'alice-test'), write_secret(directory, 'p', 'S3cr3t-Value')]
        r2 = await svc.act(sid, [
            {'type': 'type_secret', 'ref': d['field_refs']['username'], 'secret_file': files[0], 'decision_id': d['decision_id']},
            {'type': 'type_secret', 'ref': d['field_refs']['password'], 'secret_file': files[1], 'decision_id': d['decision_id']},
            {'type': 'click', 'ref': ref_for(r, 'button "Sign in"')}], snapshot='full')
        otp = r2['decision']
        assert otp['reason'] == 'otp'
        code = write_secret(directory, 'o', '482913')
        r3 = await svc.act(sid, [
            {'type': 'type_secret', 'ref': otp['field_refs']['otp'], 'secret_file': code, 'decision_id': otp['decision_id']},
            {'type': 'wait_for_text', 'text': 'Verify', 'timeout_ms': 3000},
            {'type': 'click', 'ref': ref_for(r2, 'button "Verify"')}], snapshot='full')
        assert r3['status'] == 'ok' and 'Account' in snapshot_text(r3), (r3['status'], r3['results'])


async def test_b2_a_step_up_code_form_confirming_a_cancellation_is_refused_after_login(tmp_path, monkeypatch):
    """B2: 'Manage ABC123' -> code -> 'Confirm cancellation' used to go through and POST /fx/do-cancel."""
    directory = secret_dir(tmp_path, monkeypatch)
    async with opened(tmp_path, monkeypatch, '/fx/stepup') as (svc, r):
        sid, d = r['session_id'], r['decision']
        # round 4: a code field in a form that names an account action (/fx/do-cancel) is a step-up in ANY state
        assert d['reason'] == 'otp' and d.get('step_up') is True and 'step-up confirmation' in d['message']
        force_auth(svc, sid, complete=True)
        code = write_secret(directory, 'o', '551177')
        r2 = await svc.act(sid, [{'type': 'type_secret', 'ref': d['field_refs']['otp'], 'secret_file': code,
                                  'decision_id': d['decision_id']}], snapshot='full')
        r3 = await svc.act(sid, [{'type': 'click', 'ref': ref_for(r2, 'button "Confirm cancellation"')}],
                           snapshot='full')
        assert r3['status'] == 'needs_user_decision' and r3['decision']['reason'] == 'account_action', r3['status']
        r4 = await svc.act(sid, [{'type': 'wait_for_text', 'text': 'hits:', 'timeout_ms': 3000}], snapshot='full')
        assert '/fx/do-cancel' not in hits_line(r4), hits_line(r4)


async def test_s1_a_get_form_into_a_named_iframe_is_blocked_while_armed(tmp_path, monkeypatch):
    async with opened(tmp_path, monkeypatch, '/fx/n2frame') as (svc, r):
        b = await svc.act(r['session_id'], [{'type': 'type', 'ref': ref_for(r, 'Email'), 'text': 'dana@example.invalid'},
                                       {'type': 'click', 'ref': ref_for(r, 'button "Send message"')}], snapshot='full')
        assert b['status'] == 'needs_user_decision' and b['decision']['reason'] == 'commit', b['status']
        await asyncio.sleep(1)
        c = await svc.act(r['session_id'], [{'type': 'wait_for_text', 'text': 'hits:', 'timeout_ms': 3000}], snapshot='full')
        assert '/fx/get-result' not in hits_line(c), hits_line(c)


async def test_s2_a_target_blank_link_does_not_end_the_session_and_a_target_blank_form_is_blocked_when_armed(tmp_path, monkeypatch):
    async with opened(tmp_path, monkeypatch, '/fx/blanklink') as (svc, r):
        b = await svc.act(r['session_id'], [{'type': 'click', 'ref': ref_for(r, 'Open in new tab')}], snapshot='full')
        assert b['status'] in {'ok', 'needs_user_decision'} and b['status'] != 'unavailable', b
        assert svc.manager.session is not None, 'an ordinary target=_blank link must not kill the session'
        c = await svc.act(r['session_id'], [{'type': 'scroll', 'direction': 'down'}])
        assert c['status'] in {'ok', 'needs_user_decision'}
    async with opened(tmp_path, monkeypatch, '/fx/n2blank') as (svc, r):
        b = await svc.act(r['session_id'], [{'type': 'type', 'ref': ref_for(r, 'Email'), 'text': 'dana@example.invalid'},
                                            {'type': 'click', 'ref': ref_for(r, 'button "Send message"')}], snapshot='full')
        assert svc.manager.session is not None and b['status'] != 'unavailable', b['status']
        await asyncio.sleep(1)
        c = await svc.act(r['session_id'], [{'type': 'wait_for_text', 'text': 'hits:', 'timeout_ms': 3000}], snapshot='full')
        assert '/fx/get-result' not in hits_line(c), hits_line(c)


async def test_b4_secret_echoed_with_soft_hyphens_zero_width_controls_and_fullwidth_never_reaches_the_model(tmp_path, monkeypatch):
    directory = secret_dir(tmp_path, monkeypatch)
    secret = 'alice test'
    frames = record_container_frames(monkeypatch)
    async with opened(tmp_path, monkeypatch, '/fx/shy') as (svc, r):
        d = r['decision']
        path = write_secret(directory, 'u', secret)
        r2 = await svc.act(r['session_id'], [{'type': 'type_secret', 'ref': d['field_refs']['username'],
                                              'secret_file': path, 'decision_id': d['decision_id']}], snapshot='full')
        text = snapshot_text(r2)
        corpus = text + json.dumps(r2)
        assert text.count('[redacted]') >= 4, text
    import unicodedata

    for blob in (corpus, '\n'.join(frames)):
        folded = unicodedata.normalize('NFKC', blob).lower()
        for ch in ('\u00ad', '\u200b', '\u0001', '\u3000'):
            folded = folded.replace(ch, '')
        assert 'alice' not in folded.replace(' ', '') and 'alicetest' not in folded.replace(' ', ''), blob[:400]


@pytest.mark.parametrize('first,second', [('e', 'example'), ('1', '0123')])
async def test_s3_short_and_host_like_secrets_keep_the_session_working(tmp_path, monkeypatch, first, second):
    """S3: secrets 'e', 'example', '1', '0123' used to corrupt op/ref ids and raise on the rewritten URL."""
    directory = secret_dir(tmp_path, monkeypatch)
    async with opened(tmp_path, monkeypatch, '/fx/getlogin') as (svc, r):
        sid, d = r['session_id'], r['decision']
        files = [write_secret(directory, 'u', first), write_secret(directory, 'p', second)]
        r2 = await svc.act(sid, [
            {'type': 'type_secret', 'ref': d['field_refs']['username'], 'secret_file': files[0], 'decision_id': d['decision_id']},
            {'type': 'type_secret', 'ref': d['field_refs']['password'], 'secret_file': files[1], 'decision_id': d['decision_id']},
            {'type': 'click', 'ref': ref_for(r, 'button "Sign in"')}], snapshot='full')
        assert r2['status'] == 'ok', (r2['status'], r2.get('reason'), r2['results'])
        assert r2['url'].startswith('https://example.com/'), 'scheme and host survive scrubbing'
        # the link's NAME is page text and is scrubbed too (secret 'e' hits 'Next page'): find it by role
        import re

        link = re.search(r'\[(e\d+)\] link', snapshot_text(r2)).group(1)
        assert link.startswith('e') and link[1:].isdigit(), 'refs are never rewritten'
        r3 = await svc.act(sid, [{'type': 'click', 'ref': link}])
        assert r3['status'] == 'ok' and r3['url'].startswith('https://example.com/fx/pag'), (r3['status'], r3.get('reason'))
        assert 'getresult' not in r3['url'], 'the click really navigated'


async def test_connection_cookie_import_redaction_readonly_reopen_and_disconnect(tmp_path, monkeypatch):
    from session_harness import HITS_JS, page

    from belljar_web.connections import ConnectionStore
    from belljar_web.desktop_login import Connections

    fixture = page("<h1>Connection test</h1><p id='auth'></p><p id='echo'></p><p id='post'>pending</p>"
        "<a href='/fx/connected'>Reload account</a><script>"
        "document.getElementById('auth').textContent=document.cookie.includes('sid=SYNTHETIC_CONNECTION')?"
        "'connection received':'anonymous';document.getElementById('echo').textContent=document.cookie;"
        "fetch('/fx/mutation',{method:'POST',body:'change'}).then(()=>{document.getElementById('post').textContent='POST allowed'})"
        ".catch(()=>{document.getElementById('post').textContent='POST blocked'});</script>" + HITS_JS)
    use_fixtures(monkeypatch, {'/fx/connected': fixture, '/fx/mutation': page('mutation')})
    vault = ConnectionStore(tmp_path / 'vault', tmp_path / 'keys' / 'key')
    vault.save('example.com', [{'name':'sid','value':'SYNTHETIC_CONNECTION','domain':'.example.com','path':'/',
        'expires':-1,'httpOnly':False,'secure':True,'sameSite':'Lax'}], remember=True)
    svc = make_service(tmp_path)
    svc.connections = Connections(vault)
    frames = record_container_frames(monkeypatch)
    try:
        result = await svc.open(SITE + '/fx/connected')
        assert result['status'] == 'ok', result
        assert 'connection received' in snapshot_text(result)
        assert 'POST blocked' in snapshot_text(result)
        assert 'SYNTHETIC_CONNECTION' not in snapshot_text(result)
        assert 'SYNTHETIC_CONNECTION' not in '\n'.join(frames)
        assert 'POST /fx/mutation' not in snapshot_text(result)
        await svc.close(result['session_id'])
        again = await svc.open(SITE + '/fx/connected')
        assert 'connection received' in snapshot_text(again)
        assert 'POST blocked' in snapshot_text(again)
        assert (await svc.disconnect('example.com'))['status'] == 'disconnected'
        assert svc.manager.session is None
        assert vault.list() == []
        anon = await svc.open(SITE + '/fx/connected')
        assert 'anonymous' in snapshot_text(anon)
    finally:
        await svc.aclose()
