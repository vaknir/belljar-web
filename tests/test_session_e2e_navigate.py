"""End-to-end (real container, real Chromium; BELLJAR_TEST_ONLINE=1) for same-site navigate (docs/design/session-navigate-and-lifetime.md).

Fixtures are served inside the container (session_harness). Redirect chains use the real httpbingo.org / httpbin.org redirectors:
route() never sees a redirect hop, and the hops are judged by the CDP redirect gate, which only a real response reaches.
"""

import asyncio
from contextlib import asynccontextmanager
from urllib.parse import quote

import pytest
from session_fixtures import ROUTES
from session_harness import (
    HITS_JS,
    LIVE,
    make_service,
    page,
    snapshot_text,
    use_fixtures,
)

pytestmark = LIVE

NAV_ROUTES = {
    **ROUTES,
    '/fx/hop-psl': {'status': 302, 'headers': {'Location': 'https://bucket.s3.amazonaws.com/fx/land'}, 'body': ''},
    '/fx/land': page('<h1>LANDED ELSEWHERE</h1>'),
    # site -> another site -> back to the site: the chain ENDS on the site, the middle hop is not.
    '/fx/hop-out': {'status': 302, 'headers': {'Location': 'https://evil.example/fx/evil-hop'}, 'body': ''},
    '/fx/evil-hop': {'status': 302, 'headers': {'Location': 'https://example.com/fx/home'}, 'body': ''},
    '/fx/home': page('<h1>Home</h1><p>Welcome to the start page.</p>' + HITS_JS),
}


@asynccontextmanager
async def opened(tmp_path, monkeypatch, url, *, hosts=('example.com', 'www.example.com'), routes=NAV_ROUTES):
    use_fixtures(monkeypatch, routes, hosts=hosts)
    svc = make_service(tmp_path)
    svc.navigate_flag = True
    result = await svc.open(url)
    assert result['status'] == 'ok', result
    try:
        yield svc, result
    finally:
        await svc.close(result['session_id'])


def hits_line(result):
    return ' '.join(ln for ln in snapshot_text(result).splitlines() if 'hits' in ln)


async def test_a_same_site_navigate_loads_the_page_and_returns_it_in_full(tmp_path, monkeypatch):
    async with opened(tmp_path, monkeypatch, 'https://example.com/fx/home') as (svc, r):
        sid = r['session_id']
        moved = await svc.act(sid, [{'type': 'navigate', 'url': 'https://www.example.com/fx/page2'}])
        assert moved['status'] == 'ok' and moved['url'] == 'https://www.example.com/fx/page2', moved
        assert moved['snapshot']['mode'] == 'full' and moved['snapshot']['delta_fallback'] == 'navigation', moved['snapshot']
        assert moved['remaining']['navigations'] == 59
        back = await svc.act(sid, [{'type': 'navigate', 'url': 'https://example.com/fx/home'}])
        assert back['status'] == 'ok' and 'Welcome to the start page' in snapshot_text(back)


async def test_signed_in_a_navigate_carries_the_commit_guard_and_the_new_page_cannot_post(tmp_path, monkeypatch):
    """The navigate is judged as a link click: signed in, the commit guard is armed fresh, so the page's POST on load is aborted."""
    async with opened(tmp_path, monkeypatch, 'https://example.com/fx/home') as (svc, r):
        sid = r['session_id']
        state = svc._states[sid]
        state.login = 'pending'
        state.adopt(state.snapshot, transition=False)
        b = await svc.act(sid, [{'type': 'navigate', 'url': 'https://example.com/fx/n1load'}], snapshot='full')
        await asyncio.sleep(1.5)
        c = await svc.act(sid, [{'type': 'wait_for_text', 'text': 'hits:', 'timeout_ms': 3000}], snapshot='full')
        reported = [x for x in (b, c) if x.get('blocked_state_changes')]
        assert reported and reported[0]['decision']['reason'] == 'commit', (b['status'], c['status'])
        assert 'POST /fx/buy' not in hits_line(b) + hits_line(c)


async def test_a_redirect_hop_to_a_name_under_a_public_suffix_below_the_site_is_never_followed(tmp_path, monkeypatch):
    """D2 on every hop: bucket.s3.amazonaws.com is not the site amazonaws.com, though its name ends in .amazonaws.com."""
    hosts = ('www.amazonaws.com', 'bucket.s3.amazonaws.com')
    async with opened(tmp_path, monkeypatch, 'https://www.amazonaws.com/fx/home', hosts=hosts) as (svc, r):
        result = await svc.act(r['session_id'], [{'type': 'navigate', 'url': 'https://www.amazonaws.com/fx/hop-psl'}])
        assert result['status'] == 'needs_user_decision' and result['decision']['reason'] == 'external_navigation', result
        assert result['decision']['blocked_host'] == 'bucket.s3.amazonaws.com'
        assert 'bucket.s3' not in result['url'] and 'LANDED ELSEWHERE' not in snapshot_text(result)
        check = await svc.act(r['session_id'], [{'type': 'navigate', 'url': 'https://www.amazonaws.com/fx/home'}])
        assert check['status'] == 'ok', check
        logged = await svc.act(r['session_id'], [{'type': 'wait_for_text', 'text': 'hits: GET', 'timeout_ms': 3000}], snapshot='full')
        assert 'GET /fx/hop-psl' in hits_line(logged) and '/fx/land' not in hits_line(logged), hits_line(logged)


async def test_an_intermediate_off_site_hop_is_stopped_even_when_the_chain_ends_on_the_site(tmp_path, monkeypatch):
    """Every hop, not only the first and the last: example.com -> evil.example -> example.com stops at evil.example, and the
    off-site hop is never requested (the fixture server's hit log)."""
    hosts = ('example.com', 'www.example.com', 'evil.example')
    async with opened(tmp_path, monkeypatch, 'https://example.com/fx/home', hosts=hosts) as (svc, r):
        sid = r['session_id']
        result = await svc.act(sid, [{'type': 'navigate', 'url': 'https://www.example.com/fx/hop-out'}])
        assert result['status'] == 'needs_user_decision' and result['decision']['reason'] == 'external_navigation', result
        assert result['decision']['blocked_host'] == 'evil.example', result['decision']
        assert 'evil.example' not in result['url']
        again = await svc.act(sid, [{'type': 'back'}])
        home = again if 'hits:' in snapshot_text(again) else await svc.act(
            sid, [{'type': 'navigate', 'url': 'https://example.com/fx/home'}])
        check = await svc.act(sid, [{'type': 'wait_for_text', 'text': 'hits: GET', 'timeout_ms': 3000}], snapshot='full')
        hits = hits_line(check) or hits_line(home)
        assert 'GET /fx/hop-out' in hits and '/fx/evil-hop' not in hits, hits


async def test_a_real_redirect_off_the_site_is_stopped_by_the_redirect_gate(tmp_path, monkeypatch):
    """A real 302 (httpbingo.org only redirects to example.* and itself): the CDP gate fails the hop before it is sent."""
    routes = {'/fx/start': page('<h1>Start</h1><p>start</p>')}
    off = 'https://httpbingo.org/redirect-to?url=' + quote('https://example.org/', safe='') + '&status_code=302'
    async with opened(tmp_path, monkeypatch, 'https://httpbingo.org/fx/start', hosts=('httpbingo.org',), routes=routes) as (svc, r):
        result = await svc.act(r['session_id'], [{'type': 'navigate', 'url': off}])
        assert result['status'] == 'needs_user_decision' and result['decision']['reason'] == 'external_navigation', result
        assert result['decision']['blocked_host'] == 'example.org'
        assert result['network']['blocked_redirects'] >= 1 and 'example.org' not in result['url']


async def test_a_same_site_redirect_chain_is_followed(tmp_path, monkeypatch):
    routes = {'/fx/start': page('<h1>Start</h1><p>start</p>')}
    async with opened(tmp_path, monkeypatch, 'https://httpbingo.org/fx/start', hosts=('httpbingo.org',), routes=routes) as (svc, r):
        result = await svc.act(r['session_id'], [{'type': 'navigate', 'url': 'https://httpbingo.org/redirect/2'}])
        assert result['status'] == 'ok' and result['url'].startswith('https://httpbingo.org/get'), result


async def test_observation_drops_automatic_post_but_keeps_reading(tmp_path, monkeypatch):
    use_fixtures(monkeypatch, NAV_ROUTES, hosts=('example.com', 'www.example.com'))
    svc = make_service(tmp_path)
    svc.navigate_flag = True
    opened_page = await svc.open('https://example.com/fx/home', read_only=True)
    sid = opened_page['session_id']
    try:
        assert opened_page['read_only']
        result = await svc.act(sid, [{'type': 'navigate', 'url': 'https://example.com/fx/n1load'}], snapshot='full')
        await asyncio.sleep(1.5)
        checked = await svc.act(sid, [{'type': 'wait_for_text', 'text': 'hits:', 'timeout_ms': 3000}], snapshot='full')
        assert result['status'] == checked['status'] == 'ok'
        assert checked['network']['research_posts_blocked'] >= 1
        assert 'POST /fx/buy' not in hits_line(result) + hits_line(checked)
    finally:
        await svc.close(sid)


@pytest.mark.parametrize('observe', [True, False])
async def test_expand_label_only_in_interactive_session(tmp_path, monkeypatch, observe):
    import re

    from belljar_web.session_output import Extract

    routes = {'/fx/details': page(
        '<button type="button" onclick="this.textContent=\'Description \'.repeat(22)+\'Limited edition\'">Details</button>')}
    use_fixtures(monkeypatch, routes)
    svc = make_service(tmp_path)
    svc.navigate_flag = svc.compact = True
    opened_page = await svc.open('https://example.com/fx/details', read_only=observe, extract=Extract(fields=['buttons']))
    sid = opened_page['session_id']
    try:
        ref = re.search(r'\[(e\d+)\]', opened_page['snapshot']['text']).group(1)
        result = await svc.act(sid, [{'type': 'click', 'ref': ref}], extract=Extract(fields=['text']))
        if observe:
            assert result['reason'] == 'research_read_only'
            assert 'snapshot' not in result
            return
        assert result['status'] == 'ok'
        refs = result['snapshot']['changed_control_refs']
        details = await svc.extract(sid, Extract(fields=['buttons'], refs=refs, any_of=['limited', 'available']))
        assert 'Limited edition' in details['snapshot']['text']
        assert details['step'] == result['step']
    finally:
        await svc.close(sid)


@pytest.mark.parametrize("initial", [False, True])
async def test_observation_refuses_background_frame_without_stopping(tmp_path, monkeypatch, initial):
    routes = {**NAV_ROUTES, '/fx/pixel': page('blocked'),
              '/fx/reading': page('<h1>Results</h1><iframe name="stats"></iframe>'
                                  '<form target="stats" action="https://example.org/fx/pixel" method="post"></form>'
                                  '<script>document.forms[0].submit()</script>' + HITS_JS)}
    use_fixtures(monkeypatch, routes, hosts=('example.com', 'example.org'))
    svc = make_service(tmp_path)
    svc.navigate_flag = True
    url = 'https://example.com/fx/reading'
    result = await svc.open(url if initial else 'https://example.com/fx/home', read_only=True)
    sid = result['session_id']
    try:
        if not initial:
            result = await svc.act(sid, [{'type': 'navigate', 'url': url}], snapshot='full')
        assert result['status'] == 'ok', result
        assert result['network'].get('background_posts_dropped', 0) >= 1, result['network']
        after = await svc.act(sid, [{'type': 'navigate', 'url': 'https://example.com/fx/home'}], snapshot='full')
        assert after['status'] == 'ok'
        assert 'hits:' in hits_line(after) and 'POST /fx/pixel' not in hits_line(after)
    finally:
        await svc.close(sid)
