"""The page is told that the browser is online (sandbox/net_guard.cjs, stateOnline), in a session and in a fetch.

Run with BELLJAR_TEST_ONLINE=1 (needs Docker and the online image). The container has no network interface, so
without the override Chromium reports ``navigator.onLine === false`` and never fires an ``online`` event: pages that
wait for it (a data library's default network mode, a search box that connects when online) stay half loaded and
nothing is refused or counted. The fixture pages are served inside the real, network-less container, so this is the
production condition. Positive control: against an image built without stateOnline both tests read "online now: false".
"""

import asyncio
import os

import pytest
from session_fixtures import page
from session_harness import make_service, ref_for, snapshot_text, use_fixtures
from test_session_e2e_handoff import FAST, end_with_done, start_handoff, user_session

from belljar_web import online
from belljar_web.session import SessionManager
from belljar_web.session_limits import ShelfLife
from belljar_web.session_tools import SessionService, make_hooks

pytestmark = pytest.mark.skipif(os.environ.get('BELLJAR_TEST_ONLINE') != '1', reason='Explicit live browser test')

# What the page reads when it is parsed is shown but not asserted: after a commit the override is stated again from
# outside, and a script may still read "offline" before it lands. The 'online' event that follows is what pages listen to.
STATE = ("<h1>Network state</h1><p id='now'>not read yet</p><p id='boot'></p><p id='events'>events:</p>"
         "<p>Enough readable text for the readiness check to pass without waiting for anything else.</p>"
         "<a href='/fx/online-two'>Second page</a>"
         "<script>const show=()=>{document.getElementById('now').textContent='online now: '+navigator.onLine;};"
         "document.getElementById('boot').textContent='online at parse: '+navigator.onLine;"
         "for(const name of ['online','offline'])addEventListener(name,()=>{"
         "document.getElementById('events').textContent+=' '+name;show();});"
         "show();setInterval(show,200);</script>")
ROUTES = {'/fx/online': page(STATE, 'Network state'),
          '/fx/online-two': page(STATE.replace('Second page', 'Third page'), 'Network state two')}


async def test_a_session_page_reads_online_and_still_does_after_a_navigation(tmp_path, monkeypatch):
    use_fixtures(monkeypatch, ROUTES)
    svc = make_service(tmp_path)
    opened = await svc.open('https://example.com/fx/online')
    assert opened['status'] == 'ok', opened
    sid = opened['session_id']
    try:
        assert 'online now: true' in snapshot_text(opened), snapshot_text(opened)
        moved = await svc.act(sid, [{'type': 'click', 'ref': ref_for(opened, 'link "Second page"')}])
        assert moved['status'] == 'ok' and moved['url'].endswith('/fx/online-two'), moved
        assert 'online now: true' in snapshot_text(moved), snapshot_text(moved)
    finally:
        await svc.close(sid)


async def test_the_page_still_reads_online_after_a_human_handoff(tmp_path, monkeypatch):
    """The handoff holds its own DevTools session on the page and detaches it at the end. Chromium then drops the override
    and sends the page an 'offline' event (measured), so the session says "online" again (Session.restateOnline). Without
    that the page the agent gets back, after the user signed in or passed a check, waits for "online" for ever."""
    use_fixtures(monkeypatch, ROUTES)
    manager = SessionManager(hooks=make_hooks(), lock_path=tmp_path / 'session.lock', handoff=True,
                             limits=ShelfLife(wall_s=300, idle_s=120))
    service = SessionService(manager=manager, handoff=True, viewer_policy=FAST)
    opened = await service.open('https://example.com/fx/online')
    assert opened['status'] == 'ok', opened
    sid = opened['session_id']
    try:
        assert 'online now: true' in snapshot_text(opened), snapshot_text(opened)
        started = await start_handoff(service, sid, reason='captcha')
        viewer = await user_session(started['handoff']['url'])
        end = await end_with_done(service, sid, viewer)
        assert end['status'] == 'ok' and end['handoff']['outcome'] == 'done', end
        assert 'online now: true' in snapshot_text(end), snapshot_text(end)
    finally:
        await service.close(sid)


async def test_a_fetched_page_reads_online(monkeypatch):
    body = ('<html><head><title>Network state</title></head><body><main>' + STATE + '</main></body></html>')
    wrapper = r'''const {chromium}=require('patchright');
    const launch=chromium.launch.bind(chromium);
    chromium.launch=async options=>{
      const browser=await launch(options);
      const newContext=browser.newContext.bind(browser);
      browser.newContext=async options=>{
        const context=await newContext(options);
        const newPage=context.newPage.bind(context);
        context.newPage=async()=>{
          const page=await newPage();
          await page.route('https://example.com/online-fixture',route=>route.fulfill({
            contentType:'text/html; charset=utf-8', body:__BODY__}));
          return page;
        };
        return context;
      };
      return browser;
    };
    require('/opt/app/online.cjs');'''.replace('__BODY__', __import__('json').dumps(body))
    original = asyncio.create_subprocess_exec

    async def create(*command, **kwargs):
        if command[:2] == ('docker', 'run'):
            command = (*command[:-1], '--entrypoint', 'node', command[-1], '-e', wrapper)
        return await original(*command, **kwargs)

    monkeypatch.setattr(asyncio, 'create_subprocess_exec', create)
    result = await online.render('https://example.com/online-fixture')
    assert result['status'] == 'ok', result
    assert 'online now: true' in result['markdown'], result['markdown']
