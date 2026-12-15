"""Live Docker session tests (BELLJAR_TEST_ONLINE=1): real container, real guarded relay.

Covers the transport end to end: open https://example.com, placeholder snapshot, close, and
"the container is gone" (spec AC 4-6). The stub `act` dispatcher is exercised too.
"""

import asyncio
import os
import signal
import subprocess
import sys
import time

import pytest

from belljar_web import online
from belljar_web.session import (
    DockerCLI,
    SessionBusy,
    SessionHooks,
    SessionManager,
    plan_sweep,
)
from belljar_web.session_limits import ShelfLife

pytestmark = pytest.mark.skipif(os.environ.get('BELLJAR_TEST_ONLINE') != '1',
                                reason='Explicit live browser test')


def docker_sync(*args):
    return subprocess.run(['docker', *args], capture_output=True, text=True, check=False)


def text_of(snapshot):
    """All node text of a raw container snapshot (these tests run below the guards/render layer)."""
    return ' '.join(str(n.get('name') or n.get('text') or '') for n in snapshot['nodes'])


async def containers(label='belljar-web.session=1'):
    """Names of live session containers, via the same label the sweep uses."""
    proc = await asyncio.create_subprocess_exec(
        'docker', 'ps', '-a', '--filter', f'label={label}', '--format', '{{.Names}}',
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    out, _ = await proc.communicate()
    return set(out.decode().split())


async def wait_gone(name, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if name not in await containers():
            return time.monotonic()
        await asyncio.sleep(0.25)
    return None


@pytest.fixture
def manager(tmp_path):
    return SessionManager(lock_path=tmp_path / 'session.lock', limits=ShelfLife(wall_s=120, idle_s=60),
                          hooks=SessionHooks())  # raw container snapshots: these tests sit below the host guards


async def test_session_opens_example_com_snapshots_and_close_removes_container(manager):
    live, opened = await manager.open('https://example.com/', site='example.com')
    try:
        assert opened['outcome'] == 'done' and opened['url'].startswith('https://example.com')
        assert opened['http_status'] == 200
        assert opened['snapshot']['title'] == 'Example Domain'
        assert 'documentation examples' in text_of(opened['snapshot'])  # snapshot v2 nodes
        assert opened['network']['requests'] >= 1 and opened['network']['blocked_requests'] == 0
        assert (await containers()) == {live.name}, 'exactly one session container (AC 4)'

        shot = await live.snapshot()
        assert shot['seq'] == 1 and shot['snapshot']['title'] == 'Example Domain'
        scrolled = await live.act({'type': 'scroll', 'direction': 'down'})  # the real dispatcher (session_act.cjs)
        assert scrolled['outcome'] == 'done' and scrolled['seq'] == 2

        with pytest.raises(SessionBusy) as busy:  # second open, same process (AC 4)
            await manager.open('https://example.org/')
        assert busy.value.session_id == live.id
        # another "process" over the same lock files, set to one slot: the one in use is the only one it may count on
        other = SessionManager(lock_path=manager.lock_path, hooks=SessionHooks(), limits=ShelfLife(slots=1))
        with pytest.raises(SessionBusy) as busy2:
            await other.open('https://example.org/')
        assert busy2.value.session_id is None
        assert (await containers()) == {live.name}
    finally:
        closed = await manager.close(live.id)
    assert closed['already_expired'] is False and closed['network']['wire_bytes'] > 0
    assert await wait_gone(live.name, 5) is not None, 'container must be gone within 5 s of close'
    assert manager.session is None


async def test_idle_timeout_removes_container_within_five_seconds(tmp_path):
    manager = SessionManager(lock_path=tmp_path / 'session.lock', limits=ShelfLife(wall_s=120, idle_s=3),
                             hooks=SessionHooks())
    live, _ = await manager.open('https://example.com/')
    started = time.monotonic()
    gone = await wait_gone(live.name, 20)
    assert gone is not None
    assert manager.session is None
    assert gone - started < 3 + 5 + 1  # idle_s + the 5 s removal bound (AC 5) + one poll
    from belljar_web.session import SessionExpired
    with pytest.raises(SessionExpired):
        manager.get(live.id)


async def test_sigkilled_owner_container_exits_on_stdin_eof_within_ten_seconds(tmp_path):
    """AC 6: kill -9 the MCP; the container must notice EOF and exit by itself."""
    script = (
        'import asyncio, sys\n'
        'from pathlib import Path\n'
        'from belljar_web.session import SessionManager\n'
        'async def main():\n'
        f'    m = SessionManager(lock_path=Path({str(tmp_path / "child.lock")!r}))\n'
        "    live, _ = await m.open('https://example.com/')\n"
        "    print(live.name, flush=True)\n"
        '    await asyncio.sleep(120)\n'
        'asyncio.run(main())\n')
    child = await asyncio.create_subprocess_exec(sys.executable, '-c', script, stdout=asyncio.subprocess.PIPE,
                                                 cwd=str(online.ROOT))
    name = (await asyncio.wait_for(child.stdout.readline(), 90)).decode().strip()
    assert name.startswith('belljar-web-session-') and name in await containers()
    child.send_signal(signal.SIGKILL)
    await child.wait()
    # The dead owner can no longer remove it: EOF on the container's stdin must.
    gone = await wait_gone(name, 10)
    if gone is None:
        await DockerCLI().remove(name)
    assert gone is not None, 'container outlived its SIGKILLed owner by more than 10 s'


async def test_sweep_removes_dead_owner_container_but_not_a_live_sibling(tmp_path):
    """AC 6 (sweep half): EOF suppressed -> next MCP start removes it; a live sibling's stays."""
    image = online.pinned_image()
    assert image
    now = int(time.time())
    names = {}
    prefixes = {'orphan': 'belljar-web-session-', 'sibling': 'belljar-web-session-', 'decoy': 'someone-elses-',
                'phylax': 'phylax-web-session-'}  # a container a Phylax build left (swept for one release)
    for kind, pid in (('orphan', 2_000_000_000), ('sibling', os.getpid()), ('decoy', 2_000_000_000),
                      ('phylax', 2_000_000_000)):
        # L1: the decoy carries our labels and dead owner but NOT our name prefix, so it must never be removed
        name = f'{prefixes[kind]}test-{kind}-{os.getpid()}'
        names[kind] = name
        ns = 'phylax-web.' if kind == 'phylax' else 'belljar-web.'
        docker_sync('rm', '-f', name)
        run = docker_sync(
            'run', '-d', '--rm', '--name', name, '--network=none', '--entrypoint', 'sleep',
            '--label', f'{ns}session=1', '--label', f'{ns}owner-pid={pid}',
            '--label', f'{ns}owner-token=test', '--label', f'{ns}created={now}',
            '--label', f'{ns}expires={now + 660}', image, '120')
        assert run.returncode == 0, run.stderr
    try:
        manager = SessionManager(lock_path=tmp_path / 'session.lock', hooks=SessionHooks())
        rows = await DockerCLI().session_containers()
        listed = {r['name'] for r in rows}
        assert listed >= {names[k] for k in ('orphan', 'sibling', 'phylax')}
        assert names['decoy'] not in listed, 'our labels without our name prefix are not even listed'
        planned = {c['name'] for c, _ in plan_sweep(rows, now=time.time(), image=image)}
        assert names['orphan'] in planned and names['sibling'] not in planned and names['decoy'] not in planned
        removed = await manager.sweep()
        assert names['orphan'] in removed and names['phylax'] in removed and names['sibling'] not in removed
        live = await containers()
        assert names['orphan'] not in live and names['phylax'] not in await containers('phylax-web.session=1')
        assert names['sibling'] in live and names['decoy'] in live
    finally:
        for name in names.values():
            docker_sync('rm', '-f', name)


FIXTURE_WRAPPER = r'''const {chromium}=require('patchright');
const launch=chromium.launch.bind(chromium);
chromium.launch=async options=>{
  const browser=await launch(options), newContext=browser.newContext.bind(browser);
  browser.newContext=async options=>{
    const context=await newContext(options), newPage=context.newPage.bind(context);
    context.newPage=async()=>{
      const page=await newPage();
      await page.route('https://example.com/belljar-session-fixture',route=>route.fulfill({
        contentType:'text/html; charset=utf-8',body:HTML}));
      return page;
    };
    return context;
  };
  return browser;
};
GUARD_JS;
require('/opt/app/online.cjs');'''


def use_fixture(monkeypatch, html, guard_js=''):
    """Serve `html` at https://example.com/belljar-session-fixture; everything else is real.

    `guard_js` is a statement run inside the container before the session starts (it can install
    a hook on require('/opt/app/session.cjs').hooks).
    """
    import json

    wrapper = FIXTURE_WRAPPER.replace('body:HTML', 'body:' + json.dumps(html)).replace('GUARD_JS', guard_js)
    original = asyncio.create_subprocess_exec

    async def create(*command, **kwargs):
        if command[:2] == ('docker', 'run'):
            command = (*command[:-1], '--entrypoint', 'node', command[-1], '-e', wrapper)
        return await original(*command, **kwargs)

    monkeypatch.setattr(asyncio, 'create_subprocess_exec', create)


async def test_session_blocks_put_and_delete_but_allows_post(manager, monkeypatch):
    """AC 33: the standing method rules apply in session mode (live fixture pattern)."""
    use_fixture(monkeypatch, '''<main><p id="d">pending</p><p id="p">pending</p><p id="o">pending</p><script>
      fetch('https://example.com/', {method:'DELETE'}).then(()=>d.textContent='DELETE LEAK')
        .catch(()=>d.textContent='DELETE BLOCKED');
      fetch('https://example.com/', {method:'PUT', body:'x'}).then(()=>p.textContent='PUT LEAK')
        .catch(()=>p.textContent='PUT BLOCKED');
      fetch('https://example.com/', {method:'POST', body:'x'}).then(r=>o.textContent='POST SENT '+r.status)
        .catch(()=>o.textContent='POST FAILED');
      </script></main>''')
    live, opened = await manager.open('https://example.com/belljar-session-fixture')
    try:
        await asyncio.sleep(3)  # let the three fetches settle
        shot = await live.snapshot()
        html = text_of(shot['snapshot'])
        assert 'DELETE BLOCKED' in html and 'PUT BLOCKED' in html, html
        assert 'LEAK' not in html and 'POST FAILED' not in html, html
        assert 'POST SENT' in html, html
        assert shot['network']['blocked_methods'] == 2
    finally:
        await manager.close(live.id)
    assert opened['outcome'] == 'done'


async def test_request_budget_exhaustion_closes_session_and_container(tmp_path, monkeypatch):
    """AC 32: more requests than the budget -> aborts, budget_exhausted, container gone."""
    from belljar_web.session import SessionBudgetExhausted

    use_fixture(monkeypatch, '''<main><p>budget fixture with enough readable text to pass the check</p><script>
      for (let i = 0; i < 120; i++) fetch('https://example.com/?burst=' + i).catch(() => {});
      </script></main>''')
    manager = SessionManager(lock_path=tmp_path / 'session.lock',
                             limits=ShelfLife(wall_s=120, idle_s=60, requests=40))
    before = await containers()
    with pytest.raises(SessionBudgetExhausted) as caught:
        await manager.open('https://example.com/belljar-session-fixture')
    assert caught.value.kind == 'requests'
    assert manager.session is None
    for name in await containers() - before:
        assert await wait_gone(name, 5) is not None
    assert await containers() == before
    # and the lock is free for the next session
    manager2 = SessionManager(lock_path=tmp_path / 'session.lock', hooks=SessionHooks())
    live, _ = await manager2.open('https://example.com/')
    await manager2.close(live.id)


REDIRECT_FIXTURE = '''<main><p id="r">pending</p><script>
  fetch('https://httpbingo.org/redirect-to?url=https%3A%2F%2Fexample.org%2F&status_code=302', {mode:'no-cors'})
    .then(()=>r.textContent='REDIRECT FOLLOWED').catch(()=>r.textContent='REDIRECT BLOCKED');
  </script></main>'''
DENY_EXAMPLE_ORG = ("require('/opt/app/session.cjs').hooks.redirectGuard = "
                    "info => new URL(info.to).hostname === 'example.org' ? 'denied_host' : null")


@pytest.mark.parametrize('guarded', [False, True])
async def test_redirect_hops_bypass_route_and_only_the_cdp_gate_stops_them(manager, monkeypatch, guarded):
    """Spike b, end to end. Without the gate a same-site fetch redirected to a denied host is
    followed (route() never sees the hop); with hooks.redirectGuard the hop is failed pre-send."""
    use_fixture(monkeypatch, REDIRECT_FIXTURE, DENY_EXAMPLE_ORG if guarded else '')
    live, _ = await manager.open('https://example.com/belljar-session-fixture')
    try:
        await asyncio.sleep(4)
        shot = await live.snapshot()
        html = text_of(shot['snapshot'])
        if guarded:
            assert 'REDIRECT BLOCKED' in html, html
            assert shot['network']['blocked_redirects'] == 1
        else:
            assert 'REDIRECT FOLLOWED' in html, html
            assert shot['network']['blocked_redirects'] == 0
            assert shot['network']['redirect_hops'] >= 1  # counted against the budget, though unrouted
    finally:
        await manager.close(live.id)


async def test_byte_budget_against_a_real_container_ends_the_session(tmp_path, monkeypatch):
    """AC 32 (bytes): real TLS traffic through the guarded relay exceeds a small wire-byte budget."""
    from belljar_web.session import SessionBudgetExhausted

    use_fixture(monkeypatch, '''<main><p>byte budget fixture with enough readable text to pass the check</p><script>
      for (let i = 0; i < 80; i++) fetch('https://example.com/?burst=' + i + '&pad=' + 'x'.repeat(1500)).catch(() => {});
      </script></main>''')
    manager = SessionManager(lock_path=tmp_path / 'session.lock', hooks=SessionHooks(),
                             limits=ShelfLife(wall_s=120, idle_s=60, wire_bytes=20_000))
    before = await containers()
    with pytest.raises(SessionBudgetExhausted) as caught:
        await manager.open('https://example.com/belljar-session-fixture')
    assert caught.value.kind == 'wire_bytes' and manager.session is None
    for name in await containers() - before:
        assert await wait_gone(name, 5) is not None


async def test_connection_budget_against_a_real_container_ends_the_session(tmp_path, monkeypatch):
    """AC 32 (connections): more distinct hosts than the connection budget allows."""
    from belljar_web.session import SessionBudgetExhausted

    use_fixture(monkeypatch, '''<main><p>connection budget fixture with enough readable text to pass</p><script>
      ['example.com', 'example.org', 'example.net', 'www.iana.org', 'httpbingo.org', 'jsonplaceholder.typicode.com']
        .forEach(h => fetch('https://' + h + '/', {mode: 'no-cors'}).catch(() => {}));
      </script></main>''')
    manager = SessionManager(lock_path=tmp_path / 'session.lock', hooks=SessionHooks(),
                             limits=ShelfLife(wall_s=120, idle_s=60, connections=3))
    before = await containers()
    with pytest.raises(SessionBudgetExhausted) as caught:
        await manager.open('https://example.com/belljar-session-fixture')
    assert caught.value.kind == 'connections' and manager.session is None
    for name in await containers() - before:
        assert await wait_gone(name, 5) is not None


async def test_the_real_mcp_server_leaves_no_container_after_it_exits(tmp_path):
    """AC 43: run the real server, open a session through it, end the connection, and the container is gone."""
    from fastmcp import Client
    from fastmcp.client.transports import StdioTransport

    before = await containers()
    env = {**os.environ, 'BELLJAR_SESSIONS': '1'}
    transport = StdioTransport(command=str(online.ROOT / '.venv/bin/belljar-web-mcp'), args=[], cwd=str(online.ROOT), env=env,
                                 keep_alive=False)  # the default keeps the server running after the client leaves
    async with Client(transport) as client:
        opened = await client.call_tool('browse_open', {'url': 'https://example.com/'}, timeout=95)
        assert opened.data['status'] == 'ok', opened.data
        running = await containers() - before
        assert len(running) == 1
    # leaving the context ends the server (keep_alive=False): its lifespan must shut the session down itself
    for name in running:
        assert await wait_gone(name, 5) is not None, 'the MCP exited but its session container is still there'
