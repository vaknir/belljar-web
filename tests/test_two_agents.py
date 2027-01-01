"""Two MCP processes side by side, at the tool layer: refusal texts, one human step at a time on the machine,
and connected accounts that one process disconnects while the other uses them.

Two `SessionService`s over one lock directory (and one vault) stand in for two processes: flocks belong to
the open file, so they exclude each other exactly as processes do. Process death and concurrent vault writers
use real subprocesses.
"""

# ruff: noqa: F811 - the two `harness` fixtures are imported from the modules that define them

import asyncio
import hashlib
import json
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from test_secret_prompt import LOGIN as PROMPT_LOGIN
from test_secret_prompt import FakePrompt
from test_secret_prompt import harness as prompt_harness  # noqa: F401 - fixture
from test_session_tools import (
    CAPTCHA_PAGE,
    URL,
    begin,
    choose_open,
    finish_with_viewer,
    handoff_service,
    harness,  # noqa: F401 - fixture
    open_approved,
    reason_action,
)
from test_session_transport import spawn_lock_holder

from belljar_web import human_step, locks, session_tools
from belljar_web.connections import ConnectionError, ConnectionStore
from belljar_web.desktop_login import Connections
from belljar_web.session import SessionBusy
from belljar_web.session_tools import HUMAN_STEP_BUSY_HINT

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def no_waits_between_human_steps(monkeypatch):
    """These tests are about who holds the step; the cooldown and quiet period have their own in test_human_step.py."""
    monkeypatch.setattr(human_step, 'BUSY_COOLDOWN_S', 0)
    monkeypatch.setattr(human_step, 'QUIET_S', 0)

SITE = 'shop.example'
COOKIE = {'name': 'session', 'value': 'PRIVATE_COOKIE', 'domain': '.shop.example', 'path': '/',
          'expires': -1, 'httpOnly': True, 'secure': True, 'sameSite': 'Lax'}


async def until(predicate, timeout=5.0):
    async with asyncio.timeout(timeout):
        while not predicate():
            await asyncio.sleep(0.01)


def step_free(directory) -> bool:
    lease = locks.try_lock(directory / 'human-step.lock')
    if lease is None:
        return False
    lease.release()
    return True


# ------------------------------------------------------------------------------------------- refusal texts

async def test_a_full_machine_says_so_without_pretending_the_session_is_yours(harness):
    one, _ = harness()
    two, _ = harness()
    three, container = harness()
    first, second = await one.open(URL), await two.open(URL)
    assert first['status'] == second['status'] == 'ok'
    busy = await three.open(URL)
    assert busy['status'] == 'session_busy' and 'session_id' not in busy and 'idle_s' not in busy
    assert 'other Belljar processes' in busy['hint'] and 'only affects your own' in busy['hint']
    assert container.frames == []
    text = json.dumps(busy)
    assert first['session_id'] not in text and second['session_id'] not in text and 'shop.example' not in text
    own = await one.open(URL)  # this one IS ours: the old, specific text
    assert own['session_id'] == first['session_id'] and 'browse_close on it' in own['hint']
    for service in (one, two):
        await service.aclose()


@pytest.mark.parametrize(('memory', 'reason'), [(1000, 'insufficient_memory'), (None, 'memory_unmeasurable')])
async def test_a_refused_second_session_gets_a_fixed_result(harness, memory, reason):
    one, _ = harness()
    two, container = harness()
    await one.open(URL)

    async def available(_image):
        return memory

    two.manager.docker.available_memory_mb = available
    refused = await two.open(URL)
    assert (refused['status'], refused['reason']) == ('unavailable', reason), refused
    assert 'Nothing was started' in refused['hint'] and str(memory) not in refused['hint']
    assert container.frames == [] and not two._states and two.manager._slot is None
    await one.aclose()
    assert (await two.open(URL))['status'] == 'ok', 'alone, it needs no measurement'
    await two.aclose()


# --------------------------------------------------------------------------- one human step on the machine

async def test_a_second_handoff_is_refused_and_costs_nothing(harness, tmp_path):
    async with handoff_service(harness, opened=CAPTCHA_PAGE) as (a, _, a_opened), \
            handoff_service(harness, opened=CAPTCHA_PAGE) as (b, b_container, b_opened):
        started = await begin(a, a_opened['session_id'], {'type': 'handoff', 'reason': 'captcha'})
        sid = b_opened['session_id']
        ticket = reason_action(b, sid, 'captcha')
        live = b.manager.session
        before = (live.handoffs, live.wall_deadline, live.in_flight, b._states[sid].login)
        refused = await b.act(sid, [ticket])
        assert refused == {'status': 'handoff_refused', 'content_policy': refused['content_policy'],
                           'session_id': sid, 'refusal': 'human_step_busy', 'hint': HUMAN_STEP_BUSY_HINT}
        assert started['handoff']['handoff_id'] not in json.dumps(refused)
        assert (live.handoffs, live.wall_deadline, live.in_flight, b._states[sid].login) == before
        assert not [f for f in b_container.frames if f['op'] == 'hv_start'] and not b._runs
        assert b.decisions.peek_handoff(ticket['decision_id'], session_id=sid) is not None, 'ticket not consumed'
        done = await finish_with_viewer(a, a_opened['session_id'], started)
        assert done['handoff']['outcome'] == 'done'
        assert step_free(tmp_path), 'free as soon as the outcome has been read'
        again = await b.act(sid, [ticket])  # the SAME ticket
        assert again['status'] == 'handoff_active', again


@pytest.mark.parametrize('end', ['unread_expiry', 'close', 'container_crash', 'shutdown'])
async def test_every_end_of_a_handoff_frees_the_human_step(harness, tmp_path, end):
    async with handoff_service(harness, opened=CAPTCHA_PAGE) as (service, container, opened):
        sid = opened['session_id']
        await begin(service, sid, {'type': 'handoff', 'reason': 'captcha'})
        assert not step_free(tmp_path)
        if end == 'unread_expiry':  # the agent never calls again: others must not stay blocked
            await service._runs[sid].manager.end('expired')
        elif end == 'close':
            await service.close(sid)
            assert step_free(tmp_path)
        elif end == 'container_crash':
            container.kill()
        else:
            await service.aclose()
            assert step_free(tmp_path)
        await until(lambda: step_free(tmp_path))


async def test_a_handoff_that_never_starts_frees_the_human_step(harness, tmp_path):
    async with handoff_service(harness, opened=CAPTCHA_PAGE) as (service, _, opened):
        sid = opened['session_id']

        class Broken(session_tools.HandoffManager):
            async def start(self):
                raise session_tools.HandoffError('listener_failed')

        original, session_tools.HandoffManager = session_tools.HandoffManager, Broken
        try:
            refused = await service.act(sid, [reason_action(service, sid, 'captcha')])
        finally:
            session_tools.HandoffManager = original
        assert refused['refusal'] == 'start_failed' and step_free(tmp_path)


async def test_cancelling_a_handoff_while_it_starts_frees_the_human_step(harness, tmp_path):
    async with handoff_service(harness, opened=CAPTCHA_PAGE) as (service, container, opened):
        sid = opened['session_id']
        container.hold_start = True
        task = asyncio.create_task(service.act(sid, [reason_action(service, sid, 'captcha')]))
        await until(lambda: any(f['op'] == 'hv_start' for f in container.frames))
        assert not step_free(tmp_path)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await until(lambda: step_free(tmp_path))


async def test_the_native_dialog_is_withdrawn_before_the_human_step_is_freed(harness, tmp_path):
    order = []

    class Slow:
        name = 'slow'

        async def deliver(self, info, *, reason, origin):
            return {'delivery': 'native', 'message': 'x'}

        async def finish(self):
            await asyncio.sleep(0.2)
            order.append(('withdrawn', step_free(tmp_path)))

    async with handoff_service(harness, opened=CAPTCHA_PAGE, delivery=Slow()) as (service, _, opened):
        sid = opened['session_id']
        await begin(service, sid, {'type': 'handoff', 'reason': 'captcha'})
        await service._runs[sid].manager.end('expired')
        await until(lambda: step_free(tmp_path))
        assert order == [('withdrawn', False)], 'once, and while the step was still held'


async def test_a_dead_process_cannot_keep_the_human_step(harness, tmp_path):
    holder = spawn_lock_holder(tmp_path / 'human-step.lock')
    try:
        assert holder.stdout.readline().strip() == 'locked'
        async with handoff_service(harness, opened=CAPTCHA_PAGE) as (service, _, opened):
            sid = opened['session_id']
            ticket = reason_action(service, sid, 'captcha')
            assert (await service.act(sid, [ticket]))['refusal'] == 'human_step_busy'
            holder.kill()
            holder.wait()
            assert (await service.act(sid, [ticket]))['status'] == 'handoff_active'
    finally:
        holder.kill()
        holder.wait()


def ask(opened):
    decision = opened['decision']
    return [{'type': 'ask_secret', 'decision_id': decision['decision_id'], 'ref': decision['field_refs']['password']}]


async def test_a_second_secret_prompt_is_refused_without_touching_the_prompt_budget(prompt_harness, tmp_path):
    a, _, a_prompts = prompt_harness(opened=PROMPT_LOGIN, prompt_factory=lambda *_: FakePrompt(), wait_s=0.05)
    b, b_container, b_prompts = prompt_harness(opened=PROMPT_LOGIN, wait_s=0.05)
    a_opened, b_opened = await a.open(URL), await b.open(URL)
    assert (await a.act(a_opened['session_id'], ask(a_opened)))['status'] == 'secret_prompt_active'
    sid = b_opened['session_id']
    state = b._states[sid]
    refused = await b.act(sid, ask(b_opened))
    assert (refused['status'], refused['refusal']) == ('secret_prompt_refused', 'human_step_busy'), refused
    assert refused['hint'] == HUMAN_STEP_BUSY_HINT and b_prompts == []
    assert (state.prompt_count, state.prompt_origin_counts, state.prompt_declines) == (0, {}, 0)
    assert not b._seen_prompt_sites and not b.manager.session.in_flight
    assert b.decisions.check(b_opened['decision']['decision_id'], session_id=sid,
                             ref=b_opened['decision']['field_refs']['password'], origin='https://shop.example')
    # The user answers A's dialog, and A's agent never calls again: the step is free all the same.
    a_prompts[0][2].resolve()
    await until(lambda: step_free(tmp_path))
    assert (await b.act(sid, ask(b_opened)))['status'] != 'secret_prompt_refused'
    assert len(b_prompts) == 1 and [f for f in b_container.frames if f['op'] == 'act']
    await a.aclose()
    await b.aclose()


@pytest.mark.parametrize('end', ['close', 'shutdown', 'session_dies', 'dialog_fails_to_start'])
async def test_every_end_of_a_secret_prompt_frees_the_human_step(prompt_harness, tmp_path, end):
    def factory(*_):
        if end == 'dialog_fails_to_start':
            raise OSError('no osascript')
        return FakePrompt()

    service, container, _ = prompt_harness(opened=PROMPT_LOGIN, prompt_factory=factory, wait_s=0.05)
    opened = await service.open(URL)
    sid = opened['session_id']
    if end == 'dialog_fails_to_start':
        with pytest.raises(OSError, match='no osascript'):
            await service.act(sid, ask(opened))
    else:
        assert (await service.act(sid, ask(opened)))['status'] == 'secret_prompt_active'
        assert not step_free(tmp_path)
        if end == 'close':
            await service.close(sid)
        elif end == 'shutdown':
            await service.aclose()
        else:
            container.kill()
    await until(lambda: step_free(tmp_path))
    await service.aclose()


def login_forever(started):
    async def login(url, site, request_code):
        started.append(site)
        await asyncio.Event().wait()

    return login


def vault_at(tmp_path, **kwargs):
    return ConnectionStore(tmp_path / 'vault', tmp_path / 'keys' / 'key', **kwargs)


def connections_at(tmp_path, **kwargs):
    return Connections(vault_at(tmp_path), human_lock=tmp_path / 'human-step.lock', **kwargs)


async def test_the_desktop_login_window_and_the_other_human_steps_exclude_each_other(harness, tmp_path):
    started = []
    a = connections_at(tmp_path, login=login_forever(started))
    b = connections_at(tmp_path, login=login_forever(started))
    assert (await a.connect('https://booking.com/'))['status'] == 'login_pending'
    refused = await b.connect('https://example.com/')
    assert refused == {'status': 'unavailable', 'reason': 'human_step_busy', 'hint': HUMAN_STEP_BUSY_HINT}
    assert 'booking' not in json.dumps(refused)
    assert b.task is None and b.site is None and b.status() == {'status': 'idle'}
    async with handoff_service(harness, opened=CAPTCHA_PAGE) as (service, _, opened):
        sid = opened['session_id']
        ticket = reason_action(service, sid, 'captcha')
        assert (await service.act(sid, [ticket]))['refusal'] == 'human_step_busy'
        await a.disconnect('booking.com')
        assert (await service.act(sid, [ticket]))['status'] == 'handoff_active'
        assert (await b.connect('https://example.com/'))['reason'] == 'human_step_busy'
    assert (await b.connect('https://example.com/'))['status'] == 'login_pending'
    await a.aclose()
    await b.aclose()


@pytest.mark.parametrize('end', ['success', 'user_cancels', 'failure', 'disconnect', 'shutdown'])
async def test_every_end_of_a_desktop_login_frees_the_step_and_the_site(tmp_path, end):
    gate = asyncio.Event()

    async def login(url, site, request_code):
        await gate.wait()
        if end == 'failure':
            raise RuntimeError('x')
        return None if end == 'user_cancels' else {'cookies': [COOKIE], 'remember': True}

    connections = connections_at(tmp_path, login=login)
    await connections.connect('https://shop.example/')
    assert not step_free(tmp_path) and connections.store.in_use(SITE)
    if end == 'disconnect':
        assert (await connections.disconnect(SITE))['status'] == 'disconnected'
    elif end == 'shutdown':
        await connections.aclose()
    else:
        gate.set()
        await connections.task
    await until(lambda: step_free(tmp_path) and not connections.store.in_use(SITE))
    await connections.aclose()


# --------------------------------------------------------------- connected accounts across two processes

def connected_service(harness, tmp_path, *, saved=True, **connection_kwargs):
    service, container = harness()
    service.connections = connections_at(tmp_path, **{'ask_to_open': choose_open, **connection_kwargs})
    if saved:
        service.connections.store.save(SITE, [COOKIE], remember=True)
    return service, container


async def test_disconnect_closes_a_siblings_browser_before_it_reports_success(harness, tmp_path):
    other, other_container = connected_service(harness, tmp_path)
    mine, _ = connected_service(harness, tmp_path, saved=False)
    opened = await open_approved(other)
    assert opened['connection']['site'] == SITE and other_container.frames[0]['connection_cookies'] == [COOKIE]
    name = other.manager.session.name
    result = await mine.disconnect(SITE)
    assert result['status'] == 'disconnected', result
    assert name in other.manager.docker.removed, 'the sibling container was gone BEFORE success was reported'
    assert other_container.killed and other.manager.session is None
    after = await other.act(opened['session_id'], [{'type': 'scroll', 'direction': 'down'}])
    assert (after['status'], after.get('reason')) in {('session_expired', 'disconnected'), ('session_not_found', None)}
    assert other.connections.store.load(SITE) == [] and mine.connections.store.list() == []
    await other.aclose()
    await mine.aclose()


async def test_success_is_not_reported_while_a_siblings_container_is_not_confirmed_gone(harness, tmp_path):
    other, _ = connected_service(harness, tmp_path)
    mine, _ = connected_service(harness, tmp_path, saved=False)
    mine.connections.disconnect_wait_s = 0.5
    await open_approved(other)
    release = asyncio.Event()
    original = other.manager.docker.remove

    async def stuck(ident):
        await release.wait()
        return await original(ident)

    other.manager.docker.remove = stuck
    result = await mine.disconnect(SITE)
    assert (result['status'], result['reason']) == ('unavailable', 'access_still_in_use'), result
    assert 'Do NOT tell the user the access is removed' in result['hint']
    assert not list((tmp_path / 'vault').glob('*.enc')), 'the saved cookies are deleted all the same'
    assert mine.connections.store.load(SITE) == []
    release.set()
    await until(lambda: not mine.connections.store.in_use(SITE))
    assert (await mine.disconnect(SITE))['status'] == 'disconnected'
    await other.aclose()
    await mine.aclose()


async def test_a_sibling_that_is_still_opening_is_stopped_and_returns_no_page(harness, tmp_path):
    other, container = connected_service(harness, tmp_path)
    mine, _ = connected_service(harness, tmp_path, saved=False)
    hold, answer = [], container.write

    def write(data):
        if json.loads(data)['op'] == 'session_start':
            container.frames.append(json.loads(data))
            hold.append(data)  # never answered: the open is in flight
        else:
            answer(data)

    container.write = write
    opening = asyncio.create_task(open_approved(other))
    await until(lambda: hold)
    assert (await mine.disconnect(SITE))['status'] == 'disconnected'
    result = await asyncio.wait_for(opening, 2)
    assert (result['status'], result['reason']) == ('unavailable', 'disconnected'), result
    assert 'snapshot' not in result and not other._states and other.manager.session is None
    await other.aclose()
    await mine.aclose()


async def test_a_disconnect_between_loading_and_starting_is_not_missed(harness, tmp_path):
    """The sibling has read the cookies but has no container yet (waiting for admission)."""
    other, _ = connected_service(harness, tmp_path)
    mine, _ = connected_service(harness, tmp_path, saved=False)
    mine.connections.disconnect_wait_s = 0.4
    gate = locks.try_lock(other.manager.admission_path)
    opening = asyncio.create_task(open_approved(other))
    await asyncio.sleep(0.15)
    assert (await mine.disconnect(SITE))['reason'] == 'access_still_in_use', 'it holds the cookies in memory'
    gate.release()
    result = await asyncio.wait_for(opening, 3)
    assert (result['status'], result.get('reason')) == ('unavailable', 'disconnected'), result
    assert 'snapshot' not in result and other.manager.session is None
    await until(lambda: not mine.connections.store.in_use(SITE))
    await other.aclose()
    await mine.aclose()


async def test_a_revoked_session_does_nothing_more_even_before_the_watcher_notices(harness, tmp_path):
    service, container = connected_service(harness, tmp_path)
    opened = await open_approved(service)
    vault_at(tmp_path).disconnect(SITE)
    frames = len(container.frames)
    result = await service.act(opened['session_id'], [{'type': 'scroll', 'direction': 'down'}])
    assert (result['status'], result['reason']) == ('session_expired', 'disconnected')
    assert [f for f in container.frames[frames:] if f['op'] == 'act'] == []
    await service.aclose()


async def test_an_unreadable_revocation_marker_counts_as_revoked(tmp_path):
    vault = vault_at(tmp_path)
    vault.save(SITE, [COOKIE], remember=True)
    vault.disconnect(SITE)
    revision = vault.revision(SITE)
    assert not vault.revoked(SITE, revision)
    next((tmp_path / 'vault').glob('*.revoked')).chmod(0o644)
    assert vault.revoked(SITE, revision)


async def test_a_siblings_use_once_connection_is_revoked_too(tmp_path):
    theirs, mine = vault_at(tmp_path), vault_at(tmp_path)
    theirs.save(SITE, [COOKIE], remember=False)
    assert theirs.load(SITE) == [COOKIE]
    mine.disconnect(SITE)
    assert theirs.load(SITE) == [] and theirs.list() == [] and theirs.memory == {}


async def test_saving_a_connection_does_not_revoke_anybody(tmp_path):
    theirs, mine = vault_at(tmp_path), vault_at(tmp_path)
    theirs.save(SITE, [COOKIE], remember=False)
    revision = theirs.revision(SITE)
    mine.save(SITE, [COOKIE], remember=True)
    mine.save(SITE, [COOKIE], remember=False)
    assert theirs.revision(SITE) == revision and theirs.load(SITE) == [COOKIE]


@pytest.mark.parametrize('remember', [True, False])
async def test_a_sign_in_started_before_a_disconnect_cannot_save(tmp_path, remember):
    theirs, mine = vault_at(tmp_path), vault_at(tmp_path)
    revision = theirs.revision(SITE)
    mine.disconnect(SITE)
    with pytest.raises(ConnectionError, match='revoked'):
        theirs.save(SITE, [COOKIE], remember=remember, revision=revision)
    assert theirs.load(SITE) == [] and mine.load(SITE) == []


async def test_a_siblings_pending_sign_in_is_abandoned_by_disconnect(tmp_path):
    started, closed = [], []

    async def login(url, site, request_code):
        started.append(site)
        try:
            await asyncio.Event().wait()
        finally:
            await asyncio.sleep(0.1)  # closing the dialog and the Chrome window
            closed.append(site)

    theirs = connections_at(tmp_path, login=login)
    mine = connections_at(tmp_path)
    await theirs.connect('https://shop.example/')
    await until(lambda: started)
    assert (await mine.disconnect(SITE))['status'] == 'disconnected'
    assert closed == [SITE], 'success only after the sibling window was closed'
    await theirs.task
    assert theirs.status() == {'status': 'unavailable', 'reason': 'disconnected', 'site': SITE}
    assert mine.store.load(SITE) == [] and theirs.store.memory == {}


async def test_a_sign_in_that_finishes_just_as_it_is_revoked_saves_nothing(tmp_path):
    other = vault_at(tmp_path)

    async def login(url, site, request_code):
        other.disconnect(site)
        return {'cookies': [COOKIE], 'remember': True}

    connections = connections_at(tmp_path, login=login)
    await connections.connect('https://shop.example/')
    await connections.task
    assert connections.status()['reason'] == 'disconnected' and other.load(SITE) == []


async def test_a_connected_status_does_not_outlive_a_siblings_disconnect(tmp_path):
    async def login(url, site, request_code):
        return {'cookies': [COOKIE], 'remember': True}

    connections = connections_at(tmp_path, login=login)
    await connections.connect('https://shop.example/')
    await connections.task
    assert connections.status()['status'] == 'connected'
    vault_at(tmp_path).disconnect(SITE)
    assert connections.status() == {'status': 'idle'}


async def test_an_expired_memory_record_never_deletes_what_a_sibling_has_saved_since(tmp_path):
    clock = [1000.0]
    theirs = vault_at(tmp_path, clock=lambda: clock[0])
    theirs.save(SITE, [COOKIE], remember=False)
    clock[0] += 8 * 86400
    vault_at(tmp_path, clock=lambda: clock[0]).save(SITE, [COOKIE], remember=True)
    assert theirs.load(SITE) == []
    assert theirs.load(SITE) == [COOKIE], 'the fresh saved record is intact'


async def test_listing_survives_a_record_removed_underneath_it(tmp_path, monkeypatch):
    vault = vault_at(tmp_path)
    vault.save(SITE, [COOKIE], remember=True)
    from belljar_web import connections
    original = connections._read

    def vanish(path, *args):
        if path.suffix == '.enc':
            path.unlink(missing_ok=True)
        return original(path, *args)

    monkeypatch.setattr(connections, '_read', vanish)
    assert vault.list() == []


@pytest.mark.parametrize('suffix', ['.enc', '.revoked', 'key'])
async def test_a_file_replaced_between_open_and_stat_is_read_again(tmp_path, monkeypatch, suffix):
    """A sibling's atomic replace leaves the file we had opened with no links. That is not a hard-link attack."""
    vault = vault_at(tmp_path)
    vault.save(SITE, [COOKIE], remember=True)
    vault.disconnect(SITE)  # so there is a revocation file too
    vault.save(SITE, [COOKIE], remember=True)
    from belljar_web import connections
    original, replaced = connections.os.open, []

    def open_then_replace(path, *args, **kwargs):
        fd = original(path, *args, **kwargs)
        if str(path).endswith(suffix) and not replaced:
            replaced.append(path)
            connections._write_private(Path(path), Path(path).read_bytes())
        return fd

    monkeypatch.setattr(connections.os, 'open', open_then_replace)
    assert vault.list() == [{'site': SITE, 'remembered': True}]
    assert vault.revision(SITE) and replaced


async def test_a_hard_linked_record_is_still_refused(tmp_path):
    vault = vault_at(tmp_path)
    vault.save(SITE, [COOKIE], remember=True)
    record = next((tmp_path / 'vault').glob('*.enc'))
    (tmp_path / 'second-name').hardlink_to(record)
    with pytest.raises(ConnectionError):
        vault.load(SITE)


async def test_a_corrupt_record_still_revokes_every_holder(tmp_path):
    vault = vault_at(tmp_path)
    vault.save(SITE, [COOKIE], remember=True)
    revision = vault.revision(SITE)
    next((tmp_path / 'vault').glob('*.enc')).write_bytes(b'bad')
    with pytest.raises(ConnectionError):
        vault.disconnect(SITE)
    assert vault.revoked(SITE, revision)


async def test_a_site_that_was_never_connected_leaves_no_trace_in_the_vault(harness, tmp_path):
    service, container = connected_service(harness, tmp_path, saved=False)
    opened = await service.open(URL)
    assert opened['status'] == 'ok' and 'connection_cookies' not in container.frames[0]
    assert not (tmp_path / 'vault').exists()
    await service.aclose()


def vault_entries(tmp_path):
    root = tmp_path / 'vault'
    return sorted(p.name for p in root.iterdir()) if root.exists() else []


async def test_disconnecting_a_site_that_was_never_connected_leaves_no_trace(harness, tmp_path):
    service, _ = connected_service(harness, tmp_path, saved=False)
    assert (await service.disconnect(SITE)) ['status'] == 'disconnected'
    assert not (tmp_path / 'vault').exists(), 'not even the directory'
    service.connections.store.save('other.example', [dict(COOKIE, domain='.other.example')], remember=True)
    before = vault_entries(tmp_path)
    for _ in range(2):
        assert (await service.disconnect(SITE))['status'] == 'disconnected'
    assert vault_entries(tmp_path) == before
    assert hashlib.sha256(SITE.encode()).hexdigest() not in ''.join(before)
    await service.aclose()


@pytest.mark.parametrize('known_by', ['saved_record', 'use_once_only_in_memory', 'pending_sign_in', 'past_disconnect'])
async def test_any_sign_that_a_site_was_ever_connected_still_gets_the_revocation(tmp_path, known_by):
    theirs, mine = vault_at(tmp_path), vault_at(tmp_path)
    hold = None
    if known_by == 'saved_record':
        theirs.save(SITE, [COOKIE], remember=True)
    elif known_by == 'use_once_only_in_memory':
        theirs.save(SITE, [COOKIE], remember=False)  # a sibling's memory; no browser open, nothing held
    elif known_by == 'pending_sign_in':
        hold = theirs.hold(SITE)
    else:
        theirs.save(SITE, [COOKIE], remember=True)
        mine.disconnect(SITE)
    revision = theirs.revision(SITE)
    mine.disconnect(SITE)
    assert theirs.revoked(SITE, revision)
    assert theirs.load(SITE) == []
    if hold is not None:
        with pytest.raises(ConnectionError, match='revoked'):
            theirs.save(SITE, [COOKIE], remember=False, revision=revision)
        hold.release()


@pytest.mark.parametrize('remember', [True, False])
async def test_a_sign_in_that_never_took_its_hold_cannot_save(tmp_path, remember):
    """The hold is what a disconnect sees of a sign-in that has saved nothing yet, so a save without it is refused."""
    vault = vault_at(tmp_path)
    with pytest.raises(ConnectionError, match='revoked'):
        vault.save(SITE, [COOKIE], remember=remember, revision=vault.revision(SITE))
    hold = vault.hold(SITE)
    vault.save(SITE, [COOKIE], remember=remember, revision=vault.revision(SITE))
    assert vault.load(SITE) == [COOKIE]
    hold.release()


class Sibling:
    """Another process's vault operation, started at an exact point inside ours. Correctly serialised, it cannot
    finish until we let go of the vault; `join` afterwards."""

    def __init__(self, operation):
        self.operation, self.thread, self.errors = operation, None, []

    def run_now(self):
        def target():
            try:
                self.operation()
            except Exception as error:  # noqa: BLE001 - re-raised by join
                self.errors.append(error)

        self.thread = threading.Thread(target=target)
        self.thread.start()
        self.thread.join(0.3)

    def join(self):
        self.thread.join(5)
        assert not self.thread.is_alive() and not self.errors, self.errors


def test_a_disconnect_cannot_slip_between_the_revocation_check_and_the_write(tmp_path, monkeypatch):
    """Otherwise the save would put revoked cookies back on disk, where every process can load them."""
    from belljar_web import connections
    ours, theirs = vault_at(tmp_path), vault_at(tmp_path)
    ours.save(SITE, [COOKIE], remember=True)
    revision = ours.revision(SITE)
    sibling = Sibling(lambda: theirs.disconnect(SITE))
    original = connections._write_private

    def write(path, data):
        if path.suffix == '.enc' and sibling.thread is None:  # the check has passed, the record is not there yet
            sibling.run_now()
        original(path, data)

    monkeypatch.setattr(connections, '_write_private', write)
    ours.save(SITE, [COOKIE], remember=True, revision=revision)
    sibling.join()
    assert theirs.load(SITE) == [] and ours.load(SITE) == []


def test_removing_an_expired_record_cannot_remove_the_one_a_sibling_is_saving(tmp_path, monkeypatch):
    clock = [1000.0]
    vault_at(tmp_path, clock=lambda: clock[0]).save(SITE, [COOKIE], remember=True)
    clock[0] += 8 * 86400
    ours, theirs = (vault_at(tmp_path, clock=lambda: clock[0]) for _ in range(2))
    sibling = Sibling(lambda: theirs.save(SITE, [COOKIE], remember=True))
    original = ours._record

    def record(site):
        found = original(site)
        if sibling.thread is None:  # we have read the expired record and are about to delete the file
            sibling.run_now()
        return found

    monkeypatch.setattr(ours, '_record', record)
    assert ours.load(SITE) == []
    sibling.join()
    assert theirs.load(SITE) == [COOKIE]


WRITER = """
import sys
sys.path.insert(0, {tests!r})
from pathlib import Path
from belljar_web.connections import ConnectionStore
from test_two_agents import COOKIE
base, index = Path(sys.argv[1]), int(sys.argv[2])
vault = ConnectionStore(base / 'vault', base / 'keys' / 'key')
site = f'site{{index}}.example'
cookie = dict(COOKIE, domain='.' + site)
sys.stdin.readline()
vault.save(site, [cookie], remember=True)          # all of them create the first key at once
for round_number in range(25):
    shared = dict(COOKIE)
    vault.save('shop.example', [shared], remember=True)
    assert vault.load('shop.example') in ([], [shared])
    if round_number % 5 == index % 5:
        vault.disconnect('shop.example')
    vault.list()
assert vault.load(site) == [cookie]
print('ok')
"""


def test_concurrent_processes_do_not_corrupt_the_vault_or_the_key(tmp_path):
    script = WRITER.format(tests=str(ROOT / 'tests'))
    writers = [subprocess.Popen([sys.executable, '-c', script, str(tmp_path), str(i)], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=ROOT) for i in range(6)]
    try:
        for writer in writers:
            writer.stdin.write('go\n')
            writer.stdin.flush()
        for writer in writers:
            out, err = writer.communicate(timeout=60)
            assert writer.returncode == 0 and out.strip() == 'ok', err[-2000:]
    finally:
        for writer in writers:
            writer.kill()
    sites = {entry['site'] for entry in vault_at(tmp_path).list()}
    assert {f'site{i}.example' for i in range(6)} <= sites
    assert not list((tmp_path / 'vault').glob('tmp*')), 'no temporary files are left'


def test_a_use_hold_ends_with_its_process(tmp_path):
    vault = vault_at(tmp_path)
    child = subprocess.Popen([sys.executable, '-c', (
        'import sys,time\nfrom pathlib import Path\nfrom belljar_web.connections import ConnectionStore\n'
        f'v=ConnectionStore(Path({str(tmp_path / "vault")!r}), Path({str(tmp_path / "keys/key")!r}))\n'
        f'hold=v.hold({SITE!r})\nprint("held", flush=True)\ntime.sleep(60)')], stdout=subprocess.PIPE, text=True, cwd=ROOT)
    try:
        assert child.stdout.readline().strip() == 'held'
        assert vault.in_use(SITE)
        shared = vault.hold(SITE)
        assert shared is not None, 'holds are shared: two processes may use one connection'
        shared.release()
    finally:
        child.kill()
        child.wait()
    assert not vault.in_use(SITE)


# ------------------------------------------------------------------ session_busy: every cause says what it is

@pytest.mark.parametrize('cause', ['disconnecting', 'desktop_login_pending', 'own_session_race'])
async def test_every_session_busy_from_browse_open_carries_a_hint(harness, tmp_path, cause):
    service, container = harness()
    if cause == 'disconnecting':
        service._disconnecting = True
    elif cause == 'desktop_login_pending':
        service.connections = connections_at(tmp_path, login=login_forever([]))
        await service.connections.connect('https://booking.com/')
    else:
        async def raced(*args, **kwargs):
            raise SessionBusy(why='own_session')

        service.manager.open = raced
    busy = await service.open(URL)
    assert busy['status'] == 'session_busy' and busy.get('hint') and 'session_id' not in busy, busy
    assert container.frames == []
    await service.aclose()


def test_the_open_description_does_not_blame_every_busy_answer_on_other_agents():
    text = ' '.join(session_tools.open_description().split())
    assert 'session_busy with no session_id' not in text
    assert 'session_busy means nothing was started' in text and 'hint says why' in text


# --------------------------------------------------------------- an unusable lock file, as the agent sees it

@pytest.mark.parametrize('name', ['session.lock', 'session.2.lock', 'session.admission.lock'])
async def test_an_unusable_lock_is_a_fixed_result_with_no_path_and_no_leftovers(harness, tmp_path, name):
    (tmp_path / name).mkdir()
    service, container = connected_service(harness, tmp_path)
    result = await open_approved(service)
    assert result == {'status': 'unavailable', 'content_policy': result['content_policy'], 'reason': 'lock_unavailable',
                      'hint': session_tools.OPEN_UNAVAILABLE_HINTS['lock_unavailable']}, result
    assert str(tmp_path) not in json.dumps(result) and name not in json.dumps(result)
    assert not service.scrubber and container.frames == [] and service.manager._slot is None
    await until(lambda: not service.connections.store.in_use(SITE))
    for other in {'session.lock', 'session.2.lock', 'session.admission.lock'} - {name}:
        lease = locks.try_lock(tmp_path / other)
        assert lease is not None, other
        lease.release()
    await service.aclose()
