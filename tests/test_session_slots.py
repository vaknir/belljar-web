"""Two interactive sessions per machine: slots, the sibling-safe sweep, second-session memory admission,
one human step at a time and the container flags. Fake containers (no Docker); several `SessionManager`
objects over the same lock directory stand in for several MCP processes, and real subprocesses are used
where process death matters.
"""

import asyncio
import os
import pwd
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from test_session_transport import (
    NOW,
    URL,
    FakeDocker,
    FakeProc,
    make_manager,
    result_frame,
    small_limits,
    spawn_lock_holder,
)

from belljar_web import config, locks, online, session, session_limits
from belljar_web.session import (
    MEMORY_PROBE_PREFIX,
    DockerCLI,
    SessionBusy,
    SessionHooks,
    SessionManager,
    SessionOpenFailed,
    SessionUnavailable,
)
from belljar_web.session_limits import ShelfLife

ROOT = Path(__file__).resolve().parents[1]

IMAGE_ID = 'sha256:' + '0' * 64


@pytest.fixture
def image(monkeypatch):
    monkeypatch.setattr(online, 'pinned_image', lambda: IMAGE_ID)


def labels_of(command) -> dict:
    return dict(command[i + 1].split('=', 1) for i, arg in enumerate(command) if arg == '--label')


def listed(live, command) -> dict:
    """The `docker ps` row a sibling would see for `live`, built from the labels the owner really set."""
    labels = labels_of(command)
    return {'id': 'id-' + live.name, 'name': live.name, 'image': IMAGE_ID,
            'pid': labels['belljar-web.owner-pid'], 'created': labels['belljar-web.created'],
            'expires': labels['belljar-web.expires'], 'token': labels['belljar-web.owner-token']}


# ---------------------------------------------------------------------- sweep versus an extended sibling

@pytest.mark.parametrize('elapsed', [700, 1000, 1195])
async def test_sweep_keeps_a_live_sibling_whose_wall_a_handoff_extended(tmp_path, image, elapsed):
    """The labels are written once, but a handoff moves the wall. A sibling's sweep must not remove a live,
    legitimately extended session just because the ORIGINAL wall has passed."""
    clock, wall = [5000.0], [float(NOW)]
    owner, commands, _ = make_manager(tmp_path, clock=lambda: clock[0], wall_clock=lambda: wall[0],
                                      limits=ShelfLife(wall_s=600, idle_s=120))
    live, _ = await owner.open(URL)
    live.begin_handoff()
    clock[0] += 600
    assert await live.end_handoff() == 600
    assert live.wall_deadline - live.opened_at == 1200, 'precondition: the wall really is 1,200 s now'

    sibling_docker = FakeDocker([listed(live, commands[0])])
    sibling, _, _ = make_manager(tmp_path, docker=sibling_docker, wall_clock=lambda: NOW + elapsed,
                                 alive=lambda pid: True)
    assert await sibling.sweep() == []
    assert sibling_docker.removed == []
    await owner.close(live.id)


async def test_a_dead_owners_extendable_container_is_reaped_at_once_and_a_reused_pid_only_delays_it(tmp_path, image):
    owner, commands, _ = make_manager(tmp_path, wall_clock=lambda: NOW, limits=ShelfLife(wall_s=600, idle_s=120))
    live, _ = await owner.open(URL)
    seen = listed(live, commands[0])
    lifetime = int(seen['expires']) - int(seen['created'])
    dead = FakeDocker([seen])
    sibling, _, _ = make_manager(tmp_path, docker=dead, wall_clock=lambda: NOW + 1, alive=lambda pid: False)
    assert await sibling.sweep() == [live.name]
    # The pid was reused by an unrelated process: the label still bounds the wait.
    for after, expected in ((lifetime, []), (lifetime + 1, [live.name])):
        reused, _, _ = make_manager(tmp_path, docker=FakeDocker([seen]), wall_clock=lambda a=after: NOW + a,
                                    alive=lambda pid: True)
        assert await reused.sweep() == expected, after
    assert lifetime <= 1500 + 60, 'never beyond the absolute session ceiling plus the orphan margin'
    await owner.close(live.id)



# ------------------------------------------------------------------------------------------------- slots

def occupied(directory) -> int:
    """How many slot files somebody holds right now (probed exactly like a third process would)."""
    held = 0
    for name in ('session.lock', 'session.2.lock'):
        lease = locks.try_lock(directory / name)
        if lease is None:
            held += 1
        else:
            lease.release()
    return held


async def refused(manager) -> str:
    with pytest.raises(SessionBusy) as caught:
        await manager.open(URL)
    assert caught.value.session_id is None, 'another process\'s session id must never leak'
    return caught.value.why


async def until(predicate, timeout=3.0):
    async with asyncio.timeout(timeout):
        while not predicate():
            await asyncio.sleep(0.01)


@pytest.mark.parametrize(('raw', 'expected'), [(None, 2), ('1', 1), ('2', 2), (' 1 ', 1)])
def test_the_slot_setting_defaults_to_two_with_floor_one_and_hard_ceiling_two(raw, expected, use_settings):
    use_settings(BELLJAR_SESSIONS='1', BELLJAR_SESSION_SLOTS=raw)
    assert config.session_limits().slots == expected
    assert session_limits.CEILINGS.slots == 2


async def test_two_processes_get_a_session_each_and_the_third_is_refused(tmp_path, image):
    first, _, _ = make_manager(tmp_path)
    second, _, _ = make_manager(tmp_path)
    third, commands, _ = make_manager(tmp_path)
    a, _ = await first.open(URL)
    b, _ = await second.open(URL)
    assert occupied(tmp_path) == 2
    assert await refused(third) == 'no_slot' and commands == []
    await first.close(a.id)
    c, _ = await third.open(URL)
    assert occupied(tmp_path) == 2
    await third.close(c.id)
    await second.close(b.id)
    assert occupied(tmp_path) == 0


async def test_the_first_slot_is_the_old_single_lock_so_an_old_server_counts(tmp_path, image):
    new, _, _ = make_manager(tmp_path)
    live, _ = await new.open(URL)
    assert new.slot_paths[0] == tmp_path / 'session.lock'
    old = spawn_lock_holder(tmp_path / 'session.lock')  # an old server's one flock: it cannot get it now
    assert old.wait(10) != 0
    await new.close(live.id)


async def test_an_old_server_holding_its_lock_leaves_exactly_one_slot(tmp_path, image):
    old = spawn_lock_holder(tmp_path / 'session.lock')
    try:
        assert old.stdout.readline().strip() == 'locked'
        first, _, _ = make_manager(tmp_path)
        second, commands, _ = make_manager(tmp_path)
        live, _ = await first.open(URL)
        assert first.docker.probes, 'a session next to an old server is a second session: memory is checked'
        assert await refused(second) == 'no_slot' and commands == []
        await first.close(live.id)
    finally:
        old.kill()
        old.wait()


async def test_a_process_set_to_one_slot_never_makes_it_two_even_when_the_first_file_is_free(tmp_path, image):
    a_manager, _, _ = make_manager(tmp_path)
    b_manager, _, _ = make_manager(tmp_path)
    one, commands, _ = make_manager(tmp_path, limits=small_limits(slots=1))
    a, _ = await a_manager.open(URL)
    b, _ = await b_manager.open(URL)
    await a_manager.close(a.id)  # session.lock is free again, but one session still runs (in session.2.lock)
    assert await refused(one) == 'no_slot' and commands == []
    await b_manager.close(b.id)
    mine, _ = await one.open(URL)
    other, _ = await a_manager.open(URL)  # a two-slot process may still run next to it: the ceiling holds
    assert occupied(tmp_path) == 2
    await a_manager.close(other.id)
    await one.close(mine.id)


async def test_concurrent_opens_with_mixed_settings_never_exceed_two(tmp_path, image):
    managers = [make_manager(tmp_path, limits=small_limits(slots=1 + i % 2))[0] for i in range(7)]
    results = await asyncio.gather(*(m.open(URL) for m in managers), return_exceptions=True)
    won = [(m, r) for m, r in zip(managers, results, strict=True) if not isinstance(r, BaseException)]
    assert 1 <= len(won) <= 2 and occupied(tmp_path) == len(won)
    assert all(isinstance(r, SessionBusy) for r in results if isinstance(r, BaseException))
    for manager, (live, _) in won:
        await manager.close(live.id)
    assert occupied(tmp_path) == 0


# ------------------------------------------------------------------------------- every end path releases

def reply_open_failed(proc, message):
    if message['op'] == 'session_start':
        proc.push({'op': 'ready', 'v': 6, 'capabilities': ['payment_handoff', 'navigate']})
        proc.push(result_frame('session_opened', outcome='failed', error_kind='http_error', http_status=403))


@pytest.mark.parametrize('case', ['navigation_failed', 'container_died', 'no_docker', 'idle', 'close',
                                  'crash', 'shutdown'])
async def test_every_way_a_session_ends_frees_its_slot(tmp_path, image, case):
    kwargs = {}
    if case == 'navigation_failed':
        kwargs['proc_factory'] = lambda: FakeProc(reply=reply_open_failed)
    if case == 'container_died':
        kwargs['proc_factory'] = lambda: FakeProc(reply=lambda p, m: p.kill())
    if case == 'idle':
        kwargs['limits'] = small_limits(idle_s=0.1)
    manager, _, procs = make_manager(tmp_path, **kwargs)
    if case == 'no_docker':
        async def no_docker(command):
            raise FileNotFoundError('docker')
        manager = SessionManager(spawn=no_docker, docker=FakeDocker(), lock_path=tmp_path / 'session.lock')
    if case in {'navigation_failed', 'container_died', 'no_docker'}:
        with pytest.raises((SessionOpenFailed, SessionUnavailable)):
            await manager.open(URL)
    else:
        live, _ = await manager.open(URL)
        if case == 'close':
            await manager.close(live.id)
        elif case == 'crash':
            procs[0].kill()
        elif case == 'shutdown':
            await manager.shutdown()
    await until(lambda: occupied(tmp_path) == 0)
    assert manager._slot is None


@pytest.mark.parametrize('where', ['gate', 'sweep', 'probe', 'spawn', 'start'])
async def test_cancelling_an_open_at_any_point_frees_the_slot_and_the_gate(tmp_path, image, where):
    sibling, _, _ = make_manager(tmp_path)
    held, _ = await sibling.open(URL)  # so the manager under test is a SECOND session and has to probe
    reached, never = asyncio.Event(), asyncio.Event()

    async def hang(*_):
        reached.set()
        await never.wait()

    docker = FakeDocker()
    if where == 'sweep':
        docker.session_containers = hang
    if where == 'probe':
        docker.available_memory_mb = hang
    manager, _, _ = make_manager(
        tmp_path, docker=docker,
        proc_factory=(lambda: FakeProc(respond=False)) if where == 'start' else FakeProc)
    if where == 'spawn':
        manager._spawn = hang
    gate = locks.try_lock(manager.admission_path) if where == 'gate' else None
    hold = locks.try_lock(tmp_path / 'hold.lock')
    task = asyncio.create_task(manager.open(URL, holds=[hold]))
    if where in {'sweep', 'probe', 'spawn'}:
        await asyncio.wait_for(reached.wait(), 2)
    else:
        await asyncio.sleep(0.15)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    if gate is not None:
        gate.release()
    assert hold.released, 'what the session was to hold is released too'
    assert occupied(tmp_path) == 1 and manager._slot is None and not manager._opening
    await sibling.close(held.id)
    again, _ = await make_manager(tmp_path)[0].open(URL)  # the gate is free
    assert again


async def test_the_slot_and_holds_are_kept_until_the_container_is_removed(tmp_path, image):
    release_remove, removing = asyncio.Event(), asyncio.Event()

    class SlowRemove(FakeDocker):
        async def remove(self, ident):
            removing.set()
            await release_remove.wait()
            return await super().remove(ident)

    manager, commands, _ = make_manager(tmp_path, docker=SlowRemove())
    hold = locks.try_lock(tmp_path / 'hold.lock')
    live, _ = await manager.open(URL, holds=[hold])
    closing = asyncio.create_task(manager.close(live.id))
    await asyncio.wait_for(removing.wait(), 2)
    assert manager.session is None and occupied(tmp_path) == 1 and not hold.released
    # One session per process: reopening now must not take the OTHER slot (which would lose track of this one).
    with pytest.raises(SessionBusy) as caught:
        await manager.open(URL)
    assert caught.value.why == 'own_closing' and len(commands) == 1
    release_remove.set()
    await closing
    assert occupied(tmp_path) == 0 and hold.released
    again, _ = await manager.open(URL)
    assert occupied(tmp_path) == 1
    await manager.close(again.id)
    assert occupied(tmp_path) == 0


async def test_cancelling_a_failing_open_during_teardown_does_not_free_the_slot_early(tmp_path, image):
    release_remove, removing = asyncio.Event(), asyncio.Event()

    class SlowRemove(FakeDocker):
        async def remove(self, ident):
            removing.set()
            await release_remove.wait()
            return await super().remove(ident)

    manager, _, _ = make_manager(tmp_path, docker=SlowRemove(),
                                 proc_factory=lambda: FakeProc(reply=reply_open_failed))
    task = asyncio.create_task(manager.open(URL))
    await asyncio.wait_for(removing.wait(), 2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert occupied(tmp_path) == 1, 'the container is still being removed'
    release_remove.set()
    await until(lambda: occupied(tmp_path) == 0)


async def test_every_refusal_releases_what_the_session_was_to_hold(tmp_path, image):
    first, _, _ = make_manager(tmp_path)
    live, _ = await first.open(URL)
    cases = {'own_session': first,
             'no_slot': make_manager(tmp_path, limits=small_limits(slots=1))[0],
             'memory': make_manager(tmp_path, docker=FakeDocker(memory_mb=100))[0]}
    for name, manager in cases.items():
        hold = locks.try_lock(tmp_path / f'{name}.lock')
        with pytest.raises((SessionBusy, SessionUnavailable)):
            await manager.open(URL, holds=[hold])
        assert hold.released, name
    hold = locks.try_lock(tmp_path / 'blocked.lock')
    with pytest.raises(online.Blocked):
        await first.open('http://example.com/', holds=[hold])
    assert hold.released
    await first.close(live.id)


CHILD = """
import asyncio, sys
sys.path.insert(0, {tests!r})
from test_session_transport import URL, make_manager
from belljar_web import online
online.pinned_image = lambda: {image!r}
async def main():
    from pathlib import Path
    manager, _, _ = make_manager(Path({directory!r}))
    await manager.open(URL)
    print('open', flush=True)
    await asyncio.sleep(60)
asyncio.run(main())
"""


async def test_two_real_processes_fill_the_slots_and_a_killed_one_frees_its_slot(tmp_path, image):
    script = CHILD.format(tests=str(ROOT / 'tests'), image=IMAGE_ID, directory=str(tmp_path))
    children = []
    try:
        for _ in range(2):
            child = subprocess.Popen([sys.executable, '-c', script], stdout=subprocess.PIPE, text=True, cwd=ROOT)  # noqa: ASYNC220
            children.append(child)
            assert child.stdout.readline().strip() == 'open'
        manager, commands, _ = make_manager(tmp_path)
        assert await refused(manager) == 'no_slot' and commands == []
        children[0].kill()  # SIGKILL: no cleanup code runs, the kernel drops the flock
        children[0].wait()
        live, _ = await manager.open(URL)
        assert occupied(tmp_path) == 2
        await manager.close(live.id)
    finally:
        for child in children:
            child.kill()
            child.wait()
    assert occupied(tmp_path) == 0


# ------------------------------------------------------------------- a lock file that cannot be used

def broken_lock(directory, name, how='directory'):
    path = directory / name
    if how == 'directory':
        path.mkdir()
    else:
        path.symlink_to(directory / 'elsewhere')


@pytest.mark.parametrize('name', ['session.lock', 'session.2.lock', 'session.admission.lock'])
@pytest.mark.parametrize('how', ['directory', 'symlink'])
async def test_a_lock_file_that_cannot_be_opened_is_a_fixed_refusal_and_leaks_no_lease(tmp_path, image, name, how):
    broken_lock(tmp_path, name, how)
    manager, commands, _ = make_manager(tmp_path)
    hold = locks.try_lock(tmp_path / 'hold.lock')
    for _ in range(2):
        with pytest.raises(SessionUnavailable) as caught:
            await manager.open(URL, holds=[hold])
        assert caught.value.reason == 'lock_unavailable' and str(tmp_path) not in str(caught.value)
        assert caught.value.__cause__ is None and caught.value.__suppress_context__
    assert commands == [] and manager._slot is None and not manager._opening and hold.released
    for other in {'session.lock', 'session.2.lock', 'session.admission.lock'} - {name}:
        lease = locks.try_lock(tmp_path / other)
        assert lease is not None, f'{other} was left held by the failed open'
        lease.release()


async def test_an_unopenable_old_server_lock_is_the_same_refusal(tmp_path, image):
    (tmp_path / 'state').mkdir()
    broken_lock(tmp_path / 'state', 'session.lock')
    manager, commands, _ = make_manager(tmp_path, legacy_lock_path=tmp_path / 'state/session.lock')
    with pytest.raises(SessionUnavailable) as caught:
        await manager.open(URL)
    assert caught.value.reason == 'lock_unavailable' and commands == []
    assert occupied(tmp_path) == 0 and manager._slot is None


# --------------------------------------------------------------- one directory for the whole OS user

def per_user_manager(**kwargs):
    """A server with DEFAULT lock paths (the conftest points both defaults at throwaway directories)."""
    commands, procs = [], []

    async def spawn(command):
        commands.append(command)
        procs.append(FakeProc())
        return procs[-1]

    kwargs.setdefault('docker', FakeDocker())
    return SessionManager(spawn=spawn, hooks=SessionHooks(), **kwargs), commands


def test_the_default_locks_are_per_os_user_and_building_a_manager_touches_nothing():
    manager = SessionManager()
    directory = locks.user_lock_dir()
    assert [p.parent for p in manager.slot_paths] == [directory, directory]
    assert manager.admission_path.parent == manager.human_lock_path.parent == directory
    assert manager.secret_requests_path.parent == directory
    assert manager.legacy_lock_path == session.LEGACY_LOCK_PATH
    assert not directory.exists()


def test_the_per_user_directory_comes_from_the_account_not_from_home(monkeypatch):
    """A second install (or a host config) with another HOME must not get its own limits."""
    monkeypatch.undo()  # the real function; it only computes a path
    expected = locks.app_dir(Path(pwd.getpwuid(os.getuid()).pw_dir)) / 'locks'
    monkeypatch.setenv('HOME', '/nonexistent')
    assert locks.user_lock_dir() == expected


def test_a_folder_left_by_a_phylax_build_is_used_while_it_exists(tmp_path):
    """One release of migration: an old and a new server share their locks, connected accounts stay readable."""
    support = tmp_path / 'Library' / 'Application Support'
    assert locks.app_dir(tmp_path) == support / 'Belljar'
    (support / 'Belljar').mkdir(parents=True)
    assert locks.app_dir(tmp_path) == support / 'Belljar'
    (support / 'Phylax').mkdir()
    assert locks.app_dir(tmp_path) == support / 'Phylax', 'even next to a new folder: the locks must never split'
    (support / 'Phylax').rmdir()
    (support / 'Phylax').write_text('')
    assert locks.app_dir(tmp_path) == support / 'Phylax', 'a stray file fails the privacy check, it is not skipped'


def test_a_phylax_and_a_belljar_folder_side_by_side_are_refused_until_merged(tmp_path):
    """A Phylax folder an old build (re)creates after a new server started would split the locks and the vault."""
    support = tmp_path / 'Library' / 'Application Support'
    locks.private_dir(support / 'Belljar' / 'locks')
    (support / 'Phylax').mkdir(mode=0o700)
    for path in (support / 'Belljar' / 'locks', support / 'Phylax' / 'locks', support / 'Belljar' / 'connections'):
        with pytest.raises(locks.NotPrivate):
            locks.private_dir(path)
    assert not (support / 'Phylax' / 'locks').exists()
    (support / 'Phylax').rmdir()
    locks.private_dir(support / 'Belljar' / 'locks')
    locks.private_dir(tmp_path / 'elsewhere' / 'Phylax')  # only the folders under Application Support count


async def test_two_checkouts_share_the_slots(tmp_path, image, monkeypatch):
    first, _ = per_user_manager(legacy_lock_path=tmp_path / 'a/session.lock')
    second, _ = per_user_manager(legacy_lock_path=tmp_path / 'b/session.lock')
    third, commands = per_user_manager(legacy_lock_path=tmp_path / 'c/session.lock')
    a, _ = await first.open(URL)
    b, _ = await second.open(URL)
    assert await refused(third) == 'no_slot' and commands == []
    assert stat.S_IMODE(locks.user_lock_dir().stat().st_mode) == 0o700
    await first.close(a.id)
    await second.close(b.id)


async def test_an_old_server_in_this_checkout_still_counts_and_cannot_start_next_to_a_new_session(tmp_path, image):
    legacy = tmp_path / 'checkout.lock'
    old = spawn_lock_holder(legacy)
    try:
        assert old.stdout.readline().strip() == 'locked'
        first, _ = per_user_manager(legacy_lock_path=legacy)
        second, commands = per_user_manager(legacy_lock_path=legacy)
        live, _ = await first.open(URL)
        assert first.docker.probes, 'next to an old server it is a second session: memory is checked'
        assert await refused(second) == 'no_slot' and commands == []
        await first.close(live.id)
    finally:
        old.kill()
        old.wait()
    # The other direction: while any new session of this checkout runs, the old server's one flock is not free.
    first, _ = per_user_manager(legacy_lock_path=legacy)
    second, _ = per_user_manager(legacy_lock_path=legacy)
    a, _ = await first.open(URL)
    b, _ = await second.open(URL)
    old = spawn_lock_holder(legacy)
    assert old.wait(10) != 0
    await first.close(a.id)
    old = spawn_lock_holder(legacy)
    assert old.wait(10) != 0, 'the second new session still keeps the old server out'
    await second.close(b.id)
    old = spawn_lock_holder(legacy)
    try:
        assert old.stdout.readline().strip() == 'locked'
    finally:
        old.kill()
        old.wait()


@pytest.mark.parametrize('problem', ['group_readable', 'symlink', 'a_file'])
async def test_a_per_user_directory_that_is_not_private_is_refused(tmp_path, image, problem):
    directory = locks.user_lock_dir()
    directory.parent.mkdir(parents=True)
    if problem == 'group_readable':
        directory.mkdir()
        directory.chmod(0o750)
    elif problem == 'symlink':
        (tmp_path / 'target').mkdir(mode=0o700)
        directory.symlink_to(tmp_path / 'target')
    else:
        directory.write_text('x')
    manager, commands = per_user_manager()
    with pytest.raises(SessionUnavailable) as caught:
        await manager.open(URL)
    assert caught.value.reason == 'lock_unavailable' and commands == []


async def test_a_per_user_directory_owned_by_someone_else_is_refused(image, monkeypatch):
    manager, commands = per_user_manager()
    real = os.getuid()
    monkeypatch.setattr(locks.os, 'getuid', lambda: real + 1)
    with pytest.raises(SessionUnavailable) as caught:
        await manager.open(URL)
    assert caught.value.reason == 'lock_unavailable' and commands == []


# ------------------------------------------------------------------------------------- memory admission

async def test_the_only_session_is_never_asked_about_memory(tmp_path, image):
    class NoProbe(FakeDocker):
        async def available_memory_mb(self, image):
            raise AssertionError('the first session has no new check')

    manager, _, _ = make_manager(tmp_path, docker=NoProbe())
    live, _ = await manager.open(URL)
    await manager.close(live.id)


@pytest.mark.parametrize(('memory_mb', 'available', 'reason'), [
    (2048, 2559, 'insufficient_memory'), (2048, 2560, None), (512, 2559, 'insufficient_memory'),
    (3072, 3583, 'insufficient_memory'), (3072, 3584, None), (2048, 0, 'insufficient_memory'),
    (2048, None, 'memory_unmeasurable'), (2048, RuntimeError('docker'), 'memory_unmeasurable')])
async def test_a_second_session_needs_proven_headroom(tmp_path, image, memory_mb, available, reason):
    first, _, _ = make_manager(tmp_path)
    live, _ = await first.open(URL)

    class Memory(FakeDocker):
        async def available_memory_mb(self, image):
            if isinstance(available, Exception):
                raise available
            return available

    manager, commands, _ = make_manager(tmp_path, docker=Memory(), limits=small_limits(memory_mb=memory_mb))
    if reason is None:
        second, _ = await manager.open(URL)
        await manager.close(second.id)
    else:
        with pytest.raises(SessionUnavailable) as caught:
            await manager.open(URL)
        assert caught.value.reason == reason and commands == [], 'nothing was started'
        assert occupied(tmp_path) == 1
    await first.close(live.id)


async def test_dead_orphans_are_removed_before_memory_is_measured(tmp_path, image):
    first, _, _ = make_manager(tmp_path)
    live, _ = await first.open(URL)
    order = []

    class Ordered(FakeDocker):
        async def session_containers(self):
            order.append('sweep')
            return []

        async def available_memory_mb(self, image):
            order.append('probe')
            return 16_000

    manager, _, _ = make_manager(tmp_path, docker=Ordered())
    second, _ = await manager.open(URL)
    assert order == ['sweep', 'probe']
    await manager.close(second.id)
    await first.close(live.id)


async def test_two_processes_racing_to_open_measure_only_after_the_first_has_opened(tmp_path, image):
    events, procs = [], []

    def slow(proc, message):
        if message['op'] == 'session_start':
            procs.append(proc)  # answers only when the test says so

    class Probe(FakeDocker):
        async def available_memory_mb(self, image):
            events.append('probe')
            return 16_000

    first, _, _ = make_manager(tmp_path, proc_factory=lambda: FakeProc(reply=slow))
    second, second_commands, _ = make_manager(tmp_path, docker=Probe())
    opening = asyncio.create_task(first.open(URL))
    await until(lambda: procs)
    racing = asyncio.create_task(second.open(URL))
    await asyncio.sleep(0.3)
    assert events == [] and second_commands == [], 'the second opener waits its turn'
    events.append('first_opened')
    procs[0].push({'op': 'ready', 'v': 6, 'capabilities': ['payment_handoff', 'navigate']})
    procs[0].push(result_frame('session_opened'))
    a, _ = await opening
    b, _ = await racing
    assert events == ['first_opened', 'probe']
    await first.close(a.id)
    await second.close(b.id)


async def test_waiting_for_a_sibling_that_is_starting_is_bounded(tmp_path, image):
    manager, commands, _ = make_manager(tmp_path, admission_wait_s=0.2)
    gate = locks.try_lock(manager.admission_path)
    try:
        assert await refused(manager) == 'sibling_starting' and commands == []
        assert occupied(tmp_path) == 0
    finally:
        gate.release()
    budget = (session_limits.ADMISSION_WAIT_S + session_limits.MEMORY_PROBE_TIMEOUT_S + session_limits.OPEN_CAP_S)
    assert budget < session_limits.TOOL_TIMEOUT_S


async def test_the_memory_probe_is_a_throwaway_container_with_the_full_isolation_flags(monkeypatch):
    cli, calls = DockerCLI(), []

    async def run(*args, timeout=15):
        calls.append(list(args))
        return 'MemTotal:        8024712 kB\nMemFree:  100 kB\nMemAvailable:    6498732 kB\n'

    monkeypatch.setattr(cli, '_run', run)
    assert await cli.available_memory_mb(IMAGE_ID) == 6498732 // 1024
    (command,) = calls
    name = command[command.index('--name') + 1]
    assert name.startswith(MEMORY_PROBE_PREFIX) and not name.startswith('belljar-web-session-')
    baseline = online.docker_command(name, IMAGE_ID, memory_mb=128)[1:]
    assert command == [*baseline[:-1], '--entrypoint=cat', IMAGE_ID, '/proc/meminfo']
    assert not any(a in {'-v', '--volume', '--mount', '--privileged', '--pid=host'} or a.startswith('--cap-add')
                   for a in command)


@pytest.mark.parametrize('output', [None, '', 'MemTotal: 8 kB\n', 'MemAvailable: lots kB\n',
                                    'x MemAvailable: 5 kB\n'])
async def test_an_unreadable_probe_is_unmeasured_and_leaves_no_container(monkeypatch, output):
    cli, calls = DockerCLI(), []

    async def run(*args, timeout=15):
        calls.append(list(args))
        return output if args[0] == 'run' else ''

    monkeypatch.setattr(cli, '_run', run)
    assert await cli.available_memory_mb(IMAGE_ID) is None
    name = calls[0][calls[0].index('--name') + 1]
    assert (['rm', '-f', name] in calls) is (output is None), 'a CLI that did not finish may leave it running'


async def test_a_cancelled_probe_removes_its_container(monkeypatch):
    cli, calls = DockerCLI(), []

    async def run(*args, timeout=15):
        calls.append(list(args))
        if args[0] == 'run':
            await asyncio.sleep(30)
        return ''

    monkeypatch.setattr(cli, '_run', run)
    task = asyncio.create_task(cli.available_memory_mb(IMAGE_ID))
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert [c[0] for c in calls] == ['run', 'rm']


# ------------------------------------------------------------------------------------- container flags

async def test_session_containers_are_killed_first_and_no_container_gets_swap(tmp_path, image):
    manager, commands, _ = make_manager(tmp_path)
    live, _ = await manager.open(URL)
    command = commands[0]
    assert command.count('--oom-score-adj=500') == 1 and command[-1] == IMAGE_ID
    assert '--memory=2048m' in command and '--memory-swap=2048m' in command
    await manager.close(live.id)
    fetch = online.docker_command('n', 'img')
    assert not any(a.startswith('--oom') for a in fetch), 'sessions only'
    assert '--memory=1024m' in fetch and '--memory-swap=1024m' in fetch


@pytest.mark.usefixtures('docker_required')
async def test_the_real_memory_probe_returns_an_integer_and_leaves_no_container():
    """The real throwaway container (no network, no mounts): nothing outside Docker is contacted."""
    image_id = online.pinned_image()
    assert image_id, 'BELLJAR_TEST_DOCKER=1 needs the pinned online image (sh scripts/setup-online.sh)'

    def probes():
        listed_names = subprocess.run(['docker', 'ps', '-a', '--filter', f'name={MEMORY_PROBE_PREFIX}', '--format', '{{.Names}}'],
                                      capture_output=True, text=True, check=True).stdout
        return set(listed_names.split())

    before = probes()
    available = await DockerCLI().available_memory_mb(image_id)
    assert type(available) is int and available > 0, available
    assert probes() - before == set()


async def test_compact_waits_for_capacity_and_releases_gate(tmp_path, image, use_settings):
    use_settings(BELLJAR_SESSIONS='1', BELLJAR_COMPACT='1')
    first, _, _ = make_manager(tmp_path, limits=small_limits(slots=1))
    second, commands, _ = make_manager(tmp_path, limits=small_limits(slots=1), admission_wait_s=2)
    a, _ = await first.open(URL)
    try:
        pending = asyncio.create_task(second.open(URL))
        await asyncio.sleep(0.15)
        assert not pending.done() and not commands
        gate = locks.try_lock(second.admission_path)
        assert gate
        gate.release()
    finally:
        await first.close(a.id)
    b, _ = await pending
    await second.close(b.id)
    assert occupied(tmp_path) == 0


async def test_compact_capacity_timeout_and_cancellation(tmp_path, image, use_settings):
    use_settings(BELLJAR_SESSIONS='1', BELLJAR_COMPACT='1')
    first, _, _ = make_manager(tmp_path)
    other, commands, _ = make_manager(tmp_path, limits=small_limits(slots=1), admission_wait_s=0.15)
    a, _ = await first.open(URL)
    try:
        assert await refused(other) == 'no_slot' and not commands
        pending = asyncio.create_task(other.open(URL))
        await asyncio.sleep(0.02)
        pending.cancel()
        with pytest.raises(asyncio.CancelledError):
            await pending
        assert not other._opening and occupied(tmp_path) == 1
    finally:
        await first.close(a.id)
