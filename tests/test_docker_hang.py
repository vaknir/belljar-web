"""A Docker daemon that accepts a command and never answers (Docker Desktop does this when its VM is stuck). The server
must still start, and no `docker` process it began may stay behind. `docker` here is a `sleep`; no Docker."""

import asyncio
import contextlib
import os
import time
from types import SimpleNamespace

import pytest

from belljar_web import online, session, session_tools

IMAGE = 'sha256:' + '0' * 64


def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


async def gone(pid):
    for _ in range(100):
        if not alive(pid):
            return True
        await asyncio.sleep(0.02)
    return False


@pytest.fixture
def stuck_docker(monkeypatch):
    """Every `docker` command becomes a real process that sleeps. Returns an async function that waits for the next one
    to start and gives its pid."""
    pids = asyncio.Queue()
    everyone = []
    original = asyncio.create_subprocess_exec

    async def create(program, *args, **kwargs):
        assert program == 'docker'
        proc = await original('/bin/sleep', '60', **kwargs)
        everyone.append(proc.pid)
        pids.put_nowait(proc.pid)
        return proc

    monkeypatch.setattr(asyncio, 'create_subprocess_exec', create)
    yield lambda: asyncio.wait_for(pids.get(), 10)
    for pid in everyone:
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, 9)


async def test_a_cancelled_docker_command_is_killed(stuck_docker):
    task = asyncio.create_task(session.DockerCLI()._run('ps'))
    pid = await stuck_docker()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert await gone(pid)


async def test_a_docker_command_that_times_out_is_killed(stuck_docker):
    task = asyncio.create_task(session.DockerCLI()._run('ps', timeout=2))
    pid = await stuck_docker()
    assert await task is None
    assert await gone(pid)


async def test_the_server_starts_while_docker_hangs_and_leaves_no_process(stuck_docker, monkeypatch):
    closed = []

    async def aclose():
        closed.append(True)

    service = SimpleNamespace(manager=SimpleNamespace(sweep=lambda: session.DockerCLI().session_containers()),
                              connections=None, aclose=aclose)
    monkeypatch.setattr(session_tools, 'get_service', lambda: service)
    began = time.monotonic()
    async with session_tools.session_lifespan(None):
        assert time.monotonic() - began < 5, 'the first sweep held up the start'
        pid = await stuck_docker()
        assert alive(pid)
    assert await gone(pid) and closed == [True]


async def test_a_stuck_docker_does_not_hold_up_the_exit_sweep(stuck_docker, monkeypatch):
    monkeypatch.setattr(online, 'pinned_image', lambda: IMAGE)
    leaving = asyncio.create_task(session.SessionManager().shutdown())
    pid = await stuck_docker()
    await asyncio.wait_for(leaving, session.EXIT_SWEEP_S + 3)
    assert await gone(pid)


async def test_the_exit_sweep_still_removes_what_a_dead_server_left(monkeypatch):
    removed = []

    class Docker:
        async def session_containers(self):
            return [{'id': 'x', 'name': session.CONTAINER_PREFIX + 'old', 'image': IMAGE, 'pid': '999999',
                     'created': '1', 'expires': '2', 'token': 't'}]

        async def remove(self, ident):
            removed.append(ident)
            return True

    monkeypatch.setattr(online, 'pinned_image', lambda: IMAGE)
    await session.SessionManager(docker=Docker()).shutdown()
    assert removed == ['x']
