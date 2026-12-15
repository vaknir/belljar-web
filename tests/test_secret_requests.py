"""Two agents sharing one BELLJAR_SECRET_DIR: a file the user created for one must not be typed by the other.

The host chooses the file's name, so a file cannot say whom it is for. What Belljar knows is WHEN each server was waiting
for a secret: a file written while another server was waiting too could be either's, so nobody may use it.

Two `SessionService`s over one lock directory stand in for two server processes.
"""

# ruff: noqa: F811 - fixtures are imported from the module that defines them

import asyncio
import json
import os
import time

import pytest
from test_session_tools import (
    HOME2,
    LOGIN,
    URL,
    Fake,
    harness,  # noqa: F401 - fixture
    secret,
    secrets_dir,  # noqa: F401 - fixture
)

from belljar_web import secret_requests, session_tools
from belljar_web.secret_requests import SecretRequests

VALUE = 'S3cr3t-Value'


async def at_login(harness, script=()):
    service, container = harness(opened=LOGIN, script=list(script))
    opened = await service.open(URL + 'login')
    return service, container, opened


async def type_secret(service, opened, path, ref='e2'):
    return await service.act(opened['session_id'], [
        {'type': 'type_secret', 'ref': ref, 'secret_file': path, 'decision_id': opened['decision']['decision_id']}])


def failure(result):
    entry = result['results'][0]
    assert (result['status'], entry['error_kind']) == ('action_failed', 'invalid_secret_file'), result
    return entry['secret_error']


async def ended(service):
    async with asyncio.timeout(3):
        while service.manager.session is not None:
            await asyncio.sleep(0.01)


def another_container(service):
    """A closed fake cannot host a second session."""
    async def spawn(_command):
        return Fake(LOGIN, ())

    service.manager._spawn = spawn


def written(path, seconds_ago):
    stamp = time.time() - seconds_ago
    os.utime(path, (stamp, stamp))
    return path


# --------------------------------------------------------------------------------------- the reported attack

async def test_a_file_made_for_one_agent_cannot_be_typed_by_another_that_was_also_waiting(harness, secrets_dir):
    a, a_container, a_opened = await at_login(harness)
    b, b_container, b_opened = await at_login(harness)
    for_a = secret(secrets_dir, 'host-chosen-name', VALUE)  # the user answered A's request
    stolen = await type_secret(b, b_opened, for_a)
    assert failure(stolen) == 'contested', stolen
    assert os.path.exists(for_a) and b_container.acts() == [], 'not read, not consumed, nothing sent'
    assert 'one agent at a time' in stolen['results'][0]['message'].lower() and VALUE not in json.dumps(stolen)
    # It cannot be told whom the file is for, so its intended owner may not use it either: fail closed.
    assert failure(await type_secret(a, a_opened, for_a)) == 'contested' and a_container.acts() == []
    await a.aclose()
    await b.aclose()


async def test_after_the_other_agent_gives_up_a_new_file_works(harness, secrets_dir):
    a, a_container, a_opened = await at_login(harness)
    b, _, b_opened = await at_login(harness)
    ambiguous = written(secret(secrets_dir, 'old', VALUE), 0)
    await b.close(b_opened['session_id'])  # an explicit browse_close ends B's request
    assert failure(await type_secret(a, a_opened, ambiguous)) == 'contested', 'what was written meanwhile stays ambiguous'
    fresh = written(secret(secrets_dir, 'new', VALUE), -3)  # written after B's request had ended
    done = await type_secret(a, a_opened, fresh)
    assert done['status'] == 'ok' and not os.path.exists(fresh) and len(a_container.acts()) == 1, done
    await a.aclose()
    await b.aclose()


@pytest.mark.parametrize('how', ['idle_or_crash', 'server_exit'])
async def test_a_session_that_just_dies_keeps_its_request_open_because_the_user_may_still_answer_it(harness, secrets_dir, how):
    """The host's secret card can outlive the session (two idle minutes while the user types is realistic)."""
    a, a_container, _ = await at_login(harness)
    b, b_container, b_opened = await at_login(harness)
    if how == 'idle_or_crash':
        a_container.kill()
        await ended(a)
    else:
        await a.aclose()
    late = written(secret(secrets_dir, 'late', VALUE), -3)  # created after A was gone
    assert failure(await type_secret(b, b_opened, late)) == 'contested' and b_container.acts() == []
    await a.aclose()
    await b.aclose()


async def test_closing_a_session_that_had_already_expired_does_not_end_its_request(harness, secrets_dir):
    a, a_container, a_opened = await at_login(harness)
    b, _, b_opened = await at_login(harness)
    a_container.kill()
    await ended(a)
    assert (await a.close(a_opened['session_id']))['already_expired'] is True
    assert failure(await type_secret(b, b_opened, written(secret(secrets_dir, 'x', VALUE), -3))) == 'contested'
    await a.aclose()
    await b.aclose()


async def test_a_completed_login_ends_the_request(harness, secrets_dir):
    a, _, a_opened = await at_login(harness, script=[{}, {'snapshot': HOME2}])
    b, _, b_opened = await at_login(harness)
    await b.close(b_opened['session_id'])
    mine = written(secret(secrets_dir, 'a', VALUE), -3)
    assert (await type_secret(a, a_opened, mine))['status'] == 'ok'
    await a.act(a_opened['session_id'], [{'type': 'click', 'ref': 'e3'}])
    assert a._states[a_opened['session_id']].login == 'complete'

    another_container(b)
    again = await b.open(URL + 'login')
    theirs = written(secret(secrets_dir, 'b', VALUE), -3)
    assert (await type_secret(b, again, theirs))['status'] == 'ok'
    await a.aclose()
    await b.aclose()


async def test_agents_with_separate_secret_directories_never_contend(harness, tmp_path, use_settings):
    directories = []
    for name in ('one', 'two'):
        directory = tmp_path / name
        directory.mkdir(mode=0o700)
        directories.append(directory)
    use_settings(BELLJAR_SESSIONS='1', BELLJAR_SECRET_DIR=str(directories[0]))
    a, _, a_opened = await at_login(harness)
    use_settings(BELLJAR_SECRET_DIR=str(directories[1]))
    b, _, b_opened = await at_login(harness)
    assert (await type_secret(b, b_opened, secret(directories[1], 'x', VALUE)))['status'] == 'ok'
    use_settings(BELLJAR_SECRET_DIR=str(directories[0]))
    assert (await type_secret(a, a_opened, secret(directories[0], 'x', VALUE)))['status'] == 'ok'
    await a.aclose()
    await b.aclose()


async def test_one_agent_alone_is_never_contested_across_its_own_sessions(harness, secrets_dir):
    service, _, opened = await at_login(harness)
    await service.close(opened['session_id'])
    another_container(service)
    again = await service.open(URL + 'login')
    assert (await type_secret(service, again, secret(secrets_dir, 'x', VALUE)))['status'] == 'ok'
    await service.aclose()


# ------------------------------------------------------------------------------------ no oracle, no free guessing

async def test_a_missing_name_and_an_unusable_file_look_the_same(harness, secrets_dir, monkeypatch):
    monkeypatch.setattr(session_tools, 'SECRET_FAILURES_PER_SESSION', 99)
    monkeypatch.setattr(session_tools, 'SECRET_FAILURES_PER_PROCESS', 99)
    service, container, opened = await at_login(harness)
    stale = written(secret(secrets_dir, 'stale', VALUE), 3600)
    loose = secret(secrets_dir, 'loose', VALUE, mode=0o644)
    empty = secrets_dir / 'empty'
    empty.touch(mode=0o600)
    big = secret(secrets_dir, 'big', 'x' * 2000)
    (secrets_dir / 'link').symlink_to(stale)
    seen = []
    for path in (str(secrets_dir / 'missing'), stale, loose, str(empty), big, str(secrets_dir / 'link')):
        result = await type_secret(service, opened, path)
        assert failure(result) == 'unusable', (path, result)
        seen.append(result['results'])
    assert all(entry == seen[0] for entry in seen), 'nothing tells an existing name from a missing one'
    assert container.acts() == []
    await service.aclose()


async def test_failed_reads_are_bounded_per_session(harness, secrets_dir):
    assert session_tools.SECRET_FAILURES_PER_SESSION <= 3 <= session_tools.SECRET_FAILURES_PER_PROCESS <= 9
    service, container, opened = await at_login(harness)
    for number in range(3):
        assert failure(await type_secret(service, opened, str(secrets_dir / f'guess{number}'))) == 'unusable'
    good = secret(secrets_dir, 'good', VALUE)
    assert failure(await type_secret(service, opened, good)) == 'attempts_exhausted'
    assert os.path.exists(good) and container.acts() == []
    await service.aclose()


async def test_failed_reads_are_bounded_across_reopened_sessions(harness, secrets_dir):
    service, _, opened = await at_login(harness)
    seen = []
    for _ in range(3):
        for number in range(3):
            seen.append(failure(await type_secret(service, opened, str(secrets_dir / f'g{number}'))))
        await service.close(opened['session_id'])
        another_container(service)
        opened = await service.open(URL + 'login')
    limit = session_tools.SECRET_FAILURES_PER_PROCESS
    assert seen == ['unusable'] * limit + ['attempts_exhausted'] * (9 - limit), seen
    await service.aclose()


async def test_a_contested_file_does_not_use_up_the_attempts(harness, secrets_dir):
    a, _, a_opened = await at_login(harness)
    b = (await at_login(harness))[0]
    shared = secret(secrets_dir, 'x', VALUE)
    for _ in range(5):
        assert failure(await type_secret(a, a_opened, shared)) == 'contested'
    await b.aclose()
    await a.aclose()


# --------------------------------------------------------------------------------------- the record fails closed

class Clock:
    def __init__(self):
        self.now = 10_000.0

    def __call__(self):
        return self.now


def test_the_record_is_per_directory_time_bounded_and_holds_no_session_id(tmp_path):
    clock = Clock()
    path = tmp_path / 'secret-requests.json'
    directory = tmp_path / 'private-dir-name'
    directory.mkdir()
    mine, theirs = (SecretRequests(path, clock=clock) for _ in range(2))
    theirs.register('s_their_session_id', str(directory))
    assert mine.contested(str(directory), clock.now)
    assert mine.contested(str(directory), clock.now - 4), 'a file this server would accept as fresh'
    assert not mine.contested(str(directory), clock.now - 60), 'written before they asked'
    assert not mine.contested(str(directory), clock.now + secret_requests.WINDOW_S + 30)
    assert not mine.contested(str(tmp_path), clock.now), 'another directory'
    assert not theirs.contested(str(directory), clock.now), 'never against itself'
    assert 's_their_session_id' not in path.read_text()
    assert all(set(record) == {'o', 'k', 'd', 'a', 'z'} for record in json.loads(path.read_text()))
    assert path.stat().st_mode & 0o077 == 0
    clock.now += secret_requests.WINDOW_S * 3
    mine.register('s_other', str(directory))
    assert len(json.loads(path.read_text())) == 1, 'old windows are dropped'


def test_another_spelling_of_the_same_directory_is_the_same_directory(tmp_path):
    directory = tmp_path / 'Secrets'
    directory.mkdir()
    (tmp_path / 'alias').symlink_to(directory)
    mine, theirs = (SecretRequests(tmp_path / 'r.json') for _ in range(2))
    theirs.register('s', str(directory))
    assert mine.contested(str(tmp_path / 'alias'), time.time())
    assert mine.contested(str(directory) + '/', time.time())


@pytest.mark.parametrize('damage', ['not json', '{"a":1}', '[{"o":"x"}]', '[1]'])
def test_a_damaged_record_counts_as_contested_and_heals(tmp_path, damage):
    clock = Clock()
    path = tmp_path / 'r.json'
    path.write_text(damage)
    path.chmod(0o600)
    mine = SecretRequests(path, clock=clock)
    assert mine.contested(str(tmp_path), clock.now)
    mine.register('s', str(tmp_path))
    assert mine.contested(str(tmp_path), clock.now), 'what was lost may have been somebody waiting'
    clock.now += secret_requests.WINDOW_S * 2 + 30
    assert not mine.contested(str(tmp_path), clock.now)


@pytest.mark.parametrize('broken', ['record', 'lock'])
async def test_when_the_record_cannot_be_written_no_secret_file_is_accepted_or_asked_for(harness, secrets_dir, tmp_path, broken):
    (tmp_path / ('secret-requests.json' if broken == 'record' else 'secret-requests.lock')).mkdir()
    service, container, opened = await at_login(harness)
    message = opened['decision']['message']
    assert 'request_secret' not in message and 'not available' in message, message
    good = secret(secrets_dir, 'good', VALUE)
    result = await type_secret(service, opened, good)
    assert failure(result) == 'unavailable' and os.path.exists(good) and container.acts() == []
    assert str(tmp_path) not in json.dumps(result)
    await service.aclose()


async def test_a_record_that_breaks_after_the_decision_refuses_the_read(harness, secrets_dir, tmp_path):
    service, container, opened = await at_login(harness)
    (tmp_path / 'secret-requests.json').unlink()
    (tmp_path / 'secret-requests.json').mkdir()
    good = secret(secrets_dir, 'good', VALUE)
    assert failure(await type_secret(service, opened, good)) == 'contested'
    assert os.path.exists(good) and container.acts() == []
    await service.aclose()
