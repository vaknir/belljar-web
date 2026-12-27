"""No test may read, lock or write the real per-user lock directory or this checkout's real `state/session.lock`:
a running server uses them, and a test holding one would take a slot (or the one human step) away from it.

Two layers. Every test gets throwaway defaults, and an audit hook fails the test that opens or creates one of the
real paths anyway (a code path that stopped going through the two seams). The hook covers this process only; the
subprocess tests pass explicit paths.
"""

import os
import pwd
import sys
from pathlib import Path

import pytest


def _belljar_setting(name: str) -> bool:
    """A `BELLJAR_*` setting in any spelling, or a `PHYLAX_*` one from before the rename (refused at start); the
    `BELLJAR_TEST_*` and `PHYLAX_TEST_*` gates are not settings."""
    return any(name.upper().startswith(p) and not name.startswith(p + 'TEST_') for p in ('BELLJAR_', 'PHYLAX_'))


# At import time, not only per test: some test modules build the server when pytest imports them, before any fixture
# runs, and a developer's shell with an old name (or a feature switched on) must not break or change the suite.
for _name in [n for n in os.environ if _belljar_setting(n)]:
    del os.environ[_name]

from belljar_web import config, locks, session, session_tools

ROOT = Path(__file__).resolve().parents[1]
_REAL_USER_LOCKS = tuple(os.path.join(pwd.getpwuid(os.getuid()).pw_dir, 'Library', 'Application Support', app, 'locks')
                         for app in ('Belljar', 'Phylax'))
_REAL_STATE_LOCKS = tuple(str(ROOT / 'state' / name) for name in
                          ('session.lock', 'session.2.lock', 'session.admission.lock', 'human-step.lock',
                           'secret-requests.json', 'secret-requests.lock'))
_touched: list = []


@pytest.fixture(scope='session')
def docker_required():
    """Shared gate for tests and module fixtures that need the sandbox images."""
    if os.environ.get('BELLJAR_TEST_DOCKER') != '1':
        pytest.skip('Explicit Docker integration check (BELLJAR_TEST_DOCKER=1)')


def pytest_addoption(parser):
    parser.addoption('--docker-shard', metavar='N/TOTAL',
                     help='Run one partition of the Docker-only suite (one-based, e.g. 1/4).')
    parser.addoption('--part', metavar='N/TOTAL',
                     help='Run one partition of the collected test files (one-based, e.g. 1/3). CI runs all parts at once.')


def _partition(config, option):
    value = config.getoption(option)
    if value is None:
        return None
    try:
        index, total = map(int, value.split('/'))
        if not 1 <= index <= total:
            raise ValueError
    except ValueError:
        raise pytest.UsageError(f'{option} must be N/TOTAL with 1 <= N <= TOTAL') from None
    return index, total


def _keep_part(config, items, index, total):
    """Whole files, so module fixtures and caches are built once. Every file belongs to exactly one part."""
    files = {path: number for number, path in enumerate(sorted({item.path for item in items}))}
    selected = [item for item in items if files[item.path] % total == index - 1]
    config.hook.pytest_deselected(items=[item for item in items if files[item.path] % total != index - 1])
    items[:] = selected


def pytest_collection_modifyitems(config, items):
    part, shard = _partition(config, '--part'), _partition(config, '--docker-shard')
    if part is not None and shard is not None:
        raise pytest.UsageError('--part and --docker-shard cannot be combined')
    if part is not None:
        _keep_part(config, items, *part)
    if shard is None:
        return
    index, total = shard

    # Keep each expensive module-scoped snapshot fixture on one runner. Spread
    # independent browser launches across runners in deterministic collection order.
    groups = {}
    selected, deselected = [], []
    for item in items:
        if 'docker_required' in item.fixturenames:
            key = item.path if {'browser', 'chromium'}.intersection(item.fixturenames) else item.nodeid
            if groups.setdefault(key, len(groups) % total) == index - 1:
                selected.append(item)
                continue
        deselected.append(item)
    config.hook.pytest_deselected(items=deselected)
    items[:] = selected


def _real_lock_path(value) -> bool:
    if not isinstance(value, (str, bytes, os.PathLike)):
        return False
    path = os.path.abspath(os.fsdecode(value))
    return (any(path == real or path.startswith(real + os.sep) for real in _REAL_USER_LOCKS)
            or path in _REAL_STATE_LOCKS)


def _audit(event, args):
    if (event in {'open', 'os.mkdir', 'os.rename', 'os.remove', 'os.chmod', 'os.truncate'}
            and any(_real_lock_path(a) for a in args[:2])):
        _touched.append((event, str(args[0])))
        raise AssertionError(f'a test touched a real lock path: {event} {args[0]}')


sys.addaudithook(_audit)


# No test may put anything on the screen: `osascript` draws the native dialogs and `open` launches the browser. For a
# test that forgets to inject a fake, the hook refuses the start before the process exists (asyncio and subprocess both
# go through `subprocess.Popen`). It is a net, not a sandbox (tests/test_suite_guards.py proves what it does block).
# What it does NOT cover:
#   * other Python processes: a probe or child interpreter that a test starts runs without this hook;
#   * a start that does not raise the `subprocess.Popen` audit event: `os.system`, `os.posix_spawn`, `os.spawn*`,
#     `os.exec*`;
#   * a screen program reached through another one. Only the file name of the executable and of argv[0] is looked at,
#     so `sh -c`, `env`, any `shell=True` command (hence `os.popen`, which parts of `webbrowser` use) or a script that
#     calls osascript itself all pass;
#   * other ways onto the screen (another program, a GUI library).
# Compiling a dialog script (`osacompile`) shows nothing and stays allowed.
_SCREEN_PROGRAMS = frozenset({'osascript', 'open'})
_launched: list = []


def _screen_audit(event, args):
    if event != 'subprocess.Popen':
        return
    executable, argv = args[0], args[1]
    first = argv if isinstance(argv, (str, bytes)) else (argv[0] if argv else executable)
    for value in (executable, first):
        if isinstance(value, (str, bytes, os.PathLike)) and os.path.basename(os.fsdecode(value)) in _SCREEN_PROGRAMS:
            _launched.append(os.fsdecode(value))
            raise AssertionError('a test tried to open a real macOS dialog or browser')


sys.addaudithook(_screen_audit)


@pytest.fixture(autouse=True)
def no_real_screen():
    """What the hook refused during this test; anything left in the list fails the test."""
    del _launched[:]
    yield _launched
    assert not _launched, f'a test tried to open a real dialog or browser (the error may have been swallowed): {_launched}'


@pytest.fixture(autouse=True)
def isolated_settings(monkeypatch):
    """Every test starts from no `BELLJAR_*` setting, whatever the developer's shell holds (the `BELLJAR_TEST_*` gates
    stay). The server reads its settings once; a test that changes the environment calls `config.reset()` or uses
    `use_settings`."""
    for name in [n for n in os.environ if _belljar_setting(n)]:
        monkeypatch.delenv(name)
    config.reset()
    yield
    config.reset()


@pytest.fixture
def use_settings(monkeypatch):
    """Set environment settings for this test (None removes one) and have them read again."""
    def apply(**values):
        for name, value in values.items():
            if value is None:
                monkeypatch.delenv(name, raising=False)
            else:
                monkeypatch.setenv(name, value)
        config.reset()

    return apply


@pytest.fixture(autouse=True)
def no_native_handoff(monkeypatch):
    """On macOS a local handoff shows a native dialog, and no setting turns that off. Tests get the link delivery;
    a test of the native choice restores the real function and fakes the dialog itself."""
    monkeypatch.setattr(session_tools, 'native_handoff_enabled', lambda: False)


@pytest.fixture(autouse=True)
def isolated_lock_paths(tmp_path_factory, monkeypatch):
    """Where a `SessionManager()` or `Connections()` built without explicit paths puts its locks."""
    base = tmp_path_factory.mktemp('default-locks')
    monkeypatch.setattr(locks, 'user_lock_dir', lambda: base / 'user' / 'locks', raising=False)
    monkeypatch.setattr(session, 'LEGACY_LOCK_PATH', base / 'checkout' / 'state' / 'session.lock', raising=False)
    del _touched[:]
    yield base
    assert not _touched, f'real lock paths were touched (and the error may have been swallowed): {_touched}'
