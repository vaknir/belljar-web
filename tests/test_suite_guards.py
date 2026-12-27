"""The suite's own safety nets (conftest.py), proven to work: a developer's shell settings cannot reach the tests, and
a test cannot start the programs that draw on the screen. Only stand-ins written to a temporary directory are ever
started here, so nothing appears even if a net has a hole."""

import asyncio
import contextlib
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------------------------------
# BELLJAR_* settings of the shell that runs pytest
# ---------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('exported', [
    {'PHYLAX_WEB_SESSIONS': '1', 'PHYLAX_SESSION_HANDOFF': '1'},        # an old setup: the server refuses these names
    {'BELLJAR_SESSIONS': '1', 'BELLJAR_LOGIN': 'handoff'},                # a valid setup: it must not change the tests
    {'BELLJAR_SESSIONS': 'yes-please'},                                  # an unusable value
    {'PHYLAX_SESSIONS': '1'},                                           # a pre-rename name: refused by the server
])
def test_collection_ignores_the_settings_of_the_developers_shell(exported):
    """Some test modules build the server when they are imported, which is before any fixture runs. Collect only."""
    probe = (
        'import os, sys, pytest\n'
        'class Report:\n'
        '    def pytest_collection_finish(self, session):\n'
        '        from belljar_web import server\n'
        '        left = sorted(n for n in os.environ if n.startswith(("BELLJAR_", "PHYLAX_")))\n'
        '        print("LEFT", left, "SESSIONS", server.SESSIONS)\n'
        'sys.exit(pytest.main(["--collect-only", "-q", "-p", "no:cacheprovider", "tests/test_tools.py"], '
        'plugins=[Report()]))\n')
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(('BELLJAR_', 'PHYLAX_'))}
    env |= exported | {'BELLJAR_TEST_KEPT_GATE': '1'}
    done = subprocess.run([sys.executable, '-c', probe], capture_output=True, text=True, env=env, cwd=ROOT,
                          timeout=120, check=False)
    assert done.returncode == 0, done.stdout[-2000:] + done.stderr[-2000:]
    assert "LEFT ['BELLJAR_TEST_KEPT_GATE'] SESSIONS False" in done.stdout


# ---------------------------------------------------------------------------------------------------
# The no-real-dialog hook
# ---------------------------------------------------------------------------------------------------

def stand_in(folder: Path, name: str) -> tuple[Path, Path]:
    """An executable called `name` that only leaves a mark, so that "it never ran" can be observed."""
    program, mark = folder / name, folder / f'{name}.ran'
    program.write_text(f'#!/bin/sh\n: > "{mark}"\n')
    program.chmod(0o700)
    return program, mark


def test_a_stand_in_with_another_name_does_run_so_the_mark_means_something(tmp_path):
    program, mark = stand_in(tmp_path, 'not-a-screen-program')
    subprocess.run([str(program)], check=True, timeout=30)
    assert mark.exists()


@pytest.mark.parametrize('name', ['osascript', 'open'])
def test_the_hook_blocks_a_screen_program_before_it_starts(tmp_path, no_real_screen, name):
    program, mark = stand_in(tmp_path, name)
    attempts = (
        lambda: subprocess.run([str(program)], check=False, timeout=30),
        lambda: subprocess.Popen(str(program)),
        # the bare name, found through a PATH that holds only the stand-in
        lambda: subprocess.run([name], env={'PATH': str(tmp_path)}, check=False, timeout=30),
        # another argv[0] does not hide the program that is executed
        lambda: subprocess.run(['harmless'], executable=str(program), check=False, timeout=30),
    )
    for attempt in attempts:
        with pytest.raises(AssertionError, match='real macOS dialog or browser'):
            attempt()
    assert not mark.exists()
    assert len(no_real_screen) >= len(attempts), 'recorded, so a swallowed error still fails the test'
    no_real_screen.clear()                      # these attempts were the point of this test


@pytest.mark.parametrize('name', ['osascript', 'open'])
async def test_the_hook_blocks_asyncio_too_even_when_the_error_is_swallowed(tmp_path, no_real_screen, name):
    program, mark = stand_in(tmp_path, name)
    with contextlib.suppress(Exception):                 # what product code that "fails soft" would do
        process = await asyncio.create_subprocess_exec(str(program))
        await process.wait()
    assert not mark.exists()
    assert no_real_screen == [str(program)]
    no_real_screen.clear()


# ---------------------------------------------------------------------------------------------------
# --part: CI runs the suite as several processes, and no file may fall between them
# ---------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('total', [1, 2, 3, 7])
def test_every_test_file_belongs_to_exactly_one_part(total):
    import conftest

    config = SimpleNamespace(hook=SimpleNamespace(pytest_deselected=lambda items: None))
    items = [SimpleNamespace(path=Path(f'test_{name}.py'), nodeid=f'{name}{n}') for name in 'edcba' for n in range(3)]
    parts = []
    for index in range(1, total + 1):
        mine = list(items)
        conftest._keep_part(config, mine, index, total)
        parts.append(mine)
    assert sorted(i.nodeid for part in parts for i in part) == sorted(i.nodeid for i in items)
    homes = [{i.path for i in part} for part in parts]
    assert sum(map(len, homes)) == len(set().union(*homes)), 'a file is never split'
