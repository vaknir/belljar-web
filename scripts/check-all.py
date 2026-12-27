"""Every offline check of CONTRIBUTING.md at once: ruff, the lockfile, the Node tests and the offline Python suite in parts.

    uv run --frozen python scripts/check-all.py [--jobs N]

One line per check as it ends, then the end of the log of each one that failed. Full logs stay in the folder it prints,
so a result can be read again without another run. The exit code is 0 only when every check passed.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TAIL = 40
ENDINGS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
PATIENCE_S = 5   # for a check that is asked to stop
PARTS = 12   # of the Python suite: more than run at once, so one slow part does not hold up the rest


def checks(parts: int) -> dict[str, list[str]]:
    node_tests = sorted(str(path.relative_to(ROOT)) for path in (ROOT / 'tests').glob('*.test.cjs'))
    return {
        'ruff': [sys.executable, '-m', 'ruff', 'check', 'src', 'tests', 'scripts'],
        'lockfile': ['uv', 'lock', '--check'],
        'node': ['node', '--test', *node_tests],
        **{f'python-{n}of{parts}': [sys.executable, '-m', 'pytest', '-q', '-rs', '-p', 'no:cacheprovider',
                                    f'--part={n}/{parts}'] for n in range(1, parts + 1)},
    }


def stop(processes: list[subprocess.Popen]) -> None:
    """End each check with everything it started (every check leads a process group of its own)."""
    for sig in ENDINGS:   # the runner is on its way out: a second Ctrl-C must not cut this short
        signal.signal(sig, signal.SIG_IGN)
    for sig, patience in ((signal.SIGTERM, PATIENCE_S), (signal.SIGKILL, PATIENCE_S)):
        for process in processes:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(process.pid, sig)
        deadline = time.monotonic() + patience
        for process in processes:
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(max(0, deadline - time.monotonic()))


def summary(log: Path) -> str:
    """pytest's own last line, so skipped tests are counted in plain sight."""
    lines = log.read_text(errors='replace').splitlines()
    return f'  {lines[-1]}' if lines and (' passed' in lines[-1] or ' skipped' in lines[-1]) else ''


def run(commands: dict[str, list[str]], logs: Path, jobs: int) -> list[str]:
    """Run at most `jobs` at a time, report each as it ends, return the names that failed."""
    # An exported BELLJAR_TEST_DOCKER or BELLJAR_TEST_ONLINE would turn this into a live run.
    env = {name: value for name, value in os.environ.items() if not name.startswith('BELLJAR_TEST_')}
    started = time.monotonic()
    waiting, running, failed = list(commands.items()), {}, []
    try:
        while waiting or running:
            while waiting and len(running) < jobs:
                name, command = waiting.pop(0)
                with (logs / f'{name}.log').open('wb') as log:
                    try:
                        running[name] = subprocess.Popen(command, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=log,
                                                         stderr=subprocess.STDOUT, env=env, start_new_session=True)
                    except OSError as error:   # a tool that is not installed is a failed check, not a skipped one
                        log.write(f'{command[0]}: {error}\n'.encode())
                        failed.append(name)
                        print(f'FAIL {name}: could not start', flush=True)
            for name in [name for name, process in running.items() if process.poll() is not None]:
                code = running.pop(name).returncode
                if code:
                    failed.append(name)
                print(f'{"FAIL" if code else "ok  "} {name} {time.monotonic() - started:.0f}s{summary(logs / f"{name}.log")}', flush=True)
            time.sleep(0.05)
    finally:
        if running:   # interrupted: leave nothing behind
            stop(list(running.values()))
    return failed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--jobs', type=int, default=4, help='checks running at the same time (default 4)')
    jobs = parser.parse_args().jobs
    if jobs < 1:
        parser.error('--jobs must be at least 1')
    for sig in ENDINGS:   # exit through run(), which cleans up
        signal.signal(sig, lambda number, _frame: sys.exit(128 + number))
    logs = Path(tempfile.mkdtemp(prefix='belljar-checks-'))
    failed = run(checks(PARTS), logs, jobs)
    for name in failed:
        lines = (logs / f'{name}.log').read_text(errors='replace').splitlines()
        print(f'\n--- {name}: last {TAIL} lines ---', *lines[-TAIL:], sep='\n')
    print(f'\n{"FAILED: " + ", ".join(failed) if failed else "All checks passed"}. Logs: {logs}')
    return 1 if failed else 0


if __name__ == '__main__':
    raise SystemExit(main())
