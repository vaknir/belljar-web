"""scripts/check-all.py: a check that fails, or cannot start, can never end in a green result."""

import importlib.util
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'check-all.py'
spec = importlib.util.spec_from_file_location('check_all', SCRIPT)
check_all = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_all)


def python(code):
    return [sys.executable, '-c', code]


def wait_for(condition, seconds=20):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if condition():
            return True
        time.sleep(0.05)
    return False


def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def test_every_failure_is_reported_and_does_not_stop_the_others(tmp_path, capsys):
    failed = check_all.run({'bad': python('print("the reason"); raise SystemExit(3)'),
                            'missing': ['belljar-no-such-program'],
                            'killed': python('import os; os.kill(os.getpid(), 9)'),
                            'good': python(f'open({str(tmp_path / "ran")!r}, "w").close()')}, tmp_path, 1)
    assert sorted(failed) == ['bad', 'killed', 'missing']
    assert (tmp_path / 'ran').exists()
    assert 'the reason' in (tmp_path / 'bad.log').read_text()
    assert 'ok   good' in capsys.readouterr().out


def test_no_more_than_the_given_number_run_at_once(tmp_path):
    code = ('import pathlib, sys, time; d = pathlib.Path(sys.argv[1]); me = d / sys.argv[2]; me.touch(); '
            'n = len(list(d.glob("*.on"))); time.sleep(0.2); me.unlink(); raise SystemExit(n > 2)')
    commands = {str(n): [*python(code), str(tmp_path), f'{n}.on'] for n in range(5)}
    assert check_all.run(commands, tmp_path, 2) == []


@pytest.mark.parametrize('broken, code', [(False, 0), (True, 1)])
def test_the_exit_code_and_the_end_of_a_failing_log(monkeypatch, capsys, broken, code):
    monkeypatch.setattr(sys, 'argv', ['check-all.py'])
    monkeypatch.setattr(check_all, 'checks', lambda parts: {'one': python(f'print("why"); raise SystemExit({int(broken)})')})
    assert check_all.main() == code
    out = capsys.readouterr().out
    assert ('why' in out and 'FAILED: one' in out) if broken else 'All checks passed' in out


@pytest.mark.parametrize('sig', [signal.SIGTERM, signal.SIGINT, signal.SIGHUP])
def test_ending_the_runner_ends_what_its_checks_started(tmp_path, sig):
    """A time limit, Ctrl-C and a closed terminal, and again during the cleanup. The check and its child
    (pytest and one of its own) both ignore SIGTERM."""
    pid_file = tmp_path / 'pid'
    child = ('import signal, subprocess, sys, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); '  # inherited
             'p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"]); '
             f'open({str(pid_file)!r}, "w").write(str(p.pid) + "\\n"); time.sleep(60)')
    runner = ('import importlib.util, sys\n'
              f'spec = importlib.util.spec_from_file_location("check_all", {str(SCRIPT)!r})\n'
              'm = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n'
              f'm.checks = lambda parts: {{"long": [sys.executable, "-c", {child!r}]}}\n'
              'm.PATIENCE_S = 1\nsys.argv = ["check-all.py"]\nraise SystemExit(m.main())')
    process = subprocess.Popen(python(runner), stdout=subprocess.DEVNULL)
    try:
        assert wait_for(lambda: pid_file.exists() and pid_file.read_text().endswith('\n'))
        process.send_signal(sig)
        time.sleep(0.3)
        process.send_signal(sig)
        assert process.wait(20) == 128 + sig
    finally:
        process.kill()
    assert wait_for(lambda: not alive(int(pid_file.read_text())))


def test_live_test_switches_of_the_shell_do_not_reach_the_checks(tmp_path, monkeypatch):
    monkeypatch.setenv('BELLJAR_TEST_DOCKER', '1')
    assert check_all.run({'env': python('import os; raise SystemExit("BELLJAR_TEST_DOCKER" in os.environ)')}, tmp_path, 1) == []


def test_the_checks_are_the_ones_contributing_asks_for():
    checks = check_all.checks(3)
    assert [checks[f'python-{n}of3'][-1] for n in (1, 2, 3)] == ['--part=1/3', '--part=2/3', '--part=3/3']
    assert checks['ruff'][-4:] == ['check', 'src', 'tests', 'scripts']
    root = SCRIPT.parents[1]
    assert {root / name for name in checks['node'][2:]} == set((root / 'tests').glob('*.test.cjs'))
