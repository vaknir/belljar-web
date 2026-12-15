"""The `belljar-web-mcp` command with settings it cannot use: it stops, and the reason reaches both stderr and the MCP
client (a server that merely exits shows a client only "Connection closed"). Real subprocesses over real pipes; with bad
settings the server is never built, so nothing here touches Docker, a lock, a dialog or the network."""

import contextlib
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from belljar_web import launch

ROOT = Path(__file__).resolve().parents[1]
COMMAND = [sys.executable, '-c', 'from belljar_web.launch import main; main()']
OLD = {'PHYLAX_WEB_SESSIONS': '1', 'PHYLAX_SESSION_HANDOFF': '1'}


def environment(tmp_path, extra):
    clean = {k: v for k, v in os.environ.items() if not k.upper().startswith('BELLJAR_')}
    return clean | {'HOME': str(tmp_path)} | extra


def run(tmp_path, stdin: str, extra=OLD, timeout=60):
    return subprocess.run(COMMAND, input=stdin, capture_output=True, text=True, env=environment(tmp_path, extra),
                          cwd=ROOT, timeout=timeout, check=False)


def request(ident, method):
    return json.dumps({'jsonrpc': '2.0', 'id': ident, 'method': method, 'params': {}}) + '\n'


def test_bad_settings_stop_with_the_reason_on_stderr_and_nothing_on_stdout(tmp_path):
    done = run(tmp_path, '')
    assert done.returncode == 2 and done.stdout == ''
    assert 'PHYLAX_WEB_SESSIONS' in done.stderr and 'BELLJAR_SESSIONS=1' in done.stderr
    assert 'BELLJAR_LOGIN' in done.stderr and 'Traceback' not in done.stderr


def test_the_initialize_request_is_answered_with_the_reason(tmp_path):
    done = run(tmp_path, request(7, 'initialize'))
    assert done.returncode == 2
    [reply] = [json.loads(line) for line in done.stdout.splitlines()]
    assert reply['jsonrpc'] == '2.0' and reply['id'] == 7 and 'result' not in reply
    assert 'PHYLAX_WEB_SESSIONS' in reply['error']['message'] and 'BELLJAR_SESSIONS=1' in reply['error']['message']


def test_a_client_that_probes_before_initialize_gets_the_reason_each_time(tmp_path):
    noise = 'not json\n[1]\n' + json.dumps({'jsonrpc': '2.0', 'method': 'notifications/cancelled'}) + '\n'
    done = run(tmp_path, noise + request('a', 'server/discover') + request(2, 'initialize') + request(3, 'tools/list'))
    replies = [json.loads(line) for line in done.stdout.splitlines()]
    assert [r['id'] for r in replies] == ['a', 2], 'nothing after initialize, nothing for noise or notifications'
    assert all('PHYLAX_WEB_SESSIONS' in r['error']['message'] for r in replies)


def test_a_client_that_keeps_the_pipe_open_and_says_nothing_cannot_keep_the_process_alive(tmp_path):
    code = ('from belljar_web import launch; launch.REPLY_WINDOW_S = 0.5; launch.main()')
    started = time.monotonic()
    process = subprocess.Popen([sys.executable, '-c', code], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=environment(tmp_path, OLD), cwd=ROOT)
    try:
        assert process.wait(timeout=30) == 2
    finally:
        process.kill()
        process.communicate()
    assert time.monotonic() - started < 30


def replies_to(done):
    return [json.loads(line) for line in done.stdout.splitlines()]


def test_more_input_than_the_limit_gives_up_without_a_reply(tmp_path):
    done = run(tmp_path, 'x' * 3_000_000 + '\n' + request(1, 'initialize'))
    assert done.returncode == 2 and done.stdout == ''
    assert 'PHYLAX_WEB_SESSIONS' in done.stderr and 'Traceback' not in done.stderr


def test_a_long_bad_line_within_the_limit_is_skipped_and_the_next_request_is_answered(tmp_path):
    done = run(tmp_path, 'x' * 500_000 + '\n' + request(1, 'initialize'))
    assert done.returncode == 2 and [r['id'] for r in replies_to(done)] == [1]


def test_a_client_that_pings_and_discovers_before_initialize_sees_the_reason(tmp_path):
    done = run(tmp_path, request(1, 'ping') + request(2, 'server/discover') + request(3, 'ping') + request(4, 'initialize'))
    assert done.returncode == 2 and [r['id'] for r in replies_to(done)] == [1, 2, 3, 4]
    assert all('PHYLAX_WEB_SESSIONS' in r['error']['message'] for r in replies_to(done))


def test_the_number_of_replies_is_capped(tmp_path):
    done = run(tmp_path, ''.join(request(i, 'ping') for i in range(500)) + request('last', 'initialize'))
    assert done.returncode == 2
    assert [r['id'] for r in replies_to(done)] == list(range(launch.REPLY_MAX_COUNT))
    assert 4 <= launch.REPLY_MAX_COUNT <= 16, 'room for a client\'s probes, and no more than that'


# ---------------------------------------------------------------------------------------------------
# A client that does not read, or has gone away
# ---------------------------------------------------------------------------------------------------

def start(tmp_path, code, extra=OLD):
    return subprocess.Popen([sys.executable, '-c', code], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env=environment(tmp_path, extra), cwd=ROOT)


def feed(process, data: bytes) -> threading.Thread:
    """Write to the child from a thread: once it stops reading, the write blocks until it is gone."""
    def write():
        with contextlib.suppress(OSError):
            process.stdin.write(data)
            process.stdin.flush()

    thread = threading.Thread(target=write, daemon=True)
    thread.start()
    return thread


def finish(process, thread=None):
    process.kill()
    process.wait()
    if thread is not None:
        thread.join(10)
    for pipe in (process.stdin, process.stdout, process.stderr):
        with contextlib.suppress(OSError):
            pipe.close()


@pytest.mark.parametrize('cap', ['launch.REPLY_MAX_COUNT', '10**9'], ids=['capped', 'time-bound-alone'])
def test_a_flood_from_a_client_that_never_reads_cannot_keep_the_process_alive(tmp_path, cap):
    """With the reply cap out of the way, stdout fills up: the time limit must hold while a write is blocked."""
    process = start(tmp_path, f'from belljar_web import launch; launch.REPLY_WINDOW_S = 2; '
                              f'launch.REPLY_MAX_COUNT = {cap}; launch.main()')
    thread = feed(process, ''.join(request(i, 'ping') for i in range(3_000)).encode())
    try:
        assert process.wait(timeout=20) == 2
    finally:
        finish(process, thread)


def test_an_unread_stderr_cannot_keep_the_process_alive_either(tmp_path):
    many = OLD | {f'BELLJAR_UNKNOWN_SETTING_NUMBER_{n}': '1' for n in range(3_000)}   # a reason larger than a pipe holds
    process = start(tmp_path, 'from belljar_web import launch; launch.REPLY_WINDOW_S = 2; launch.main()', many)
    try:
        assert process.wait(timeout=20) == 2
    finally:
        finish(process)


@pytest.mark.parametrize('line', [
    '[' * 100_000,
    '{"a":' * 100_000,
    '{"jsonrpc":"2.0","method":"ping","id":' + '[' * 100_000 + ']' * 100_000 + '}',
    '{"jsonrpc":"2.0","method":"ping","params":' + '[' * 100_000 + ']' * 100_000 + ',"id":9}',
    '{"jsonrpc":"2.0","method":"ping","id":[[1]]}',
    '{"jsonrpc":"2.0","method":"ping","id":{"a":1}}',
    '{"jsonrpc":"2.0","method":"ping","id":null}',
    '{"jsonrpc":"2.0","method":"ping","id":true}',
    '{"jsonrpc":"2.0","method":"ping","id":NaN}',
    '{"jsonrpc":"2.0","method":"ping","id":1e999}',
    '{"jsonrpc":"2.0","method":"ping","id":' + '9' * 10_000 + '}',
    '{"jsonrpc":"2.0","method":"ping","id":"' + 'i' * 100_000 + '"}',
    '{"jsonrpc":"2.0","method":5,"id":9}',
    '\x00\ufeff{',
], ids=['deep-list', 'deep-object', 'deep-id', 'deep-params', 'list-id', 'object-id', 'null-id', 'bool-id', 'nan-id',
        'infinite-id', 'huge-number-id', 'huge-string-id', 'method-not-text', 'binary'])
def test_hostile_input_is_skipped_without_a_traceback_and_the_next_request_is_answered(tmp_path, line):
    done = run(tmp_path, line + '\n' + request(1, 'initialize'))
    assert done.returncode == 2 and 'Traceback' not in done.stderr, done.stderr[-2000:]
    answered = replies_to(done)
    assert answered[-1]['id'] == 1 and 'PHYLAX_WEB_SESSIONS' in answered[-1]['error']['message']
    # deep parameters alone do not spoil a request whose id is fine (when this Python can parse them at all)
    assert [r['id'] for r in answered[:-1]] in ([], [9])


def assert_quiet(stderr: str):
    for noise in ('Traceback', 'Exception ignored', 'BrokenPipe', 'Error:'):
        assert noise not in stderr, stderr


def test_a_closed_client_stdout_still_ends_cleanly_with_the_settings_status(tmp_path):
    process = start(tmp_path, 'from belljar_web import launch; launch.main()')
    process.stdout.close()
    try:
        process.stdin.write((request(1, 'server/discover') + request(2, 'initialize')).encode())
        process.stdin.close()
        stderr = process.stderr.read().decode()
        assert process.wait(timeout=30) == 2
    finally:
        finish(process)
    assert 'PHYLAX_WEB_SESSIONS' in stderr
    assert_quiet(stderr)


def test_a_closed_client_stderr_does_not_stop_the_reply_or_change_the_status(tmp_path):
    process = start(tmp_path, 'from belljar_web import launch; launch.main()')
    process.stderr.close()
    try:
        process.stdin.write(request(1, 'initialize').encode())
        process.stdin.close()
        [reply] = [json.loads(line) for line in process.stdout.read().splitlines()]
        assert process.wait(timeout=30) == 2
    finally:
        finish(process)
    assert reply['id'] == 1 and 'PHYLAX_WEB_SESSIONS' in reply['error']['message']


@pytest.mark.parametrize('redirect', ['<&-', '>&-', '2>&-', '<&- >&- 2>&-'])
def test_a_missing_standard_stream_still_ends_with_the_settings_status(tmp_path, redirect):
    command = f'exec "$0" -c "$1" {redirect}'
    done = subprocess.run(['/bin/sh', '-c', command, sys.executable, 'from belljar_web import launch; launch.main()'],
                          input=request(1, 'initialize'), capture_output=True, text=True,
                          env=environment(tmp_path, OLD), cwd=ROOT, timeout=60, check=False)
    assert done.returncode == 2, done.stderr
    assert 'Traceback' not in done.stderr and 'Exception ignored' not in done.stderr


@pytest.mark.parametrize('mode', ['default', 'legacy'])
async def test_a_real_mcp_client_sees_the_reason(tmp_path, mode):
    from fastmcp import Client
    from fastmcp.client.transports import StdioTransport

    transport = StdioTransport(command=COMMAND[0], args=COMMAND[1:], cwd=str(ROOT),
                               env=environment(tmp_path, OLD), log_file=tmp_path / 'server.log')
    kwargs = {} if mode == 'default' else {'mode': mode}
    with pytest.raises(Exception) as caught:
        async with Client(transport, **kwargs) as client:
            await client.list_tools()
    assert 'PHYLAX_WEB_SESSIONS' in str(caught.value) and 'BELLJAR_SESSIONS=1' in str(caught.value)


def test_importing_the_server_with_bad_settings_raises_instead_of_ignoring_them(tmp_path):
    done = subprocess.run([sys.executable, '-c', 'import belljar_web.server'], capture_output=True, text=True,
                          env=environment(tmp_path, OLD), cwd=ROOT, timeout=60, check=False)
    assert done.returncode != 0 and 'ConfigError' in done.stderr and 'PHYLAX_WEB_SESSIONS' in done.stderr


def test_the_console_command_is_the_launcher():
    project = (ROOT / 'pyproject.toml').read_text()
    assert 'belljar-web-mcp = "belljar_web.launch:main"' in project
    assert 'phylax-web-mcp = "belljar_web.launch:main"' in project, 'the pre-rename command, for one release'
