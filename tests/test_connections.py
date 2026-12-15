"""Connected accounts never expose cookies through MCP or cross a site boundary."""
import os
import sys

import pytest

from belljar_web.connections import ConnectionError, ConnectionStore, site_cookies


def cookie(domain='.booking.com', **extra):
    return dict(name='session', value='PRIVATE_COOKIE', domain=domain, path='/',
                expires=-1, httpOnly=True, secure=True, sameSite='Lax', **extra)


def test_only_exact_site_and_its_subdomains_are_exported():
    values = [cookie(), cookie('account.booking.com'), cookie('.google.com'),
              cookie('.evilbooking.com'), cookie('.booking.com.evil.com'), cookie('.com')]
    assert [c['domain'] for c in site_cookies('booking.com', values)] == ['.booking.com', 'account.booking.com']


def test_a_cookie_of_a_name_under_a_suffix_rule_below_the_site_is_not_the_sites():
    values = [cookie('.amazonaws.com'), cookie('bucket.s3.amazonaws.com'), cookie('.s3.amazonaws.com')]
    assert [c['domain'] for c in site_cookies('amazonaws.com', values)] == ['.amazonaws.com']


def test_cookie_validation_fails_closed_and_caps_payload():
    for invalid in [[{'domain': '.booking.com'}], [dict(cookie(), value=5)],
                    [dict(cookie(), secure=False)], [dict(cookie(), expires=float('nan'))],
                    [dict(cookie(), path='bad')], [cookie(partitionKey='https://example.com')], [cookie()] * 201]:
        with pytest.raises(ConnectionError):
            site_cookies('booking.com', invalid)
    assert site_cookies('booking.com', [dict(cookie(), expires=1)]) == []


def test_encrypted_store_expiry_disconnect_and_no_plaintext(tmp_path):
    vault = ConnectionStore(tmp_path / 'accounts', tmp_path / 'keys' / 'key', clock=lambda: 100)
    vault.save('booking.com', [cookie()], remember=True)
    assert vault.load('booking.com') == [cookie()]
    assert vault.load('example.com') == []
    assert 'PRIVATE_COOKIE' not in repr(vault.list())
    assert b'PRIVATE_COOKIE' not in next((tmp_path / 'accounts').glob('*.enc')).read_bytes()
    assert os.stat(tmp_path / 'accounts').st_mode & 0o777 == 0o700
    assert os.stat(tmp_path / 'keys' / 'key').st_mode & 0o777 == 0o600
    expired = ConnectionStore(tmp_path / 'accounts', tmp_path / 'keys' / 'key', clock=lambda: 100 + 7*86400 + 1)
    assert expired.load('booking.com') == []
    assert expired.list() == []
    vault.save('booking.com', [cookie()], remember=True)
    vault.disconnect('booking.com')
    assert vault.load('booking.com') == []


def test_use_once_does_not_write_cookies_and_replaces_old_saved_connection(tmp_path):
    vault = ConnectionStore(tmp_path / 'accounts', tmp_path / 'keys' / 'key')
    vault.save('booking.com', [cookie()], remember=True)
    vault.save('booking.com', [cookie()], remember=False)
    assert vault.load('booking.com')
    assert not list((tmp_path / 'accounts').glob('*.enc'))
    assert ConnectionStore(tmp_path / 'accounts', tmp_path / 'keys' / 'key').load('booking.com') == []


def test_tampering_and_symlink_paths_are_refused(tmp_path):
    vault = ConnectionStore(tmp_path / 'accounts', tmp_path / 'keys' / 'key')
    vault.save('booking.com', [cookie()], remember=True)
    file = next((tmp_path / 'accounts').glob('*.enc'))
    file.write_bytes(b'bad')
    with pytest.raises(ConnectionError, match='connection_unavailable'):
        vault.load('booking.com')
    file.unlink()
    outside = tmp_path / 'outside'
    outside.write_text('do not remove')
    file.symlink_to(outside)
    with pytest.raises(ConnectionError):
        vault.disconnect('booking.com')
    assert outside.read_text() == 'do not remove'
    for site in ['../outside', 'google.com', 'com', 'https://booking.com', 'Booking.com']:
        with pytest.raises(ConnectionError):
            vault.load(site)


@pytest.mark.asyncio
async def test_connect_is_async_single_flight_and_human_controls_persistence(tmp_path):
    import asyncio

    from belljar_web.desktop_login import Connections
    gate = asyncio.Event()
    calls = []
    async def login(url, site, request_code):
        calls.append((url, site))
        await gate.wait()
        return {'cookies': [cookie(), cookie('.google.com')], 'remember': False}
    vault = ConnectionStore(tmp_path / 'accounts', tmp_path / 'keys' / 'key')
    connections = Connections(vault, login=login, human_lock=tmp_path / 'human-step.lock')
    assert (await connections.connect('https://www.booking.com/'))['status'] == 'login_pending'
    assert (await connections.connect('https://example.com/'))['status'] == 'session_busy'
    assert connections.status()['status'] == 'login_pending'
    gate.set()
    await connections.task
    assert connections.status() == {'status': 'connected', 'site': 'booking.com', 'remembered': False,
                                     'authentication_verified': False}
    assert vault.load('booking.com') == [cookie()]
    assert 'PRIVATE_COOKIE' not in repr(connections.status())
    assert len(calls) == 1
    await connections.aclose()


@pytest.mark.asyncio
async def test_disconnect_cancels_pending_login_so_it_cannot_resurrect_account(tmp_path):
    import asyncio

    from belljar_web.desktop_login import Connections
    async def login(url, site, request_code):
        await asyncio.Event().wait()
    vault = ConnectionStore(tmp_path / 'accounts', tmp_path / 'keys' / 'key')
    connections = Connections(vault, login=login, human_lock=tmp_path / 'human-step.lock')
    await connections.connect('https://booking.com/')
    assert (await connections.disconnect('booking.com'))['status'] == 'disconnected'
    assert connections.task is None
    assert vault.load('booking.com') == []
    assert connections.status()['status'] == 'idle'


@pytest.mark.asyncio
async def test_login_failures_are_fixed_messages_not_secret_bearing_exceptions(tmp_path):
    from belljar_web.desktop_login import Connections
    async def login(url, site, request_code):
        raise RuntimeError('PRIVATE_COOKIE')
    connections = Connections(ConnectionStore(tmp_path / 'accounts', tmp_path / 'keys' / 'key'), login=login,
                              human_lock=tmp_path / 'human-step.lock')
    assert (await connections.connect('https://accounts.google.com/'))['status'] == 'blocked'
    await connections.connect('https://booking.com/')
    await connections.task
    assert connections.status() == {'status': 'unavailable', 'reason': 'desktop_login_failed', 'site': 'booking.com'}


@pytest.mark.asyncio
async def test_login_with_no_site_cookies_reports_specific_fixed_reason(tmp_path):
    from belljar_web.desktop_login import Connections
    async def login(url, site, request_code):
        return {'cookies': [], 'remember': False}
    connections = Connections(ConnectionStore(tmp_path / 'accounts', tmp_path / 'keys' / 'key'), login=login,
                              human_lock=tmp_path / 'human-step.lock')
    await connections.connect('https://booking.com/')
    await connections.task
    assert connections.status() == {'status': 'unavailable', 'reason': 'no_site_cookies', 'site': 'booking.com'}


@pytest.mark.asyncio
async def test_login_proxy_refuses_private_targets_and_plain_http():
    import asyncio

    from belljar_web.desktop_login import LoginProxy
    async with LoginProxy() as proxy:
        for request in [b'CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n',
                        b'CONNECT example.com:80 HTTP/1.1\r\n\r\n',
                        b'GET http://example.com/ HTTP/1.1\r\n\r\n']:
            reader, writer = await asyncio.open_connection('127.0.0.1', proxy.port)
            writer.write(request)
            await writer.drain()
            assert not (await asyncio.wait_for(reader.read(100), 2)).startswith(b'HTTP/1.1 200')
            writer.close()
            await writer.wait_closed()


@pytest.mark.asyncio
async def test_connection_tools_only_appear_when_both_flags_are_enabled(monkeypatch, use_settings):
    from fastmcp import Client, FastMCP

    from belljar_web.session_tools import register_session_tools
    monkeypatch.setattr(sys, 'platform', 'darwin')   # the setting is macOS only; the tool list is the same everywhere
    use_settings(BELLJAR_SESSIONS='1', BELLJAR_CONNECTIONS='1')
    mcp = FastMCP('test')
    register_session_tools(mcp)
    async with Client(mcp) as client:
        tools = {t.name: t for t in await client.list_tools()}
        assert {'browse_connect', 'browse_connection_status', 'browse_disconnect'} <= tools.keys()
        assert set(tools['browse_connect'].input_schema['properties']) == {'url'}
        assert set(tools['browse_disconnect'].input_schema['properties']) == {'site'}
        assert 'Remember' in tools['browse_connect'].description


@pytest.mark.skipif(os.environ.get('BELLJAR_TEST_DESKTOP') != '1', reason='Explicit native Chrome launch')
@pytest.mark.asyncio
async def test_real_native_companion_launch_proxy_export_and_cleanup(monkeypatch):
    from belljar_web import desktop_login
    choices = iter(['Connect', 'Use once'])
    async def dialog(*args, **kwargs):
        return next(choices)
    monkeypatch.setattr(desktop_login, '_dialog', dialog)
    # Public fixture, no account or credentials. Exercises the real private pipe and public-only proxy.
    result = await desktop_login.desktop_login('https://example.com/', 'example.com', 'ABC-DEF')
    assert result['remember'] is False
    assert isinstance(result['cookies'], list)


@pytest.mark.asyncio
async def test_startup_removes_expired_connections_and_shutdown_clears_use_once(tmp_path):
    from belljar_web.desktop_login import Connections
    clock = [100]
    vault = ConnectionStore(tmp_path / 'vault', tmp_path / 'keys' / 'key', clock=lambda: clock[0])
    vault.save('booking.com', [cookie()], remember=True)
    clock[0] += 7 * 86400 + 1
    connections = Connections(vault)
    await connections.start()
    assert not list((tmp_path / 'vault').glob('*.enc'))
    vault.save('booking.com', [cookie()], remember=False)
    await connections.aclose()
    assert vault.memory == {}


def test_missing_key_fails_closed_without_replacing_it(tmp_path):
    vault = ConnectionStore(tmp_path / 'vault', tmp_path / 'keys' / 'key')
    vault.save('booking.com', [cookie()], remember=True)
    (tmp_path / 'keys' / 'key').unlink()
    with pytest.raises(ConnectionError):
        vault.load('booking.com')
    assert not (tmp_path / 'keys' / 'key').exists()


@pytest.mark.skipif(os.environ.get('BELLJAR_TEST_DESKTOP') != '1', reason='Explicit macOS dialog compilation')
@pytest.mark.asyncio
async def test_native_dialog_scripts_compile_without_displaying_them(tmp_path, monkeypatch):
    import asyncio

    from belljar_web import desktop_login
    original = asyncio.create_subprocess_exec
    outputs = []
    async def compile_dialog(program, flag, script, message, **kwargs):
        assert program == '/usr/bin/osascript' and flag == '-e'
        path = tmp_path / f'dialog-{len(outputs)}.scpt'
        proc = await original('/usr/bin/osacompile', '-o', str(path), '-e', script, **kwargs)
        outputs.append((proc, path))
        return proc
    monkeypatch.setattr(asyncio, 'create_subprocess_exec', compile_dialog)
    await desktop_login._dialog('Connect example.com?')
    await desktop_login._dialog('Finish example.com', finish=True)
    for proc, path in outputs:
        assert proc.returncode == 0 and path.exists()


def test_google_browsing_skips_saved_account_lookup():
    from types import SimpleNamespace

    from belljar_web.session_tools import SessionService

    class Store:
        def has(self, site):
            raise AssertionError('identity providers must never reach the cookie vault')

    service = object.__new__(SessionService)
    service.connections = SimpleNamespace(store=Store())
    assert service._load_connection('google.com') == ([], None, None)
