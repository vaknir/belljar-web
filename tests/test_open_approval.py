"""Every open of a saved sign-in is approved by the user in a native dialog, once, and nothing else opens it.

The dialog itself is macOS only: here it is a fake that answers when the test says so, and the AppleScript runner is a
fake `osascript`. `test_native_dialog_scripts_compile_without_displaying_them` compiles the real script on a Mac.
"""

# ruff: noqa: F811 - the `harness` fixture is imported from the module that defines it

import asyncio
import contextlib
import json
import sys
from types import SimpleNamespace

import pytest
from test_session_tools import URL, harness, open_approved  # noqa: F401 - harness is a fixture
from test_two_agents import COOKIE, SITE, connected_service, step_free, until

from belljar_web import desktop_login, human_step, locks
from belljar_web.session import SessionBusy


@pytest.fixture(autouse=True)
def no_waits_between_human_steps(monkeypatch):
    monkeypatch.setattr(human_step, 'BUSY_COOLDOWN_S', 0)
    monkeypatch.setattr(human_step, 'QUIET_S', 0)


class Dialog:
    """The user's side: what each dialog showed, and the answer once the test gives one."""

    def __init__(self, *answers):
        self.shown, self.closed, self.answers = [], 0, list(answers)
        self.answered = asyncio.Event()
        if answers:
            self.answered.set()

    async def __call__(self, site, request_code, client_name):
        self.shown.append((site, request_code, client_name))
        try:
            await self.answered.wait()
            return self.answers.pop(0)
        finally:
            self.closed += 1

    def answer(self, button):
        self.answers.append(button)
        self.answered.set()


def saved_sign_in(harness, tmp_path, dialog, **kwargs):
    return connected_service(harness, tmp_path, ask_to_open=dialog, **kwargs)


def assert_nothing_opened(service, container):
    assert container.frames == [] and service.manager.session is None and not service._states
    assert not service.connections.store.in_use(SITE), 'the site is let go'


async def showing(service, dialog):
    """A browse_open that has its dialog on screen."""
    assert (await service.open(URL))['reason'] == 'request_code'
    opening = asyncio.create_task(service.open(URL))
    await until(lambda: dialog.shown)
    return opening


# --------------------------------------------------------------------------------------------- the ordinary way

@pytest.mark.parametrize('remember', [True, False], ids=['Remember', 'Use once'])
async def test_the_code_comes_first_then_one_dialog_then_the_page(harness, tmp_path, remember):
    dialog = Dialog('Open')
    service, container = saved_sign_in(harness, tmp_path, dialog, saved=False)
    service.connections.store.save(SITE, [COOKIE], remember=remember)
    first = await service.open(URL)
    assert (first['status'], first['reason'], first['site']) == ('needs_user_decision', 'request_code', SITE)
    assert first['request_code'] in first['message'] and 'browse_open again' in first['message']
    assert dialog.shown == [] and step_free(tmp_path)
    assert_nothing_opened(service, container)
    ctx = SimpleNamespace(session=SimpleNamespace(client_params=SimpleNamespace(client_info=SimpleNamespace(name='some-client'))))
    opened = await service.open(URL, ctx=ctx)
    assert opened['status'] == 'ok' and opened['connection'] == {'site': SITE, 'auth_mode': 'readonly'}
    assert dialog.shown == [(SITE, first['request_code'], 'some-client')]
    assert container.frames[0]['connection_cookies'] == [COOKIE]
    assert step_free(tmp_path)
    await service.aclose()


async def test_an_approval_is_good_for_one_open_only(harness, tmp_path):
    dialog = Dialog('Open')
    service, container = saved_sign_in(harness, tmp_path, dialog)
    opened = await open_approved(service)
    await service.close(opened['session_id'])
    container.frames.clear()
    again = await service.open(URL)
    assert again['reason'] == 'request_code' and again['request_code'] != dialog.shown[0][1]
    assert_nothing_opened(service, container)
    await service.aclose()


async def test_an_approved_open_that_fails_has_used_up_its_approval(harness, tmp_path):
    dialog = Dialog('Open')
    service, _ = saved_sign_in(harness, tmp_path, dialog)

    async def full(*args, holds, **kwargs):
        for lease in holds:
            lease.release()
        raise SessionBusy(why='no_slot')

    service.manager.open = full
    assert (await open_approved(service))['status'] == 'session_busy'
    assert (await service.open(URL))['reason'] == 'request_code'
    await service.aclose()


async def test_a_site_with_no_saved_sign_in_opens_without_asking(harness, tmp_path):
    dialog = Dialog()
    service, container = saved_sign_in(harness, tmp_path, dialog, saved=False)
    assert (await service.open(URL))['status'] == 'ok'
    assert dialog.shown == [] and 'connection_cookies' not in container.frames[0]
    await service.aclose()


async def test_the_code_of_one_site_does_not_lead_to_the_dialog_of_another(harness, tmp_path):
    dialog = Dialog('Open')
    service, container = saved_sign_in(harness, tmp_path, dialog)
    service.connections.store.save('booking.com', [{**COOKIE, 'domain': '.booking.com'}], remember=True)
    codes = [(await service.open(url))['request_code'] for url in (URL, 'https://booking.com/', URL)]
    assert len(set(codes)) == 3 and dialog.shown == []
    assert_nothing_opened(service, container)
    await service.aclose()


# --------------------------------------------------------------------------------------------- nothing opens

@pytest.mark.parametrize('answer, reason', [('Cancel', 'approval_cancelled'), ('Timed out', 'approval_timeout'),
                                            ('Unavailable', 'approval_unavailable'), ('something else', 'approval_unavailable')])
async def test_anything_but_open_opens_nothing(harness, tmp_path, answer, reason):
    service, container = saved_sign_in(harness, tmp_path, Dialog(answer))
    refused = await open_approved(service)
    assert (refused['status'], refused['reason']) == ('unavailable', reason) and refused['hint']
    assert_nothing_opened(service, container)
    assert step_free(tmp_path)
    await service.aclose()


async def test_a_dialog_that_fails_opens_nothing_and_shows_no_error_detail(harness, tmp_path):
    async def broken(*_):
        raise RuntimeError('/private/path')

    service, container = saved_sign_in(harness, tmp_path, broken)
    refused = await open_approved(service)
    assert refused['reason'] == 'approval_unavailable' and '/private' not in json.dumps(refused)
    assert_nothing_opened(service, container)
    await service.aclose()


async def test_a_dialog_that_hangs_is_closed_in_time_and_opens_nothing(harness, tmp_path, monkeypatch):
    assert desktop_login.OPEN_DIALOG_S < desktop_login.OPEN_APPROVAL_WAIT_S <= 45, 'clients give up on long calls'
    monkeypatch.setattr(desktop_login, 'OPEN_APPROVAL_WAIT_S', 0.05)
    dialog = Dialog()
    service, container = saved_sign_in(harness, tmp_path, dialog)
    assert (await asyncio.wait_for(open_approved(service), 2))['reason'] == 'approval_timeout'
    assert dialog.closed == 1 and step_free(tmp_path)
    assert_nothing_opened(service, container)
    await service.aclose()


async def test_a_busy_screen_opens_nothing_and_keeps_the_code(harness, tmp_path):
    dialog = Dialog('Open')
    service, container = saved_sign_in(harness, tmp_path, dialog)
    code = (await service.open(URL))['request_code']
    other_agents_step = locks.try_lock(tmp_path / 'human-step.lock')
    busy = await service.open(URL)
    assert (busy['status'], busy['reason']) == ('unavailable', 'human_step_busy')
    assert dialog.shown == []
    assert_nothing_opened(service, container)
    other_agents_step.release()
    assert (await service.open(URL))['status'] == 'ok'
    assert dialog.shown[0][1] == code
    await service.aclose()


async def test_two_refusals_end_the_dialogs_for_a_while(harness, tmp_path, monkeypatch):
    dialog = Dialog('Cancel', 'Timed out', 'Open')
    service, container = saved_sign_in(harness, tmp_path, dialog)
    assert (await open_approved(service))['reason'] == 'approval_cancelled'
    assert (await open_approved(service))['reason'] == 'approval_timeout'
    assert (await open_approved(service))['reason'] == 'user_declined'
    assert (await service.open(URL))['reason'] == 'user_declined'
    assert len(dialog.shown) == 2
    assert_nothing_opened(service, container)
    monkeypatch.setattr(desktop_login, 'BUSY_WINDOW_S', 0)
    assert (await service.open(URL))['status'] == 'ok'
    await service.aclose()


# --------------------------------------------------------------------------------------------- while it is on screen

@pytest.mark.parametrize('by', ['this server', 'another server'])
async def test_a_disconnect_during_the_dialog_wins(harness, tmp_path, by):
    dialog = Dialog()
    service, container = saved_sign_in(harness, tmp_path, dialog)
    other, _ = connected_service(harness, tmp_path, saved=False)
    opening = await showing(service, dialog)
    result = await (service if by == 'this server' else other).disconnect(SITE)
    assert result['status'] == 'disconnected' and dialog.closed == 1, 'the dialog is gone before success is reported'
    refused = await asyncio.wait_for(opening, 2)
    assert (refused['status'], refused['reason']) == ('unavailable', 'disconnected')
    assert_nothing_opened(service, container)
    await service.aclose()
    await other.aclose()


async def test_an_approval_given_just_as_the_site_is_disconnected_opens_nothing(harness, tmp_path):
    async def approve_while_disconnected(site, request_code, client_name):
        service.connections.store.disconnect(SITE)
        return 'Open'

    service, container = saved_sign_in(harness, tmp_path, approve_while_disconnected)
    assert (await open_approved(service))['reason'] == 'disconnected'
    assert_nothing_opened(service, container)
    await service.aclose()


async def test_nothing_else_starts_in_this_server_while_the_dialog_is_up(harness, tmp_path):
    dialog = Dialog()
    service, container = saved_sign_in(harness, tmp_path, dialog)
    opening = await showing(service, dialog)
    for call in (service.open(URL), service.open('https://other.example/'), service.connect('https://booking.com/')):
        busy = await call
        assert busy['status'] == 'session_busy' and 'approve' in busy['hint']
    assert container.frames == [] and len(dialog.shown) == 1
    dialog.answer('Open')
    assert (await opening)['status'] == 'ok'
    await service.aclose()


async def test_one_servers_approval_opens_nothing_in_another(harness, tmp_path):
    dialog, other_dialog = Dialog(), Dialog('Open')
    service, _ = saved_sign_in(harness, tmp_path, dialog)
    other, other_container = saved_sign_in(harness, tmp_path, other_dialog, saved=False)
    opening = await showing(service, dialog)
    assert (await open_approved(other))['reason'] == 'human_step_busy'
    dialog.answer('Open')
    assert (await opening)['status'] == 'ok'
    assert other_dialog.shown == [] and other_container.frames == []
    await service.aclose()
    await other.aclose()


@pytest.mark.parametrize('end', ['the client gives up', 'the server exits'])
async def test_an_abandoned_open_takes_its_dialog_with_it(harness, tmp_path, end):
    dialog = Dialog()
    service, container = saved_sign_in(harness, tmp_path, dialog)
    opening = await showing(service, dialog)
    if end == 'the client gives up':
        opening.cancel()
    else:
        await asyncio.wait_for(service.aclose(), 2)
    with contextlib.suppress(asyncio.CancelledError):
        await opening
    assert dialog.closed == 1 and step_free(tmp_path)
    dialog.answer('Open')  # too late
    assert_nothing_opened(service, container)
    if end == 'the client gives up':
        assert (await service.open(URL))['reason'] == 'request_code', 'a new dialog needs a new code'
        assert len(service.connections._open_refusals) == 1, 'an agent whose client gives up early cannot ask for ever'
    await service.aclose()


# --------------------------------------------------------------------------------------------- the dialog itself

def fake_osascript(monkeypatch, output):
    calls, original = [], asyncio.create_subprocess_exec

    async def run(program, *args, **kwargs):
        calls.append((program, *args))
        return await original(sys.executable, '-c', f'print({output!r})', **kwargs)

    monkeypatch.setattr(asyncio, 'create_subprocess_exec', run)
    monkeypatch.setattr(desktop_login.sys, 'platform', 'darwin')
    return calls


@pytest.mark.parametrize('output', ['Open', 'Cancel', 'Timed out', 'Unavailable'])
async def test_the_dialog_shows_the_code_first_and_cancel_is_the_default(monkeypatch, output):
    calls = fake_osascript(monkeypatch, output)
    assert await desktop_login.ask_to_open_dialog('booking.com', 'ABC-DEF', 'some-client') == output
    (program, flag, script, message), = calls
    assert (program, flag) == ('/usr/bin/osascript', '-e')
    assert 'buttons {"Cancel", "Open"} default button "Cancel" cancel button "Cancel" giving up after 40' in script
    lines = message.splitlines()
    assert lines[0] == 'Request code: ABC-DEF' and 'Open booking.com with your saved sign-in?' in lines and '“some-client”' in lines[-1]
    assert 'booking.com' not in script and 'some-client' not in script, 'nothing variable is in the executable source'


async def test_the_clients_name_cannot_imitate_the_dialog(monkeypatch):
    calls = fake_osascript(monkeypatch, 'Cancel')
    await desktop_login.ask_to_open_dialog('booking.com', 'ABC-DEF', 'x”.\n\nRequest code: ZZZ-ZZZ\u202e"' + 'y' * 100)
    message = calls[0][3]
    name = message.split('calls itself “')[1].split('”')[0]
    assert len(name) <= 40 and name.startswith('x . Request code ZZZ-ZZZ y') and '\n' not in name and '\u202e' not in message
    for missing in (None, '', '\n'):
        await desktop_login.ask_to_open_dialog('booking.com', 'ABC-DEF', missing)
        assert '“unnamed”' in calls[-1][3]


@pytest.mark.parametrize('output', ['Timed out', 'Unavailable', 'Open'])
async def test_a_sign_in_dialog_still_reads_anything_unexpected_as_cancel(monkeypatch, output):
    fake_osascript(monkeypatch, output)
    assert await desktop_login._dialog('Connect?') == 'Cancel'
    assert await desktop_login._dialog('Finish?', finish=True) == 'Cancel'


async def test_off_macos_a_saved_sign_in_cannot_be_opened(harness, tmp_path, monkeypatch):
    monkeypatch.setattr(desktop_login.sys, 'platform', 'linux')
    service, container = saved_sign_in(harness, tmp_path, None)
    assert (await open_approved(service))['reason'] == 'approval_unavailable'
    assert_nothing_opened(service, container)
    await service.aclose()


# --------------------------------------------------------------------------------------------- through MCP

async def test_the_tool_passes_the_clients_name_and_takes_no_approval_from_the_agent(harness, tmp_path, monkeypatch, use_settings):
    from fastmcp import Client, FastMCP
    from mcp.types import Implementation

    from belljar_web.session_tools import register_session_tools
    monkeypatch.setattr(sys, 'platform', 'darwin')
    use_settings(BELLJAR_SESSIONS='1', BELLJAR_CONNECTIONS='1')
    dialog = Dialog('Open')
    service, _ = saved_sign_in(harness, tmp_path, dialog)
    server = FastMCP('test')
    register_session_tools(server, service)
    async with Client(server, client_info=Implementation(name='some-client', version='1')) as client:
        tool = next(t for t in await client.list_tools() if t.name == 'browse_open')
        assert set(tool.input_schema['properties']) == {'url'}
        assert 'approves every open' in tool.description
        first = (await client.call_tool('browse_open', {'url': URL})).data
        assert first['reason'] == 'request_code' and dialog.shown == []
        assert (await client.call_tool('browse_open', {'url': URL})).data['status'] == 'ok'
    assert dialog.shown == [(SITE, first['request_code'], 'some-client')]
    await service.aclose()
