"""Opt-in macOS human-only login companion. No page/screenshot/typing API for agents."""
import asyncio
import contextlib
import json
import sys
import time
from collections import deque
from pathlib import Path

from . import config, guards, locks, runtime
from .connections import ConnectionError, ConnectionStore, connection_site
from .human_step import (
    BUSY_WINDOW_S,
    HUMAN_STEP_HINTS,
    UNAVAILABLE,
    HumanStepGate,
    dialog_code_lines,
    new_request_code,
)

REVOCATION_POLL_S = 0.25
# How long disconnect waits for every process holding the site's access to let go: a poll, a container kill (5 s)
# and `docker rm` (15 s).
DISCONNECT_WAIT_S = 25
ACCESS_STILL_IN_USE_HINT = (
    'The saved cookies are deleted and cannot be loaded or saved again, but another Belljar process has not confirmed that it closed '
    'the browser or sign-in window holding this site\'s access. Do NOT tell the user the access is removed. Call browse_disconnect '
    'again in a minute; the user can also revoke it in the website\'s own security settings.')
DISCONNECTING_HINT = 'This site is being disconnected right now. Try again in a moment.'
_REVOKED = object()

# The approval of one open of a saved sign-in. The dialog and its cleanup fit in 45 s, so that a client does not time out.
OPEN_DIALOG_S = 40
OPEN_APPROVAL_WAIT_S = 45
OPEN_REFUSALS_MAX = 2   # cancelled or unanswered dialogs in BUSY_WINDOW_S: after that the agent cannot make another appear
OPEN_REFUSAL_HINTS = {
    'approval_cancelled': 'The user chose Cancel. Nothing was opened. Do not ask again unless the user tells you to.',
    'approval_timeout': 'Nobody answered the dialog. Nothing was opened. Ask the user to tell you when they are at the Mac, then try once.',
    'approval_unavailable': 'The dialog could not be shown on this Mac. Nothing was opened. Tell the user, and do not retry.',
    'user_declined': 'The user cancelled or did not answer this dialog twice. Nothing was opened, and this server shows no more of '
                     'them for up to ten minutes. Tell the user, and do not retry.',
}
# Refusals of an open for which no dialog appeared: the request code the agent has shown is still good.
NO_OPEN_DIALOG_SHOWN = {*HUMAN_STEP_HINTS, 'user_declined', 'lock_unavailable'}


def _default_step_gate():
    directory = locks.user_lock_dir()
    return HumanStepGate(directory / 'human-step.lock', prepare=lambda: locks.private_dir(directory))


def _default_store():
    base = locks.app_dir(Path.home())
    settings = config.settings()
    return ConnectionStore(settings.connection_dir or base / 'connections',
                           settings.connection_key_file or base / 'keys' / 'connections.key')


class Connections:
    def __init__(self, store=None, *, login=None, ask_to_open=None, human_lock=None, steps=None):
        """``steps``: the server's own `HumanStepGate` (one per process, shared with the session tools)."""
        self.steps = steps or (HumanStepGate(human_lock) if human_lock else _default_step_gate())
        self.disconnect_wait_s = DISCONNECT_WAIT_S
        self._revision = None  # revocation value under which the last 'connected' result was saved
        self.store = store or _default_store()
        self.login = login or desktop_login
        self.ask_to_open = ask_to_open or ask_to_open_dialog
        self.open_dialog = None  # the task showing the approval dialog of one open, while there is one
        self._open_refusals = deque()  # when the user cancelled or did not answer one
        self.task = None
        self.cleanup_task = None
        self.site = None
        self.result = {'status': 'idle'}

    async def start(self):
        # Expiry is enforced on every use; remove expired encrypted records at startup and hourly.
        self.store.list()
        if self.cleanup_task is None:
            self.cleanup_task = asyncio.create_task(self._cleanup())

    async def _cleanup(self):
        while True:
            await asyncio.sleep(3600)
            with contextlib.suppress(ConnectionError):
                self.store.list()

    async def connect(self, url, request_code=None):
        if self.task is not None and not self.task.done():
            return {'status': 'session_busy'}
        decision = guards.evaluate_open(url)
        try:
            if decision.status != 'ok':
                raise ConnectionError()
            connection_site(decision.site)
        except ConnectionError:
            return {'status': 'blocked', 'reason': 'invalid_connection_site'}
        site = decision.site
        request_code = request_code or new_request_code()
        step, refusal = self._take_human_step()
        if refusal is not None:
            return refusal
        use = None
        try:
            use = self.store.hold(site)
            revision = self.store.revision(site) if use is not None else None
        except (ConnectionError, OSError):
            step.release()
            if use is not None:
                use.release()
            return {'status': 'unavailable', 'reason': 'connection_unavailable'}
        if use is None:
            step.release()
            return {'status': 'session_busy', 'hint': DISCONNECTING_HINT}
        step.attach(use)  # both last exactly as long as the sign-in task AND its window, however they end
        self.site = site
        self.result = {'status': 'login_pending', 'site': site, 'request_code': request_code,
                       'message': 'Complete sign-in in the separate Chrome window, then choose Use once or Remember in the Belljar dialog.'}
        windows = []
        self.task = asyncio.create_task(self._run(url, site, revision, request_code, windows))
        step.shown()

        def release(_task):
            # A cleanup that was itself interrupted leaves the window closing on its own: the step waits for it.
            open_windows = [w for w in windows if not w.done()]
            if open_windows:
                open_windows[0].add_done_callback(lambda _: step.release())
            else:
                step.release()

        self.task.add_done_callback(release)
        return self.status()

    def _take_human_step(self):
        """(step, None), or (None, the refusal to return)."""
        step, reason = self.steps.acquire()
        if step is not None:
            return step, None
        if reason == UNAVAILABLE:
            return None, {'status': 'unavailable', 'reason': 'lock_unavailable'}
        return None, {'status': 'unavailable', 'reason': reason, 'hint': HUMAN_STEP_HINTS[reason]}

    # -- approving one open of a saved sign-in ------------------------------------------------

    async def approve_open(self, site, revision, request_code, client_name):
        """Ask the user whether this one open may use the site's saved sign-in. None if they chose Open, else the refusal.

        The approval is this return value and is stored nowhere, so it cannot be reused or go stale."""
        if self._too_many_open_refusals():
            return self._open_refused('user_declined')
        step, refusal = self._take_human_step()
        if refusal is not None:
            return refusal
        dialog = self.open_dialog = asyncio.ensure_future(self.ask_to_open(site, request_code, client_name))
        dialog.add_done_callback(lambda _: step.release())  # not before the dialog has left the screen
        step.shown()
        self._open_refusals.append(time.monotonic())  # counted now, so that a client that gives up waiting counts too
        try:
            async with asyncio.timeout(OPEN_APPROVAL_WAIT_S):
                answer = await self._answer_unless_revoked(dialog, site, revision)
        except TimeoutError:
            answer = 'Timed out'
        except Exception:  # noqa: BLE001 - a dialog that fails approves nothing and shows no error detail
            answer = 'Unavailable'
        if answer not in ('Cancel', 'Timed out'):
            self._open_refusals.pop()
        if answer is _REVOKED:
            return {'status': 'unavailable', 'reason': 'disconnected'}
        if answer == 'Open':
            return None
        return self._open_refused({'Cancel': 'approval_cancelled', 'Timed out': 'approval_timeout'}.get(answer, 'approval_unavailable'))

    def _too_many_open_refusals(self):
        now = time.monotonic()
        while self._open_refusals and now - self._open_refusals[0] >= BUSY_WINDOW_S:
            self._open_refusals.popleft()
        return len(self._open_refusals) >= OPEN_REFUSALS_MAX

    @staticmethod
    def _open_refused(reason):
        return {'status': 'unavailable', 'reason': reason, 'hint': OPEN_REFUSAL_HINTS[reason]}

    # -- signing in ---------------------------------------------------------------------------

    async def _run(self, url, site, revision, request_code, windows):
        try:
            async with asyncio.timeout(600):
                window = asyncio.ensure_future(self.login(url, site, request_code))
                windows.append(window)
                result = await self._answer_unless_revoked(window, site, revision)
                if result is _REVOKED:
                    self.result = {'status': 'unavailable', 'reason': 'disconnected', 'site': site}
                    return
                if result is None:
                    self.result = {'status': 'cancelled', 'site': site}
                    return
                self.store.save(site, result['cookies'], remember=result['remember'], revision=revision)
                self._revision = revision
                # Cookie presence is not proof the server accepted authentication.
                self.result = {'status': 'connected', 'site': site, 'remembered': result['remember'],
                               'authentication_verified': False}
        except ConnectionError as exc:
            reason = {'no_site_cookies': 'no_site_cookies', 'revoked': 'disconnected'}.get(str(exc), 'desktop_login_failed')
            self.result = {'status': 'unavailable', 'reason': reason, 'site': site}
        except Exception:  # noqa: BLE001 - never expose browser errors, URLs or credential values
            self.result = {'status': 'unavailable', 'reason': 'desktop_login_failed', 'site': site}

    async def _answer_unless_revoked(self, window, site, revision):
        """What the user answered in `window`, or _REVOKED (window closed) if any process disconnects the site meanwhile."""
        try:
            while True:
                done, _ = await asyncio.wait({window}, timeout=REVOCATION_POLL_S)
                if self.store.revoked(site, revision):
                    return _REVOKED
                if done:
                    return window.result()
        finally:
            if not window.done():
                window.cancel()
                await asyncio.wait({window})  # its own cleanup closes the dialog and the Chrome process
            if not window.cancelled():
                window.exception()  # retrieved: a result we drop must not log what it carried

    def status(self):
        if self.result.get('status') == 'connected' and self.store.revoked(self.result['site'], self._revision):
            return {'status': 'idle'}  # disconnected by another process since
        return dict(self.result)

    def revoke(self, site):
        """Delete the saved access now: from here on no process can load or re-save it."""
        connection_site(site)
        self.store.disconnect(site)

    async def disconnect(self, site):
        try:
            self.revoke(site)
        finally:
            if self.site == site:
                await self._cancel_login()
                self.site = None
                self.result = {'status': 'idle'}
        if not await self._released(site):
            return {'status': 'unavailable', 'reason': 'access_still_in_use', 'site': site,
                    'hint': ACCESS_STILL_IN_USE_HINT}
        return {'status': 'disconnected', 'site': site}

    async def _released(self, site):
        """True once no process holds this site's access any more, False if that cannot be confirmed in time."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.disconnect_wait_s
        while self.store.in_use(site):
            if loop.time() >= deadline:
                return False
            await asyncio.sleep(0.1)
        return True

    async def _cancel_login(self):
        if self.task is not None:
            self.task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self.task
            self.task = None

    async def aclose(self):
        await self._cancel_login()
        if self.open_dialog is not None and not self.open_dialog.done():
            self.open_dialog.cancel()
            await asyncio.wait({self.open_dialog})
        if self.cleanup_task is not None:
            self.cleanup_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self.cleanup_task
            self.cleanup_task = None
        self.store.memory.clear()


class LoginProxy:
    """Public HTTPS only; pin every destination using the existing SSRF-safe dialer."""
    def __init__(self):
        self.tasks, self.count, self.wire_bytes = set(), 0, 0

    async def __aenter__(self):
        self.server = await asyncio.start_server(self._accept, '127.0.0.1', 0, limit=8192)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *args):
        self.server.close()
        await self.server.wait_closed()
        for task in list(self.tasks):
            task.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)

    async def _accept(self, reader, writer):
        from .network import Blocked
        from .online import open_public_connection
        task = asyncio.current_task()
        self.tasks.add(task)
        upstream = None
        try:
            self.count += 1
            if self.count > 400 or len(self.tasks) > 128:
                return
            async with asyncio.timeout(600):
                header = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 5)
                first = header.split(b'\r\n', 1)[0].decode('ascii').split(' ')
                if len(first) != 3 or first[0] != 'CONNECT' or first[2] != 'HTTP/1.1':
                    return
                host, port = first[1].rsplit(':', 1)
                if port != '443' or guards.normalize_host(host) != host or guards.host_category(host) == 'payment':
                    return
                remote, upstream = await open_public_connection(host, 443)
                writer.write(b'HTTP/1.1 200 Connection established\r\n\r\n')
                await writer.drain()
                async def copy(source, dest):
                    while chunk := await source.read(32768):
                        self.wire_bytes += len(chunk)
                        if self.wire_bytes > 120_000_000:
                            raise ConnectionError()
                        dest.write(chunk)
                        await dest.drain()
                copies = [asyncio.create_task(copy(reader, upstream)), asyncio.create_task(copy(remote, writer))]
                try:
                    await asyncio.wait(copies, return_when=asyncio.FIRST_COMPLETED)
                finally:
                    for child in copies:
                        child.cancel()
                    await asyncio.gather(*copies, return_exceptions=True)
        except (OSError, ValueError, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, Blocked):
            pass
        finally:
            if upstream is not None:
                upstream.close()
            writer.close()
            self.tasks.discard(task)


async def _stop(proc):
    if proc.returncode is None:
        with contextlib.suppress(ProcessLookupError):
            proc.terminate()
        try:
            await asyncio.wait_for(proc.wait(), 5)
        except TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            await proc.wait()
        except BaseException:  # cancelled while waiting: it must not stay on screen
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            raise


async def _dialog(message, *, finish=False):
    answer = await _show_dialog(message, ('Cancel', 'Use once', 'Remember') if finish else ('Cancel', 'Connect'),
                                default='Use once' if finish else 'Connect', seconds=580)
    return answer if answer in {'Connect', 'Use once', 'Remember'} else 'Cancel'


async def _show_dialog(message, buttons, *, default, seconds):
    """The button the user chose, 'Timed out', or 'Unavailable' if macOS could not show the dialog."""
    # Fixed AppleScript; untrusted site/URL never interpolated into executable source.
    button_list = ', '.join(f'"{button}"' for button in buttons)
    script = ('on run argv\n'
              'try\n'
              f'set response to display dialog (item 1 of argv) with title "Belljar connection" buttons {{{button_list}}} '
              f'default button "{default}" cancel button "Cancel" giving up after {seconds}\n'
              'if gave up of response then return "Timed out"\n'
              'return button returned of response\n'
              'on error number errorNumber\n'
              'if errorNumber is -128 then return "Cancel"\n'
              'return "Unavailable"\n'
              'end try\nend run')
    proc = await asyncio.create_subprocess_exec('/usr/bin/osascript', '-e', script, message,
                                              stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    try:
        output, _ = await proc.communicate()
        answer = output.decode().strip()
        return answer if answer in {*buttons, 'Timed out'} else 'Unavailable'
    finally:
        await _stop(proc)


async def ask_to_open_dialog(site, request_code, client_name):
    if sys.platform != 'darwin':
        raise ConnectionError('unsupported_desktop')
    # Cancel is the default: a Return meant for another window must not approve.
    return await _show_dialog(f'{dialog_code_lines(request_code)}\n\n'
                              f'Open {site} with your saved sign-in?\n\n'
                              'The agent can read any page of this website as you, until its session closes. '
                              'Buttons and forms stay blocked.\n\n'
                              f'The app asking calls itself “{_plain_name(client_name)}”. Belljar cannot check that name.',
                              ('Cancel', 'Open'), default='Cancel', seconds=OPEN_DIALOG_S)


def _plain_name(client_name):
    """The client chose this name: one short line with no quotes or colons, so it cannot imitate the rest of the dialog."""
    name = ''.join(ch if ch.isalnum() or ch in '._-' else ' ' for ch in client_name or '')
    return ' '.join(name.split())[:40] or 'unnamed'


async def desktop_login(url, site, request_code):
    if sys.platform != 'darwin':
        raise ConnectionError('unsupported_desktop')
    choice = await _dialog(f'{dialog_code_lines(request_code)}\n\n'
                          f'Connect {site}?\n\nA separate Chrome window will open for you to sign in. '
                          'Google sign-in is allowed. Your everyday Chrome profile is never used. '
                          'The agent gets only this website\'s cookies, with read-only browsing. '
                          'Do not make purchases in the login window.')
    if choice != 'Connect':
        return None
    root = runtime.WORK
    async with LoginProxy() as proxy:
        proc = await asyncio.create_subprocess_exec('node', str(root / 'scripts' / 'desktop-login.cjs'),
            cwd=root, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL, limit=110_000)
        try:
            config = {'url': url, 'site': site, 'proxy': f'http://127.0.0.1:{proxy.port}',
                      'deny': guards.deny_hosts_payload()}
            proc.stdin.write(json.dumps(config).encode() + b'\n')
            await proc.stdin.drain()
            ready = await asyncio.wait_for(proc.stdout.readline(), 75)
            if ready != b'{"status":"ready"}\n':
                raise ConnectionError()
            choice = await _dialog(f'{dialog_code_lines(request_code)}\n\n'
                                   f'Finish signing in to {site} in the separate Chrome window. '
                                   'Switch to Chrome if needed, and return here when finished.\n\n'
                                   'Use once keeps access until this MCP exits (up to 7 days). '
                                   'Remember stores this site\'s encrypted cookies for up to 7 days. '
                                   'Google cookies and passwords are not saved.\n\n'
                                   'Choose only after the website confirms you are signed in.', finish=True)
            if choice == 'Cancel':
                return None
            proc.stdin.write(b'export\n')
            await proc.stdin.drain()
            payload = await asyncio.wait_for(proc.stdout.readline(), 10)
            if len(payload) > 100_000:
                raise ConnectionError()
            result = json.loads(payload)
            await asyncio.wait_for(proc.wait(), 10)
            if proc.returncode != 0:
                raise ConnectionError()
            return {'cookies': result['cookies'], 'remember': choice == 'Remember'}
        finally:
            await _stop(proc)
