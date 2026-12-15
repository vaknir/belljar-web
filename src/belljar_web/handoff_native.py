"""Native macOS delivery for local human handoffs.

The approval dialog receives only a fixed explanation and the already-validated
origin.  The capability URL is passed to ``/usr/bin/open`` only after the user
chooses Open handoff; it is never included in the dialog or model-visible result.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import sys
from collections.abc import Awaitable, Callable

from .human_step import dialog_code_lines

HANDOFF_NATIVE_MESSAGE = (
    "A macOS prompt was shown to the user. Do not ask for the link. Never ask for a password or code "
    "in chat. Call browse_act with the single action {\"type\":\"await_handoff\"}."
)
_STARTUP_GRACE_S = 0.5

_PROMPT_SCRIPT = """on run argv
try
set waitSeconds to item 2 of argv as integer
set response to display dialog (item 1 of argv) with title "Belljar handoff" buttons {"Cancel", "Open handoff"} default button "Open handoff" cancel button "Cancel" giving up after waitSeconds
if gave up of response then return "Cancel"
return button returned of response
on error number errorNumber
if errorNumber is -128 then return "Cancel"
return "Unavailable"
end try
end run"""


def native_handoff_enabled(*, platform: str | None = None) -> bool:
    """True on macOS, always: no setting turns the native prompt off (it keeps the link out of the model's context)."""
    return (sys.platform if platform is None else platform) == "darwin"


async def _stop_process(process: asyncio.subprocess.Process) -> None:
    if process.returncode is not None:
        return
    with contextlib.suppress(ProcessLookupError):
        process.terminate()
    try:
        await asyncio.wait_for(process.wait(), 3)
    except TimeoutError:
        with contextlib.suppress(ProcessLookupError):
            process.kill()
        await process.wait()


class MacOSPrompt:
    """One bounded AppleScript dialog. Its argument never contains the capability URL."""

    def __init__(self, process: asyncio.subprocess.Process):
        self.process = process

    async def wait(self) -> str:
        try:
            output, _ = await self.process.communicate()
        except (OSError, UnicodeError):
            return "unavailable"
        answer = output.decode("utf-8", "strict").strip()
        return {"Open handoff": "open", "Cancel": "cancel"}.get(answer, "unavailable")

    async def close(self) -> None:
        await _stop_process(self.process)

    def kill(self) -> None:
        if self.process.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                self.process.kill()

    async def ensure_closed(self) -> None:
        """Returns only once the dialog's process is dead AND reaped."""
        self.kill()
        await self.process.wait()


async def start_macos_prompt(message: str, expires_s: int) -> MacOSPrompt:
    process = await asyncio.create_subprocess_exec(
        "/usr/bin/osascript", "-e", _PROMPT_SCRIPT, message, str(max(1, min(int(expires_s), 600))),
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
    )
    return MacOSPrompt(process)


async def open_macos_url(url: str) -> bool:
    """Ask LaunchServices to open the capability in the user's default browser."""
    process = await asyncio.create_subprocess_exec(
        "/usr/bin/open", url, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        return await asyncio.wait_for(process.wait(), 10) == 0
    except TimeoutError:
        await _stop_process(process)
        return False


async def _call(value):
    return await value if inspect.isawaitable(value) else value


def _prompt_text(reason: str, origin: str | None, request_code: str) -> str:
    tasks = {
        "login": "sign in",
        "otp": "complete a verification-code step",
        "captcha": "complete human verification",
        "sso": "approve sign-in",
        "payment": "check the order and complete a payment yourself",
    }
    task = tasks.get(reason, "continue")
    site = origin or "the current site"
    done_label = ("I’m signed in — continue" if reason in {"login", "sso"}
                  else "I’ve paid — continue" if reason == "payment" else "Done — continue")
    return (
        f"{dialog_code_lines(request_code)}\n\n"
        f"Belljar needs you to {task} at {site}.\n\n"
        "Open the private handoff in your default browser? Only this handoff will be opened. "
        f"Return to the browser and choose “{done_label}” when you finish."
    )


class NativeHandoffDelivery:
    """Deliver a local handoff through a human-only macOS approval prompt."""

    name = "native"

    def __init__(
        self,
        *,
        on_cancel: Callable[[], Awaitable[object] | object] | None = None,
        start_prompt: Callable[[str, int], Awaitable[object]] = start_macos_prompt,
        open_url: Callable[[str], Awaitable[bool] | bool] = open_macos_url,
        startup_grace_s: float = _STARTUP_GRACE_S,
    ):
        self._on_cancel = on_cancel or (lambda: None)
        self._start_prompt = start_prompt
        self._open_url = open_url
        self._startup_grace_s = startup_grace_s
        self._prompt = None
        self._choice_task: asyncio.Task | None = None
        self._supervisor: asyncio.Task | None = None
        self._finished = False
        self._cancelling = False

    async def deliver(self, info, *, reason: str, origin: str | None) -> dict:
        self._prompt = await self._start_prompt(_prompt_text(reason, origin, info.request_code), info.expires_s)
        if self._finished:  # withdrawn while the dialog was starting: it must not stay on screen for a dead handoff
            await self._prompt.close()
            raise RuntimeError("native handoff withdrawn")
        self._choice_task = asyncio.create_task(self._prompt.wait())
        done, _ = await asyncio.wait({self._choice_task}, timeout=self._startup_grace_s)
        if done:
            outcome = self._choice_task.result()
            if outcome == "open" and await _call(self._open_url(info.url)) is True:
                pass
            elif outcome == "cancel":
                self._cancelling = True
                await _call(self._on_cancel())
                self._cancelling = False
            else:
                await self.finish()
                raise RuntimeError("native handoff unavailable")
        else:
            self._supervisor = asyncio.create_task(self._resolve(info.url))
            self._supervisor.add_done_callback(lambda task: task.cancelled() or task.exception())
        return {"delivery": "native", "message": HANDOFF_NATIVE_MESSAGE}

    async def _resolve(self, url: str) -> None:
        try:
            outcome = await self._choice_task
            if self._finished:
                return
            if outcome == "open" and await _call(self._open_url(url)) is True:
                return
            self._cancelling = True
            await _call(self._on_cancel())
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - native UI failures become a fixed cancellation, never error detail
            if not self._finished:
                self._cancelling = True
                with contextlib.suppress(Exception):
                    await _call(self._on_cancel())
        finally:
            self._cancelling = False

    def withdraw(self) -> None:
        """The handoff is over. Synchronous: a dialog that is still starting closes itself as soon as it exists."""
        self._finished = True

    def kill(self) -> None:
        kill = getattr(self._prompt, "kill", None)
        if kill is not None:
            kill()

    async def ensure_closed(self) -> None:
        """Returns only once no dialog of this delivery can be on screen."""
        if self._prompt is not None:
            await getattr(self._prompt, "ensure_closed", self._prompt.close)()

    async def finish(self) -> None:
        """Withdraw a prompt that outlived the handoff."""
        self.withdraw()
        if self._prompt is not None:
            with contextlib.suppress(Exception):
                await self._prompt.close()
        current = asyncio.current_task()
        for task in (self._supervisor, self._choice_task):
            if task is not None and task is not current and not task.done() and not self._cancelling:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task

