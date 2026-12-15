"""Rung 2 native macOS secret-only prompt (login ladder addendum section 3).

Asks the user directly for a password or verification code via a fixed AppleScript
dialog, never passing the secret through argv, files, logs, exceptions, or MCP tool
results. The returned ``Secret`` is typed through the existing ``type_secret`` frame path.
"""

from __future__ import annotations

import asyncio
import contextlib
import unicodedata
from collections.abc import Awaitable, Callable

from . import handoff, secret_file
from .human_step import dialog_code_lines

_MAX_STDOUT_BYTES = 2048
_OK_PREFIX = "__OK__"
_CANCEL_TOKEN = "__CANCEL__"
_UNAVAILABLE_TOKEN = "__UNAVAILABLE__"

_SECRET_PROMPT_SCRIPT = """on run argv
try
set waitSeconds to item 2 of argv as integer
set response to display dialog (item 1 of argv) with title "Belljar sign-in" default answer "" with hidden answer buttons {"Cancel", "Sign in"} default button "Sign in" cancel button "Cancel" giving up after waitSeconds
if gave up of response then return "__CANCEL__"
return "__OK__" & linefeed & (text returned of response)
on error number errorNumber
if errorNumber is -128 then return "__CANCEL__"
return "__UNAVAILABLE__"
end try
end run"""


def build_prompt_text(site: str, origin: str, field_kind: str, *, seen_before: bool, request_code: str) -> str:
    """Build the dialog body solely from host-derived values (never page text or titles). The requesting agent's code
    comes first, above everything that comes from an address."""
    kind_label = "verification code" if field_kind == "otp" else "password"
    parsed = handoff.display_origin(origin)
    if parsed is not None:
        origin_line = f"{parsed['host']} ({parsed['unicode']})" if parsed["unicode"] else parsed["host"]
        if parsed["unusual"]:
            origin_line += " [unusual characters]"
    else:
        origin_line = origin or site
    lines = [
        dialog_code_lines(request_code),
        f"Sign in to {site}",
        f"Origin: {origin_line}",
        f"Enter your {kind_label} to fill this field.",
    ]
    if not seen_before:
        lines.append("You have not signed in to this site through Belljar before. Check the address.")
    lines.append("Nothing is stored or shown to the agent.")
    return "\n\n".join(lines)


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


def _parse_secret_stdout(raw: bytes) -> tuple[str, secret_file.Secret | None]:
    """Decode osascript stdout without letting secret bytes enter exception messages."""
    if len(raw) > _MAX_STDOUT_BYTES:
        return "invalid", None
    if raw.endswith(b"\r\n"):
        raw = raw[:-2]
    elif raw.endswith(b"\n"):
        raw = raw[:-1]
    try:
        text = raw.decode("utf-8", "strict")
    except UnicodeDecodeError:
        return "invalid", None
    if text == _CANCEL_TOKEN:
        return "cancel", None
    if text == _UNAVAILABLE_TOKEN:
        return "unavailable", None
    if text.startswith(_OK_PREFIX + "\r\n"):
        value = text[len(_OK_PREFIX) + 2:]
    elif text.startswith(_OK_PREFIX + "\n"):
        value = text[len(_OK_PREFIX) + 1:]
    else:
        return "unavailable", None
    if not value or len(value) > secret_file.MAX_SECRET_CHARS:
        return "invalid", None
    if any(unicodedata.category(c) in {"Cc", "Cf"} for c in value):
        return "invalid", None
    encoded = value.encode("utf-8")
    return "ok", secret_file.Secret(encoded)


class MacOSSecretPrompt:
    """One bounded AppleScript hidden-answer dialog."""

    def __init__(self, process: asyncio.subprocess.Process):
        self.process = process

    async def wait(self) -> tuple[str, secret_file.Secret | None]:
        assert self.process.stdout is not None
        chunks = bytearray()
        try:
            while len(chunks) <= _MAX_STDOUT_BYTES:
                part = await self.process.stdout.read(_MAX_STDOUT_BYTES + 1 - len(chunks))
                if not part:
                    break
                chunks.extend(part)
            await self.process.wait()
        except (OSError, UnicodeError):
            return "unavailable", None
        return _parse_secret_stdout(bytes(chunks))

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


async def start_macos_secret_prompt(message: str, ttl_s: int) -> MacOSSecretPrompt:
    process = await asyncio.create_subprocess_exec(
        "/usr/bin/osascript",
        "-e",
        _SECRET_PROMPT_SCRIPT,
        message,
        str(max(1, min(int(ttl_s), 300))),
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    return MacOSSecretPrompt(process)


PromptStarter = Callable[[str, int], Awaitable[object]]
