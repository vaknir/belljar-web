"""Native macOS handoff delivery: the model and approval prompt never receive the capability URL."""

import asyncio
import importlib
import os
import subprocess
import sys
from types import SimpleNamespace

import pytest

from belljar_web.handoff_native import (
    HANDOFF_NATIVE_MESSAGE,
    NativeHandoffDelivery,
    native_handoff_enabled,
)


class FakePrompt:
    def __init__(self):
        self.choice = asyncio.get_running_loop().create_future()
        self.closed = False

    async def wait(self):
        return await self.choice

    async def close(self):
        self.closed = True
        if not self.choice.done():
            self.choice.cancel()


def test_native_handoff_is_always_on_for_macos_and_only_there():
    """No setting turns it off: the native prompt is what keeps the capability URL out of the model's context."""
    assert native_handoff_enabled(platform='darwin') is True
    assert native_handoff_enabled(platform='linux') is False


async def test_native_delivery_keeps_the_url_out_of_the_result_and_prompt_until_the_user_opens_it():
    prompt = FakePrompt()
    prompts = []
    opened = []
    cancelled = []

    async def start_prompt(message, expires_s):
        prompts.append((message, expires_s))
        return prompt

    async def open_url(url):
        opened.append(url)
        return True

    async def cancel():
        cancelled.append(True)

    delivery = NativeHandoffDelivery(on_cancel=cancel, start_prompt=start_prompt, open_url=open_url,
                                     startup_grace_s=0)
    info = SimpleNamespace(url='http://127.0.0.1:48123/h/TOP_SECRET_TOKEN', expires_s=295,
                           request_code='ABC-DEF')
    fields = await delivery.deliver(info, reason='captcha', origin='https://shop.example')

    assert fields == {'delivery': 'native', 'message': HANDOFF_NATIVE_MESSAGE}
    assert 'url' not in fields and 'TOP_SECRET_TOKEN' not in repr(fields)
    assert prompts and prompts[0][1] == 295
    assert 'human verification' in prompts[0][0] and 'https://shop.example' in prompts[0][0]
    assert 'Done — continue' in prompts[0][0]
    assert 'TOP_SECRET_TOKEN' not in prompts[0][0]
    assert opened == [] and cancelled == []

    prompt.choice.set_result('open')
    await asyncio.sleep(0)
    await asyncio.sleep(0)
    assert opened == [info.url] and cancelled == []
    await delivery.finish()


async def test_cancel_or_late_native_failure_ends_the_handoff_without_exposing_the_url():
    for choice in ('cancel', 'unavailable'):
        prompt = FakePrompt()
        cancelled = []

        async def start_prompt(_message, _expires_s, selected_prompt=prompt):
            return selected_prompt

        async def cancel(selected=cancelled):
            selected.append(True)

        delivery = NativeHandoffDelivery(on_cancel=cancel, start_prompt=start_prompt,
                                         open_url=lambda _url: None, startup_grace_s=0)
        await delivery.deliver(SimpleNamespace(url='http://127.0.0.1/h/secret', expires_s=60, request_code='ABC-DEF'),
                               reason='login', origin='https://accounts.example')
        prompt.choice.set_result(choice)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        assert cancelled == [True]
        await delivery.finish()


async def test_an_immediate_prompt_failure_raises_so_the_session_can_fall_back_to_the_link():
    async def unavailable(_message, _expires_s):
        prompt = FakePrompt()
        prompt.choice.set_result('unavailable')
        return prompt

    delivery = NativeHandoffDelivery(start_prompt=unavailable, startup_grace_s=0.05)
    with pytest.raises(RuntimeError, match='native handoff unavailable'):
        await delivery.deliver(SimpleNamespace(url='http://127.0.0.1/h/secret', expires_s=60, request_code='ABC-DEF'),
                               reason='sso', origin='https://app.example')


async def test_finish_withdraws_a_pending_prompt_and_does_not_cancel_the_handoff():
    prompt = FakePrompt()
    cancelled = []

    async def start_prompt(_message, _expires_s):
        return prompt

    async def cancel():
        cancelled.append(True)

    delivery = NativeHandoffDelivery(on_cancel=cancel, start_prompt=start_prompt,
                                     open_url=lambda _url: None, startup_grace_s=0)
    await delivery.deliver(SimpleNamespace(url='http://127.0.0.1/h/secret', expires_s=60, request_code='ABC-DEF'),
                           reason='otp', origin='https://app.example')
    await delivery.finish()
    await asyncio.sleep(0)
    assert prompt.closed is True and cancelled == []


@pytest.mark.skipif(sys.platform != "darwin" or not os.path.exists("/usr/bin/osacompile"), reason="needs macOS osacompile")
@pytest.mark.parametrize("module, name", [("belljar_web.handoff_native", "_PROMPT_SCRIPT"),
                                          ("belljar_web.secret_prompt", "_SECRET_PROMPT_SCRIPT")])
def test_the_native_dialog_scripts_compile(tmp_path, module, name):
    """Compiled, never run: nothing is drawn. A script that does not compile makes every native dialog 'unavailable'
    (AppleScript allows one `on error` clause per `try`; two of them shipped once and no dialog could ever open)."""
    script = getattr(importlib.import_module(module), name)
    compiled = tmp_path / "dialog.scpt"
    done = subprocess.run(["/usr/bin/osacompile", "-o", str(compiled), "-e", script], capture_output=True, timeout=30, check=False)
    assert done.returncode == 0 and compiled.exists(), done.stderr.decode(errors="replace")
