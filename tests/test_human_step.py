"""Which agent is asking, and how hard an agent may try: the per-session request code on every human step, the bounds on
`human_step_busy`, the quiet period between two agents, and a step that is never freed while a dialog may still be up.

Two `SessionService`s over one lock directory stand in for two server processes, as in test_two_agents.py.
"""

# ruff: noqa: F811 - the two `harness` fixtures are imported from the modules that define them

import asyncio
import inspect
import json
import re
import signal
import sys

import pytest
from test_secret_prompt import LOGIN as PROMPT_LOGIN
from test_secret_prompt import FakePrompt
from test_secret_prompt import harness as prompt_harness  # noqa: F401 - fixture
from test_session_tools import (
    CAPTCHA_PAGE,
    URL,
    Fake,
    FakeCtx,
    begin,
    handoff_service,
    harness,  # noqa: F401 - fixture
    reason_action,
)

from belljar_web import (
    desktop_login,
    handoff_native,
    human_step,
    locks,
    secret_prompt,
    session_tools,
)
from belljar_web.connections import ConnectionStore
from belljar_web.desktop_login import Connections
from belljar_web.session_tools import ElicitationDelivery

CODE = re.compile(r'(?<![A-Za-z0-9-])[A-HJKMNP-Z2-9]{3}-[A-HJKMNP-Z2-9]{3}(?![A-Za-z0-9-])')


async def until(predicate, timeout=5.0):
    async with asyncio.timeout(timeout):
        while not predicate():
            await asyncio.sleep(0.01)


def step_free(directory) -> bool:
    lease = locks.try_lock(directory / 'human-step.lock')
    if lease is None:
        return False
    lease.release()
    return True


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def fresh_containers(service, page):
    async def spawn(_command):
        return Fake(page, ())

    service.manager._spawn = spawn


def ask(opened):
    decision = opened['decision']
    return [{'type': 'ask_secret', 'decision_id': decision['decision_id'], 'ref': decision['field_refs']['password']}]


# ------------------------------------------------------------------------------------------- the request code

def test_a_code_is_random_readable_and_takes_no_input():
    codes = {human_step.new_request_code() for _ in range(500)}
    assert len(codes) == 500 and all(CODE.fullmatch(c) for c in codes)
    assert not any(ch in code for code in codes for ch in '0O1IL')
    assert not inspect.signature(human_step.new_request_code).parameters, 'nothing a page or an agent says can reach it'


async def test_the_agent_gets_its_code_before_any_prompt_and_the_dialog_shows_the_same_one(prompt_harness):
    one, _, prompts = prompt_harness(opened=PROMPT_LOGIN)
    opened = await one.open(URL)
    decision = opened['decision']
    code = decision['request_code']
    assert CODE.fullmatch(code) and prompts == [], 'delivered while nothing is on screen yet'
    assert code in decision['message'] and 'BEFORE' in decision['message'] and 'this chat' in decision['message']
    await one.act(opened['session_id'], ask(opened))
    dialog = prompts[0][0]
    assert CODE.findall(dialog) == [code], dialog
    assert dialog.startswith(f'Request code: {code}'), 'above everything derived from the address'
    assert 'Cancel' in dialog.split('\n\n')[0]
    await one.aclose()


async def test_two_sessions_have_different_codes_and_one_session_keeps_its_own(prompt_harness):
    one, _, _ = prompt_harness(opened=PROMPT_LOGIN)
    two, _, _ = prompt_harness(opened=PROMPT_LOGIN)
    a, b = await one.open(URL), await two.open(URL)
    assert a['decision']['request_code'] != b['decision']['request_code']
    again = await one.act(a['session_id'], [{'type': 'type', 'ref': 'e2', 'text': 'x'}])
    assert again['decision']['request_code'] == a['decision']['request_code']
    await one.close(a['session_id'])
    fresh_containers(one, PROMPT_LOGIN)
    renewed = await one.open(URL)
    assert renewed['decision']['request_code'] != a['decision']['request_code'], 'per session'
    await one.aclose()
    await two.aclose()


async def test_an_agent_cannot_supply_a_code(prompt_harness):
    service, _, _ = prompt_harness(opened=PROMPT_LOGIN)
    opened = await service.open(URL)
    forged = [dict(ask(opened)[0], request_code='AAA-AAA')]
    assert (await service.act(opened['session_id'], forged))['status'] == 'invalid_request'
    await service.aclose()


def test_every_dialog_text_builder_requires_a_code():
    with pytest.raises(TypeError):
        secret_prompt.build_prompt_text('shop.example', 'https://shop.example', 'password', seen_before=True)
    with pytest.raises(TypeError):
        handoff_native._prompt_text('login', 'https://shop.example')
    text = handoff_native._prompt_text('login', 'https://shop.example', 'ABC-DEF')
    assert text.startswith('Request code: ABC-DEF') and 'Cancel' in text.split('\n\n')[0]


async def test_the_native_handoff_dialog_the_viewer_and_the_link_message_show_the_code(harness):
    shown = []

    class Prompt:
        async def wait(self):
            await asyncio.Event().wait()

        async def close(self):
            pass

    async def start_prompt(message, expires_s):
        shown.append(message)
        return Prompt()

    native = handoff_native.NativeHandoffDelivery(start_prompt=start_prompt, startup_grace_s=0)
    async with handoff_service(harness, opened=CAPTCHA_PAGE, delivery=native) as (service, _, opened):
        sid = opened['session_id']
        code = opened['decision']['request_code']
        assert code in opened['decision']['message']
        started = await service.act(sid, [{'type': 'handoff', 'decision_id': opened['decision']['decision_id']}])
        assert started['handoff']['request_code'] == code
        assert CODE.findall(shown[0]) == [code]
        assert service._runs[sid].manager.boot_info()['request_code'] == code


async def test_the_url_delivery_viewer_page_carries_the_code(harness):
    import aiohttp

    async with handoff_service(harness, opened=CAPTCHA_PAGE) as (service, _, opened):
        code = opened['decision']['request_code']
        started = await begin(service, opened['session_id'], {'type': 'handoff', 'decision_id': opened['decision']['decision_id']})
        assert started['handoff']['request_code'] == code and 'request_code' in started['handoff']['message']
        async with aiohttp.ClientSession() as http, http.get(started['handoff']['url']) as response:
            page = await response.text()
        boot = json.loads(re.search(r'<script type="application/json" id="hv-boot">(.*?)</script>', page, re.DOTALL).group(1))
        assert boot['request_code'] == code


async def test_the_elicitation_message_shows_the_code(harness):
    ctx = FakeCtx()
    async with handoff_service(harness, opened=CAPTCHA_PAGE, delivery=ElicitationDelivery(ctx)) as (service, _, opened):
        code = opened['decision']['request_code']
        await begin(service, opened['session_id'], {'type': 'handoff', 'decision_id': opened['decision']['decision_id']})
        assert CODE.findall(ctx.calls[0]['message']) == [code]


@pytest.mark.parametrize('stage', ['connect', 'finish'])
async def test_the_desktop_sign_in_dialogs_show_the_code(monkeypatch, stage):
    messages = []

    async def dialog(message, *, finish=False):
        messages.append(message)
        return 'Cancel'

    monkeypatch.setattr(desktop_login, '_dialog', dialog)
    monkeypatch.setattr(desktop_login.sys, 'platform', 'darwin')
    if stage == 'connect':
        assert await desktop_login.desktop_login('https://booking.com/', 'booking.com', 'ABC-DEF') is None
        assert messages[0].startswith('Request code: ABC-DEF')
    else:
        source = inspect.getsource(desktop_login.desktop_login)
        assert source.count('dialog_code_lines(request_code)') == 2, 'both dialogs (the second needs a real Chrome to reach)'


def connected(service, tmp_path, started):
    async def login(url, site, request_code):
        started.append((site, request_code))
        await asyncio.Event().wait()

    service.connections = Connections(ConnectionStore(tmp_path / 'vault', tmp_path / 'keys' / 'key'), login=login,
                                      steps=service.human_steps)
    return service


async def test_a_cold_browse_connect_hands_out_the_code_first_and_opens_nothing(harness, tmp_path):
    started = []
    service = connected(harness()[0], tmp_path, started)
    first = await service.connect('https://booking.com/')
    assert (first['status'], first['reason'], first['site']) == ('needs_user_decision', 'request_code', 'booking.com'), first
    code = first['request_code']
    assert CODE.fullmatch(code) and code in first['message'] and 'again' in first['message']
    await asyncio.sleep(0.05)
    assert started == [] and step_free(tmp_path) and service.connections.task is None
    second = await service.connect('https://booking.com/')
    assert (second['status'], second['request_code']) == ('login_pending', code)
    await until(lambda: started)
    assert started == [('booking.com', code)]
    await service.disconnect('booking.com')
    assert (await service.connect('https://booking.com/'))['request_code'] != code, 'one code per sign-in request'
    await service.aclose()


async def test_the_code_of_a_login_decision_is_the_code_of_the_desktop_window(prompt_harness, tmp_path):
    started = []
    service, _, _ = prompt_harness(opened=PROMPT_LOGIN)
    connected(service, tmp_path, started)
    opened = await service.open(URL)
    code = opened['decision']['request_code']
    assert opened['decision']['desktop_login_available'] and code in opened['decision']['message']
    await service.close(opened['session_id'])
    assert (await service.connect(URL))['status'] == 'login_pending'
    await until(lambda: started)
    assert started == [('shop.example', code)]
    await service.aclose()


async def test_an_invalid_connection_site_is_still_refused_outright(harness, tmp_path):
    service = connected(harness()[0], tmp_path, [])
    for url in ('https://accounts.google.com/', 'http://booking.com/', 'https://127.0.0.1/'):
        assert (await service.connect(url))['status'] == 'blocked', url
    assert not service._connect_codes
    await service.aclose()


async def test_a_busy_refusal_never_shows_anything_of_the_other_agent(prompt_harness, tmp_path):
    a, _, _ = prompt_harness(opened=PROMPT_LOGIN, prompt_factory=lambda *_: FakePrompt(), wait_s=0.05)
    b, _, _ = prompt_harness(opened=PROMPT_LOGIN, wait_s=0.05)
    a_opened, b_opened = await a.open(URL), await b.open(URL)
    await a.act(a_opened['session_id'], ask(a_opened))
    refused = await b.act(b_opened['session_id'], ask(b_opened))
    a_code = a_opened['decision']['request_code']
    assert refused['refusal'] == 'human_step_busy' and a_code not in json.dumps(refused)
    assert a_code.encode() not in (tmp_path / 'human-step.lock').read_bytes()
    await a.aclose()
    await b.aclose()


# ------------------------------------------------------------------------------- busy is not a free retry signal

@pytest.fixture
def no_cooldown(monkeypatch):
    monkeypatch.setattr(human_step, 'BUSY_COOLDOWN_S', 0)
    monkeypatch.setattr(human_step, 'QUIET_S', 0)


def test_the_bounds_are_small_and_on():
    assert 1 <= human_step.BUSY_BUDGET_PER_SESSION <= 3 <= human_step.BUSY_BUDGET_PER_PROCESS <= 6
    assert human_step.BUSY_WINDOW_S >= 600 and human_step.BUSY_COOLDOWN_S >= 30 and human_step.QUIET_S >= 20


async def test_a_session_that_keeps_hitting_a_busy_step_loses_human_steps(harness, tmp_path, no_cooldown):
    holder = locks.try_lock(tmp_path / 'human-step.lock')
    async with handoff_service(harness, opened=CAPTCHA_PAGE) as (service, container, opened):
        sid = opened['session_id']
        ticket = reason_action(service, sid, 'captcha')
        seen = [(await service.act(sid, [ticket]))['refusal'] for _ in range(3)]
        assert seen == ['human_step_busy'] * 3
        holder.release()  # free now, and it must not help
        refused = await service.act(sid, [ticket])
        assert (refused['status'], refused['refusal']) == ('handoff_refused', 'human_step_limit')
        assert refused['hint'] == session_tools.HUMAN_STEP_HINTS['human_step_limit']
        assert not [f for f in container.frames if f['op'] == 'hv_start'] and step_free(tmp_path)
        again = await service.act(sid, [{'type': 'scroll', 'direction': 'down'}])
        assert 'handoff_available' not in (again.get('decision') or {}), 'and it is no longer offered'


async def test_the_limit_survives_closing_and_reopening_the_session(harness, tmp_path, no_cooldown, monkeypatch):
    clock = Clock()
    holder = locks.try_lock(tmp_path / 'human-step.lock')
    service, _ = harness(opened=CAPTCHA_PAGE, handoff=True)
    service._delivery = session_tools.UrlDelivery()
    service.human_steps.clock = clock
    fresh_containers(service, CAPTCHA_PAGE)
    seen = []
    for _ in range(3):
        opened = await service.open(URL)
        sid = opened['session_id']
        ticket = reason_action(service, sid, 'captcha')
        seen += [(await service.act(sid, [ticket]))['refusal'] for _ in range(3)]
        await service.close(sid)
    assert seen == ['human_step_busy'] * human_step.BUSY_BUDGET_PER_PROCESS + ['human_step_limit'] * 3, seen
    holder.release()
    clock.now += human_step.BUSY_WINDOW_S + 1
    opened = await service.open(URL)
    sid = opened['session_id']
    assert (await service.act(sid, [reason_action(service, sid, 'captcha')]))['status'] == 'handoff_active'
    await service.close(sid)


async def test_after_a_busy_refusal_the_step_cannot_be_grabbed_for_a_cooldown(harness, tmp_path):
    clock = Clock()
    holder = locks.try_lock(tmp_path / 'human-step.lock')
    async with handoff_service(harness, opened=CAPTCHA_PAGE) as (service, _, opened):
        service.human_steps.clock = clock
        sid = opened['session_id']
        ticket = reason_action(service, sid, 'captcha')
        assert (await service.act(sid, [ticket]))['refusal'] == 'human_step_busy'
        holder.release()
        clock.now += human_step.BUSY_COOLDOWN_S - 1
        refused = await service.act(sid, [ticket])
        assert refused['refusal'] == 'human_step_busy', 'free, and still refused: asking does not show when it was freed'
        clock.now += 2
        assert (await service.act(sid, [ticket]))['status'] == 'handoff_active'


def test_only_another_process_waits_out_the_quiet_period(tmp_path):
    wall = Clock()
    path = tmp_path / 'human-step.lock'
    a = human_step.HumanStepGate(path, wall_clock=wall)
    b = human_step.HumanStepGate(path, wall_clock=wall)

    def attempt(gate):
        step, refusal = gate.acquire()
        if step is not None:
            step.release()
        return refusal

    never_shown, _ = a.acquire()
    never_shown.release()
    assert attempt(b) is None, 'a step that put nothing on screen starts no quiet period'

    shown, _ = a.acquire()
    shown.shown()
    shown.release()
    wall.now = path.stat().st_mtime
    assert attempt(a) is None, 'the same agent: a password and then its one-time code'
    assert attempt(b) == human_step.HUMAN_STEP_BUSY
    b._cooldown_until = float('-inf')
    wall.now += human_step.QUIET_S - 1
    assert attempt(b) == human_step.HUMAN_STEP_BUSY
    b._cooldown_until = float('-inf')
    wall.now += 2
    assert attempt(b) is None


def test_the_quiet_period_is_visible_to_a_real_other_process(tmp_path):
    import subprocess

    path = tmp_path / 'human-step.lock'
    mine = human_step.HumanStepGate(path)
    step, _ = mine.acquire()
    step.shown()
    step.release()
    child = subprocess.run([sys.executable, '-c', (
        'from belljar_web.human_step import HumanStepGate\n'
        f'step, refusal = HumanStepGate({str(path)!r}).acquire()\nprint(refusal)')], capture_output=True, text=True, check=True)
    assert child.stdout.strip() == 'human_step_busy', child.stdout


async def test_an_exhausted_session_is_not_offered_a_secret_prompt_and_gets_no_dialog(prompt_harness, tmp_path, no_cooldown):
    holder = locks.try_lock(tmp_path / 'human-step.lock')
    service, _, prompts = prompt_harness(opened=PROMPT_LOGIN)
    opened = await service.open(URL)
    sid = opened['session_id']
    for _ in range(3):
        assert (await service.act(sid, ask(opened)))['refusal'] == 'human_step_busy'
    holder.release()
    refused = await service.act(sid, ask(opened))
    assert (refused['status'], refused['refusal']) == ('secret_prompt_refused', 'human_step_limit') and prompts == []
    assert refused['hint'] == session_tools.HUMAN_STEP_HINTS['human_step_limit']
    assert service._states[sid].prompt_count == 0
    again = await service.act(sid, [{'type': 'type', 'ref': 'e2', 'text': 'x'}])
    assert 'secret_prompt_available' not in again['decision']
    await service.aclose()


async def test_desktop_sign_ins_are_bounded_too(harness, tmp_path, no_cooldown):
    holder = locks.try_lock(tmp_path / 'human-step.lock')
    started = []
    service = connected(harness()[0], tmp_path, started)
    await service.connect('https://booking.com/')
    reasons = [(await service.connect('https://booking.com/'))['reason'] for _ in range(8)]
    limit = human_step.BUSY_BUDGET_PER_PROCESS
    assert reasons == ['human_step_busy'] * limit + ['human_step_limit'] * (8 - limit)
    holder.release()
    assert (await service.connect('https://booking.com/'))['reason'] == 'human_step_limit' and started == []
    await service.aclose()


@pytest.mark.parametrize('kind', ['handoff', 'prompt', 'desktop'])
async def test_an_unusable_human_step_lock_is_a_fixed_refusal_with_no_path(harness, prompt_harness, tmp_path, kind):
    (tmp_path / 'human-step.lock').mkdir()
    if kind == 'handoff':
        async with handoff_service(harness, opened=CAPTCHA_PAGE) as (service, _, opened):
            sid = opened['session_id']
            result = await service.act(sid, [reason_action(service, sid, 'captcha')])
        assert (result['status'], result['refusal']) == ('handoff_refused', 'unavailable'), result
    elif kind == 'prompt':
        service, _, prompts = prompt_harness(opened=PROMPT_LOGIN)
        opened = await service.open(URL)
        result = await service.act(opened['session_id'], ask(opened))
        assert (result['status'], result['refusal']) == ('secret_prompt_refused', 'unavailable') and prompts == []
        await service.aclose()
    else:
        service = connected(harness()[0], tmp_path, [])
        await service.connect('https://booking.com/')
        result = await service.connect('https://booking.com/')
        assert (result['status'], result['reason']) == ('unavailable', 'lock_unavailable'), result
        await service.aclose()
    assert str(tmp_path) not in json.dumps(result)


# --------------------------------------------------------------- the step outlives every dialog that may be up

class StuckDialog:
    """A delivery whose withdrawal hangs and whose dialog is gone only when the test says so."""

    name = 'stuck'

    def __init__(self):
        self.gone = asyncio.Event()
        self.killed = 0

    async def deliver(self, info, *, reason, origin):
        return {'delivery': 'native', 'message': 'x'}

    async def finish(self):
        await asyncio.Event().wait()

    def kill(self):
        self.killed += 1

    async def ensure_closed(self):
        await self.gone.wait()


@pytest.mark.parametrize('end', ['expired', 'close', 'shutdown'])
async def test_a_hung_withdrawal_does_not_free_the_step(harness, tmp_path, monkeypatch, end):
    monkeypatch.setattr(session_tools, 'DELIVERY_FINISH_S', 0.2)
    dialog = StuckDialog()
    async with handoff_service(harness, opened=CAPTCHA_PAGE, delivery=dialog) as (service, _, opened):
        sid = opened['session_id']
        await begin(service, sid, {'type': 'handoff', 'reason': 'captcha'})
        if end == 'expired':
            await service._runs[sid].manager.end('expired')
        elif end == 'close':
            assert (await asyncio.wait_for(service.close(sid), 3))['status'] == 'closed', 'the call itself stays bounded'
        else:
            await asyncio.wait_for(service.aclose(), 3)
        await asyncio.sleep(0.6)
        assert dialog.killed >= 1 and not step_free(tmp_path), 'the dialog may still be on screen'
        dialog.gone.set()
        await until(lambda: step_free(tmp_path))


IGNORES_SIGTERM = ('import signal,sys,time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\n'
                   'sys.stdout.write("up\\n"); sys.stdout.flush()\ntime.sleep(60)')


async def stubborn_process():
    """Stands in for an osascript dialog that does not go away when asked."""
    process = await asyncio.create_subprocess_exec(sys.executable, '-c', IGNORES_SIGTERM,
                                                   stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    assert await process.stdout.readline() == b'up\n'
    return process


@pytest.mark.parametrize('module', [handoff_native, secret_prompt])
async def test_a_real_dialog_process_is_killed_and_reaped(module):
    process = await stubborn_process()
    prompt = (module.MacOSPrompt if module is handoff_native else module.MacOSSecretPrompt)(process)
    await asyncio.wait_for(prompt.ensure_closed(), 5)
    assert process.returncode == -signal.SIGKILL


async def test_a_hung_native_handoff_withdrawal_ends_with_a_dead_process_before_the_step_is_free(harness, tmp_path, monkeypatch):
    monkeypatch.setattr(session_tools, 'DELIVERY_FINISH_S', 0.2)

    async def hangs(_process):
        await asyncio.Event().wait()

    monkeypatch.setattr(handoff_native, '_stop_process', hangs)
    processes = []

    async def start_prompt(message, expires_s):
        processes.append(await stubborn_process())
        prompt = handoff_native.MacOSPrompt(processes[-1])
        prompt.wait = lambda: asyncio.Event().wait()  # the user has answered nothing
        return prompt

    native = handoff_native.NativeHandoffDelivery(start_prompt=start_prompt, startup_grace_s=0)
    try:
        async with handoff_service(harness, opened=CAPTCHA_PAGE, delivery=native) as (service, _, opened):
            sid = opened['session_id']
            await begin(service, sid, {'type': 'handoff', 'reason': 'captcha'})
            await service._runs[sid].manager.end('expired')
            await until(lambda: step_free(tmp_path))
            assert processes[0].returncode == -signal.SIGKILL, 'the step was free only after the dialog was dead'
    finally:
        for process in processes:
            if process.returncode is None:
                process.kill()


class SlowPrompt:
    """A dialog that records whether the step was still held when it was confirmed gone."""

    def __init__(self, directory, log):
        self.directory, self.log = directory, log
        self.closed = False
        self.answer = asyncio.get_running_loop().create_future()

    async def wait(self):
        return await asyncio.shield(self.answer)

    async def close(self):
        await self.ensure_closed()

    async def ensure_closed(self):
        if not self.closed:
            await asyncio.sleep(0.1)
            self.log.append(('gone', step_free(self.directory)))
            self.closed = True
        if not self.answer.done():
            self.answer.set_result('cancel')


@pytest.mark.parametrize('how', ['container_crash', 'close', 'shutdown'])
async def test_a_session_that_dies_while_the_handoff_dialog_is_starting_leaves_no_dialog(harness, tmp_path, monkeypatch, how):
    monkeypatch.setattr(session_tools, 'DELIVERY_FINISH_S', 0.2)  # the dialog takes LONGER than any call waits for it
    log, prompts = [], []
    starting, release = asyncio.Event(), asyncio.Event()

    async def start_prompt(message, expires_s):
        starting.set()
        await release.wait()
        prompts.append(SlowPrompt(tmp_path, log))
        return prompts[-1]

    native = handoff_native.NativeHandoffDelivery(start_prompt=start_prompt, startup_grace_s=0.05)
    async with handoff_service(harness, opened=CAPTCHA_PAGE, delivery=native) as (service, container, opened):
        sid = opened['session_id']
        action = reason_action(service, sid, 'captcha')
        call = asyncio.create_task(service.act(sid, [action]))
        await asyncio.wait_for(starting.wait(), 3)
        ending = None
        if how == 'container_crash':
            container.kill()
        else:
            ending = asyncio.create_task(service.close(sid) if how == 'close' else service.aclose())
        await asyncio.sleep(0.4)
        assert not step_free(tmp_path), 'a dialog is still on its way to the screen'
        release.set()
        started = await asyncio.wait_for(call, 5)
        dump = json.dumps(started)
        assert '/h/' not in dump and 'http://127.0.0.1' not in dump, 'a withdrawn dialog never falls back to a link in the result'
        if ending is not None:
            await asyncio.wait_for(ending, 15)
        await until(lambda: step_free(tmp_path))
        assert prompts[0].closed and log == [('gone', False)], log


async def test_a_handoff_that_ends_while_a_failed_delivery_is_cleaned_up_returns_no_link(harness):
    cleaning, release = asyncio.Event(), asyncio.Event()

    class FailsThenSlowToClean:
        async def deliver(self, info, *, reason, origin):
            raise RuntimeError('native prompt unavailable')

        async def finish(self):
            cleaning.set()
            await release.wait()

    async with handoff_service(harness, opened=CAPTCHA_PAGE, delivery=FailsThenSlowToClean()) as (service, _, opened):
        sid = opened['session_id']
        call = asyncio.create_task(service.act(sid, [reason_action(service, sid, 'captcha')]))
        await asyncio.wait_for(cleaning.wait(), 3)
        ending = asyncio.create_task(service._runs[sid].manager.end('expired'))
        await until(lambda: service._runs[sid].manager.finished)
        release.set()
        started = await asyncio.wait_for(call, 5)
        await asyncio.wait_for(ending, 5)
        dump = json.dumps(started)
        assert '/h/' not in dump and 'http://127.0.0.1' not in dump, dump
        assert started['handoff']['delivery'] == 'withdrawn', started


async def test_a_withdrawn_delivery_closes_a_late_dialog_and_never_acts_on_its_answer(tmp_path):
    from types import SimpleNamespace

    log, opened, release = [], [], asyncio.Event()

    async def start_prompt(message, expires_s):
        await release.wait()
        prompt = SlowPrompt(tmp_path, log)
        prompt.answer.set_result('open')  # the user clicks "Open handoff" at once
        return prompt

    async def open_url(url):
        opened.append(url)
        return True

    delivery = handoff_native.NativeHandoffDelivery(start_prompt=start_prompt, open_url=open_url, startup_grace_s=0.2)
    info = SimpleNamespace(url='http://127.0.0.1/h/x', expires_s=60, request_code='ABC-DEF')
    delivering = asyncio.create_task(delivery.deliver(info, reason='captcha', origin='https://shop.example'))
    await asyncio.sleep(0.05)
    delivery.withdraw()
    release.set()
    with pytest.raises(RuntimeError):
        await asyncio.wait_for(delivering, 3)
    assert opened == [] and [entry[0] for entry in log] == ['gone']


async def test_a_session_that_dies_while_the_secret_dialog_is_starting_leaves_no_dialog(prompt_harness, tmp_path):
    log, prompts = [], []
    starting, release = asyncio.Event(), asyncio.Event()
    service, container, _ = prompt_harness(opened=PROMPT_LOGIN, wait_s=5)

    async def starter(message, ttl_s):
        starting.set()
        await release.wait()
        prompts.append(SlowPrompt(tmp_path, log))
        return prompts[-1]

    service._prompt_starter = starter
    opened = await service.open(URL)
    sid = opened['session_id']
    call = asyncio.create_task(service.act(sid, ask(opened)))
    await asyncio.wait_for(starting.wait(), 3)
    container.kill()
    await until(lambda: sid not in service._states)
    assert not step_free(tmp_path)
    release.set()
    result = await asyncio.wait_for(call, 3)
    assert result['status'] == 'session_expired', result
    await until(lambda: step_free(tmp_path))
    assert prompts[0].closed and log == [('gone', False)] and not service._prompt_runs
    await service.aclose()


async def test_a_call_cancelled_while_the_prompt_is_being_finished_clears_the_secret(prompt_harness, monkeypatch):
    service, _, _ = prompt_harness(opened=PROMPT_LOGIN)
    waiting, answers = asyncio.Event(), []

    async def stuck(run):
        answers.append(run.task)
        waiting.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(service, '_step_freed', stuck)
    opened = await service.open(URL)
    call = asyncio.create_task(service.act(opened['session_id'], ask(opened)))
    await asyncio.wait_for(waiting.wait(), 3)
    outcome, secret = await asyncio.wait_for(asyncio.shield(answers[0]), 3)
    assert outcome == 'ok' and not secret.cleared
    call.cancel()
    with pytest.raises(asyncio.CancelledError):
        await call
    assert secret.cleared
    await service.aclose()


async def test_a_secret_dialog_that_cannot_be_confirmed_gone_keeps_the_step(prompt_harness, tmp_path):
    gone = asyncio.Event()

    class Unkillable(FakePrompt):
        async def close(self):
            raise OSError('cannot signal it')

        async def ensure_closed(self):
            if not gone.is_set():
                raise OSError('still there')

    service, _, _ = prompt_harness(opened=PROMPT_LOGIN, prompt_factory=lambda *_: Unkillable(), wait_s=0.05)
    opened = await service.open(URL)
    sid = opened['session_id']
    await service.act(sid, ask(opened))
    await asyncio.wait_for(service.close(sid), 20)
    await asyncio.sleep(0.5)
    assert not step_free(tmp_path)
    gone.set()
    await until(lambda: step_free(tmp_path), timeout=10)
    await service.aclose()


async def test_a_desktop_sign_in_cancelled_twice_keeps_the_step_until_its_window_is_closed(tmp_path):
    closing, closed = asyncio.Event(), asyncio.Event()
    started = []

    async def login(url, site, request_code):
        started.append(site)
        try:
            await asyncio.Event().wait()
        finally:
            closing.set()
            await closed.wait()

    connections = Connections(ConnectionStore(tmp_path / 'vault', tmp_path / 'keys' / 'key'), login=login,
                              human_lock=tmp_path / 'human-step.lock')
    await connections.connect('https://shop.example/')
    await until(lambda: started)
    connections.task.cancel()
    await asyncio.wait_for(closing.wait(), 2)
    connections.task.cancel()  # the cleanup wait itself is interrupted
    await asyncio.wait({connections.task}, timeout=2)
    assert connections.task.done() and not step_free(tmp_path), 'the window is still closing'
    assert connections.store.in_use('shop.example'), 'and it still holds the site'
    closed.set()
    await until(lambda: step_free(tmp_path) and not connections.store.in_use('shop.example'))


async def test_a_desktop_dialog_stopped_while_being_cancelled_is_still_killed(monkeypatch):
    process = await stubborn_process()
    stopping = asyncio.create_task(desktop_login._stop(process))
    await asyncio.sleep(0.2)
    stopping.cancel()
    with pytest.raises(asyncio.CancelledError):
        await stopping
    await asyncio.wait_for(process.wait(), 3)
    assert process.returncode == -signal.SIGKILL


async def test_shutdown_waits_for_the_withdrawal_of_a_session_that_had_already_died(harness, tmp_path):
    """Its run is forgotten by then. If the server exited first, nothing would be left to take the dialog down."""
    done = []

    class SlowWithdrawal(StuckDialog):
        async def finish(self):
            await asyncio.sleep(0.5)
            done.append('withdrawn')
            self.gone.set()

    async with handoff_service(harness, opened=CAPTCHA_PAGE, delivery=SlowWithdrawal()) as (service, container, opened):
        sid = opened['session_id']
        await begin(service, sid, {'type': 'handoff', 'reason': 'captcha'})
        container.kill()
        await until(lambda: sid not in service._runs)
        await asyncio.wait_for(service.aclose(), 5)
        assert done == ['withdrawn'] and step_free(tmp_path)
