"""Tests for Rung 2 native macOS secret prompt (login ladder addendum section 3 & AC 74, 75, 88-94)."""

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from belljar_web import guards, secret_prompt
from belljar_web.session_limits import SecretPromptLimits
from belljar_web.session_tools import (
    SessionService,
    actions_json_schema,
    validate_actions,
)

sys.path.insert(0, str(Path(__file__).parent))
from test_session_tools import Fake, FakeDocker, node, snap

ROOT = Path(__file__).resolve().parents[1]
URL = "https://shop.example/login"


LOGIN = snap([
    node("e1", "input", "textbox", "Email", input_type="email", form=1, autocomplete="username"),
    node("e2", "input", "textbox", "Password", input_type="password", form=1,
         autocomplete="current-password", sensitive_prefilter=True),
    node("e3", "button", "button", "Sign in", input_type="submit", form=1, submit=True),
], url=URL)

OTP = snap([
    node("e5", "input", "textbox", "Verification code", input_type="text", form=1,
         autocomplete="one-time-code", sensitive_prefilter=True),
    node("e6", "button", "button", "Verify", input_type="submit", form=1, submit=True),
], url="https://shop.example/otp", doc=2)

HOME = snap([node("e9", "a", "link", "My bookings", href="https://shop.example/bookings")],
            url="https://shop.example/account", doc=3)


class FakePrompt:
    def __init__(self, outcome="ok", value="S3cr3t-Pass"):
        self.outcome = outcome
        self.value = value
        self.closed = False
        self.gate = asyncio.get_running_loop().create_future()

    def resolve(self, outcome=None, value=None):
        if outcome is not None:
            self.outcome = outcome
        if value is not None:
            self.value = value
        if not self.gate.done():
            self.gate.set_result(True)

    async def wait(self):
        await self.gate
        if self.outcome == "ok":
            from belljar_web.secret_file import Secret
            return "ok", Secret(self.value.encode("utf-8"))
        return self.outcome, None

    async def close(self):
        self.closed = True
        if not self.gate.done():
            self.gate.set_result(False)


@pytest.fixture
def harness(tmp_path, monkeypatch):
    from belljar_web import online
    from belljar_web.session import SessionManager
    from belljar_web.session_limits import ShelfLife
    from belljar_web.session_tools import make_hooks

    monkeypatch.setattr(online, "pinned_image", lambda: "sha256:" + "0" * 64)

    def build(*, opened=LOGIN, script=(), prompt_factory=None, wait_s=1.0, limits=None):
        container = Fake(opened, script)

        async def spawn(_command):
            return container

        manager = SessionManager(
            spawn=spawn,
            docker=FakeDocker(),
            hooks=make_hooks(),
            lock_path=tmp_path / "session.lock",
            limits=ShelfLife(wall_s=300, idle_s=120),
        )
        prompts = []

        async def starter(message, ttl_s):
            p = prompt_factory(message, ttl_s) if prompt_factory else FakePrompt()
            if prompt_factory is None:
                p.resolve()
            prompts.append((message, ttl_s, p))
            return p

        service = SessionService(
            manager,
            secret_prompt_enabled_flag=True,
            secret_prompt_starter=starter,
            secret_prompt_wait_s=wait_s,
            secret_prompt_limits=limits,
        )
        return service, container, prompts

    return build


def test_secret_prompt_adds_one_action_type():
    off = actions_json_schema(handoff=False, secret_prompt=False)
    on = actions_json_schema(handoff=False, secret_prompt=True)
    off_types = [v["properties"]["type"]["const"] for v in off["items"]["oneOf"]]
    on_types = [v["properties"]["type"]["const"] for v in on["items"]["oneOf"]]
    assert "ask_secret" not in off_types
    assert on_types == off_types + ["ask_secret"]

    validated = validate_actions([{"type": "ask_secret", "decision_id": "d_" + "A" * 20, "ref": "e2"}],
                                 secret_prompt=True)
    assert validated[0]["type"] == "ask_secret"
    with pytest.raises(Exception, match="only action"):
        validate_actions([{"type": "ask_secret", "decision_id": "d_" + "A" * 20, "ref": "e2"},
                          {"type": "scroll", "direction": "down"}], secret_prompt=True)


def test_flag_on_via_subprocess_adds_only_ask_secret_and_instructions():
    probe = (
        "import asyncio, json\n"
        "from belljar_web import server\n"
        "async def main():\n"
        # Asked of the server object itself: connecting a client would run the lifespan, which sweeps Docker.
        "    tools = await server.mcp.list_tools()\n"
        "    print(json.dumps({'instructions': server.mcp.instructions, 'tools': {t.name: t.parameters for t in tools}}))\n"
        "asyncio.run(main())\n"
    )
    if sys.platform != "darwin":
        pytest.skip('"prompt" is a macOS dialog: the setting is refused elsewhere')
    env = {k: v for k, v in os.environ.items() if not k.startswith("BELLJAR_")}
    env["BELLJAR_SESSIONS"] = "1"
    env["BELLJAR_LOGIN"] = "prompt"
    out = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, env=env, cwd=ROOT, check=True)
    data = json.loads(out.stdout.strip().splitlines()[-1])
    assert set(data["tools"]) == {"fetch", "web_search", "browse_open", "browse_act", "browse_close"}
    types = [v["properties"]["type"]["const"] for v in data["tools"]["browse_act"]["properties"]["actions"]["items"]["oneOf"]]
    assert "ask_secret" in types and "secret_prompt_available" in data["instructions"]


def test_prompt_text_uses_host_values_only_and_flags_idn():
    msg = secret_prompt.build_prompt_text("example.com", "https://xn--ccounts-0cd.example", "password", seen_before=False,
                                           request_code="ABC-DEF")
    assert "example.com" in msg
    assert "xn--ccounts-0cd.example" in msg and "[unusual characters]" in msg
    assert "You have not signed in to this site through Belljar before" in msg
    second = secret_prompt.build_prompt_text("example.com", "https://login.example.com", "otp", seen_before=True,
                                              request_code="ABC-DEF")
    assert "verification code" in second
    assert "You have not signed in to this site through Belljar before" not in second


def test_parse_secret_stdout_validation():
    status, secret = secret_prompt._parse_secret_stdout(b"__OK__\nCorrect-Horse-9\n")
    assert status == "ok" and secret is not None
    assert "Correct-Horse-9" not in repr(secret)
    secret.clear()
    assert secret_prompt._parse_secret_stdout(b"__CANCEL__\n") == ("cancel", None)
    assert secret_prompt._parse_secret_stdout(b"__UNAVAILABLE__\n") == ("unavailable", None)
    assert secret_prompt._parse_secret_stdout(b"__OK__\n\n") == ("invalid", None)
    assert secret_prompt._parse_secret_stdout(b"__OK__\nbad\x00secret\n") == ("invalid", None)
    assert secret_prompt._parse_secret_stdout(b"x" * 3000) == ("invalid", None)


def test_secret_prompt_limits_are_the_documented_constants():
    assert SecretPromptLimits() == SecretPromptLimits(prompts=6, prompts_per_origin=2, otp_prompts=3, ttl_s=120, declines=2)


async def test_ask_secret_happy_path_fills_and_scrubs(harness):
    echoed = snap([node("e9", "text", "text", "Welcome S3cr3t-Pass")], url="https://shop.example/welcome", doc=2)
    service, container, prompts = harness(opened=LOGIN, script=[{}, {"snapshot": echoed}, {"snapshot": HOME}])
    opened = await service.open(URL)
    assert opened["status"] == "needs_user_decision"
    d = opened["decision"]
    assert d["secret_prompt_available"] is True
    assert d["field_refs"] == {"username": "e1", "password": "e2"}

    sid = opened["session_id"]
    res = await service.act(sid, [{"type": "ask_secret", "decision_id": d["decision_id"], "ref": "e2"}])
    assert res["status"] == "ok"
    assert len(prompts) == 1 and "shop.example" in prompts[0][0]
    assert "S3cr3t-Pass" not in json.dumps(res)
    act_frame = container.acts()[0]
    assert act_frame["action"]["type"] == "type_secret" and "secret_b64" in act_frame["action"]

    submitted = await service.act(sid, [{"type": "click", "ref": "e3"}])
    assert submitted["status"] == "ok"
    assert "S3cr3t-Pass" not in json.dumps(submitted)
    assert service._states[sid].login == guards.LOGIN_COMPLETE
    await service.close(sid)


async def test_ask_secret_refusals_and_budgets(harness):
    service, _, _ = harness(
        opened=LOGIN,
        script=[{}, {}],
        limits=SecretPromptLimits(prompts=2, prompts_per_origin=1, otp_prompts=1, ttl_s=60, declines=2),
    )
    opened = await service.open(URL)
    sid, d = opened["session_id"], opened["decision"]

    # Username ref is refused
    bad_ref = await service.act(sid, [{"type": "ask_secret", "decision_id": d["decision_id"], "ref": "e1"}])
    assert bad_ref["status"] == "secret_prompt_refused" and bad_ref["refusal"] == "bad_decision"

    # First password prompt consumes per-origin cap (1)
    ok = await service.act(sid, [{"type": "ask_secret", "decision_id": d["decision_id"], "ref": "e2"}])
    assert ok["status"] == "ok"

    # Second password prompt on same origin hits prompt_limit
    d2 = service.decisions.issue(session_id=sid, reason="login", origin="https://shop.example",
                                field_refs={"password": "e2"})
    limited = await service.act(sid, [{"type": "ask_secret", "decision_id": d2["decision_id"], "ref": "e2"}])
    assert limited["status"] == "secret_prompt_refused" and limited["refusal"] == "prompt_limit"
    await service.close(sid)


async def test_ask_secret_active_wait_and_close_withdraws_prompt(harness):
    created = []

    def make_prompt(_msg, _ttl):
        p = FakePrompt()
        created.append(p)
        return p

    service, _, _ = harness(opened=LOGIN, prompt_factory=make_prompt, wait_s=0.05)
    opened = await service.open(URL)
    sid, d = opened["session_id"], opened["decision"]

    first = await service.act(sid, [{"type": "ask_secret", "decision_id": d["decision_id"], "ref": "e2"}])
    assert first["status"] == "secret_prompt_active"

    blocked_other = await service.act(sid, [{"type": "scroll", "direction": "down"}])
    assert blocked_other["status"] == "secret_prompt_active"

    await service.close(sid)
    assert created[0].closed is True


async def test_ask_secret_page_changed_discards_secret_unused(harness):
    created = []

    def make_prompt(_msg, _ttl):
        p = FakePrompt()
        created.append(p)
        return p

    service, container, _ = harness(opened=LOGIN, prompt_factory=make_prompt, wait_s=0.05)
    opened = await service.open(URL)
    sid, d = opened["session_id"], opened["decision"]

    pending = await service.act(sid, [{"type": "ask_secret", "decision_id": d["decision_id"], "ref": "e2"}])
    assert pending["status"] == "secret_prompt_active"

    # Mutate host snapshot to simulate a page change while prompt was open
    service._states[sid].adopt(guards.validate_snapshot(OTP) if hasattr(guards, "validate_snapshot")
                               else __import__("belljar_web.snapshot", fromlist=["validate_snapshot"]).validate_snapshot(OTP))
    created[0].resolve("ok", "NeverTypedSecret")
    res = await service.act(sid, [{"type": "ask_secret", "decision_id": d["decision_id"], "ref": "e2"}])
    assert res["status"] == "secret_prompt_refused" and res["refusal"] == "page_changed"
    assert container.acts() == []
    assert "NeverTypedSecret" not in json.dumps(res)
    await service.close(sid)


async def test_ask_secret_two_cancels_trigger_user_declined(harness):
    def cancel_prompt(_msg, _ttl):
        p = FakePrompt(outcome="cancel")
        p.resolve()
        return p

    service, _, _ = harness(
        opened=LOGIN,
        prompt_factory=cancel_prompt,
        limits=SecretPromptLimits(prompts=6, prompts_per_origin=3, otp_prompts=3, ttl_s=60, declines=2),
    )
    opened = await service.open(URL)
    sid, d = opened["session_id"], opened["decision"]

    r1 = await service.act(sid, [{"type": "ask_secret", "decision_id": d["decision_id"], "ref": "e2"}])
    assert r1["status"] == "secret_prompt_refused" and r1["refusal"] == "cancelled"

    d2 = service.decisions.issue(session_id=sid, reason="login", origin="https://shop.example",
                                field_refs={"password": "e2"})
    r2 = await service.act(sid, [{"type": "ask_secret", "decision_id": d2["decision_id"], "ref": "e2"}])
    assert r2["status"] == "secret_prompt_refused" and r2["refusal"] == "user_declined"
    await service.close(sid)
