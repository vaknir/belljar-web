"""Child process for the SIGKILL test (AC 71): open a session, start a handoff, report where everything is, then wait to be killed."""

import asyncio
import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from session_harness import use_fixtures

from belljar_web.session import SessionManager
from belljar_web.session_limits import ShelfLife
from belljar_web.session_tools import SessionService, UrlDelivery, make_hooks

CAPTCHA = (Path(__file__).resolve().parent / 'fixtures/session/handoff_captcha.html').read_text()


async def main(lock_dir):
    with pytest.MonkeyPatch.context() as monkeypatch:
        use_fixtures(monkeypatch, {'/fx/hcaptcha': {'body': CAPTCHA}})
        manager = SessionManager(hooks=make_hooks(), lock_path=Path(lock_dir) / 'session.lock',
                                 limits=ShelfLife(wall_s=300, idle_s=120), handoff=True)
        # Link delivery, injected: on macOS the default would put a real dialog on the screen.
        service = SessionService(manager=manager, handoff=True, delivery=UrlDelivery())
        opened = await service.open('https://example.com/fx/hcaptcha')
        sid = opened['session_id']
        decision = service.decisions.issue(session_id=sid, reason='captcha', origin='https://example.com', handoff_available=True)
        started = await service.act(sid, [{'type': 'handoff', 'decision_id': decision['decision_id']}])
        print(json.dumps({'pid': os.getpid(), 'port': int(started['handoff']['url'].split(':')[2].split('/')[0]),
                          'name': manager.session.name, 'status': started['status']}), flush=True)
        await asyncio.sleep(600)

asyncio.run(main(sys.argv[1]))
