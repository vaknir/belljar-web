"""Opt-in: the real viewer page in a real Chrome against the real listener (set BELLJAR_TEST_CHROME to the Chrome binary).

It proves what the fake-DOM test cannot: the CSP lets the page run with no violation, a real JPEG decodes onto the canvas,
real pointer and keyboard events become `in` messages, and a script-made click on Done is ignored (`isTrusted`).
Needs `node` and the repo's `node_modules` (playwright-core). Skipped when the variable is unset.
"""

import asyncio
import json
import os
import shutil
from pathlib import Path

import pytest
from handoff_fakes import ORIGIN, FakeEngine

from belljar_web.handoff import HandoffManager, ViewerPolicy
from belljar_web.session_limits import HandoffLimits

CHROME = os.environ.get('BELLJAR_TEST_CHROME')
HELPER = Path(__file__).with_name('handoff_browser.cjs')

pytestmark = pytest.mark.skipif(not CHROME or not shutil.which('node'), reason='BELLJAR_TEST_CHROME (and node) not set')


async def node(*args, timeout=90):
    proc = await asyncio.create_subprocess_exec('node', str(HELPER), *args, stdout=asyncio.subprocess.PIPE,
                                                stderr=asyncio.subprocess.PIPE, cwd=HELPER.parent)
    out, err = await asyncio.wait_for(proc.communicate(), timeout)
    return out.decode(), err.decode()


async def test_real_chrome_runs_the_viewer_and_a_scripted_click_does_not_press_done(tmp_path):
    jpeg_path = tmp_path / 'frame.jpg'
    await node('jpeg', str(jpeg_path))
    jpeg = jpeg_path.read_bytes()
    assert jpeg[:2] == b'\xff\xd8'
    meta = {'w': 400, 'h': 300, 'scale': 1, 'offset_top': 0}
    engine = FakeEngine()
    manager = HandoffManager(engine, reason='captcha', decision_origin=ORIGIN, limits=HandoffLimits(),
                             policy=ViewerPolicy(tick_s=0.05))
    info = await manager.start()

    async def feed():                                      # the container answers every refresh with a frame
        seen = 0
        while True:
            await asyncio.sleep(0.02)
            if engine.refreshes > seen:
                seen = engine.refreshes
                engine.push({'op': 'hv_frame', 'n': seen, 'target': 'page', 'meta': meta, 'jpeg': jpeg})

    feeder = asyncio.ensure_future(feed())
    try:
        out, err = await node('drive', info.url)
        report = json.loads(out)
        result = await manager.wait(10)
    finally:
        feeder.cancel()
        await manager.end()
    assert 'fatal' not in report, (report, err)
    assert report['console'] == [] and report['errors'] == [], report          # no CSP violation, no script error
    assert report['decision'] == 'www.example.com' and report['doneDisabledAtStart'] is True
    assert report['canvas'] == [400, 300] and report['pixel'][:3][0] > 150 and report['pixel'][1] < 60
    assert report['statusAfterScriptedClick'].startswith('You\u2019re in control')
    assert report['final'] == 'Done \u2014 control returned to the agent. You can close this tab.'
    assert result.outcome == 'done'
    kinds = [i[2]['kind'] + ':' + (i[2].get('key') or i[2].get('ch') or i[2].get('type')) for i in engine.inputs]
    assert 'mouse:pressed' in kinds and 'mouse:released' in kinds and 'char:A' in kinds and 'key:Enter' in kinds
    assert not any(i[2].get('button') == 'right' for i in engine.inputs)       # the right click never left the page
    assert kinds.count('mouse:pressed') == 1                                    # the one left click


async def test_mobile_touch_clicks_without_keyboard_and_explicit_keyboard_still_types(tmp_path):
    jpeg_path = tmp_path / 'frame.jpg'
    await node('jpeg', str(jpeg_path))
    jpeg = jpeg_path.read_bytes()
    engine = FakeEngine()
    manager = HandoffManager(engine, reason='login', decision_origin=ORIGIN, limits=HandoffLimits(),
                             policy=ViewerPolicy(tick_s=0.05))
    info = await manager.start()

    async def feed():
        seen = 0
        while True:
            await asyncio.sleep(0.02)
            if engine.refreshes > seen:
                seen = engine.refreshes
                engine.push({'op': 'hv_frame', 'n': seen, 'target': 'page',
                             'meta': {'w': 400, 'h': 300, 'scale': 1, 'offset_top': 0}, 'jpeg': jpeg})

    feeder = asyncio.ensure_future(feed())
    try:
        out, err = await node('mobile', info.url)
        report = json.loads(out)
        result = await manager.wait(10)
    finally:
        feeder.cancel()
        await manager.end()
    assert 'fatal' not in report, (report, err)
    assert report['errors'] == []
    assert report['focusAfterTap'] == 'screen'
    assert report['touchAction'] == 'none'
    assert report['focusAfterKeyboard'] == 'kbd'
    assert report['keyboardDisabledAtEnd'] is True
    assert result.outcome == 'done'
    events = [item[2] for item in engine.inputs]
    clicks = [ev for ev in events if ev['kind'] == 'mouse' and ev['type'] in ('pressed', 'released')]
    assert [ev['type'] for ev in clicks] == ['pressed', 'released']
    assert (clicks[0]['x'], clicks[0]['y']) == (clicks[1]['x'], clicks[1]['y'])
    assert ''.join(ev['ch'] for ev in events if ev['kind'] == 'char') == 'test'


async def test_private_form_in_real_mobile_browser_fills_through_the_private_channel(tmp_path):
    class PrivateEngine(FakeEngine):
        def __init__(self):
            super().__init__()
            self.fills = []

        async def request_credentials(self, hid):
            self.push({'op': 'hv_credentials', 'status': 'offer', 'request_id': 'c_' + 'A' * 32,
                       'origin': ORIGIN, 'fields': ['username', 'password']})

        async def fill_credentials(self, hid, request_id, values):
            self.fills.append(dict(values))
            self.push({'op': 'hv_credentials', 'status': 'filled'})

    jpeg_path = tmp_path / 'frame.jpg'
    await node('jpeg', str(jpeg_path))
    jpeg = jpeg_path.read_bytes()
    engine = PrivateEngine()
    manager = HandoffManager(engine, reason='login', decision_origin=ORIGIN, private_credentials=True,
                             policy=ViewerPolicy(tick_s=0.05))
    info = await manager.start()

    async def feed():
        seen = 0
        while True:
            await asyncio.sleep(0.02)
            if engine.refreshes > seen:
                seen = engine.refreshes
                engine.push({'op': 'hv_frame', 'n': seen, 'target': 'page',
                             'meta': {'w': 400, 'h': 300, 'scale': 1, 'offset_top': 0}, 'jpeg': jpeg})

    feeder = asyncio.ensure_future(feed())
    try:
        out, err = await node('credentials', info.url)
        report = json.loads(out)
        result = await manager.wait(10)
    finally:
        feeder.cancel()
        await manager.end()
    assert 'fatal' not in report, (report, err)
    assert report['errors'] == report['console'] == []
    assert report['origin'] == ORIGIN and report['cleared'] and report['hidden']
    assert report['layout']['formBottom'] <= report['layout']['footerTop'], 'the fixed footer must not cover form actions'
    assert report['layout']['fillHeight'] >= 44, 'the main touch target must be at least 44 pixels high'
    assert report['layout']['pageWidth'] == report['layout']['viewportWidth'], 'no horizontal overflow'
    assert engine.fills == [{'username': 'synthetic-user', 'password': 'synthetic-password'}]
    assert 'synthetic-password' not in repr(result)


async def test_real_chrome_keeps_the_rotated_binding_cookie_so_a_reload_binds_again_and_a_cookie_blocking_browser_is_told(tmp_path):
    engine = FakeEngine()
    manager = HandoffManager(engine, reason='captcha', decision_origin=ORIGIN, limits=HandoffLimits(),
                             policy=ViewerPolicy(tick_s=0.05))
    info = await manager.start()
    try:
        out, err = await node('reload', info.url)
        report = json.loads(out)
        assert 'fatal' not in report, (report, err)
        names = [c.split(':')[0] for c in report['cookiesAfterFirstLoad']]
        assert names == ['hv', 'hvm'] and 'hv:true:Strict' in report['cookiesAfterFirstLoad'], report
        assert report['statusAfterReload'] != 'Someone else has this link. If you did not open it somewhere else, tell the agent to stop and close the handoff.', report
        assert report['opensHidden'] is False and 'opened 2 times' in report['opensText'], 'the reload is counted, honestly'
        assert 'hv:true' in report['cookiesAfterReload']
        assert manager.stats['viewers'] == 2 and manager.stats['strikes'] == 0, 'both loads bound: the rotated cookie was stored'
    finally:
        await manager.end()
    second = HandoffManager(FakeEngine(), reason='captcha', decision_origin=ORIGIN, limits=HandoffLimits(),
                            policy=ViewerPolicy(tick_s=0.05))
    info = await second.start()
    try:
        out, err = await node('nocookies', info.url)
        report = json.loads(out)
        assert 'fatal' not in report, (report, err)
        assert 'blocks cookies for the viewer' in report['status'], report
        assert second.stats['viewers'] == 0, 'it never even tried to connect'
    finally:
        await second.end()
