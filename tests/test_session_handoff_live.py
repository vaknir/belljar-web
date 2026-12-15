"""Human handoff, container side, against the REAL container and Chromium (H1/H2). Fixtures are served inside the container
at their real hostnames (see session_harness.py); there is no viewer here: the test plays the viewer through
`SessionTransport.hv_*`, exactly as H3's manager will. Run with BELLJAR_TEST_ONLINE=1 BELLJAR_TEST_DOCKER=1.
"""

import asyncio
import re
import time
from contextlib import asynccontextmanager

from session_harness import LIVE, page, use_fixtures

from belljar_web import guards
from belljar_web.session import SessionHooks, SessionManager
from belljar_web.session_limits import ShelfLife

pytestmark = LIVE
HID = 'h_' + 'L' * 22
START = {'max_fps': 10, 'quality': 55, 'max_frame_bytes': 600_000, 'gesture_window_ms': 5000}

HO = page(
    "<body style='margin:0;font:16px sans-serif'>"
    "<input id=u style='position:absolute;left:20px;top:20px;width:300px;height:30px' oninput=\"uu.textContent='u:'+this.value\">"
    "<input id=p type=password style='position:absolute;left:20px;top:70px;width:300px;height:30px' autocomplete=current-password "
    "oninput=\"echo.textContent='echo: '+this.value\">"
    "<button id=b style='position:absolute;left:20px;top:120px;width:120px;height:40px' onclick=\"n++;cnt.textContent='clicks '+n\">Count</button>"
    "<textarea id=t style='position:absolute;left:20px;top:180px;width:300px;height:60px' oninput=\"tt.textContent='ta:'+this.value.length\"></textarea>"
    "<input type=file id=f style='position:absolute;left:20px;top:260px;width:200px;height:30px' onchange=\"ff.textContent='file chosen'\">"
    "<button id=hb style='position:absolute;left:20px;top:310px' onclick=\"fetch('/fx/__hits').then(r=>r.text()).then(x=>hits.textContent=x)\">Show hits</button>"
    "<div id=spin style='position:absolute;left:700px;top:50px;width:60px;height:60px;background:red;animation:s 1s linear infinite'></div>"
    "<style>@keyframes s{to{transform:rotate(360deg)}}p{position:absolute;margin:0;left:400px}</style>"
    "<p id=cnt style='top:130px'>clicks 0</p><p id=echo style='top:160px'>echo:</p><p id=uu style='top:190px'>u:</p>"
    "<p id=tt style='top:220px'>ta:0</p><p id=ff style='top:250px'>no file</p><p id=fedcm style='top:280px'></p>"
    "<p id=log style='top:340px'></p><p id=hits style='top:370px'>hits: none</p>"
    "<script>let n=0;fedcm.textContent='fedcm: '+typeof window.IdentityCredential;"
    "document.addEventListener('keydown',e=>{log.textContent+=(e.isTrusted?'T':'u')+e.key+' '},true)</script></body>", 'Handoff')
HO2 = page(
    "<body style='margin:0;font:16px sans-serif'>"
    "<a id=l href='https://accounts.google.com/fx/idp/signin' style='position:absolute;left:20px;top:20px'>Sign in with Google</a>"
    "<button id=po style='position:absolute;left:20px;top:80px;width:200px;height:40px' "
    "onclick=\"window.open('https://accounts.google.com/fx/idp/popup','gsi','width=480,height=560')\">Open Google popup</button>"
    "<button id=po2 style='position:absolute;left:20px;top:140px;width:200px;height:40px' "
    "onclick=\"window.open('https://evil.test/fx/idp/popup','_blank')\">Open evil popup</button>"
    "<button id=hb style='position:absolute;left:20px;top:200px' onclick=\"fetch('/fx/__hits').then(r=>r.text()).then(x=>hits.textContent=x)\">Show hits</button>"
    "<a id=out href='https://accounts.google.com/fx/idp/signin' style='position:absolute;left:20px;top:260px'>Again</a>"
    "<p id=msg style='position:absolute;left:300px;top:20px'>no message</p><p id=hits style='position:absolute;left:300px;top:60px'>hits: none</p>"
    "<script>window.addEventListener('message',e=>{msg.textContent='msg from '+e.origin+': '+e.data;fetch('/fx/msg/'+encodeURIComponent(e.origin)+'/'+e.data).catch(()=>{})})</script></body>", 'Handoff 2')
IDP = {'body': "<body><h1>Fake Google sign-in</h1><a id=back href='https://example.com/fx/ho2' style='position:absolute;left:20px;top:100px'>Back to the site</a>"
               "<input id=pw type=password style='position:absolute;left:20px;top:150px'></body>",
       'headers': {'Set-Cookie': 'SID=g1; Domain=google.com; Path=/; Secure; SameSite=None'}}
IDP_POPUP = page("<body style='margin:0'><h2>Fake Google popup</h2><button id=ok style='position:absolute;left:20px;top:100px;width:120px;height:40px' "
                 "onclick=\"opener.postMessage('signed-in','*');window.close()\">Done</button></body>", 'Popup')
ROUTES = {'/fx/ho': HO, '/fx/ho2': HO2, '/fx/idp/signin': IDP, '/fx/idp/popup': IDP_POPUP}

# Observe what the container clears: wrap clearIdpState and record the cookies that REMAIN in the fixture server's hit log.
GUARD_JS = ("const HH=require('/opt/app/session_handoff.cjs'),orig=HH.clearIdpState;"
            "HH.clearIdpState=async function(s,p,seen){const r=await orig.call(this,s,p,seen);"
            "HITS.push('CLEARED '+r+' remaining='+JSON.stringify((await s.context.cookies()).map(c=>c.name+'@'+c.domain)));return r};")


class Viewer:
    """What H3's manager does with the pipe: grant a credit per frame, keep every frame and event."""

    def __init__(self, live, *, auto_credit=True):
        self.live, self.frames, self.events, self.auto_credit, self.seq = live, [], [], auto_credit, 0
        self.times = []

    def on_frame(self, frame):
        self.frames.append(frame)
        self.times.append(time.monotonic())
        if self.auto_credit:
            asyncio.ensure_future(self.live.transport.hv_credit(1))

    def on_event(self, event):
        self.events.append(event)

    async def start(self, reason='login', credits=2):
        viewport = await self.live.transport.hv_start(HID, reason, **START, on_frame=self.on_frame, on_event=self.on_event)
        await self.live.transport.hv_credit(credits)
        return viewport

    async def send(self, ev):
        self.seq += 1
        await self.live.transport.hv_input(self.seq, ev)

    async def click(self, x, y):
        await self.send({'kind': 'mouse', 'type': 'moved', 'x': x, 'y': y, 'button': 'none'})
        await self.send({'kind': 'mouse', 'type': 'pressed', 'x': x, 'y': y, 'button': 'left', 'clicks': 1})
        await self.send({'kind': 'mouse', 'type': 'released', 'x': x, 'y': y, 'button': 'left', 'clicks': 1})

    async def type(self, text):
        for ch in text:
            await self.send({'kind': 'char', 'ch': ch})


async def until(predicate, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        await asyncio.sleep(0.05)
    return False


def page_text(result):
    return ' | '.join(str(node.get(key)) for node in result['snapshot']['nodes'] for key in ('text', 'name', 'value') if node.get(key))


def ref(result, name):
    return next(n['id'] for n in result['snapshot']['nodes'] if n.get('name') == name or n.get('text') == name)


@asynccontextmanager
async def handoff_session(tmp_path, monkeypatch, path):
    use_fixtures(monkeypatch, ROUTES, hosts=('example.com', 'accounts.google.com'), guard_js=GUARD_JS)
    manager = SessionManager(hooks=SessionHooks(), lock_path=tmp_path / 'session.lock',
                             limits=ShelfLife(wall_s=300, idle_s=120), handoff=True)
    live, opened = await manager.open(f'https://example.com{path}', site='example.com', deny_hosts=guards.deny_hosts_payload())
    try:
        yield manager, live, opened
    finally:
        await manager.close(live.id)


async def test_screencast_input_pacing_redaction_and_dialogs_on_a_real_page(tmp_path, monkeypatch):
    async with handoff_session(tmp_path, monkeypatch, '/fx/ho') as (_, live, opened):
        assert 'fedcm: undefined' in page_text(opened), 'FedCM is disabled in flag-on sessions (--disable-features=FedCm)'
        viewer = Viewer(live)
        viewport = await viewer.start()
        assert await until(lambda: viewer.frames), 'the first frame arrives'
        first = viewer.frames[0]
        assert first['jpeg'][:2] == b'\xff\xd8' and first['target'] == 'page' and first['n'] == 1
        assert (first['meta']['w'], first['meta']['h']) == (viewport['w'], viewport['h']), 'geometry comes from the frame meta'
        assert 0 < first['meta']['w'] <= 1280 and 0 < first['meta']['h'] <= 900

        # pacing: an animated page at ~60 fps is held to max_fps (10) with immediate credits
        n0, t0 = len(viewer.frames), time.monotonic()
        await asyncio.sleep(3)
        fps = (len(viewer.frames) - n0) / (time.monotonic() - t0)
        assert 4 <= fps <= 12.5, f'{fps:.1f} fps'
        assert all(len(f['jpeg']) <= 600_000 for f in viewer.frames)

        # a stalled viewer (no more credits) gets at most the credits it still held, not a flood
        viewer.auto_credit = False
        await asyncio.sleep(0.5)
        stalled_from = len(viewer.frames)
        await asyncio.sleep(2)
        assert len(viewer.frames) - stalled_from <= 2, 'credits gate forwarding'
        viewer.auto_credit = True
        await live.transport.hv_credit(2)
        await live.transport.hv_refresh()                     # a static page shows nothing new: refresh yields a frame
        await until(lambda: len(viewer.frames) > stalled_from + 2)

        # input: click (trusted), characters as key events, paste, Enter, a password for redaction
        await viewer.click(80, 140)
        await viewer.click(100, 35)
        await viewer.type('dana')
        await viewer.click(100, 85)
        await viewer.type('Secret-HORSE-9')
        await viewer.click(100, 210)
        await live.transport.hv_input(viewer.seq + 1, {'kind': 'text', 'text': 'x' * 300})
        viewer.seq += 1
        await viewer.send({'kind': 'key', 'key': 'Enter', 'type': 'down', 'shift': False})
        await viewer.send({'kind': 'key', 'key': 'Enter', 'type': 'up'})
        # stale and invalid input must do nothing
        await live.transport.hv_input(viewer.seq + 1, {'kind': 'mouse', 'type': 'pressed', 'x': 9999, 'y': 5, 'button': 'left'})
        viewer.seq += 1
        await viewer.click(500, 150)                          # a harmless click: the Enter above may have been a form submit
        await viewer.click(100, 275)                          # the file input: the chooser must be cancelled, not stall the page
        await asyncio.sleep(1)
        summary = await live.transport.hv_stop('done')
        assert summary['sensitive_typed'] is True and summary['inputs'] >= 20 and summary['frames'] >= 10
        assert summary['idp_cleared'] == 0 and summary['ended_off_site'] is False
        assert live.transport.handoff is None

        after = await live.act({'type': 'scroll', 'direction': 'down'})   # the session is usable again
        text = page_text(after)
        assert 'clicks 1' in text, text
        assert 'u:[redacted]' in text and 'dana' not in text and 'ta:301' in text, 'typed text (scrubbed: N1) and a 300-character paste (+ the Enter in the textarea)'
        assert 'echo: [redacted]' in text and 'Secret-HORSE-9' not in text, 'a typed password is redacted from what the agent sees'
        assert 'Td Ta Tn Ta' in text, 'page scripts saw TRUSTED key events for typed characters'
        # (the file chooser was answered with no files: it did not hang the page, which this very act proves)


async def test_approved_idp_main_navigation_popup_hold_clearing_and_nothing_persists(tmp_path, monkeypatch):
    async with handoff_session(tmp_path, monkeypatch, '/fx/ho2') as (_, live, opened):
        # before any approval the IdP is unreachable for the agent (an sso host)
        blocked = await live.act({'type': 'click', 'ref': ref(opened, 'Sign in with Google')})
        assert blocked['blocked_navigation']['host'] == 'accounts.google.com' and blocked['blocked_navigation']['category'] == 'sso'

        viewer = Viewer(live)
        await viewer.start(reason='sso')
        assert await until(lambda: viewer.frames)
        # an approval the container does not recognise is ignored
        await live.transport.hv_allow('google', ['accounts.google.com.evil.com'], ['accounts.google.com'])
        assert await until(lambda: any(e['kind'] == 'allow_rejected' for e in viewer.events))
        await live.transport.hv_allow('google', ['accounts.google.com'], ['accounts.google.com'])

        # the popup button: held, streamed as target=popup, relayed into the same viewer
        await viewer.click(100, 100)
        assert await until(lambda: any(e['kind'] == 'popup_opened' for e in viewer.events)), viewer.events
        assert await until(lambda: any(f['target'] == 'popup' for f in viewer.frames))
        popup_frame = next(f for f in viewer.frames if f['target'] == 'popup')
        assert (popup_frame['meta']['w'], popup_frame['meta']['h']) != (viewer.frames[0]['meta']['w'], viewer.frames[0]['meta']['h'])
        await viewer.click(60, 120)                           # "Done" inside the popup: input routes to the popup
        assert await until(lambda: any(e['kind'] == 'popup_closed' for e in viewer.events)), viewer.events
        n = len(viewer.frames)
        await live.transport.hv_refresh()
        assert await until(lambda: len(viewer.frames) > n and viewer.frames[-1]['target'] == 'page'), 'the page streams again'
        # a popup to a host that is not approved is closed and reported
        await viewer.click(100, 160)
        assert await until(lambda: any(e['kind'] == 'popup_refused' for e in viewer.events)), viewer.events

        # the user follows the main-frame link to the approved IdP (sets Google's cookie), and comes back
        await viewer.click(60, 28)
        assert await until(lambda: any(e['kind'] == 'nav' and e.get('origin') == 'https://accounts.google.com' for e in viewer.events))
        await viewer.click(60, 108)
        assert await until(lambda: [e.get('origin') for e in viewer.events if e['kind'] == 'nav'][-1:] == ['https://example.com']), viewer.events
        summary = await live.transport.hv_stop('done')
        assert summary['popups'] == 1 and summary['main_commits'] >= 2 and summary['idp_cleared'] >= 1, summary
        assert summary['ended_off_site'] is False

        # afterwards: Google's cookies are gone, the site's remain, and the approval did not outlive the handoff
        shown = await live.act({'type': 'click', 'ref': (await live.snapshot()) and ref(await live.snapshot(), 'Show hits')})
        await asyncio.sleep(1)
        shown = await live.snapshot()
        match = re.search(r'CLEARED (\d+) remaining=(\[.*?\])', page_text(shown))
        assert match, page_text(shown)
        assert int(match.group(1)) >= 1 and 'google.com' not in match.group(2) and 'SID' not in match.group(2), match.group(0)
        assert 'GET /fx/msg/https%3A%2F%2Faccounts.google.com/signed-in' in page_text(shown), 'the popup reached its opener (origin intact)'
        again = await live.act({'type': 'click', 'ref': ref(shown, 'Again')})
        assert again['blocked_navigation']['host'] == 'accounts.google.com', 'sso is blocked again for the agent'
