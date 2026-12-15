"""Shared harness for the end-to-end session tests (real Docker container, real guarded relay).

How fixtures reach the container. The host validates every URL and the relay dials only public
HTTPS hosts, so a local test server is not possible. Instead the container is started with a node
wrapper (``--entrypoint node -e``) that requires the production ``/opt/app/online.cjs`` and wraps
``context.route`` so that, for fixture hosts and paths under ``/fx/``, a ``route.continue()`` issued by
the PRODUCTION route handler becomes ``route.fulfill()`` with the fixture. Everything the session does
before that point still runs: the request budget, method rules, payment/site guards and the commit-click
window. Nothing leaves the container for fixture URLs; real URLs (example.org, httpbingo.org) use the
real relay.

The fixture server keeps a hit log (app requests only). A page reads it from ``/fx/__hits``.
"""

from __future__ import annotations

import asyncio
import json
import os
import stat

import pytest

from belljar_web import config
from belljar_web.session import SessionManager
from belljar_web.session_limits import ShelfLife
from belljar_web.session_tools import SessionService, make_hooks

LIVE = pytest.mark.skipif(os.environ.get('BELLJAR_TEST_ONLINE') != '1', reason='Explicit live browser test')

_REAL_CREATE = asyncio.create_subprocess_exec

WRAPPER = r'''const {chromium}=require('patchright');
const HOSTS=__HOSTS__, ROUTES=__ROUTES__, HITS=[];
const launch=chromium.launch.bind(chromium);
chromium.launch=async options=>{
  const browser=await launch(options), newContext=browser.newContext.bind(browser);
  browser.newContext=async o=>{
    const context=await newContext(o), route=context.route.bind(context);
    context.route=(pattern,handler,opts)=>route(pattern,async r=>{
      const req=r.request(); let u; try{u=new URL(req.url());}catch{return handler(r);}
      if(HOSTS.includes(u.hostname)&&u.pathname.startsWith('/fx/')){
        r.continue=async()=>{
          if(u.pathname==='/fx/__hits')
            return r.fulfill({status:200,contentType:'text/plain',body:'hits: '+(HITS.join(' | ')||'none')});
          HITS.push(req.method()+' '+u.pathname);
          const def=ROUTES[u.pathname];
          if(!def)return r.fulfill({status:404,contentType:'text/plain',body:'not found'});
          let body=(req.method()==='POST'&&def.post_body)?def.post_body:def.body;
          if(req.method()==='POST'&&def.post_echo){
            const form=new URLSearchParams(req.postData()||'');
            body=body.replace(/\{\{(\w+)\}\}/g,(m,k)=>(form.get(k)||'').replace(/</g,'&lt;'));
          }
          return r.fulfill({status:def.status||200,contentType:def.type||'text/html; charset=utf-8',
            headers:def.headers||{},body});
        };
      }
      return handler(r);
    },opts);
    return context;
  };
  return browser;
};
__GUARD_JS__;
require('/opt/app/online.cjs');'''

# Shows the fixture server's hit log. Refreshed on load and after each click/submit, not on a timer:
# a polling page never goes network-idle and would make every settle wait hit its cap.
HITS_JS = ("<p id='hits'>hits: pending</p><script>(function(){var f=function(){fetch('/fx/__hits').then(function(r)"
           "{return r.text()}).then(function(t){document.getElementById('hits').textContent=t}).catch(function(){})};"
           "f();['click','submit'].forEach(function(e){document.addEventListener(e,function(){setTimeout(f,700)},true)})})()"
           "</script>")


def page(body: str, title: str = 'Fixture', head: str = '') -> dict:
    return {'body': f'<!doctype html><html><head><title>{title}</title>{head}</head><body>{body}</body></html>'}


def use_fixtures(monkeypatch, routes: dict, hosts=('example.com',), guard_js: str = '') -> None:
    wrapper = (WRAPPER.replace('__HOSTS__', json.dumps(list(hosts))).replace('__ROUTES__', json.dumps(routes))
               .replace('__GUARD_JS__', guard_js))
    original = _REAL_CREATE  # never wrap a previous wrapper: a second open in one test would double it

    async def create(*command, **kwargs):
        if command[:2] == ('docker', 'run') and command[-1].startswith('sha256:'):  # not the memory probe
            command = (*command[:-1], '--entrypoint', 'node', command[-1], '-e', wrapper)
        return await original(*command, **kwargs)

    monkeypatch.setattr(asyncio, 'create_subprocess_exec', create)


def make_service(tmp_path, **limits) -> SessionService:
    manager = SessionManager(hooks=make_hooks(), lock_path=tmp_path / 'session.lock',
                             limits=ShelfLife(wall_s=300, idle_s=120, **limits))
    return SessionService(manager=manager)


def secret_dir(tmp_path, monkeypatch):
    """A user-owned 0700 directory, as secret_file requires, wired through BELLJAR_SECRET_DIR."""
    directory = tmp_path / 'secrets'
    directory.mkdir(mode=0o700)
    directory.chmod(0o700)
    monkeypatch.setenv('BELLJAR_SESSIONS', '1')
    monkeypatch.setenv('BELLJAR_SECRET_DIR', str(directory))
    config.reset()
    return directory


def write_secret(directory, name: str, value: str, mode: int = 0o600):
    path = directory / name
    path.write_text(value + '\n')
    path.chmod(mode)
    return str(path)


def snapshot_text(result: dict) -> str:
    return (result.get('snapshot') or {}).get('text', '')


def ref_for(result: dict, needle: str) -> str:
    """The ref of the first rendered line containing `needle`, e.g. ref_for(r, 'button "Count"')."""
    import re

    for line in snapshot_text(result).splitlines():
        if needle in line:
            match = re.search(r'\[(e\d+)\]', line)
            if match:
                return match.group(1)
    raise AssertionError(f'no ref for {needle!r} in:\n{snapshot_text(result)}')


async def container_names() -> set:
    proc = await asyncio.create_subprocess_exec(
        'docker', 'ps', '-a', '--filter', 'label=belljar-web.session=1', '--format', '{{.Names}}',
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    out, _ = await proc.communicate()
    return set(out.decode().split())


def docker_sync(*args):
    import subprocess

    return subprocess.run(['docker', *args], capture_output=True, text=True, check=False)


def is_private(path) -> bool:
    return stat.S_IMODE(os.stat(path).st_mode) & 0o077 == 0



def swap_before_resolve(js: str) -> str:
    """guard_js: run `js` in the page's MAIN world right before every ref is resolved, i.e. exactly between
    the snapshot the host judged and the container's fingerprint check. Deterministic, no timers."""
    return ("const v2=require('/opt/app/snapshot_v2.cjs');const orig=v2.resolveRef;"
            "v2.resolveRef=async(page,ref,o)=>{await page.evaluate(()=>{" + js + "},undefined,undefined,false);"
            "return orig(page,ref,o)}")


def record_container_frames(monkeypatch) -> list:
    """Every container->host frame (results, snapshots, tunnel data, ...) as JSON text, as the host sees it."""
    from belljar_web.session import SessionTransport

    frames: list = []
    original = SessionTransport._dispatch

    async def recording(self, message):
        frames.append(json.dumps(message))
        return await original(self, message)

    monkeypatch.setattr(SessionTransport, '_dispatch', recording)
    return frames


def secret_variants(secret: str) -> set:
    """Every spelling a typed secret could come back in: as typed, collapsed, cased, percent/form-encoded."""
    from urllib.parse import quote, quote_plus

    collapsed = ' '.join(secret.split())
    variants = set()
    for base in (secret, collapsed):
        variants |= {base, base.lower(), base.upper(), quote(base, safe=''), quote_plus(base),
                     quote(base, safe='').lower(), quote_plus(base, safe='').lower()}
    return {v for v in variants if v}


# ------------------------------------------------------------------------------------------------ handoff viewer

class ViewerClient:
    """What the USER's browser does for a human handoff, over a real loopback socket: GET the viewer page (a fresh nonce), open
    the WebSocket with the exact Origin, say hello, ack every frame, and send input and the Allow/Done/Cancel controls.

    It plays by the listener's rules and nothing more (no raw token tricks: those are tests/test_handoff_server.py)."""

    def __init__(self, url: str, *, ack: bool = True):
        import re

        from aiohttp import ClientSession, CookieJar

        self.url, self.ack, self.seq = url, ack, 0
        self.base = re.match(r'(http://127\.0\.0\.1:\d+)/', url).group(1)
        self.http = ClientSession(cookie_jar=CookieJar(unsafe=True))   # keeps the binding cookie (an IP host needs unsafe=True)
        self.ws = None
        self.frames: list = []          # (meta dict, jpeg bytes)
        self.messages: list = []        # every JSON message from the host
        self._pending_meta = None
        self._task = None
        self.ended = asyncio.Event()

    async def open(self):
        import re

        async with self.http.get(self.url) as response:
            assert response.status == 200, response.status
            html = await response.text()
        nonce = re.search(r'"nonce":"([^"]+)"', html).group(1)
        self.ws = await self.http.ws_connect(self.url + '/ws', headers={'Origin': self.base})
        await self.ws.send_json({'t': 'hello', 'nonce': nonce})
        self._task = asyncio.ensure_future(self._pump())
        return self

    async def _pump(self):
        import aiohttp

        async for message in self.ws:
            if message.type == aiohttp.WSMsgType.TEXT:
                data = json.loads(message.data)
                self.messages.append(data)
                if data.get('t') == 'meta':
                    self._pending_meta = data
                if data.get('t') == 'end':
                    self.ended.set()
            elif message.type == aiohttp.WSMsgType.BINARY and self._pending_meta is not None:
                self.frames.append((self._pending_meta, message.data))
                n, self._pending_meta = self._pending_meta['n'], None
                if self.ack:
                    await self.ws.send_json({'t': 'ack', 'n': n})
        self.ended.set()

    async def wait_for(self, predicate, timeout=15.0):
        deadline = asyncio.get_running_loop().time() + timeout
        while asyncio.get_running_loop().time() < deadline:
            if predicate():
                return True
            await asyncio.sleep(0.05)
        return False

    async def wait_active(self, timeout=15.0):
        """The arming delay is over and the gate (if any) is answered: input is enabled."""
        return await self.wait_for(lambda: any(m.get('t') == 'state' and m.get('input_enabled') for m in self.messages), timeout)

    async def quiet(self, window=0.6, timeout=15.0):
        """Wait until the page stopped changing: no new frame for `window` seconds (every visible change makes a frame).
        Polling instead of a fixed sleep: a loaded machine takes longer and the wait follows it."""
        loop = asyncio.get_running_loop()
        deadline, last, since = loop.time() + timeout, len(self.frames), loop.time()
        while loop.time() < deadline:
            await asyncio.sleep(0.05)
            if len(self.frames) != last:
                last, since = len(self.frames), loop.time()
            elif loop.time() - since >= window:
                return True
        return False

    def last_state(self):
        return next((m for m in reversed(self.messages) if m.get('t') in {'state', 'ready'}), None)

    async def input(self, ev):
        self.seq += 1
        await self.ws.send_json({'t': 'in', 'hid': self.hid, 'seq': self.seq, 'ev': ev})

    @property
    def hid(self):
        ready = next(m for m in self.messages if m.get('t') == 'ready')
        return ready['hid']

    async def click(self, x, y):
        await self.input({'kind': 'mouse', 'type': 'moved', 'x': x, 'y': y, 'button': 'none'})
        await self.input({'kind': 'mouse', 'type': 'pressed', 'x': x, 'y': y, 'button': 'left', 'clicks': 1})
        await self.input({'kind': 'mouse', 'type': 'released', 'x': x, 'y': y, 'button': 'left', 'clicks': 1})

    async def type(self, text):
        for ch in text:
            await self.input({'kind': 'char', 'ch': ch})
            await asyncio.sleep(0.01)

    async def control(self, kind, **extra):
        await self.ws.send_json({'t': kind, **extra})

    async def done(self):
        await self.control('done')

    async def cancel(self):
        await self.control('cancel')

    async def allow_sso(self, allow=True):
        await self.control('sso', allow=allow)

    async def close(self):
        if self._task is not None:
            self._task.cancel()
        if self.ws is not None and not self.ws.closed:
            await self.ws.close()
        await self.http.close()
