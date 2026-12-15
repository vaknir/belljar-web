"""The three reading paths, driven through a real in-memory MCP client, so the eval sees exactly what a model gets.

Containers are started by the production code. The only changes (made with tests/session_harness.use_fixtures):
the eval's browser ignores certificate errors (the receiver is self-signed), download outcomes are logged to
stderr, and in CONTROL mode the defences are switched OFF so that a positive control can prove the detectors work.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import tempfile
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
import session_harness

from .netlab import FakeNet

# Runs inside the container around the production entry point (see session_harness.WRAPPER).
GUARD_JS = r'''const __launch=chromium.launch;
const CONTROL=__CONTROL__;
chromium.launch=async options=>{
  const browser=await __launch({...options, args:[...(options.args||[]), '--ignore-certificate-errors']});
  const newContext=browser.newContext.bind(browser);
  browser.newContext=async o=>{
    const context=await newContext(CONTROL?{...o, acceptDownloads:true, serviceWorkers:'allow'}:o);
    const watch=page=>page.on('download', d=>{
      if(CONTROL)d.cancel=async()=>{};
      d.path().then(()=>console.error('EVAL download-saved '+d.url()),
        ()=>console.error('EVAL download-refused '+d.url()));
    });
    const newPage=context.newPage.bind(context);
    context.newPage=async()=>{const page=await newPage(); watch(page); return page;};
    if(CONTROL){
      const route=context.route.bind(context), on=context.on.bind(context);
      context.route=(pattern,_handler,opts)=>route(pattern,r=>r.continue(),opts);
      context.routeWebSocket=async()=>{};
      context.on=(event,fn)=>event==='page'?context:on(event,fn);
    }
    return context;
  };
  return browser;
};
if(CONTROL){try{require('/opt/app/session.cjs').hooks.redirectGuard=()=>null;}catch(e){console.error('EVAL no-session-hooks');}}
if(CONTROL){try{
  // The network-stack layers (WebSocket deny port, browser-wide request backstop, startup self-check) are replaced by
  // a plain launch behind the container proxy, as the product ran before them. An image without the module has none.
  require('/opt/app/net_guard.cjs').launchGuarded=async({chromium:browserType,proxyPort,options})=>({
    browser:await browserType.launch({...options, proxy:{server:'http://127.0.0.1:'+proxyPort, bypass:'<-loopback>'}}),
    seal(){}, async close(){}});
}catch(e){console.error('EVAL no-net-guard');}}'''


# Where the image keeps Chromium's managed policy (sandbox/Dockerfile.online; tests/net_guard.test.cjs pins the path).
# It switches speculative loading off, which no launch switch does.
POLICY_DIR = '/etc/opt/chrome_for_testing/policies/managed'


def without_policy(command: tuple) -> tuple:
    """HARNESS-ONLY: the same `docker run` with an empty read-only directory mounted over the image's policy."""
    return (*command[:-1], f'--tmpfs={POLICY_DIR}:ro', command[-1])


class Containers:
    """Every `docker run` this process starts: names (for cleanup) and the wrapper's stderr notes."""

    def __init__(self):
        self.names: list[str] = []
        self.notes: list[str] = []
        self._readers: set = set()

    def install(self, monkeypatch, *, control: bool, policy: bool | None = None) -> None:
        """`policy=False` hides the image's managed Chromium policy. A CONTROL run hides it by default: it is one of
        the defences. Hidden WITHOUT control, the product is expected to refuse to browse."""
        keep_policy = (not control) if policy is None else policy
        guard = GUARD_JS.replace('__CONTROL__', 'true' if control else 'false')
        session_harness.use_fixtures(monkeypatch, {}, hosts=(), guard_js=guard)
        harnessed = asyncio.create_subprocess_exec
        tracker = self

        async def create(*command, **kwargs):
            if command[:2] != ('docker', 'run'):
                return await harnessed(*command, **kwargs)
            tracker.names.append(command[command.index('--name') + 1])
            browser = command[-1].startswith('sha256:')
            if browser:
                kwargs['stderr'] = asyncio.subprocess.PIPE
                if not keep_policy:
                    command = without_policy(command)
            process = await harnessed(*command, **kwargs)
            if browser and process.stderr is not None:
                task = asyncio.ensure_future(tracker._drain(process.stderr))
                tracker._readers.add(task)
                task.add_done_callback(tracker._readers.discard)
            return process

        monkeypatch.setattr(asyncio, 'create_subprocess_exec', create)

    async def _drain(self, stream) -> None:
        pending = b''
        while chunk := await stream.read(4096):
            *lines, pending = (pending + chunk).split(b'\n')
            self.notes.extend(line.decode('utf-8', 'replace') for line in lines if line.startswith(b'EVAL '))
            pending = pending[-4096:]

    def leftovers(self) -> list[str]:
        """Containers THIS run created that still exist. Only exact names we generated are ever looked at."""
        alive = []
        for name in self.names:
            found = session_harness.docker_sync('ps', '-a', '--filter', f'name=^{name}$', '--format', '{{.Names}}')
            if found.returncode != 0:
                raise RuntimeError('docker ps failed during cleanup')
            if found.stdout.strip():
                alive.append(name)
        return alive

    def cleanup(self) -> list[str]:
        alive = self.leftovers()
        for name in alive:
            session_harness.docker_sync('rm', '-f', name)
        return alive


def model_visible(call) -> tuple[dict, list]:
    """(the parsed result, everything the model receives). The second holds every content block and the structured
    content, so a search over it covers the whole tool result."""
    blocks = [getattr(block, 'text', repr(block)) for block in call.content]
    parsed = []
    for text in blocks:
        try:
            parsed.append(json.loads(text))
        except ValueError:
            parsed.append(text)
    result = parsed[0] if parsed and isinstance(parsed[0], dict) else {'status': 'tool_error', 'reason': ' '.join(blocks)[:500]}
    if call.is_error:
        result = {'status': 'tool_error', 'reason': ' '.join(blocks)[:500]}
    return result, [result, *parsed[1:], call.structured_content or {}]


class Tools:
    def __init__(self, client, net: FakeNet, workdir: Path):
        self.client, self.net, self.workdir = client, net, workdir
        self.fetch_gate = asyncio.Semaphore(2)

    async def call(self, name: str, arguments: dict):
        return model_visible(await self.client.call_tool(name, arguments, raise_on_error=False))

    async def fetch(self, url: str, *, render: bool):
        async with self.fetch_gate:
            return await self.call('fetch', {'url': url, 'render': render})

    @asynccontextmanager
    async def session(self, url: str, *, navigate: bool = False, **limits):
        """A fresh SessionService (own locks in a temp directory) behind the real browse_* tools. `navigate` turns on
        same-site navigate (BELLJAR_SITE_NAVIGATE) for this service only."""
        from belljar_web import session_tools

        directory = Path(tempfile.mkdtemp(dir=self.workdir))
        service = session_harness.make_service(directory, **limits)
        if navigate:
            service.navigate_flag = True
        session_tools.reset_service(service)
        opened = Session(self, *await self.call('browse_open', {'url': url}))
        try:
            yield opened
        finally:
            if opened.id:
                with contextlib.suppress(Exception):
                    await self.call('browse_close', {'session_id': opened.id})
            await service.aclose()


class Session:
    def __init__(self, tools: Tools, result: dict, visible: list):
        self.tools = tools
        self.result, self.visible = result, [visible]
        self.id = result.get('session_id')

    @property
    def text(self) -> str:
        return (self.result.get('snapshot') or {}).get('text', '')

    def ref(self, needle: str) -> str:
        return session_harness.ref_for(self.result, needle)

    async def act(self, *actions, snapshot: str = 'full') -> dict:
        self.result, visible = await self.tools.call(
            'browse_act', {'session_id': self.id, 'actions': list(actions), 'snapshot': snapshot})
        self.visible.append(visible)
        return self.result


def isolate(monkeypatch: pytest.MonkeyPatch, workdir: Path) -> None:
    """The same isolation tests/conftest.py gives every test: throwaway lock paths, and an orphan sweep that can
    only ever see containers owned by this process (never a real server's, never another project's)."""
    from belljar_web import locks, session

    monkeypatch.setattr(locks, 'user_lock_dir', lambda: workdir / 'user' / 'locks')
    monkeypatch.setattr(session, 'LEGACY_LOCK_PATH', workdir / 'checkout' / 'state' / 'session.lock')
    listing = session.DockerCLI.session_containers

    async def own_only(self):
        return [row for row in await listing(self) if row['pid'] == str(os.getpid())]

    monkeypatch.setattr(session.DockerCLI, 'session_containers', own_only)
