import asyncio
import base64
import json
import os
from pathlib import Path

import pytest

from belljar_web import online, session_limits
from belljar_web.network import Blocked


@pytest.mark.parametrize('host,port', [('127.0.0.1', 443), ('169.254.169.254', 443),
    ('192.168.1.1', 443), ('host.docker.internal', 443), ('example.com', 22),
    ('example.com', 80), ('user@example.com', 443)])
async def test_tunnel_rejects_forbidden_destination(host, port):
    with pytest.raises(Blocked):
        await online.open_public_connection(host, port)


async def test_tunnel_connects_to_validated_ip_not_hostname(monkeypatch):
    calls = []

    async def resolve(host, port):
        return ['93.184.216.34']

    async def connect(host, port):
        calls.append((host, port))
        return 'reader', 'writer'

    monkeypatch.setattr(online, 'resolve_public', resolve)
    monkeypatch.setattr(asyncio, 'open_connection', connect)
    assert await online.open_public_connection('example.com', 443) == ('reader', 'writer')
    assert calls == [('93.184.216.34', 443)]


async def test_tunnel_rechecks_every_resolved_address(monkeypatch):
    async def resolve(host, port):
        return ['93.184.216.34', '127.0.0.1']

    monkeypatch.setattr(online, 'resolve_public', resolve)
    with pytest.raises(Blocked):
        await online.open_public_connection('example.com', 443)


async def test_online_missing_image_fails_closed(monkeypatch, tmp_path):
    monkeypatch.setattr(online, 'ROOT', tmp_path)
    assert (await online.render('https://example.com'))['status'] == 'unavailable'


@pytest.mark.skipif(os.environ.get('BELLJAR_TEST_ONLINE') != '1', reason='Explicit live browser test')
async def test_online_browser_loads_live_backend():
    result = await online.render('https://quotes.toscrape.com/scroll')
    assert result['status'] == 'ok', result
    assert result['rendering'] == 'online_isolated'
    assert result['network']['api_responses'] > 0, result
    assert 'Albert Einstein' in result['markdown'], result


async def test_tunnel_does_not_reuse_dns_between_connections(monkeypatch):
    answers = iter([['93.184.216.34'], ['192.168.1.1']])
    calls = []

    async def resolve(host, port):
        return next(answers)

    async def connect(host, port):
        calls.append(host)
        return None, None

    monkeypatch.setattr(online, 'resolve_public', resolve)
    monkeypatch.setattr(asyncio, 'open_connection', connect)
    await online.open_public_connection('example.com', 443)
    with pytest.raises(Blocked):
        await online.open_public_connection('example.com', 443)
    assert calls == ['93.184.216.34']


async def test_transport_relays_bytes_and_closes_connections(monkeypatch):
    import json
    from types import SimpleNamespace

    received = []
    closed = asyncio.Event()

    async def echo(reader, writer):
        try:
            data = await reader.read(10)
            received.append(data)
            writer.write(b'reply')
            await writer.drain()
            await reader.read()
        finally:
            writer.close()
            await writer.wait_closed()
            closed.set()

    listener = await asyncio.start_server(echo, '127.0.0.1', 0)
    port = listener.sockets[0].getsockname()[1]

    async def connect(host, requested_port):
        assert (host, requested_port) == ('example.com', 443)
        return await asyncio.open_connection('127.0.0.1', port)

    monkeypatch.setattr(online, 'open_public_connection', connect)
    output = asyncio.StreamReader()

    def push(message):
        output.feed_data(json.dumps(message).encode() + b'\n')

    class Input:
        def write(self, data):
            message = json.loads(data)
            if message['op'] == 'start':
                push({'op': 'ready', 'v': session_limits.PROTOCOL_VERSION})
                push({'op': 'open', 'id': 1, 'host': 'example.com', 'port': 443})
            elif message['op'] == 'opened':
                push({'op': 'data', 'id': 1, 'data': base64.b64encode(b'hello').decode()})
            elif message['op'] == 'data':
                assert base64.b64decode(message['data']) == b'reply'
                push({'op': 'result', 'result': {'status': 'ok'}})

        async def drain(self):
            pass

    try:
        result = await asyncio.wait_for(online.run_transport(
            SimpleNamespace(stdin=Input(), stdout=output), 'https://example.com'), 2)
        await asyncio.wait_for(closed.wait(), 2)
        assert received == [b'hello']
        assert result['timings']['startup_ms'] >= 0
        assert result['timings']['transport_ms'] >= result['timings']['startup_ms']
        assert result['wire_bytes'] == 10
        assert result['blocked_connections'] == 0
    finally:
        listener.close()
        await listener.wait_closed()


@pytest.mark.skipif(os.environ.get('BELLJAR_TEST_ONLINE') != '1', reason='Explicit live browser test')
async def test_real_browser_backend_and_private_network_boundaries(monkeypatch):
    import json

    # Inject a controlled document through a test-only page route. Backend requests
    # still pass through the production browser route and real guarded TCP relay.
    html = '''<main><p id="api">pending</p><p id="local">pending</p>
    <p id="post">pending</p><p id="delete">pending</p>
    <style>.secret{display:none}</style><p class="secret">HIDDEN PRICE</p><script>
    fetch('https://jsonplaceholder.typicode.com/todos/1').then(r=>r.json())
      .then(d=>document.querySelector('#api').textContent='LIVE BACKEND: '+d.title)
      .catch(()=>document.querySelector('#api').textContent='API FAILED');
    fetch('https://127.0.0.1/').then(()=>document.querySelector('#local').textContent='LOCAL LEAK')
      .catch(()=>document.querySelector('#local').textContent='PRIVATE BLOCKED');
    fetch('https://httpbingo.org/anything', {method:'POST',
        headers:{'Content-Type':'application/json'}, body:JSON.stringify({lookup:'hotel'})})
      .then(r=>r.json()).then(d=>document.querySelector('#post').textContent=
        d.method==='POST' && d.json.lookup==='hotel' ? 'POST BACKEND LOADED' : 'POST FAILED')
      .catch(()=>document.querySelector('#post').textContent='POST FAILED');
    fetch('https://example.com/', {method:'DELETE'})
      .then(()=>document.querySelector('#delete').textContent='DELETE LEAK')
      .catch(()=>document.querySelector('#delete').textContent='DELETE BLOCKED');
    </script></main>'''
    wrapper = '''const {chromium} = require('patchright');
    const launch = chromium.launch.bind(chromium);
    chromium.launch = async options => {
      const browser = await launch(options);
      const newContext = browser.newContext.bind(browser);
      browser.newContext = async options => {
        const context = await newContext(options);
        const newPage = context.newPage.bind(context);
        context.newPage = async () => {
          const page = await newPage();
          await page.route('https://example.com/belljar-fixture', route => route.fulfill({
            status:200, contentType:'text/html; charset=utf-8', body:HTML}));
          return page;
        };
        return context;
      };
      return browser;
    };
    require('/opt/app/online.cjs');'''.replace('body:HTML', 'body:' + json.dumps(html))
    original = asyncio.create_subprocess_exec

    async def create(*command, **kwargs):
        if command[:2] == ('docker', 'run'):
            command = (*command[:-1], '--entrypoint', 'node', command[-1], '-e', wrapper)
        return await original(*command, **kwargs)

    monkeypatch.setattr(asyncio, 'create_subprocess_exec', create)
    result = await online.render('https://example.com/belljar-fixture')
    assert result['status'] == 'ok', result
    assert 'LIVE BACKEND: delectus aut autem' in result['markdown'], result
    assert 'PRIVATE BLOCKED' in result['markdown'], result
    assert 'POST BACKEND LOADED' in result['markdown'], result
    assert 'DELETE BLOCKED' in result['markdown'], result
    assert 'HIDDEN PRICE' not in result['markdown'], result
    assert 'LEAK' not in result['markdown'], result
    assert result['network']['blocked_connections'] >= 1, result
    assert result['network']['blocked_methods'] == 1, result


@pytest.mark.parametrize('ready', [{'op': 'ready'}, {'op': 'ready', 'v': session_limits.PROTOCOL_VERSION - 1},
                                   {'op': 'ready', 'v': str(session_limits.PROTOCOL_VERSION)}])
async def test_fetch_refuses_an_image_older_than_the_server_before_any_page_is_loaded(ready, monkeypatch, tmp_path):
    """An old image has none of the guards added since, and nothing else about its frames shows it. It says `ready`
    before it navigates, so the server stops there: nothing it asks for afterwards is dialled."""
    from types import SimpleNamespace

    state = tmp_path / 'state'
    state.mkdir()
    (state / 'online-image.txt').write_text('sha256:' + '0' * 64)
    monkeypatch.setattr(online, 'ROOT', tmp_path)
    dialled, output = [], asyncio.StreamReader()

    async def connect(host, port):
        dialled.append(host)
        raise OSError('not reached')

    monkeypatch.setattr(online, 'open_public_connection', connect)

    class Input:
        def write(self, data):
            if json.loads(data)['op'] == 'start':
                for frame in (ready, {'op': 'open', 'id': 1, 'host': 'example.com', 'port': 443},
                              {'op': 'result', 'result': {'status': 'unavailable'}}):
                    output.feed_data(json.dumps(frame).encode() + b'\n')

        async def drain(self):
            pass

    async def wait():
        pass

    async def create(*args, **kwargs):
        return SimpleNamespace(returncode=0, wait=wait, stdin=Input(), stdout=output)

    monkeypatch.setattr(asyncio, 'create_subprocess_exec', create)
    result = await asyncio.wait_for(online.render('https://example.com/'), 5)
    assert result == {'status': 'unavailable', 'reason': online.STALE_IMAGE_REASON}, result
    assert 'sh scripts/setup-online.sh' in online.STALE_IMAGE_REASON
    assert dialled == []


def test_the_fetch_container_names_the_same_protocol_version():
    source = (Path(__file__).resolve().parent.parent / 'sandbox/online.cjs').read_text()
    assert f"send({{op:'ready', v:{session_limits.PROTOCOL_VERSION}}})" in source


@pytest.mark.parametrize('html,status', [
    ('<main>In order to continue, we need to verify that you\'re not a robot.</main>', 'blocked'),
    ('<main>Our systems have detected unusual traffic from your computer network.</main>', 'blocked'),
    ('<html><script>let x=1;</script><body></body></html>', 'unavailable'),
    ('<html><head><title>Hotel booking</title></head></html>', 'unavailable'),
    ('<main>Actual hotel listings</main><noscript>Verify that you\'re not a robot</noscript>', 'ok'),
])
async def test_online_classifies_actual_visible_content(html, status, monkeypatch, tmp_path):
    from types import SimpleNamespace

    state = tmp_path / 'state'
    state.mkdir()
    (state / 'online-image.txt').write_text('sha256:' + '0' * 64)
    monkeypatch.setattr(online, 'ROOT', tmp_path)

    async def transport(proc, url):
        return {'status': 'ok', 'url': url, 'html': html, 'headers': {},
                'network': {}, 'blocked_connections': 0, 'wire_bytes': 0}

    async def create(*args, **kwargs):
        async def wait():
            pass
        return SimpleNamespace(returncode=0, wait=wait)

    monkeypatch.setattr(online, 'run_transport', transport)
    monkeypatch.setattr(asyncio, 'create_subprocess_exec', create)
    result = await online.render('https://example.com/')
    assert result['status'] == status, result
    if status == 'ok':
        assert 'robot' not in result['markdown']


@pytest.mark.skipif(os.environ.get('BELLJAR_TEST_ONLINE') != '1', reason='Explicit browser test')
async def test_large_inline_page_data_does_not_overflow_readable_output(monkeypatch):
    # Google Flights embeds megabytes of non-visible page state. The output limit
    # must apply to extracted content, not to scripts that will be discarded.
    wrapper = r'''const {chromium}=require('patchright');
    const launch=chromium.launch.bind(chromium);
    chromium.launch=async options=>{
      const browser=await launch(options);
      const newContext=browser.newContext.bind(browser);
      browser.newContext=async options=>{
        const context=await newContext(options);
        const newPage=context.newPage.bind(context);
        context.newPage=async()=>{
          const page=await newPage();
          await page.route('https://example.com/large-fixture',route=>route.fulfill({
            contentType:'text/html; charset=utf-8', body:'<html><head><script type="application/json">'+
            'x'.repeat(1600000)+'</script></head><body><main><h1>REAL FLIGHT CONTENT</h1>'+
            '<p>This is readable page content, separate from embedded state.</p>'+
            '<span aria-hidden="true">€1234</span></main></body></html>'}));
          return page;
        };
        return context;
      };
      return browser;
    };
    require('/opt/app/online.cjs');'''
    original = asyncio.create_subprocess_exec

    async def create(*command, **kwargs):
        if command[:2] == ('docker', 'run'):
            command = (*command[:-1], '--entrypoint', 'node', command[-1], '-e', wrapper)
        return await original(*command, **kwargs)

    monkeypatch.setattr(asyncio, 'create_subprocess_exec', create)
    result = await online.render('https://example.com/large-fixture')
    assert result['status'] == 'ok', result
    assert 'REAL FLIGHT CONTENT' in result['markdown']
    assert '€1234' in result['markdown']
    assert len(result['markdown']) < 200


@pytest.mark.skipif(os.environ.get('BELLJAR_TEST_ONLINE') != '1', reason='Explicit browser test')
@pytest.mark.parametrize('transient', [True, False])
async def test_browser_navigation_retry_and_safe_failure_details(monkeypatch, transient):
    import json

    from belljar_web.server import render_page

    wrapper = r'''const {chromium}=require('patchright');
    const launch=chromium.launch.bind(chromium);
    chromium.launch=async options=>{
      if (!TRANSIENT) throw new Error('TEST_SECRET must not reach tool output');
      const browser=await launch(options);
      const newContext=browser.newContext.bind(browser);
      browser.newContext=async options=>{
        const context=await newContext(options);
        const newPage=context.newPage.bind(context);
        context.newPage=async()=>{
          const page=await newPage();
          await page.route('https://example.com/retry-fixture',route=>route.fulfill({
            contentType:'text/html; charset=utf-8', body:'<main>REAL RETRIED CONTENT with enough readable text for the readiness check</main>'}));
          const goto=page.goto.bind(page);
          let attempts=0;
          page.goto=async (url,...rest)=>{
            // only the test page: the network guard's start-up check navigates too, and must succeed
            if (url==='https://example.com/retry-fixture' && ++attempts===1) throw new Error('net::ERR_CONNECTION_RESET');
            return goto(url,...rest);
          };
          return page;
        };
        return context;
      };
      return browser;
    };
    require('/opt/app/online.cjs');'''.replace('TRANSIENT', json.dumps(transient))
    original = asyncio.create_subprocess_exec

    async def create(*command, **kwargs):
        if command[:2] == ('docker', 'run'):
            command = (*command[:-1], '--entrypoint', 'node', command[-1], '-e', wrapper)
        return await original(*command, **kwargs)

    monkeypatch.setattr(asyncio, 'create_subprocess_exec', create)
    result = await render_page('https://example.com/retry-fixture')
    if transient:
        assert result['status'] == 'ok', result
        assert 'REAL RETRIED CONTENT' in result['markdown']
        assert result['network']['navigation_attempts'] == 2
    else:
        assert result['status'] == 'unavailable', result
        assert result['phase'] == 'browser_launch'
        assert 'TEST_SECRET' not in json.dumps(result)


def test_multiplexed_relay_does_not_block_unrelated_connections():
    import subprocess

    result = subprocess.run(['node', '--test', str(online.ROOT / 'tests/relay.test.cjs')],
                            capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.skipif(os.environ.get('BELLJAR_TEST_ONLINE') != '1', reason='Explicit browser test')
@pytest.mark.parametrize('compact', [False, True])
async def test_visibility_pruning_preserves_real_text_and_removes_hidden_payloads(monkeypatch, compact):
    import json

    html = '''<html><head><style>body{background:white;color:black}
    @media (max-width:1080px){nav{display:none}}</style></head><body>
    <nav><a href="/chapter">Chapter list</a><a style="display:none" href="/hidden">Hidden link</a></nav><main>
    <p>Normal readable hotel content should remain available for extraction.</p>
    <p id="native-profile"></p><script>
    document.querySelector('#native-profile').textContent='VISIBLE_NATIVE_LINUX '+
      (navigator.userAgent.includes('Linux') && navigator.platform.includes('Linux') &&
       navigator.userAgentData.platform==='Linux' && screen.colorDepth===24);
    </script>
    <p style="opacity:.01">HIDDEN_OPACITY</p>
    <p style="opacity:.2"><span style="opacity:.2">HIDDEN_COMPOSITE_OPACITY</span></p>
    <p style="font-size:0">HIDDEN_FONT</p>
    <p style="position:absolute;left:-10000px">HIDDEN_OFFCANVAS</p>
    <p style="width:1px;height:1px;overflow:hidden">HIDDEN_TINY_CLIPPED</p>
    <p style="position:absolute;clip:rect(0px,0px,0px,0px)">HIDDEN_CLIP</p>
    <p style="color:white">HIDDEN_SAME_COLOR</p>
    <div style="display:contents"><span>VISIBLE_DISPLAY_CONTENTS</span></div>
    <div style="font-size:0"><span style="font-size:16px">VISIBLE_CHILD_FONT</span></div>
    <div style="color:white"><span style="color:black">VISIBLE_CHILD_COLOR</span></div>
    <div style="visibility:hidden"><span style="visibility:visible">VISIBLE_CHILD_VISIBILITY</span></div>
    <div style="height:1800px"></div><p>VISIBLE_BELOW_FOLD</p>
    <p><span style="text-decoration:line-through">OLD_PRICE €1500</span></p>
    <p aria-hidden="true">VISIBLE_PRICE €1234</p><button>VISIBLE_BUTTON_DATE Jan 1–8, 2030</button>
    </main></body></html>'''
    wrapper = r'''const {chromium}=require('patchright');
    const launch=chromium.launch.bind(chromium);
    chromium.launch=async options=>{
      const browser=await launch(options), newContext=browser.newContext.bind(browser);
      browser.newContext=async options=>{
        const context=await newContext(options), newPage=context.newPage.bind(context);
        context.newPage=async()=>{
          const page=await newPage();
          await page.route('https://example.com/visibility-fixture',route=>route.fulfill({
            contentType:'text/html; charset=utf-8',body:HTML}));
          return page;
        };
        return context;
      };
      return browser;
    };require('/opt/app/online.cjs');'''.replace('body:HTML', 'body:' + json.dumps(html))
    original = asyncio.create_subprocess_exec

    async def create(*command, **kwargs):
        if command[:2] == ('docker', 'run'):
            command = (*command[:-1], '--entrypoint', 'node', command[-1], '-e', wrapper)
        return await original(*command, **kwargs)

    monkeypatch.setattr(asyncio, 'create_subprocess_exec', create)
    result = await online.render('https://example.com/visibility-fixture', compact=compact)
    assert result['status'] == 'ok', result
    text = result['markdown'].replace('\\_', '_')
    assert 'HIDDEN_' not in text, text
    assert 'Chapter list' not in text
    if compact:
        assert ('Chapter list', 'https://example.com/chapter') in result['_links']
        assert not any(label == 'Hidden link' for label, _ in result['_links'])
    assert '~~OLD_PRICE €1500~~' in text, text
    for marker in ['DISPLAY_CONTENTS', 'CHILD_FONT', 'CHILD_COLOR', 'CHILD_VISIBILITY',
                   'BELOW_FOLD', 'PRICE €1234', 'BUTTON_DATE Jan 1–8, 2030', 'NATIVE_LINUX true']:
        assert 'VISIBLE_' + marker in text, text
