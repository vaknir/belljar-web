"""Online browser with public-only TLS tunnels over Docker stdio, no container NIC.

The browser owns TLS and HTTP sessions. The host only relays bounded opaque TCP data
and resolves each connection to a validated public IP (no DNS check/use race).
"""

import asyncio
import json
import re
import time
import uuid
from urllib.parse import urlsplit

from . import config, runtime
from .analysis import html_checks, off_loop, soup_to_markdown
from .guards import detect_challenge
from .network import Blocked, public_ip, resolve_public, validate_url
from .outbound import (
    PAGE_ADDRESS_CHARS,
    clean_line,
    counters,
    markdown_line,
    safe_address,
)
from .runtime import ROOT
from .session_limits import PROTOCOL_VERSION
from .tunnel import Valve


class BrowserConnector:
    """One resolver transport per browser. No DNS answer or target socket caching."""

    def __init__(self):
        self.pool = None

    async def __call__(self, host, port):
        if config.settings().dns_endpoint is None:
            return await open_public_connection(host, port)
        if self.pool is None:
            from .doh import new_pool

            self.pool = new_pool()
        return await open_public_connection(host, port, pool=self.pool)

    async def aclose(self):
        if self.pool is not None:
            await self.pool.aclose()


async def open_public_connection(host, port, *, pool=None):
    if not isinstance(host, str) or not host or port != 443:
        raise Blocked("Online browsing permits HTTPS on port 443 only")
    authority = f"[{host}]" if ':' in host else host
    parsed = urlsplit(validate_url(f"https://{authority}:443/"))
    if parsed.hostname != host.lower():
        raise Blocked("Invalid tunnel hostname")
    addresses = await resolve_public(host, port, **({'pool': pool} if pool is not None else {}))
    for address in addresses:
        public_ip(address)
    last_exc = None
    for address in addresses:
        try:
            return await asyncio.wait_for(asyncio.open_connection(address, port), 8)
        except (OSError, TimeoutError) as exc:
            last_exc = exc
    raise last_exc


STALE_IMAGE_REASON = ('The browser image is older than this server and has fewer network guards. '
                      'Run belljar setup or, from source, sh scripts/setup-online.sh')


# The next step where no browser was ever set up. The version matters, as each one keeps its own browser image.
ADD_BROWSER = (
    'To add the browser, the user can run belljar setup --prepare-only '
    f'(without an installed belljar: uvx --from belljar-web=={runtime.VERSION} belljar setup --prepare-only, '
    'or from source: sh scripts/setup-render.sh && sh scripts/setup-online.sh). '
    'Each Belljar version needs its own browser, so this also appears after an upgrade until setup has run again.'
)


class BrowserNotSetUp(Blocked):
    """No browser image was ever set up here. The one failure after which the reading tools use static HTML instead."""


class InvalidPin(Blocked):
    """The file that pins the browser image is damaged: a broken installation, never the fault of an address."""


class StaleImage(Blocked):
    """The pinned image does not speak this server's protocol version."""


FAILURE_STATUSES = frozenset({'unavailable', 'blocked', 'rate_limited'})


def network_counters(data):
    host = {key: data.get(key, 0) for key in ('blocked_connections', 'wire_bytes')}
    return counters(data.get('network')) | counters(host)


def failure_result(data):
    """A result of the browser container that is not a page. The container ran the page's scripts, so only the fields
    online.cjs sends are passed on, each cleaned and capped."""
    status = data.get('status')
    out = {'status': status if status in FAILURE_STATUSES else 'unavailable'}
    for key, limit in (('phase', 40), ('error_kind', 64), ('reason', 200)):
        if isinstance(data.get(key), str):
            out[key] = clean_line(data[key], limit)
    http_status = data.get('http_status')
    if isinstance(http_status, int) and 0 <= http_status <= 999:
        out['http_status'] = http_status
    return out | {'network': network_counters(data), 'timings': counters(data.get('timings'))}


async def run_transport(proc, url):
    """Bounded multiplexed stream protocol. stdout is never interpreted as commands."""
    lock = asyncio.Lock()
    started = time.monotonic()
    startup_ms = None

    async def send(message):
        async with lock:
            proc.stdin.write(json.dumps(message).encode() + b'\n')
            await proc.stdin.drain()

    # Late-bound so tests (and any future wrapper) can patch online.open_public_connection.
    connector = BrowserConnector()
    mux = Valve(send, connector,
                    wire_limit=24_000_000, connection_limit=64)
    start = {'op': 'start', 'url': url}
    if config.settings().adaptive_ready:
        start['adaptive_ready'] = True
    try:
        await send(start)
        while line := await proc.stdout.readline():
            message = json.loads(line)
            op = message.get('op')
            if op == 'result':
                return {**message['result'], 'blocked_connections': mux.blocked_connections,
                        'wire_bytes': mux.wire_bytes,
                        'timings': {'startup_ms': startup_ms,
                                    'transport_ms': round((time.monotonic() - started) * 1000, 2)}}
            if op == 'ready':
                # Said before the page is loaded: nothing an old image asks for afterwards is dialled.
                if message.get('v') != PROTOCOL_VERSION:
                    raise StaleImage(STALE_IMAGE_REASON)
                if startup_ms is not None:
                    raise Blocked('Duplicate browser readiness')
                startup_ms = round((time.monotonic() - started) * 1000, 2)
            elif await mux.handle(message):
                pass  # open/data/close tunnel ops
            elif op == 'error':
                raise Blocked("Online browser failed; no host-browser fallback")
            else:
                raise Blocked("Invalid browser protocol")
        raise Blocked("Online browser exited before returning content")
    finally:
        try:
            await mux.aclose()
        finally:
            await connector.aclose()


def docker_command(name, image, *, labels=(), memory_mb=1024, oom_score_adj=None):
    """The one source of truth for container isolation flags (fetch and sessions).

    Sessions add only `--label` pairs and an OOM preference, and may raise the memory ceiling; every
    security-relevant flag is identical. `--memory-swap` equals `--memory`, so no container gets swap.
    The image must stay the last element.
    """
    label_args = [arg for label in labels for arg in ('--label', label)]
    oom_args = [] if oom_score_adj is None else [f'--oom-score-adj={int(oom_score_adj)}']
    return ['docker', 'run', '--rm', '-i', '--name', name, '--network=none',
            '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges:true',
            '--security-opt=seccomp=' + str(ROOT / 'sandbox/seccomp.json'),
            '--user=pwuser', f'--memory={memory_mb}m', f'--memory-swap={memory_mb}m', '--cpus=2', '--pids-limit=256',
            # No log driver: stdout is the protocol channel (page data, tunnel bytes). Docker's default
            # json-file log would persist all of it on disk. Attached stdio still works.
            '--log-driver=none', '--shm-size=128m', '--tmpfs=/tmp:rw,nosuid,nodev,size=192m', *oom_args, *label_args, image]


def pinned_image():
    """The pinned online image id, or None when setup-online.sh has not been run."""
    image_file = (runtime.WORK if runtime.INSTALLED else ROOT) / 'state/online-image.txt'
    try:
        if not image_file.exists():
            return None
        image = image_file.read_text().strip()
    except (OSError, UnicodeDecodeError):   # its text can name a local path
        raise InvalidPin('Invalid pinned online image') from None
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', image):
        raise InvalidPin('Invalid pinned online image')
    return image


def browser_pinned():
    """Whether a browser was ever set up here. Never raises: a damaged pin is a browser with a problem, not a missing one."""
    try:
        return pinned_image() is not None
    except InvalidPin:
        return True


def _readable(html, headers, final_url, compact=False):
    """(findings, Markdown content) of a rendered page."""
    soup, findings = html_checks(html, headers)
    # No-JavaScript fallbacks are not visible in this JavaScript-enabled browser.
    for node in soup(['noscript']):
        node.decompose()
    title = markdown_line(soup.title.get_text(' ', strip=True), 300) if soup.title else ''
    if soup.head:
        soup.head.decompose()
    content = soup_to_markdown(soup, final_url, compact)
    content['title'] = title
    return findings, content


async def render(url, compact=False):
    validate_url(url)
    if urlsplit(url).scheme != 'https':
        raise Blocked('Online browsing requires HTTPS')
    image = pinned_image()
    if image is None:
        raise BrowserNotSetUp('Run belljar setup or, from source, sh scripts/setup-online.sh')
    name = 'belljar-web-online-' + uuid.uuid4().hex
    command = docker_command(name, image)
    proc = await asyncio.create_subprocess_exec(*command, stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL, limit=2_500_000)
    try:
        try:
            async with asyncio.timeout(55):
                data = await run_transport(proc, url)
        except StaleImage:
            return {'status': 'unavailable', 'reason': STALE_IMAGE_REASON}
        if data.get('status') != 'ok':
            return failure_result(data)
        final_url = validate_url(data['url'])
        html = data['html']
        if len(html.encode()) > 1_500_000:
            raise Blocked('Rendered output exceeds limit')
        # CPU-bound on a large page: off the event loop, so other tool calls and sessions keep running meanwhile.
        findings, content = await off_loop(_readable, html, data.get('headers', {}), final_url, compact)
        shown_url = safe_address(final_url, PAGE_ADDRESS_CHARS)
        timings, network = counters(data.get('timings')), network_counters(data)
        metadata = {'source_url': shown_url, 'rendering': 'online_isolated',
                    'browser': 'patchright_chromium', 'timings': timings, 'network': network}
        if detect_challenge(content['title'], content['markdown']):
            return {'status': 'blocked', 'reason': 'Site requires verification', **metadata}
        if not content['markdown'].strip():
            return {'status': 'unavailable', 'reason': 'No readable page content after bounded wait',
                    **metadata}
        return {'status': 'ok', 'source_url': shown_url, 'trust': 'untrusted_web_data',
                'rendering': 'online_isolated', 'browser': 'patchright_chromium',
                'timings': timings, 'network': network,
                'completeness': ('Page may still be loading after a bounded recheck; missing content must not be inferred'
                                 if network.get('content_may_be_incomplete') else
                                 'Snapshot after bounded wait; missing content must not be inferred'),
                'security': {'decision': 'isolated_execution', 'complete': False,
                    'findings': findings, 'scope': 'Live scripts execute before inspection. Isolation, '
                    'not passive screening, is the execution boundary. No malware-free verdict.'},
                **content}
    finally:
        async def _cleanup():
            if proc.returncode is None:
                proc.kill()
                await proc.wait()
            if proc.returncode != 0:
                cleanup = await asyncio.create_subprocess_exec('docker', 'rm', '-f', name,
                    stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
                await cleanup.wait()

        try:
            await asyncio.shield(_cleanup())
        except asyncio.CancelledError:
            pass
