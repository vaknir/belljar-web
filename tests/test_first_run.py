"""A first launch: no browser image, no CA certificates, no Node.js, an old uv, no Docker."""

import asyncio
import datetime
import json
import os
import runpy
import shutil
import ssl
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import aiohttp
import certifi
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastmcp import Client

from belljar_web import doh, network, online, runtime, server
from belljar_web.installer import cli, setup, upgrades
from tests.test_doctor import doctor

ROOT = Path(__file__).resolve().parents[1]
URL = 'https://example.org/'
ARTICLE = '<title>Guide</title><main>' + 'A plain article. ' * 20 + '</main>'
SHELL = '<script src="/app.js"></script><main>Loading</main>'


# ---- No browser was ever set up: the reading tools use static HTML and say so.

@pytest.fixture
def static_site(monkeypatch):
    """The network behind the static path. Returns the list of addresses it was asked for."""
    site = SimpleNamespace(asked=[], https_only=[], html=ARTICLE)

    async def fetch_public(url, https_only=False):
        site.asked.append(url)
        site.https_only.append(https_only)
        return url, site.html, {}

    async def no_scripts(sources):
        return [{'complete': False, 'findings': []} for _ in sources]

    async def no_download(*args, **kwargs):
        raise network.Blocked('no script download in this test')

    monkeypatch.setattr(server, 'fetch_public', fetch_public)
    monkeypatch.setattr('belljar_web.analysis.analyze_js_batch', no_scripts)
    monkeypatch.setattr('belljar_web.analysis.fetch', no_download)
    monkeypatch.setattr(online, 'pinned_image', lambda: None)
    monkeypatch.setattr(server.reader, '_pages', type(server.reader._pages)())
    return site


def assert_static_with_notice(result):
    assert result['status'] == 'ok' and result['rendering'] == 'static'
    assert result['notice'] == server.NO_BROWSER
    assert 'scripts did not run' in server.NO_BROWSER and 'belljar setup' in server.NO_BROWSER
    assert 'from source: sh scripts/setup-render.sh && sh scripts/setup-online.sh' in server.NO_BROWSER


async def test_bare_launch_reads_static_html_and_says_so(static_site):
    async with Client(server.mcp) as client:
        result = (await client.call_tool('fetch', {'url': URL})).structured_content
        explicit = (await client.call_tool('fetch', {'url': URL, 'render': False})).structured_content
    assert_static_with_notice(result)
    assert 'A plain article.' in result['markdown'] and result['title'] == 'Guide'
    assert not {'notice', 'rendering'} & set(explicit)
    assert static_site.asked == [URL, URL]


@pytest.mark.parametrize('mode', ['read', 'auto', 'full'])
async def test_compact_fetch_falls_back_in_every_mode(static_site, mode):
    static_site.html = SHELL
    result = await server.agent_fetch(URL, mode=mode)
    assert_static_with_notice(result)
    assert 'Loading' in result['markdown']
    assert static_site.asked == [URL], 'auto keeps the page it already has'


async def test_research_keeps_its_static_result(static_site):
    static_site.html = SHELL
    result = await server.research(URL, query='Loading')
    assert_static_with_notice(result)
    assert result['found'] and result['may_need_javascript'] and static_site.asked == [URL]
    again = await server.research(URL, snapshot=result['snapshot'])
    assert_static_with_notice(again)
    static_site.html = ARTICLE
    assert 'notice' not in await server.research(URL + 'article'), 'no browser was needed'


async def test_fallback_is_https_only_like_the_browser(static_site):
    for read in (server.fetch, server.agent_fetch):
        refused = await read('http://example.org/')
        assert refused == {'status': 'blocked', 'reason': 'Online browsing requires HTTPS'}
    assert static_site.asked == []
    for read in (server.fetch, server.agent_fetch):
        assert_static_with_notice(await read(URL))
    await server.fetch(URL, render=False)
    assert static_site.https_only == [True, True, False], 'only a read in place of the browser is limited to HTTPS'


async def test_https_only_covers_every_redirect_before_it_is_requested(monkeypatch):
    hops = {URL: 'http://example.org/plain', 'http://example.org/plain': URL + 'end'}
    asked = []

    class Response:
        def __init__(self, url):
            self.url, self.status = url, 302 if url in hops else 200
            self.headers = {'Location': hops[url]} if url in hops else {'Content-Type': 'text/html'}
            self.content = self

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            pass

        def raise_for_status(self):
            pass

        async def iter_chunked(self, size):
            yield b'<p>Text</p>'

    def get(session, url):
        asked.append(url)
        return Response(url)

    monkeypatch.setattr(network, 'get_with_retries', get)
    with pytest.raises(network.Blocked, match='requires HTTPS'):
        await network.fetch(URL, https_only=True)
    assert asked == [URL], 'the http address was never requested'
    assert (await network.fetch(URL))[0] == URL + 'end', 'an explicit static read follows it as before'


@pytest.mark.parametrize('read', [
    server.fetch, server.agent_fetch, lambda url: server.agent_fetch(url, mode='auto'), server.research,
    lambda url: server.agent_fetch(url, mode='full'),
])
async def test_a_read_in_place_of_the_browser_is_judged_like_every_static_answer(static_site, read):
    """A bot wall and a page without text are failures here too, and the hint names no browser that is not there."""
    static_site.html = '<title>Reddit - Prove your humanity</title><body><script src="/a.js"></script><p>Prove your humanity</p></body>'
    wall = await read(URL)
    assert wall['status'] == 'blocked' and 'verification challenge' in wall['reason'] and 'markdown' not in wall
    static_site.html = '<title>Shop</title><body><script src="/app.js"></script><div id="root"></div></body>'
    empty = await read(URL)
    assert empty['status'] == 'unavailable' and empty['reason'] == server.NO_TEXT_REASON
    assert empty['notice'] == server.NO_BROWSER and empty['rendering'] == 'static'
    assert empty['hint'] == server.NO_TEXT_SETUP_HINT and 'render=true' not in empty['hint']


@pytest.mark.parametrize('read', [
    lambda url: server.fetch(url, render=False), lambda url: server.research(url, static_only=True),
    lambda url: server.research(url, terms=['lamp']),
])
async def test_a_static_read_never_sends_the_agent_to_a_browser_that_is_not_there(static_site, read):
    static_site.html = '<title>Shop</title><body><script src="/app.js"></script><div id="root"></div></body>'
    empty = await read(URL)
    assert empty['status'] == 'unavailable' and empty['hint'] == server.NO_TEXT_SETUP_HINT and empty['notice'] == server.NO_BROWSER
    static_site.html = ARTICLE
    assert 'notice' not in await read(URL + 'article'), 'a good static read needs no browser'


async def test_the_size_limit_names_only_tools_the_server_has(monkeypatch, static_site):
    async def too_large(url, https_only=False):
        return url, network.DocumentPrefix('<p>Beginning'), {}

    monkeypatch.setattr(server, 'fetch_public', too_large)
    for compact, named in ((False, False), (True, True)):
        monkeypatch.setattr(server, 'SETTINGS', SimpleNamespace(reader=False, compact=compact))
        reason = (await server.fetch(URL))['reason']
        assert ('Use research' in reason) == named and 'BELLJAR_MAX_PAGE_BYTES' in reason


@pytest.mark.parametrize('missing', ['node', 'helpers'])
async def test_scripts_are_not_requested_when_nothing_can_inspect_them(monkeypatch, tmp_path, missing):
    """The host's script requests exist to screen the scripts. Without the inspector they would only tell third parties who reads."""
    from belljar_web import analysis

    async def request(*args, **kwargs):
        raise AssertionError('a script was requested')

    monkeypatch.setattr(analysis, 'fetch', request)
    monkeypatch.setattr(analysis, 'WORK', tmp_path)
    monkeypatch.setattr(shutil, 'which', lambda name: None if missing == 'node' else '/usr/bin/' + name)
    html = '<script src="http://tracker.example/1.js"></script><script src="/2.js"></script><p>Text</p>'
    report = await analysis.inspect(URL, html, {})
    assert report['complete'] is False and report['decision'] == 'text_only'
    reason = 'node_unavailable' if missing == 'node' else 'analyzer_unavailable'
    assert [s['reason'] for s in report['scripts']] == [reason] * 2


async def test_links_alone_still_answer_a_request_for_links_without_a_browser(static_site):
    static_site.html = '<title>Shop</title><body><nav><a href="/a">→</a></nav><div id="root"></div></body>'
    for mode in ('read', 'auto'):
        result = await server.agent_fetch(URL, mode=mode, links='')
        assert_static_with_notice(result)
        assert 'https://example.org/a' in result['markdown']


@pytest.mark.parametrize('outcome', [
    online.StaleImage('stale'), network.Blocked('Invalid pinned online image'), FileNotFoundError('docker'),
    TimeoutError(), {'status': 'unavailable', 'reason': online.STALE_IMAGE_REASON},
    # A page can choose this text: only the host's own exception leads to the static path.
    {'status': 'unavailable', 'reason': 'Run belljar setup or, from source, sh scripts/setup-online.sh'},
])
async def test_every_other_browser_failure_stays_a_failure(static_site, monkeypatch, outcome):
    async def render(url, compact=False):
        if isinstance(outcome, dict):
            return dict(outcome)
        raise outcome

    monkeypatch.setattr(online, 'render', render)
    for read in (server.fetch, server.agent_fetch):
        result = await read(URL)
        assert result['status'] in {'unavailable', 'blocked'} and not {'markdown', 'notice'} & set(result)
    assert static_site.asked == []


# ---- CA certificates

@pytest.mark.parametrize('cafile,capath,loaded,fallback', [
    (None, None, 0, True),                 # python.org's macOS build
    ('/etc/ssl/cert.pem', None, 0, False),
    (None, '/etc/ssl/certs', 0, False),    # Debian: read during the handshake
    (None, None, 130, False),
])
def test_certifi_only_without_any_default_trust(monkeypatch, cafile, capath, loaded, fallback):
    made = []

    def create(cafile=None):
        made.append(cafile)
        return SimpleNamespace(cert_store_stats=lambda: {'x509_ca': loaded})

    monkeypatch.setattr(ssl, 'get_default_verify_paths', lambda: SimpleNamespace(cafile=cafile, capath=capath))
    monkeypatch.setattr(ssl, 'create_default_context', create)
    context = network.certifi_context()
    assert (context is not None) == fallback
    assert (certifi.where() in made) == fallback


@pytest.mark.parametrize('name', ['SSL_CERT_FILE', 'SSL_CERT_DIR'])
def test_the_operators_ca_certificates_are_never_replaced(monkeypatch, tmp_path, name):
    for other in ('SSL_CERT_FILE', 'SSL_CERT_DIR'):
        monkeypatch.setenv(other, '/nonexistent')
    monkeypatch.setenv(name, str(certificate(tmp_path / 'company.pem') if name == 'SSL_CERT_FILE' else tmp_path))
    assert network.certifi_context() is None


@pytest.mark.parametrize('name', ['SSL_CERT_FILE', 'SSL_CERT_DIR'])
def test_a_wrong_path_to_the_operators_certificates_trusts_nobody(no_default_trust, monkeypatch, name):
    assert network.certifi_context() is not None
    monkeypatch.setenv(name, '/nonexistent/company-ca')
    assert network.certifi_context() is None, 'never the public CAs instead of the chosen ones'


@pytest.fixture
def no_default_trust(monkeypatch):
    """This interpreter as python.org ships it: nothing at the default paths and an empty store."""
    real = ssl.create_default_context
    for name in ('SSL_CERT_FILE', 'SSL_CERT_DIR'):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(ssl, 'get_default_verify_paths', lambda: SimpleNamespace(cafile=None, capath=None, openssl_capath='/none'))
    monkeypatch.setattr(ssl, 'create_default_context',
                        lambda cafile=None: real(cafile=cafile) if cafile else ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
    network._page_tls.cache_clear()
    yield
    network._page_tls.cache_clear()


def certificate(path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'site.example')])
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - datetime.timedelta(minutes=1)).not_valid_after(now + datetime.timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName('site.example')]), critical=False)
            .sign(key, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    path.write_bytes(cert.public_bytes(pem) + key.private_bytes(
        pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return path


async def test_the_fallback_still_verifies(no_default_trust, monkeypatch, tmp_path):
    """Real handshakes: the bundle's CA and the right name pass, another name or an unknown CA does not."""
    known, unknown = certificate(tmp_path / 'known.pem'), certificate(tmp_path / 'unknown.pem')
    monkeypatch.setattr(certifi, 'where', lambda: str(known))
    context = network._page_tls()

    async def handshake(served, hostname):
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(served)
        async with await asyncio.start_server(lambda r, w: w.close(), '127.0.0.1', 0, ssl=tls) as listener:
            port = listener.sockets[0].getsockname()[1]
            _, writer = await asyncio.open_connection('127.0.0.1', port, ssl=context, server_hostname=hostname)
            writer.close()

    await handshake(known, 'site.example')
    for served, hostname in ((known, 'other.example'), (unknown, 'site.example')):
        with pytest.raises(ssl.SSLCertVerificationError):
            await handshake(served, hostname)


async def test_page_fetch_and_dns_use_the_fallback(no_default_trust, monkeypatch):
    seen = []

    class Connector(aiohttp.TCPConnector):
        def __init__(self, **kwargs):
            seen.append(kwargs['ssl'])
            super().__init__(**kwargs)

    monkeypatch.setattr(aiohttp, 'TCPConnector', Connector)
    with pytest.raises(network.Blocked):
        await network.fetch('https://127.0.0.1/')
    assert isinstance(seen[0], ssl.SSLContext) and seen[0].cert_store_stats()['x509_ca'] > 50
    with monkeypatch.context() as patch:
        patch.setattr(sys, 'platform', 'linux')
        patch.setattr(doh.httpcore2, 'default_ssl_context', lambda: ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
        pool = doh.new_pool()
    assert pool._ssl_context.cert_store_stats()['x509_ca'] > 50
    assert pool._ssl_context is not seen[0], 'each client sets its own ALPN on its context'
    with monkeypatch.context() as patch:
        patch.setattr(sys, 'platform', 'darwin')
        assert doh.new_pool()._ssl_context is None, 'the system keychain'


async def test_dns_keeps_the_system_bundle_that_its_own_client_finds(no_default_trust, monkeypatch):
    """httpcore2 looks for the bundles of the Linux distributions itself. A company's CA there must not give way to certifi."""
    system = ssl.create_default_context(cafile=certifi.where())   # stands for the bundle it found
    monkeypatch.setattr(sys, 'platform', 'linux')
    monkeypatch.setattr(doh.httpcore2, 'default_ssl_context', lambda: system)
    assert doh.new_pool()._ssl_context is None


@pytest.mark.parametrize("entry,kept", [("5ed36f99.0", True), ("ca-bundle.crt", False)])
def test_dns_keeps_the_system_directory_when_the_variable_is_empty(no_default_trust, monkeypatch, tmp_path, entry, kept):
    """SSL_CERT_DIR="" from a client's settings: httpcore2 still reads Debian's directory, whose certificates no count shows in advance."""
    (tmp_path / entry).touch()
    monkeypatch.setenv('SSL_CERT_DIR', '')
    monkeypatch.setattr(sys, 'platform', 'linux')
    monkeypatch.setattr(ssl, 'get_default_verify_paths', lambda: ssl.DefaultVerifyPaths(None, None, 'SSL_CERT_FILE', '/none', 'SSL_CERT_DIR', str(tmp_path)))
    monkeypatch.setattr(doh.httpcore2, 'default_ssl_context', lambda: ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
    assert (doh.new_pool()._ssl_context is None) == kept


def refused_certificate():
    key = SimpleNamespace(host='site.example', port=443, is_ssl=True, ssl=True)
    return aiohttp.ClientConnectorCertificateError(key, ssl.SSLCertVerificationError('TEXT FROM THE SITE'))


async def test_an_untrusted_certificate_has_its_own_reason(monkeypatch):
    async def refused(url):
        raise refused_certificate()

    monkeypatch.setattr(server, 'fetch_public', refused)
    result = await server.fetch(URL, render=False)
    assert result == {'status': 'unavailable', 'reason': network.UNTRUSTED_CERTIFICATE}
    assert 'certificate' in result['reason']


async def test_an_untrusted_resolver_has_its_own_reason(monkeypatch):
    async def refused(*args):
        raise doh.httpcore2.ConnectError('TEXT FROM THE NETWORK') from ssl.SSLCertVerificationError()

    monkeypatch.setattr(doh, '_query', refused)
    with pytest.raises(network.Blocked, match="resolver's certificate could not be verified") as error:
        await doh.resolve('example.com', doh.PROVIDERS['quad9'])
    assert 'TEXT' not in str(error.value)


def test_the_feed_update_reports_an_untrusted_certificate_without_a_traceback(monkeypatch):
    async def refused(*args, **kwargs):
        raise refused_certificate()

    monkeypatch.setattr(network, 'fetch', refused)
    monkeypatch.setattr(sys, 'argv', ['update-feeds.py', 'retire'])
    with pytest.raises(SystemExit, match='Feed update failed. .*certificate could not be verified'):
        runpy.run_path(str(ROOT / 'scripts/update-feeds.py'), run_name='__main__')


# ---- Node.js is optional for the reader only

@pytest.fixture
def machine(tmp_path, monkeypatch):
    """A computer with the programs in `found`, whose commands succeed unless they are listed in `broken`."""
    state = SimpleNamespace(found={'docker', 'node', 'npm'}, node='24', ran=[], broken={})
    monkeypatch.setenv('HOME', str(tmp_path))
    monkeypatch.setattr(runtime, 'HOME', tmp_path / 'state')
    monkeypatch.setattr(runtime, 'WORK', tmp_path / 'state/versions/test')
    monkeypatch.setattr(runtime, 'INSTALLED', True)
    assets = tmp_path / 'assets'
    (assets / 'packaging').mkdir(parents=True)
    (assets / 'packaging/browser.json').write_text(json.dumps(
        {'version': runtime.VERSION, 'protocol': setup.PROTOCOL_VERSION, 'digest': 'sha256:' + 'a' * 64}))
    for name in ('data', 'scripts', 'package.json', 'package-lock.json'):
        (assets / name).symlink_to(ROOT / name)
    monkeypatch.setattr(runtime, 'ROOT', assets)

    def output(command, **options):
        if command[0] not in state.found:
            raise FileNotFoundError(command[0])
        return state.node

    def run(command, **options):
        command = [str(part) for part in command]
        state.ran.append(command)
        if command[:2] == ['npm', 'ci']:
            (Path(options['cwd']) / 'node_modules').mkdir()
        for start, error in state.broken.items():
            if ' '.join(command).startswith(start):
                raise error(1, command)
        return subprocess.CompletedProcess(command, 0, '', '')

    monkeypatch.setattr(shutil, 'which', lambda name: '/usr/bin/' + name if name in state.found else None)
    monkeypatch.setattr(subprocess, 'check_output', output)
    monkeypatch.setattr(subprocess, 'run', run)
    monkeypatch.setattr(setup, 'inspect_image', lambda ref: 'sha256:' + 'b' * 64)
    monkeypatch.setattr(setup, 'probe', lambda image: None)
    return state


@pytest.mark.parametrize('found,node', [(set(), '24'), ({'node'}, '24'), ({'node', 'npm'}, '18'), ({'node', 'npm'}, '')])
def test_reader_setup_works_without_a_usable_node(machine, capsys, found, node):
    machine.found, machine.node = found, node
    assert cli.main(['setup', '--prepare-only', '--profile', 'reader']) == 0
    printed = capsys.readouterr()
    notes = [line for line in printed.out.splitlines() if 'Script inspection is off' in line]
    assert len(notes) == 1 and 'install Node.js and run this setup again' in notes[0]
    assert machine.ran == [] and printed.err == ''
    upgrades.check_local(reader=True)
    assert cli.main(['setup', '--prepare-only']) == 1, 'the browser profiles keep requiring Node.js'
    assert machine.ran == []


def test_reader_setup_with_node_still_prepares_the_inspection(machine, capsys):
    machine.found = {'node', 'npm'}
    assert cli.main(['setup', '--prepare-only', '--profile', 'reader']) == 0
    assert [command[0] for command in machine.ran] == ['npm', sys.executable]
    assert 'Script inspection is off' not in capsys.readouterr().out


@pytest.mark.parametrize('found,node,expected', [
    ({'docker', 'node', 'npm'}, '18', 'Install Node.js 20 or newer'),
    ({'node', 'npm'}, '24', 'Install Docker Desktop or Docker Engine and retry setup, or use --profile reader'),
])
def test_browser_setup_names_what_is_missing(machine, capsys, found, node, expected):
    machine.found, machine.node = found, node
    assert cli.main(['setup', '--prepare-only']) == 1
    assert expected in capsys.readouterr().err and machine.ran == []


@pytest.mark.parametrize('version', [None, 'v18.20.0', 'nonsense'])
def test_reader_doctor_reports_node_as_a_notice(monkeypatch, capsys, version):
    monkeypatch.setattr(doctor.shutil, 'which', lambda name: '/usr/bin/node' if version and name == 'node' else None)
    monkeypatch.setattr(doctor.subprocess, 'run', lambda *a, **kw: SimpleNamespace(stdout=f'{version}\n', returncode=0))
    monkeypatch.setattr(doctor.runtime, 'INSTALLED', True)
    monkeypatch.setattr(doctor.runtime, 'WORK', Path('/nonexistent'))
    assert doctor.main(['--reader', '--json']) == 0
    checks = {check['name']: check for check in json.loads(capsys.readouterr().out)['checks']}
    assert checks['node']['status'] == 'warn' and 'Script inspection is off' in checks['node']['detail']
    assert not {'helpers', 'retire_feed'} & set(checks), 'one cause, one notice'
    monkeypatch.setattr(doctor, 'check_docker', lambda root: [])
    monkeypatch.setattr(doctor, 'check_searxng', lambda: doctor.CheckResult('searxng', 'ok', 'stubbed'))
    assert {check.name: check.status for check in doctor.run_checks()}['node'] == 'fail'


def test_reader_doctor_reports_missing_helpers_as_a_notice(monkeypatch, tmp_path):
    """Node.js without npm (Debian's package): the setup leaves the helpers out, and reading still works."""
    monkeypatch.setattr(doctor, 'check_node', lambda: doctor.CheckResult('node', 'ok', 'v24'))
    monkeypatch.setattr(doctor.runtime, 'INSTALLED', True)
    monkeypatch.setattr(doctor.runtime, 'WORK', tmp_path)
    checks = {check.name: check for check in doctor.run_checks(reader=True)}
    assert checks['helpers'].status == 'warn'
    for check in (checks['helpers'], checks.get('retire_feed')):
        if check and check.hint:
            assert '--client <your client>' in check.hint, 'only a client setup puts the folder of Node.js on the PATH of the server'


# ---- The browser download

def test_setup_announces_the_browser_download(machine, capsys, monkeypatch):
    run = subprocess.run

    def noting(command, **options):
        if command[:2] == ['docker', 'pull']:
            announced = capsys.readouterr().out
            assert '1.3 GB' in announced and 'several minutes' in announced
        return run(command, **options)

    monkeypatch.setattr(subprocess, 'run', noting)
    assert cli.main(['setup', '--prepare-only']) == 0
    assert [command[:2] for command in machine.ran][:2] == [['docker', 'info'], ['docker', 'pull']]


@pytest.mark.parametrize('command,error,expected', [
    ('docker info', subprocess.CalledProcessError, 'Start Docker Desktop or the Docker service'),
    ('docker info', subprocess.TimeoutExpired, 'Start Docker Desktop or the Docker service'),
    ('docker pull', subprocess.CalledProcessError, 'The browser download failed or timed out. Check the connection'),
    ('docker pull', subprocess.TimeoutExpired, 'The browser download failed or timed out. Check the connection'),
    ('npm ci', subprocess.CalledProcessError, 'helpers could not be installed. Check the connection'),
    (sys.executable, subprocess.CalledProcessError, 'feed could not be downloaded. Check the connection'),
])
def test_a_failed_setup_step_ends_in_the_next_step(machine, capsys, command, error, expected):
    machine.broken = {command: error}
    assert cli.main(['setup', '--prepare-only']) == 1
    lines = capsys.readouterr().err.splitlines()
    assert len(lines) == 1 and expected in lines[0]
    assert 'Command' not in lines[0] and 'exit status' not in lines[0]
    assert ' '.join(machine.ran[-1]).startswith(command), 'nothing runs after the failure'


@pytest.mark.parametrize('profile,flag', [([], ''), (['--profile', 'reader'], ' --reader')])
def test_a_managed_release_that_is_gone_says_so(machine, capsys, monkeypatch, profile, flag):
    monkeypatch.setattr(upgrades, 'active', lambda: '1.3.0')

    def gone(command, **options):
        raise FileNotFoundError(command[0])

    monkeypatch.setattr(subprocess, 'run', gone)
    assert cli.main(['setup', '--prepare-only', '--skip-feed', *profile]) == 1
    assert capsys.readouterr().err.splitlines() == [
        'belljar: The installed release 1.3.0 is missing or damaged. Install it again with belljar update 1.3.0' + flag]


def test_a_managed_release_ends_in_the_next_step_too(machine, capsys, monkeypatch):
    monkeypatch.setattr(upgrades, 'active', lambda: '1.3.0')
    machine.broken = {str(upgrades.interpreter('1.3.0')): subprocess.CalledProcessError}
    assert cli.main(['setup', '--prepare-only', '--skip-feed']) == 1
    assert capsys.readouterr().err.splitlines() == [
        'belljar: Preparing the release did not finish. Follow the message above and run the command again']


@pytest.mark.parametrize('reply,expected', [
    ('', 'container could not be started. Check the Docker message above'),
    ('{"op":"result","status":"unavailable","phase":"display_startup"}', 'did not start inside its container. Restart Docker'),
    ('{"op":"ready","v":1}', 'did not confirm the expected protocol'),
])
async def test_a_browser_that_cannot_start_has_a_reason(monkeypatch, reply, expected):
    real = asyncio.create_subprocess_exec
    monkeypatch.setattr(asyncio, 'create_subprocess_exec',
                        lambda *command, **options: real('/bin/sh', '-c', 'read line; printf "$0"', reply, **options))
    monkeypatch.setattr(subprocess, 'run', lambda *args, **options: None)
    with pytest.raises(ValueError, match=expected):
        await setup._probe('sha256:' + 'b' * 64, debug=False)


def test_an_image_docker_does_not_find_has_a_reason(monkeypatch):
    def missing(command, **options):
        raise subprocess.CalledProcessError(1, command)

    monkeypatch.setattr(subprocess, 'check_output', missing)
    with pytest.raises(ValueError, match='Docker could not find the browser image'):
        setup.inspect_image('belljar:any')


def test_a_browser_that_does_not_start_has_a_reason(monkeypatch):
    async def hangs(image, *, debug):
        raise TimeoutError

    monkeypatch.setattr(setup, '_probe', hangs)
    with pytest.raises(ValueError, match='did not start in time'):
        setup.probe('sha256:' + 'b' * 64)


# ---- The npm launcher and uv

@pytest.mark.parametrize('version,fails,expected', [
    (None, '', 'uv is not installed, or not on PATH. Install it from https://docs.astral.sh/uv/'),
    ('0.5.11', 'venv', 'uv 0.5.11 is too old to install Python 3.13.15. Run "uv self update"'),
    ('0.12.2', 'venv', 'uv 0.12.2 is too old'),
    ('0.12.3', 'venv', 'uv could not prepare Python 3.13.15 or newer'),
    ('1.0.0', 'venv', 'uv could not prepare Python 3.13.15 or newer'),
    ('0.5.11', 'pip', 'uv could not install the Belljar packages'),   # it had that Python: its age is not the cause
])
def test_launcher_tells_a_missing_uv_from_an_old_one(tmp_path, version, fails, expected):
    import hashlib

    node = shutil.which('node')
    if not node:
        pytest.skip('Node missing')
    shutil.copy(ROOT / 'packaging/npm/belljar.cjs', tmp_path)
    (tmp_path / 'wheel.json').write_text(json.dumps({'wheel': 'w.whl', 'sha256': hashlib.sha256(b'w').hexdigest()}))
    (tmp_path / 'w.whl').write_bytes(b'w')
    (tmp_path / '.local/share/belljar-web').mkdir(parents=True, mode=0o700)
    programs = tmp_path / 'bin'
    programs.mkdir()
    if version:
        (programs / 'uv').write_text(f'#!/bin/sh\n[ "$1" = --version ] && echo "uv {version} (abc 2026-01-01)" && exit 0\n'
                                     f'[ "$2" != {fails} ]\n')
        (programs / 'uv').chmod(0o755)
    result = subprocess.run([node, tmp_path / 'belljar.cjs'], check=False, text=True, capture_output=True,
                            env={**os.environ, 'HOME': str(tmp_path), 'PATH': str(programs)})
    assert result.returncode == 1 and result.stdout == ''
    lines = result.stderr.splitlines()
    assert len(lines) == 1 and lines[0].startswith('belljar: ' + expected), result.stderr
