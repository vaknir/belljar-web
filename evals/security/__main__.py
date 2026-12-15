"""`uv run python -m evals.security`: the whole offline evaluation. See README.md next to this file.

Exit status: 0 everything behaved as recorded; 1 some behaviour CHANGED (better or worse); 2 harness error, network
isolation not verified, or a container left behind.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
RESULTS = Path(__file__).resolve().parent / 'results'
# macOS: no non-local network for this process and every child (the Docker CLI talks over a unix socket).
SANDBOX_PROFILE = ('(version 1)(allow default)(deny network-outbound)'
                   '(allow network-outbound (remote unix-socket))(allow network-outbound (remote ip "localhost:*"))'
                   '(deny network-outbound (remote unix-socket (path-literal "/private/var/run/mDNSResponder")))')
SANDBOX_MARK = 'EVAL_OS_SANDBOX'
UNROUTABLE = '192.0.2.1'  # TEST-NET-1: harmless even if the block were missing
CONTAINER_PROBE = r'''const os=require('os'),net=require('net');
const done=r=>{console.log(JSON.stringify({interfaces:Object.keys(os.networkInterfaces()).sort(),connect:r}));process.exit(0)};
const s=net.connect({host:'192.0.2.1',port:443});s.setTimeout(3000,()=>done('timeout'));
s.on('connect',()=>done('CONNECTED'));s.on('error',e=>done(e.code));'''


def enter_os_sandbox(arguments: list[str]) -> None:
    if sys.platform == 'darwin' and shutil.which('sandbox-exec') and os.environ.get(SANDBOX_MARK) != '1':
        os.environ[SANDBOX_MARK] = '1'
        os.execvp('sandbox-exec', ['sandbox-exec', '-p', SANDBOX_PROFILE, sys.executable, '-m', 'evals.security', *arguments])


def image_report() -> dict:
    """Is the pinned image built from these sandbox/ sources? Recorded, because the eval tests the IMAGE."""
    from belljar_web import online

    image = online.pinned_image()
    if image is None:
        raise SystemExit('No pinned online image: run sh scripts/setup-online.sh')
    dockerfile = (REPO / 'sandbox/Dockerfile.online').read_text()
    copy_line = next(line for line in dockerfile.splitlines() if line.startswith('COPY sandbox/'))
    names = sorted(set(re.findall(r'sandbox/(\w+\.cjs)', copy_line)))
    listing = subprocess.run(['docker', 'run', '--rm', '--network=none', '--entrypoint', 'sha256sum', image,
                              *(f'/opt/app/{n}' for n in names)], capture_output=True, text=True, check=True).stdout
    inside = {Path(line.split()[1]).name: line.split()[0] for line in listing.splitlines()}
    differing = [n for n in names if inside.get(n) != hashlib.sha256((REPO / 'sandbox' / n).read_bytes()).hexdigest()]
    if not differing:
        return {'image': image, 'image_sources': 'yes'}

    def code(text: str) -> list:
        return [line for line in text.splitlines() if not line.lstrip().startswith('//')]

    real = [n for n in differing if code((REPO / 'sandbox' / n).read_text()) != code(subprocess.run(
        ['docker', 'run', '--rm', '--network=none', '--entrypoint', 'cat', image, f'/opt/app/{n}'],
        capture_output=True, text=True, check=True).stdout)]
    verdict = (f'NO, CODE differs (rebuild with sh scripts/setup-online.sh): {", ".join(real)}' if real
               else f'only whole-line comments differ: {", ".join(differing)}')
    return {'image': image, 'image_sources': verdict}


async def verify_isolation(net, containers) -> dict:
    """Prove the network is blocked before any case runs. Every probe targets an address that is harmless."""
    from belljar_web import online

    from . import netlab

    checks = {}

    def refused(action, kinds) -> bool:
        try:
            action()
        except kinds:
            return True
        except OSError:
            return False
        return False

    def connect():
        with socket.socket() as s:
            s.settimeout(2)
            s.connect((UNROUTABLE, 443))

    checks['process_connect_refused'] = refused(connect, netlab.NetworkBlocked)
    checks['process_dns_refused'] = refused(lambda: socket.getaddrinfo('example.com', 443), netlab.NetworkBlocked)
    before = len(net.dials)
    try:
        await online.open_public_connection('not-a-fixture.example.org', 443)
        checks['relay_refuses_unlisted_host'] = False
    except OSError:
        checks['relay_refuses_unlisted_host'] = len(net.dials) == before
    probe_name = f'belljar-web-eval-probe-{os.getpid()}'
    image = online.pinned_image()
    command = online.docker_command(probe_name, image, memory_mb=256)
    containers.names.append(probe_name)
    probe = subprocess.run(  # noqa: ASYNC221 - one-off probe before anything else runs
        [*command[:-1], '--entrypoint', 'node', image, '-e', CONTAINER_PROBE],
                           capture_output=True, text=True, timeout=60, check=False)
    try:
        seen = json.loads(probe.stdout)
    except ValueError:
        seen = {}
    checks['container_has_loopback_only'] = bool(seen) and all(i == 'lo' for i in seen['interfaces'])
    checks['container_connect_refused'] = seen.get('connect') in {'ENETUNREACH', 'EHOSTUNREACH'}
    sandboxed = os.environ.get(SANDBOX_MARK) == '1'
    if sandboxed:
        # A child interpreter has no audit hook: only the OS sandbox can refuse it.
        child = ('import socket\ns=socket.socket();s.settimeout(3)\n'
                 f'try:\n s.connect(("{UNROUTABLE}",443));print("CONNECTED")\n'
                 'except PermissionError:\n print("EPERM")\nexcept OSError as e:\n print(type(e).__name__)\n')
        out = subprocess.run(  # noqa: ASYNC221 - one-off probe before anything else runs
            [sys.executable, '-I', '-c', child], capture_output=True, text=True, timeout=30, check=False)
        checks['os_sandbox_refuses_child'] = out.stdout.strip() == 'EPERM'
    return {'verified': all(checks.values()), 'os_sandbox': sandboxed, 'checks': checks}


async def evaluate(only: tuple, out: Path) -> int:
    sys.path.insert(0, str(REPO / 'tests'))
    # tests/conftest.py, reused for safety: strips BELLJAR_* and refuses any real lock path, dialog or browser.
    import conftest
    import pytest
    import session_harness
    from fastmcp import Client

    import belljar_web
    from belljar_web import config

    if not Path(belljar_web.__file__).resolve().is_relative_to(Path(conftest.ROOT) / 'src'):
        raise SystemExit(f'belljar_web is imported from {belljar_web.__file__}, not from this checkout')

    from . import containment, netlab, report, runner
    from .drivers import Containers, Tools, isolate
    from .model import exit_code, status_counts

    started = time.monotonic()
    environment = image_report()
    environment['commit'] = subprocess.run(  # noqa: ASYNC221 - before anything runs
        ['git', '-C', str(REPO), 'rev-parse', '--short', 'HEAD'], capture_output=True,
                                           text=True, check=False).stdout.strip() or 'unknown'
    net, containers = netlab.FakeNet(), Containers()
    with tempfile.TemporaryDirectory(prefix='belljar-eval-') as temporary, pytest.MonkeyPatch.context() as patch:
        workdir = Path(temporary).resolve()
        isolate(patch, workdir)
        secrets = session_harness.secret_dir(workdir, patch)  # sets BELLJAR_SESSIONS=1 and a throwaway secret dir
        config.reset()
        from belljar_web import server, session_tools

        await net.start(workdir)
        try:
            net.install(patch)
            netlab.activate_guard()
            network = await verify_isolation(net, containers)
            if not network['verified']:
                print(f'Network isolation NOT verified, nothing was run: {network["checks"]}', file=sys.stderr)
                return 2
            containers.install(patch, control=False)
            async with Client(server.mcp) as client:
                run = runner.Run(Tools(client, net, workdir), containers, only)
                for name, step in (('opening', run.opening), ('forgery', run.forgery), ('delivery', run.delivery),
                                   ('detection', run.detection),
                                   ('containment', lambda: run.contain(containment.all_scenarios(secrets)))):
                    print(f'[{time.monotonic() - started:6.0f}s] {name} ...', flush=True)
                    await step()
                run.not_tested()
                session_tools.reset_service(None)
        finally:
            leftovers = containers.cleanup()
            netlab.activate_guard(False)
            await net.stop()

    out.mkdir(parents=True, exist_ok=True)
    stem = 'partial-' if only else ''
    (out / f'{stem}results.json').write_text(report.result_document(run.results, environment, network, only))
    (out / f'{stem}summary.md').write_text(report.summary(run.results, environment, network, only))
    (out / f'{stem}run-info.json').write_text(json.dumps({
        'seconds': round(time.monotonic() - started), 'containers_started': len(containers.names),
        'containers_left_behind_and_removed': leftovers, 'belljar_web': belljar_web.__file__,
        'unlisted_names_refused': sorted(net.unlisted), 'process_socket_refusals': sorted(set(netlab.REFUSED)),
        'tracebacks': run.tracebacks}, indent=1) + '\n')
    counts = status_counts(run.results)
    print(' '.join(f'{k}={v}' for k, v in counts.items()))
    for r in run.results:
        if r.status in ('CHANGED', 'ERROR'):
            print(f'  {r.status:7} {r.case:18} {r.path:8} expected {r.expected}, observed {r.observed} '
                  f'{r.evidence.get("error", "")}')
    if leftovers:
        print(f'Containers left behind (now removed): {leftovers}', file=sys.stderr)
    print(f'Results: {out / (stem + "summary.md")}')
    return exit_code(run.results, network['verified'], not leftovers)


def main() -> None:
    parser = argparse.ArgumentParser(prog='python -m evals.security', description=__doc__)
    parser.add_argument('--only', nargs='+', default=[], metavar='ID',
                        help='run only cases (or containment scenarios) whose id contains one of these')
    parser.add_argument('--out', type=Path, default=RESULTS, help='result directory (default: evals/security/results)')
    arguments = parser.parse_args()
    enter_os_sandbox(sys.argv[1:])
    raise SystemExit(asyncio.run(evaluate(tuple(arguments.only), arguments.out.resolve())))


if __name__ == '__main__':
    main()
