"""Check the remote viewer mode (Tailscale) of the human handoff. No Docker, no container, no network request of its own.

    uv run python scripts/handoff-remote-check.py                 # print the effective policy for the current environment
    uv run python scripts/handoff-remote-check.py --self-test     # also start the REAL listener for 10 s and print the URL

The environment it reads is the one the MCP server would read: BELLJAR_SESSIONS=1, BELLJAR_LOGIN=handoff and
BELLJAR_TAILSCALE_PHONE=<your phone's Tailscale address>. It prints which address would be bound, whether the Tailscale CLI works,
and which peers of your tailnet the policy would accept (machine names only). It refuses settings the server would refuse, fails with
the same fixed code the server uses (`remote_unavailable`) and never prints raw CLI output.

`--self-test` starts the listener on loopback and on your tailnet address with a stand-in for the container (the page shell and the trusted bar
work, there is no remote browser behind it) and prints the capability URL so you can open it from your phone. The URL is a secret while it
runs: do not paste it anywhere. It is valid for the seconds you chose and then gone.
"""

import argparse
import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))

from belljar_web import config
from belljar_web.handoff import FrameQueue, HandoffManager, ViewerPolicy
from belljar_web.handoff_remote import (
    ERROR_CODE,
    UNAVAILABLE_HINT,
    RemoteRuntime,
    RemoteUnavailable,
    TailscaleCli,
)
from belljar_web.session_limits import HandoffLimits


class StandInEngine:
    """The container side of a handoff, reduced to nothing: enough for the viewer page shell and the trusted bar."""

    def __init__(self):
        self.queue = FrameQueue()

    async def start(self, hid, reason, params):
        return {'w': 1050, 'h': 793}

    async def send_input(self, hid, seq, event): ...
    async def send_credit(self, hid, n): ...
    async def refresh(self, hid): ...
    async def allow(self, hid, idp): ...

    async def recv_frame(self):
        return await self.queue.recv_frame()

    async def end(self, reason):
        return {'frames': 0, 'sensitive_typed': False}


def say(line=''):
    print(line, flush=True)


async def report(cli: TailscaleCli, phone: str | None) -> RemoteRuntime | None:
    say('Remote viewer mode (Tailscale phone)')
    runtime = RemoteRuntime.for_phone(phone, cli)
    if runtime is None:
        say('  mode:            OFF: the viewer listens on this computer only (needs BELLJAR_SESSIONS=1, "handoff" in BELLJAR_LOGIN')
        say('                   and BELLJAR_TAILSCALE_PHONE=<your phone\'s Tailscale address>; `tailscale status` lists it)')
        return None
    say('  mode:            on')
    say(f'  tailscale CLI:   {"found" if cli.locate() else "NOT FOUND"}')
    try:
        plan = await runtime.prepare()
    except RemoteUnavailable:
        say(f'  result:          {ERROR_CODE}')
        say(f'  hint:            {UNAVAILABLE_HINT}')
        return None
    say(f'  would bind:      127.0.0.1 and {plan.address} (same port, never a wildcard)')
    say(f'  hosts accepted:  127.0.0.1, {plan.address}')
    say('  peer policy:     only the one address in BELLJAR_TAILSCALE_PHONE')
    say('  this machine:    REFUSED (loopback and its own tailnet address), so only the phone can open the viewer.')
    say('  your tailnet, as the policy sees it (names only):')
    for name, addresses in await cli.status_peers():
        accepted = False
        for address in addresses:
            accepted = bool(await plan.policy.check(address)) or accepted
        say(f'    {"accept" if accepted else "refuse"}  {name}')
    return runtime


async def self_test(runtime: RemoteRuntime, seconds: int) -> None:
    engine = StandInEngine()
    manager = HandoffManager(engine, reason='login', decision_origin='https://example.com/',
                             limits=HandoffLimits(ttl_s=max(10, seconds), open_s=max(10, seconds)),
                             policy=ViewerPolicy(), remote=runtime)
    info = await manager.start()
    say()
    say(f'Self-test listener is up for {seconds} s. Open this URL from your phone (it is a secret while it runs):')
    say(f'  {info.url}')
    await asyncio.sleep(seconds)
    await manager.end()
    say('Listener closed.')


async def main(args, cli: TailscaleCli | None = None) -> int:
    try:
        settings = config.settings()
    except config.ConfigError as error:
        say(str(error))
        return 2
    runtime = await report(cli or TailscaleCli(), settings.tailscale_phone)
    if runtime is None:
        return 0 if settings.tailscale_phone is None else 2
    if args.self_test:
        try:
            await self_test(runtime, args.seconds)
        except Exception as error:  # noqa: BLE001
            say(f'self-test failed: {type(error).__name__}')
            return 2
    return 0


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Check the remote viewer mode of the human handoff.')
    parser.add_argument('--self-test', action='store_true', help='start the real listener for a few seconds and print the URL')
    parser.add_argument('--seconds', type=int, default=10, help='how long the self-test listener stays up (default 10, max 60)')
    parsed = parser.parse_args()
    parsed.seconds = max(10, min(60, parsed.seconds))
    sys.exit(asyncio.run(main(parsed)))
