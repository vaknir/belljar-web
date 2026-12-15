"""Remote viewer mode for the human handoff: reach the SAME listener over Tailscale (opt-in, off by default).

Today the viewer listens on 127.0.0.1 only. This module adds ONE more, strictly validated way in, for a person who wants to finish a Google
sign-in from their phone. It adds nothing else: the token, the first-viewer cookie binding, the nonces, the single viewer and the strike
rules live in `handoff.py` / `handoff_server.py` and are untouched.

What this module decides (everything here fails closed; any doubt is `remote_unavailable` or a refused peer, never a wider exposure):

* **Which address may ever be bound besides loopback.** Only a validated Tailscale address: IPv4 in 100.64.0.0/10 (CGNAT) or IPv6 in
  fd7a:115c:a1e0::/48. It comes from `tailscale ip -4` (`-6` when the phone's address is IPv6) and is validated. 0.0.0.0, ::, loopback,
  RFC 1918, link-local, public addresses, hostnames, brackets and zone ids are refused. The listener never binds a wildcard.
* **Which peers may talk to it.** Exactly one: the phone (`BELLJAR_TAILSCALE_PHONE`). Every request's peer address is checked
  (`RemotePolicy`): that address and nothing else. Loopback and this machine's own tailnet address are REFUSED too (a relay or malware
  on this machine must not become the first viewer), and nothing lifts that. A policy or a start without exactly one pinned address is
  refused, so is a phone address that is this machine's own, and so are the addresses of the two ranges that are no device (Tailscale's
  service addresses and the network addresses). `tailscale whois` only supplies the phone's name for the viewer's bar: it decides nothing.
* **The Tailscale CLI.** Run by this process with a fixed argv, no shell, a short timeout, a capped output and no stdin. It is looked up in the
  two known application paths FIRST; a binary found only via PATH is used only when it is root-owned and nothing on its real path can be
  rewritten by group or others (PATH usually holds user-writable directories). Its answers are parsed defensively; raw exception or CLI
  text never reaches a caller (`remote_unavailable` and a fixed hint are all anyone sees).

The pure parts (validators, config, policy) take their CLI as an object, so the tests use a fake one.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import os
import re
import shutil
import stat
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path

TAILNET_V4 = ipaddress.ip_network('100.64.0.0/10')
TAILNET_V6 = ipaddress.ip_network('fd7a:115c:a1e0::/48')
# Inside those ranges, but nobody's device: Tailscale's service address (its resolver, in both families) and the ranges'
# network addresses.
_NOT_A_DEVICE = frozenset({TAILNET_V4.network_address, TAILNET_V6.network_address,
                           ipaddress.ip_address('100.100.100.100'), ipaddress.ip_address('fd7a:115c:a1e0::53')})
KNOWN_CLI_PATHS = ('/usr/local/bin/tailscale', '/Applications/Tailscale.app/Contents/MacOS/Tailscale')
CLI_TIMEOUT_S = 3.0
CLI_MAX_BYTES = 4_000_000
PEER_NAME_CAP = 64

ERROR_CODE = 'remote_unavailable'
UNAVAILABLE_HINT = ('Remote viewer mode is switched on but the tailnet listener could not be set up. Tell the user to run '
                    'scripts/handoff-remote-check.py, or to unset BELLJAR_TAILSCALE_PHONE. Do not retry in a loop.')

_CONTROL = re.compile(r'[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]+')


class RemoteUnavailable(Exception):
    """The one fixed failure of this module. `str()` is always the code: no CLI text, path or exception detail rides on it."""

    def __init__(self):
        super().__init__(ERROR_CODE)


# ---------------------------------------------------------------------------------------------------
# Pure validators
# ---------------------------------------------------------------------------------------------------

def valid_tailnet_address(value: object):
    """The `ipaddress` object when `value` is a Tailscale CGNAT IPv4 or a Tailscale ULA IPv6 address that a device can have,
    written plainly, else None.

    Refused: anything that is not a string, surrounding space, brackets, a zone id (`%`), a prefix length, a hostname, an IPv4-mapped
    IPv6 form, every address outside the two Tailscale ranges (so also 0.0.0.0, ::, loopback, RFC 1918, link-local and public), and
    the service and network addresses inside them.
    """
    if not isinstance(value, str) or not value or len(value) > 45 or value != value.strip():
        return None
    if any(char in value for char in '%[]/\\@#?') or any(char.isspace() for char in value):
        return None
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if ip.version == 4:
        tailnet = ip in TAILNET_V4
    else:
        tailnet = ip.ipv4_mapped is None and ip in TAILNET_V6
    return ip if tailnet and ip not in _NOT_A_DEVICE else None


def host_literal(ip) -> str:
    """The form an address takes in a Host header and a URL: IPv6 in brackets."""
    return f'[{ip}]' if ip.version == 6 else str(ip)


def clean_peer_name(value: object) -> str | None:
    """Host-supplied text (a machine name from whois) made safe to show: one line, no control or bidi characters, at most 64 chars."""
    if not isinstance(value, str):
        return None
    text = ' '.join(_CONTROL.sub(' ', value).split())[:PEER_NAME_CAP].strip()
    return text or None


# ---------------------------------------------------------------------------------------------------
# Configuration (the environment is parsed in config.py; this module never reads it)
# ---------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class RemoteConfig:
    peers: frozenset = frozenset()       # canonical address strings: exactly the one phone, or nothing starts


def remote_config(phone: str) -> RemoteConfig:
    """Pinned to exactly that address. Anything that is not a Tailscale device's address is an error, never a
    configuration that accepts more."""
    ip = valid_tailnet_address(phone)
    if ip is None:
        raise ValueError('the phone must be one Tailscale address')
    return RemoteConfig(frozenset({str(ip)}))


def _the_phone(peers: frozenset) -> str:
    """The one pinned address. None, several, or one that is not a device's address in canonical form: refused."""
    if len(peers) == 1:
        (phone,) = peers
        ip = valid_tailnet_address(phone)
        if ip is not None and str(ip) == phone:
            return phone
    raise RemoteUnavailable


# ---------------------------------------------------------------------------------------------------
# The Tailscale CLI
# ---------------------------------------------------------------------------------------------------

Runner = Callable[[list, float], Awaitable['bytes | None']]


async def _run_subprocess(argv: list, timeout: float) -> bytes | None:
    """Fixed argv, no shell, no stdin, stderr dropped, bounded time and output. None for any failure."""
    try:
        process = await asyncio.create_subprocess_exec(*argv, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
                                                       stderr=asyncio.subprocess.DEVNULL)
    except (OSError, ValueError):
        return None
    try:
        out, _ = await asyncio.wait_for(process.communicate(), timeout)
    except TimeoutError:
        with contextlib.suppress(ProcessLookupError):
            process.kill()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(process.wait(), 2.0)
        return None
    except BaseException:
        with contextlib.suppress(ProcessLookupError):
            process.kill()
        raise
    if process.returncode != 0 or len(out) > CLI_MAX_BYTES:
        return None
    return out


def trusted_path_binary(path: str, *, trusted_uid: int = 0) -> str | None:
    """The real path of `path` when it is safe to run a binary that was found only via PATH, else None.

    PATH usually holds user-writable directories, so a planted `tailscale` there would run with this process's rights and answer `whois`
    as it likes. Accepted only when the RESOLVED file is a regular, executable file owned by `trusted_uid` (root) that group and others cannot
    write, and every directory above it is owned by root (or `trusted_uid`) and cannot be written by group or others (a sticky directory such
    as /tmp is fine: nobody else can replace an entry they do not own). Anything else, or any error: None.
    """
    try:
        real = os.path.realpath(path)
        info = os.stat(real)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != trusted_uid or info.st_mode & 0o022 or not os.access(real, os.X_OK):
            return None
        parent = os.path.dirname(real)
        while True:
            folder = os.stat(parent)
            if folder.st_uid not in (0, trusted_uid) or (folder.st_mode & 0o022 and not folder.st_mode & stat.S_ISVTX):
                return None
            above = os.path.dirname(parent)
            if above == parent:
                return real
            parent = above
    except OSError:
        return None


class TailscaleCli:
    def __init__(self, binary: str | None = None, runner: Runner | None = None, timeout: float = CLI_TIMEOUT_S, *,
                 known_paths: tuple = KNOWN_CLI_PATHS, trusted_uid: int = 0):
        self._binary = binary
        self._runner = runner or _run_subprocess
        self._timeout = timeout
        self._known = known_paths
        self._trusted_uid = trusted_uid

    def locate(self) -> str | None:
        """The CLI: an explicit path, else the known application paths, else PATH (only a root-owned, unwritable binary: see
        `trusted_path_binary`). Must be an executable file; None when nothing qualifies."""
        if self._binary is not None:
            return self._binary
        for candidate in self._known:
            if Path(candidate).is_file() and os.access(candidate, os.X_OK):
                self._binary = candidate
                return candidate
        found = shutil.which('tailscale')
        trusted = trusted_path_binary(found, trusted_uid=self._trusted_uid) if found else None
        if trusted is not None:
            self._binary = trusted
        return trusted

    async def _run(self, *args: str) -> bytes | None:
        binary = self.locate()
        if binary is None:
            return None
        try:
            return await self._runner([binary, *args], self._timeout)
        except Exception:  # noqa: BLE001 - never let CLI trouble carry detail up
            return None

    async def _own_ip(self, flag: str) -> str | None:
        out = await self._run('ip', flag)
        if out is None:
            return None
        first = out.decode('utf-8', 'replace').strip().splitlines()[:1]
        ip = valid_tailnet_address(first[0].strip()) if first else None
        return None if ip is None else str(ip)

    async def own_ipv4(self) -> str | None:
        return await self._own_ip('-4')

    async def own_ipv6(self) -> str | None:
        """This node's tailnet IPv6 address, or None (no such address, or the CLI failed: both mean "nothing to bind")."""
        return await self._own_ip('-6')

    async def status_peers(self) -> list[tuple[str, list[str]]]:
        """(cleaned machine name, validated tailnet addresses) of every peer in `tailscale status --json`. Diagnostics only."""
        out = await self._run('status', '--json')
        try:
            peers = json.loads(out).get('Peer') or {}
        except Exception:  # noqa: BLE001
            return []
        found = []
        for peer in peers.values() if isinstance(peers, dict) else []:
            if not isinstance(peer, dict):
                continue
            addresses = [str(ip) for ip in (valid_tailnet_address(a) for a in (peer.get('TailscaleIPs') or [])) if ip is not None]
            name = clean_peer_name(peer.get('HostName')) or clean_peer_name(peer.get('DNSName')) or 'unnamed device'
            if addresses:
                found.append((name, addresses))
        return found[:100]

    async def peer_name(self, ip: str) -> str | None:
        """The device's machine name by `tailscale whois --json <ip>`, cleaned, or None. For display only. `ip` MUST already be a
        validated tailnet address (it is an argv word, never user text)."""
        if valid_tailnet_address(ip) is None:
            return None
        out = await self._run('whois', '--json', ip)
        try:
            data = json.loads(out)
        except Exception:  # noqa: BLE001
            return None
        node = data.get('Node') if isinstance(data, dict) else None
        if not isinstance(node, dict):
            return None
        hostinfo = node.get('Hostinfo') if isinstance(node.get('Hostinfo'), dict) else {}
        return clean_peer_name(node.get('ComputedName')) or clean_peer_name(hostinfo.get('Hostname')) or clean_peer_name(node.get('Name'))


# ---------------------------------------------------------------------------------------------------
# The peer policy
# ---------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class PeerVerdict:
    name: str                      # what the trusted bar shows for the viewer (already capped and cleaned)


class RemotePolicy:
    """Lets in the one pinned phone and nobody else."""

    def __init__(self, cli: TailscaleCli, *, own_ip, peers: frozenset):
        self._phone = _the_phone(peers)
        self._cli = cli
        self._own = own_ip                                # the address this node listens on besides loopback
        self._verdict: PeerVerdict | None = None          # for the life of the handoff (this object lives as long as the listener)
        self._lookup_task: asyncio.Task | None = None     # the ONE name lookup every concurrent first request waits on

    @staticmethod
    def _parse(peer_host: object):
        if not isinstance(peer_host, str):
            return None
        try:
            return ipaddress.ip_address(peer_host.split('%', 1)[0])
        except ValueError:
            return None

    async def check(self, peer_host: object) -> PeerVerdict | None:
        """The verdict for one peer address (the `peername` host), or None: refuse. Never raises."""
        try:
            return await self._check(peer_host)
        except Exception:  # noqa: BLE001 - fail closed
            return None

    async def _check(self, peer_host: object) -> PeerVerdict | None:
        ip = self._parse(peer_host)
        # Loopback can never equal the pin. This machine's own address is refused even if it were the pin (`prepare` refuses
        # that too): a relay or malware on this machine must not become the first viewer.
        if ip is None or ip == self._own or str(ip) != self._phone:
            return None
        if self._verdict is not None:
            return self._verdict
        if self._lookup_task is None:
            self._lookup_task = asyncio.ensure_future(self._lookup())
            self._lookup_task.add_done_callback(self._lookup_done)
        return await asyncio.shield(self._lookup_task)

    async def _lookup(self) -> PeerVerdict:
        try:
            name = await self._cli.peer_name(self._phone)
        except Exception:  # noqa: BLE001 - the pin already decided: only the name is lost
            name = None
        self._verdict = PeerVerdict(name or self._phone)
        return self._verdict

    def _lookup_done(self, _task) -> None:
        self._lookup_task = None


# ---------------------------------------------------------------------------------------------------
# Resolution
# ---------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class RemotePlan:
    address: object                  # the validated tailnet address object
    policy: RemotePolicy = field(repr=False)

    @property
    def addresses(self) -> tuple:
        """Every address that is bound besides loopback, all on the loopback listener's port. Bound all or none."""
        return (self.address,)

    def hosts(self, port: int) -> list[str]:
        """The Host values (lower-case) the listener accepts besides the loopback one."""
        return [f'{host_literal(self.address)}:{port}']

    def url_host(self) -> str:
        """The host the phone opens: this machine's tailnet address."""
        return host_literal(self.address)


class RemoteRuntime:
    """Settings read once at start plus the CLI; `prepare()` resolves them into a plan or raises `RemoteUnavailable`."""

    def __init__(self, config: RemoteConfig, cli: TailscaleCli | None = None):
        self.config = config
        self.cli = cli or TailscaleCli()

    @classmethod
    def for_phone(cls, phone: str | None, cli: TailscaleCli | None = None) -> RemoteRuntime | None:
        """The runtime for the `BELLJAR_TAILSCALE_PHONE` setting, or None: no remote access, loopback only."""
        return None if phone is None else cls(remote_config(phone), cli)

    async def prepare(self) -> RemotePlan:
        phone = _the_phone(self.config.peers)
        if self.cli.locate() is None:
            raise RemoteUnavailable
        # The phone's packets come from an address of the family it connects over: bind the family of its address.
        text = await (self.cli.own_ipv6() if ':' in phone else self.cli.own_ipv4())
        address = valid_tailnet_address(text)
        if address is None or str(address) == phone:        # a "phone" that is this computer would never be let in
            raise RemoteUnavailable
        return RemotePlan(address, RemotePolicy(self.cli, own_ip=address, peers=self.config.peers))
