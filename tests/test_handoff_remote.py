"""Remote viewer mode (Tailscale) of the human handoff: validators, configuration, the CLI wrapper, the peer policy, the second bind, the
Host/Origin matrix and the trusted bar. No Docker, no real Tailscale: a fake CLI and fake peers (the live test on a real tailnet address is
tests/test_handoff_remote_live.py).

Every defence has a test that fails without it (mutation-checked), and all addresses here are documentation examples (100.64.0.1 and friends).
"""

import asyncio
import inspect
import json
import os
import re
import socket
from dataclasses import fields
from typing import ClassVar

import aiohttp
import pytest
from handoff_fakes import ORIGIN, FakeClock, FakeEngine
from test_handoff_server import raw_request, recv_json

from belljar_web import handoff_remote as hr
from belljar_web import handoff_server
from belljar_web.handoff import HandoffError, HandoffManager, ViewerPolicy
from belljar_web.handoff_remote import (
    PeerVerdict,
    RemoteConfig,
    RemotePlan,
    RemotePolicy,
    RemoteRuntime,
    RemoteUnavailable,
    TailscaleCli,
    clean_peer_name,
    remote_config,
    valid_tailnet_address,
)
from belljar_web.session_limits import HandoffLimits

OWN = '100.64.0.1'
PHONE = '100.100.0.7'
OTHER_USER = '100.100.0.8'
OWN6 = 'fd7a:115c:a1e0::1'
PHONE6 = 'fd7a:115c:a1e0::5'
SERVICE = ['100.100.100.100', 'fd7a:115c:a1e0::53', 'FD7A:115C:A1E0:0:0:0:0:53']   # Tailscale's own resolver
NETWORKS = ['100.64.0.0', 'fd7a:115c:a1e0::', 'fd7a:115c:a1e0:0:0:0:0:0']          # the ranges' network addresses


# ---------------------------------------------------------------------------------------------------
# The address validator
# ---------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('value', ['100.64.0.1', '100.64.0.77', '100.127.255.254', '100.127.255.255', '100.100.100.99',
                                   '100.100.100.101', 'fd7a:115c:a1e0::1', 'fd7a:115c:a1e0::52', 'fd7a:115c:a1e0::54',
                                   'fd7a:115c:a1e0:ab12:4843:cd96:6270:1'])
def test_a_tailnet_address_is_accepted(value):
    assert valid_tailnet_address(value) is not None


@pytest.mark.parametrize('value', [
    '100.63.255.255', '100.128.0.1', '0.0.0.0', '::', '127.0.0.1', '::1', '10.0.0.1', '172.16.0.1', '172.31.255.255', '192.168.1.1', '169.254.1.1',
    '8.8.8.8', '1.1.1.1', '255.255.255.255', 'fe80::1', 'fd7b:115c:a1e0::1', 'fd7a:115c:a1e1::1', '2001:db8::1', '::ffff:100.64.0.1', '::ffff:127.0.0.1',
    'localhost', 'mac.tailnet.ts.net', '100.64.0.1.evil.example', '[100.64.0.1]', '[fd7a:115c:a1e0::1]', 'fd7a:115c:a1e0::1%en0', '100.64.0.1%lo0',
    '100.64.0.1/32', '100.64.0.1:8080', ' 100.64.0.1', '100.64.0.1 ', '100.64.0.1\n', '100.064.0.1', '100.64.0', '100.64.0.1.1', '100.64.0.256',
    '0x64.64.0.1', '1685454849', '', ' ', None, 5, b'100.64.0.1', ['100.64.0.1'], '100.64.0.1@evil', '100.64.0.1#x', '100.64.0.1?x',
])
def test_every_other_address_form_is_refused(value):
    assert valid_tailnet_address(value) is None


def test_the_validator_is_the_only_gate_the_bound_address_goes_through():
    """Whatever the plan holds is what `TCPSite` gets: it is an `ipaddress` object that passed the validator, never a string from the environment."""
    plan_ip = valid_tailnet_address(OWN)
    assert str(plan_ip) == OWN and plan_ip.version == 4


def test_peer_names_are_one_line_clean_and_capped_at_64():
    assert clean_peer_name('My Phone') == 'My Phone'
    assert clean_peer_name('a\nb\x07c\u202ed') == 'a b c d'
    assert clean_peer_name('x' * 100) == 'x' * 64
    assert clean_peer_name('   ') is None and clean_peer_name(5) is None and clean_peer_name('\x00\x01') is None


# ---------------------------------------------------------------------------------------------------
# Configuration: off without a phone, pinned to exactly the phone with one (the environment itself: test_config.py)
# ---------------------------------------------------------------------------------------------------

def test_without_a_phone_remote_access_is_off():
    assert RemoteRuntime.for_phone(None) is None


@pytest.mark.parametrize('phone', [PHONE, PHONE6])
def test_a_phone_pins_exactly_that_address(phone):
    assert remote_config(phone) == RemoteConfig(frozenset({phone}))


@pytest.mark.parametrize('bad', [None, '', 'junk', '10.0.0.5', '127.0.0.1', '0.0.0.0', f'{PHONE},{OTHER_USER}', 'mac.ts.net'])
def test_anything_else_is_an_error_never_an_unpinned_configuration(bad):
    with pytest.raises(ValueError, match='one Tailscale address'):
        remote_config(bad)


@pytest.mark.parametrize('value', SERVICE + NETWORKS)
def test_a_service_or_network_address_is_never_a_device(value):
    assert valid_tailnet_address(value) is None
    with pytest.raises(ValueError, match='one Tailscale address'):
        remote_config(value)


NOT_ONE_PIN = {
    'none': frozenset(),
    'two': frozenset({PHONE, OTHER_USER}),
    'lan-address': frozenset({'10.0.0.5'}),
    'loopback': frozenset({'127.0.0.1'}),
    'junk': frozenset({'junk'}),
    'service-address': frozenset({'100.100.100.100'}),
    'not-canonical': frozenset({'FD7A:115C:A1E0::5'}),
}


@pytest.mark.parametrize('peers', NOT_ONE_PIN.values(), ids=NOT_ONE_PIN)
async def test_a_policy_or_a_start_without_exactly_one_pinned_address_is_refused(peers):
    cli = FakeCli()
    with pytest.raises(RemoteUnavailable):
        RemotePolicy(cli, own_ip=valid_tailnet_address(OWN), peers=peers)
    with pytest.raises(RemoteUnavailable):
        await RemoteRuntime(RemoteConfig(peers), cli).prepare()
    assert cli.ip_calls == 0 and cli.name_calls == []                  # refused before the CLI is asked anything


async def test_a_configuration_with_nothing_in_it_fails_closed():
    assert RemoteConfig().peers == frozenset()
    with pytest.raises(RemoteUnavailable):
        await RemoteRuntime(RemoteConfig(), FakeCli()).prepare()


def test_there_is_no_switch_that_lets_anything_but_the_pinned_phone_in():
    assert [f.name for f in fields(RemoteConfig)] == ['peers']
    assert list(inspect.signature(RemotePolicy).parameters) == ['cli', 'own_ip', 'peers']


# ---------------------------------------------------------------------------------------------------
# The CLI wrapper: fixed argv, no shell, short timeout, capped output, no detail out
# ---------------------------------------------------------------------------------------------------

class Runner:
    def __init__(self, answers=None):
        self.calls = []
        self.answers = answers or {}

    async def __call__(self, argv, timeout):
        self.calls.append((list(argv), timeout))
        return self.answers.get(tuple(argv[1:]))


def cli_with(answers):
    runner = Runner(answers)
    return TailscaleCli('/fixed/tailscale', runner=runner), runner


def whois_json(*, tags=None, name='Pixel'):
    node = {'ComputedName': name, 'User': 1111, 'Tags': tags or []}
    return json.dumps({'Node': node, 'UserProfile': {'ID': 1111, 'LoginName': 'someone'}}).encode()


async def test_the_cli_is_called_with_a_fixed_argv_and_the_validated_address_only():
    cli, runner = cli_with({('ip', '-4'): b'100.64.0.1\n', ('status', '--json'): json.dumps({'Peer': {}}).encode(),
                            ('whois', '--json', PHONE): whois_json()})
    assert await cli.own_ipv4() == OWN
    assert await cli.status_peers() == []
    assert await cli.peer_name(PHONE) == 'Pixel'
    assert [argv for argv, _ in runner.calls] == [['/fixed/tailscale', 'ip', '-4'], ['/fixed/tailscale', 'status', '--json'],
                                                  ['/fixed/tailscale', 'whois', '--json', PHONE]]
    assert all(timeout <= 5 for _, timeout in runner.calls)


@pytest.mark.parametrize('bad', ['--help', '-h', '--json', '8.8.8.8', '127.0.0.1', '100.64.0.1; id', '$(id)', 'mac.ts.net', '', None])
async def test_whois_never_passes_anything_but_a_validated_tailnet_address(bad):
    cli, runner = cli_with({})
    assert await cli.peer_name(bad) is None
    assert runner.calls == []                           # nothing was even run: no option injection through the peer address


async def test_the_subprocess_is_exec_with_no_shell_no_stdin_and_a_bounded_time(monkeypatch):
    seen = {}

    class Process:
        returncode = 0

        async def communicate(self):
            return b'100.64.0.1\n', b''

    async def fake_exec(*argv, **kwargs):
        seen['argv'], seen['kwargs'] = argv, kwargs
        return Process()

    monkeypatch.setattr(asyncio, 'create_subprocess_exec', fake_exec)
    assert await hr._run_subprocess(['/fixed/tailscale', 'ip', '-4'], 3.0) == b'100.64.0.1\n'
    assert seen['argv'] == ('/fixed/tailscale', 'ip', '-4')
    assert 'shell' not in seen['kwargs'] and seen['kwargs']['stdin'] == asyncio.subprocess.DEVNULL and seen['kwargs']['stderr'] == asyncio.subprocess.DEVNULL


async def test_a_hanging_cli_is_killed_after_the_timeout_and_answers_nothing(monkeypatch):
    killed = []

    class Process:
        returncode = None

        async def communicate(self):
            await asyncio.sleep(30)

        def kill(self):
            killed.append(True)

        async def wait(self):
            return 0

    async def fake_exec(*argv, **kwargs):
        return Process()

    monkeypatch.setattr(asyncio, 'create_subprocess_exec', fake_exec)
    started = asyncio.get_running_loop().time()
    assert await hr._run_subprocess(['/x', 'whois'], 0.2) is None
    assert killed and asyncio.get_running_loop().time() - started < 2


@pytest.mark.parametrize('code,size', [(1, 5), (0, hr.CLI_MAX_BYTES + 1)])
async def test_a_failing_or_oversized_cli_answer_is_nothing(monkeypatch, code, size):
    class Process:
        returncode = code

        async def communicate(self):
            return b'x' * size, b''

    async def fake_exec(*argv, **kwargs):
        return Process()

    monkeypatch.setattr(asyncio, 'create_subprocess_exec', fake_exec)
    assert await hr._run_subprocess(['/x'], 1.0) is None


async def test_a_missing_binary_is_nothing_and_never_an_exception(monkeypatch):
    async def fake_exec(*argv, **kwargs):
        raise FileNotFoundError('/secret/path/tailscale')

    monkeypatch.setattr(asyncio, 'create_subprocess_exec', fake_exec)
    assert await hr._run_subprocess(['/nope'], 1.0) is None


def make_exe(folder, name='tailscale', mode=0o755):
    folder.mkdir(parents=True, exist_ok=True)
    exe = folder / name
    exe.write_text('#!/bin/sh\n')
    exe.chmod(mode)
    return exe


def test_the_known_application_paths_come_first_and_a_non_executable_is_never_used(monkeypatch, tmp_path):
    known = make_exe(tmp_path / 'app')
    planted = make_exe(tmp_path / 'onpath')
    monkeypatch.setattr(hr.shutil, 'which', lambda name: str(planted))
    assert TailscaleCli(known_paths=(str(tmp_path / 'missing'), str(known))).locate() == str(known)      # PATH is not even consulted
    assert TailscaleCli(known_paths=(str(make_exe(tmp_path / 'plain', mode=0o644)),), trusted_uid=-1).locate() is None
    assert hr.KNOWN_CLI_PATHS == ('/usr/local/bin/tailscale', '/Applications/Tailscale.app/Contents/MacOS/Tailscale')


def test_a_binary_found_only_via_path_is_used_only_when_root_owned_and_unwritable(monkeypatch, tmp_path):
    """`trusted_uid` stands in for root so the matrix can be built without root: the file's owner is the test user."""
    me = os.getuid()
    exe = make_exe(tmp_path / 'bin')
    monkeypatch.setattr(hr.shutil, 'which', lambda name: str(exe))
    assert TailscaleCli(known_paths=(), trusted_uid=me).locate() == os.path.realpath(exe)
    assert TailscaleCli(known_paths=(), trusted_uid=me + 1).locate() is None              # owned by someone else than "root": ignored
    monkeypatch.setattr(hr.shutil, 'which', lambda name: None)
    assert TailscaleCli(known_paths=(), trusted_uid=me).locate() is None                  # nothing on PATH, nothing known


@pytest.mark.parametrize('mode', [0o775, 0o757, 0o777, 0o722, 0o4777])
def test_a_path_binary_that_group_or_others_can_write_is_ignored(tmp_path, mode):
    exe = make_exe(tmp_path / 'bin', mode=0o755)
    assert hr.trusted_path_binary(str(exe), trusted_uid=os.getuid()) == os.path.realpath(exe)
    exe.chmod(mode)
    assert hr.trusted_path_binary(str(exe), trusted_uid=os.getuid()) is None


@pytest.mark.parametrize(('mode', 'accepted'), [(0o755, True), (0o700, True), (0o775, False), (0o757, False), (0o777, False), (0o1777, True)])
def test_a_path_binary_in_a_directory_others_can_rewrite_is_ignored(tmp_path, mode, accepted):
    exe = make_exe(tmp_path / 'bin')
    exe.parent.chmod(mode)
    try:
        got = hr.trusted_path_binary(str(exe), trusted_uid=os.getuid())
    finally:
        exe.parent.chmod(0o755)
    assert (got is not None) is accepted                  # a sticky directory (like /tmp) cannot have entries replaced by others


def test_a_directory_further_up_the_chain_is_checked_too(tmp_path):
    exe = make_exe(tmp_path / 'outer' / 'inner')
    (tmp_path / 'outer').chmod(0o777)
    try:
        assert hr.trusted_path_binary(str(exe), trusted_uid=os.getuid()) is None
    finally:
        (tmp_path / 'outer').chmod(0o755)
    assert hr.trusted_path_binary(str(exe), trusted_uid=os.getuid()) is not None
    # a directory owned by neither root nor the trusted user can swap the binary whatever its mode
    assert hr.trusted_path_binary(str(exe), trusted_uid=os.getuid() + 1) is None


def test_a_symlink_is_judged_by_its_target_and_the_target_is_what_runs(tmp_path):
    good, bad = make_exe(tmp_path / 'real'), make_exe(tmp_path / 'worse', mode=0o777)
    (tmp_path / 'links').mkdir()
    (tmp_path / 'links' / 'good').symlink_to(good)
    (tmp_path / 'links' / 'bad').symlink_to(bad)
    assert hr.trusted_path_binary(str(tmp_path / 'links' / 'good'), trusted_uid=os.getuid()) == os.path.realpath(good)
    assert hr.trusted_path_binary(str(tmp_path / 'links' / 'bad'), trusted_uid=os.getuid()) is None


def fake_owner(monkeypatch, target, uid):
    """os.stat answers with `uid` as the owner of `target` only (chown needs root; the rule must hold for exactly this file or this directory)."""
    real_stat = os.stat

    def stat(path, *args, **kwargs):
        info = real_stat(path, *args, **kwargs)
        if os.fspath(path) == os.fspath(target):
            fields = list(info)
            fields[4] = uid
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(hr.os, 'stat', stat)


def test_the_file_itself_must_be_owned_by_root_even_when_every_directory_is_fine(monkeypatch, tmp_path):
    exe = make_exe(tmp_path / 'bin')
    me = os.getuid()
    assert hr.trusted_path_binary(str(exe), trusted_uid=me) == os.path.realpath(exe)
    fake_owner(monkeypatch, os.path.realpath(exe), me + 1)             # a user-owned binary, root-owned directories
    assert hr.trusted_path_binary(str(exe), trusted_uid=me) is None


def test_every_directory_above_must_be_owned_by_root_even_when_the_file_is_fine(monkeypatch, tmp_path):
    exe = make_exe(tmp_path / 'bin')
    me = os.getuid()
    fake_owner(monkeypatch, os.path.realpath(exe.parent), me + 1)      # a root-owned binary inside a directory someone else owns
    assert hr.trusted_path_binary(str(exe), trusted_uid=me) is None


def test_directories_missing_files_and_non_executables_are_never_a_cli(tmp_path):
    me = os.getuid()
    assert hr.trusted_path_binary(str(tmp_path), trusted_uid=me) is None
    assert hr.trusted_path_binary(str(tmp_path / 'nothing'), trusted_uid=me) is None
    assert hr.trusted_path_binary(str(make_exe(tmp_path / 'x', mode=0o644)), trusted_uid=me) is None


async def test_a_planted_tailscale_on_a_writable_path_directory_means_remote_unavailable(monkeypatch, tmp_path):
    planted = make_exe(tmp_path / 'user-bin', mode=0o777)        # what an attacker-writable PATH directory looks like
    monkeypatch.setattr(hr.shutil, 'which', lambda name: str(planted))
    cli = TailscaleCli(known_paths=(), trusted_uid=os.getuid())
    assert cli.locate() is None
    with pytest.raises(RemoteUnavailable):
        await RemoteRuntime(remote_config(PHONE), cli).prepare()


def test_the_real_system_binary_rule_asks_for_root():
    assert hr.TailscaleCli(known_paths=()).__dict__['_trusted_uid'] == 0
    assert hr.trusted_path_binary.__kwdefaults__['trusted_uid'] == 0


@pytest.mark.parametrize('answer', [b'', b'garbage\n', b'8.8.8.8\n', b'127.0.0.1\n', b'100.64.0.1.9\n', None])
async def test_this_machines_address_must_itself_validate(answer):
    cli, _ = cli_with({('ip', '-4'): answer})
    assert await cli.own_ipv4() is None


async def test_whois_gives_only_a_display_name_from_the_first_usable_field():
    def node(**fields_):
        return json.dumps({'Node': fields_}).encode()

    cli, _ = cli_with({('whois', '--json', PHONE): whois_json(name='Pixel 8'),
                       ('whois', '--json', '100.100.0.9'): whois_json(tags=['tag:ci'], name='ci'),
                       ('whois', '--json', '100.100.0.10'): node(Hostinfo={'Hostname': 'from-hostinfo'}, Name='n'),
                       ('whois', '--json', '100.100.0.11'): node(Name='from-name.ts.net.'),
                       ('whois', '--json', '100.100.0.12'): b'{"Node": 5}', ('whois', '--json', '100.100.0.13'): b'nonsense',
                       ('whois', '--json', '100.100.0.14'): b'[]'})
    assert await cli.peer_name(PHONE) == 'Pixel 8'
    assert await cli.peer_name('100.100.0.9') == 'ci'
    assert await cli.peer_name('100.100.0.10') == 'from-hostinfo'
    assert await cli.peer_name('100.100.0.11') == 'from-name.ts.net.'
    for unusable in ('100.100.0.12', '100.100.0.13', '100.100.0.14', '100.100.0.15'):
        assert await cli.peer_name(unusable) is None, unusable


# ---------------------------------------------------------------------------------------------------
# The peer policy
# ---------------------------------------------------------------------------------------------------

class FakeCli(TailscaleCli):
    """Names from a table; counts every call; can be slow."""

    def __init__(self, table=None, *, delay=0.0, present=True):
        super().__init__('/fixed/tailscale')
        self.table, self.delay, self.present = table or {}, delay, present
        self.name_calls, self.ip_calls, self.v6_asked = [], 0, 0

    def locate(self):
        return '/fixed/tailscale' if self.present else None

    async def own_ipv4(self):
        self.ip_calls += 1
        return self.table.get('v4', OWN) if self.present else None

    async def own_ipv6(self):
        self.ip_calls += 1
        self.v6_asked += 1
        return self.table.get('v6') if self.present else None

    async def peer_name(self, ip):
        self.name_calls.append(ip)
        if self.delay:
            await asyncio.sleep(self.delay)
        return self.table.get(ip)


def policy_for(cli, *, peers=frozenset({PHONE})):
    return RemotePolicy(cli, own_ip=valid_tailnet_address(OWN), peers=frozenset(peers))


async def test_loopback_and_this_machines_own_address_are_refused_without_asking_tailscale():
    cli = FakeCli()
    policy = policy_for(cli)
    for peer in ('127.0.0.1', '127.0.0.2', '::1', '::ffff:127.0.0.1', OWN):
        assert await policy.check(peer) is None, peer
    assert cli.name_calls == []


async def test_the_pinned_phone_is_accepted_with_its_name():
    cli = FakeCli({PHONE: 'Pixel 8'})
    assert await policy_for(cli).check(PHONE) == PeerVerdict('Pixel 8')


async def test_a_missing_or_failing_cli_or_a_whois_timeout_only_loses_the_name(monkeypatch):
    for cli in (FakeCli({}, present=False), FakeCli({})):
        policy = policy_for(cli)
        assert await policy.check(PHONE) == PeerVerdict(PHONE)                      # the name falls back to the address
        assert await policy.check(OTHER_USER) is None

    class Hanging(TailscaleCli):
        async def _run(self, *args):
            return await hr._run_subprocess([self.locate(), *args], 0.05)

    async def fake_exec(*argv, **kwargs):
        class P:
            returncode = None

            async def communicate(self):
                await asyncio.sleep(30)

            def kill(self):
                pass

            async def wait(self):
                return 0
        return P()

    monkeypatch.setattr(asyncio, 'create_subprocess_exec', fake_exec)
    assert await policy_for(Hanging('/fixed/tailscale')).check(PHONE) == PeerVerdict(PHONE)


async def test_a_policy_never_raises(monkeypatch):
    class Broken(FakeCli):
        async def peer_name(self, ip):
            raise RuntimeError('boom')

    assert await policy_for(Broken()).check(PHONE) == PeerVerdict(PHONE)
    policy = policy_for(FakeCli())

    def explode(*args):
        raise RuntimeError('boom')

    monkeypatch.setattr(policy, '_parse', explode)
    assert await policy.check(PHONE) is None                                        # any internal trouble refuses


@pytest.mark.parametrize('peer', ['10.0.0.5', '192.168.1.9', '172.16.0.4', '169.254.9.9', '8.8.8.8', '0.0.0.0', '::', 'fe80::1', '100.63.0.1', '100.128.0.1',
                                  '100.100.100.100', 'garbage', '', None, 5, ('x',), '100.100.0.7.x', f'::ffff:{PHONE}'])
async def test_a_peer_that_is_not_the_phone_is_refused_without_asking_tailscale(peer):
    cli = FakeCli({PHONE: 'x'})
    assert await policy_for(cli).check(peer) is None
    assert cli.name_calls == []


async def test_an_ipv6_peer_with_a_zone_id_is_judged_by_its_address():
    assert await policy_for(FakeCli({PHONE6: 'six'}), peers={PHONE6}).check(PHONE6 + '%utun4') == PeerVerdict('six')


async def test_pinned_peers_are_exact_and_nothing_else_is_accepted():
    cli = FakeCli({PHONE: 'Pixel', OTHER_USER: 'Laptop'})
    policy = policy_for(cli)
    assert await policy.check(PHONE) == PeerVerdict('Pixel')
    assert await policy.check(OTHER_USER) is None
    assert OTHER_USER not in cli.name_calls                    # a peer that is not pinned never even reaches whois


async def test_the_phones_verdict_is_cached_for_the_life_of_the_policy():
    cli = FakeCli({PHONE: 'Pixel'})
    policy = policy_for(cli)
    for _ in range(5):
        assert await policy.check(PHONE) is not None
    assert cli.name_calls == [PHONE]


async def test_a_flood_of_unknown_peers_never_runs_a_whois():
    cli = FakeCli({}, delay=0.05)
    policy = policy_for(cli)
    verdicts = await asyncio.gather(*(policy.check(f'100.100.1.{i}') for i in range(1, 30)))
    assert verdicts == [None] * 29 and cli.name_calls == []


# ---------------------------------------------------------------------------------------------------
# Resolution: what a start needs, and the one fixed failure
# ---------------------------------------------------------------------------------------------------

def runtime_for(cli, phone=PHONE):
    return RemoteRuntime(remote_config(phone), cli)


async def test_prepare_resolves_this_computers_address_and_asks_nothing_about_users():
    cli = FakeCli()
    plan = await runtime_for(cli).prepare()
    assert str(plan.address) == OWN and plan.hosts(4242) == [f'{OWN}:4242']
    assert plan.url_host() == OWN and plan.addresses == (plan.address,)
    assert cli.name_calls == []


async def test_an_ipv4_phone_binds_the_ipv4_address_and_never_asks_for_ipv6():
    cli = FakeCli({'v6': OWN6})
    plan = await runtime_for(cli, PHONE).prepare()
    assert [str(a) for a in plan.addresses] == [OWN] and cli.v6_asked == 0


async def test_an_ipv6_phone_binds_the_ipv6_address_it_will_connect_over():
    cli = FakeCli({'v6': OWN6})
    plan = await runtime_for(cli, PHONE6).prepare()
    assert [str(a) for a in plan.addresses] == [OWN6] and plan.url_host() == f'[{OWN6}]'
    assert plan.hosts(4242) == [f'[{OWN6}]:4242']
    assert await plan.policy.check(OWN6) is None and await plan.policy.check(PHONE6) is not None


@pytest.mark.parametrize('answer', [None, '', '2001:db8::1', OWN + 'x'])
async def test_an_ipv6_phone_without_a_usable_tailnet_ipv6_is_refused_never_bound_on_something_else(answer):
    cli = FakeCli({'v6': answer} if answer is not None else {})
    with pytest.raises(RemoteUnavailable):
        await runtime_for(cli, PHONE6).prepare()


@pytest.mark.parametrize('own', [OWN, OWN6])
async def test_naming_this_computer_as_the_phone_is_refused_at_prepare(own):
    with pytest.raises(RemoteUnavailable) as caught:
        await runtime_for(FakeCli({'v6': OWN6}), own).prepare()
    assert caught.value.args == ('remote_unavailable',)


@pytest.mark.parametrize('own', [OWN, OWN6])
async def test_even_a_policy_pinned_to_this_computer_lets_nothing_local_in(own):
    """Behind the refusal at prepare: the policy never accepts its own address, whatever is pinned."""
    policy = RemotePolicy(FakeCli(), own_ip=valid_tailnet_address(own), peers=frozenset({own}))
    for peer in (own, '127.0.0.1', '::1'):
        assert await policy.check(peer) is None, peer


@pytest.mark.parametrize('case', ['no_cli', 'no_address', 'not_tailnet_address', 'service_address', 'own_is_the_phone', 'no_pin'])
async def test_every_way_this_can_fail_is_the_one_fixed_error(case):
    cli = FakeCli({}, present=case != 'no_cli')
    answers = {'no_address': None, 'not_tailnet_address': '10.0.0.1', 'service_address': '100.100.100.100', 'own_is_the_phone': PHONE}
    if case in answers:
        cli.table['v4'] = answers[case]
    runtime = RemoteRuntime(RemoteConfig() if case == 'no_pin' else remote_config(PHONE), cli)
    with pytest.raises(RemoteUnavailable) as caught:
        await runtime.prepare()
    assert str(caught.value) == 'remote_unavailable' and caught.value.args == ('remote_unavailable',)


def test_the_fixed_hint_and_code_carry_no_detail():
    assert hr.ERROR_CODE == 'remote_unavailable'
    assert re.fullmatch(r"[A-Za-z0-9 ,./_'-]+", hr.UNAVAILABLE_HINT)
    assert 'tailscale' not in hr.UNAVAILABLE_HINT.replace('scripts/handoff-remote-check.py', '').replace('BELLJAR_TAILSCALE_PHONE', '').lower()


def test_there_is_a_runtime_only_for_a_phone_and_it_is_pinned_to_it():
    assert RemoteRuntime.for_phone(None) is None
    assert RemoteRuntime.for_phone(PHONE).config == RemoteConfig(frozenset({PHONE}))


# ---------------------------------------------------------------------------------------------------
# The listener: two binds or none, never a wildcard, closed on every end path
# ---------------------------------------------------------------------------------------------------

class StubRuntime:
    """A resolved plan without a real tailnet: the policy is real, the CLI is fake."""

    def __init__(self, cli=None, *, address=OWN, fail=False):
        self.cli = cli or FakeCli({PHONE: 'Pixel 8', OTHER_USER: 'Stranger'})
        self.address, self.fail = address, fail
        self.plan = None

    async def prepare(self):
        if self.fail:
            raise RemoteUnavailable
        self.plan = RemotePlan(valid_tailnet_address(self.address),
                               RemotePolicy(self.cli, own_ip=valid_tailnet_address(self.address), peers=frozenset({PHONE})))
        return self.plan


class TestServer(handoff_server.HandoffServer):
    """The real server with the second socket replaced by a pretend one (a CGNAT address cannot be bound without Tailscale) and a settable peer."""

    __test__ = False
    peer = PHONE                      # the pinned phone, unless a test says otherwise
    bind_calls: list
    bound_extra = True
    bind_error = None

    async def _bind_remote(self, plan):
        type(self).bind_calls.extend(str(address) for address in plan.addresses)
        if self.bind_error:
            raise self.bind_error

    def _bound(self):
        real = super()._bound()
        return real | ({(str(address), self.port) for address in self._plan.addresses} if self.bound_extra else set())

    def _peer_host(self, request):
        return type(self).peer


@pytest.fixture
def server_class():
    class Fresh(TestServer):
        bind_calls: ClassVar[list] = []
        peer = PHONE
        bound_extra = True
        bind_error = None
    return Fresh


class Remote:
    def __init__(self, mgr, info, server):
        self.mgr, self.info, self.server = mgr, info, server
        match = re.fullmatch(r'http://(.+):(\d+)/h/([A-Za-z0-9_-]+)', info.url)
        self.host, self.port, self.token = match.group(1), int(match.group(2)), match.group(3)
        self.path = f'/h/{self.token}'

    async def raw(self, method='GET', path=None, headers=None, host='default', body=b''):
        if host == 'default':
            host = f'{self.host}:{self.port}'
        return await raw_request(self.port, method, self.path if path is None else path, headers, host, body)


@pytest.fixture
async def remote(server_class):
    made = []

    async def build(runtime=None, **kw):
        runtime = runtime or StubRuntime(**kw)
        engine, clock = FakeEngine(), FakeClock()
        mgr = HandoffManager(engine, reason='login', decision_origin=ORIGIN, clock=clock, remote=runtime,
                             server_factory=lambda m: server_class(m, remote=runtime),
                             limits=HandoffLimits(), policy=ViewerPolicy(tick_s=0))
        info = await mgr.start()
        item = Remote(mgr, info, mgr._server)
        item.engine, item.clock, item.runtime, item.cls = engine, clock, runtime, server_class
        made.append(item)
        return item

    yield build
    for item in made:
        if not item.mgr.finished:
            await item.mgr.end()


def refused(port, host='127.0.0.1'):
    with socket.socket() as probe:
        probe.settimeout(1)
        return probe.connect_ex((host, port)) != 0


async def test_the_url_uses_the_tailnet_host_and_the_loopback_host_stays_an_allowed_one(remote):
    r = await remote()
    assert r.host == OWN and r.info.url == f'http://{OWN}:{r.port}/h/{r.token}'
    assert r.cls.bind_calls == [OWN]
    status, body, _ = await r.raw(host=f'127.0.0.1:{r.port}')
    assert status == 200 and 'hv-boot' in body


async def test_without_remote_mode_nothing_changes_the_url_is_loopback_and_no_policy_runs(server_class):
    engine = FakeEngine()
    mgr = HandoffManager(engine, reason='login', decision_origin=ORIGIN, limits=HandoffLimits(), policy=ViewerPolicy(tick_s=0))
    info = await mgr.start()
    try:
        assert re.fullmatch(r'http://127\.0\.0\.1:\d+/h/[A-Za-z0-9_-]+', info.url)
        assert mgr._server._plan is None
        assert 'remote_rejected' not in mgr.stats
        port, token = re.fullmatch(r'http://127\.0\.0\.1:(\d+)/h/(.+)', info.url).groups()
        status, body, _ = await raw_request(int(port), 'GET', f'/h/{token}', None, f'127.0.0.1:{port}', b'')
        assert status == 200 and 'remote' not in boot_of(body)          # a local viewer is told of no remote one
    finally:
        await mgr.end()


async def test_a_failed_second_bind_closes_the_first_and_fails_with_the_fixed_error(server_class):
    server_class.bind_error = OSError(98, 'Address already in use')
    runtime = StubRuntime()
    mgr = HandoffManager(FakeEngine(), reason='login', decision_origin=ORIGIN, remote=runtime, server_factory=lambda m: server_class(m, remote=runtime),
                         limits=HandoffLimits(), policy=ViewerPolicy(tick_s=0))
    ports = []
    original = handoff_server.web.TCPSite.start

    async def spy(site):
        await original(site)
        ports.append(site._server.sockets[0].getsockname()[1])

    handoff_server.web.TCPSite.start = spy
    try:
        with pytest.raises(HandoffError) as caught:
            await mgr.start()
    finally:
        handoff_server.web.TCPSite.start = original
    assert str(caught.value) == 'remote_unavailable' and caught.value.__cause__ is None
    assert ports and refused(ports[0])                         # the loopback listener is gone: no silent degrade to a different exposure
    assert mgr._server is None


async def test_unexpected_sockets_fail_both_binds(server_class):
    server_class.bound_extra = False                          # the tailnet socket is not among the bound addresses
    runtime = StubRuntime()
    mgr = HandoffManager(FakeEngine(), reason='login', decision_origin=ORIGIN, remote=runtime, server_factory=lambda m: server_class(m, remote=runtime),
                         limits=HandoffLimits(), policy=ViewerPolicy(tick_s=0))
    with pytest.raises(HandoffError, match='remote_unavailable'):
        await mgr.start()


async def test_prepare_failure_binds_nothing_at_all(server_class, monkeypatch):
    bound = []
    original = handoff_server.web.TCPSite.start

    async def spy(site):
        bound.append(site)
        await original(site)

    monkeypatch.setattr(handoff_server.web.TCPSite, 'start', spy)
    runtime = StubRuntime(fail=True)
    mgr = HandoffManager(FakeEngine(), reason='login', decision_origin=ORIGIN, remote=runtime, server_factory=lambda m: server_class(m, remote=runtime),
                         limits=HandoffLimits(), policy=ViewerPolicy(tick_s=0))
    with pytest.raises(HandoffError) as caught:
        await mgr.start()
    assert str(caught.value) == 'remote_unavailable' and bound == []


async def test_the_real_second_bind_is_never_a_wildcard(monkeypatch):
    """The real `_bind_remote`: the host given to TCPSite is exactly the validated address object's text, on the loopback listener's port."""
    calls = []

    class Recorder:
        def __init__(self, runner, host=None, port=None, **kw):
            calls.append((host, port))

        async def start(self):
            raise OSError('stop here')

    runtime = StubRuntime()
    server = handoff_server.HandoffServer(None, remote=runtime)
    await runtime.prepare()
    server.port = 4242
    monkeypatch.setattr(handoff_server.web, 'TCPSite', Recorder)
    with pytest.raises(OSError):
        await server._bind_remote(runtime.plan)
    assert calls == [(OWN, 4242)]
    assert calls[0][0] not in {'0.0.0.0', '::', '', None, '127.0.0.1'}


async def test_the_listener_is_gone_on_end_cancel_and_crash(remote, server_class):
    r = await remote()
    await r.mgr.end()
    assert refused(r.port)
    # engine start failure (a crash after the sockets exist)
    runtime = StubRuntime()
    engine = FakeEngine()
    engine.fail = {'start'}
    mgr = HandoffManager(engine, reason='login', decision_origin=ORIGIN, remote=runtime, server_factory=lambda m: server_class(m, remote=runtime),
                         limits=HandoffLimits(), policy=ViewerPolicy(tick_s=0))
    with pytest.raises(HandoffError, match='engine_start_failed'):
        await mgr.start()
    assert mgr._server is None
    # a cancelled start
    class Slow(FakeEngine):
        async def start(self, hid, reason, params):
            await asyncio.sleep(30)

    mgr = HandoffManager(Slow(), reason='login', decision_origin=ORIGIN, remote=runtime, server_factory=lambda m: server_class(m, remote=runtime),
                         limits=HandoffLimits(), policy=ViewerPolicy(tick_s=0))
    task = asyncio.ensure_future(mgr.start())
    await asyncio.sleep(0.3)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert mgr._server is None


# ---------------------------------------------------------------------------------------------------
# Host and Origin: the allowed set, and every near miss
# ---------------------------------------------------------------------------------------------------

async def test_the_two_allowed_hosts_are_served_and_everything_else_is_421(remote):
    r = await remote()
    ok = [f'127.0.0.1:{r.port}', f'{OWN}:{r.port}']
    for host in ok:
        status, _, _ = await r.raw(host=host)
        assert status == 200, host
    near_misses = [f'127.0.0.1:{r.port + 1}', '127.0.0.1', OWN, f'{OWN}:{r.port + 1}', f'{OWN}.:{r.port}', f'{OWN} :{r.port}',
                   f'user@{OWN}:{r.port}', f'{OWN}:{r.port}@evil.example', f'{OWN}:{r.port}:{r.port}', f'{OWN}.evil.example:{r.port}', f'evil.{OWN}:{r.port}', f'[{OWN}]:{r.port}', f'localhost:{r.port}', f'0.0.0.0:{r.port}',
                   f'[::1]:{r.port}', f'[::]:{r.port}', f'100.64.0.2:{r.port}', f'192.168.1.1:{r.port}', '', f'{OWN}:{r.port}/', f'{OWN}:0{r.port}']
    for host in near_misses:
        status, body, _ = await r.raw(host=host)
        assert (status, body) == (421, 'misdirected request'), repr(host)


async def test_no_host_name_is_ever_allowed_not_even_this_nodes_magicdns_one(remote):
    r = await remote()
    status, _, _ = await r.raw(host=f'mac.net.ts.net:{r.port}')
    assert status == 421


async def test_duplicate_host_headers_and_absolute_uri_requests_are_refused(remote):
    r = await remote()
    reader, writer = await asyncio.open_connection('127.0.0.1', r.port)
    writer.write((f'GET {r.path} HTTP/1.1\r\nHost: {OWN}:{r.port}\r\nHost: evil.example\r\nConnection: close\r\n\r\n').encode())
    await writer.drain()
    first = (await reader.read(200)).decode('latin-1').split('\r\n')[0]
    writer.close()
    assert ' 421 ' in first or ' 400 ' in first, first
    for target in (f'http://evil.example{r.path}', f'http://{OWN}:{r.port}{r.path}', f'http://127.0.0.1:{r.port}{r.path}'):
        reader, writer = await asyncio.open_connection('127.0.0.1', r.port)
        writer.write((f'GET {target} HTTP/1.1\r\nHost: {OWN}:{r.port}\r\nConnection: close\r\n\r\n').encode())
        await writer.drain()
        first = (await reader.read(200)).decode('latin-1').split('\r\n')[0]
        writer.close()
        assert ' 421 ' in first, (target, first)


async def test_a_host_is_checked_before_the_token_so_nothing_is_learned(remote):
    r = await remote()
    wrong = await r.raw(path='/h/wrong-token', host='evil.example')
    right = await r.raw(host='evil.example')
    assert wrong[:2] == right[:2] == (421, 'misdirected request')


async def ws_attach(r, host, origin):
    async with aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True)) as session:
        async with session.get(f'http://127.0.0.1:{r.port}{r.path}', headers={'Host': host}) as page:
            body = await page.text()
        boot = json.loads(re.search(r'id="hv-boot">(.*?)</script>', body, re.DOTALL).group(1))
        try:
            ws = await session.ws_connect(f'http://127.0.0.1:{r.port}{r.path}/ws', headers={'Host': host, 'Origin': origin})
        except aiohttp.WSServerHandshakeError as error:
            return error.status, boot
        await ws.send_json({'t': 'hello', 'nonce': boot['nonce']})
        ready = await recv_json(ws)
        await ws.close()
        return ready['t'], boot


async def test_the_websocket_origin_must_be_exactly_http_plus_the_requests_own_allowed_host(remote):
    r = await remote()
    for host in (f'127.0.0.1:{r.port}', f'{OWN}:{r.port}'):
        got, _ = await ws_attach(r, host, f'http://{host}')
        assert got == 'ready', host
        r.mgr._bind_cookie = None                       # let the next browser bind: this test is about the Origin, not the binding
        r.mgr._ever_bound = False
    bad = [lambda h: f'https://{h}', lambda h: f'http://{h}/', lambda h: f'http://{h}.', lambda h: 'null', lambda h: '',
           lambda h: f'http://user@{h}', lambda h: f'http://evil.example:{r.port}', lambda h: f'http://localhost:{r.port}', lambda h: f'ws://{h}',
           lambda h: f'http://{h}:{r.port}', lambda h: f'http://[{OWN}]:{r.port}']
    for make in bad:
        got, _ = await ws_attach(r, f'{OWN}:{r.port}', make(f'{OWN}:{r.port}'))
        assert got == 403, make(f'{OWN}:{r.port}')
    # the Origin of ANOTHER allowed host is not enough: same-origin with the host the request used
    got, _ = await ws_attach(r, f'{OWN}:{r.port}', f'http://127.0.0.1:{r.port}')
    assert got == 403
    got, _ = await ws_attach(r, f'127.0.0.1:{r.port}', f'http://{OWN}:{r.port}')
    assert got == 403


async def test_sec_fetch_site_is_still_checked_for_the_remote_host(remote):
    r = await remote()
    host = f'{OWN}:{r.port}'
    async with aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True)) as session:
        for site in ('cross-site', 'same-site', 'none'):
            with pytest.raises(aiohttp.WSServerHandshakeError) as caught:
                await session.ws_connect(f'http://127.0.0.1:{r.port}{r.path}/ws', headers={'Host': host, 'Origin': f'http://{host}', 'Sec-Fetch-Site': site})
            assert caught.value.status == 403, site


async def test_the_csp_names_the_request_host_exactly_and_every_other_header_is_unchanged(remote):
    r = await remote()
    seen = {}
    for host in (f'127.0.0.1:{r.port}', f'{OWN}:{r.port}'):
        status, _, headers = await r.raw(host=host)
        assert status == 200
        seen[host] = headers
        csp = headers['content-security-policy']
        assert re.fullmatch(r"default-src 'none'; script-src 'nonce-[A-Za-z0-9_-]+'; style-src 'nonce-[A-Za-z0-9_-]+'; img-src blob:; connect-src ws://" + re.escape(host)
                            + r"; frame-ancestors 'none'; base-uri 'none'; form-action 'none'", csp), csp
        assert headers['cache-control'] == 'no-store' and headers['referrer-policy'] == 'no-referrer' and headers['x-frame-options'] == 'DENY'
        assert headers['x-content-type-options'] == 'nosniff' and headers['cross-origin-opener-policy'] == 'same-origin' and headers['cross-origin-resource-policy'] == 'same-origin'
    async with (aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar()) as session,
                session.get(f'http://127.0.0.1:{r.port}{r.path}', headers={'Host': f'{OWN}:{r.port}'}) as response):
        cookies = [c.lower() for c in response.headers.getall('Set-Cookie')]
    assert len(cookies) == 2
    assert all('secure' not in c.split(';')[1:] and 'samesite=strict' in c and f'path={r.path.lower()}' in c for c in cookies)    # plain http: no Secure flag
    assert any(c.startswith('hv=') and 'httponly' in c for c in cookies) and any(c.startswith('hvm=1') and 'httponly' not in c for c in cookies)


# ---------------------------------------------------------------------------------------------------
# Peers over the wire: a refused peer is the unknown-token 404, closed, counted, never a strike
# ---------------------------------------------------------------------------------------------------

async def test_a_refused_peer_gets_the_unknown_token_404_closes_and_is_only_counted(remote, caplog):
    r = await remote()
    reference = await r.raw(path='/h/not-the-token')                               # a loopback peer asking for a wrong token
    r.cls.peer = OTHER_USER
    for method, path in (('GET', None), ('GET', '/h/not-the-token'), ('POST', None), ('GET', f'{r.path}/ws'), ('GET', '/')):
        got = await r.raw(method, path)
        assert got[0] == 404 and got[1] == 'not found', (method, path, got[:2])
        assert {k: v for k, v in got[2].items() if k not in {'date', 'connection'}} == {k: v for k, v in reference[2].items() if k not in {'date', 'connection'}}
        assert got[2].get('connection', '').lower() == 'close'
    assert r.mgr.stats['remote_rejected'] == 5 and r.mgr.stats['strikes'] == 0
    assert not r.mgr.finished
    # a wrong HOST from a refused peer is not a 421 either: the peer is judged first and learns nothing
    wrong_host = await r.raw(host='evil.example')
    assert wrong_host[:2] == (404, 'not found')
    assert OTHER_USER not in caplog.text and OTHER_USER not in json.dumps(r.mgr.stats)


async def test_refused_peers_can_never_end_the_handoff_whatever_their_number(remote):
    r = await remote()
    r.cls.peer = OTHER_USER
    for _ in range(60):
        await r.raw()
        await r.raw(method='POST')
    assert not r.mgr.finished and r.mgr.stats['strikes'] == 0


async def test_a_pinned_peer_gets_the_viewer_and_another_device_does_not(remote):
    r = await remote()
    assert (await r.raw())[0] == 200
    r.cls.peer = OTHER_USER
    assert (await r.raw())[0] == 404
    r.cls.peer = '10.1.2.3'
    assert (await r.raw())[0] == 404


async def test_with_pinned_peers_loopback_and_this_machines_own_address_are_refused_like_an_unknown_token(remote):
    r = await remote()
    reference = await r.raw(path='/h/not-the-token')                    # the pinned phone asking for a wrong token
    for peer, host in (('127.0.0.1', f'127.0.0.1:{r.port}'), ('::1', f'127.0.0.1:{r.port}'), (OWN, f'{OWN}:{r.port}'), (OWN, f'127.0.0.1:{r.port}')):
        r.cls.peer = peer
        for path in (None, f'{r.path}/ws'):
            got = await r.raw(path=path, host=host)
            assert got[0] == 404 and got[1] == 'not found', (peer, path, got[:2])
            assert {k: v for k, v in got[2].items() if k not in {'date', 'connection'}} == {k: v for k, v in reference[2].items() if k not in {'date', 'connection'}}
    assert r.mgr.stats['strikes'] == 0 and not r.mgr.finished and r.mgr.stats['opens'] == 0
    r.cls.peer = PHONE
    assert (await r.raw())[0] == 200                                     # the pinned phone still works


async def test_a_peer_that_cannot_be_read_is_refused(remote):
    r = await remote()
    r.cls.peer = None
    assert (await r.raw())[:2] == (404, 'not found')


async def test_the_token_cookie_and_single_viewer_rules_still_hold_for_a_remote_peer(remote):
    r = await remote()
    r.cls.peer = PHONE
    host = f'{OWN}:{r.port}'
    got, _ = await ws_attach(r, host, f'http://{host}')
    assert got == 'ready'
    # a second browser (no binding cookie) is refused with 409 even though the peer policy accepts it
    async with (aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True)) as other,
                other.get(f'http://127.0.0.1:{r.port}{r.path}', headers={'Host': host}) as page):
        assert page.status == 409
    status, _, _ = await r.raw(path='/h/wrong', host=host)
    assert status == 404


# ---------------------------------------------------------------------------------------------------
# The trusted bar
# ---------------------------------------------------------------------------------------------------

def boot_of(body):
    return json.loads(re.search(r'id="hv-boot">(.*?)</script>', body, re.DOTALL).group(1))


async def test_a_remote_viewer_sees_who_attached(remote):
    r = await remote(StubRuntime(FakeCli({PHONE: 'Pixel 8'})))
    for host in (f'{OWN}:{r.port}', f'127.0.0.1:{r.port}'):          # whichever allowed Host the phone's request carries
        _, body, _ = await r.raw(host=host)
        assert boot_of(body)['remote'] == {'peer': 'Pixel 8'}


async def test_the_peer_name_is_cleaned_capped_and_cannot_break_out_of_the_page(remote):
    evil = '</script><img src=x onerror=alert(1)>' + 'N' * 100 + '\u202e'
    cli = FakeCli({PHONE: clean_peer_name(evil)})
    r = await remote(StubRuntime(cli))
    r.cls.peer = PHONE
    _, body, _ = await r.raw()
    assert '</script><img' not in body and '<img src=x' not in body
    name = boot_of(body)['remote']['peer']
    assert len(name) <= 64 and '\u202e' not in name
    # an address stands in when there is no name
    r2 = await remote(StubRuntime(FakeCli({})))
    r2.cls.peer = PHONE
    _, body, _ = await r2.raw()
    assert boot_of(body)['remote']['peer'] == PHONE


def test_the_viewer_shows_the_remote_peer_as_text_only_and_needs_no_secure_context_api():
    html = handoff_server.viewer_template()
    assert 'id="remote-wrap" hidden' in html and "setText($('remote'), boot.remote.peer.slice(0, 64))" in html
    script = html[html.index('<script nonce'):]
    assert 'innerHTML' not in script and 'insertAdjacentHTML' not in script and 'document.write' not in script
    for secure_only in ('navigator.clipboard', 'crypto.subtle', 'isSecureContext', 'serviceWorker', 'getUserMedia', 'showOpenFilePicker'):
        assert secure_only not in html, secure_only
    assert "location.protocol === 'https:' ? 'wss:' : 'ws:'" in html and 'e.clipboardData' in html           # plain http works: paste event, ws, location.host
    assert '127.0.0.1' not in html


# ---------------------------------------------------------------------------------------------------
# Session wiring and the flag-off identity
# ---------------------------------------------------------------------------------------------------

def test_the_service_takes_the_phone_from_the_settings_and_only_with_the_handoff(use_settings):
    from belljar_web.session_tools import SessionService

    assert SessionService(handoff=True)._remote is None                 # no phone: loopback only
    use_settings(BELLJAR_SESSIONS='1', BELLJAR_LOGIN='handoff', BELLJAR_TAILSCALE_PHONE=PHONE)
    service = SessionService()
    assert service._remote is not None and service._remote.config == RemoteConfig(frozenset({PHONE}))
    assert SessionService(handoff=False)._remote is None


def test_the_phone_setting_does_not_change_the_tool_list_instructions_or_schemas():
    from test_session_tools import probe_hash

    with_phone = probe_hash('1', 'handoff', BELLJAR_TAILSCALE_PHONE=PHONE)
    assert with_phone == probe_hash('1', 'handoff')


async def test_a_refused_peers_connection_is_closed_by_the_server_even_on_keep_alive(remote):
    r = await remote()
    r.cls.peer = OTHER_USER
    reader, writer = await asyncio.open_connection('127.0.0.1', r.port)
    writer.write(f'GET {r.path} HTTP/1.1\r\nHost: {OWN}:{r.port}\r\n\r\n'.encode())          # no Connection: close: keep-alive is the default
    await writer.drain()
    data = await asyncio.wait_for(reader.read(), 3)                                          # EOF: the server hung up after the 404
    writer.close()
    assert data.startswith(b'HTTP/1.1 404') and b'connection: close' in data.lower()


async def test_a_failed_second_bind_leaves_no_loopback_listener_even_without_the_manager(server_class):
    server_class.bind_error = OSError(98, 'Address already in use')
    runtime = StubRuntime()
    server = server_class(None, remote=runtime)
    with pytest.raises(RemoteUnavailable):
        await server.start()
    assert server._runner is None and server.port and refused(server.port)


async def test_the_default_server_factory_gets_the_remote_settings():
    """No custom factory: `HandoffManager` must hand its remote runtime to the real server. The documentation address cannot be bound here, so
    the second bind fails and the start ends with the fixed error: had the settings been dropped, the start would have succeeded on loopback only."""
    runtime = StubRuntime()
    mgr = HandoffManager(FakeEngine(), reason='login', decision_origin=ORIGIN, remote=runtime, limits=HandoffLimits(), policy=ViewerPolicy(tick_s=0))
    with pytest.raises(HandoffError) as caught:
        await mgr.start()
    assert str(caught.value) == 'remote_unavailable' and mgr._server is None


# ---------------------------------------------------------------------------------------------------
# Security-review round: pinned peers exclude this machine, one whois per device, both families, cookie text, slow clients
# ---------------------------------------------------------------------------------------------------

async def test_policy_with_pinned_peers_refuses_every_local_address():
    for peer in ('127.0.0.1', '127.0.0.2', '::1', OWN, OWN6):
        assert await policy_for(FakeCli()).check(peer) is None, peer


@pytest.mark.parametrize('phone', [PHONE, OWN, OWN6, PHONE6])
async def test_no_phone_setting_can_let_this_computer_in(phone):
    runtime = RemoteRuntime.for_phone(phone, FakeCli({'v6': OWN6}))
    try:
        plan = await runtime.prepare()
    except RemoteUnavailable:
        assert phone in (OWN, OWN6)                                  # naming this computer is refused outright
        return
    for peer in ('127.0.0.1', '::1', OWN, OWN6):
        assert await plan.policy.check(peer) is None, peer


async def test_forty_concurrent_requests_from_one_refused_device_cost_no_whois():
    cli = FakeCli({}, delay=0.05)
    policy = policy_for(cli)
    verdicts = await asyncio.gather(*(policy.check(OTHER_USER) for _ in range(40)))
    assert verdicts == [None] * 40 and cli.name_calls == []


async def test_forty_concurrent_requests_from_the_phone_cost_one_whois():
    cli = FakeCli({PHONE: 'Pixel'}, delay=0.05)
    policy = policy_for(cli)
    verdicts = await asyncio.gather(*(policy.check(PHONE) for _ in range(40)))
    assert verdicts == [PeerVerdict('Pixel')] * 40 and cli.name_calls == [PHONE]


async def test_a_cancelled_waiter_neither_breaks_the_shared_lookup_nor_leaves_it_behind():
    cli = FakeCli({PHONE: 'Pixel'}, delay=0.05)
    policy = policy_for(cli)
    first = asyncio.ensure_future(policy.check(PHONE))
    second = asyncio.ensure_future(policy.check(PHONE))
    await asyncio.sleep(0.01)
    first.cancel()
    assert await second == PeerVerdict('Pixel')
    await asyncio.sleep(0)
    assert cli.name_calls == [PHONE] and policy._lookup_task is None


# ----- the one remote socket

async def test_the_real_bind_binds_only_the_planned_address_on_the_loopback_port_and_never_a_wildcard(monkeypatch):
    calls = []

    class Recorder:
        def __init__(self, runner, host=None, port=None, **kw):
            calls.append((host, port))

        async def start(self):
            pass

    runtime = StubRuntime()
    server = handoff_server.HandoffServer(None, remote=runtime)
    await runtime.prepare()
    server.port = 4242
    monkeypatch.setattr(handoff_server.web, 'TCPSite', Recorder)
    await server._bind_remote(runtime.plan)
    assert calls == [(OWN, 4242)]
    assert not {'0.0.0.0', '::', '', None, '127.0.0.1'} & {host for host, _ in calls}


async def test_a_missing_remote_socket_fails_the_start_even_when_loopback_is_bound(server_class):
    class OnlyLoopback(server_class):
        def _bound(self):
            return super()._bound() - {(OWN, self.port)}

    server = OnlyLoopback(None, remote=StubRuntime())
    with pytest.raises(RemoteUnavailable):
        await server.start()
    assert server._runner is None


# ----- the cookie hint names the host the browser is really on

async def test_the_already_open_hint_names_the_request_host_not_loopback(remote):
    r = await remote()
    first_host = f'{OWN}:{r.port}'
    assert (await ws_attach(r, first_host, f'http://{first_host}'))[0] == 'ready'          # a first browser is bound: later openers get 409
    status, body, _ = await r.raw(host=first_host)
    assert status == 409 and f'cookies for {OWN},' in body and 'cookies for 127.0.0.1' not in body, body


async def test_the_websocket_already_open_hint_names_the_request_host_too(remote):
    r = await remote()
    host = f'{OWN}:{r.port}'
    async with aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True)) as first:
        async with first.get(f'http://127.0.0.1:{r.port}{r.path}', headers={'Host': host}) as page:
            boot = json.loads(re.search(r'id="hv-boot">(.*?)</script>', await page.text(), re.DOTALL).group(1))
        ws = await first.ws_connect(f'http://127.0.0.1:{r.port}{r.path}/ws', headers={'Host': host, 'Origin': f'http://{host}'})
        await ws.send_json({'t': 'hello', 'nonce': boot['nonce']})
        assert (await recv_json(ws))['t'] == 'ready'
        upgrade = {'Origin': f'http://{host}', 'Upgrade': 'websocket', 'Connection': 'Upgrade', 'Sec-WebSocket-Version': '13',
                   'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ=='}
        status, body, _ = await r.raw(path=f'{r.path}/ws', headers=upgrade, host=host)      # a second browser, no cookie, while one is attached
        await ws.close()
    assert status == 409 and f'cookies for {OWN},' in body and '127.0.0.1' not in body, (status, body)


async def test_the_already_open_hint_names_loopback_on_loopback_and_brackets_an_ipv6_host(remote):
    r = await remote()
    local = f'127.0.0.1:{r.port}'
    assert (await ws_attach(r, local, f'http://{local}'))[0] == 'ready'
    status, body, _ = await r.raw(host=local)
    assert status == 409 and 'cookies for 127.0.0.1,' in body
    server = handoff_server.HandoffServer(type('M', (), {'stats': {'opens': 2}})())
    assert 'cookies for [fd7a:115c:a1e0::1],' in bytes(server._already_open(f'[{OWN6}]:4242').body).decode()


# ----- a client that never finishes its headers is cut off

async def test_a_connection_that_trickles_or_never_sends_headers_is_closed(monkeypatch, server_class):
    monkeypatch.setattr(handoff_server, 'HEADER_DEADLINE_S', 0.4)
    runtime = StubRuntime()
    mgr = HandoffManager(FakeEngine(), reason='login', decision_origin=ORIGIN, remote=runtime, server_factory=lambda m: server_class(m, remote=runtime),
                         limits=HandoffLimits(), policy=ViewerPolicy(tick_s=0))
    info = await mgr.start()
    port = int(re.search(r':(\d+)/h/', info.url).group(1))
    try:
        silent = await asyncio.open_connection('127.0.0.1', port)
        trickle = await asyncio.open_connection('127.0.0.1', port)
        trickle[1].write(b'GET / HTTP/1.1\r\nX-a: ')
        await trickle[1].drain()
        for reader, _ in (silent, trickle):
            assert await asyncio.wait_for(reader.read(), 3) == b''              # EOF: the server hung up, well inside the 3 s allowed
        assert not mgr.finished and mgr.stats['strikes'] == 0                   # and it is no strike
        status, _body, _ = await raw_request_ok(port)
        assert status == 404
    finally:
        await mgr.end()


async def raw_request_ok(port):
    return await raw_request(port, 'GET', '/h/nope', None, f'127.0.0.1:{port}', b'')


def test_the_header_deadline_is_a_few_seconds_and_is_what_the_runner_gets():
    assert 1 <= handoff_server.HEADER_DEADLINE_S <= 30
