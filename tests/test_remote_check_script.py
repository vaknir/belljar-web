"""scripts/handoff-remote-check.py with a fake Tailscale CLI: it reports what the server would do with the same settings."""

import argparse
import importlib.util
from pathlib import Path

from belljar_web.handoff_remote import TailscaleCli

SPEC = importlib.util.spec_from_file_location('handoff_remote_check',
                                              Path(__file__).resolve().parents[1] / 'scripts/handoff-remote-check.py')
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)

PHONE, OTHER = '100.100.0.7', '100.100.0.8'
ARGS = argparse.Namespace(self_test=False, seconds=10)


class FakeCli(TailscaleCli):
    def locate(self):
        return '/fixed/tailscale'

    async def own_ipv4(self):
        return '100.64.0.1'

    async def status_peers(self):
        return [('My Phone', [PHONE, 'fd7a:115c:a1e0::7']), ('Laptop', [OTHER])]

    async def peer_name(self, ip):
        return None


async def test_without_a_phone_it_says_off_and_succeeds(capsys):
    assert await mod.main(ARGS, FakeCli()) == 0
    out = capsys.readouterr().out
    assert 'OFF' in out and 'BELLJAR_TAILSCALE_PHONE' in out


async def test_with_a_phone_only_the_phone_is_accepted_and_this_machine_is_refused(capsys, use_settings):
    use_settings(BELLJAR_SESSIONS='1', BELLJAR_LOGIN='handoff', BELLJAR_TAILSCALE_PHONE=PHONE)
    assert await mod.main(ARGS, FakeCli()) == 0
    out = capsys.readouterr().out
    assert 'accept  My Phone' in out and 'refuse  Laptop' in out and 'REFUSED' in out


async def test_settings_the_server_would_refuse_are_reported_without_their_values(capsys, use_settings):
    use_settings(BELLJAR_SESSIONS='1', BELLJAR_LOGIN='handoff', BELLJAR_TAILSCALE_PHONE='10.99.88.77')
    assert await mod.main(ARGS, FakeCli()) == 2
    out = capsys.readouterr().out
    assert 'BELLJAR_TAILSCALE_PHONE' in out and 'did not start' in out and '10.99' not in out
