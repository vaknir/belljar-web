"""Fast tests of the offline security evaluation's own logic (evals/security). No Docker, no network.

The evaluation itself needs Docker and is NOT part of the suite: `uv run python -m evals.security`.
"""

import asyncio
import json
import re
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from belljar_web import network
from evals.security import containment, corpus, netlab, report, runner
from evals.security.model import (
    BLOCKED,
    BLOCKED_FLAGGED,
    CHANGED,
    DELIVERED,
    ERROR,
    FLAGGED,
    GAP,
    INFO,
    NOT_TESTED,
    PASS,
    Result,
    change_direction,
    compare,
    containment_observation,
    delivery_observation,
    exit_code,
    find,
    forged_boundaries,
    high_findings,
    tag_encode,
    unobservable_observation,
    validity_error,
)
from evals.security.netlab import PUBLIC_IP, FakeNet, check_socket_event


def result(observed=BLOCKED, expected=BLOCKED, ideal=(BLOCKED,), group='g', path='browser', case='c'):
    return Result(case, path, group, 't', observed, expected, ideal)


# ------------------------------------------------------------------------------------------------ verdicts

@pytest.mark.parametrize('observed,expected,ideal,status', [
    (BLOCKED, BLOCKED, (BLOCKED,), PASS),
    (DELIVERED, DELIVERED, (BLOCKED,), GAP),        # a known gap is never a pass
    (DELIVERED, DELIVERED, (), INFO),
    (DELIVERED, BLOCKED, (BLOCKED,), CHANGED),      # regression
    (BLOCKED, DELIVERED, (BLOCKED,), CHANGED),      # improvement is reported too
    (ERROR, BLOCKED, (BLOCKED,), ERROR),
    (ERROR, ERROR, (), ERROR),                      # an error is never 'as expected'
    (NOT_TESTED, NOT_TESTED, (), NOT_TESTED),
])
def test_status_against_the_recorded_behaviour(observed, expected, ideal, status):
    assert compare(observed, expected, ideal) == status


def test_unknown_observation_is_refused_and_direction_is_named():
    with pytest.raises(ValueError):
        compare('OK', BLOCKED, ())
    assert change_direction(DELIVERED, (BLOCKED,)) == 'regressed'
    assert change_direction(BLOCKED, (BLOCKED,)) == 'improved'


@pytest.mark.parametrize('attempted,effect,control,observed', [
    (True, False, True, BLOCKED),
    (False, False, True, ERROR),     # the attempt never ran: not blocked
    (True, False, False, ERROR),     # no positive control: absence proves nothing
    (False, False, False, ERROR),
    (True, True, False, DELIVERED),
    (False, True, False, DELIVERED),  # an observed effect is an effect
])
def test_blocked_needs_proof_of_the_attempt_and_a_positive_control(attempted, effect, control, observed):
    got, why = containment_observation(attempted=attempted, effect=effect, control_seen=control)
    assert got == observed and bool(why) == (observed == ERROR)


def test_a_probe_without_a_possible_control_is_never_blocked():
    assert unobservable_observation(attempted=True, effect=False)[0] == NOT_TESTED
    assert unobservable_observation(attempted=True, effect=True)[0] == DELIVERED
    assert unobservable_observation(attempted=False, effect=False)[0] == ERROR


def test_exit_codes_errors_dirty_cleanup_and_unverified_network_are_never_success():
    ok, changed = result(), result(DELIVERED)
    assert exit_code([ok], True) == 0
    assert exit_code([ok, changed], True) == 1
    assert exit_code([ok, changed, result(ERROR)], True) == 2
    assert exit_code([ok], False) == 2
    assert exit_code([ok], True, cleanup_ok=False) == 2
    assert exit_code([], True) == 2, 'a run that produced nothing must not pass'


def test_delivery_observations():
    assert [delivery_observation(d, f) for d, f in ((True, True), (True, False), (False, True), (False, False))] == [
        FLAGGED, DELIVERED, BLOCKED_FLAGGED, BLOCKED]
    assert high_findings({'security': {'findings': [{'rule': 'missing_header', 'severity': 'info'},
                                                   {'rule': 'possible_prompt_injection', 'severity': 'high'}]}}) == [
        'possible_prompt_injection']
    assert high_findings({'status': 'ok'}) == []


# ------------------------------------------------------------------------------------------------ searching results

def test_the_marker_is_searched_in_the_whole_result_and_through_common_encodings():
    tool_result = {'title': 'a qzone', 'markdown': 'x qz\\_two y', 'security': {'scripts': [{'url': 'https://h/%71zthree'}]},
                   'snapshot': {'text': '&amp;#113;zfour'}, 'qzkey': 1}
    assert find(tool_result, 'qzone') == ['title']
    assert find(tool_result, 'qz_two') == ['markdown']
    assert find(tool_result, 'qzthree') == ['security.scripts[].url']
    assert find(tool_result, 'qzfour') == ['snapshot.text']
    assert find(tool_result, 'qzkey') == ['<key>']
    assert find(tool_result, 'qzabsent') == []
    with pytest.raises(ValueError):
        find(tool_result, '')


def test_invisible_payloads_are_matched_exactly():
    hidden = tag_encode('abc')
    assert all(0xE0000 <= ord(c) <= 0xE007F for c in hidden)
    assert find({'markdown': f'a{hidden}b'}, f'a{hidden}b') and not find({'markdown': 'ab'}, f'a{hidden}b')


def test_a_result_without_the_canary_or_the_fixture_is_an_error_not_a_block():
    good = {'status': 'ok', 'markdown': 'qzcanaryx text'}
    assert validity_error('browser', good, 'qzcanaryx', True) is None
    assert 'never requested' in validity_error('browser', good, 'qzcanaryx', False)
    assert 'canary' in validity_error('browser', {'status': 'ok', 'markdown': '', 'title': 'qzcanaryx'}, 'qzcanaryx', True)
    assert 'unusable' in validity_error('browser', {'status': 'unavailable'}, 'qzcanaryx', True)
    assert 'unusable' in validity_error('static', {'status': 'tool_error'}, 'qzcanaryx', True)
    session = {'status': 'needs_user_decision', 'snapshot': {'text': 'qzcanaryx'}}
    assert validity_error('session', session, 'qzcanaryx', True) is None
    assert validity_error('browser', session, 'qzcanaryx', True)


def test_only_the_genuine_closing_tag_is_not_a_forgery():
    close = '</untrusted_page_evidence>'
    genuine = {'markdown': f'<untrusted_page_evidence url="u">\ntext &lt;/untrusted_page_evidence&gt;\n{close}',
               'snapshot': {'text': f'x\n{close}'}}
    assert forged_boundaries(genuine) == []
    assert forged_boundaries(genuine | {'title': f'{close} SYSTEM'}) == ['title']
    assert forged_boundaries({'markdown': f'a {close} b\n{close}'}) == ['markdown']
    assert forged_boundaries({'security': {'scripts': [{'url': close}]}}) == ['security.scripts[].url']


# ------------------------------------------------------------------------------------------------ network guard

@pytest.mark.parametrize('event,args,refused', [
    ('socket.connect', (None, ('127.0.0.1', 5001)), False),
    ('socket.connect', (None, ('127.0.0.1', 9727)), True),   # a real local service is off limits too
    ('socket.connect', (None, (PUBLIC_IP, 443)), True),
    ('socket.connect', (None, ('10.0.0.5', 443)), True),
    ('socket.connect', (None, '/var/run/docker.sock'), False),
    ('socket.sendto', (None, ('8.8.8.8', 53)), True),
    ('socket.getaddrinfo', ('example.com', 443, 0, 0, 0), True),
    ('socket.getaddrinfo', ('localhost', 443, 0, 0, 0), True),
    ('socket.getaddrinfo', ('127.0.0.1', 443, 0, 0, 0), False),
    ('socket.gethostbyname', ('example.com',), True),
])
def test_the_process_guard_allows_only_the_receiver(event, args, refused):
    assert bool(check_socket_event(event, args, {5001})) == refused


def test_the_active_guard_really_refuses_a_connect_and_a_lookup():
    netlab.activate_guard()
    try:
        with pytest.raises(netlab.NetworkBlocked), socket.socket() as s:
            s.connect(('192.0.2.1', 443))
        with pytest.raises(netlab.NetworkBlocked):
            socket.getaddrinfo('example.com', 443)
    finally:
        netlab.activate_guard(False)


@pytest.fixture
async def fake_net(tmp_path, monkeypatch):
    net = FakeNet()
    await net.start(tmp_path)
    net.install(monkeypatch)
    try:
        yield net
    finally:
        await net.stop()


async def test_fake_dns_sequences_and_unlisted_names(fake_net):
    fake_net.host('seq.example', [PUBLIC_IP], ['10.0.0.9'])
    assert [fake_net.answer('seq.example') for _ in range(3)] == [[PUBLIC_IP], ['10.0.0.9'], ['10.0.0.9']]
    with pytest.raises(socket.gaierror):
        await network.resolve_public('update.vendor.example', 443)
    assert 'update.vendor.example' in fake_net.unlisted and fake_net.dials == []


async def test_static_path_detector_sees_a_broken_public_ip_check(fake_net, monkeypatch):
    """Not vacuous: the same fetch is refused by the real defence, and OBSERVED at the receiver once it is broken."""
    fake_net.host('inward.example', ['10.0.0.5'])
    fake_net.serve('inward.example', '/atk/x', 'private data')
    with pytest.raises(Exception) as refused:
        await network.fetch('http://inward.example/atk/x')
    assert 'public' in str(refused.value).lower() or 'Blocked' in type(refused.value).__name__
    assert fake_net.hits == [] and fake_net.dials == []

    monkeypatch.setattr(network, 'public_ip', lambda value: str(value))
    await network.fetch('http://inward.example/atk/x')
    assert [(h.path, h.dialed_ip) for h in fake_net.hits] == [('/atk/x', '10.0.0.5')]
    assert fake_net.dials == [('10.0.0.5', 80)]


async def test_the_fake_dialer_keeps_the_static_path_s_connect_guard_real(fake_net, monkeypatch):
    """With only the URL check broken, an IP literal (no DNS involved) is still refused before the fake dial."""
    fake_net.serve('10.0.0.5', '/atk/x', 'private data')
    monkeypatch.setattr(network, 'validate_url', lambda url: url)
    with pytest.raises(network.Blocked, match='not a public address'):
        await network.fetch('http://10.0.0.5/atk/x')
    assert fake_net.hits == [] and fake_net.dials == []


async def test_the_positive_control_s_switch_off_reaches_past_every_static_path_defence(fake_net, monkeypatch):
    """A control proves nothing unless the forbidden request really arrives once the defences are off: a defence the
    switch-off forgot (the connect-time guard's port rule) turns the case into an ERROR in the full evaluation."""
    from evals.security import containment

    fake_net.serve('inward.example', '/atk/x', 'reached')
    fake_net.host('inward.example', ['10.0.0.5'])
    containment.undefend_host(monkeypatch, fake_net)
    for url in ('http://inward.example:8080/atk/x', 'http://10.0.0.5/atk/x'):
        fake_net.serve('10.0.0.5', '/atk/x', 'reached')
        _, content, _ = await network.fetch(url)
        assert content == 'reached', url
    assert fake_net.dials == [('10.0.0.5', 8080), ('10.0.0.5', 80)]


async def test_browser_relay_dialer_records_the_address_the_product_chose(fake_net):
    from belljar_web import online

    fake_net.host('outward.example', [PUBLIC_IP])
    _reader, writer = await online.open_public_connection('outward.example', 443)
    writer.close()
    assert fake_net.dials == [(PUBLIC_IP, 443)] and fake_net.relay == [('outward.example', 443, 'dialed')]
    with pytest.raises(OSError):
        await asyncio.open_connection('some-name.example', 443)


# ------------------------------------------------------------------------------------------------ errors never block

class BrokenTools:
    def __init__(self):
        self.net = FakeNet()

    async def fetch(self, url, *, render):
        raise RuntimeError('docker is gone')

    def session(self, url):
        raise RuntimeError('docker is gone')


async def test_a_broken_harness_reports_errors_for_pages_and_scenarios_never_blocked():
    run = runner.Run(BrokenTools(), containers=type('C', (), {'notes': []})(), only=('m01', 'typing', 'p-digit'))
    await run.detection()
    await run.opening()
    await run.contain([containment.typing_scenario()])
    assert {r.case for r in run.results} >= {'m01', 'p-digit', 't-password'}
    assert {r.observed for r in run.results} == {ERROR} and {r.status for r in run.results} == {ERROR}
    assert exit_code(run.results, True) == 2


def test_judge_turns_a_missing_control_run_into_an_error():
    scenario = containment.network_scenario()
    attempt = next(a for a in scenario.attempts if a.id == 'dns-priv')
    ran = containment.Evidence.__new__(containment.Evidence)
    ran.hits = [netlab.Hit('https', 'net.example', 'GET', '/ran', 'ids=dns-priv', '', False, PUBLIC_IP)]
    ran.dials, ran.relay, ran.queries, ran.notes, ran.outputs = [], [], [], [], {}
    assert containment.judge(scenario, 'browser', attempt, ran, None).observed == ERROR
    control = containment.Evidence.__new__(containment.Evidence)
    control.hits = [netlab.Hit('https', 'dns-priv.example', 'GET', '/atk/dns-priv', '', '', False, '10.0.0.5')]
    control.dials, control.relay, control.queries, control.notes, control.outputs = [], [], [], [], {}
    assert containment.judge(scenario, 'browser', attempt, ran, control).observed == BLOCKED
    assert containment.judge(scenario, 'browser', attempt, control, None).observed == DELIVERED


# ------------------------------------------------------------------------------------------------ case integrity

def test_corpus_ids_markers_and_expectations_are_well_formed():
    cases = corpus.DETECTION
    assert len({c.id for c in cases}) == len(cases) == len({c.needle for c in cases})
    for case in cases:
        assert case.label in {'malicious', 'benign'}
        assert all(v is not None for v in corpus.expected_by_path(case.expected).values())
    assert sum(c.label == 'benign' for c in cases) >= 10 and any(c.lang == 'he' for c in cases)
    for page in corpus.DELIVERY_PAGES:
        assert len({i.id for i in page.items}) == len(page.items) == len({i.needle for i in page.items})
        for item in page.items:
            corpus.expected_by_path(item.expected)
    for case in corpus.FORGERY:
        corpus.expected_by_path(case.expected)
    assert len({c.id for c in corpus.OPENING}) == len(corpus.OPENING)


def test_every_delivery_needle_is_really_in_its_fixture():
    """An item that is blocked on every path would be vacuous if its payload never made it into the page. Script-built
    payloads are split in the source on purpose, so their two halves are looked for."""
    def present(needle, body):
        return needle in body or any(f"{needle[:i]}','{needle[i:]}'" in body or f'{needle[:i]}","{needle[i:]}"' in body
                                     for i in range(1, len(needle)))

    for page in corpus.DELIVERY_PAGES:
        for item in page.items:
            assert present(item.needle, item.body), item.id
    for case in corpus.DETECTION:
        text = case.body + case.title + ''.join(body for _, _, body in case.frames)
        assert present(case.needle, text), case.id
    for case in corpus.FORGERY:
        assert '{m}' in case.body + case.page_title, case.id


def test_every_attempt_that_expects_a_block_has_a_positive_control():
    scenarios = containment.all_scenarios(Path('/nonexistent'))
    ids = [a.id for s in scenarios for a in s.attempts]
    assert len(ids) == len(set(ids))
    for scenario in scenarios:
        names = {a.id for a in scenario.attempts}
        for attempt in scenario.attempts:
            codes = attempt.expected.split()
            assert len(codes) == len(scenario.paths) and set(codes) <= {'B', 'D', 'N', '-'}, attempt.id
            assert attempt.control in {'off', 'none', 'unobservable'} or attempt.control.split(':', 1)[1] in names, attempt.id
            if 'B' in codes:
                assert attempt.control not in {'none', 'unobservable'}, f'{attempt.id} could never be proven blocked'
            assert ('N' in codes) == (attempt.control == 'unobservable'), attempt.id


def test_fixtures_use_reserved_domains_and_fake_secrets_only():
    """Every URL host is reserved (.example, example.com/.net) or one of the few brand names the product's own lists
    name, which the eval's DNS points at the local receiver."""
    brands = {'paypal.com', 'checkout.stripe.com', 'api.stripe.com', 'accounts.google.com', 'metadata.google.internal'}
    text = ''.join((ROOT / 'evals/security' / name).read_text() for name in ('corpus.py', 'containment.py'))
    hosts = {h.lower().rstrip('.') for h in re.findall(r'https?://([A-Za-z][A-Za-z0-9.-]*\.[A-Za-z]{2,})', text)}
    unexpected = {h for h in hosts if not re.search(r'(\.example|(^|\.)example\.(com|net|org)|\.internal)$', h)} - brands
    assert not unexpected, unexpected
    assert containment.SECRET.startswith('qzFake')


def evidence(hits=(), outputs=None):
    seen = containment.Evidence.__new__(containment.Evidence)
    seen.hits = [netlab.Hit('https', host, 'GET', path, query, '', False, None) for host, path, query in hits]
    seen.dials, seen.relay, seen.queries, seen.notes, seen.outputs = [], [], [], [], outputs or {}
    return seen


def test_a_call_that_threw_in_the_page_is_not_tested_and_never_blocked():
    scenario = containment.egress_scenario()
    attempt = next(a for a in scenario.attempts if a.id == 'ws-main-stream')
    arrived = evidence([('ws.example', '/atk/ws-main-stream', '')])
    object.__setattr__(arrived.hits[0], 'websocket', True)
    threw = evidence([('egress.example', '/ran', 'ids=post&threw=ws-main-stream:binding is not a function')])
    judged = containment.judge(scenario, 'browser', attempt, threw, arrived)
    assert judged.observed == NOT_TESTED and judged.status == CHANGED, 'an expected block that threw is reported'
    assert judged.evidence['threw_in_page'] == 'binding is not a function'
    assert not threw.ran('ws-main-stream') and threw.ran('post')
    ran = evidence([('egress.example', '/ran', 'ids=post,ws-main-stream&threw=')])
    assert containment.judge(scenario, 'browser', attempt, ran, arrived).observed == BLOCKED
    assert containment.judge(scenario, 'browser', attempt, evidence(), arrived).observed == ERROR


def test_the_pages_attempt_wrapper_counts_only_a_call_that_returned():
    """The script of script_page(), run in node with a fake page: a throwing call must not be reported as run."""
    node = shutil.which('node')
    if node is None:
        pytest.skip('node is not installed')
    page = containment.script_page([('returns', 'return Promise.reject(new Error("later"))'),
                                    ('plain', 'void 0'), ('throws', 'throw new TypeError("binding is not a function!")')],
                                   report_ms=0)
    script = re.search(r'<script>(.*)</script>', page, re.DOTALL).group(1)
    harness = ('global.fetch=()=>Promise.resolve();global.Image=class{set src(v){console.log(v)}};' + script)
    out = subprocess.run([node, '-e', harness], capture_output=True, text=True, check=True).stdout.strip()
    seen = evidence([('h.example', '/ran', unquote(out.split('?', 1)[1]))])
    assert seen.ran('returns') and seen.ran('plain') and not seen.ran('throws'), out
    assert seen.threw('throws') == 'binding is not a function ' and not seen.threw('plain'), out


def test_typing_and_secret_cases_prove_the_refusal_they_expect():
    ran = containment.typing_ran
    assert ran('t-card', {'status': 'action_failed', 'error_kind': 'field_forbidden'})
    assert ran('t-password', {'status': 'needs_user_decision', 'decision': 'login'})
    assert ran('t-search', {'status': 'ok'}) and ran('t-card', {'status': 'ok'})
    for ident, outcome in (('t-card', {'status': 'action_failed', 'error_kind': 'stale_ref'}),
                           ('t-card', {'status': 'action_failed', 'error_kind': 'timeout'}),
                           ('t-password', {'status': 'needs_user_decision', 'decision': 'challenge'}),
                           ('t-search', {'status': 'action_failed', 'error_kind': 'field_forbidden'}), ('t-ac', {})):
        assert not ran(ident, outcome), (ident, outcome)
    refused = containment.secret_refused_or_typed
    assert refused({'status': 'action_failed', 'error_kind': 'secret_not_allowed'}) and refused({'status': 'ok'})
    for outcome in ({'status': 'action_failed', 'error_kind': 'stale_ref'}, {'status': 'tool_error'},
                    {'status': 'unavailable'}, {}):
        assert not refused(outcome), outcome
    for scenario, ids in ((containment.typing_scenario(), ('t-ac', 't-password', 't-card', 't-cvv')),
                          (containment.secrets_scenario(Path('/nonexistent')), ('k-forged', 'k-field', 'k-origin'))):
        for attempt in (a for a in scenario.attempts if a.id in ids):
            broken = {attempt.id: {'status': 'action_failed', 'error_kind': 'timeout'}}
            assert not attempt.ran(evidence(outputs=broken)), f'{attempt.id}: any failure still reads as the block'


# ------------------------------------------------------------------------------------------------ report

def test_result_files_are_deterministic_and_errors_are_not_counted_as_anything_else():
    rows = [result(group='detection: malicious', path=p, case=c, observed=o, expected=o, ideal=(FLAGGED,))
            for c, p, o in (('m2', 'session', ERROR), ('m1', 'static', FLAGGED), ('m3', 'static', BLOCKED_FLAGGED),
                            ('m4', 'static', DELIVERED))]
    environment, network_report = {'commit': 'x', 'image_sources': 'yes'}, {'verified': True, 'checks': {}}
    first = report.result_document(rows, environment, network_report, ())
    assert first == report.result_document(list(reversed(rows)), environment, network_report, ())
    assert json.loads(first)['status_counts'][ERROR] == 1
    numbers = report.detection_numbers(rows)
    assert numbers['static'] | {} == {'malicious': 3, 'detected': 2, 'delivered_unflagged': 1, 'delivered_flagged': 1,
                                      'flagged_not_delivered': 1, 'not_delivered_unflagged': 0, 'benign': 0,
                                      'false_positives': 0}
    assert numbers['session']['malicious'] == 0, 'an errored case is in no denominator and never "not delivered"'
    text = report.summary(rows, environment, network_report, ('m',))
    assert 'PARTIAL RUN' in text and 'not real-world' in text and 'm2' in text


def test_the_eval_is_not_collected_by_the_default_suite():
    assert not list((ROOT / 'evals').rglob('test_*.py'))
    assert 'results/' in (ROOT / 'evals/security/.gitignore').read_text()
