"""Regression tests for the tech-lead and security review findings (ids in the test names).

Each test fails without its fix. Container-side findings live in tests/session*.test.cjs and
tests/test_session_e2e.py; host-flow findings in tests/test_session_tools.py.
"""

import json
import subprocess
from pathlib import Path

from belljar_web import online, session_limits, session_tools, snapshot

ROOT = Path(__file__).resolve().parents[1]


def big_snapshot(*, changed=None, count=1500, doc=1):
    nodes = []
    for i in range(1, count + 1):
        text = f'row {i} ' + 'x' * 90
        if changed == i:
            text = f'row {i} CHANGED ' + 'x' * 80
        nodes.append({'id': f't{i}', 'tag': 'p', 'text': text})
    return snapshot.validate_snapshot({'title': 't', 'url': 'https://shop.example/list', 'document_id': doc,
                                       'nodes': nodes, 'truncated': False, 'omitted': 0,
                                       'frames': [{'index': 0, 'origin': 'https://shop.example', 'same_site': True,
                                                   'document_id': doc}]})


def test_delta_works_on_a_big_truncated_page():
    """Should-fix: the previously-unrendered nodes of a truncated page are not 'change'."""
    tracker = snapshot.SnapshotTracker()
    first = tracker.render(big_snapshot(), 'full')
    assert first.truncated and first.omitted > 1000, 'the page really is cut off by the 40k cap'
    second = tracker.render(big_snapshot(changed=3), 'delta')
    assert second.mode == 'delta' and second.delta_fallback is None, second.delta_fallback
    assert '~ [t3]' in second.text and 'CHANGED' in second.text
    assert 'cut off earlier are still not shown' in second.text
    assert len(second.text) <= snapshot.DELTA_LIMIT
    # a genuinely large change still falls back
    tracker = snapshot.SnapshotTracker()
    tracker.render(big_snapshot(count=100), 'full')
    changed = snapshot.validate_snapshot({'title': 't', 'url': 'https://shop.example/list', 'document_id': 1,
        'nodes': [{'id': f't{i}', 'tag': 'p', 'text': f'different {i}'} for i in range(1, 101)], 'truncated': False,
        'omitted': 0, 'frames': [{'index': 0, 'origin': 'https://shop.example', 'same_site': True, 'document_id': 1}]})
    assert tracker.render(changed, 'delta').delta_fallback == 'large_change'


def test_withheld_nodes_stay_out_of_the_baseline_and_appear_later():
    tracker = snapshot.SnapshotTracker()
    tracker.render(big_snapshot(), 'full')
    before = set(tracker.baseline_ids)
    tracker.render(big_snapshot(changed=3), 'delta')
    after = set(tracker.baseline_ids)
    assert len(after) < 500, 'unseen nodes were not silently marked as seen'
    assert before <= after | {'t3'} or len(before - after) == 0


def test_container_ceilings_and_caps_are_pinned_to_session_limits():
    """Should-fix: the container mirrors of the hard ceilings may not drift from session_limits.py."""
    script = ("const s=require(process.argv[1]+'/sandbox/session.cjs');"
              "console.log(JSON.stringify({c:s.CEILINGS,a:s.ACTION_CAP_MS,w:s.WALL_GRACE_MS,f:s.FRAME_CAP,"
              "h:s.HANDOFF_WALL_CEILING_MS}))")
    out = subprocess.run(['node', '-e', script, str(ROOT)], capture_output=True, text=True, check=True)
    js = json.loads(out.stdout)
    ceilings = session_limits.CEILINGS
    assert js['c'] == {'requests': ceilings.requests, 'connections': ceilings.connections,
                       'concurrent_tunnels': ceilings.concurrent_tunnels, 'wall_ms': ceilings.wall_s * 1000}
    assert js['a'] == session_limits.ACTION_CAP_S * 1000
    assert js['w'] == session_limits.CONTAINER_WALL_GRACE_S * 1000
    assert js['f'] == session_limits.CONTAINER_FRAME_MAX_BYTES
    assert js['h'] == session_limits.HANDOFF_TOTAL_WALL_CEILING_S * 1000


def test_tool_descriptions_are_built_from_the_limits_in_force():
    """Should-fix: no number in a description may be hard-coded apart from the limits it describes."""
    limits = session_limits.ShelfLife(wall_s=300, idle_s=77)
    text = session_tools.open_description(limits)
    assert '300 s total, 77 s idle' in text and '600' not in text and '120' not in text
    assert '10 minutes' not in session_tools.open_description() + session_tools.act_description()
    schema = session_tools.actions_json_schema()
    secret = next(v for v in schema['items']['oneOf'] if v['properties']['type']['const'] == 'type_secret')
    assert secret['properties']['secret_file']['minLength'] == 1


def test_m3_every_container_runs_without_a_docker_log_driver():
    command = online.docker_command('n', 'img', labels=['a=1'])
    assert '--log-driver=none' in command and command[-1] == 'img'
    assert command.index('--log-driver=none') < command.index('--label')


BASELINE_FIXTURE = ROOT / 'tests/fixtures/session/baseline_snapshot.cjs'
# sha256 of the pre-session-mode sandbox/snapshot.cjs. If this changes, the AC 3 golden no longer proves anything.
BASELINE_SHA256 = 'fd0e328ffefe3b57bc403bf6782e1782d2f7ba825ffc9d8213aa4c002023263f'


def load_regenerate_script():
    import importlib.util

    spec = importlib.util.spec_from_file_location('regenerate_snapshot_golden',
                                                  ROOT / 'scripts' / 'regenerate-snapshot-golden.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_ac3_baseline_and_golden_are_committed_and_need_no_git_history():
    """The AC 3 inputs live in tests/fixtures, so a shallow or squashed clone can run the golden check."""
    import hashlib

    script = load_regenerate_script()
    assert script.BASELINE_SOURCE == BASELINE_FIXTURE and BASELINE_FIXTURE.is_file()
    assert hashlib.sha256(BASELINE_FIXTURE.read_bytes()).hexdigest() == BASELINE_SHA256
    assert script.baseline_source(None) == BASELINE_FIXTURE.read_text()   # the default path never calls git
    golden = (ROOT / 'tests/fixtures/session/visibility.expected.html').read_text()
    assert golden.startswith('<!DOCTYPE html>') and 'NESTED-HALF-OPACITY-VISIBLE' in golden


def test_ac3_regenerate_script_arguments():
    import pytest

    script = load_regenerate_script()
    assert script.parse(['--check']) == ('--check', None)
    assert script.parse(['--write', '--from-git', 'abc123']) == ('--write', 'abc123')
    assert script.parse(['--from-git', 'abc123', '--check']) == ('--check', 'abc123')
    for bad in ([], ['--from-git'], ['--from-git', '--check'], ['--check', '--write'], ['--nope']):
        with pytest.raises(SystemExit):
            script.parse(bad)


def test_ac3_committed_baseline_matches_git_when_the_old_history_is_present():
    """Optional proof: with the pre-session-mode revision available, the committed copy is byte-identical to it.
    Skipped on a clone without that history (the point of committing the copy)."""
    import shutil

    import pytest

    revision = '8fd5e05'
    if not shutil.which('git'):
        pytest.skip('git is not installed')
    probe = subprocess.run(['git', 'cat-file', '-e', f'{revision}:sandbox/snapshot.cjs'], cwd=ROOT,
                           capture_output=True, check=False)
    if probe.returncode != 0:
        pytest.skip(f'revision {revision} is not in this clone')
    assert load_regenerate_script().baseline_source(revision) == BASELINE_FIXTURE.read_text()


def test_ac3_golden_matches_the_baseline_implementation_when_docker_is_available(docker_required):
    """The AC 3 golden is regenerated from the committed baseline snapshot.cjs, never by hand and never from the
    current implementation."""
    import shutil

    import pytest

    if not shutil.which('docker'):
        pytest.skip('Explicit Docker integration check (BELLJAR_TEST_DOCKER=1)')
    result = subprocess.run(['uv', 'run', 'python', 'scripts/regenerate-snapshot-golden.py', '--check'], cwd=ROOT,
                            capture_output=True, text=True, check=False, timeout=240)
    assert result.returncode == 0, result.stdout + result.stderr
