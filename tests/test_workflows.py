"""The shape of the GitHub workflows that matters for safety. Nothing here runs GitHub: how GitHub evaluates a
condition is an assumption these tests cannot check."""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

yaml = pytest.importorskip('yaml')

FOLDER = Path(__file__).resolve().parents[1] / '.github/workflows'
FILES = {path.name: yaml.safe_load(path.read_text()) for path in sorted(FOLDER.glob('*.yml'))}
# Skips only on a positive statement that the repository is private; a missing value runs the check.
NOT_PRIVATE = "github.event.repository.private != true && github.repository_visibility != 'private'"
SECURITY = FILES['security.yml']['jobs']
# Jobs whose tool can only work with code scanning, dependency review or publishing.
NEEDS_PUBLIC = {'codeql', 'dependency-review'}


def steps():
    return [(name, job_name, step) for name, flow in FILES.items() for job_name, job in flow['jobs'].items()
            for step in job.get('steps', [])]


def test_every_action_is_pinned_and_no_checkout_keeps_the_token():
    assert set(FILES) == {'ci.yml', 'live-smoke.yml', 'scorecard.yml', 'security.yml', 'release.yml'}
    for name, flow in FILES.items():
        assert flow['permissions'] == {}, name
        text = (FOLDER / name).read_text()
        assert not re.search(r'^\s*pull_request_target\s*:', text, re.MULTILINE), name
        if name != 'release.yml':
            assert not re.search(r'\$\{\{[^}]*\bsecrets\b', text), name
    for name, job, step in steps():
        uses = step.get('uses')
        if uses:
            assert re.fullmatch(r'[\w./-]+@[0-9a-f]{40}', uses), (name, job, uses)
        if uses and uses.startswith('actions/checkout@'):
            assert step['with']['persist-credentials'] is False, (name, job)


def test_ci_assigns_every_docker_partition_and_requires_the_matrix():
    jobs = FILES['ci.yml']['jobs']
    docker = jobs['docker']
    shards = docker['strategy']['matrix']['shard']
    assert sorted(shards) == list(range(1, len(shards) + 1))
    assert len(shards) > 1
    assert 'docker' in jobs['ci-ok']['needs']
    step = next(step for step in docker['steps'] if '--docker-shard' in step.get('run', ''))
    assert step['env']['SHARD'] == '${{ matrix.shard }}/${{ strategy.job-total }}'
    assert step['env']['BELLJAR_TEST_DOCKER'] == '1'


def test_release_secrets_are_only_exposed_to_explicit_protected_signing():
    flow = FILES['release.yml']
    triggers = flow.get('on', flow.get(True))
    assert set(triggers) == {'workflow_dispatch'}
    for option in ('publish', 'pypi', 'npm', 'macos'):
        assert triggers['workflow_dispatch']['inputs'][option]['default'] is False
    job = flow['jobs']['macos']
    assert job['environment'] == "${{ inputs.publish && inputs.macos && 'apple-signing' || 'preview' }}"
    signing = next(step for step in job['steps'] if step.get('name') == 'Sign and notarize')
    assert signing['if'] == 'inputs.publish && inputs.macos'
    assert signing['run'] == 'bash scripts/sign-macos.sh'
    names = {'INSTALLER_P12', 'P12_PASSWORD', 'SIGN_IDENTITY', 'APPLE_KEY', 'APPLE_KEY_ID', 'APPLE_ISSUER'}
    assert signing['env'] == {name: '${{ secrets.' + name + ' }}' for name in names}
    # Removing this one reviewed step must leave no secret references anywhere.
    import copy
    remaining = copy.deepcopy(flow)
    remaining['jobs']['macos']['steps'].remove(signing)
    assert not re.search(r'\$\{\{[^}]*\bsecrets\b', json.dumps(remaining))


def test_registry_uploads_are_independent_and_use_the_tested_artifact():
    jobs = FILES['release.yml']['jobs']
    for name, command, other in [('pypi', 'uv publish', 'npm publish'), ('npm', 'npm publish', 'uv publish')]:
        job = jobs[name]
        assert job['if'] == f'inputs.publish && inputs.{name}'
        assert job['needs'] == 'draft'
        assert job['environment'] == 'registries'
        assert job['permissions']['id-token'] == 'write'
        upload = job['steps'][-1]['run']
        assert 'gh run download "$GITHUB_RUN_ID" -n packages' in upload
        assert command in upload and other not in upload


def uploads(job):
    return [i for i, step in enumerate(job['steps']) if 'codeql-action/upload-sarif@' in step.get('uses', '')]


@pytest.mark.parametrize('name', sorted(SECURITY))
def test_no_gate_runs_after_an_upload_and_every_upload_is_skipped_only_on_a_private_repository(name):
    job = SECURITY[name]
    for index in uploads(job):
        assert set(range(index, len(job['steps']))) <= set(uploads(job)), \
            'only uploads follow an upload: no scan or gate can depend on it'
        condition = job['steps'][index]['if']
        assert NOT_PRIVATE in condition and '!cancelled()' in condition and 'hashFiles(' in condition, condition
        assert 'github.event.pull_request.head.repo.full_name == github.repository' in condition, 'forks'


def test_only_the_features_that_need_a_public_repository_are_skipped_on_a_private_one():
    for name, job in SECURITY.items():
        condition = job.get('if', '')
        if name in NEEDS_PUBLIC:
            assert condition.endswith(NOT_PRIVATE), name
        else:
            assert 'private' not in condition and 'visibility' not in condition, name
        for step in job['steps']:
            if 'upload-sarif@' not in step.get('uses', ''):
                assert 'private' not in str(step.get('if', '')), (name, step)
    assert {'pip-audit', 'npm-audit', 'osv-scanner', 'gitleaks', 'trivy-image', 'trivy-config', 'hadolint',
            'audit-ac44'} == set(SECURITY) - NEEDS_PUBLIC
    assert SECURITY['dependency-review']['if'] == f"github.event_name == 'pull_request' && {NOT_PRIVATE}"
    assert FILES['scorecard.yml']['jobs']['scorecard']['if'] == NOT_PRIVATE


def test_the_visibility_condition_is_written_one_way_everywhere():
    for path in FOLDER.glob('*.yml'):
        for line in path.read_text().split('\n'):
            if ('repository.private' in line or 'repository_visibility' in line) and not line.startswith('#'):
                assert NOT_PRIVATE in line, (path.name, line)


def test_both_images_are_gated_then_reported_and_the_second_gate_does_not_depend_on_the_first():
    scans = [s for s in SECURITY['trivy-image']['steps'] if 'trivy-action@' in s.get('uses', '')]
    assert [(s['with']['image-ref'], s['with']['exit-code']) for s in scans] == [
        ('belljar-sandbox:online', '1'), ('belljar-sandbox:render', '1'),
        ('belljar-sandbox:online', '0'), ('belljar-sandbox:render', '0')]
    first, second, *reports = scans
    assert second['if'] == '${{ !cancelled() }}' and second['with']['skip-setup-trivy'] is True
    same = {'scanners', 'severity', 'ignore-unfixed', 'format', 'exit-code'}
    assert {k: first['with'][k] for k in same} == {k: second['with'][k] for k in same}
    assert not {'output', 'limit-severities-for-sarif'} & set(second['with'])
    sent = [s['with'] for s in SECURITY['trivy-image']['steps'] if 'upload-sarif@' in s.get('uses', '')]
    for image, report, upload in zip(('online', 'render'), reports, sent, strict=True):
        assert report['with']['output'] == upload['sarif_file'] == f'trivy-image-{image}.sarif'
        assert upload['category'] == f'trivy-image-{image}'
        assert report['with']['ignore-unfixed'] is False


@pytest.mark.parametrize('name', ['trivy-image', 'trivy-config'])
def test_the_trivy_gate_runs_first_installs_trivy_itself_and_cannot_be_softened_by_the_report(name):
    scans = [s for s in SECURITY[name]['steps'] if 'trivy-action@' in s.get('uses', '')]
    gate, report = scans[0], scans[len(scans) // 2]
    assert gate['with']['exit-code'] == '1' and gate['with']['format'] == 'table' and 'if' not in gate
    assert gate['with']['version'] == 'v0.76.2' and 'skip-setup-trivy' not in gate['with']
    assert not {'output', 'limit-severities-for-sarif'} & set(gate['with'])
    assert report['if'] == '${{ !cancelled() }}' and report['with']['exit-code'] == '0'
    assert report['with']['format'] == 'sarif' and report['with']['skip-setup-trivy'] is True
    if name == 'trivy-image':
        assert gate['with']['ignore-unfixed'] is True and report['with']['ignore-unfixed'] is False
    assert SECURITY[name]['steps'].index(gate) < SECURITY[name]['steps'].index(report) < uploads(SECURITY[name])[0]


def test_no_gate_is_allowed_to_fail_quietly():
    for name, job, step in steps():
        assert 'continue-on-error' not in step, (name, job)
    for flow in FILES.values():
        assert all('continue-on-error' not in job for job in flow['jobs'].values())


def test_the_scheduled_live_smoke_run_is_opt_in():
    flow = FILES['live-smoke.yml']
    triggers = flow.get('on', flow.get(True))   # YAML 1.1 reads the key `on` as the boolean true
    assert set(triggers) == {'schedule', 'workflow_dispatch'}
    assert flow['jobs']['live']['if'] == \
        "github.event_name == 'workflow_dispatch' || vars.LIVE_SMOKE_SCHEDULE == 'true'"
    assert set(flow['jobs']) == {'live'}


def findings_script():
    """The Python the gitleaks job runs to print its findings, as the workflow holds it."""
    step = next(s for s in SECURITY['gitleaks']['steps'] if s.get('name', '').startswith('Print the findings'))
    return re.search(r"<<'PY'\n(.*)\nPY\n?\Z", step['run'], re.DOTALL)[1]


def printed(tmp_path, results):
    (tmp_path / 'gitleaks.sarif').write_text(json.dumps({'runs': [{'results': results}]}))
    done = subprocess.run([sys.executable, '-I', '-c', findings_script()], cwd=tmp_path, capture_output=True,
                          text=True, encoding='utf-8', timeout=30, check=True)
    return done.stdout


def finding(rule, uri, line=3):
    return {'ruleId': rule, 'locations': [{'physicalLocation': {'artifactLocation': {'uri': uri},
                                                               'region': {'startLine': line}}}]}


def test_the_printed_findings_say_rule_file_and_line(tmp_path):
    assert printed(tmp_path, [finding('generic-api-key', 'src/a b/\u05e7\u05d5\u05d3.py', 12)]) == \
        'generic-api-key src/a b/\u05e7\u05d5\u05d3.py:12\n1 finding(s)\n'


# A file name and a rule id come from the repository content a pull request brings, its own gitleaks config included.
INJECTIONS = [
    'x\n::add-mask::oops', 'x\r::error::fake', '::set-output name=a::b', ':::warning:::', '  ::stop-commands::tok',
    'x\u2028::notice::y', 'x\x85::group::y', '##[add-mask]z', 'x\n##[error]y', '##[#[nested]', '\x1b[2K::debug::',
    'x\x00::endgroup::', '\udcff::error::', ': \t:error::',
]


@pytest.mark.parametrize('hostile', INJECTIONS, ids=ascii)
@pytest.mark.parametrize('where', ['rule', 'uri', 'line'])
def test_a_finding_cannot_write_a_workflow_command(tmp_path, hostile, where):
    entry = finding(hostile if where == 'rule' else 'r', hostile if where == 'uri' else 'f.py',
                    hostile if where == 'line' else 1)
    out = printed(tmp_path, [entry])
    lines = out.split('\n')
    assert len(lines) == 3 and lines[1:] == ['1 finding(s)', ''], ascii(out)
    assert '::' not in out and '##[' not in out
    assert all(c.isprintable() for c in lines[0]), ascii(lines[0])


def test_a_very_long_finding_is_capped(tmp_path):
    assert len(printed(tmp_path, [finding('r' * 100_000, 'u' * 100_000)])) < 1_000


def test_docker_selection(tmp_path):
    step = next(s for s in FILES['ci.yml']['jobs']['changes']['steps'] if s.get('id') == 'filter')
    assert 'github.event.before' in step['env']['BASE_SHA']

    def git(*args):
        return subprocess.check_output(['git', *args], cwd=tmp_path, text=True).strip()

    git('init', '-q')
    git('-c', 'user.name=test', '-c', 'user.email=test@example.org', 'commit', '--allow-empty', '-qm', 'base')
    for name in ('README.md', 'docs/manual.txt', 'src/example.py', 'compose.yml', 'packaging/browser.json'):
        builds = name not in {'README.md', 'docs/manual.txt'}
        base_sha = git('rev-parse', 'HEAD')
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True)
        path.write_text('example')
        git('add', name)
        git('-c', 'user.name=test', '-c', 'user.email=test@example.org', 'commit', '-qm', name)
        for event, base, expected in (
            ('push', base_sha, builds),
            ('pull_request', base_sha, builds),
            ('push', '0' * 40, True),
            ('workflow_dispatch', base_sha, True),
        ):
            output = tmp_path / 'result'
            output.write_text('')
            subprocess.run(
                ['bash', '-eo', 'pipefail', '-c', step['run']], cwd=tmp_path, check=True,
                env={'EVENT': event, 'BASE_SHA': base, 'GITHUB_OUTPUT': str(output)},
            )
            assert output.read_text().strip() == f'docker={str(expected).lower()}'


@pytest.mark.parametrize(('selection', 'expected'), [('true', 1), ('false', 0), ('', 1)])
def test_gate_requires_explicit_docker_skip(selection, expected):
    gate = FILES['ci.yml']['jobs']['ci-ok']['steps'][-1]['run']
    needs = {
        'changes': {'result': 'success', 'outputs': {'docker': selection}},
        'docker': {'result': 'skipped'},
    }
    result = subprocess.run(['bash', '-ec', gate], check=False, env={'RESULTS': json.dumps(needs)})
    assert result.returncode == expected


def test_routine_update_limits():
    updates = yaml.safe_load((FOLDER.parent / 'dependabot.yml').read_text())['updates']
    assert {item['package-ecosystem'] for item in updates} == {'uv', 'npm', 'docker', 'github-actions'}
    for item in updates:
        assert item['schedule']['interval'] == 'monthly'
        assert item['open-pull-requests-limit'] == 1
        assert any(
            group.get('applies-to', 'version-updates') == 'version-updates' and group.get('patterns') == ['*']
            for group in item['groups'].values()
        )


def test_npm_publish_uses_an_explicit_local_archive():
    # npm can parse assets/name.tgz as a GitHub owner/repository shorthand.
    jobs = FILES['release.yml']['jobs']
    upload = jobs['npm']['steps'][-1]['run']
    assert 'npm publish --access public --provenance --ignore-scripts ./assets/*.tgz' in upload


def test_provenance_and_offline_install_are_required_before_publication():
    jobs = FILES['release.yml']['jobs']
    draft = jobs['draft']
    assert draft['environment'] == 'release' and draft['if'] == 'inputs.publish'
    assert draft['permissions']['attestations'] == draft['permissions']['id-token'] == 'write'
    steps = draft['steps']
    sign = next(i for i, s in enumerate(steps) if s.get('uses', '').startswith('actions/attest@'))
    assert steps[sign]['with']['subject-path'] == 'assets/*'
    assert 'sha256sum' in steps[sign - 1]['run']
    assert 'gh release create' in steps[sign + 1]['run']
    assert 'bundle-path' in steps[sign + 1]['env']['BUNDLE']
    assert 'npm ci --offline --ignore-scripts' in json.dumps(jobs['packages'])


def test_text_properties_run_under_the_existing_ci_gate():
    job = FILES['ci.yml']['jobs']['python']
    check = next(s for s in job['steps'] if 'fuzz/text.py' in s.get('run', ''))
    assert '--require-hashes' in check['run'] and '-runs=' in check['run']
    assert 'python' in FILES['ci.yml']['jobs']['ci-ok']['needs']


def test_release_verifies_each_asset_and_includes_inventories():
    jobs = FILES['release.yml']['jobs']
    assert 'immutable-releases' not in str(jobs['verify'])
    assert 'inputs.immutable_releases_verified' in str(jobs['verify'])
    assert 'test "$IMMUTABLE_RELEASES_VERIFIED" = true' in str(jobs['verify'])
    assert 'cyclonedx' in str(jobs['browser']) and 'cyclonedx1.5' in str(jobs['packages'])
    steps = jobs['draft']['steps']
    assert 'browser-sbom-' in steps[0]['run']
    verify = steps[-1]['run']
    assert verify.index('gh attestation verify') < verify.index('gh release create')
    for requirement in ('assets/*', '--source-ref', '--signer-workflow', '--deny-self-hosted-runners', '--bundle'):
        assert requirement in verify
