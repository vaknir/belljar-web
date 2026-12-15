"""Regression tests for the second review round (ids in the test names; each fails without its fix)."""

import shutil

import pytest

from belljar_web import guards, snapshot
from belljar_web.secret_scrub import REDACTED, SecretScrubber, normalize, scrub_snapshot


def scrubber(*secrets):
    s = SecretScrubber()
    for item in secrets:
        s.add(item)
    return s


def test_b4_scrub_matches_the_text_as_the_model_will_see_it():
    secret = 'Hunter 2!secret'
    s = scrubber(secret)
    shy, zwsp = '\u00ad'.join(secret), '\u200b'.join(secret)
    fullwidth = ''.join(chr(ord(c) + 0xFEE0) if c != ' ' else '\u3000' for c in secret)
    for echo in (secret, secret.lower(), shy, zwsp, 'Hunter\x012!secret', 'Hunter 2!secret', fullwidth,
                 'Hunter+2%21secret', 'hunter%202%21SECRET', 'HUNTER\u2060 2!SECRET'):
        assert s.scrub(f'x {echo} y') == f'x {REDACTED} y', repr(echo)
    assert s.scrub('unrelated') == 'unrelated' and s.scrub(5) == 5 and scrubber().scrub('a') == 'a'
    assert normalize('a\u00adb\u200bc\x01d') == 'abc d'


def test_s3_one_pass_never_rewrites_its_own_marker():
    """With secrets 'e' and 'example' a second pass would turn the letters of '[redacted]' into markers."""
    out = scrubber('e', 'example').scrub('see example')
    assert out == f's{REDACTED}{REDACTED} {REDACTED}', out
    assert scrubber('1', '0123').scrub('p1 0123') == f'p{REDACTED} {REDACTED}'


def test_s3_scrub_snapshot_touches_page_text_only_and_keeps_urls_parseable():
    raw = {'title': 'Welcome e', 'url': 'https://www.example.com/p1/e?x=1', 'document_id': 1,
           'nodes': [{'id': 'e41', 'tag': 'a', 'role': 'link', 'name': 'see example', 'href': 'https://www.example.com/p1',
                      'form': None, 'name_matches_payment': False, 'name_matches_otp': False,
                      'sensitive_prefilter': False},
                     {'id': 't2', 'tag': 'p', 'text': 'example e 1'}],
           'frames': [{'index': 0, 'origin': 'https://www.example.com', 'same_site': True, 'document_id': 1}],
           'truncated': False, 'omitted': 0}
    snap = snapshot.validate_snapshot(raw)
    out = scrub_snapshot(snap, scrubber('e', '1', 'example'))
    link, para = out.nodes
    assert (link.id, link.tag, link.role) == ('e41', 'a', 'link') and para.id == 't2'
    assert link.name == f's{REDACTED}{REDACTED} {REDACTED}' and para.text == f'{REDACTED} {REDACTED} {REDACTED}'
    assert out.url.startswith('https://www.example.com/') and link.href.startswith('https://www.example.com/')
    assert out.frames == snap.frames, 'frame origins are protocol facts'
    assert scrub_snapshot(snap, scrubber()) is snap


def test_s3_host_results_stay_valid_hostnames():
    assert scrubber('example').scrub_host('evil.example.com') == 'evil.redacted.com'


def test_s3_unparseable_page_url_is_a_fact_error_not_a_crash():
    with pytest.raises(guards.FactError):
        guards._url_paths('https://[redacted].com/p')
    page = guards.prepare_page({'url': 'https://[redacted].com/p', 'nodes': [], 'site': 'x.com'})
    assert page.page_error is not None
    assert guards.detect_interrupt(page).reason == 'payment', 'fail closed'
    assert guards.evaluate_navigation('https://[redacted].com/p', 'example.com').allowed is False


def _copy_psl(tmp_path, *names):
    for name in names:
        shutil.copy(guards.ROOT / 'data' / name, tmp_path / name)


def test_psl_committed_directory_requires_both_pins(tmp_path, monkeypatch):
    """Section 12 says the hash file and the metadata must BOTH exist and agree in the committed directory."""
    root = tmp_path / 'root'
    (root / 'data').mkdir(parents=True)
    _copy_psl(root / 'data', guards.PSL_DATA_FILE, guards.PSL_HASH_FILE, guards.PSL_META_FILE)
    monkeypatch.setattr(guards, 'ROOT', root)
    assert guards.load_psl().registrable_domain('www.ba.co.uk') == 'ba.co.uk'
    for missing in (guards.PSL_META_FILE, guards.PSL_HASH_FILE):
        (root / 'data' / missing).rename(root / 'data' / (missing + '.off'))
        with pytest.raises(guards.PslUnavailable):
            guards.load_psl()
        (root / 'data' / (missing + '.off')).rename(root / 'data' / missing)


@pytest.mark.parametrize('secrets', [('e',), ('e', 'example'), ('redacted',), ('d',), ('[',)])
def test_s3_scrubbing_is_idempotent_so_double_scrubbing_cannot_nest_markers(secrets):
    """Live bug: the container and the host both scrub; with secret 'e' a second pass rewrote the letters of
    the first pass's marker and every ref fingerprint (which includes the scrubbed URL) stopped matching."""
    s = scrubber(*secrets)
    once = s.scrub('see example redacted [d]')
    assert s.scrub(once) == once and '[r[' not in once
    url = scrubber('e').scrub_url('https://www.example.com/fx/getlogin?u=e')
    assert scrubber('e').scrub_url(url) == url
