"""Compare the default and adaptive paths on real Chromium pages served entirely in the container."""

import os
import time

import pytest
from session_harness import (
    LIVE,
    make_service,
    page,
    ref_for,
    snapshot_text,
    use_fixtures,
)

from belljar_web import online

pytestmark = LIVE


@pytest.mark.parametrize('adaptive', [False, True])
async def test_polling_with_delayed_controls(tmp_path, monkeypatch, use_settings, adaptive):
    if image := os.environ.get('BELLJAR_TEST_IMAGE'):
        monkeypatch.setattr(online, 'pinned_image', lambda: image)
    use_settings(BELLJAR_ADAPTIVE_READY='1' if adaptive else '0')
    polling = '<script>setInterval(()=>fetch("/fx/__hits"),180)</script>'
    body = """<main aria-busy="true"><p>The trip search has received a list of possible departure times.</p>
        <button disabled>Loading</button></main>
        <script>setTimeout(()=>{
            document.querySelector('main').removeAttribute('aria-busy');
            document.querySelector('button').outerHTML='<a href="/fx/next">Show trips</a>';
        },850)</script>"""
    next_page = '<p>Departure and arrival times are shown in local time.</p><button>Filter</button>'
    use_fixtures(monkeypatch, {'/fx/start': page(body + polling), '/fx/next': page(next_page + polling)})
    svc = make_service(tmp_path)
    start = time.monotonic()
    result = await svc.open('https://example.com/fx/start')
    opened = time.monotonic()
    assert result['status'] == 'ok', result
    sid = result['session_id']
    try:
        ref = ref_for(result, 'link "Show trips"')
        moved = await svc.act(sid, [{'type': 'click', 'ref': ref}])
        print('ready trial', adaptive, round(opened - start, 3), round(time.monotonic() - opened, 3))
        assert moved['status'] == 'ok' and 'button "Filter"' in snapshot_text(moved)
        if adaptive:
            for answer in (result, moved):
                net = answer['network']
                assert net['ready_early'] and not net['wait_limit_reached'], str(net)
                assert 0 <= net['readable_ms'] <= net['controls_ms'] <= net['readiness_ms'] < 5000
                assert net['snapshot_ms'] >= 0 and net['commit_ms'] >= 0
            assert result['network']['controls_ms'] >= 500
        else:
            assert 'ready_early' not in result['network']
    finally:
        await svc.close(sid)


async def test_transparent_progress_after_hydration(tmp_path, monkeypatch, use_settings):
    """A faded-out spinner still has a layout box. A visible one must hold the snapshot."""
    if image := os.environ.get('BELLJAR_TEST_IMAGE'):
        monkeypatch.setattr(online, 'pinned_image', lambda: image)
    use_settings(BELLJAR_ADAPTIVE_READY='1')
    body = """<p>These initial results will change after the search has completed.</p>
        <button>Filters</button>
        <div id="loader"><div role="progressbar">Loading</div></div>
        <script>setTimeout(() => {
          document.getElementById('loader').style.opacity = '0';
          document.querySelector('button').textContent = 'Show trips';
        }, 1100)</script>"""
    use_fixtures(monkeypatch, {'/fx/start': page(body)})
    svc = make_service(tmp_path)
    result = await svc.open('https://example.com/fx/start')
    assert result['status'] == 'ok', result
    try:
        assert 'button "Show trips"' in snapshot_text(result)
        net = result['network']
        assert net['readiness_ms'] < 5000 and not net['wait_limit_reached'], net
    finally:
        await svc.close(result['session_id'])


async def test_recheck_reads_once_without_replaying_click(tmp_path, monkeypatch, use_settings):
    if image := os.environ.get('BELLJAR_TEST_IMAGE'):
        monkeypatch.setattr(online, 'pinned_image', lambda: image)
    use_settings(BELLJAR_SESSIONS='1', BELLJAR_ADAPTIVE_READY='1', BELLJAR_COMPACT='1')
    body = """<p>Select a filter to see the latest available departure times.</p>
        <button>Filter</button><button>More</button><button>Reset</button>
        <div style="opacity:0"><span>Loading results…</span></div>
        <div style="position:absolute;clip:rect(0,0,0,0)"><div role="progressbar">Loading results</div></div>
        <div id="result">All trips</div><script>
        const result = document.querySelector('#result');
        let clicks = 0;
        document.querySelectorAll('button').forEach(b => b.onclick = () => {
          clicks++;
          result.textContent = 'Loading results…';
          if (b.textContent === 'Filter')
            setTimeout(() => result.textContent = 'Five trips, clicks ' + clicks, 950);
          if (b.textContent === 'Reset') result.textContent = 'All trips, clicks ' + clicks;
        });
        </script>"""
    use_fixtures(monkeypatch, {'/fx/start': page(body)})
    svc = make_service(tmp_path)
    opened = await svc.open('https://example.com/fx/start')
    sid = opened['session_id']

    async def click(prev, label):
        ref = ref_for(prev, f'button "{label}"')
        return await svc.act(sid, [{'type': 'click', 'ref': ref}], snapshot='full')

    try:
        assert not opened['network'].get('content_rechecked')
        loaded = await click(opened, 'Filter')
        assert 'Five trips, clicks 1' in snapshot_text(loaded)
        assert loaded['network']['content_rechecked'] and 'content_warning' not in loaded
        stalled = await click(loaded, 'More')
        assert 'Loading results' in snapshot_text(stalled)
        assert stalled['network']['content_may_be_incomplete'] and stalled['content_warning']
        reset = await click(stalled, 'Reset')
        assert 'All trips, clicks 3' in snapshot_text(reset)
        assert 'content_warning' not in reset and not reset['network'].get('content_rechecked')
    finally:
        await svc.close(sid)
