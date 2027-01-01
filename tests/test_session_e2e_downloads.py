"""End-to-end (real container, real Chromium; BELLJAR_TEST_ONLINE=1): a clicked file link is cancelled by the container, counted once
whichever way the download starts, and said in words with the action that started it. Nothing is ever saved."""

from session_harness import LIVE, make_service, page, ref_for, use_fixtures

from belljar_web import session_tools

pytestmark = LIVE

FILE = {'body': 'a,b\n1,2\n', 'contentType': 'text/csv',
        'headers': {'content-type': 'text/csv', 'content-disposition': 'attachment; filename="report.csv"'}}
# `window.URL`: in an inline handler a bare `URL` is the address of the document.
BLOB = ("const a=document.createElement('a');a.href=window.URL.createObjectURL(new window.Blob(['a,b']));a.download='x.csv';a.click()")
ROUTES = {
    '/fx/files': page(
        '<h1>Reports</h1><p id="state">state: ready</p>'
        "<button type='button' onclick=\"document.getElementById('state').textContent='state: shown'\">Show</button>"
        "<a href='/fx/report.csv'>Same tab</a><a href='/fx/report.csv' target='_blank'>New window</a>"
        "<a href='/fx/plain' download>Download attribute</a>"
        "<button type='button' onclick=\"window.open('/fx/report.csv')\">Opened by script</button>"
        f'<button type="button" onclick="{BLOB}">Export CSV</button>', 'Reports'),
    '/fx/report.csv': FILE,
    '/fx/plain': page('<p>plain</p>'),
    '/fx/auto': page("<h1>Your download starts now</h1><iframe src='/fx/report.csv'></iframe>", 'Auto'),
}


async def test_every_way_to_start_a_download_is_counted_once_and_said(tmp_path, monkeypatch):
    use_fixtures(monkeypatch, ROUTES)
    service = make_service(tmp_path)
    opened = await service.open('https://example.com/fx/files')
    assert opened['status'] == 'ok' and 'cancelled_downloads' not in opened, opened
    sid = opened['session_id']
    try:
        shown = await service.act(sid, [{'type': 'click', 'ref': ref_for(opened, 'button "Show"')}], snapshot='full')
        assert shown['status'] == 'ok' and 'cancelled_downloads' not in shown, shown
        for label in ('link "Same tab"', 'link "New window"', 'link "Download attribute"', 'button "Opened by script"', 'button "Export CSV"'):
            result = await service.act(sid, [{'type': 'click', 'ref': ref_for(shown, label)},
                                             {'type': 'wait_for_text', 'text': 'state: shown', 'timeout_ms': 3000}], snapshot='full')
            assert result['status'] == 'ok' and result['url'] == 'https://example.com/fx/files', (label, result)
            if 'cancelled_downloads' not in result:    # the browser may report it just after the click's own result
                result = await service.act(sid, [{'type': 'scroll', 'direction': 'down'}], snapshot='full')
            assert result['cancelled_downloads'] == 1, (label, result)
            assert result['cancelled_downloads_hint'] == session_tools.DOWNLOADS_CANCELLED_HINT
            shown = result
        quiet = await service.act(sid, [{'type': 'scroll', 'direction': 'down'}])
        assert 'cancelled_downloads' not in quiet and quiet['network']['downloads_cancelled'] == 5
    finally:
        await service.close(sid)


async def test_a_download_a_page_starts_by_itself_and_an_address_that_is_a_file(tmp_path, monkeypatch):
    use_fixtures(monkeypatch, ROUTES)
    service = make_service(tmp_path)
    opened = await service.open('https://example.com/fx/auto')
    try:
        assert opened['status'] == 'ok', opened
        if 'cancelled_downloads' not in opened:
            opened = await service.act(opened['session_id'], [{'type': 'scroll', 'direction': 'down'}])
        assert opened['cancelled_downloads'] == 1 and opened['cancelled_downloads_hint'] == session_tools.DOWNLOADS_CANCELLED_HINT
    finally:
        await service.close(opened['session_id'])
    direct = await service.open('https://example.com/fx/report.csv')
    assert (direct['status'], direct['reason']) == ('unavailable', 'open_failed'), direct
    assert direct['hint'] == session_tools.DOWNLOADS_CANCELLED_HINT
