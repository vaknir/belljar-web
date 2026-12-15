"""End-to-end (real container, real Chromium; BELLJAR_TEST_ONLINE=1): an anonymous page's tracking pixel no longer stops a click, a
commit-shaped background post still does, and a date picker's "Checkout Only" day is not a payment control.

The pages hold a payment-capable control ("Book now for €1,000"), so every click on them runs under the POST-only guard, as on the hotel
chain's booking calendar where this was found. The pixel is Facebook's shape: a hidden form submitted into a hidden iframe."""

from contextlib import asynccontextmanager

from session_harness import (
    LIVE,
    make_service,
    page,
    ref_for,
    snapshot_text,
    use_fixtures,
)

from belljar_web import session_tools

pytestmark = LIVE

CALENDAR = ("<h1>Select your dates</h1><button type='button'>Book now for €1,000 average per night</button>"
            "<div role='grid' aria-label='July 2027'>"
            "<button type='button' aria-label='Date Sunday, July 11, 2027'>11</button>"
            "<button type='button' aria-label='Date Monday, July 12, 2027, Checkout Only'>12</button>"
            "<button type='button' aria-label='Date Tuesday, July 13, 2027, Date unavailable'>13</button></div>"
            "<p id='month'>month: July</p>")


def pixel(action):
    return (f"<iframe name='px' style='display:none'></iframe><form id='pf' method='post' action='{action}' target='px'>"
            "<input type='hidden' name='ev' value='PageView'></form>"
            "<button type='button' onclick=\"document.getElementById('pf').submit();"
            "document.getElementById('month').textContent='month: August'\">Next month</button>")


def month_grid():
    import calendar
    import datetime

    rows = []
    for days in calendar.Calendar(6).monthdayscalendar(2027, 7):
        cells = []
        for d in days:
            if not d:
                cells.append("<span role='gridcell'></span>")
                continue
            wd = datetime.date(2027, 7, d).strftime('%A')
            extra = {12: ', Checkout Only', 13: ', Date unavailable', 14: ', Date unavailable'}.get(d, '')
            cells.append(f"<button type='button' class='day' aria-label='Date {wd}, July {d}, 2027{extra}' "
                         f"onclick=\"document.getElementById('picked').textContent='picked: {d}'\">{d}</button>")
        rows.append(f"<div role='row' class='week'>{''.join(cells)}</div>")
    return (f"<h1>Select your dates</h1><h2>July 2027</h2><div role='grid' aria-label='July 2027'>{''.join(rows)}</div>"
            "<p id='picked'>picked: none</p>")


ROUTES = {
    '/fx/cal-grid': page(month_grid(), 'Reservations'),
    '/fx/cal-pixel': page(CALENDAR + pixel('https://www.facebook.com/tr/'), 'Reservations'),
    '/fx/cal-cart': page(CALENDAR + pixel('https://merchant-api.example/cart/add'), 'Reservations'),
}


@asynccontextmanager
async def opened(tmp_path, monkeypatch, path):
    use_fixtures(monkeypatch, ROUTES, hosts=('example.com',))
    svc = make_service(tmp_path)
    result = await svc.open(f'https://example.com{path}')
    assert result['status'] == 'ok', result
    try:
        yield svc, result
    finally:
        await svc.close(result['session_id'])


async def test_a_tracking_pixel_is_refused_but_no_longer_stops_the_click(tmp_path, monkeypatch):
    async with opened(tmp_path, monkeypatch, '/fx/cal-pixel') as (svc, r):
        moved = await svc.act(r['session_id'], [{'type': 'click', 'ref': ref_for(r, 'button "Next month"')},
                                                {'type': 'wait_for_text', 'text': 'month: August', 'timeout_ms': 3000}])
        assert moved['status'] == 'ok', moved
        assert [x['outcome'] for x in moved['results']] == ['done', 'done'], 'the batch went on'
        assert moved['dropped_state_changes'] == 1, moved
        assert moved['dropped_state_changes_hint'] == session_tools.BACKGROUND_POSTS_DROPPED_HINT
        assert moved['network']['background_posts_dropped'] == 1


async def test_a_commit_shaped_background_post_still_stops_with_a_decision(tmp_path, monkeypatch):
    async with opened(tmp_path, monkeypatch, '/fx/cal-cart') as (svc, r):
        result = await svc.act(r['session_id'], [{'type': 'click', 'ref': ref_for(r, 'button "Next month"')}])
        assert result['status'] == 'needs_user_decision' and result['decision']['reason'] == 'commit', result
        assert not result.get('dropped_state_changes')


async def test_a_checkout_only_day_is_not_a_payment_control_and_the_reserve_button_still_is(tmp_path, monkeypatch):
    async with opened(tmp_path, monkeypatch, '/fx/cal-pixel') as (svc, r):
        lines = snapshot_text(r).splitlines()
        day = next(ln for ln in lines if 'July 12, 2027, Checkout Only' in ln)
        reserve = next(ln for ln in lines if 'Book now for' in ln)
        assert 'payment_control' not in day.split('July 12, 2027, Checkout Only')[1].split('·')[0], day
        assert 'payment_control' in reserve, reserve
        clicked = await svc.act(r['session_id'], [{'type': 'click', 'ref': ref_for(r, 'Checkout Only')}])
        assert clicked['status'] == 'ok', clicked


async def test_a_real_date_grid_folds_into_one_line_and_its_days_stay_clickable(tmp_path, monkeypatch):
    use_fixtures(monkeypatch, ROUTES, hosts=('example.com',))
    svc = make_service(tmp_path)
    svc.manager.snapshot_v3 = True
    r = await svc.open('https://example.com/fx/cal-grid')
    assert r['status'] == 'ok', r
    try:
        text = snapshot_text(r)
        lines = [ln for ln in text.splitlines() if '[calendar' in ln]
        assert lines and all(ln.lstrip().startswith('[calendar July 2027]') for ln in lines), text
        line = ' '.join(lines)   # the layout may split a partial first week into its own group: each folds on its own
        assert 'Date unavailable: 13, 14' in line and '12 Checkout Only' in line and 'Date Thursday' not in text
        import re
        refs = dict(re.findall(r'\b(\d{1,2}):(e\d+)', line))
        assert len(refs) == 31, text
        picked = await svc.act(r['session_id'], [{'type': 'click', 'ref': refs['23']},
                                                 {'type': 'wait_for_text', 'text': 'picked: 23', 'timeout_ms': 3000}])
        assert picked['status'] == 'ok', picked
    finally:
        await svc.close(r['session_id'])
