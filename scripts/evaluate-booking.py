"""Verify visible hotel prices in a public sample search through the real MCP.

A live script: it contacts booking.com, so run it yourself and never in CI. The search is a generic sample (one adult,
one room, a named city, three nights, dates computed from today). It passes no booking.com destination id: the site
resolves the city name, and the script has not been run against the live site since it was changed to do so.
"""

import asyncio
import json
import re
import time
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from urllib.parse import urlencode

from fastmcp import Client
from fastmcp.client.transports import StdioTransport

ROOT = Path(__file__).resolve().parents[1]
CITY = 'London'
CURRENCY = 'USD'
PRICE = re.compile(r'(?:US)?\$\s*[\d,]+')
LEAD_DAYS = 60
NIGHTS = 3


def sample_dates(today):
    checkin = today + timedelta(days=LEAD_DAYS)
    return checkin, checkin + timedelta(days=NIGHTS)


def search_url(checkin, checkout):
    return 'https://www.booking.com/searchresults.html?' + urlencode({
        'ss': CITY, 'checkin': checkin.isoformat(), 'checkout': checkout.isoformat(), 'group_adults': 1,
        'no_rooms': 1, 'group_children': 0, 'lang': 'en-us', 'selected_currency': CURRENCY})


def result_cards(result):
    """The Markdown from the first hotel card on, or nothing."""
    text = result.get('markdown', '')
    first_card = text.find('### [')
    return text[first_card:] if first_card >= 0 else ''


def verify(result, checkin, checkout):
    cards = result_cards(result)
    return (result.get('status') == 'ok' and CITY in result.get('title', '')
            and bool(re.search(rf'{NIGHTS}\s+nights\s*,\s*1\s+adult\b', cards)) and len(PRICE.findall(cards)) >= 3
            and f'checkin={checkin.isoformat()}' in cards and f'checkout={checkout.isoformat()}' in cards)


async def main():
    checkin, checkout = sample_dates(date.today())
    url = search_url(checkin, checkout)
    started = time.monotonic()
    transport = StdioTransport(command=str(ROOT / '.venv/bin/belljar-web-mcp'), args=[], cwd=str(ROOT))
    async with Client(transport) as client:
        result = (await client.call_tool('fetch', {'url': url}, timeout=95)).data
    cards = result_cards(result)
    verified = verify(result, checkin, checkout)
    record = {'checked_at': datetime.now(UTC).isoformat(), 'transport': 'real_stdio_mcp',
              'seconds': round(time.monotonic() - started, 2), 'test_url': url,
              'sample_only_not_user_travel_plan': True, 'verified_hotel_prices': verified,
              'image': (ROOT / 'state/online-image.txt').read_text().strip(), 'result': result}
    (ROOT / 'audits/booking-search-retest.json').write_text(json.dumps(record, indent=2))
    print(json.dumps({key: value for key, value in record.items() if key != 'result'}, indent=2))
    print(json.dumps({key: value for key, value in result.items() if key != 'markdown'}, indent=2))
    print(cards[:2600])
    if not verified:
        raise SystemExit('No verified visible hotel prices; inspect the actual record')


if __name__ == '__main__':
    asyncio.run(main())
