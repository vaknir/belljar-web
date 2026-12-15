"""Check the actual MCP against a sample Google Flights search, without booking.

A live script: it contacts Google Flights, so run it yourself and never in CI. The search is a generic sample (two named
cities, the 5th to the 12th of the month after next, prices asked for in US dollars). It has not been run against the
live site since the sample was changed to dates computed from today.
"""

import asyncio
import json
import re
import time
from datetime import UTC, date, datetime
from pathlib import Path
from urllib.parse import urlencode

from fastmcp import Client
from fastmcp.client.transports import StdioTransport

ROOT = Path(__file__).resolve().parents[1]
ORIGIN, DESTINATION = 'London', 'Paris'
CURRENCY = 'USD'
PRICE = re.compile(r'[$€£]\s*[\d,]+')


def sample_dates(today):
    """The 5th and the 12th of the month after next: in the future, and both in one month."""
    month = today.month + 2
    year, month = today.year + (month - 1) // 12, (month - 1) % 12 + 1
    return date(year, month, 5), date(year, month, 12)


def search_query(depart, back):
    return (f'Flights from {ORIGIN} to {DESTINATION} on {depart:%B} {depart.day} {depart.year} '
            f'returning {back:%B} {back.day} {back.year}')


def search_url(depart, back):
    return 'https://www.google.com/travel/flights?' + urlencode(
        {'q': search_query(depart, back), 'hl': 'en', 'curr': CURRENCY})


def verify(result, depart, back):
    text = result.get('markdown', '')
    shown_dates = (depart.isoformat() in text and back.isoformat() in text) or bool(
        re.search(rf'{depart:%b}\s+{depart.day}\s*[–—-]\s*{back.day},\s*{back.year}', text))
    return (result.get('status') == 'ok' and DESTINATION in result.get('title', '')
            and 'Top departing flights' in text and 'round trip' in text.lower()
            and shown_dates and bool(PRICE.search(text)))


async def main():
    depart, back = sample_dates(date.today())
    url = search_url(depart, back)
    transport = StdioTransport(command=str(ROOT / '.venv/bin/belljar-web-mcp'), args=[], cwd=str(ROOT))
    start = time.monotonic()
    async with Client(transport) as client:
        result = (await client.call_tool('fetch', {'url': url}, timeout=95)).data
    verified = verify(result, depart, back)
    record = {'checked_at': datetime.now(UTC).isoformat(), 'transport': 'real_stdio_mcp',
              'test_query': search_query(depart, back), 'test_url': url, 'sample_only_not_user_travel_plan': True,
              'seconds': round(time.monotonic() - start, 2), 'verified_flight_results': verified,
              'image': (ROOT / 'state/online-image.txt').read_text().strip(), 'result': result}
    (ROOT / 'audits/google-flights-working-evaluation.json').write_text(json.dumps(record, indent=2))
    print(json.dumps(record, indent=2), flush=True)
    if not verified:
        raise SystemExit('No verified flight results; inspect the recorded outcome')


if __name__ == '__main__':
    asyncio.run(main())
