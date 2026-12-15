"""Record actual stdio MCP browsing outcomes without claiming complete site coverage."""

import asyncio
import json
import time
from datetime import UTC, datetime
from pathlib import Path

from fastmcp import Client
from fastmcp.client.transports import StdioTransport

ROOT = Path(__file__).resolve().parents[1]


async def main():
    results = []
    transport = StdioTransport(command=str(ROOT / '.venv/bin/belljar-web-mcp'), args=[], cwd=str(ROOT))
    async with Client(transport) as client:
        tools = await client.list_tools()
        schema = next(tool for tool in tools if tool.name == 'fetch').input_schema
        for url in ['https://quotes.toscrape.com/scroll', 'https://www.booking.com/']:
            started = time.monotonic()
            reply = await client.call_tool('fetch', {'url': url}, timeout=95)
            data = reply.data
            record = {key: data[key] for key in ['status', 'source_url', 'rendering', 'browser',
                'network', 'http_status', 'reason', 'completeness', 'title'] if key in data}
            record.update(url=url, seconds=round(time.monotonic() - started, 2),
                          markdown_chars=len(data.get('markdown', '')),
                          excerpt=data.get('markdown', '')[:250])
            results.append(record)
            print(json.dumps(record), flush=True)
    report = {'checked_at': datetime.now(UTC).isoformat(), 'transport': 'real_stdio_mcp',
              'fetch_default_render': schema['properties']['render']['default'],
              'image': (ROOT / 'state/online-image.txt').read_text().strip(),
              'results': results,
              'limits': 'Single samples; no hotel dates/guests or price extraction checked. '
                        'Not a bot-detection benchmark or evidence of future access.'}
    (ROOT / 'audits/online-evaluation.json').write_text(json.dumps(report, indent=2))


if __name__ == '__main__':
    asyncio.run(main())
