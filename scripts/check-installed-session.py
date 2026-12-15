"""Run a real read-only browser interaction from the installed wheel over MCP stdio."""

import asyncio
import json
import os
import re
import sys
from pathlib import Path

from fastmcp import Client
from fastmcp.client.transports import StdioTransport

from belljar_web import runtime


async def main():
    assert runtime.INSTALLED and runtime.ROOT.resolve().is_relative_to(Path(sys.prefix).resolve())
    server = Path(sys.executable).with_name('belljar-web-mcp')
    env = dict(os.environ)
    for flag in ('SESSIONS', 'SNAPSHOT_V3', 'SITE_TOOLS', 'COMPACT', 'ADAPTIVE_READY', 'TEXT_ONLY'):
        env['BELLJAR_' + flag] = '1'
    async with Client(StdioTransport(command=str(server), args=[], env=env), timeout=90) as client:
        async def call(name, **arguments):
            result = await client.call_tool(name, arguments)
            data = result.structured_content or json.loads(result.content[0].text)
            print(name, data.get('status'), flush=True)
            expected = 'closed' if name == 'browse_close' else 'ok'
            assert data.get('status') == expected, (name, data.get('reason'), data.get('error_kind'))
            return data

        opened = await call('browse_open', url='https://belljar.dev/')
        sid = opened['session_id']
        try:
            initial = opened['snapshot']['text']
            match = re.search(r'\[(e\d+)\] button "Calls"', initial)
            assert match and '14,050' in initial, 'Missing benchmark controls or initial token total'
            changed = await call('browse_act', session_id=sid, snapshot='full',
                                 actions=[{'type': 'click', 'ref': match[1]}])
            text = changed['snapshot']['text']
            chart = text.split('button "Tool time"', 1)[-1].split('See the benchmark details', 1)[0]
            assert '14,050' not in chart and re.search(r'\b12\b', chart), 'Chart did not switch to calls'
            print('Verified live JavaScript chart change from 14,050 tokens to 12 calls.')
        finally:
            await call('browse_close', session_id=sid)


if __name__ == '__main__':
    asyncio.run(main())
