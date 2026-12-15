"""Register this as a stdio MCP server in T3 Code (or any MCP client) to learn what the client really supports.

`caps` returns what the client advertised at initialize. `try_url_elicitation` asks the client to show a harmless
`https://example.com/` link through MCP URL-mode elicitation and returns what happened (accepted, declined, or the error:
on a 2026-07-28 connection the SDK raises NoBackChannelError because servers cannot send requests at all, in which case the
handoff link falls back into the tool result). Results come back in the tool result only: nothing is written to a file and
nothing is printed (stdout is the MCP protocol).

Run: uv run python scripts/probe-t3-capabilities.py
"""

import asyncio

from fastmcp import Context, FastMCP

mcp = FastMCP('t3-capability-probe')


@mcp.tool()
async def caps(ctx: Context) -> dict:
    params = ctx.session.client_params
    return {'clientInfo': params.client_info.model_dump() if params else None,
            'capabilities': params.capabilities.model_dump(exclude_none=True) if params else None,
            'protocolVersion': getattr(params, 'protocol_version', None) if params else None}


@mcp.tool()
async def try_url_elicitation(ctx: Context) -> dict:
    try:
        result = await asyncio.wait_for(ctx.session.elicit_url(
            message='Capability probe: this is a harmless link to example.com. You may accept or decline.',
            url='https://example.com/', elicitation_id='probe-1', related_request_id=ctx.request_id), 120)
        return {'outcome': 'answered', 'action': getattr(result, 'action', None)}
    except Exception as error:  # noqa: BLE001 - the error type IS the finding
        return {'outcome': 'error', 'error': type(error).__name__, 'detail': str(error)[:300]}


if __name__ == '__main__':
    mcp.run()
