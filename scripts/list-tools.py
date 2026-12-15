"""Start the MCP server over stdio exactly like a client would and print the tools it exposes.

    uv run python scripts/list-tools.py                                    # default: fetch, web_search
    BELLJAR_SESSIONS=1 uv run python scripts/list-tools.py                  # plus browse_open, browse_act, browse_close
    BELLJAR_SESSIONS=1 BELLJAR_LOGIN=handoff uv run python scripts/list-tools.py --schema   # also show the handoff actions

It needs no Docker and makes no network request: it only performs the MCP handshake and lists the tools. The server
subprocess gets this process's environment, so the settings you set here are the settings it sees; settings the server
would refuse are reported and nothing is started.
"""

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

from fastmcp import Client
from fastmcp.client.transports import StdioTransport

from belljar_web import config

ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / ".venv" / "bin" / "belljar-web-mcp"


async def main(show_schema: bool) -> int:
    if not SERVER.exists():
        print(f"{SERVER} not found: run `uv sync --frozen` first", file=sys.stderr)
        return 1
    try:
        config.load(os.environ)
    except config.ConfigError as error:
        print(error, file=sys.stderr)
        return 2
    transport = StdioTransport(command=str(SERVER), args=[], cwd=str(ROOT), env=dict(os.environ))
    async with Client(transport) as client:
        tools = sorted(await client.list_tools(), key=lambda tool: tool.name)
        for tool in tools:
            print(tool.name)
        if show_schema:
            for tool in tools:
                if tool.name == "browse_act":
                    schema = getattr(tool, "input_schema", None) or tool.inputSchema  # renamed in newer FastMCP
                    actions = schema["properties"]["actions"]
                    kinds = [v["properties"]["type"]["const"] for v in actions["items"]["oneOf"]]
                    print(json.dumps({"browse_act action types": kinds}))
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--schema", action="store_true", help="also print the action types browse_act accepts")
    sys.exit(asyncio.run(main(parser.parse_args().schema)))
