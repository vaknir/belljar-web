"""Smoke test an installed Belljar release with an explicitly selected public URL."""
import asyncio
import sys
from pathlib import Path

from belljar_web import online, runtime


async def main():
    if not runtime.INSTALLED or not runtime.ROOT.resolve().is_relative_to(Path(sys.prefix).resolve()):
        raise SystemExit('Use the Python interpreter from an installed wheel')
    result = await online.render("https://example.com/")
    assert result.get("status") == "ok", result.get("reason")
    assert result["title"] == "Example Domain"
    assert result["rendering"] == "online_isolated"
    print("Installed browser rendered Example Domain in isolation.")


if __name__ == "__main__":
    asyncio.run(main())
