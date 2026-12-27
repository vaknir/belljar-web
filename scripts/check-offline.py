"""Check local prerequisites before spending time on the full offline suite."""

import json
import socket
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    try:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
    except OSError as exc:
        raise SystemExit(f"Offline fixtures need a loopback port ({exc}). Check local socket permissions.") from exc
    try:
        check = subprocess.run(
            ["node", "scripts/inspect-js.mjs", "--batch"], cwd=ROOT,
            input=json.dumps({"scripts": ["var sample = 1;"]}),
            text=True, stdout=subprocess.PIPE, check=True, timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise SystemExit("Check Node and run npm ci --ignore-scripts before the suite.") from exc
    try:
        batch = json.loads(check.stdout)
    except ValueError as exc:
        raise SystemExit("Unexpected JavaScript inspector response.") from exc
    if not isinstance(batch, list) or len(batch) != 1 or not isinstance(batch[0], dict):
        raise SystemExit("Unexpected JavaScript inspector response.")
    result = batch[0]
    if result.get("reason") == "vulnerability_feed_missing_or_stale":
        raise SystemExit("Missing or stale RetireJS feed. Refresh with uv run --frozen python scripts/update-feeds.py retire")
    if result.get("complete") is not True:
        raise SystemExit("The local JavaScript inspector did not complete.")
    print("Loopback and JavaScript inspection ready. No tests have run yet.")


if __name__ == "__main__":
    main()
