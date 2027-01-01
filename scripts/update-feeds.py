import asyncio
import hashlib
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

import aiohttp

from belljar_web.guards import (
    PSL_DATA_FILE,
    PSL_HASH_FILE,
    PSL_META_FILE,
    PslUnavailable,
    PublicSuffixList,
)
from belljar_web.network import UNTRUSTED_CERTIFICATE, Blocked, fetch
from belljar_web.runtime import WORK

RETIRE_URL = "https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-master.json"
# The official Public Suffix List source. Fetched with the same guarded network.fetch as the tools.
PSL_URL = "https://publicsuffix.org/list/public_suffix_list.dat"
PSL_MAX_BYTES = 1_000_000

STATE = WORK / "state"
DATA = Path(__file__).resolve().parents[1] / "data"  # committed: the Public Suffix List and its hash


def _atomic_write(path, data):
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(data, encoding="utf-8")
    os.chmod(temporary, 0o600)
    temporary.replace(path)


async def update_retire():
    _, body, _ = await fetch(RETIRE_URL, types=("text/plain", "application/json"), max_bytes=2_000_000)
    repo = json.loads(body)
    if not isinstance(repo, dict) or "jquery" not in repo:
        raise ValueError("Unexpected RetireJS repository")
    STATE.mkdir(exist_ok=True, mode=0o700)
    _atomic_write(STATE / "retire-feed.json",
                  json.dumps({"fetched_at": datetime.now(UTC).isoformat(), "repository": repo}))
    print("Updated official RetireJS feed; no scanned content is uploaded")


async def update_psl():
    _, body, _ = await fetch(PSL_URL, types=("text/plain",), max_bytes=PSL_MAX_BYTES)
    # Refuse anything that does not parse as a plausible full list before it replaces the old one.
    try:
        psl = PublicSuffixList.parse(body)
    except PslUnavailable as exc:
        raise ValueError(f"Unexpected Public Suffix List: {exc}") from exc
    if len(body) < 100_000 or psl.registrable_domain("www.ba.co.uk") != "ba.co.uk":
        raise ValueError("Unexpected Public Suffix List content")
    data = body.encode("utf-8")
    meta = {
        "source": PSL_URL,
        "fetched_at": datetime.now(UTC).isoformat(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
        "rules": psl.rule_count,
    }
    # The list is COMMITTED (data/), with its hash in a separate file: review the diff, then commit.
    DATA.mkdir(exist_ok=True)
    _atomic_write(DATA / PSL_DATA_FILE, body)
    _atomic_write(DATA / PSL_HASH_FILE, f"{meta['sha256']}  {PSL_DATA_FILE}\n")
    _atomic_write(DATA / PSL_META_FILE, json.dumps(meta, indent=2) + "\n")
    print(f"Updated Public Suffix List: {meta['rules']} rules, sha256 {meta['sha256'][:12]}...; "
          "the list is pinned by the hash in " + PSL_META_FILE)


async def main(which):
    if which in {"all", "retire"}:
        await update_retire()
    if which in {"all", "psl"}:
        await update_psl()


if __name__ == "__main__":
    selected = sys.argv[1] if len(sys.argv) > 1 else "all"
    if selected not in {"all", "retire", "psl"}:
        sys.exit("usage: update-feeds.py [all|retire|psl]")
    try:
        asyncio.run(main(selected))
    except Blocked as exc:
        sys.exit(f"Feed update blocked. {exc}")
    except aiohttp.ClientConnectorCertificateError:
        sys.exit(f"Feed update failed. {UNTRUSTED_CERTIFICATE}")
