"""Prepare the installed browser and optional helpers without modifying MCP clients."""

import asyncio
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

from .. import locks
from .. import runtime as rt
from ..session_limits import PROTOCOL_VERSION

DIGEST = r"sha256:[a-f0-9]{64}"
REPOSITORY = "ghcr.io/vaknir/belljar-browser"


def image_ref(manifest):
    if manifest["version"] != rt.VERSION or manifest["protocol"] != PROTOCOL_VERSION:
        raise ValueError("Browser manifest and host are incompatible")
    if not re.fullmatch(DIGEST, manifest.get("digest") or ""):
        raise ValueError(
            "Unpublished build. Supply a trusted immutable image ID with --local-image."
        )
    return REPOSITORY + "@" + manifest["digest"]


def inspect_image(ref):
    image = subprocess.check_output(
        ["docker", "image", "inspect", "--format", "{{.Id}}", ref],
        text=True,
        timeout=30,
    ).strip()
    if not re.fullmatch(DIGEST, image):
        raise ValueError("Docker did not return a valid image ID")
    return image


async def _probe(image, *, debug):
    from ..online import docker_command

    name = "belljar-setup-" + uuid.uuid4().hex
    command = docker_command(name, image)
    if debug:
        # Only used by CI for this isolated startup check, before any network relay exists.
        command[-1:-1] = ["--env", "DEBUG=pw:browser"]
    proc = await asyncio.create_subprocess_exec(
        *command,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
    )
    try:
        proc.stdin.write(b'{"op":"start","url":"https://example.com/"}\n')
        line = await asyncio.wait_for(proc.stdout.readline(), 45)
        msg = json.loads(line or b"{}")
        if msg.get("op") != "ready" or msg.get("v") != PROTOCOL_VERSION:
            raise ValueError("Browser did not confirm the expected protocol")
    finally:
        # Never forward a network request during the compatibility check.
        await asyncio.to_thread(
            subprocess.run,
            ["docker", "rm", "-f", name],
            timeout=20,
            capture_output=True,
            check=False,
        )
        if proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        await proc.communicate()


def probe(image, *, debug=False):
    asyncio.run(_probe(image, debug=debug))


def browser(local_image=None):
    manifest = json.loads((rt.ROOT / "packaging/browser.json").read_text())
    if local_image:
        if manifest["digest"] is not None or not re.fullmatch(DIGEST, local_image):
            raise ValueError(
                "Local images require an unpublished build and an exact sha256 ID"
            )
        image = inspect_image(local_image)
        if image != local_image:
            raise ValueError("Unexpected image ID")
    else:
        ref = image_ref(manifest)
        subprocess.run(["docker", "pull", ref], check=True, timeout=900)
        image = inspect_image(ref)
    probe(image)
    rt.atomic(rt.WORK / "state/online-image.txt", (image + "\n").encode())


def helpers():
    if not (rt.WORK / "node_modules").is_dir():
        with tempfile.TemporaryDirectory(dir=rt.WORK) as tmp:
            for name in ("package.json", "package-lock.json"):
                shutil.copyfile(rt.ROOT / name, Path(tmp) / name)
            subprocess.run(
                [
                    "npm",
                    "ci",
                    "--ignore-scripts",
                    "--omit=dev",
                    "--no-audit",
                    "--no-fund",
                ],
                check=True,
                timeout=300,
                cwd=tmp,
            )
            (Path(tmp) / "node_modules").rename(rt.WORK / "node_modules")
    if rt.INSTALLED:
        locks.private_dir(rt.WORK / "scripts")
        for name in ("inspect-js.mjs", "desktop-login.cjs"):
            rt.atomic(
                rt.WORK / "scripts" / name, (rt.ROOT / "scripts" / name).read_bytes()
            )


def search():
    root = rt.HOME / "search"
    locks.private_dir(root)
    locks.private_dir(root / "searxng")
    locks.private_dir(root / "scripts")
    for name in ("compose.yml", "searxng/settings.yml", "scripts/setup-search.py"):
        dest = root / name
        if not dest.exists():
            rt.atomic(dest, (rt.ROOT / name).read_bytes())
    if not (root / ".env").exists():
        subprocess.run(
            ["docker", "pull", "ghcr.io/searxng/searxng:latest"],
            check=True,
            timeout=600,
        )
        subprocess.run(
            [sys.executable, root / "scripts/setup-search.py"], check=True, cwd=root
        )
    subprocess.run(
        ["docker", "compose", "-p", "belljar-installed", "up", "-d"],
        check=True,
        cwd=root,
        timeout=300,
    )


def run(local_image=None, *, skip_feed=False, with_search=False, reader=False, dns=None):
    from ..guards import PslUnavailable, load_psl

    if reader and (local_image or with_search):
        raise ValueError("Reader setup cannot use a Docker image or local search")
    required = ("node", "npm") if reader else ("docker", "node", "npm")
    for executable in required:
        if not shutil.which(executable):
            raise ValueError(f"Install {executable} and retry setup")
    if (
        int(
            subprocess.check_output(
                ["node", "-p", 'process.versions.node.split(".")[0]'], text=True
            )
        )
        < 20
    ):
        raise ValueError("Install Node.js 20 or newer")
    try:
        load_psl()
    except PslUnavailable as error:
        raise ValueError(
            "Reinstall Belljar to restore the Public Suffix List"
        ) from error
    rt.prepare()
    lease = locks.try_lock(rt.HOME / "setup.lock")
    if not lease:
        raise ValueError("Setup already in progress")
    try:
        if not reader:
            browser(local_image)
        helpers()
        if not skip_feed:
            subprocess.run(
                [sys.executable, rt.ROOT / "scripts/update-feeds.py", "retire"],
                **({"env": {**os.environ, "BELLJAR_DNS": dns}} if dns is not None else {}),
                check=True,
                timeout=90,
            )
        if with_search:
            search()
    finally:
        lease.release()
