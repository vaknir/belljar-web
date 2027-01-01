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


def step(command, failure, **options):
    """Run one command of the setup. Its own output stays visible, and a failure ends in one sentence a person can act
    on, never in Python's text about a command and its exit status."""
    try:
        subprocess.run(command, check=True, **options)
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError(failure) from error


def node_ready():
    """Whether Node.js 20 or newer is here, with npm. Only script inspection and the browser profiles need it."""
    if not shutil.which("npm"):
        return False
    try:
        major = subprocess.check_output(
            ["node", "-p", 'process.versions.node.split(".")[0]'], text=True, timeout=30
        )
        return int(major) >= 20
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def image_ref(manifest):
    if manifest["version"] != rt.VERSION or manifest["protocol"] != PROTOCOL_VERSION:
        raise ValueError("Browser manifest and host are incompatible")
    if not re.fullmatch(DIGEST, manifest.get("digest") or ""):
        raise ValueError(
            "Unpublished build. Supply a trusted immutable image ID with --local-image."
        )
    return REPOSITORY + "@" + manifest["digest"]


def inspect_image(ref):
    try:
        image = subprocess.check_output(
            ["docker", "image", "inspect", "--format", "{{.Id}}", ref],
            text=True,
            timeout=30,
        ).strip()
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError(
            "Docker could not find the browser image. Check the Docker message above and run setup again"
        ) from error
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
        if not line:
            raise ValueError(
                "The browser container could not be started. Check the Docker message above, restart Docker and run the "
                "command again"
            )
        msg = json.loads(line)
        if msg.get("op") != "ready":
            raise ValueError(
                "The browser did not start inside its container. Restart Docker, close other containers and run setup again"
            )
        if msg.get("v") != PROTOCOL_VERSION:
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
    try:
        asyncio.run(_probe(image, debug=debug))
    except TimeoutError:
        raise ValueError("The browser did not start in time. Close other containers and run setup again") from None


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
        print("Downloading the isolated browser, about 1.3 GB. This can take several minutes.", flush=True)
        step(
            ["docker", "pull", ref],
            "The browser download failed or timed out. Check the connection and the free disk space and run setup "
            f'again, or run "docker pull {ref}" first, which has no time limit',
            timeout=900,
        )
        image = inspect_image(ref)
    probe(image)
    rt.atomic(rt.WORK / "state/online-image.txt", (image + "\n").encode())


def helpers():
    if not (rt.WORK / "node_modules").is_dir():
        with tempfile.TemporaryDirectory(dir=rt.WORK) as tmp:
            for name in ("package.json", "package-lock.json"):
                shutil.copyfile(rt.ROOT / name, Path(tmp) / name)
            step(
                [
                    "npm",
                    "ci",
                    "--ignore-scripts",
                    "--omit=dev",
                    "--no-audit",
                    "--no-fund",
                ],
                "The script inspection helpers could not be installed. Check the connection and any npm message above, "
                "then run setup again",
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
    failure = "Local search could not be started. Check any Docker message above, then run setup again"
    root = rt.HOME / "search"
    locks.private_dir(root)
    locks.private_dir(root / "searxng")
    locks.private_dir(root / "scripts")
    for name in ("compose.yml", "searxng/settings.yml", "scripts/setup-search.py"):
        dest = root / name
        if not dest.exists():
            rt.atomic(dest, (rt.ROOT / name).read_bytes())
    if not (root / ".env").exists():
        step(["docker", "pull", "ghcr.io/searxng/searxng:latest"], failure, timeout=600)
        step([sys.executable, root / "scripts/setup-search.py"], failure, cwd=root)
    step(
        ["docker", "compose", "-p", "belljar-installed", "up", "-d"],
        failure,
        cwd=root,
        timeout=300,
    )


def run(local_image=None, *, skip_feed=False, with_search=False, reader=False, dns=None):
    from ..guards import PslUnavailable, load_psl

    inspection = node_ready()
    if not reader:
        if not shutil.which("docker"):
            raise ValueError(
                "Install Docker Desktop or Docker Engine and retry setup, or use --profile reader, which needs no Docker"
            )
        if not inspection:
            raise ValueError("Install Node.js 20 or newer with npm and retry setup")
        step(
            ["docker", "info"],
            "Docker is not running, or this user may not use it. Start Docker Desktop or the Docker service and run "
            "setup again, or use --profile reader, which needs no Docker",
            timeout=30,
            capture_output=True,
        )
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
        if inspection:
            helpers()
        else:
            # The feed below serves only the inspection, so it is left out as well.
            skip_feed = True
            print(
                "Script inspection is off because Node.js 20 or newer with npm was not found. Reading works without it. "
                "To turn it on, install Node.js and run this setup again."
            )
        if not skip_feed:
            step(
                [sys.executable, rt.ROOT / "scripts/update-feeds.py", "retire"],
                "The Retire.js feed could not be downloaded. Check the connection and run setup again, or add --skip-feed",
                **({"env": {**os.environ, "BELLJAR_DNS": dns}} if dns is not None else {}),
                timeout=90,
            )
        if with_search:
            search()
    finally:
        lease.release()
