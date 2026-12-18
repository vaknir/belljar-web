"""Keep the original launcher stable and switch only after a candidate is prepared."""

import json
import os
import re
import shutil
import subprocess
import sys
import uuid

from .. import locks
from .. import runtime as rt

VERSION = r"[0-9]+\.[0-9]+\.[0-9]+"


def _read():
    path = rt.HOME / "active.json"
    if not path.exists():
        return {"current": None}
    locks.private_dir(rt.HOME)
    data = json.loads(path.read_bytes())
    if not isinstance(data, dict) or "current" not in data:
        raise ValueError("Invalid release state")
    for name in data.values():
        if name is not None and not re.fullmatch(VERSION + r"(?:-[a-f0-9]{32})?", name):
            raise ValueError("Invalid release name")
    return data


def active():
    return _read()["current"]


def interpreter(name):
    return rt.HOME / "releases" / name.split("-")[-1] / "bin/python"


def stage(version):
    root = rt.HOME / "releases"
    locks.private_dir(root)
    name = (version or "0.0.0") + "-" + uuid.uuid4().hex
    path = interpreter(name).parents[1]
    try:
        subprocess.run(
            ["uv", "--no-config", "venv", "--python", sys.executable, path],
            check=True,
            timeout=120,
        )
        package = "belljar-web" + ("==" + version if version else ">=" + rt.VERSION)
        subprocess.run(
            [
                "uv",
                "--no-config",
                "pip",
                "install",
                "--python",
                interpreter(name),
                "--only-binary",
                ":all:",
                package,
            ],
            check=True,
            timeout=600,
        )
        actual = subprocess.check_output(
            [
                interpreter(name),
                "-I",
                "-c",
                'from importlib.metadata import version; print(version("belljar-web"))',
            ],
            text=True,
            timeout=30,
        ).strip()
        if not re.fullmatch(VERSION, actual) or (version and actual != version):
            raise ValueError("Unexpected installed version")
        if not version and actual == (active() or rt.VERSION).split("-")[0]:
            shutil.rmtree(path)
            return active()
        # The directory is keyed by UUID alone so we never relocate a virtual environment.
        return actual + "-" + path.name
    except BaseException:
        shutil.rmtree(path, ignore_errors=True)
        raise


def prepare(name, extra=()):
    subprocess.run(
        [
            interpreter(name),
            "-I",
            "-m",
            "belljar_web.installer.cli",
            "setup",
            "--prepare-only",
            *extra,
        ],
        check=True,
        timeout=1800,
    )


def check_local(*, reader=False):
    from ..guards import load_psl
    from ..online import pinned_image
    from .setup import probe

    load_psl()
    if reader:
        from .. import config

        config.load({config.READER: "1"})
        if (
            not (rt.WORK / "node_modules/acorn/package.json").is_file()
            or not (rt.WORK / "scripts/inspect-js.mjs").is_file()
        ):
            raise ValueError("Reader helpers missing for this release")
        if not shutil.which("node"):
            raise ValueError("Reader requires Node.js")
        return
    image = pinned_image()
    if not image:
        raise ValueError("Browser missing for previous release")
    probe(image)


def verify(name, *, reader=False):
    # A rollback must work even when the registries are unavailable.
    if name is None:
        check_local(reader=reader)
    else:
        subprocess.run(
            [
                interpreter(name),
                "-I",
                "-c",
                "from belljar_web.installer.upgrades import check_local; "
                + ("check_local(reader=True)" if reader else "check_local()"),
            ],
            check=True,
            timeout=100,
        )


def supports_dns(target):
    version = (target or rt.VERSION).split("-")[0]
    return tuple(map(int, version.split("."))) >= (1, 4, 0)


def require_dns_support(target):
    if not supports_dns(target):
        raise ValueError("DNS over HTTPS requires Belljar 1.4.0 or later. Before downgrading, "
                         "reinstall affected clients with their existing options and --dns system.")


def _switch(version=None, *, undo=False, reader=False, dns=None):
    from . import clients

    rt.prepare()
    lease = locks.try_lock(rt.HOME / "upgrade.lock")
    if not lease:
        raise ValueError("Another upgrade is in progress")
    try:
        state = _read()
        if undo:
            if "previous" not in state:
                raise ValueError("No previous installation")
            target = state["previous"]
        else:
            target = stage(version)
            if target == state["current"]:
                print("Already current.")
                return
        if clients.managed_dns(configured_only=True):
            require_dns_support(target)
        if not undo and target and "-" in target:
            resolver = clients.preparation_dns(explicit=dns)
            extra = ["--profile", "reader"] if reader else []
            if resolver and (resolver != "system" or supports_dns(target)):
                require_dns_support(target)
                extra.extend(["--dns", resolver])
            prepare(target, extra)
        if reader:
            verify(target, reader=True)
        else:
            verify(target)
        rt.atomic(
            rt.HOME / "active.json",
            json.dumps({"current": target, "previous": state["current"]}).encode(),
        )
        print(
            "Activated",
            (target or rt.VERSION).split("-")[0],
            "for new Belljar processes.",
        )
    finally:
        lease.release()


def update(version=None, *, reader=False, dns=None):
    if version is not None and not re.fullmatch(VERSION, version):
        raise ValueError("Use an exact version such as 1.1.0")
    _switch(version, reader=reader, dns=dns)


def rollback(*, reader=False):
    _switch(undo=True, reader=reader)


def dispatch(args):
    name = active()
    if name:
        python = interpreter(name)
        os.execv(python, [str(python), "-I", "-m", "belljar_web.installer.cli", *args])
