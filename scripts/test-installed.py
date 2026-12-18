"""Exercise one built wheel outside the checkout, including a path with spaces.

    python3 scripts/test-installed.py dist/belljar_web-*.whl

By default resolve the wheel's own dependencies, as a user would. Use --locked
with UV_OFFLINE=1 for a local run from cached dependencies in uv.lock.
"""

import argparse
import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
from importlib.metadata import version
from pathlib import Path


def probe():
    """Run only in the disposable environment, using its own installed dependencies."""
    from belljar_web import guards

    assert guards.load_psl().registrable_domain("www.example.co.uk") == "example.co.uk"

    from belljar_web.runtime import ROOT

    assert Path(ROOT).resolve().is_relative_to(Path(sys.prefix).resolve()), ROOT
    for name in ("sandbox/seccomp.json", "scripts/inspect-js.mjs", "scripts/desktop-login.cjs",
                 "package.json", "package-lock.json"):
        asset = ROOT / name
        assert asset.is_file() and asset.stat().st_size, f"Missing installed resource: {name}"

    cli = Path(sys.executable).with_name("belljar")
    label = subprocess.check_output([cli, "--version"], text=True, timeout=30).strip()
    assert version("belljar-web") in label, label
    # A fresh installation may lack a Docker daemon or a downloaded browser.
    doctor = subprocess.run([cli, "doctor", "--json"], stdout=subprocess.PIPE, text=True, timeout=60, check=False)
    assert doctor.returncode in (0, 1), doctor.returncode
    checks = {c["name"]: c["status"] for c in json.loads(doctor.stdout)["checks"]}
    assert checks.get("public_suffix_list") == "ok", checks
    asyncio.run(check_profiles(cli.with_name("belljar-web-mcp")))
    print(f"Installed wheel passed ({label}): assets, PSL, doctor and basic, reader and optimized stdio profiles")


async def check_profiles(server: Path):
    from fastmcp import Client
    from fastmcp.client.transports import StdioTransport

    basic = {"fetch", "web_search"}
    optimized = basic | {
        "research", "browse_open", "browse_act", "browse_close", "browse_site_tool", "browse_extract", "browse_batch",
    }
    from belljar_web.installer.clients import profile

    flags = profile("optimized")
    for options, expected in (({}, basic), (profile("reader"), basic | {"research"}), (flags, optimized)):
        transport = StdioTransport(command=str(server), args=[], cwd=str(Path.cwd()), env={**os.environ, **options})
        async with Client(transport, timeout=30) as client:
            advertised = await client.list_tools()
            tools = {t.name for t in advertised}
            if expected == optimized:
                action = next(t for t in advertised if t.name == "browse_act")
                assert '"navigate"' in json.dumps(action.input_schema), "Missing same-site navigation"
            assert tools == expected, (tools, expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("wheel", type=Path)
    parser.add_argument("--python", default=">=3.13.15,<3.14", help="Interpreter for the disposable environment")
    parser.add_argument("--locked", action="store_true", help="Use dependencies from the checkout's uv.lock")
    args = parser.parse_args()
    wheel = args.wheel.resolve(strict=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("BELLJAR_", "PHYLAX_", "PYTHON"))
           and k not in {"VIRTUAL_ENV", "CONDA_PREFIX", "UV_PROJECT_ENVIRONMENT"}}
    with tempfile.TemporaryDirectory(prefix="belljar smoke ") as tmp:
        work = Path(tmp).resolve()
        python = work / ".venv" / "bin" / "python"

        def uv(*command):
            subprocess.run(["uv", *command], cwd=work, env=env, check=True, timeout=300)

        install = ["pip", "install", "--python", python]
        if args.locked:
            for filename in ("pyproject.toml", "uv.lock"):
                shutil.copyfile(Path(__file__).resolve().parents[1] / filename, work / filename)
            uv("sync", "--python", args.python, "--frozen", "--no-dev", "--no-install-project")
            install.append("--no-deps")
        else:
            uv("venv", "--python", args.python, ".venv")
        uv(*install, wheel)
        uv("pip", "check", "--python", python)

        # Keep client settings, process state and helper caches separate from the user's.
        home = work / "home"
        home.mkdir(mode=0o700)
        env.update(HOME=str(home), PATH=f"{python.parent}{os.pathsep}{env['PATH']}")
        for kind in ("CACHE", "CONFIG", "DATA", "STATE"):
            env[f"XDG_{kind}_HOME"] = str(home / kind.lower())
        script = work / "probe.py"
        shutil.copyfile(__file__, script)
        subprocess.run([python, "-I", script, "--probe"], cwd=work, env=env, check=True, timeout=180)


if __name__ == "__main__":
    if sys.argv[1:] == ["--probe"]:
        probe()
    else:
        main()
