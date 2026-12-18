"""Transactional, user-scoped MCP configuration. Never print existing client settings."""

import json
import os
import shutil
import stat
import sys
import time
from pathlib import Path

import tomlkit

from .. import config, locks, runtime

SERVER = "belljar_web"
PROFILES = ("reader", "basic", "optimized", "advanced")


def locations():
    home = Path.home()
    support = (
        home / "Library/Application Support"
        if sys.platform == "darwin"
        else home / ".config"
    )
    return {
        "claude": (home / ".claude.json", "mcpServers"),
        "codex": (home / ".codex/config.toml", "mcp_servers"),
        "antigravity": (home / ".gemini/antigravity/mcp_config.json", "mcpServers"),
        "claude-desktop": (support / "Claude/claude_desktop_config.json", "mcpServers"),
        "cursor": (home / ".cursor/mcp.json", "mcpServers"),
        "vscode": (support / "Code/User/mcp.json", "servers"),
    }


def detected():
    return [
        name
        for name, (path, _) in locations().items()
        if path.exists()
        or (path.parent if name != "claude" else Path.home() / ".claude").is_dir()
    ]


def profile(
    name,
    *,
    handoff=False,
    connections=False,
    prompt=False,
    payment=False,
    text_only=False,
    research_skill=None,
):
    if name not in PROFILES:
        raise ValueError("Unknown profile")
    if (handoff or connections or prompt or payment) and name != "advanced":
        raise ValueError("Use --profile advanced for login and handoff options")
    env = {config.SESSIONS: "0" if name in ("basic", "reader") else "1"}
    if name == "reader":
        env[config.READER] = "1"
    elif name != "basic":
        env.update(
            dict.fromkeys(
                [
                    config.SNAPSHOT_V3,
                    config.COMPACT,
                    config.ADAPTIVE_READY,
                    config.SITE_TOOLS,
                    config.SITE_NAVIGATE,
                ],
                "1",
            )
        )
    if handoff or prompt:
        env[config.LOGIN] = ",".join(
            x for x, enabled in [("prompt", prompt), ("handoff", handoff)] if enabled
        )
    for key, enabled in [
        (config.CONNECTIONS, connections),
        (config.HANDOFF_PAYMENT, payment),
        (config.TEXT_ONLY, text_only),
    ]:
        if enabled:
            env[key] = "1"
    # Set guidance in newly generated configurations only. Old entries keep their current behavior.
    if research_skill is not None or name != "basic":
        env[config.RESEARCH_SKILL] = "0" if research_skill is False else "1"
    config.load(env)
    return env


def entry(name, env):
    dirs = [
        str(Path(p).absolute().parent)
        for exe in ("node", "docker")
        if (p := shutil.which(exe))
    ]
    dirs.extend(
        [
            "/opt/homebrew/bin",
            "/usr/local/bin",
            "/usr/bin",
            "/bin",
            "/usr/sbin",
            "/sbin",
        ]
    )
    command = Path(sys.executable).with_name("belljar")
    options = {
        "command": str(command),
        "args": ["serve"],
        "env": {"PATH": os.pathsep.join(dict.fromkeys(dirs)), **env},
    }
    if name in ("vscode", "claude"):
        options["type"] = "stdio"
    # Older releases reject even BELLJAR_DNS=system.
    if options["env"].get(config.DNS) == "system":
        del options["env"][config.DNS]
    return options


def _pairs(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("Duplicate keys in JSON config")
    return data


def _read(path):
    if path.is_symlink():
        raise ValueError(f"Refusing symbolic link at {path}")
    if not path.exists():
        return None
    st = path.stat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
        raise ValueError(f"Expected a regular file owned by this user at {path}")
    return path.read_bytes()


def managed_dns(names=None, *, configured_only=False):
    receipt = json.loads(_read(runtime.HOME / "clients.json") or b"{}", object_pairs_hook=_pairs)
    selected = (detected() if "all" in names else names) if names else receipt
    values = set()
    for name in selected:
        if name in receipt:
            saved = receipt[name]["written"]["env"]
            if configured_only and config.DNS not in saved:
                continue
            value = saved.get(config.DNS, "system")
            if not isinstance(value, str):
                raise ValueError("Invalid managed DNS setting")
            value = value.strip()
            config.load({config.DNS: value})
            values.add(value)
    return values


def preparation_dns(names=None, explicit=None):
    from ..doh import endpoint

    if explicit is None:
        explicit = os.environ.get(config.DNS)
    if explicit is None:
        values = managed_dns(names)
        if len(values) > 1:
            raise ValueError("Managed clients have different resolvers. Specify --dns explicitly.")
        values.discard("system")
        return next(iter(values), None)
    value = explicit.strip()
    endpoint(value)
    return value


def _plan(name, receipt, env, replace):
    path, key = locations()[name]
    old = _read(path)
    toml = name == "codex"
    try:
        if toml:
            doc = tomlkit.parse((old or b"").decode())
        else:
            doc = json.loads(
                old if old is not None else b"{}", object_pairs_hook=_pairs
            )
    except (ValueError, tomlkit.exceptions.TOMLKitError):
        raise ValueError(
            f"Cannot safely edit {path}. Use valid TOML or strict JSON without duplicate keys."
        ) from None
    if not isinstance(doc, dict) or not isinstance(doc.get(key, {}), dict):
        raise TypeError(f"Expected a server table in {path}")
    if key not in doc:
        doc[key] = {}
    servers = doc[key]
    current = servers.get(SERVER)
    if SERVER in servers and not isinstance(current, dict):
        raise ValueError(f"Invalid server entry in {path}")
    current = current.unwrap() if toml and current is not None else current
    managed = receipt.get(name)
    conflict = current != (managed["written"] if managed else None)
    if conflict and (not replace or env is None):
        raise ValueError(
            f"{name} has an unmanaged or modified entry. Review before using install --replace."
        )
    if env is None:
        if managed is None:
            return None
        desired = managed["original"]
        del receipt[name]
    else:
        if managed and config.DNS not in env:
            saved = managed["written"]["env"].get(config.DNS)
            if saved is not None:
                env = {**env, config.DNS: saved.strip()}
                config.load(env)
        desired = entry(name, env)
        if desired == current:
            return None
        receipt[name] = {
            "written": desired,
            "original": current if conflict or not managed else managed["original"],
        }
    if desired is None:
        del servers[SERVER]
    else:
        servers[SERVER] = desired
    text = (
        tomlkit.dumps(doc)
        if toml
        else json.dumps(doc, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    )
    return path, old, text.encode()


def configure(names, env, *, replace=False, dry=False):
    """Validate all files before the first write. Roll back this transaction on ordinary write errors."""
    if not names:
        raise ValueError("Choose at least one client")
    if any(n not in [*locations(), "all"] for n in names):
        raise ValueError("Unknown client")
    if not dry:
        runtime.prepare()
    lease = None if dry else locks.try_lock(runtime.HOME / "clients.lock")
    if not dry and lease is None:
        raise ValueError("Another client edit is in progress")
    try:
        state = runtime.HOME / "clients.json"
        before = _read(state)
        receipt = json.loads(before or b"{}")
        if "all" in names:
            names = list(receipt) if env is None else detected()
        if not names:
            print("No matching clients.")
            return
        plans = {}
        for name in dict.fromkeys(names):
            plan = _plan(name, receipt, env, replace)
            if plan:
                plans[name] = plan
                print(f"{'Would change' if dry else 'Updating'} {name} at {plan[0]}")
        if dry or not plans:
            return
        backups = runtime.HOME / "backups"
        locks.private_dir(backups)
        records = json.dumps(receipt, allow_nan=False).encode()
        written = []
        try:
            for name, (path, old, new) in plans.items():
                if _read(path) != old:
                    raise ValueError(
                        f"{name} changed during installation. Retry with the client closed."
                    )
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                if old is not None:
                    runtime.atomic(backups / f"{time.time_ns()}-{name}.bak", old)
                runtime.atomic(path, new)
                written.append((path, old, new))
            runtime.atomic(state, records)
        except BaseException:
            for path, old, new in reversed(written):
                if _read(path) == new:
                    if old is None:
                        path.unlink()
                    else:
                        runtime.atomic(path, old)
            raise
        print("Done. Restart the selected clients.")
    finally:
        if lease:
            lease.release()
