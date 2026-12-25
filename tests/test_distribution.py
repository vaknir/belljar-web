"""Release, lifecycle and client tests. No client, Docker or account state from the workstation."""

import json
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from belljar_web import config


@pytest.fixture
def modules(tmp_path, monkeypatch):
    from belljar_web import runtime
    from belljar_web.installer import cli, clients, setup

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(runtime, "HOME", tmp_path / "Belljar state")
    monkeypatch.setattr(runtime, "WORK", runtime.HOME / "versions" / "test")
    monkeypatch.setattr(runtime, "INSTALLED", True)
    return cli, clients, setup, runtime


def test_packaging_is_explicit():
    root = Path(__file__).resolve().parents[1]
    meta = tomllib.loads((root / "pyproject.toml").read_text())
    assert {"belljar", "belljar-web-mcp", "belljar-web"} <= set(
        meta["project"]["scripts"]
    )
    assert meta["project"]["version"] == "1.6.0"
    assert meta["tool"]["hatch"]["build"]["targets"]["sdist"]["include"]


@pytest.mark.parametrize(
    "name", ["claude", "codex", "antigravity", "claude-desktop", "cursor", "vscode"]
)
def test_install_update_remove_restores_existing_config(modules, name):
    cli, clients, _, runtime = modules
    path, key = clients.locations()[name]
    path.parent.mkdir(parents=True, exist_ok=True)
    original = (
        '# preserve\n[other]\nvalue = 42\n[mcp_servers.existing]\ncommand = "untouched"\n'
        if name == "codex"
        else json.dumps(
            {key: {"existing": {"command": "untouched"}}, "other": {"value": 42}}
        )
    )
    path.write_text(original)
    read = lambda: (tomllib if name == "codex" else json).loads(path.read_text())
    assert (
        cli.main(["install", name, "--dry-run"]) == 0 and path.read_text() == original
    )
    assert cli.main(["install", name]) == 0
    obj = read()
    entry = obj[key]["belljar_web"]
    assert Path(entry["command"]).is_absolute() and entry["args"] == ["serve"]
    assert (
        obj[key]["existing"]["command"] == "untouched" and obj["other"]["value"] == 42
    )
    options = config.load(entry["env"])
    assert (
        options.sessions
        and options.snapshot_v3
        and options.site_tools
        and options.compact
        and options.adaptive_ready
    )
    assert (
        not options.login_handoff and not options.connections and not options.text_only
    )
    before = path.read_bytes()
    assert cli.main(["install", name]) == 0 and path.read_bytes() == before
    assert cli.main(["install", name, "--profile", "basic"]) == 0
    assert not config.load(read()[key]["belljar_web"]["env"]).sessions
    assert cli.main(["uninstall", name]) == 0
    assert read()[key] == {"existing": {"command": "untouched"}}
    if name == "codex":
        assert "# preserve" in path.read_text()
    assert any(
        f.read_text() == original and f.stat().st_mode & 0o077 == 0
        for f in (runtime.HOME / "backups").glob("*")
    )


def test_modified_and_unmanaged_clients_are_safe(modules, capsys):
    cli, clients, _, _ = modules
    path, key = clients.locations()["cursor"]
    path.parent.mkdir(parents=True)
    known = {"command": "custom", "env": {"TOKEN": "DO_NOT_PRINT"}}
    original = json.dumps({key: {"belljar_web": known}})
    path.write_text(original)
    assert cli.main(["install", "cursor"]) == 1
    assert cli.main(["uninstall", "cursor"]) == 1
    assert path.read_text() == original
    assert cli.main(["install", "cursor", "--replace"]) == 0
    changed = path.read_text()
    path.write_text(changed.replace('"serve"', '"edited"'))
    assert cli.main(["uninstall", "cursor"]) == 1
    path.write_text(changed)
    assert (
        cli.main(["uninstall", "cursor"]) == 0
        and json.loads(path.read_text())[key]["belljar_web"] == known
    )
    captured = capsys.readouterr()
    assert "DO_NOT_PRINT" not in captured.out + captured.err


def test_invalid_client_batch_never_partially_applies(modules):
    cli, clients, _, _ = modules
    first = clients.locations()["codex"][0]
    last = clients.locations()["cursor"][0]
    last.parent.mkdir(parents=True)
    for bad in (
        "{broken",
        '{"mcpServers":false}',
        '{"mcpServers":{}, "mcpServers":{}}',
    ):
        last.write_text(bad)
        assert cli.main(["install", "codex", "cursor"]) == 1
        assert last.read_text() == bad and not first.exists()
    last.unlink()
    last.symlink_to(first)
    assert cli.main(["install", "cursor"]) == 1 and not first.exists()


def test_profiles_explicit_advanced_opt_ins(modules):
    _, clients, _, _ = modules
    advanced = clients.profile("advanced")
    assert config.load(advanced).site_navigate
    assert not config.load(advanced).connections
    assert config.load(clients.profile("advanced", handoff=True)).login_handoff
    assert config.load(clients.profile("optimized", text_only=True)).text_only


def test_release_pins_only_accept_exact_digest_and_protocol(modules):
    _, _, setup, rt = modules
    good = {
        "version": rt.VERSION,
        "protocol": setup.PROTOCOL_VERSION,
        "digest": "sha256:" + "a" * 64,
    }
    assert setup.image_ref(good) == "ghcr.io/vaknir/belljar-browser@" + good["digest"]
    for bad in (
        {"protocol": 0},
        {"digest": "latest"},
        {"digest": None},
        {"version": "0.1.0"},
    ):
        with pytest.raises(ValueError):
            setup.image_ref({**good, **bad})


def test_failed_probe_never_overwrites_previous_pin(modules, monkeypatch):
    _, _, setup, rt = modules
    rt.prepare()
    old = rt.WORK / "state/online-image.txt"
    old.write_text("previous")
    monkeypatch.setattr(
        setup, "probe", lambda _: (_ for _ in ()).throw(ValueError("incompatible"))
    )
    monkeypatch.setattr(setup, "inspect_image", lambda _: "sha256:" + "1" * 64)
    with pytest.raises(ValueError, match="incompatible"):
        setup.browser("sha256:" + "1" * 64)
    assert old.read_text() == "previous"


def test_no_docker_never_writes_a_client(modules, monkeypatch):
    cli, clients, setup, _ = modules
    monkeypatch.setattr(setup.shutil, "which", lambda _: None)
    assert cli.main(["setup", "--client", "codex"]) == 1
    assert not clients.locations()["codex"][0].exists()


def test_staged_release_failure_preserves_previous_and_rollback(modules, monkeypatch):
    from belljar_web.installer import upgrades

    _, _, _, rt = modules
    rt.prepare()

    def stage(version):
        if version == "1.4.0":
            raise subprocess.CalledProcessError(1, ["uv"])
        return version

    monkeypatch.setattr(upgrades, "stage", stage)
    monkeypatch.setattr(upgrades, "verify", lambda name, **_: None)
    upgrades.update("1.2.0")
    upgrades.update("1.3.0")
    with pytest.raises(subprocess.CalledProcessError):
        upgrades.update("1.4.0")
    assert upgrades.active() == "1.3.0"
    upgrades.rollback()
    assert upgrades.active() == "1.2.0"
    with pytest.raises(ValueError):
        upgrades.update("../bad")


def test_cli_runs_from_any_directory(tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "belljar_web.installer.cli", "--version"],
        check=False,
        text=True,
        capture_output=True,
        cwd=tmp_path,
    )
    assert result.returncode == 0 and "1.6.0" in result.stdout


def test_uninstall_defaults_to_managed_clients(modules):
    cli, clients, _, _ = modules
    assert cli.main(["install", "codex", "cursor"]) == 0
    assert cli.main(["uninstall"]) == 0
    for name in ("codex", "cursor"):
        assert clients.SERVER not in clients.locations()[name][0].read_text()


def test_release_metadata_is_consistent():
    root = Path(__file__).resolve().parents[1]
    from belljar_web import runtime, session_limits

    info = json.loads((root / "server.json").read_text())
    manifest = json.loads((root / "packaging/browser.json").read_text())
    npm = json.loads((root / "packaging/npm/package.json").read_text())
    assert npm["mcpName"] == info["name"] == "io.github.vaknir/belljar"
    assert f"<!-- mcp-name: {info['name']} -->" in (root / "README.md").read_text()
    assert info["version"] == npm["version"] == manifest["version"] == runtime.VERSION
    assert manifest["protocol"] == session_limits.PROTOCOL_VERSION
    assert npm["name"] == "belljar-web"
    assert {(p["registryType"], p["identifier"]) for p in info["packages"]} == {
        ("pypi", "belljar-web"), ("npm", npm["name"])
    }
    assert all(p["version"] == runtime.VERSION for p in info["packages"])
    assert "scripts" not in npm


def test_publish_guard_requires_a_pinned_wheel(tmp_path):
    import zipfile

    root = Path(__file__).resolve().parents[1]
    wheel = tmp_path / "belljar_web-1.2.0-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as z:
        z.write(
            root / "packaging/browser.json",
            "belljar_web/_assets/packaging/browser.json",
        )
    result = subprocess.run(
        [
            sys.executable,
            root / "scripts/build-release.py",
            "portable",
            wheel,
            tmp_path / "outputs",
        ],
        check=False,
        text=True,
        capture_output=True,
    )
    assert result.returncode and "unpinned" in result.stderr


def test_launcher_rejects_tampered_wheel_before_start(tmp_path):
    import shutil

    if not shutil.which("node"):
        pytest.skip("Node missing")
    script = Path(__file__).resolve().parents[1] / "packaging/npm/belljar.cjs"
    shutil.copy(script, tmp_path)
    (tmp_path / "wheel.json").write_text('{"wheel":"wheel.whl","sha256":"incorrect"}')
    (tmp_path / "wheel.whl").write_text("tampered")
    result = subprocess.run(
        ["node", tmp_path / script.name], check=False, text=True, capture_output=True
    )
    assert (
        result.returncode and "checksum mismatch" in result.stderr and not result.stdout
    )


def test_setup_after_update_keeps_stable_launcher(modules, monkeypatch):
    from belljar_web.installer import upgrades

    cli, clients, _, _ = modules
    commands = []
    monkeypatch.setattr(upgrades, "active", lambda: "1.3.0")
    monkeypatch.setattr(
        subprocess, "run", lambda command, **kw: commands.append(command)
    )
    monkeypatch.setattr(
        upgrades.os, "execv", lambda *_: pytest.fail("replaced stable launcher")
    )
    assert cli.main(["setup", "--client", "codex", "--skip-feed"]) == 0
    assert commands[0][0] == upgrades.interpreter("1.3.0")
    assert "--prepare-only" in commands[0] and "--skip-feed" in commands[0]
    assert "codex" not in commands[0]
    path, key = clients.locations()["codex"]
    assert tomllib.loads(path.read_text())[key][clients.SERVER]["command"] == str(
        Path(sys.executable).with_name("belljar")
    )


def test_invalid_release_state_refuses_to_launch(modules):
    from belljar_web.installer import upgrades

    _, _, _, rt = modules
    rt.prepare()
    (rt.HOME / "active.json").write_text('{"current":"../untrusted"}')
    with pytest.raises(ValueError):
        upgrades.active()


def test_npm_ready_marker_must_be_a_regular_file(tmp_path):
    import hashlib
    import os
    import shutil

    script = Path(__file__).resolve().parents[1] / 'packaging/npm/belljar.cjs'
    shutil.copy(script, tmp_path)
    digest = hashlib.sha256(b'example').hexdigest()
    (tmp_path / 'wheel.json').write_text(json.dumps({'wheel': 'wheel.whl', 'sha256': digest}))
    (tmp_path / 'wheel.whl').write_bytes(b'example')
    base = tmp_path / '.local/share/belljar-web'
    base.mkdir(parents=True, mode=0o700)
    marker = base / 'bootstrap' / digest / 'ready'
    marker.mkdir(parents=True)
    result = subprocess.run(
        ['node', tmp_path / script.name], check=False, text=True, capture_output=True,
        env={**os.environ, 'HOME': str(tmp_path)},
    )
    assert result.returncode and 'Invalid ready marker' in result.stderr


def test_default_client_configs_enable_only_public_navigation(modules, capsys):
    cli, clients, _, _ = modules
    for name, (_, key) in clients.locations().items():
        assert cli.main(["config", "--client", name]) == 0
        raw = capsys.readouterr().out
        doc = tomllib.loads(raw) if name == "codex" else json.loads(raw)
        env = doc[key][clients.SERVER]["env"]
        assert env[config.SITE_NAVIGATE] == "1", name
        assert env[config.COMPACT] == "1"
        assert not {config.LOGIN, config.CONNECTIONS, config.HANDOFF_PAYMENT}.intersection(env)
    assert config.SITE_NAVIGATE not in clients.profile("basic")
    assert config.load(clients.profile("optimized", text_only=True)).site_navigate
    for option in ("handoff", "connections", "prompt", "payment"):
        with pytest.raises(ValueError, match="advanced"):
            clients.profile("optimized", **{option: True})


def test_reader_setup_skips_docker(modules, monkeypatch):
    cli, clients, setup, rt = modules
    monkeypatch.setattr(rt, "INSTALLED", False)
    monkeypatch.setattr(setup.shutil, "which", lambda name: None if name == "docker" else "/usr/bin/" + name)
    monkeypatch.setattr(setup.subprocess, "check_output", lambda *a, **kw: "24")
    monkeypatch.setattr(setup, "browser", lambda *a: pytest.fail("started Docker"))
    calls = []
    monkeypatch.setattr(setup, "helpers", lambda: calls.append("helpers"))
    cli._execute(cli.parser().parse_args(["setup","--prepare-only","--profile","reader","--skip-feed"]))
    assert calls == ["helpers"]
    env = clients.profile("reader")
    assert config.load(env).reader and not config.load(env).sessions
    with pytest.raises(config.ConfigError):
        config.load({**env, config.SESSIONS: "1"})


def test_reader_upgrade_preserves_mode_offline(modules, monkeypatch):
    from belljar_web.installer import upgrades
    _, _, _, rt = modules
    rt.prepare()
    done = []
    monkeypatch.setattr(upgrades, "stage", lambda v: "1.3.0-" + "a"*32)
    monkeypatch.setattr(upgrades, "prepare", lambda target, extra: done.append(tuple(extra)))
    monkeypatch.setattr(upgrades, "verify", lambda name, **kw: done.append((name, kw)))
    upgrades.update("1.3.0", reader=True)
    upgrades.rollback(reader=True)
    assert done == [("--profile", "reader"), ("1.3.0-" + "a"*32, {"reader": True}), (None, {"reader": True})]
    assert upgrades.active() is None


def test_reader_local_verification_requires_helpers_but_no_image(modules, monkeypatch):
    from belljar_web.installer import upgrades
    _, _, setup, rt = modules
    rt.prepare()
    monkeypatch.setattr(setup, "probe", lambda *a: pytest.fail("browser probe"))
    with pytest.raises(ValueError, match="helpers"):
        upgrades.check_local(reader=True)
    for name in ("node_modules/acorn/package.json", "scripts/inspect-js.mjs"):
        f = rt.WORK / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("{}")
    monkeypatch.setattr(upgrades.shutil, "which", lambda name: "/usr/bin/node" if name=="node" else None)
    upgrades.check_local(reader=True)
    with pytest.raises(ValueError, match="Browser missing"):
        upgrades.check_local()


def test_reader_failed_rollback_does_not_activate_previous(modules, monkeypatch):
    from belljar_web.installer import upgrades
    _, _, _, rt = modules
    rt.prepare()
    current = "1.2.0-" + "b" * 32
    rt.atomic(rt.HOME / "active.json", json.dumps({"current":current, "previous":None}).encode())
    with pytest.raises(ValueError, match="helpers"):
        upgrades.rollback(reader=True)
    assert upgrades.active() == current


def test_release_install_commands_match_package():
    root = Path(__file__).resolve().parents[1]
    version = json.loads((root / "server.json").read_text())["version"]
    for path in ("README.md", "docs/install.md"):
        body = (root / path).read_text()
        assert f"belljar-web=={version}" in body and f"belljar-web@{version}" in body


@pytest.mark.parametrize("interactive", [False, True])
def test_setup_requires_explicit_target(modules, monkeypatch, interactive):
    cli, _, setup, _ = modules
    monkeypatch.setattr(sys.stdin, "isatty", lambda: interactive)
    monkeypatch.setattr("builtins.input", lambda _: "")
    monkeypatch.setattr(setup, "run", lambda *a, **kw: pytest.fail("unexpected preparation"))
    with pytest.raises(ValueError, match="--client"):
        cli._execute(cli.parser().parse_args(["setup"]))


@pytest.mark.parametrize("output,status,ok", [("true", 0, True), ("false", 0, False), ("true", 1, False)])
def test_release_preflight(tmp_path, monkeypatch, output, status, ok):
    import os

    stub = tmp_path / "gh"
    stub.write_text(f"#!/bin/sh\necho {output}\nexit {status}\n")
    stub.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    result = subprocess.run(["sh", "scripts/check-release.sh"], check=False)
    assert (result.returncode == 0) == ok


def test_reinstall_preserves_dns_and_explicit_reset_allows_rollback(modules, monkeypatch):
    from belljar_web.installer import upgrades

    cli, clients, setup, rt = modules
    monkeypatch.delenv(config.DNS, raising=False)
    assert cli.main(["install", "claude", "--dns", " google "]) == 0
    assert cli.main(["install", "claude", "codex"]) == 0
    assert clients.managed_dns(["claude"]) == {"google"}
    assert clients.managed_dns(["codex"]) == {"system"}
    with pytest.raises(ValueError, match="different resolvers"):
        clients.preparation_dns()
    seen = []
    monkeypatch.setattr(setup, "run", lambda *a, **kw: seen.append(kw["dns"]))
    assert cli.main(["setup", "--client", "claude"]) == 0
    assert seen == ["google"]
    rt.atomic(rt.HOME / "active.json", b'{"current":null,"previous":"1.3.0"}')
    monkeypatch.setattr(upgrades, "verify", lambda *args, **kwargs: None)
    with pytest.raises(ValueError, match="--dns system"):
        upgrades.rollback()
    assert upgrades.active() is None
    assert cli.main(["install", "claude", "--dns", "system"]) == 0
    assert config.DNS not in (rt.HOME / "clients.json").read_text()
    upgrades.rollback()
    assert upgrades.active() == "1.3.0"
    assert cli.main(["install", "claude", "--dns", "google"]) == 1


def test_managed_dns_update_and_doctor(modules, monkeypatch):
    from belljar_web.installer import upgrades

    cli, _, _, _ = modules
    monkeypatch.delenv(config.DNS, raising=False)
    assert cli.main(["install", "claude", "--dns", "quad9"]) == 0
    seen = []
    monkeypatch.setattr(subprocess, "call", lambda cmd: seen.append(cmd[2:4]))
    assert cli.main(["doctor", "--reader"]) == 0
    monkeypatch.setattr(upgrades, "stage", lambda version: "1.4.1-" + "a"*32)
    monkeypatch.setattr(upgrades, "prepare", lambda name, args: seen.append(args))
    monkeypatch.setattr(upgrades, "verify", lambda *args, **kwargs: None)
    upgrades.update(reader=True)
    assert seen == [["--dns", "quad9"], ["--profile", "reader", "--dns", "quad9"]]
