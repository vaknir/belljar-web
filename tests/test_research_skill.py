"""Skill delivery never changes client capabilities."""

import json
import tomllib

import pytest

from belljar_web import config
from belljar_web.installer import cli, clients
from belljar_web.research_skill import research_guide


def test_print_skill_without_touching_client_state(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    assert cli.main(["skills", "get", "research"]) == 0
    assert capsys.readouterr().out == research_guide()
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("name", ["codex", "claude", "antigravity"])
@pytest.mark.parametrize("profile", ["reader", "optimized", "advanced"])
def test_skill_changes_only_guidance(name, profile, capsys):
    args = ["config", "--client", name, "--profile", profile]
    decode = tomllib.loads if name == "codex" else json.loads
    assert cli.main([*args, "--no-research-skill"]) == 0
    original = decode(capsys.readouterr().out)
    assert cli.main(args) == 0
    guided = decode(capsys.readouterr().out)
    env = guided[clients.locations()[name][1]][clients.SERVER]["env"]
    assert config.load(env).research_skill
    assert env.pop(config.RESEARCH_SKILL) == "1"
    original_env = original[clients.locations()[name][1]][clients.SERVER]["env"]
    assert not config.load(original_env).research_skill
    assert original_env.pop(config.RESEARCH_SKILL) == "0"
    assert original == guided
    assert not config.load(env).research_skill


@pytest.mark.parametrize("action", ["setup", "config", "install"])
def test_default_and_opt_out_flags(action):
    extra = ["claude"] if action == "install" else []
    for flags, expected in [([], None), (["--research-skill"], True), (["--no-research-skill"], False)]:
        args = cli.parser().parse_args([action, *extra, *flags])
        assert args.research_skill is expected
        assert config.load(clients.profile("optimized", research_skill=args.research_skill)).research_skill is (expected is not False)
    with pytest.raises(SystemExit):
        cli.parser().parse_args([action, *extra, "--research-skill", "--no-research-skill"])


def test_skill_never_enables_missing_capabilities():
    assert not config.load(clients.profile("basic")).research_skill
    with pytest.raises(config.ConfigError):
        clients.profile("basic", research_skill=True)
    with pytest.raises(config.ConfigError):
        config.load({config.READER: "1", config.RESEARCH_SKILL: "yes"})


@pytest.mark.parametrize("profile", ["reader", "optimized"])
def test_server_guidance_preserves_tools_and_policy(profile, tmp_path):
    import os
    import subprocess
    import sys

    script = """
import asyncio, json
from belljar_web.server import mcp

async def manifest():
    tools = await mcp.list_tools()
    print(json.dumps([mcp.instructions, sorted(t.name for t in tools)]))

asyncio.run(manifest())
"""
    def start(enabled):
        env = {k: v for k, v in os.environ.items() if not k.startswith(("BELLJAR_", "PHYLAX_"))}
        env.update(clients.profile(profile, research_skill=enabled))
        env["HOME"] = str(tmp_path)
        return json.loads(subprocess.check_output([sys.executable, "-c", script], env=env, timeout=30))

    original, tools = start(False)
    guided, after = start(True)
    assert original + "\n\n" + research_guide() == guided
    assert tools == after


@pytest.mark.parametrize("enabled", [False, True])
def test_generated_guide_is_compatible_with_strict_older_parsers(enabled):
    env = clients.profile("optimized", research_skill=enabled)
    assert "BELLJAR_RESEARCH_SKILL" not in env
    assert not config.RESEARCH_SKILL.startswith("BELLJAR_")
    assert config.load(env).research_skill is enabled
    legacy = {config.READER: "1", "BELLJAR_RESEARCH_SKILL": str(int(enabled))}
    assert config.load(legacy).research_skill is enabled
    with pytest.raises(config.ConfigError):
        config.load({**legacy, config.RESEARCH_SKILL: str(int(not enabled))})
