"""Tests for scripts/doctor.py."""

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from belljar_web import config

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("doctor", ROOT / "scripts" / "doctor.py")
doctor = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules["doctor"] = doctor
SPEC.loader.exec_module(doctor)


def generated_env(tmp_path, **kwargs):
    return doctor.build_mcp_config(root=tmp_path, **kwargs)["mcpServers"]["belljar_web"]["env"]


def test_build_mcp_config_defaults_to_safe_shipping_posture(tmp_path):
    env = generated_env(tmp_path)
    assert env == {"PATH": env["PATH"], "BELLJAR_SESSIONS": "0"}
    assert config.load(env) == config.Settings()


@pytest.mark.parametrize("kwargs,login", [
    ({"sessions": True}, None), ({"handoff": True}, "handoff"), ({"secret_prompt": True}, "prompt"),
    ({"handoff": True, "secret_prompt": True}, "prompt,handoff"), ({"secret_dir": "/private/secrets"}, None),
])
def test_every_generated_config_is_one_the_server_accepts(tmp_path, kwargs, login):
    env = generated_env(tmp_path, **kwargs)
    assert env["BELLJAR_SESSIONS"] == "1" and env.get("BELLJAR_LOGIN") == login
    assert env.get("BELLJAR_SECRET_DIR") == kwargs.get("secret_dir")
    settings = config.load(env, platform="darwin")
    assert settings.sessions and settings.login_handoff == bool(kwargs.get("handoff"))
    assert settings.login_prompt == bool(kwargs.get("secret_prompt"))
    assert doctor.check_generated_config(env, platform="darwin").status == "ok"


def test_a_generated_config_the_server_would_refuse_is_reported(tmp_path):
    result = doctor.check_generated_config(generated_env(tmp_path, secret_prompt=True), platform="linux")
    assert result.status == "fail" and "BELLJAR_LOGIN" in result.detail
    result = doctor.check_generated_config(generated_env(tmp_path, secret_dir="relative"), platform="darwin")
    assert result.status == "fail" and "BELLJAR_SECRET_DIR" in result.detail


def test_check_settings_reports_old_and_unknown_names_without_values():
    assert doctor.check_settings({"PATH": "/bin"}).status == "ok"
    result = doctor.check_settings({"BELLJAR_LOGIN": "SENTINEL", "BELLJAR_SESIONS": "1"})
    assert result.status == "fail" and result.name == "settings"
    assert "BELLJAR_LOGIN" in result.detail and "BELLJAR_SESSIONS" in result.detail and "BELLJAR_SESIONS" in result.detail
    assert "SENTINEL" not in result.detail + (result.hint or "")


def test_doctor_reports_bad_settings_instead_of_crashing(monkeypatch, capsys):
    """The other checks still run; the exit code says it failed."""
    monkeypatch.setenv("BELLJAR_SESIONS", "1")
    monkeypatch.setattr(doctor, "check_docker", lambda root: [])
    monkeypatch.setattr(doctor, "check_searxng", lambda: doctor.CheckResult("searxng", "ok", "stubbed"))
    assert doctor.main(["--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    by_name = {c["name"]: c for c in report["checks"]}
    assert by_name["settings"]["status"] == "fail" and "BELLJAR_SESIONS" in by_name["settings"]["detail"]
    assert by_name["python"]["status"] == "ok" and "public_suffix_list" in by_name


def test_check_secret_dir_validates_ownership_and_mode(tmp_path):
    assert doctor.check_secret_dir({}).status == "ok"
    assert doctor.check_secret_dir({"BELLJAR_SECRET_DIR": "relative"}).status == "fail"

    bad_dir = tmp_path / "open"
    bad_dir.mkdir(mode=0o755)
    os.chmod(bad_dir, 0o755)
    assert doctor.check_secret_dir({"BELLJAR_SECRET_DIR": str(bad_dir)}).status == "fail"

    good_dir = tmp_path / "private"
    good_dir.mkdir(mode=0o700)
    os.chmod(good_dir, 0o700)
    assert doctor.check_secret_dir({"BELLJAR_SECRET_DIR": str(good_dir)}).status == "ok"


def test_check_retire_feed_handles_missing_and_fresh(tmp_path):
    assert doctor.check_retire_feed(tmp_path).status == "warn"
    state = tmp_path / "state"
    state.mkdir()
    (state / "retire-feed.json").write_text(json.dumps({"fetched_at": "2026-11-22T00:00:00+00:00"}))
    from datetime import UTC, datetime

    now = datetime(2026, 11, 23, 12, 0, tzinfo=UTC).timestamp()
    assert doctor.check_retire_feed(tmp_path, now=now).status == "ok"
    assert doctor.check_retire_feed(tmp_path, now=now + 8 * 86400).status == "warn"


def test_reader_doctor_skips_browser_and_generates_static_config(monkeypatch, capsys):
    monkeypatch.setattr(doctor, "check_docker", lambda *a: pytest.fail("Docker probe"))
    monkeypatch.setattr(doctor, "check_searxng", lambda: pytest.fail("search probe"))
    doctor.main(["--reader", "--json"])
    report = json.loads(capsys.readouterr().out)
    env = report["mcp_config"]["mcpServers"]["belljar_web"]["env"]
    assert config.load(env).reader and not config.load(env).sessions
    assert not {"docker","sandbox_image","searxng"} & {c["name"] for c in report["checks"]}


@pytest.mark.parametrize("pin,error", [(b"\xff\xfe\x00bad", None), (b"\x00\x00", ValueError), (b"sha256:0", subprocess.TimeoutExpired)])
def test_doctor_reports_an_image_it_cannot_check(monkeypatch, tmp_path, pin, error):
    """It is the first step when something fails, so it must not fail itself."""
    def run(command, **options):
        if command[1] == "image":
            raise error("bad") if error is ValueError else error(command, 8)
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(doctor.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(doctor.subprocess, "run", run)
    (tmp_path / "state").mkdir()
    (tmp_path / "state/online-image.txt").write_bytes(pin)
    checks = {check.name: check for check in doctor.check_docker(tmp_path)}
    assert checks["docker"].status == "ok" and checks["sandbox_image"].status == "fail" and checks["sandbox_image"].hint
