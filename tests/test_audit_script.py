"""scripts/audit.py against made-up advisories: no network, and nothing is written outside the temporary directory."""

import importlib.metadata
import io
import json
import runpy
import shutil
import subprocess
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "audit.py"


@pytest.fixture
def audit(tmp_path, monkeypatch):
    (tmp_path / "scripts").mkdir()
    script = shutil.copy(SCRIPT, tmp_path / "scripts")
    monkeypatch.setattr(subprocess, "run", lambda *_, **__: SimpleNamespace(returncode=0, stdout="{}"))

    def run(installed, *ranges):
        advisory = {"ghsa_id": "GHSA-test", "html_url": "https://example.com/", "vulnerabilities": [
            {"package": {"name": "fastmcp"}, "vulnerable_version_range": r} for r in ranges]}
        monkeypatch.setattr(importlib.metadata, "version", lambda _: installed)
        monkeypatch.setattr(urllib.request, "urlopen", lambda *_, **__: io.BytesIO(json.dumps([advisory]).encode()))
        runpy.run_path(script)

    return run


@pytest.mark.parametrize("installed, ranges", [
    ("4.2.11", ["= 4.2.11", "= 3.4.17"]),
    ("4.2.11", ["= 3.4.17", "= 4.2.11"]),
    ("4.2.11", ["=4.2.11"]),
    ("4.2.11", ["== 4.2.11"]),
    ("4.2.11", ["= 3.4.17 || = 4.2.11"]),
    ("4.2.11", [">= 4.0.0a1, < 4.2.12"]),
    ("4.2.11", ["<= 4.2.11"]),
    ("4.2.11", [""]),
])
def test_an_affected_version_fails_the_audit(audit, installed, ranges):
    with pytest.raises(SystemExit, match="Audit failed"):
        audit(installed, *ranges)


@pytest.mark.parametrize("ranges", [["= 4.2.11", "= 3.4.17"], ["< 4.2.12"], [">= 4.0.0a1, < 4.2.12"], ["<= 4.2.11"]])
def test_a_fixed_version_passes(audit, ranges, capsys):
    audit("4.2.12", *ranges)
    assert "no known vulnerabilities" in capsys.readouterr().out


@pytest.mark.parametrize("unreadable", ["4.2.11", "all versions", "=> 4.2.11", None])
def test_a_range_that_cannot_be_read_never_passes(audit, unreadable):
    with pytest.raises(Exception):  # noqa: B017 - any failure stops the audit; passing would be the bug
        audit("4.2.12", unreadable)
