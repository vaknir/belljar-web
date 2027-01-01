"""Environment health check and MCP config generator for Belljar Web.

Run:
    uv run python scripts/doctor.py
    uv run python scripts/doctor.py --sessions --handoff
    uv run python scripts/doctor.py --json
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from belljar_web import config, guards, runtime
from belljar_web.session_limits import PROTOCOL_VERSION


@dataclass(frozen=True)
class CheckResult:
    name: str
    status: str  # "ok" | "warn" | "fail"
    detail: str
    hint: str | None = None


def check_python() -> CheckResult:
    ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    if (sys.version_info.major, sys.version_info.minor) >= (3, 12):
        return CheckResult("python", "ok", f"Python {ver}")
    return CheckResult("python", "fail", f"Python {ver} (< 3.12)", "Install Python 3.12+ and run `uv sync --frozen`.")


def check_node() -> CheckResult:
    node = shutil.which("node")
    if not node:
        return CheckResult("node", "fail", "node not found on PATH", "Install Node.js (24 recommended) and ensure `node` is on PATH.")
    try:
        out = subprocess.run([node, "--version"], capture_output=True, text=True, timeout=5, check=True)
        version = out.stdout.strip()
        if int(version.lstrip("v").split(".")[0]) < 20:
            return CheckResult("node", "fail", f"{version} ({node}) is older than 20", "Install Node.js 20 or newer (24 recommended).")
        return CheckResult("node", "ok", f"{version} ({node})")
    except (OSError, ValueError, subprocess.SubprocessError):
        return CheckResult("node", "fail", f"node failed at {node}", "Reinstall Node.js or fix PATH.")


def check_psl(root: Path = ROOT) -> CheckResult:
    try:
        psl = guards.load_psl(root / "data")
        return CheckResult("public_suffix_list", "ok", f"Verified pinned PSL ({psl.rule_count} rules)")
    except guards.PslUnavailable as exc:
        return CheckResult("public_suffix_list", "fail", str(exc), "Restore `data/` from git or run `uv run python scripts/update-feeds.py psl`.")


def check_retire_feed(root: Path = ROOT, *, now: float | None = None) -> CheckResult:
    feed_path = (runtime.WORK if root == ROOT else root) / "state" / "retire-feed.json"
    if not feed_path.exists():
        return CheckResult(
            "retire_feed",
            "warn",
            "state/retire-feed.json missing (affects fetch(render=False) static JS audit)",
            "Run `uv run python scripts/update-feeds.py retire`.",
        )
    try:
        data = json.loads(feed_path.read_text(encoding="utf-8"))
        fetched_at = data.get("fetched_at", "")
        from datetime import datetime

        ts = datetime.fromisoformat(fetched_at).timestamp()
        age_days = ((time.time() if now is None else now) - ts) / 86400
        if 0 <= age_days < 7:
            return CheckResult("retire_feed", "ok", f"Fresh ({age_days:.1f}d old)")
        return CheckResult(
            "retire_feed",
            "warn",
            f"Stale ({age_days:.1f}d old; limit is 7d)",
            "Run `uv run python scripts/update-feeds.py retire`.",
        )
    except (OSError, ValueError, TypeError):
        return CheckResult("retire_feed", "warn", "Unreadable state/retire-feed.json", "Run `uv run python scripts/update-feeds.py retire`.")


def check_docker(root: Path = ROOT) -> list[CheckResult]:
    docker = shutil.which("docker")
    if not docker:
        return [CheckResult("docker", "fail", "docker CLI not found on PATH", "Install Docker Desktop / Docker Engine.")]
    try:
        info = subprocess.run([docker, "info"], capture_output=True, text=True, timeout=8, check=False)
    except (OSError, subprocess.SubprocessError):
        return [CheckResult("docker", "fail", "docker info failed", "Start Docker Desktop / the Docker daemon.")]
    if info.returncode != 0:
        return [CheckResult("docker", "fail", "Docker daemon is not running", "Start Docker Desktop / the Docker daemon and retry.")]

    results = [CheckResult("docker", "ok", f"Daemon reachable ({docker})")]
    image_file = (runtime.WORK if root == ROOT else root) / "state" / "online-image.txt"
    if not image_file.exists():
        results.append(CheckResult("sandbox_image", "fail", "state/online-image.txt missing", "Run `sh scripts/setup-render.sh && sh scripts/setup-online.sh`."))
        return results
    try:
        image = image_file.read_text(encoding="utf-8").strip()
        inspect = subprocess.run([docker, "image", "inspect", image, "--format", "{{.Id}}"], capture_output=True, text=True, timeout=8, check=False)
    except (OSError, ValueError, subprocess.SubprocessError):   # a damaged file, or a Docker that does not answer
        results.append(CheckResult("sandbox_image", "fail", "The pinned image could not be checked", "Run `sh scripts/setup-online.sh`."))
        return results
    if inspect.returncode != 0 or inspect.stdout.strip() != image:
        results.append(CheckResult("sandbox_image", "fail", f"Pinned image {image[:19]}... not present locally", "Run `sh scripts/setup-online.sh`."))
    else:
        results.append(CheckResult("sandbox_image", "ok", f"Pinned image ready ({image[:19]}..., protocol v{PROTOCOL_VERSION})"))
    return results


def check_searxng(host: str = "127.0.0.1", port: int = 9727) -> CheckResult:
    try:
        with socket.create_connection((host, port), timeout=1.5):
            return CheckResult("searxng", "ok", f"Listening on {host}:{port}")
    except OSError:
        return CheckResult(
            "searxng",
            "warn",
            f"Not reachable on {host}:{port} (web_search unavailable)",
            "Run `uv run python scripts/setup-search.py` and `docker compose up -d`.",
        )


def _settings_result(name: str, ok: str, hint: str, env, platform) -> CheckResult:
    try:
        config.load(env, platform=platform)
    except config.ConfigError as exc:
        return CheckResult(name, "fail", "; ".join(f"{variable}: {reason}" for variable, reason in exc.problems), hint)
    return CheckResult(name, "ok", ok)


def check_settings(env: dict[str, str] | None = None, *, platform: str | None = None) -> CheckResult:
    """The BELLJAR_* settings of THIS environment, judged by the same code the server runs at start (no values shown)."""
    return _settings_result(
        "settings", "BELLJAR_* settings in this environment are valid",
        "The server will not start with these. Fix or delete them here and in your MCP client's `env` block, "
        "which doctor cannot see.", env, platform)


def check_generated_config(env: dict[str, str], *, platform: str | None = None) -> CheckResult:
    return _settings_result("recommended_config", "The config below is one the server accepts",
                            "Change the doctor options: the server would refuse the config below.", env, platform)


def check_secret_dir(env: dict[str, str] | None = None) -> CheckResult:
    source = os.environ if env is None else env
    raw = source.get(config.SECRET_DIR)
    if not raw:
        return CheckResult("secret_dir", "ok", "BELLJAR_SECRET_DIR unset (type_secret off)")
    path = Path(raw)
    if not path.is_absolute():
        return CheckResult("secret_dir", "fail", "BELLJAR_SECRET_DIR must be an absolute path", "Use an absolute 0700 directory not writable by the agent.")
    try:
        st = os.lstat(path)
    except OSError:
        return CheckResult("secret_dir", "fail", f"{raw} does not exist", "Create it with `mkdir -m 0700` outside the agent's writable workspace.")
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or (stat.S_IMODE(st.st_mode) & 0o077):
        return CheckResult("secret_dir", "fail", f"{raw} must be an owner-only (0700) real directory", "Run `chmod 0700` and ensure it is not a symlink.")
    return CheckResult("secret_dir", "ok", f"Owner-only 0700 directory ({raw})")


def build_mcp_config(
    *,
    root: Path = ROOT,
    sessions: bool = False,
    handoff: bool = False,
    secret_prompt: bool = False,
    secret_dir: str | None = None,
) -> dict:
    venv_bin = root / ".venv" / "bin" / "belljar-web-mcp"
    command = str(Path(sys.executable).with_name("belljar-web-mcp")) if runtime.INSTALLED else str(venv_bin if venv_bin.exists() else (shutil.which("belljar-web-mcp") or venv_bin))
    path_dirs: list[str] = []
    for exe in ("node", "docker"):
        found = shutil.which(exe)
        if found:
            parent = str(Path(found).parent)
            if parent not in path_dirs:
                path_dirs.append(parent)
    for fallback in ("/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"):
        if fallback not in path_dirs:
            path_dirs.append(fallback)
    login = [method for method, wanted in ((config.LOGIN_PROMPT, secret_prompt), (config.LOGIN_HANDOFF, handoff)) if wanted]
    env = {
        "PATH": ":".join(path_dirs),
        config.SESSIONS: "1" if (sessions or login or secret_dir) else "0",
    }
    if login:
        env[config.LOGIN] = ",".join(login)
    if secret_dir:
        env[config.SECRET_DIR] = secret_dir
    return {"mcpServers": {"belljar_web": {"command": command, "args": [], "env": env}}}


def run_checks(root: Path = ROOT, *, reader: bool = False) -> list[CheckResult]:
    node = check_node()
    # The reader works without Node.js. Only its script inspection is off, and with it the two parts that serve it.
    inspection = not reader or node.status == "ok"
    # Not --prepare-only: the client entry holds the PATH, and it was written without the folder of this Node.js.
    again = "belljar setup --profile reader --client <your client> again with the same options and restart the client."
    if not inspection:
        node = replace(node, status="warn", detail=f"{node.detail}. Script inspection is off, reading works",
                       hint=f"Optional: install Node.js 20 or newer, then run {again}")
    results = [
        check_settings(),
        check_python(),
        node,
        check_psl(root),
        *([check_retire_feed(root)] if inspection else []),
        *([] if reader else [*check_docker(root), check_searxng()]),
        check_secret_dir(),
    ]
    if runtime.INSTALLED:
        if inspection and not (runtime.WORK / "node_modules/acorn/package.json").is_file():
            results.append(CheckResult("helpers", "warn" if reader else "fail", "JS helpers missing", "Run belljar setup."))
        for index, check in enumerate(results):
            if check.name in {"retire_feed","sandbox_image","searxng"} and check.hint:
                results[index] = replace(check, hint="Run belljar setup" + (" --search" if check.name == "searxng" else ""))
    if reader:
        helpers = any(check.name == "helpers" for check in results)
        results = [replace(check, hint=f"Run {again}" if helpers else "Run belljar setup --profile reader --prepare-only")
                   if check.hint and check.name in {"helpers", "retire_feed"} else check for check in results]
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check Belljar Web dependencies and print a ready-to-paste MCP config.")
    parser.add_argument("--reader", action="store_true", help="Check the Docker-free static reader")
    parser.add_argument("--sessions", action="store_true", help="Set BELLJAR_SESSIONS=1 in the generated config")
    parser.add_argument("--handoff", action="store_true", help="Add `handoff` to BELLJAR_LOGIN (implies --sessions)")
    parser.add_argument("--secret-prompt", action="store_true", help="Add `prompt` (macOS) to BELLJAR_LOGIN (implies --sessions)")
    parser.add_argument("--secret-dir", default=None, help="Set BELLJAR_SECRET_DIR in the generated config (implies --sessions)")
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    parser.add_argument("--dns")
    args = parser.parse_args(argv)

    generated = build_mcp_config(
        sessions=args.sessions,
        handoff=args.handoff,
        secret_prompt=args.secret_prompt,
        secret_dir=args.secret_dir,
    )
    env = generated["mcpServers"]["belljar_web"]["env"]
    if args.dns:
        env[config.DNS] = args.dns
    if args.reader:
        env[config.READER] = "1"
    checks = run_checks(reader=True) if args.reader else run_checks()
    checks = [*checks, check_generated_config(env)]
    failed = any(c.status == "fail" for c in checks)

    if args.json:
        print(json.dumps({"ok": not failed, "checks": [asdict(c) for c in checks], "mcp_config": generated}, indent=2))
        return 1 if failed else 0

    icons = {"ok": "OK  ", "warn": "WARN", "fail": "FAIL"}
    print("Belljar Web Doctor\n-----------------")
    for c in checks:
        print(f"[{icons[c.status]}] {c.name}: {c.detail}")
        if c.hint and c.status != "ok":
            print(f"       fix: {c.hint}")
    print("\nRecommended MCP client config:")
    print(json.dumps(generated, indent=2))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
