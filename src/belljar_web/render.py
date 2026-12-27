"""Offline JavaScript rendering in an ephemeral, networkless Chromium sandbox."""

import asyncio
import json
import re
import uuid

from bs4 import BeautifulSoup

from .analysis import inspect, to_markdown
from .headers import USER_AGENT
from .network import fetch
from .runtime import INSTALLED, ROOT, WORK


async def render(url):
    image_file = (WORK if INSTALLED else ROOT) / "state" / "render-image.txt"
    if not image_file.exists():
        return {"status": "unavailable", "reason": "Run scripts/setup-render.sh to build the sandbox"}
    image = image_file.read_text().strip()
    if not image.startswith("sha256:") or len(image) != 71:
        return {"status": "blocked", "reason": "Invalid pinned renderer image"}
    final_url, html, headers = await fetch(url)
    report = await inspect(final_url, html, headers, include_sources=True)
    scripts = report.pop("_render_scripts")
    if report["decision"] != "sandbox_eligible":
        return {"status": "blocked", "reason": "Rendering denied by passive security gate", "security": report}
    soup = BeautifulSoup(html, "html.parser")
    nodes = soup.find_all("script")
    for script in scripts:
        node = nodes[script["index"]]
        node.attrs.pop("src", None)
        node.attrs.pop("integrity", None)
        # Fetched JS is data, not HTML: it must not break out of the script element.
        node.string = re.sub(r"</script", r"<\\/script", script["source"], flags=re.IGNORECASE)
    for node in soup.find_all(True):
        for key in list(node.attrs):
            if key.lower().startswith("on"):
                del node.attrs[key]
    # Nothing may fetch resources. Offline rendering can hydrate embedded page state, but
    # pages requiring live API requests will be incomplete by design.
    for node in soup(["iframe", "object", "embed", "link", "img"]):
        node.decompose()
    name = "belljar-web-render-" + uuid.uuid4().hex
    command = ["docker", "run", "--rm", "-i", "--name", name,
               "--network=none", "--read-only", "--cap-drop=ALL",
               "--security-opt=no-new-privileges:true",
               "--security-opt=seccomp=" + str(ROOT / "sandbox" / "seccomp.json"),
               "--user=pwuser", "--memory=768m", "--memory-swap=768m", "--cpus=2", "--pids-limit=256",
               "--log-driver=none", "--shm-size=128m", "--tmpfs=/tmp:rw,nosuid,nodev,size=128m", image]
    proc = await asyncio.create_subprocess_exec(
        *command, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        output, _ = await asyncio.wait_for(proc.communicate(json.dumps({
            "html": str(soup), "userAgent": USER_AGENT
        }).encode()), 25)
        if proc.returncode:
            return {"status": "unavailable", "reason": "Sandbox failed; no unsandboxed fallback"}
        data = json.loads(output)
        return {"status": "ok", "source_url": final_url, "trust": "untrusted_web_data",
                "rendering": "offline_network_disabled", "live_api_content_unavailable": True,
                "security": report, **to_markdown(data["html"], final_url)}
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
        cleanup = await asyncio.create_subprocess_exec(
            "docker", "rm", "-f", name, stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await cleanup.wait()
