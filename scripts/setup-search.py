"""Pin the already-pulled official image and write a local session secret without printing it."""
import json
import os
import secrets
import subprocess
from pathlib import Path

root = Path(__file__).resolve().parents[1]
destination = root / ".env"
if destination.exists():
    raise SystemExit("Existing .env retained; edit deliberately to update the pinned image")
result = subprocess.run(
    ["docker", "image", "inspect", "ghcr.io/searxng/searxng:latest"],
    check=True, capture_output=True, text=True,
)
image = json.loads(result.stdout)[0]["RepoDigests"][0]
fd = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
with os.fdopen(fd, "w") as f:
    f.write(f"SEARXNG_IMAGE={image}\nSEARXNG_SECRET={secrets.token_hex(32)}\n")
print("Pinned official SearXNG image and created owner-only .env")
