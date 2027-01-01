"""Reproducible dependency audit. Unknown/incomplete checks fail instead of claiming clean."""

import importlib.metadata
import json
import re
import shutil
import subprocess
import sys
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

from packaging.specifiers import SpecifierSet

root = Path(__file__).resolve().parents[1]
out = root / "audits"
out.mkdir(exist_ok=True)
version = importlib.metadata.version("fastmcp")
request = urllib.request.Request(
    "https://api.github.com/repos/PrefectHQ/fastmcp/security-advisories?per_page=100",
    headers={"Accept": "application/vnd.github+json", "User-Agent": "belljar-web-dependency-audit"},
)
with urllib.request.urlopen(request, timeout=20) as response:
    advisories = json.load(response)


def affects(advisory_range, installed):
    """Is the installed version in the advisory's range? A range that cannot be read raises, so the audit fails."""
    python_range = re.sub(r"(?<![<>=!~])=(?!=)", "==", advisory_range)  # GitHub writes one exact version as "= 1.2.3"
    return any(SpecifierSet(part.strip()).contains(installed, prereleases=True) for part in python_range.split("||"))


checks = []
for advisory in advisories:
    for item in advisory.get("vulnerabilities", []):
        package = item.get("package", {}).get("name")
        if package not in {"fastmcp", "fastmcp-slim"}:
            continue
        ranges = item["vulnerable_version_range"]
        affected = affects(ranges, version)
        checks.append({"id": advisory["ghsa_id"], "cve": advisory.get("cve_id"),
                       "package": package, "range": ranges, "affected": affected,
                       "url": advisory["html_url"]})
report = {"checked_at": datetime.now(UTC).isoformat(), "fastmcp_version": version,
          "advisories_reviewed": len(advisories), "affected": [x for x in checks if x["affected"]],
          "checks": checks, "scope": "Known published advisories only; not proof of no vulnerabilities"}
(out / "fastmcp-advisories.json").write_text(json.dumps(report, indent=2))
# A relative --output-file with cwd=root keeps the absolute checkout path out of the file's header comment.
subprocess.run(["uv", "export", "--frozen", "--no-emit-project", "--no-hashes",
                "--output-file", "audits/requirements.txt"], check=True, stdout=subprocess.DEVNULL, cwd=root)
pip_audit = shutil.which("pip-audit") or str(Path(sys.executable).with_name("pip-audit"))
py = subprocess.run([pip_audit, "--disable-pip", "--no-deps", "-r",
                     str(out / "requirements.txt"), "-f", "json", "-o", str(out / "python.json")], check=False)
node = subprocess.run(["npm", "audit", "--json"], capture_output=True, text=True, check=False)
(out / "node.json").write_text(node.stdout)
print(f"FastMCP {version}: {len(advisories)} published advisories checked; affected={len(report['affected'])}")
if report["affected"] or py.returncode or node.returncode:
    raise SystemExit("Audit failed or incomplete; inspect audits/ before use")
print("Python and Node audits: no known vulnerabilities found")
