"""Regenerate (or check) the AC 3 golden: the fetch snapshot of the visibility fixture produced by the
ORIGINAL snapshot.cjs (the implementation before session mode existed), run in the pinned online image with no network.

    uv run python scripts/regenerate-snapshot-golden.py --check                  # compare, exit 1 on any difference
    uv run python scripts/regenerate-snapshot-golden.py --write                  # rewrite tests/fixtures/session/visibility.expected.html
    uv run python scripts/regenerate-snapshot-golden.py --check --from-git REV   # take the baseline source from a git revision

The baseline source is committed as tests/fixtures/session/baseline_snapshot.cjs, so a checkout without the old
history (a shallow or squashed clone) can run this. `--from-git REV` reads `sandbox/snapshot.cjs` from that revision
instead; use it when you want to prove the committed copy is the real baseline.

The golden must only ever come from the baseline implementation, never from the current snapshot.cjs: the
point of AC 3 is that `fetch` output did not change. Needs Docker and `state/online-image.txt`.
"""

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASELINE_SOURCE = ROOT / "tests/fixtures/session/baseline_snapshot.cjs"
FIXTURE = ROOT / "tests/fixtures/session/visibility.html"
GOLDEN = ROOT / "tests/fixtures/session/visibility.expected.html"
USAGE = __doc__

RUNNER = r"""
const fs = require('node:fs');
const {chromium} = require('/opt/app/node_modules/patchright');
const {snapshotPage} = require('/baseline/snapshot.cjs');
(async () => {
  const browser = await chromium.launch({headless: true, chromiumSandbox: true});
  const context = await browser.newContext({serviceWorkers: 'block', acceptDownloads: false, permissions: []});
  await context.route('**/*', route => route.request().url() === 'https://www.fixture.test/visibility.html'
    ? route.fulfill({status: 200, contentType: 'text/html; charset=utf-8', body: fs.readFileSync('/fixture/visibility.html')})
    : route.abort());
  const page = await context.newPage();
  await page.goto('https://www.fixture.test/visibility.html', {waitUntil: 'load'});
  process.stdout.write(await page.evaluate(snapshotPage));
  await browser.close();
})();
"""


def baseline_source(rev: str | None) -> str:
    """The baseline snapshot.cjs: the committed copy, or `git show REV:sandbox/snapshot.cjs` when a revision is given."""
    if rev is None:
        return BASELINE_SOURCE.read_text()
    result = subprocess.run(["git", "show", f"{rev}:sandbox/snapshot.cjs"], cwd=ROOT, check=False,
                            capture_output=True, text=True)
    if result.returncode != 0:
        sys.exit(f"git show {rev}:sandbox/snapshot.cjs failed: {result.stderr.strip()[-300:]}")
    return result.stdout


def baseline_snapshot_html(rev: str | None) -> str:
    image = (ROOT / "state/online-image.txt").read_text().strip()
    source = baseline_source(rev)
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        (directory / "snapshot.cjs").write_text(source)
        (directory / "runner.cjs").write_text(RUNNER)
        result = subprocess.run(
            ["docker", "run", "--rm", "--network=none", "--read-only", "--cap-drop=ALL",
             "--security-opt=no-new-privileges:true", "--security-opt=seccomp=" + str(ROOT / "sandbox/seccomp.json"),
             "--user=pwuser", "--shm-size=128m", "--tmpfs=/tmp:rw,nosuid,nodev,size=192m",
             "-v", f"{directory}:/baseline:ro", "-v", f"{FIXTURE.parent}:/fixture:ro",
             "--entrypoint", "node", image, "/baseline/runner.cjs"],
            capture_output=True, text=True, check=False)
    if result.returncode != 0:
        sys.exit("baseline run failed: " + result.stderr[-500:])
    return result.stdout


def parse(argv):
    """(mode, rev): mode is "--check" or "--write"; rev is the --from-git revision or None. Exits with the usage text."""
    args = list(argv)
    rev = None
    if "--from-git" in args:
        index = args.index("--from-git")
        if index + 1 >= len(args) or args[index + 1].startswith("-"):
            sys.exit(USAGE)
        rev = args[index + 1]
        del args[index:index + 2]
    if args not in (["--check"], ["--write"]):
        sys.exit(USAGE)
    return args[0], rev


def main(argv):
    mode, rev = parse(argv)
    html = baseline_snapshot_html(rev)
    origin = f"git revision {rev}" if rev else "the committed baseline_snapshot.cjs"
    if mode == "--write":
        GOLDEN.write_text(html)
        print(f"wrote {GOLDEN} ({len(html)} bytes) from {origin}")
        return
    if html != GOLDEN.read_text():
        sys.exit("golden differs from the baseline implementation's output")
    print(f"golden matches {origin} ({len(html)} bytes)")


if __name__ == "__main__":
    main(sys.argv[1:])
