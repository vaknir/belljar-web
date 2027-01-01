# Running from source

Prerequisites: **Docker** (with the `docker compose` plugin), **[uv](https://docs.astral.sh/uv/)**, **Node.js** (CI uses 24) with
npm. Python 3.12.14+ or 3.13.15+ is provided by uv (an old uv may not know these releases: update it first, `uv self update`). Several GB of disk for the browser base image and the built images.

```sh
git clone https://github.com/vaknir/belljar-web.git     # or unpack a release archive
cd belljar-web

uv sync --frozen                    # Python environment from uv.lock
npm ci --ignore-scripts             # Node dependencies from the lockfile, no lifecycle scripts

# RetireJS vulnerability feed for the static fetch path (written to state/, which is git-ignored)
uv run python scripts/update-feeds.py retire

# Browser images. setup-render.sh pulls the Playwright base image by its tag and records the digest it resolved to in
# state/render-base.txt (it also builds the legacy renderer image); setup-online.sh builds the
# browser image `fetch` uses and records its immutable ID in state/online-image.txt.
sh scripts/setup-render.sh
sh scripts/setup-online.sh

# Optional: local search for web_search (first-time setup only; refuses to overwrite an existing .env)
docker pull ghcr.io/searxng/searxng:latest
uv run python scripts/setup-search.py
docker compose up -d                # listens on 127.0.0.1:9727 only
```

Notes:

- The image builds need the internet. Browsing afterwards uses only the guarded relay. npm lifecycle scripts are never run.
- **`data/` is committed, not downloaded.** It holds the Public Suffix List and its SHA-256 pin. Do not run
  `scripts/update-feeds.py` with no argument on a fresh checkout: that also re-fetches the list and rewrites the committed
  files. Update it deliberately with `uv run python scripts/update-feeds.py psl`, review the diff, and commit it.
- After pulling new code, rebuild the image (`sh scripts/setup-online.sh`): a stale image makes session mode refuse to start.
- Without SearXNG, `fetch` works and `web_search` returns `unavailable`.

Check the install (no Docker needed for this step):

```sh
uv run python scripts/list-tools.py          # prints: fetch, web_search
uv run pytest -q                             # offline suite
```

The server is the executable `.venv/bin/belljar-web-mcp` (stdio). You normally do not start it by hand: your MCP client does.

To connect a client, run `.venv/bin/belljar install codex` from the checkout and restart Codex.
Replace `codex` with your [client name](install.md#clients-and-profiles). Use `.venv/bin/belljar`
for the [profile commands](../README.md#configuration) in a checkout.

# Development

```sh
uv run pytest -q                       # offline suite: no Docker, no network (gated tests are skipped)
uv run ruff check src tests scripts    # lint
node --test tests/*.test.cjs           # container-side logic: guards, snapshot v2, relay, handoff viewer
```

### Fast feedback for agents and contributors

In a clean checkout or restricted runner, check prerequisites before a full pass.
The probe binds an ephemeral loopback port and runs the local inspector against a
literal snippet. It downloads nothing and does not enable any test gates.

```sh
uv run --frozen python scripts/check-offline.py && uv run --frozen pytest -q
```

During edits, rerun the smallest suite covering the change, then expand to adjacent
tests. For example, for extraction and layout changes run

```sh
uv run --frozen pytest -q -x --tb=short tests/test_compact.py tests/test_snapshot_v3.py
```

Keep the pytest exit status. A pipeline ending in `tail` can report success when
pytest failed. For a short agent transcript, use `--tb=short` or capture the result
in a private temporary file and return the original status (Bash or Zsh).

```sh
(
  log=$(mktemp) || exit 1
  trap 'rm -f "$log"' EXIT
  test_rc=0
  uv run --frozen pytest -q --tb=short >"$log" 2>&1 || test_rc=$?
  tail -n 25 "$log"
  exit "$test_rc"
)
```

Use a failing node ID for the next iteration. Share the failing test name and short
trace with other agents so they can reproduce it without replaying the suite.
Have one agent run the full checks above on the final combined tree. Rerun if that
tree changes. Keep the Docker and live checks below separate.

Tests are gated by environment variables so the default run is hermetic:

| Gate | Needs | Runs |
|---|---|---|
| none | nothing | unit tests, flag-off byte-identity pins, guards, parsers |
| `BELLJAR_TEST_DOCKER=1` | Docker and the built images | snapshot comparisons, offline rendering, session memory checks and browser isolation tests |
| `BELLJAR_TEST_ONLINE=1` | Docker, the online image, the internet for some tests | real-container browser and session end-to-end suites (mostly local fixtures served inside the container). Run them with `BELLJAR_TEST_DOCKER=1` and **not next to another live session**: they assert global container counts |
| `BELLJAR_TEST_CHROME=/path/to/chrome` | a local Chrome | `tests/test_handoff_browser.py`: the viewer page in a real browser |

```sh
BELLJAR_TEST_DOCKER=1 uv run pytest -q
BELLJAR_TEST_ONLINE=1 BELLJAR_TEST_DOCKER=1 uv run pytest -q tests/test_online.py tests/test_session_e2e.py
```

CI runs the offline suite on both Python versions. Four independent runners share the Docker tests.
To reproduce a single runner, use its number from the job name, for example
`BELLJAR_TEST_DOCKER=1 uv run pytest -q --docker-shard=2/4 --durations=10`.
Use `--docker-shard=1/1` to run all Docker-only tests locally. Each runner needs its own Docker daemon
because some tests count containers. A skipped test or an empty partition fails the Docker job.

New Docker tests should request the `docker_required` fixture directly or through a shared fixture.
Use `pytestmark = pytest.mark.usefixtures('docker_required')` for an entire module.

**What to run when.** Match the run to the change, above all when several coding agents or checkouts share one machine:

| Moment | Run | Cost on an 11-core laptop |
|---|---|---|
| While editing | the test files that cover the change, e.g. `uv run pytest -q tests/test_guards.py`; for a failure, `uv run pytest -q --lf` | seconds |
| `sandbox/*.cjs` changed | `node --test tests/<file>.test.cjs` for that module | seconds |
| Once, before pushing | the whole offline suite, lint and all node tests | about 2.5 minutes, 100 s of CPU and 1 GB of memory |
| Once, before pushing, if `sandbox/`, `package*.json` or a Dockerfile changed | the Docker tests, or leave them to CI, which runs them on four separate machines | 10 minutes or more, and up to 2 GB per browser container |

Do not repeat a full run to look at its output again: write it to a file (`uv run pytest -q > /tmp/belljar-tests.log 2>&1`)
and read that. Run one Docker suite, security evaluation (`python -m evals.security`) or image build at a time per machine.
They share one Docker VM, whose memory is the first thing to run out, and a second suite slows both down and can fail
tests that count containers. An agent given one part of a change should run only the tests for that part; whoever
combines the parts does the full run.

**Rebuilding the image.** After any change under `sandbox/`, or to `package.json`, run `sh scripts/setup-online.sh`. A new
`.cjs` file must also be added to the `COPY` line of `sandbox/Dockerfile.online` (CI checks it).

**The AC 3 golden.** The fetch snapshot of `tests/fixtures/session/visibility.html` is pinned to the output of the original
snapshot code (`tests/fixtures/session/baseline_snapshot.cjs`). To verify or regenerate it (needs Docker):

```sh
uv run python scripts/regenerate-snapshot-golden.py --check
uv run python scripts/regenerate-snapshot-golden.py --write
uv run python scripts/regenerate-snapshot-golden.py --check --from-git <rev>   # take the baseline source from a git revision
```

**GitHub Actions workflows**

| Workflow | What runs |
|---|---|
| `ci.yml` | ruff, lockfile in sync, every sandbox module in the image `COPY` list, actionlint; the offline suite on Python 3.12 and 3.13; the node tests; the handoff viewer in a real Chrome; parallel Docker jobs that build the images and split the Docker-only tests; one aggregate `All CI checks` result to require in branch protection |
| `security.yml` | pip-audit, npm audit, OSV-Scanner, CodeQL (`security-extended`), dependency review, gitleaks over the history, Trivy on the built images and the Dockerfiles, hadolint, the audit script; on push, pull request and weekly |
| `scorecard.yml` | OpenSSF Scorecard, weekly |
| `release.yml` | Manual rehearsal and optional [tagged release](releasing.md), with separate PyPI and npm uploads. |
| `live-smoke.yml` | Docker and live browser tests plus an installed-wheel session on belljar.dev. Runs on demand, or weekly if `LIVE_SMOKE_SCHEDULE` is `true`. This workflow does not gate merges. |

The live workflow installs the wheel outside the checkout and runs setup with the exact local Docker image
built in that job. It launches the installed server over stdio, opens https://belljar.dev/, selects **Calls**,
checks the live chart and closes the session. When the published benchmark changes, update the expected totals
in `scripts/check-installed-session.py`. This test does not verify a public registry download.

On a **private** repository, CodeQL, dependency review, Scorecard and every SARIF upload are skipped: they need a public
repository or GitHub's paid code security. They run by themselves once the repository is public. The other scanners run
either way, each fails its job on a finding before anything is uploaded, and the findings are in the job log. The skip
condition applies only when GitHub states that the repository is private; if a run does not say, the check runs (on a
private repository it would then fail visibly rather than be skipped). Check the Actions job logs to confirm which scanners actually ran.

Actions are pinned by commit SHA. Only the optional macOS signing step reads signing secrets. Dependabot groups routine updates monthly, with one open version PR per ecosystem. Security updates run independently.

**Running the security scans locally.**

```sh
uv run python scripts/audit.py         # FastMCP advisories + pip-audit + npm audit (needs the internet; writes audits/)
uv lock --check                        # uv.lock matches pyproject.toml
npm audit                              # Node dependencies
# With the tools installed (CI runs them from pinned container images, see .github/workflows/security.yml):
osv-scanner scan source --lockfile uv.lock --lockfile package-lock.json
gitleaks git --config .github/gitleaks.toml --redact .
trivy image belljar-sandbox:online
```

**Live evaluation scripts** (`scripts/evaluate-*.py`) drive the real stdio MCP against real sites. Run them yourself, never in
CI. `scripts/evaluate-session-etihad.py` takes the route, dates and party as options
(`--origin "London:LHR" --destination "Abu Dhabi:AUH" --depart 2027-03-05 --return 2027-03-12 --adults 1`). Their recorded
output holds the searches you ran and is git-ignored; see [audits/README.md](../audits/README.md).

More: [docs/](README.md) has the architecture, session mode and handoff references and the design records.

### Generated text formatting checks

The existing Linux Python 3.13 CI job runs 10,000 generated cases against the text formatter with a fixed seed. The checks cover Unicode round trips, single-line output and truncation boundaries. Atheris is hash-pinned separately and is never part of the installed application. To reproduce on x86-64 Linux after `uv sync --frozen` with Python 3.13, run the following commands.

```sh
target=$(mktemp -d)
uv pip install --require-hashes --only-binary :all: --target "$target" -r fuzz/requirements.txt
PYTHONPATH="$target:src" .venv/bin/python fuzz/text.py -runs=10000 -max_len=1024 -seed=42
```
