<!-- mcp-name: io.github.vaknir/belljar -->
[![Belljar Web · A disposable Chromium browser for your agent](https://belljar.dev/og.png)](https://belljar.dev/)

# Belljar Web

Ask your agent to compare rows in a live table, check a listing or find the passage behind an answer.
Belljar Web is a local [MCP](https://modelcontextprotocol.io) server that gives the agent a separate browser for public websites.
JavaScript runs in a disposable Chromium container, separate from your browser, cookies and signed-in accounts.
Belljar blocks requests to private network addresses.

[Watch the demo](https://belljar.dev/#demo) · [Quick start](#quick-start) · [Report an issue](#report-an-issue) · [Configuration](#configuration) · [Benchmarks](https://belljar.dev/#benchmarks) · [Docs](https://github.com/vaknir/belljar-web/blob/main/docs/README.md)

| Ask your agent to… | How Belljar does it |
|---|---|
| Read an article or find a passage | Start with `research(url)` or `research(url, query="phrase")`. Reuse the snapshot for follow-up questions. |
| Check a page that needs JavaScript | Use `fetch(url, render=true)` in Optimized or Advanced. Reader only reads static HTML and omits the render option. |
| Compare listings and cite prices | Open a read-only session and [check each price against its own card or row](docs/tools.md#example-task). |
| Find relevant pages | `web_search` uses an optional local SearXNG instance. |
| Compare results after applying filters | `browse_open` starts a session, `browse_act` clicks or fills in fields, and `browse_close` ends it. |

## Start reading with one command

To read public pages without running their JavaScript, you need only [uv](https://docs.astral.sh/uv/) 0.12.3 or newer. No Docker, Node.js or setup. For Claude Code:

```sh
claude mcp add belljar -s user -e BELLJAR_READER=1 -- uvx --managed-python belljar-web==1.6.2
```

In another client, add a server with the command `uvx`, the arguments `--managed-python belljar-web==1.6.2` and the environment variable `BELLJAR_READER=1`. The first start downloads Python and the packages. If your client gives up waiting, connect again.

For pages that need JavaScript, and for clicking and filtering, set up the browser below. Remove this entry first with `claude mcp remove belljar -s user` (in another client, delete it). Otherwise your agent has two Belljar servers and can keep choosing the one without a browser.

## Quick start

You need macOS or Linux, [uv](https://docs.astral.sh/uv/) 0.12.3 or newer (update with `uv self update`, or `brew upgrade uv` with Homebrew) and Node.js with npm (24 recommended, 20 or newer required). Belljar's browser runs in Docker, so **start Docker first**. No Docker? [Use Reader](#read-without-docker), which reads pages without running their JavaScript.

**1. Install** with uv or npm, not both.

```sh
uv tool install --python '>=3.13.15,<3.14' belljar-web==1.6.2
```

```sh
npm install -g belljar-web@1.6.2
```

**2. Connect your client.** Close it first. Replace `codex` with `claude` (Claude Code), `claude-desktop`, `cursor`, `vscode` or `antigravity` as needed. The first run downloads the browser image, about 1.3 GB.

```sh
belljar setup --client codex
```

**3. Try it.** Restart your client and send this prompt.

> Use Belljar to read https://docs.python.org/3/tutorial/ and give me the main heading and source URL.

Expect **The Python Tutorial** and the link.

**If something fails**, run `belljar doctor`. A `searxng` warning is normal because search is optional. If setup stops at `docker pull`, check that Docker is running and online, then run setup again.

### What to expect from websites

- **Some sites refuse automated browsers.** Belljar reports the refusal. It does not solve CAPTCHAs for you.
- **Completing a CAPTCHA yourself may not be enough.** The site can still refuse the browser afterwards.
- **Your own app is off limits.** Belljar refuses localhost, private network addresses and custom ports. Use another browser tool for a dev server.
- **Signing in is off by default and experimental.** [Human handoff](https://github.com/vaknir/belljar-web/blob/main/docs/human-handoff.md) has not been verified with real Google sign-ins or CAPTCHA providers. Start with public pages.

See the [installation guide](https://github.com/vaknir/belljar-web/blob/main/docs/install.md) for other formats, updates and removal, and the [1.6.2 release](https://github.com/vaknir/belljar-web/releases/tag/v1.6.2) for checksums.

<details>
<summary>Build the development branch from source</summary>

The default branch may include unreleased changes.
For the published source instead, use the [tagged build instructions](https://belljar.dev/how-it-works/#source-steps).

Install Git and close your MCP client first.
Replace `codex` in the last command with your client.

```sh
git clone https://github.com/vaknir/belljar-web.git
cd belljar-web
uv sync --frozen
npm ci --ignore-scripts
uv run python scripts/update-feeds.py retire
sh scripts/setup-render.sh
sh scripts/setup-online.sh
.venv/bin/belljar install codex
```

</details>

For a longer test, try “Read the Python tutorial at https://docs.python.org/3/tutorial/, follow Data Structures and find the recommended queue type.” Expect **collections.deque**. [See the benchmark results and limitations](https://github.com/vaknir/belljar-web/blob/main/docs/benchmarks.md).

## Configuration

**No environment variables are required.** The installer writes your client configuration.

| Profile | What it enables |
|---|---|
| `reader` | Static HTML, passage lookup, links and continuation. No Docker, JavaScript rendering or sessions. |
| `basic` | Page reading and optional search. Browser sessions are disabled. |
| `optimized` (default) | Basic plus interactive sessions, compact replies, layout-aware snapshots, site tools, adaptive waits and direct same-site navigation. |
| `advanced` | Optimized with optional sign-in and human handoff. Each requires explicit opt-in. |

To upgrade, run `belljar update` (add `--reader` for a Reader-only installation) and restart your client. It prepares the browser of the new version and keeps your client settings. If you upgraded with uv or npm instead, run `belljar setup --client codex` with the same profile and options as before. Without them it switches to Optimized.

If the tool is missing, run `belljar status --json` and check the client entry. Run `belljar doctor` for the browser or `belljar doctor --reader` for Reader.

**Search is optional.** Enable SearXNG with `belljar setup --prepare-only --search` or follow the [source instructions](https://github.com/vaknir/belljar-web/blob/main/docs/development.md#running-from-source).
Without it, `web_search` returns `unavailable`. Reading and browsing still work.

To switch profiles, preview the configuration with `config`, apply it with `install`, then restart your client.
From source, use `.venv/bin/belljar` in place of `belljar`.

```sh
belljar config --client codex --profile basic
belljar install codex --profile basic
```

### Read without Docker

Install the package using uv or npm as above, then run these instead of the standard setup.

```sh
belljar setup --profile reader --client codex
belljar doctor --reader
```

For a Reader-only installation, use `belljar update --reader` and `belljar rollback --reader`. Both versions must support Reader. Keep standard browser verification when any configured client needs Chromium.

Replace `codex` with your client. Restart the client after setup. Reader inspects public HTML and scripts without running page JavaScript. It can miss dynamic content even when the text looks complete. For isolated Chromium, start Docker and rerun setup with `--profile optimized` and the same client. Use `--replace` to replace an existing entry after checking the dry run.

### Optional research skill

Belljar includes a short guide for comparing public sources. Run `belljar skills get research`
to read it. New Reader, Optimized and Advanced entries include a short form of it in MCP instructions. Basic and
existing entries stay unchanged. Use `--no-research-skill` to opt out. See [research skill setup](docs/session-mode.md#optional-research-skill).

### Reading and browsing

Your agent picks the tools itself. For their options, see [reading pages](https://github.com/vaknir/belljar-web/blob/main/docs/tools.md#research) and [compact replies](https://github.com/vaknir/belljar-web/blob/main/docs/session-mode.md#compact-responses-and-targeted-reads).

## Environment variables

A direct `belljar serve` launch with no Belljar settings starts with fetch and search.
For plain interactive sessions, add just `BELLJAR_SESSIONS=1` to the MCP server’s environment.
See [manual session configuration](https://github.com/vaknir/belljar-web/blob/main/docs/install.md#manual-session-configuration) for the compact and text-only settings.

<details>
<summary>Optional overrides for manual setups</summary>

| Variable | Default | Purpose |
|---|---|---|
| `BELLJAR_DNS` | `system` | Optional [DNS over HTTPS](docs/install.md#dns-over-https) on the host. |
| `BELLJAR_MAX_PAGE_BYTES` | 1500000 | Largest page a static read downloads, in bytes (1500000–5000000). |
| `BELLJAR_READER` | `0` | Set to `1` for static reading only. Requires sessions off. |
| `BELLJAR_SESSIONS` | `0` | Set to `1` to enable sessions. All options below require sessions. |
| `BELLJAR_SESSION_IDLE_S` | 300 | Seconds before an idle session closes (1–600). |
| `BELLJAR_SESSION_MAX_S` | 600 | Maximum lifetime in seconds (600–3600). |
| `BELLJAR_SESSION_MAX_REQUESTS` | 2000 | Requests per session (2000–6000). |
| `BELLJAR_SESSION_SLOTS` | 2 | Concurrent sessions per machine (1 or 2), one per server process. |
| `BELLJAR_PACK_DIR` | unset | Absolute path to your private [site packs](https://github.com/vaknir/belljar-web/blob/main/docs/site-packs.md) directory. |
| `BELLJAR_SESSION_AUTH_MODE` | `readonly` | Use `standard` to allow more clicks after login. |
| `BELLJAR_LOGIN` | off | `handoff`, `prompt` (macOS), or both separated by a comma. See [human handoff](https://github.com/vaknir/belljar-web/blob/main/docs/human-handoff.md). |
| `BELLJAR_SECRET_DIR` | unset | Absolute path to a secret directory you own (0700). Keep it outside the agent’s write access. |
| `BELLJAR_TAILSCALE_PHONE` | unset | One phone’s Tailscale IP for [remote handoff](https://github.com/vaknir/belljar-web/blob/main/docs/private-phone-sign-in.md). Requires `handoff` in the login list. |

Unknown settings and invalid combinations stop startup. Check the client’s environment for
[renamed settings](https://github.com/vaknir/belljar-web/blob/main/CHANGELOG.md#migrating-environment-settings) if upgrading.

</details>

## Report an issue

**Suspected vulnerability or exposed data?** Email [security@belljar.dev](mailto:security@belljar.dev) privately.
Keep details out of GitHub Issues and pull requests. See the [security policy](SECURITY.md) for what to include.

See the [contribution guide](CONTRIBUTING.md) for development and testing requirements.

For ordinary bugs and feature requests, [search existing issues](https://github.com/vaknir/belljar-web/issues) first.
If there is no match, choose **New issue** and select a form.

- [Bug report](https://github.com/vaknir/belljar-web/issues/new?template=bug_report.yml) — include the Belljar version or commit, OS, MCP client, steps to reproduce, expected behavior and actual result.
- [Feature request](https://github.com/vaknir/belljar-web/issues/new?template=feature_request.yml) — describe the task, what gets in the way and the outcome you want.

For questions, email [hello@belljar.dev](mailto:hello@belljar.dev).
Remove credentials, cookies, personal information and private URLs from examples, logs and screenshots.

## Security model

Treat page text and search results as untrusted. Pages can send data to public sites, and clicks can
make real changes. Belljar can miss disguised password fields or purchase buttons. Keep credentials
out of chat and review the [known limits](https://github.com/vaknir/belljar-web/blob/main/docs/tools.md#limits-and-known-issues) before using sessions,
[human handoff](https://github.com/vaknir/belljar-web/blob/main/docs/human-handoff.md) or [connected accounts](https://github.com/vaknir/belljar-web/blob/main/docs/connected-accounts.md).

[Security model](https://github.com/vaknir/belljar-web/blob/main/docs/security-model.md) · [Report a vulnerability privately](https://github.com/vaknir/belljar-web/blob/main/SECURITY.md) ·
[Tool reference](https://github.com/vaknir/belljar-web/blob/main/docs/tools.md) · [Development](https://github.com/vaknir/belljar-web/blob/main/docs/development.md) · [All documentation](https://github.com/vaknir/belljar-web/blob/main/docs/README.md)

## License

[Apache 2.0](https://github.com/vaknir/belljar-web/blob/main/LICENSE) · [Third-party notices](https://github.com/vaknir/belljar-web/blob/main/THIRD_PARTY_NOTICES.md)
