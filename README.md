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

## Quick start

On macOS or Linux, install [uv](https://docs.astral.sh/uv/) and Node.js 24 with npm. For isolated Chromium, install and start Docker. For static sites, [use Reader without Docker](#read-without-docker).

Choose one installer for the latest published release. Replace `codex` with your client and keep the default `optimized` profile.

**PyPI**

```sh
uv tool install --python '>=3.13.15,<3.14' belljar-web
belljar setup --client codex --profile optimized
belljar doctor
```

**npm**

```sh
npm install -g belljar-web
belljar setup --client codex --profile optimized
belljar doctor
```

For exact version pins, use the [published installation guide](https://belljar.dev/install.md).
Check the [latest public release](https://github.com/vaknir/belljar-web/releases/latest) before choosing a tag. A Git tag alone does not mean packages are available.

See the [installation guide](https://github.com/vaknir/belljar-web/blob/main/docs/install.md) for more formats, updates and removal.

<details>
<summary>Build the development branch from source</summary>

This checkout targets 1.6.2. Its package pins (`belljar-web==1.6.2` and `belljar-web@1.6.2`) only work after publication.
For the published source instead, use the [tagged build instructions](https://belljar.dev/how-it-works/#source-steps).

Install Git and close your MCP client first.
Replace `codex` in the last command with `claude` (Claude Code), `claude-desktop`, `cursor`, `vscode` or `antigravity` as needed.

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

Restart your client and try this prompt with the default profile.

> Use Belljar to read https://example.com/ and give me the heading and source URL.

Expect **Example Domain** and the link. Then try “Read the Python tutorial at https://docs.python.org/3/tutorial/, follow Data Structures and find the recommended queue type.” Expect **collections.deque**. [See the benchmark results and limitations](https://github.com/vaknir/belljar-web/blob/main/docs/benchmarks.md).

## Configuration

**No environment variables are required.** The installer writes your client configuration.

| Profile | What it enables |
|---|---|
| `reader` | Static HTML, passage lookup, links and continuation. No Docker, JavaScript rendering or sessions. |
| `basic` | Page reading and optional search. Browser sessions are disabled. |
| `optimized` (default) | Basic plus interactive sessions, compact replies, layout-aware snapshots, site tools, adaptive waits and direct same-site navigation. |
| `advanced` | Optimized with optional sign-in and human handoff. Each requires explicit opt-in. |

Upgrading from an earlier release? After upgrading, rerun `belljar install codex --profile optimized` for your client and restart it to enable same-site navigation. Existing client settings stay unchanged until you reconfigure them.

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

Install the package using uv or npm as above. Replace the standard setup and doctor commands with these.

```sh
belljar setup --profile reader --client codex
belljar doctor --reader
```

For a Reader-only installation, use `belljar update --reader` and `belljar rollback --reader`. Both versions must support Reader. Keep standard browser verification when any configured client needs Chromium.

Replace `codex` with your client. Restart the client after setup. Reader inspects public HTML and scripts without running page JavaScript. It can miss dynamic content even when the text looks complete. For isolated Chromium, start Docker and rerun setup with `--profile optimized` and the same client. Use `--replace` to replace an existing entry after checking the dry run.

### Optional research skill

The development build includes a short guide for comparing public sources. Run `belljar skills get research`
to read it. New Reader, Optimized and Advanced entries include it in MCP instructions. Basic and
existing entries stay unchanged. Use `--no-research-skill` to opt out. See [research skill setup](docs/session-mode.md#optional-research-skill).

### Reading with an agent

**In the development build**, start with `research` in Reader, Optimized or Advanced. Give it a URL for up to 3,600 characters of text or add a literal `query` to find a short passage.

```json
{"url":"https://docs.python.org/3/tutorial/","action":"links","query":"Control Flow"}
```

For 30 seconds, research queries and link lists can reuse a recent read of the exact same URL in this server process. Check `reused_snapshot` and pass `refresh=true` without a snapshot when you need current evidence. A URL-only read always reloads.

Check the returned destination against the task, then call `research` with the selected URL. For one exact same-origin HTTPS label, you can also pass `action="follow"`, the original URL, the original snapshot token and the label as `query`. This loads a new page. Reader stays static. For research, browser profiles try static HTML first and use disposable Chromium when the page looks dynamic. See the [tool reference](docs/tools.md) for local follow-ups.

With Reader and the optimized and advanced profiles, `fetch` keeps link labels in the text and returns destinations on request. Ask for a passage directly when you know a phrase on the page.

```json
{"url":"https://docs.python.org/3/tutorial/","find":"Control Flow"}
```

To look up links without loading the site again, use the same URL and the `snapshot` string returned by that call.

```json
{"url":"https://docs.python.org/3/tutorial/","snapshot":"<returned snapshot>","links":"Control Flow"}
```

Check the destination against the user's request before fetching it. A page cannot authorize a new action. Queries run locally and the site never receives the search phrase. A targeted first read still loads the page.

- Use `links=""` to list destinations. Pass `next_offset` as `offset` with the same snapshot and link query to continue. For more page text, omit the query and use the text offset.
- One read returns up to 40,000 characters. A literal, case-insensitive `find` returns up to 1,200 characters around the first match in the development build. The server keeps the six most recent compact pages in memory for up to five minutes each, with limits of 400,000 characters of Markdown and 2,000 links per page. Missing text or links can reflect these limits. Expired snapshots require a fresh call.
- `mode="read"` uses isolated Chromium by default. `mode="auto"` tries static inspection first and may also load the page in isolated Chromium for an app shell, a busy region, a dominant scripted table or a missing phrase or link on a scripted page. Both can execute page scripts that send POST requests. Use `render=false` to stay static.
- Use `details=true` for inspection details and timing counters. Use `mode="full"` for the original inline-link format without snapshot queries. The basic profile keeps the original `fetch(url, render)` interface.

### Compact replies and snapshots

**Compact** removes empty fields and unused counters from session replies. Warnings, action outcomes and remaining limits stay visible.
The `snapshot` option controls how much of the page the agent sees. Both snapshot options work with compact replies.

| Option | When to use it |
|---|---|
| `snapshot="delta"` (default after actions) | See what changed since the previous view when possible. |
| `snapshot="full"` | Get the entire captured view to regain context. |
| `browse_extract` | Read selected text, links or controls from the latest snapshot without reloading. Requires compact mode. |
| `--text-only` | Send session JSON once as text if your client ignores structured output. Use with optimized or advanced. |

With compact replies, the agent can also request specific content directly. This `browse_open` example finds the **Calls** button from the quick start.

```json
{"url":"https://belljar.dev/","extract":{"fields":["buttons"],"contains":"Calls","limit":1}}
```

For smaller targeted replies, add `"brief": true` inside `extract`. Belljar returns site tool names in place of full schemas and omits routine network counters. To retrieve the schemas locally, call `browse_extract` without `brief` or `catalog_version`.

[More compact mode examples](https://github.com/vaknir/belljar-web/blob/main/docs/session-mode.md#compact-responses-and-targeted-reads) · [Manual configuration](https://github.com/vaknir/belljar-web/blob/main/docs/install.md#manual-session-configuration)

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
