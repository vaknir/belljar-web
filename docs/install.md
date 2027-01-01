[![Belljar Web · A disposable Chromium browser for your agent](https://belljar.dev/og.png)](https://belljar.dev/)

# Belljar Web installation

Belljar is a local MCP server for reading, searching and interacting with public websites.
Your agent uses a disposable browser separate from your personal browser. [Watch the demo](https://belljar.dev/#demo).

Belljar runs locally on macOS and Linux, not on Windows. Install [uv](https://docs.astral.sh/uv/) 0.12.3 or newer and Node.js with npm (24 recommended, 20 or newer required). An older uv cannot download the required Python. Update it with `uv self update`, or `brew upgrade uv` with Homebrew. Install and start Docker for Chromium profiles only. Their browser image is a download of about 1.3 GB. The Python host talks to the isolated Chromium container over standard input and output. No Docker socket goes into the browser.

## Choose one distribution

Install the latest published Belljar Web release with uv or npm. For a source checkout, see the [source instructions](https://github.com/vaknir/belljar-web#quick-start). Use one installation method per machine.

```sh
uv tool install --python '>=3.13.15,<3.14' belljar-web==1.6.2
belljar setup --client codex --profile optimized
belljar doctor
```

If setup stops at `docker pull`, check that Docker is running and online, then run it again. A `searxng` warning from `belljar doctor` is normal because search is optional.

Other choices use the same wheel and create a private Python environment with uv on first launch.

- For npm, run `npm install -g belljar-web@1.6.2` and then `belljar setup --client codex --profile optimized`.

Download the [1.6.2 release assets and checksums](https://github.com/vaknir/belljar-web/releases/tag/v1.6.2) for other formats.

- For Debian or Ubuntu, verify the downloaded file against the release checksums and run `sudo apt install ./belljar-web_1.6.2_all.deb`. The package expects Node.js 20+ from a package visible to apt.
- For a portable copy, verify and extract `belljar-1.6.2.tar.gz` and run `./belljar-1.6.2/belljar.cjs setup --client codex`.

If `belljar --version` still shows an older version, check `command -v belljar`. A previous `belljar update` can keep a managed version active after a package reinstall. To switch that installation, run `belljar update 1.6.2` (add `--reader` for Reader-only setups), verify the version again and restart clients.

Run setup without sudo. Replace `codex` with your client. Use `--prepare-only` to download dependencies without configuring a client. Standard browser setup downloads the release's browser by digest, checks the protocol in isolation, installs the locked JS helpers with npm lifecycle scripts disabled, then downloads the public Retire.js feed. Run setup again to refresh the feed within seven days. Use `--skip-feed` if offline and accept reduced script analysis. Without a preinstalled image, npm packages and Python dependencies, setup still needs internet access.

## Static Reader without Docker

The shortest way is to let your client start Reader through uv, with no installation or setup. See [one command](https://github.com/vaknir/belljar-web#start-reading-with-one-command). Without setup, Reader does not inspect page scripts.

To install it instead, use the Python or npm package above. In 1.6.2 and earlier this also needs Node.js. Later versions do not need it. Without Node.js 20 or newer and npm, they read pages but do not inspect scripts. Instead of the standard setup and doctor commands, run the following. Close your client before setup and restart it afterwards.

```sh
belljar setup --profile reader --client codex --dry-run
belljar setup --profile reader --client codex
belljar doctor --reader
```

For Reader-only upgrades use `belljar update --reader`. Use `belljar rollback --reader` to verify and activate the previous installation offline. The target needs Reader support and prepared helpers. If any client requires Chromium, use normal updates and rollback with Docker.

Reader exposes static `research`, `fetch` and the optional search interface. Reader setup does not start a search engine. Page JavaScript, interactive sessions and sign-in are unavailable. A `may_need_javascript` hint means a static read may be insufficient. Its absence cannot guarantee completeness. To switch to Chromium, start Docker and run setup again with the optimized profile. If you added Reader with the one command, remove that entry first with `claude mcp remove belljar -s user` (in another client, delete it). Review the proposed client entry before using `--replace`.

## Clients and profiles

```sh
belljar setup --client codex --client claude --dry-run
belljar setup --client codex --client claude
belljar install all --dry-run
belljar install cursor vscode antigravity claude-desktop
belljar config --client codex
belljar status --json
```

`claude` means Claude Code. `all` selects detected clients, using their default user paths. VS Code and Cursor require strict JSON for automatic edits. For JSON with comments, nonstandard locations or project settings, paste the entry from `belljar config --client vscode` into the existing server map. Close clients before editing and restart afterwards. Setup with no interactive terminal prepares only unless you supply a client. `install` changes configuration only. Use `setup --prepare-only` before manual installation.

Use `--profile basic` for fetch and search, `--profile optimized` (default) for compact sessions and direct same-site navigation, or
`--profile advanced` to opt into sign-in or human handoff. To change profiles or enable navigation after upgrading the launcher from 1.1.0, run
`belljar install codex --profile optimized` with your client and profile, then restart the client.

### Antigravity CLI and lazy tool discovery

If AGY shows just tool names, let it read the assigned MCP server’s local instructions and tool definitions. A blanket ban on local reads can hide descriptions and argument schemas. Use a unique MCP server name for each browser. For a restricted research task, you can include this instruction in the prompt.

> Read only the assigned server’s `instructions.md` and relevant tool schemas in its MCP directory. Use the server for public web evidence. Do not access other local files or execute scripts.

The [research tool](tools.md#research) can read pages and follow links without reserving an interactive session.

### Manual session configuration

Skip this section if you use profiles. For a direct server launch, add only the settings you need to the
client's server environment. Inherited settings also apply. These options are off by default.

| Goal | Settings to enable |
|---|---|
| Interactive sessions with the original response format | `BELLJAR_SESSIONS=1` |
| Compact replies and targeted reads | Sessions plus `BELLJAR_COMPACT=1` |
| A single JSON copy in text, without structured output | Compact replies plus `BELLJAR_TEXT_ONLY=1` |
| Match the optimized profile | Compact replies plus `BELLJAR_SNAPSHOT_V3=1`, `BELLJAR_SITE_TOOLS=1`, `BELLJAR_ADAPTIVE_READY=1` and `BELLJAR_SITE_NAVIGATE=1` |
| Match the advanced profile | Same settings as optimized until you choose an optional feature |

Text-only output is optional in both compact profiles. Add `--text-only` when installing a profile
only if the client reads text exclusively. See [response examples](https://github.com/vaknir/belljar-web/blob/main/docs/session-mode.md#compact-responses-and-targeted-reads).

### Optional features

Advanced options require explicit selection. `--handoff` enables a human step, `--handoff --payment` allows manual payment handoff, and `--connections` or `--prompt` require macOS. Review the security documentation before enabling them. Existing environment variables inherited from a client still apply.

Run `belljar setup --prepare-only --search` to start the optional local SearXNG service on 127.0.0.1 port 9727. Skip it if another service is already there. Stop this installation's search with `docker compose -p belljar-installed -f ~/.local/share/belljar-web/search/compose.yml down`.

## Network problems

### Reader setup fails behind a VPN or proxy

If setup, `fetch` or `research` reports `198.18.0.0/15`, your resolver may be returning a synthetic address for a public site. Older versions may say `Destination is not a public unicast address`. This range also has legitimate benchmarking uses. The address alone cannot identify a trusted proxy.

1. Check the DNS answers in the same environment that runs Belljar. On Linux, try `getent ahostsv4 raw.githubusercontent.com` for the RetireJS feed and `getent ahostsv4 example.com` for a test page. On macOS, use `dscacheutil -q host -a name example.com`. Addresses beginning with `198.18.` or `198.19.` fall in this range.
2. Ask your network administrator to enable real public DNS answers for the required hostnames through the approved resolver. Some proxies call this a fake-IP exclusion. Keep the existing traffic routing and filtering policy. Redirect targets and script hosts also need public answers.
3. Retry `belljar setup --prepare-only --profile reader`, then `belljar doctor --reader`. In the MCP client, read `https://example.com/` to check the actual connection.

`--skip-feed` skips the RetireJS download and can leave static script checks without current vulnerability data. It cannot fix page requests. Reader ignores HTTP proxy environment variables and never accepts a synthetic address as a public target.

### DNS over HTTPS

Belljar supports an optional host-side resolver for Reader, the feed and isolated Chromium. System DNS remains the default. If the network administrator permits encrypted DNS and connections to real public addresses, try this with your chosen client.

```sh
belljar setup --profile reader --client claude --dns cloudflare --dry-run
belljar setup --profile reader --client claude --dns cloudflare
belljar doctor --reader
```

Restart the client and read `https://example.com/`. Doctor checks local readiness. It cannot verify that every site is reachable. For an existing managed entry, review the proposed changes before using `--replace`. Managed reinstalls preserve each client's selection. To roll back to a version before 1.4.0, first run `belljar install claude --profile reader --dns system` for each affected client, substituting its name, profile and existing flags. This removes the setting that older releases reject. Restart the client. Use the current launcher from a fresh package installation for these commands since an older launcher may still handle installation after an in-place update.

Doctor and update use the managed resolver when it is unambiguous. For different providers, pass `--dns` to choose one for that command. A blank `BELLJAR_DNS` is invalid. Each browser session may reuse its resolver connection. Every new tunnel still requests both A and AAAA records. A failure in either lookup blocks that destination, even if the other succeeded.

- Choose `cloudflare`, `google` or `quad9`. Each receives the hostnames Belljar resolves, including redirect and subresource hosts. Their filtering and privacy policies differ. Only select a provider authorized for this network.
- For an approved custom resolver use `--dns custom:hostname:public-IP`, for example `--dns custom:cloudflare-dns.com:1.1.1.1`. The endpoint must serve DNS wire messages at `https://hostname/dns-query` on port 443. The IP is the bootstrap address. Belljar verifies TLS against the hostname. Credentials, private resolvers, redirects and arbitrary paths are unsupported.
- `setup` applies the selection to the feed and generated client entry. `--prepare-only` writes no client entry. For a manually launched server or feed command, set `BELLJAR_DNS` in that process's environment. For example, `BELLJAR_DNS=cloudflare belljar update --reader` selects the resolver for the feed during an update. Package downloads, Docker pulls and external search engines have separate network settings.
- No automatic fallback occurs. A failed lookup, certificate error, invalid answer or non-public address blocks the request. If your network requires synthetic addresses for routing or blocks encrypted DNS, ask your administrator about an approved network configuration.

## Update and remove

`belljar update` prepares a PyPI release in a separate environment. Use `belljar update VERSION` for a published version, or `belljar rollback` to switch to the previous one. Restart clients. Keep the original installation and Docker images for rollback. Use a single installation method per account. The managed switch applies to `belljar serve` and generated client entries. The direct `belljar-web-mcp` and `belljar-web` executables continue to run their installed version with sessions off by default.

Belljar refuses unmanaged or edited entries. Review them first, then use `belljar install codex --replace` to take over an entry. `belljar uninstall codex` restores the replaced entry or removes a new one. `belljar uninstall` restores all managed clients. Other client settings are retained. Private backups and receipts under `~/.local/share/belljar-web` can contain credentials. Keep this directory private.

After restoring clients, remove the launcher through its original package manager, for example `uv tool uninstall belljar-web`, `npm uninstall -g belljar-web`, or `sudo apt remove belljar-web`. Runtime versions, browser images, backups, search state and connected accounts are retained. Disconnect accounts explicitly before removing the server.

## Optional research guidance

Run `belljar skills get research` to inspect the guide included with the package.
Preview an entry with `belljar config --client claude --profile optimized --no-research-skill`.
Replace `claude` with `codex` or `antigravity` as needed. New Reader, Optimized and Advanced
entries include guidance by default. Use `--no-research-skill` at setup if you prefer to omit it
or already load the guide separately. Basic and existing entries stay unchanged. Clients decide
how to use MCP instructions. The guide adds context and grants no permissions.
