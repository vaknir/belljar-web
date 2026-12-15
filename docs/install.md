[![Belljar Web · A disposable Chromium browser for your agent](https://belljar.dev/og.png)](https://belljar.dev/)

# Belljar Web installation

Belljar is a local MCP server for reading, searching and interacting with public websites.
Your agent uses a disposable browser separate from your personal browser. [Watch the demo](https://belljar.dev/#demo).

Belljar runs locally on macOS and Linux. Install [uv](https://docs.astral.sh/uv/), Node.js 24 with npm and Docker first. Start Docker as your regular user. The Python host talks to the isolated Chromium container over standard input and output. No Docker socket goes into the browser.

## Choose one distribution

These commands target the upcoming 1.1.0 release. They require the corresponding packages to be published. Until then, use the [source quick start](https://github.com/vaknir/belljar-web#quick-start) with repository access.

```sh
uv tool install --python '>=3.13.15,<3.14' belljar-web==1.1.0
belljar setup
belljar doctor
```

Other choices use the same wheel and create a private Python environment with uv on first launch.

- For npm, run `npx -y @belljar/web@1.1.0 setup` or `npm install -g @belljar/web@1.1.0` and then `belljar setup`.
- For Homebrew, run `brew install vaknir/tap/belljar` and then `belljar setup`.
- For Debian or Ubuntu, verify the downloaded file against the release checksums and run `sudo apt install ./belljar-web_1.1.0_all.deb`. The package expects Node.js 20+ from a package visible to apt.
- On macOS, verify the package signature and open the notarized `belljar-1.1.0.pkg`. The installer places the launcher in `/usr/local/bin`.
- For a portable copy, verify and extract `belljar-1.1.0.tar.gz` and run `./belljar-1.1.0/belljar.cjs setup`.

Run setup without sudo. Pick the clients you want to change. Setup downloads the release's browser by digest, checks the protocol in isolation, installs the locked JS helpers with npm lifecycle scripts disabled, then downloads the public Retire.js feed. Run setup again to refresh the feed within seven days. Use `--skip-feed` if offline and accept reduced script analysis. Without a preinstalled image, npm packages and Python dependencies, setup still needs internet access.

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

Use `--profile basic` for fetch and search, `--profile optimized` (default) for compact sessions, or
`--profile advanced` for direct same-site navigation too. To change profiles after setup, run
`belljar install codex --profile optimized` with your client and profile, then restart the client.

### Manual session configuration

Skip this section if you use profiles. For a direct server launch, add only the settings you need to the
client's server environment. Inherited settings also apply. These options are off by default.

| Goal | Settings to enable |
|---|---|
| Interactive sessions with the original response format | `BELLJAR_SESSIONS=1` |
| Compact replies and targeted reads | Sessions plus `BELLJAR_COMPACT=1` |
| A single JSON copy in text, without structured output | Compact replies plus `BELLJAR_TEXT_ONLY=1` |
| Match the optimized profile | Compact replies plus `BELLJAR_SNAPSHOT_V3=1`, `BELLJAR_SITE_TOOLS=1` and `BELLJAR_ADAPTIVE_READY=1` |
| Match the advanced profile | Optimized settings plus `BELLJAR_SITE_NAVIGATE=1` |

Text-only output is optional in both compact profiles. Add `--text-only` when installing a profile
only if the client reads text exclusively. See [response examples](https://github.com/vaknir/belljar-web/blob/main/docs/session-mode.md#compact-responses-and-targeted-reads).

### Optional features

Advanced options require explicit selection. `--handoff` enables a human step, `--handoff --payment` allows manual payment handoff, and `--connections` or `--prompt` require macOS. Review the security documentation before enabling them. Existing environment variables inherited from a client still apply.

Run `belljar setup --search` to start the optional local SearXNG service on 127.0.0.1 port 9727. Skip it if another service is already there. Stop this installation's search with `docker compose -p belljar-installed -f ~/.local/share/belljar-web/search/compose.yml down`.

## Update and remove

`belljar update` prepares a PyPI release in a separate environment. Use `belljar update 1.1.0` for a specific release, or `belljar rollback` to switch to the previous one. Restart clients. Keep the original installation and Docker images for rollback. Use a single installation method per account. The managed switch applies to `belljar serve` and generated client entries. The direct `belljar-web-mcp` and `belljar-web` executables continue to run their installed version with sessions off by default.

Belljar refuses unmanaged or edited entries. Review them first, then use `belljar install codex --replace` to take over an entry. `belljar uninstall codex` restores the replaced entry or removes a new one. `belljar uninstall` restores all managed clients. Other client settings are retained. Private backups and receipts under `~/.local/share/belljar-web` can contain credentials. Keep this directory private.

After restoring clients, remove the launcher through its original package manager, for example `uv tool uninstall belljar-web`, `npm uninstall -g @belljar/web`, `brew uninstall belljar`, or `sudo apt remove belljar-web`. For the macOS package, inspect `pkgutil --files io.github.vaknir.belljar` and remove only its installed files. Runtime versions, browser images, backups, search state and connected accounts are retained. Disconnect accounts explicitly before removing the server.
