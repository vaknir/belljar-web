# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

- **Changed (connected accounts, macOS): Belljar now asks you every time an agent opens a site with a saved sign-in**, whether you
  chose Remember or Use once. Before, any connected agent could open it without asking for up to seven days. The first
  `browse_open` returns `needs_user_decision`, `reason: request_code`, and opens nothing. The next one shows a Mac dialog for 40
  seconds, and only **Open** opens the site, once. Cancel, no answer or a busy screen opens nothing. Unattended jobs that use a
  saved sign-in stop working. Sites without one open as before. Restart every running Belljar server after upgrading: an old
  one still opens saved sign-ins without asking. The dialog does not stop an agent that can run commands on your Mac
  ([limits](docs/connected-accounts.md#approving-each-open)).
- Shortened the quick start, put installation first in the guide, and said plainly that some sites refuse automated browsers.
- Updated FastMCP to 4.2.12, which fixes [GHSA-fv6q-rxqh-729h](https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-fv6q-rxqh-729h).
  The flaw is in FastMCP's OAuth client with saved logins. Belljar does not use that client.
- Fixed: the dependency audit crashed on an advisory that names one exact version (`= 4.2.11`).

First run:

- A server whose browser was not set up for the installed version, including right after a package upgrade, now reads public pages as static HTML until `belljar setup` has run. It says so in `notice`. Before, `uvx belljar-web` without settings connected, but a default `fetch` failed on every page. An outdated image, a Docker problem or a refusal stays a failure. `browse_open` now says how to add the browser.
- Reading works with Python from python.org on macOS, which ships without CA certificates. Belljar then uses the `certifi` bundle, now a direct dependency. System certificates still come first, and a path in `SSL_CERT_FILE` or `SSL_CERT_DIR` is never replaced, even if it is wrong. Verification is always on, and a certificate that fails it has its own reason.
- `belljar setup --profile reader` and `belljar doctor --reader` no longer need Node.js. Without Node.js 20 or newer and npm, script inspection is off and setup says so. Belljar no longer requests page scripts where it cannot inspect them. Browser profiles still need it, and `belljar doctor` now reports an older version as a failure.
- The npm launcher tells a missing uv from one that is too old to download the required Python (0.12.3 or newer).
- `belljar setup` says that the browser is a download of about 1.3 GB. Missing or stopped Docker, failed downloads and a browser that does not start end in a plain message with the next step.

Clearer results:

- Listings start with the results. `extract={"fields":["results"]}` and `page.read_results` now share one order, with menus, filters and link strips after the content. An offset that skipped a menu now skips results.
- Pages laid out with tables, such as Hacker News, list their real rows instead of one row holding everything. Needs the new browser image.
- Bot walls such as Reddit's "Prove your humanity" are reported as `blocked` in every reading tool. Articles about CAPTCHAs are no longer refused because of a word in their title. A short page whose title, or one part of it such as the part before a dash, is a typical challenge title still is. In a session, a CAPTCHA box inside a longer page no longer stops the batch or offers a handoff.
- A static read of a page without readable text is `unavailable` with a hint. Before, it was `ok` and empty.
- A cancelled file download is reported in `cancelled_downloads` with a hint, in place of a plain success. Needs the new browser image.
- A stopped form submission no longer suggests asking the user for approval, because Belljar cannot send the request afterwards.
- Addresses refused up front, including localhost, come with one fixed explanation. Refused payment and sign-in hosts say that public documentation there can be read with the reading tools.

Whole paragraphs (needs the new browser image):

- `extract` on `browse_open`, `browse_act`, `browse_extract` and `browse_batch` returns whole paragraphs, with the words of links and code in place. The ordinary page view still shows up to 300 characters of each, with the links on lines of their own, and now marks the cut. Before, a paragraph was cut at 300 characters without any sign of it, and the words of its links were missing: “the American and the Soviet .” A date at the end of a long paragraph could not be found at all.
- A cut text is marked with `…`, also in a table cell. Column headers (60 characters) and labels of links and buttons (500) are still cut without a mark. Pass the ref in `refs` to get the rest, as far as the snapshot holds it: up to 6,000 characters per paragraph. Article and table lines have no refs. Read the same words with `fields=["text"]` to get one.
- A search shows a long paragraph around the words searched for. `terms` shows up to three places per term. It no longer lists the links inside a paragraph on lines of their own: use `fields=["links"]` with `contains` to get the ref of one. `article` returns up to 50 lines by default. A reply holds up to 12,000 characters, 8,000 per page in `browse_batch`.
- A space that stands in an element of its own is kept: `20 November`, not `20November`.
- A table row also shows the words that stand in no column, after the last one. Before, they were left out without a sign.
- `from_heading` finds headings that are links or end in an edit or anchor sign, and says so when there is no such heading. `fields=["headings"]` lists headings that are links.
- Words that the page hides inside links or code are left out of whole paragraphs. Where only the layout shows that they are hidden, such as text pushed out of a small icon link, Belljar keeps only the first 300 characters of the paragraph, without the words of its links, and ends it in `…`. It does not analyse the layout of very large pages, of same-site frames or of content inside web components, so such words can appear there (R-S47).
- `omitted_term_indexes` also names a term that is on the page but not in the text shown. A record longer than a reply is shortened instead of ending the list.

Fewer tokens (Optimized and Advanced):

- After the first reply of a session, replies leave out what has not changed: the long policy text, routine counters, budgets that are not low and the definitions of site tools already sent. `catalog_version="refresh"` on `browse_extract` returns the definitions again. Omitting `catalog_version` no longer does.
- The Optimized tool list and server instructions are 43% shorter, and Reader's instructions 74%. The instructions of Reader, Optimized and Advanced now stay under 2,048 characters. The old ones of Optimized and Advanced were longer than the 4,096 characters Claude Code documents as its limit, and their last safety rule came at the end.

- When a click is refused because the session was opened with `read_only`, the reply now says so and that the page can be opened again without it. It does not offer this after a decision, at a payment or on a human verification page.
- A refused action value names its limit. When refs give nothing, the reply says which field to use.

Safety:

- The Optimized instructions now say that Belljar can miss a purchase button. They and `browse_act` say that the agent must never click anything that may buy, order or book. Only the long help text said so before.
- A site tool that changes the page runs only after a reply has shown its current definition. Before, a call written for an older form could fill the wrong field.
- A wrong argument to `browse_batch` or `browse_site_tool` is no longer quoted back in the error, and errors name the rule for combining `extract` fields.

Documentation:

- Corrected the benchmarks: the other browsers ran headless, which explains the completion gaps we reported on Yad2, Booking.com and Google Flights. Most of their tools were switched off, and a date that Belljar left out went unnoticed. See [the correction](docs/benchmarks.md#correction-the-other-browsers-ran-headless).
- Replaced `example.com` as the first test, because that page no longer has a heading.

## [1.6.2] - 2026-12-27

Includes the 1.6.0 and 1.6.1 changes below.

- Fixed table searches for labels split between a link and text in the same visible cell. Excluded columns stay excluded.
- Accepted redundant text and heading selections for literal term searches. Other conflicting filters still fail validation.
- Updated the research skill and the offline inspector prerequisite check.

- Fixed: a clickable label for a checkbox or radio button with more than 300 characters of text no longer ends the browsing session.
- Fixed: with the v3 snapshot, a dialog that holds only an embedded frame no longer ends the browsing session.
- Removed: the sweep of session containers left by a Phylax build (`phylax-web-session-*`). Remove any with `docker rm -f $(docker ps -aq --filter label=phylax-web.session=1)`.
- Removed: the undocumented setting name `BELLJAR_RESEARCH_SKILL`. Use `MCP_BELLJAR_RESEARCH_SKILL`.
- Removed: `build-release.py --sign`, the unused `classify_fn` session hook, and support for custom handoff engines that send `jpeg_b64` instead of `jpeg`.
- Removed: `scripts/verify-installed-browser.py`, and other code nothing called.
- Fixed: a page check that outlives its wait budget now reports `wait_limit_reached`.
- Faster: filling a long card within its character limit, extracting with an offset and serializing browser frames do less work. The output is unchanged.

## [1.6.1] - 2026-12-25 (not published)

- Updated the pinned `libc6` and `libc-bin` security fix in both browser images to `2.39-0ubuntu8.14`, so they build again.

## [1.6.0] - 2026-12-22 (not published)

- Links are complete or marked as left out. A page view shows `href_omitted` for a long address instead of cutting it. Use `browse_extract` with `refs`, `records` or `fields=["links"]` for the full address. Links to the same site now keep their `#` part.
- Read tables built from ARIA grid blocks, including grids with layout wrappers. A header is only used when it stands above its column.
- Report `unreadable_rows` when a page shows rows whose contents are missing from the snapshot.
- Raise the size limit for static page reads with `BELLJAR_MAX_PAGE_BYTES`, up to 5,000,000 bytes (#19). The default is unchanged.
- Updated FastMCP to 4.2.11 to address published security advisories.

## [1.5.0] - 2026-12-20

- Read semantic tables by column name. Coverage reports how many observed rows contain the requested cells. Truncated snapshots remain partial.
- Read articles as headings and prose from the saved snapshot, skipping navigation before the first main heading.
- Classify initial HTTP refusals without returning raw headers or page content.

## [1.4.0] - 2026-12-18

- New Optimized, Reader and Advanced setups include research guidance by default. Use `--no-research-skill` to opt out.
- Search for multiple terms in one captured document and read grouped passages. Improved results for large documents, dynamic lists and right-to-left cards.
- Open anonymous read-only sessions and compare up to three same-site pages sequentially with the existing network restrictions.
- Inspect optional local session statistics with `BELLJAR_SESSION_STATS=1`. Reply token estimates exclude model context and billing.
- Added opt-in DNS over HTTPS for networks with synthetic DNS answers (#18). System DNS remains the default. Public address validation still applies.

## [1.3.0] - 2026-12-16

- Required a client selection or explicit preparation for setup. Checked installer examples against the package version.
- Scoped pagination to explicitly linked tables and refused to follow an incomplete link index. Trimmed navigation around single DocBook sections in compact reads.

- Added short research reads, local follow-up queries and direct same-origin link following. Queries can reuse a recent page for 30 seconds. Use `refresh=true` to request a fresh read.
- Overlapped bounded script inspection and browser preparation. Interactive sessions briefly wait when slots are busy.
- Added compact visible table rows with pagination references and literal filtering.
- Added release inventories for Python and both browser platforms, verified signed provenance before drafting, and added a maintainer preflight for immutable releases.
- Added first-read instructions, a contribution guide and the current stable support policy.

## [1.2.0] - 2026-12-16

### Changed

- Compact reads return link labels and group repeated inspection warnings. Request destinations with `links` and full diagnostics with `details=true`. Use `mode="full"` for inline links.
- Reading a collection of article cards preserves the list instead of returning just the first card.

### Reading modes

- Reader supports Docker-free static setup, diagnostics, upgrades and rollback. It cannot execute page JavaScript.
- In Optimized and Advanced, optional Auto mode detects common loading states and missing targeted evidence. Isolated Chromium remains the default.
- Compact fetch can find passages, look up links and continue from a short-lived snapshot.

### Added

- Targeted reads can request `extract.brief` to defer site tool schemas and omit routine network telemetry. The default response stays unchanged.

## [1.1.1] - 2026-12-16

### Changed

- The default Optimized profile can navigate directly to another public HTTPS URL on the same site in the current session. Sign-in and human handoff still require Advanced and explicit opt-in.
- Existing clients keep their configuration. After upgrading the launcher, rerun `belljar install codex --profile optimized` with your client identifier and restart the client.

## [1.1.0] - 2026-12-15

### Security

- Updated FastMCP to 4.2.10 and the development dependency filelock to 4.6.1 to address published advisories.

### Added

- The wheel includes the Public Suffix List, sandbox profile and helper assets. Installed releases keep writable data in a private per-user directory.
- The Belljar CLI prepares the browser, configures six MCP clients with backups, and supports staged updates and rollback.
- The release workflow builds a multi-architecture browser and packages the same tested wheel for npm, Homebrew, macOS and Debian.
- Compact reads can return filtered rows and named navigation links together. Clients reading only text can
  opt into [single-copy session JSON](docs/session-mode.md#single-copy-session-json).

- [Compact session responses](docs/session-mode.md#compact-responses-and-targeted-reads) with versioned pack
  and site lists, optional field selection on open and act, and `browse_extract` for the current snapshot.
- [Adaptive browser readiness](docs/session-mode.md#adaptive-browser-readiness) for pages with background polling.
  This experimental mode is off by default. Rebuild the browser image with `sh scripts/setup-online.sh` to use it.
- Repeated benchmark trials and automatic checks for incomplete or differing answers across drivers.

- [Paged result reads](docs/site-tools.md#reading-fewer-rows) for `page.read_results` with optional `limit`,
  `offset` and snapshot-bound `cursor`. Existing empty arguments still read as many rows as fit.
- The [comparison script](docs/benchmarks.md#reproducing) accepts `--encoding` for optional tokenizer counts.

### Fixed

- Multi-row lists keep their display order ahead of simple navigation strips. Long secondary descriptions
  shrink when needed to keep a details control visible. Compact batches require a target for Enter and Space.
- The benchmark understands Playwright MCP target arguments and linked snapshots, and recognises GitHub
  closure events split across nodes.

- Anonymous browsing of identity-provider sites such as Google works with connected accounts enabled. Their saved cookies remain excluded.

- Full snapshots and result lists stop formatting rows at the character budget. A full refresh restores the
  synthesized tool list. Clearing page history also discards cached tools.
- Static analysis counts partial downloads, handles UTF-8 batches, reports library scan errors and stops the
  inspector on cancellation. Script reports retain document order even when some downloads fail.

- Pages that wait for the browser to be online stayed half loaded, in `fetch` and in sessions, with nothing refused or
  counted: the browser container has no network interface, so Chromium reported `navigator.onLine === false` and never
  fired `online` (seen live: a registrar's domain search that never started). Each page is now told that the browser is
  online, also after a navigation, a closed popup and a human handoff. This is not a guard and no guard changes. **Run `sh scripts/setup-online.sh` again**: the fix is in
  the browser image.

## [1.0.0] - 2026-12-14

The first release; nothing has been published before it. Full notes, including what has and has not been tested and the
known issues: [docs/releases/v1.0.0.md](docs/releases/v1.0.0.md). If you ran an earlier, unpublished build, read
[Upgrading from a pre-release build](#upgrading-from-a-pre-release-build).

### Added

- Six adversarial pages in the offline security evaluation (`--only adv-`): payment controls in an iframe, disguised and
  relabelled buttons, secrets and path tricks in addresses, redirect chains, state changes after a login, hidden
  injection text and a 4,000-node page. What they found is in the security model as R-S52.
- [Benchmarks](docs/benchmarks.md) against the Playwright MCP on GitHub, Google Flights and a hotel booking engine, and
  `scripts/compare-mcp-tokens.py` to reproduce them (`--suite github|flights|hotel`).
- `fetch`: online browsing in a disposable, network-less Chromium container, behind a relay that allows public unicast
  addresses on port 443 only; sanitized Markdown wrapped as untrusted evidence. `fetch(render=false)` for a static HTTP(S)
  fetch with passive script screening.
- `web_search` through a local SearXNG bound to `127.0.0.1`.
- **Experimental, opt-in** session mode (`BELLJAR_SESSIONS=1`): `browse_open`, `browse_act`, `browse_close`; ref-based
  snapshots and deltas; payment, login-state, commit, site-binding and step-up guards; budgets and hard ceilings. One
  session per server process, at most two on the machine (`BELLJAR_SESSION_SLOTS`); a second one starts only if Docker's VM
  has enough free memory.
- **Experimental, opt-in** [site packs](docs/site-packs.md) (`BELLJAR_PACK_DIR`, needs `BELLJAR_SESSIONS=1`): operator-written
  declarative tools for one exact origin and path prefix, compiled on the host into ordinary `browse_act` actions and run
  through the same guards. Adds `browse_pack_call` and `available_pack_tools` in session results; with the variable unset
  the tool surface is unchanged.
- **Experimental, opt-in** [synthesized site tools](docs/site-tools.md) (`BELLJAR_SITE_TOOLS`, needs `BELLJAR_SNAPSHOT_V3=1`):
  a few typed tools built on the host from the live page (fill a form, click a filter, fill an open dialog, read the
  result lists), without a model. Adds `browse_site_tool` and `available_site_tools` in session results; every call
  compiles to ordinary `fill_controls` / `click` actions under every `browse_act` rule. With the variable unset the tool
  surface is unchanged.
- **Experimental, opt-in** same-site `navigate` (`BELLJAR_SITE_NAVIGATE=1`, needs `BELLJAR_SESSIONS=1`): a `browse_act` action that
  loads another address of the session's own site (its exact registrable domain), judged like a click on a link to that
  address. At most 60 per session, 2 s apart, and only as the last action of a call. Every redirect hop is judged by the same
  exact-site and host-category rules. With the variable unset the tool surface is unchanged.
- `BELLJAR_SESSION_MAX_S` (600-3,600 s, default 600): a session's runaway ceiling, kept apart from the idle time. See
  [docs/session-mode.md](docs/session-mode.md#limits).
- `BELLJAR_SESSION_MAX_REQUESTS` (2,000-6,000, default 2,000): the per-session request budget, for long same-site scans. The
  container's request ceiling is now 6,000 (rebuild the image).
- Snapshot v3 folds a date picker into one line per month: every day keeps its ref, shared states (unavailable, checkout only,
  minimum stay) are listed once, and a changed day redraws only that line in a delta. A month that cost several thousand
  characters as week rows now takes about 500.
- Session mode needs the rebuilt sandbox image (`scripts/setup-online.sh`) even with both settings unset: the host now asks
  for the `navigate` capability and sends the exact-site rules, and refuses an older image at start (fail closed).
- **Experimental, opt-in** sign-in: a secret file (`BELLJAR_SECRET_DIR`, `type_secret`) or a native macOS prompt (`prompt` in
  `BELLJAR_LOGIN`, `ask_secret`).
- **Experimental, opt-in** human handoff and Google sign-in (`handoff` in `BELLJAR_LOGIN`): a live view for the user on a
  loopback listener, with a native approval prompt on macOS that keeps the link out of the model's result (the link is in
  the result if the prompt fails to start, on other systems and in phone mode).
- **Experimental, opt-in** viewer from one phone over Tailscale (`BELLJAR_TAILSCALE_PHONE`), private phone sign-in
  (`BELLJAR_HANDOFF_CREDENTIALS`), and connected accounts on macOS (`BELLJAR_CONNECTIONS`).
- Coordination between server processes: one human step (handoff, password prompt, desktop sign-in) at a time per OS
  account, a request code on every window that asks you for something, and disconnects that reach every server.
- All settings are validated at start. The server refuses to start on a value it cannot use, a missing prerequisite or an
  unknown `BELLJAR_*` name.
- An offline security evaluation ([evals/security/](evals/security/README.md)); no AI model is involved.
- CI and security scanning workflows with actions pinned by SHA, Dependabot and `SECURITY.md` (the workflows have not run
  on GitHub yet). While the repository is private, CodeQL, dependency review, Scorecard and the SARIF uploads are skipped
  and the other scanners still gate; the weekly live-internet run is opt-in (`LIVE_SMOKE_SCHEDULE`).
- `LICENSE` (Apache-2.0), [third-party notices](THIRD_PARTY_NOTICES.md), README and `docs/` (security model, architecture,
  session mode, human handoff, design records).

### Security

- On an anonymous page, a background post of one of the page's frames to another site (a tracking pixel such as Facebook's
  `/tr/`) during a click that sends no form is still refused but no longer stops the action with a `commit`
  decision: it is said in `dropped_state_changes`. Commit-shaped addresses and hosts, typing, keys, selects, submits and every
  signed-in, connected or handed-off session are unchanged (security model R-S51).
- A date-picker day whose label says "Checkout only", "Check-in only" or "No check-in" is no longer a payment control for that
  phrase alone; every other payment word on it still counts.
- The same-site test in the container is now the exact registrable domain: a name under a Public Suffix List rule below
  the session's site (`bucket.s3.amazonaws.com` under `amazonaws.com`) is another site for every link, redirect hop,
  frame, cookie, captcha-handoff post and payment-handoff merchant check, on the host and in the container (both used a
  plain suffix test before).
- A session's idle timer now restarts on every valid call that finds it (reading results, a stale site tool, a guard
  refusal), not only on calls that reach the browser. The ceiling never moves, and a handoff never shortens a session
  whose ceiling is above 1,500 s.
- A static `fetch` (`render=false`) of a page built to be expensive could stop the whole server for minutes: the
  verification-page title check was quadratic on a page of `<title>` tags, and cleaning page text edited the parsed
  tree node by node; a long numbered list or table head, or many table bodies, cost minutes as well. Every
  construct measured is linear now, and both `fetch` paths parse in a pool
  of two threads of their own, apart from the event loop and its DNS lookups. Python releases whose
  `html.parser` is quadratic on unclosed tags (before 3.12.14 and 3.13.15) are no longer accepted.
- `fetch` turned a `!` in page text right before a link into a Markdown image (`![x](https://...)`), which a client that
  renders results as Markdown would load. It is escaped now (and page text inside a code block can no longer end the
  block early), and so is Markdown in the page title.
- A sign-in with no secret through Belljar left the session anonymous on a logged-in account, so read-only after login
  never started: a User ID submitted to an identifier-first page and approved on the phone or with a passkey, or a
  sign-in inside a cross-site frame on a verification page during a handoff. Submitting an identifier-first sign-in form
  now counts as a login, and so does a verification-page handoff in which a credential field was shown (R-e).
- A login, code, SSO or payment handoff in a session with no commit guard ended with none, and the result said one was
  armed: the page's scripts could change state until the agent's next action. Such a handoff now ends with a full guard,
  and `guard_state.commit_guard_armed` reports the container's own guard.
- A sign-in approved on another device (an identifier, then "approve on your phone") stayed half-finished for the whole
  session, so a later password or code request was offered as an ordinary login instead of a step-up only the user can
  complete. It now completes on the first page past the sign-in steps.
- The browser images no longer carry npm (used only to install the dependencies), whose bundled tar, undici and
  brace-expansion had published vulnerabilities, and take the patched Ubuntu dbus and libc builds. Trivy finds no fixable
  HIGH or CRITICAL vulnerability in either image.
- A typed secret with a variation selector, a Hangul filler or another default-ignorable character between its letters
  was not recognised by the secret scrubber and reached the model. The scrubbers (host and container), session text and
  the `fetch` body now judge one list of invisible characters (R-S48).
- A session could click through Chromium's certificate warning ("Proceed (unsafe)") in unpublished builds, which sent
  the site's cookies to the unverified server and showed its page to the agent. The image's managed policy now removes
  the way past the warning, and on any Chromium error page a session returns nothing from the page and runs only
  `back`.
- Browser guards are enforced at Chromium's network stack as well as in the page-level interceptor
  ([how](docs/security-model.md#what-the-code-guarantees)): methods, ports, WebSockets, service workers, the commit guard,
  read-only after login and the request budget apply to workers and cross-origin frames too. If they cannot be verified at
  start-up, nothing is browsed.
- A purchase button whose visible words are `aria-hidden` and whose real control is a transparent submit over it (Amazon's
  "Buy Now": a nameless clickable wrapper over `<input type=submit formaction=/checkout/entry/buynow>`) was clickable,
  caught only by the commit guard after the click. The snapshot now gives a nameless control the name of the control
  its click lands on (or the words it visibly shows, its label's or its wrapper's), with that control's submit and form
  facts, and the guards count the container's `submit` fact: such a button is a `payment_control`, refused before
  anything is clicked. Styled checkboxes (a visual over a hidden input) get their labels and checkbox role the same way.
- `type`, `select` and `fill_controls` hit-test the field like `click` does: a field under a dialog, a date picker or any
  other layer is `obscured` (with `covered_by`) instead of being filled out of sight. A typed value the page threw away
  is `value_unchanged`, never `done`.
- Narrowed on purpose: a control label of 12 words or more (a sentence that describes something, such as Booking's
  "Preferred Partner Program" info button) no longer counts as a payment control on a bare "pay", "buy" or "purchase", and
  "at checkout", "during checkout" and "in checkout" name a step of the flow, not an action. The strong phrases ("buy now",
  "place order", "proceed to checkout"...) count at any length, and payment forms, paths and the commit guard are
  unchanged. Snapshot v3's folded result rows show each control once, without its link address, with names capped at 80
  characters (the ref is what the agent acts on).
- Booking hand-offs are payment controls: a button, a clickable or an off-site link that says "continue to book",
  "proceed to book", "book with", "book now" or "complete booking" (Google Flights' "Continue to book with Lufthansa
  airline for 2150 US dollars") is refused before it is clicked, however long its label. A price written out
  ("2150 US dollars", "12 euros") or with an ISO code on either side ("EUR 450", "450 USD") keeps a long label from being
  discounted as a description, like a currency symbol does.
- `type` no longer fails when a combobox moves the typing into its own popover field (Google Flights' "Where to?"): if the
  target's value did not change and another visible text field has the focus and holds the typed text, the action is
  `done` with `focus_shifted: true`. If neither holds it, it is still `value_unchanged`.
- Label fusion is for controls that act by themselves only. A container (a listbox) is never named after a control
  inside it; its only fallback is a heading or caption of its own. A wrapper with a heading, a list, a table or sections
  of its own never lends its words to a control. Snapshot v3: a "card" with a section heading (level 1 or 2) in its
  middle, or with two headings, is a page section, not a result row, and is drawn as ordinary lines.
- Result rows and deltas (snapshot v3):
  - a node's name may be 500 characters (it was 200); an ordinary line shows 200, the first control of a folded row 280
    (cut at a word), a row's other controls 80;
  - with site tools on, a snapshot shows the first 10 rows of a list `page.read_results` covers, then
    `... +N more rows (call read_results)`; `page.read_results` returns every row in full (1,200 characters a row, 24,000 in
    all), and the row a delta reports as changed (an itinerary just expanded) comes back whole too;
  - an address the page rewrites in place (`history.pushState`) no longer forces a full snapshot: while more than half of
    the page's frame survives, the result is a delta with a `url:` line;
  - an in-place expand that mounts many nodes in one place is a delta of that subtree even on a small page.
- No tool result or tool error can hold an `untrusted_page_evidence` tag other than the genuine pair around the evidence,
  in the spellings the [security model](docs/security-model.md#what-the-code-guarantees) lists as covered.
- Text outside the wrapped evidence (titles, addresses, findings, reasons, search results, error texts) is cleaned of
  invisible and control characters and size-limited ([which
  ones](docs/security-model.md#what-the-code-guarantees)). Addresses are percent-encoded. The size limit keeps the keys
  that carry a decision, a handoff or the wrapped evidence, and says when it leaves something out
  (`size_limit_notice`). `web_search` counts the results it leaves out (`results_omitted`).
- The static path (`fetch(render=false)` and its script downloads) could be steered to loopback, LAN and cloud metadata
  addresses in unpublished builds, by an address, a redirect or a script address whose digits or dots were written in
  other Unicode characters (fullwidth `127`, for example). Addresses are now judged as the HTTP client will dial them,
  and every connection is checked again as it is made.
- A form address that starts `//` is judged as a path as well, and a form that posts to a listed payment host is a
  payment form.
- An address no parser accepts no longer ends a call in a tool error or stops clicks on unrelated controls; acting on it,
  or in a form that has it, still needs your decision. A bracketed host that is not an IPv6 address is rejected.
- Payment protection in session mode is a layered best-effort stop, not a guarantee.
- FastMCP 4.2.4 fixes GHSA-78c8-3jhx-5mg7, which is unreachable here (no OAuth, no HTTP listener).
- Reviewed during development; not externally audited. Residual risks and measured
  [known gaps](docs/security-model.md#known-gaps-measured-by-the-offline-evaluation) are in the
  [security model](docs/security-model.md#residual-risks).

### Known issues

- No WebSockets and no service workers in `fetch` or sessions; no `PaymentRequest`, FedCM or request streams.
- Real-site compatibility has not been tested since those were switched off.
- The human handoff has not been exercised against a real Google sign-in or real CAPTCHA providers.
- The rest, protection gaps included: [release notes](docs/releases/v1.0.0.md#known-issues).

### Upgrading from a pre-release build

Only for those who ran an unpublished build. None of this applies to a new installation.

#### Phylax Web is now Belljar

The project, its package and every name it puts on your machine were renamed on 2026-12-13. Nothing changed in what the
tools do: tool names, schemas, the `<untrusted_page_evidence>` wrapper and the host/container protocol (v5) are the
same, and so are the descriptions and server instructions with sessions off or on, except that a few texts shown with
`prompt` in `BELLJAR_LOGIN` or with `BELLJAR_CONNECTIONS=1` now say Belljar (and `BELLJAR_CONNECTIONS`) where they said
Phylax. For **this release only**, the old names are still recognised
as below; the next release drops them.

| Was | Now | During this release |
|---|---|---|
| `PHYLAX_*` settings | `BELLJAR_*`, same meaning and values | a `PHYLAX_*` name **stops the start** and names its `BELLJAR_*` replacement (the removed names in the table further down keep their own message). Rename them in your MCP client's `env` block |
| package `phylax-web-mcp`, module `phylax_web` | package `belljar-web`, module `belljar_web` | run `uv sync` once to install the new command |
| command `.venv/bin/phylax-web-mcp` | `.venv/bin/belljar-web-mcp` | `phylax-web-mcp` still starts the same server. The client entry name (`phylax_web`) is yours: renaming it to `belljar_web` changes the tool prefix your client shows |
| images `phylax-web-online:local`, `phylax-web-render:local` | `belljar-sandbox:online`, `belljar-sandbox:render` | the setup scripts build and pin the new tags; remove the old images with `docker image rm` once no server uses them |
| `~/Library/Application Support/Phylax` (locks, connected accounts) | `…/Belljar` | while a `Phylax` folder exists it is still the one used, so old and new servers share their locks and your connected accounts stay. To finish the move, quit every server and rename the folder to `Belljar`. If both folders exist (an old build recreated `Phylax`), sessions answer `lock_unavailable` and connected accounts are unavailable until you merge them into `Belljar` |
| session containers `phylax-web-session-*` (labels `phylax-web.*`) | `belljar-web-session-*` (`belljar-web.*`) | leftovers are swept by the same rules as new ones, which includes running the pinned image: after a rebuild, remove them with `docker rm -f $(docker ps -aq --filter label=phylax-web.session=1)` |
| Compose project `phylax-web` (search) | `belljar-web` | run `docker compose -p phylax-web down` before `docker compose up -d`, or the new search container cannot take the port |

**1. Rebuild the browser image** (`sh scripts/setup-online.sh`). The host and the container check a protocol version, now
5: sessions and browser `fetch` refuse an older image and say to rebuild. `data/` (the Public Suffix List and its pin)
must be present.

**2. Restart every running Belljar server.** Older ones do not take part in the coordination between processes
([R-S27](docs/security-model.md#session-mode)).

**3. Expect these behaviour changes since earlier builds:**

- Submitting a one-field sign-in form (a User ID or e-mail address and a "Sign in" / "Next" that continues on another
  device) makes the session read-only, as typing a password does.
- A `fetch` title is shown as the body is: `<` as `&lt;`, and Markdown escaped. The `fetch` body and session text no longer
  carry invisible or direction-changing characters out of place (`fetch` shows a space, sessions nothing).
- The server needs Python 3.12.14+ or 3.13.15+ (`uv sync` picks one; an old uv may need `uv self update` first).
- On a Chromium error page, real network errors included, a session can no longer read the page or use its Reload
  button. Only `back` runs (`error_page`); if there is nothing to go back to, close the session.
- Web workers and out-of-process frames could get past browser guards (methods, commit guard, read-only after login,
  request budget, WebSockets, service workers); so could a script's own `OPTIONS`, speculation-rules prefetch, streamed
  request bodies, Reporting API uploads, `PaymentRequest`, FedCM, prerender and the autofill lookup. Now no WebSocket
  connects and no service worker registers from any context, and pages have no `PaymentRequest`, FedCM, request streams
  or speculative loading. A `307`/`308` answer to a `POST` is followed with its body only where the original rule allows
  the new address (before, a login `POST` could be carried to another site).
- A state change approved before a commit guard was armed or replaced, and arriving after, is refused without stopping the
  running action; it is counted in `network.stale_state_changes` and reported in `dropped_state_changes` (R-S41).
- Strings in tool results that spelled a wrapper tag (titles, addresses, search results, error texts) now come back with
  that `<` percent-encoded or as `&lt;`.
- The `browse_act` description now says that only recognised purchase controls are refused.
- Addresses are judged more strictly on every path (`fetch`, links in the returned text, search results, session
  navigation and the relay). Refused now: host names that, as the HTTP client reads them, hold characters other than
  ASCII letters, digits, `-` and `_` between the dots, have an empty label or end in a number; numeric addresses not
  written as plain digits and dots; and IPv6 addresses outside `2000::/3`, IPv4-mapped public ones excepted (the deprecated
  site-local range was accepted before). International host names still work.
- In one-line strings outside the wrapped text, invisible characters that are not part of real text now show as a space;
  Japanese ideographic variation sequences are among them.
- A form that posts to a listed payment host, or whose path starts `//` and names a payment or account action, now stops
  as one. Where a payment and a lesser stop both apply to one action, it is reported as the payment; after a login, `Enter` in a
  field can still be reported as an account action. Either way the action stops.
- A `web_search` result address may now be up to 4,096 characters once percent-encoded (before, 2,048).
- `type_secret`: every problem with the file itself is one `secret_error: unusable`; failed reads are bounded
  (`attempts_exhausted`); a file written while two servers sharing the secret directory were both waiting is refused to
  both (`contested`).
- Two sessions can run on one machine. Session containers get `--oom-score-adj=500`; no container gets swap.
- A `browse_connect` that no decision announced a request code for first returns `reason: request_code` and opens nothing.
- The slot and human-step locks live in one per-user directory (`~/Library/Application Support/Belljar/locks/`, the same
  path on Linux).

**4. Update your MCP client's `env` block.** The settings were reduced and renamed, with **no aliases**. The server now
**refuses to start** if it finds an old or removed name (with any value, empty or `0` included), an unknown `BELLJAR_*`
name, a value it cannot use or a setting whose prerequisite is missing. The message names the variable and the
replacement, never a value; it goes to stderr and to the MCP client as the error of its first request.

#### Migrating environment settings

| Old | New |
|---|---|
| `PHYLAX_WEB_SESSIONS=1` | `BELLJAR_SESSIONS=1` (unset, empty or `0` is off; any other value is an error) |
| `PHYLAX_SESSION_HANDOFF=1` | `BELLJAR_LOGIN=handoff` |
| `PHYLAX_LOGIN_SECRET_PROMPT=native` | `BELLJAR_LOGIN=prompt` (both: `BELLJAR_LOGIN=prompt,handoff`; `prompt` is an error outside macOS) |
| `PHYLAX_HANDOFF_REMOTE=tailscale` with `PHYLAX_HANDOFF_REMOTE_PEERS=<phone>` | `BELLJAR_TAILSCALE_PHONE=<phone>`: exactly one Tailscale address, needs `handoff` |
| `PHYLAX_HANDOFF_REMOTE` without pinned peers, or several peers | gone: remote access is one pinned phone |
| `PHYLAX_HANDOFF_REMOTE_HOSTNAME` | removed: the phone link always uses this computer's Tailscale address, no MagicDNS name |
| `PHYLAX_HANDOFF_REMOTE_ADDR` | removed: the address always comes from the Tailscale CLI (IPv6 if the phone's address is IPv6) |
| `PHYLAX_HANDOFF_REMOTE_ALLOW_LOCAL` | removed: you can no longer open the phone viewer from this computer |
| `PHYLAX_HANDOFF_NATIVE` | removed: macOS always uses the native approval prompt for local handoffs (the link only if the prompt fails to start) |
| `PHYLAX_PSL_DIR` | removed: the committed list in `data/` is always used |
| `PHYLAX_WEB_USER_AGENT` | removed: static fetches send the built-in User-Agent |
| `PHYLAX_HANDOFF_FRAME_ANCESTORS` | already unused; now refused |
| `PHYLAX_SESSION_` + `WALL_S`, `REQUESTS`, `WIRE_BYTES`, `CONNECTIONS`, `CONCURRENT_TUNNELS`, `ACTIONS`, `TYPED_CHARS`, `SECRETS`, `MEMORY_MB` | removed: fixed at the former defaults |
| `BELLJAR_SESSION_IDLE_S` | kept, with a new default of 300 s: whole seconds from 1 to 600 (the wall), needs `BELLJAR_SESSIONS=1`. Every call restarts the idle time; the wall is never extended |
| `PHYLAX_HANDOFF_` + `TTL_S`, `OPEN_S`, `VIEWER_LOST_S`, `MAX_FPS`, `QUALITY`, `MAX_FRAME_BYTES`, `GESTURE_WINDOW_MS`, `WALL_ALLOWANCE_S`, `COUNT` | removed: fixed at the former defaults |
| `PHYLAX_SECRET_PROMPT_` + `PROMPTS`, `PROMPTS_PER_ORIGIN`, `OTP_PROMPTS`, `TTL_S`, `DECLINES` | removed: fixed at the former defaults |

**Deleting a removed numeric variable restores the default, which may be LOOSER than what you had set.** A lower number
(a shorter session, fewer requests, less memory, fewer prompts) has no replacement. Only these four could be set to `0`,
which turned something off. To keep it off:

| You had | It did | Now |
|---|---|---|
| `PHYLAX_SESSION_SECRETS=0` (default 6) | no `type_secret` fill, from a file or from the native prompt | leave `BELLJAR_SECRET_DIR` unset **and** leave `prompt` out of `BELLJAR_LOGIN` |
| `PHYLAX_HANDOFF_COUNT=0` (default 3) | every handoff was refused | leave `handoff` out of `BELLJAR_LOGIN` |
| `PHYLAX_HANDOFF_WALL_ALLOWANCE_S=0` (default 600) | every handoff was refused, and a native prompt added no time to a session | leave `handoff` out of `BELLJAR_LOGIN`. With `prompt` on, waiting for a prompt now adds to the session's time: only leaving `prompt` out prevents that |
| `PHYLAX_SECRET_PROMPT_PROMPTS=0` (default 6) | no native prompt was shown | leave `prompt` out of `BELLJAR_LOGIN` |

Unchanged names: `BELLJAR_SECRET_DIR` (now requires `BELLJAR_SESSIONS=1` and an absolute path), `BELLJAR_SESSION_SLOTS` and
`BELLJAR_SESSION_AUTH_MODE` (now require `BELLJAR_SESSIONS=1`; an invalid value is now an error instead of being clamped or
ignored), and the experimental
`BELLJAR_CONNECTIONS` (needs sessions and macOS), `BELLJAR_CONNECTION_DIR`, `BELLJAR_CONNECTION_KEY_FILE` (need
connections, absolute paths), `BELLJAR_HANDOFF_CREDENTIALS` and `BELLJAR_HANDOFF_PREFER_ELICITATION` (need the handoff;
only `1`, `0`, empty or unset).

Spaces around a value (list, address, number, mode or path) are ignored and a blank value counts as unset. On/off
switches are exact (`1`, `0`, empty or unset).

With equivalent settings, the rename itself changed no tool, schema, description or server instruction.
