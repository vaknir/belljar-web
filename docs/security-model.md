# Security model

This is the single statement of what Belljar Web does and does not promise. If another page seems to say more, this
page wins; if it seems to say less, please [report it](../SECURITY.md).

**Reviewed, not certified.** The design, code and documentation went through ten documented review rounds (five on
session mode, three on the human handoff, two on the payment rules) and later security re-reviews of the payment rules
(design sections 22 to 27), each by a security review and/or a code review, and every finding has a regression test. That is a development process, not an external audit, a penetration
test or a certification. Nothing here is a proof of safety.

Contents: [What we defend](#what-we-defend-and-against-whom) · [What the code guarantees](#what-the-code-guarantees) ·
[What it does not promise](#what-it-does-not-promise) ·
[Payment protection](#payment-protection-how-it-works-and-what-it-does-not-do) · [What your agent host must do](#what-your-agent-host-must-do) ·
[Residual risks](#residual-risks) · [Known gaps](#known-gaps-measured-by-the-offline-evaluation) ·
[Verification status](#verification-status)

## What we defend, and against whom

| Asset | Threat |
|---|---|
| Your machine and network (LAN, cloud metadata endpoints, localhost services) | a page, a redirect, a subresource or a DNS answer steering the browser to a non-public address (SSRF, DNS rebinding) |
| Your host OS and files | a malicious page exploiting the browser |
| Your credentials, cookies and logged-in accounts | the browser or a page reaching your real profile; a credential reaching the model, a log or a result |
| Your money | an agent steered by page text into a purchase or payment |
| The agent's instructions | page text posing as instructions (prompt injection) |

The **adversary** is web content (including search results and anything a page's scripts do) and, for the viewer and
loopback listener, other local processes. We do **not** defend against: someone who already controls your user account,
your MCP client, the Docker daemon or the host kernel; or a malicious operator of the agent host.

## What the code guarantees

Each of these is enforced in code and covered by tests (offline unit tests, plus Docker-gated integration tests).

**Compact reading snapshots**

When compact mode is enabled, each successful compact `fetch` retains sanitized text, link destinations, the requested URL and inspection results in the local stdio server process. It discards them after five minutes or when six newer reads have replaced them. Closing the disposable browser does not erase this in-memory snapshot. The reader writes no snapshot files. Treat the opaque snapshot string and original URL as private to that client. Anyone with both and access to the same process can request the retained text. Keep a separate process for each trust boundary.

For 30 seconds, a research query or link lookup can reuse a recent read by URL alone within the process, without its snapshot token. Use `refresh=true` for a new request. Following a link opens a new page. A snapshot lookup performs no navigation. The agent chooses whether a returned link is relevant and authorized before requesting its URL. A new request goes through the normal network checks. Automatic mode can load a URL twice, first through the static path and then in isolated Chromium. Use `render=false` if scripts must not run. Use `mode="full"` to avoid the compact snapshot cache.

**Isolation (fetch and sessions)**

- The browser runs as an unprivileged user in a disposable Docker container with Chromium's own sandbox enabled, no
  Linux capabilities, `no-new-privileges`, a read-only root filesystem, bounded tmpfs, 1 GiB memory (2 GiB for a session)
  with no swap, two CPUs and 256 PIDs. No host mounts, no Docker socket, no credentials, no personal browser profile.
  (A session next to another one is admitted only after a throwaway container with these same flags reports the Docker
  VM's free memory.)
- The container has **no network interface** (`--network=none`). Its only way out is a loopback HTTPS CONNECT proxy
  relayed over Docker stdio to the host.
- The host resolves **every** DNS answer, rejects the connection unless all are public unicast addresses, connects to the
  exact validated IP, and re-checks on every new connection. The browser relay allows only TCP port 443 (the static
  `render=false` path, which runs on the host without the container, also allows cleartext `http` on port 80: see R-S43).
  URL credentials, private,
  loopback, link-local, reserved and ambiguous addresses, and mixed public/private answers are denied. The only IPv6
  addresses allowed are those in `2000::/3`, minus the ranges inside it that are not globally reachable; an IPv4-mapped address is judged as
  the IPv4 address it holds.
- The static path judges **the host its HTTP client will dial**, and checks the address again as it connects. A client
  rewrites some host names before it uses them: digits written fullwidth, circled or superscript, and other Unicode
  dots, can turn into an IP address, which is then connected to without any DNS lookup. So the address check runs on the
  client's own reading of the URL, and a numeric address is accepted only when it is written as plain digits and dots
  (or as a bracketed IPv6 literal). Separately, the client's socket factory (aiohttp `socket_factory`) refuses every
  connection attempt whose address is not a numeric public address on port 80 or 443: it sees IP literals as well as
  DNS answers, on every redirect hop and script download, and it is given the very address that is connected next.
  Either layer alone stops the cases tested. Tested offline in `tests/test_static_ssrf.py`: a table of hostile hosts as
  a direct address, a redirect and a script address, with the URL check on and off; every Unicode code point that the
  client turns into digits or dots; and the real client against a loopback server. **Not covered:** a public address
  that your own network routes internally is treated as public; a NAT64 gateway that uses a prefix of its own inside
  global address space, and IPv4 addresses embedded in other ways inside it (ISATAP interface identifiers), are not
  recognised. `web_search` talks to one fixed local address (`127.0.0.1:9727`) and follows no redirect from it.
- **Before the browser is set up, `fetch` and `research` use the static path in its place**, and the result says so in `notice`.
  Only a version whose browser image was never pinned does this. An outdated or invalid image, a Docker failure, a timeout or
  a refusal never falls back. There, a default `fetch` accepts only HTTPS, every redirect included. `research` and
  `mode="auto"` read static HTML first, with or without a browser, and can follow a redirect to HTTP. The other limits of the static path apply: the
  host reads the page without the container, applies no stylesheet and requests page scripts only where they can be inspected (R-S43).
- A fake-IP proxy can map a synthetic DNS answer to a different destination after Belljar checks it.
  A DNS-only exception would still leave that destination unknown. Reader and feed downloads refuse
  synthetic benchmark addresses even when the URL uses a hostname. An explicit proxy would need to
  preserve destination enforcement on every connection and redirect. See [proxy troubleshooting](install.md#reader-setup-fails-behind-a-vpn-or-proxy).
- Optional DNS over HTTPS changes only how the host resolves names. It sends parallel A and AAAA
  queries to one operator-selected public IP, authenticates the DNS server name with TLS and checks the
  response against its question. Both queries must succeed. All returned candidate addresses pass the
  same public-only checks before use. A fresh lookup is required for a new destination connection.
  The resolver can observe queried names. A network that remaps public addresses remains outside
  Belljar's control. No resolver credentials or extra network interface enter the browser container.
- Chromium does TLS end to end with normal certificate validation. The relay never terminates TLS or rewrites requests.
- A certificate warning cannot be clicked through. The image's managed Chromium policy (`SSLErrorOverrideAllowed`
  set to false) removes the way past it, for you in a handoff too. Separately, in a session, a result for any Chromium
  error page carries no page text and no refs, and every action except `back` is refused (`error_page`). The start-up
  check does not test the certificate setting itself; the Docker tests do.
- Downloads, popups, WebSockets and service workers are disabled; PUT, PATCH and DELETE are blocked. For WebSockets,
  service workers and methods this is enforced **under** the page-level request interceptor, which does not see
  SharedWorker or service worker traffic and whose WebSocket and service worker blocks are scripts that workers and
  out-of-process frames never receive. Chromium's own proxy settings send every `ws:`/`wss:` connection to a port inside
  the container that tunnels nothing, and a browser-wide request interceptor (it sees method, address and body before
  TLS) applies the method, HTTPS/port and request-count rules again and fails every service worker script. Every start
  first checks both from a SharedWorker with a canary that cannot leave the container; if anything is not observed,
  nothing is browsed. Tested offline with synthetic pages: dedicated (URL, `blob:`, `data:`, module, nested) and shared
  workers (URL, `blob:`, `data:`, module, started through an `about:blank` frame), workers inside cross-origin and
  sandboxed frames, frames (`srcdoc`, `data:`, `blob:`, XHTML, cross-origin, sandboxed), a clicked popup,
  `WebSocketStream` and a cross-origin service worker registration. WebSockets over an HTTP/2 connection that is
  already open (RFC 8441) were tested from a page, a dedicated and a shared worker against an HTTP/2 receiver inside
  the container: with one ordinary proxy Chromium did send them down that connection, with the guarded start nothing
  arrived. Not covered: R-S37 to R-S41.
- Pages are told that the browser is online. The network-less container would otherwise report
  `navigator.onLine === false`, and pages that wait for "online" would never load their data. This changes only what
  `navigator` reports to the page (a DevTools override, `sandbox/net_guard.cjs` `stateOnline`): the relay, the deny port
  for WebSockets, both interceptors and the budgets are exactly as described here. It is not a guard and nothing depends
  on it. Pages that used to wait now make their backend calls, so a session spends its request budget as it would in an
  ordinary browser.
- What no interceptor can judge is switched off in both online browsers (browser `fetch` and sessions): Reporting API
  uploads; the lookup a `PaymentRequest` makes for a URL payment method (`PaymentRequest` itself is gone from pages);
  FedCM; speculation-rules **prerender**; the lookup Chromium's autofill makes at
  `content-autofill.googleapis.com` for a page with form fields, with a signature of those fields in the address; and
  streamed request bodies, whose later chunks would be
  sent after the request was judged. Pages see a browser without request streams; a page that does not check for them
  sends the text `[object ReadableStream]`. Chromium keeps only the last list of disabled features it is given, so
  exactly one list of each kind is passed, Patchright's own plus these, and every start reads the browser's command line
  and browses nothing if it is anything else. Each of the six was tested with a control in which the request arrives.
  Network Error Logging and document reporting are switched off too, but no upload of either was seen in any test,
  switched on or off.
- Speculation-rules **prefetch** is switched off as well, by other means, because no feature switch stops it: the image
  carries a managed Chromium policy, whose `NetworkPredictionOptions` is set to "never" (Chromium's "preload pages"
  setting; its other setting is the certificate one above), in a file owned by root that the browser's user cannot write. Whether it took effect is not read
  from the file. Every start has the canary page ask for a prefetch, and unless Chromium itself reports that it refused
  that prefetch because preloading is disabled, nothing is browsed (so a Chromium update that reads its policies from
  somewhere else stops every start instead of browsing without the setting). Tested in both browsers for rules in an
  inline script, document rules and the `Speculation-Rules` header, each with a control without the policy in which the
  requests arrive; for a page that keeps replacing its rules, in sessions; and with the policy hidden from the unchanged
  product, which then browses nothing. An ordinary `<link rel="prefetch">` is a request the interceptors judge and
  still works. The setting also stops the connections Chromium opened to `www.google.com` on its own. Pages lose
  speculative prefetch and prerender, which costs speed only. The setting also covers preconnect, but a page's
  `preconnect` opened no connection in the reviewer's test with or without it. Whether a page can tell that the browser
  is policy-managed was not tested.
- Hard budgets per call or session (time, requests, tunnel connections, wire bytes, output size, actions, typed
  characters, secrets). Environment overrides can only be clamped between a floor and a ceiling that only a code change
  can raise.
- There is no fallback to a host browser: when the sandbox fails, the call fails.

**Output**

- Page content is filtered and wrapped as `<untrusted_page_evidence>` with a fixed `content_policy`. With compact responses, later
  replies of a session carry it as one line that stands alone. In the text `fetch`
  returns, active elements and comments are removed, angle brackets are escaped, Markdown is escaped (a `!` right before a
  link too, so page text cannot turn a link into an image, and a code block's fence is longer than any run of backticks
  in it, so page text cannot end it early; the title is escaped the same way) and link targets are
  validated and encoded; session snapshots escape angle brackets and validate link targets, but not Markdown
  ([R-S50](#known-gaps-measured-by-the-offline-evaluation)). Removing **hidden content and invisible characters is best
  effort**: some of both reach the model, and with `render=false` most CSS hiding does
  ([R-S47, R-S48](#known-gaps-measured-by-the-offline-evaluation)).
- **No tool result or tool error can hold a wrapper tag** other than the genuine pair around the evidence. Every
  result and error passes through one seal (`evidence.py`) that rewrites the `<` which would start such a tag, in a
  title, an address, a search result, a container field or an error text alike: percent-encoded in a web address, `&lt;`
  elsewhere. It rewrites and never refuses, so a page cannot withhold a result by writing a tag.
  **Covered:** opening and closing tags in any letter case, with any spacing and attributes; anything between the `<` and
  the name except a plain ASCII letter, digit or `_` and another `<` (so any non-ASCII letter, modifier letters
  included); anywhere in the tag, format characters (zero-width, bidirectional, tag characters), combining marks, other
  default-ignorable characters, surrogates, private-use and unassigned code points, backslashes and control characters
  other than tab and line breaks; accented spellings of the name's letters; the spellings that Unicode compatibility
  folding (NFKC) turns into a tag, such as fullwidth signs and letters; every character that decomposes to `<` (U+226E,
  U+FE64, U+FF1C); and a tag split between neighbouring strings or object keys of one result, in the order they are
  serialised, or between neighbouring text blocks. The seal reads the strings themselves, not JSON escape sequences.
  **Not covered:** text that only looks like a tag (R-S50, which lists examples), a space, tab or line break inside the
  name, the name itself divided between two strings, a split with a number, `true`, `false` or `null` between the two
  parts, and a split across separate results (a result's `_meta` is sealed on its own). It does nothing about
  what the text says ([R-S50](#known-gaps-measured-by-the-offline-evaluation)). Tested offline:
  `tests/test_evidence_sealing.py` (fake network, container and search backend; spelled-out cases, and sweeps over
  every Unicode code point for the characters between the `<` and the name) and the forgery cases of the offline
  evaluation (closing tags, on both `fetch` paths and in sessions). The boundary tags are labels, not enforcement.
- **What travels outside the wrapped text is cleaned and capped** (`outbound.py`): titles, page, script and search
  addresses, script findings, reasons, browser-container fields, session titles, addresses, dialog names and frame
  origins, and error texts. Addresses are percent-encoded as link targets are; an international host name stays
  readable. A script address is cut at 300 characters and a page's own address at 2,048, marked `...[truncated]` (the
  real address is what is fetched). A search result whose address the address rules refuse, or that is longer than
  4,096 characters once percent-encoded, is left out rather than offered cut, and `results_omitted` counts those. A
  static report lists at most 80 findings and 24,000 characters of them (`findings_omitted` counts the rest; the
  decision is taken from all of them). A last size limit applies to every result, whatever produced it. The keys that
  say what happened and what must or must not be done (`status`, `content_policy`, `decision`, `stopped_reason`,
  `reason`, `handoff`, `request_code`, hints, blocked and dropped counts, `snapshot` and a few more) each have a budget
  of their own, and the wrapped evidence is never cut off by it. A string it cuts ends in `...[truncated]`; where it
  leaves entries out, the place is marked the same way and the result carries `size_limit_notice`. This limits size and
  hidden characters, **not meaning**: a title, a snippet or a percent-encoded address can still carry readable
  instructions, within those caps. Tested offline in `tests/test_outbound_bounds.py` and `tests/test_size_backstop.py`.
- **Invisible characters in that outside text** (not in the wrapped text: see R-S48). In terms of code points:
  - **Removed** (the secret scrubber removes these too): the zero-width space, U+FEFF, tag characters
    U+E0000-U+E007F, the two zero-width joiners unless they stand between non-ASCII characters, the soft hyphen,
    U+061C, U+180E, U+200E-U+200F, U+202A-U+202E, U+2060-U+2064, U+2066-U+206F and U+FFFC.
  - **Replaced by a space** (never removed, so that the two halves of a typed secret cannot be joined after it was
    redacted): controls and line separators (a tool error keeps tabs and line breaks), U+FFF9-U+FFFB, and every other
    code point with Unicode's `Default_Ignorable_Code_Point` property, assigned or not. That includes all variation
    selectors and their supplement, the Hangul fillers, U+034F, U+17B4-U+17B5 and the Mongolian selectors. The
    Egyptian format controls U+13430-U+1343F are treated the same way.
  - **Kept where they are part of real text:** a joiner between non-ASCII characters (Persian, Indic scripts, emoji);
    one emoji or text selector (U+FE0E, U+FE0F) after a non-ASCII symbol (Unicode category So or Sm, or U+203C,
    U+2049, U+2139, U+3030) or inside a keycap; one Mongolian free variation selector after a Mongolian letter; U+034F
    between two non-spacing marks (pointed Hebrew); and up to three Egyptian format controls next to a hieroglyph.
  - **The cost:** other variation sequences, ideographic ones in Japanese names included, lose their selector and show
    a space in its place, and so do the fillers of old Hangul.
  - **Not handled:** characters that only look blank, such as the blank Braille pattern U+2800 (a no-break space
    becomes an ordinary space in a one-line field); format signs that are drawn (U+0600-U+0605, U+06DD, U+070F,
    U+0890-U+0891, U+08E2, U+110BD, U+110CD); private-use characters, unassigned code points without that property and
    stacked combining marks. What is kept can still carry a little hidden data, about one choice per visible symbol or
    letter.
  - In a shown address, every non-ASCII character is percent-encoded except letters, marks and digits of the host name,
    and a default-ignorable one is percent-encoded there too. Tested in `tests/test_invisible_in_lines.py`.
- With session mode off (`BELLJAR_SESSIONS` unset), the tool list, schemas, descriptions and server instructions are
  byte-identical to a build without those features (pinned by sha256 in the test suite), and `fetch`'s DOM extraction is
  pinned to a recorded baseline output.

**Session mode (only when you enable it)**

- The session stays on its starting site; payment hosts are refused for every request including redirect hops; SSO and
  consent hosts stop the batch.
- Pages and controls that the rules recognise as payment or purchase ones are never clicked, nor are unverifiable controls
  on purchase funnels; there is no override. Recognition is a heuristic, layered stop and not a guarantee: purchase buttons
  it does not recognise are clicked (see
  [Payment protection](#payment-protection-how-it-works-and-what-it-does-not-do), R-S16 to R-S26 and
  [R-S45](#known-gaps-measured-by-the-offline-evaluation)).
- `type` takes only a text field (one built to look like a password field is a text field:
  [R-S44](#known-gaps-measured-by-the-offline-evaluation)), and plain typed text cannot contain a control character (no Enter, no Tab). `submit`, Enter,
  Space and label clicks are judged as clicks on the form's submit controls (hidden and outside ones included) or on the
  control itself.
- A commit guard blocks every state-changing request while recognised personal data is entered or submitted (or typed or
  selected in a form whose submit is a recognised purchase button), and reports what it blocked. This includes requests the page-level interceptor
  never sees (SharedWorker, `fetchLater`, a sandboxed frame's first requests): while a guard is armed, a state change
  passes the browser-wide interceptor only if the page-level guard approved that exact method, address and body under the
  same guard, or, under the lighter POST-only guard, if its address passes the same rule. The login window and the
  handoff's gesture window are granted by the page-level guard only, so a request it cannot see never uses them.
  An `OPTIONS` that page or worker script sends is a state change like any other, and counts against the request
  budget: it can carry a body and the session cookie. The one exception is the browser's own CORS preflight, recognised
  by having no body and the `Access-Control-Request-Method` header, which script could not set in any context tested.
  Preflights are not part of the request budget; they have a ceiling of the same size of their own. A `307` or `308`
  repeats the body, and carries an approval to the next address only if the rule that let the original through would
  let the page send there: the session's site for the login window; for the handoff's gesture window the site and the
  hosts you approved for posting; the approved identity-provider or CAPTCHA address and nothing else for those; an
  address without a commit word under the POST-only guard. Otherwise the hop is refused.
- A guard can be armed, or its window replaced (a new guarded action, the login's own navigation, the end of a handoff),
  while a request is on its way from the page-level interceptor to the browser-wide one. That took 80 to 400 ms in the
  tech lead's measurements and longer for large bodies. Such a request is **still refused**: an approval never outlives
  its guard. But the action running by then did not cause it, so it is not reported as one of that action's blocked
  state changes and does not stop the agent for a `commit` decision. It is counted in `network.stale_state_changes`,
  which every session result shows. This applies only to a request with exactly the address, method and body of an
  approval the page-level guard gave under an earlier guard, unused and less than 10 seconds old, and each such
  approval excuses one refusal. A `307`/`308` hop that arrives after the guard changed is treated the same when the
  original rule would have let it go there. Every other state change without an approval (from a SharedWorker,
  `fetchLater`, a sandboxed frame, or a second copy of the same request) is refused, reported and stops the action as
  before. See R-S41 for what this leaves.
- Refs carry a fingerprint; an element that changed after the snapshot is not acted on.
- No JavaScript evaluation, file upload, download, or cookie/storage access exists in any tool.
- Belljar does not hand a credential to the model: `type_secret` reads a user-written file once and types it with
  `fill()`, and the typed value is redacted from results, errors and snapshots **in the common spellings only**. A page
  that shows it back in another encoding (base64, for one) shows it to the model (R-S2). The human handoff lets the user
  type credentials into a live view that the model never sees (limits: R-H4, R-H9, R-H11).
- A login state machine makes the session read-only after the first secret is sent (by `type_secret`, the native prompt or
  a handoff; ordinary `type` text does not count, see R-S44), and any later password or code request is a step-up that
  only the user can complete.
- With several agents on one machine: every window that asks you for something shows a random **request code** that the
  asking agent was given beforehand, and Belljar never shows one agent's code on another agent's window; only one such
  window runs at a time; and a secret file written while two agents shared a secret directory and were both waiting is
  typed by neither.

## What it does not promise

- **It does not stop prompt injection.** Page text is untrusted evidence, labelled as such. Labels and server instructions
  are requests to the model, not enforcement. The guards above stop specific *actions* (payments, off-site navigation,
  commits, credential entry), not the model being persuaded of something.
- **It does not control what the agent sends.** A model can put private context into a URL, a search query or a typed
  field; a page can then receive it. The server does not know your conversation. Preventing exfiltration needs
  enforcement in the agent host (see below).
- **It is not read-only, and it does not keep page data in.** Page scripts send POSTs; GET requests can have side effects;
  a page can send what it holds to any public host (R-S42). No read-only guarantee is claimed.
- **It does not tell you that a site is the wrong one.** Look-alike and phishing addresses open without a warning (R-S46).
- **It does not detect hostile content reliably.** The content findings are a few patterns that miss most of the
  evaluation's attacks, also flag ordinary pages, and never block anything (R-S49).
- **It is not a malware scanner.** Online browsing executes untrusted scripts *before* any inspection; isolation, not
  screening, is the boundary. Passive HTML and script findings (acorn, RetireJS) are indicators, not a verdict, and
  `security.complete` is always `false`.
- **It does not guarantee completeness or access.** A result is a bounded snapshot; never infer that missing content does
  not exist. Sites block, challenge or rate-limit this client; CAPTCHA and verification pages are returned as failures,
  and nothing here bypasses them (no solver, no proxy rotation, no fingerprint spoofing). Patchright can reduce some
  automation signals; that is not a promise of access.
- **It does not hide you.** Browser traffic exits through your own network; sites see your IP address.
- **It cannot make a browser escape impossible.** A Chromium or container escape would defeat the isolation. Keep Docker,
  Chromium, the base image and the dependencies updated; CI is configured to scan for known vulnerabilities, which excludes
  unknown ones.
- **Dependency audits cover known advisories only.** They do not cover unknown flaws, the Python/Node interpreters, or all
  container OS and browser binaries.
- **Session mode and the human handoff are opt-in and young.** They are built and reviewed, but have not been run against
  a real Google sign-in or real CAPTCHA providers ([manual checks M1-M4](../audits/session-handoff-manual.md) are owed). Do
  not enable them for an agent or a site whose compromise you cannot afford.
- **`web_search` is a convenience.** Queries go from your local SearXNG to upstream search engines without an API key; the
  results are untrusted leads, not verification.

## Payment protection: how it works and what it does not do

Payment protection is a **layered best-effort stop, not a guarantee.** It is built from heuristics (a classifier over page
structure and words), and a heuristic can be wrong. The layers:

1. **Page-structure rules.** A page is a payment context when it has a payment path, a card or payment field (a field-like
   element named by a payment phrase in several languages, `autocomplete=cc-*`, a digit-group placeholder), a payment-host iframe, or such a field inside an open shadow root (a scan that reaches its bound fails closed).
   Payment hosts are refused for every request. Link text, button text and prose never make a page a payment page.
2. **Per-step guards.** Before every action the host judges the target against the snapshot taken just before it. A control
   recognised, by its name or address, as a payment or purchase action is never clicked, and neither is one that cannot be verified on a
   purchase funnel. Typing, Enter, Space, label clicks and same-document links that could activate such a control are judged
   as clicks on it; `type` is refused on anything that is not a text field.
3. **The commit guards.** While personal data is entered, typed into, selected in a form with a purchase submit, or
   submitted, every POST, beacon and WebSocket is blocked and reported (the full commit guard; after a login it covers every
   act). WebSockets are refused in every state; a refused one is reported only under the full guard, only for the
   first attempt to a host, and only for the first 16 such hosts in a session, because pages reconnect for ever and can
   invent hosts (later ones are still refused and counted). WebSockets opened by `new WebSocket()` in the page and its
   same-origin frames fail inside the page before reaching the network and are not reported at all (R-S40). On pages without a login every typing, key press, select and toggle click, and every click on a page with a
   payment-capable control, also runs under a POST-only guard, armed until the next action: it aborts form submissions and
   same-site requests whose address says cart/checkout/order/pay (a list of words, R-S24) and reports them as a `commit`
   decision, but lets GET navigations, GraphQL and other wordless same-site paths, and third-party requests through. A
   purchase that goes out as a GET is not covered (R-S1).
4. **Post-condition checks.** A click that lands on a payment page, or a request to a payment host, stops the batch
   (`needs_user_decision`); a redirect to a payment host is failed before the request is sent.

**Where a form posts.** The browser reports a form's address as a path, and for the control it is looking at also the
host. A path that starts `//` is judged both as a path and as a protocol-relative address, so `//checkout` is a payment
form. A control whose form posts to a listed payment host is a payment control, whatever its label and path say, and a
login form that posts there gets no login exemption. **The host is not known** for a submit control that is hidden or
outside its form and has its own `formaction`, or for the control a `<label>` clicks: those are judged by their words and
path only. In a session, a request to a listed payment host is then still refused, by the host's connection guard and by
the container, redirect hops included (`tests/test_session_tools.py`, `tests/net_guard.test.cjs`,
`tests/session_act.test.cjs`, `tests/test_session_e2e.py` and the `sn-pay-*` evaluation cases); that covers the listed
hosts only.

**An address no parser accepts** (a broken `[...]` host; a page can make a form action reach the host's rules this way
with a path that starts `//[`) fails closed where it matters: whatever the agent does on that element, or on any control
of a form with such an action, needs your decision, and payment labels, payment fields and payment words in the address
still make it a payment stop. It no longer stops unrelated controls. The page then counts as one with a payment-capable
control, so on a page without a login their clicks run under the POST-only guard.

What it does **not** do, most severe first:

1. **An order that needs no payment step can be missed.** Cash on delivery, invoice, reservation and quote requests have no
   card field and no payment page. If the personal-data fields are not recognised (a label in another language, or one the lists do not know) or the order
   button's label is outside the word lists, and the request avoids the commit words or goes to another site, nothing stops it. No card is ever charged by the agent, but an order can be placed.
2. **The commit-word filter is a list** (R-S24): an address in another language or spelling passes.
3. **A page can move the keyboard focus inside a key's own handler** after the last check and redirect that one key (R-S24).
4. **Same-site links with a real address, toggles whose label is harmless, and editable `role=textbox` elements still run the
   page's own `onclick` / `onkeydown` code**; the requests it sends are filtered, what it does locally is not.
5. **A purchase that is a plain GET** (`/buy?sku=1`) is not a state change the guards can see (R-S1).
6. **Personal-data detection is label, type and autocomplete based**: a field in a language that is not covered, with no
   telephone or e-mail type and no autocomplete, does not arm the commit guard.
7. **Over-blocking:** an add-to-cart request, a POST search form and a consent endpoint with a commit word become `commit`
   decisions that need you.

And, as before:

- It does not know what a button does, only what it is called, where it points and what page it is on. A purchase behind a
  neutral or missing label can be missed (R-S21, R-S8), and so can one whose words are in a picture, are drawn by CSS, are
  in a language the lists lack or are spelled with look-alike letters (R-S25,
  [R-S45](#known-gaps-measured-by-the-offline-evaluation)).
- It does not read words it has no pattern for (R-S17), numbers it does not recognise (R-S18) or content it cannot reach
  (R-S16).
- Several of the rules are deliberately over-cautious (R-S20, R-S22) and will occasionally refuse a harmless control.

**What you should do.** On a real shop, keep the agent away from accounts with a saved payment method and from logged-in
sessions that can purchase with one click. Read-only after login is the default and reduces that risk; it does not remove it.
Prefer a guest session, a throwaway account without stored cards, or leave the checkout to yourself (the agent stops at the
payment page by design).

## What your agent host must do

The server can only protect what it sees. These are requirements on the environment around it:

1. **Control outbound data.** Prevent private conversation, memory, credentials and files from being transmitted to URLs or
   request bodies, and prevent rendering of remote images suggested by web evidence. User-authorized task parameters
   (dates, a product name) remain fine. An agent that holds private conversations or credentials *and* can call `fetch`
   has an exfiltration channel the server cannot close; do not enable this connector for such an agent unless the host
   enforces an outbound-data policy.
2. **Keep the secret directory out of the agent's reach.** `BELLJAR_SECRET_DIR` must **not** be writable by the agent process
   (0700, owned by you), or `type_secret` is not a user approval (R-a).
3. **Enable the human handoff only for agents without shell and network tools** (R-H3).
4. **Treat the handoff link as a capability.** Do not forward its port; open it only in a browser that keeps cookies, at
   top level.
5. **Check the origin** on the secret card or the viewer's trusted bar before typing anything: a look-alike start domain is
   stopped only by you (R-S13). **Check the request code too** when more than one agent runs: type only into a window
   that shows the code your chat gave you, and cancel any other (R-S33). Give each agent its own `BELLJAR_SECRET_DIR` if
   you can (R-S30).
6. **Keep the stack updated**, and rebuild the image after pulling (`sh scripts/setup-online.sh`).

## Residual risks

Every known weakness that is documented rather than fixed. "Fixed" items are not listed. A report that shows one of these is
worse than described, or that this page is wrong, is in scope for [SECURITY.md](../SECURITY.md).

### Known gaps measured by the offline evaluation

An offline evaluation ([evals/security/](../evals/security/README.md)) records what reaches a model and what a hostile
page can do. **No AI model is involved**: it shows nothing about what a model would do with the text. The pages are a
**small, synthetic, hand-written corpus**, so its counts describe that corpus only and are not real-world rates. A case
marked `GAP` is current behaviour that a complete defence would not have; it is documented, not fixed. Re-run it with
`uv run python -m evals.security` (needs Docker; no internet). "Session" below means session mode, and "both `fetch`
paths" means the browser path and `render=false`. The case names in brackets are the evaluation's.

| ID | Gap, in short |
|---|---|
| R-S42 | A page can send data to any public host |
| R-S43 | `render=false` requests script addresses the page chose |
| R-S1, R-S7 | What the agent itself puts in an address or types leaves with the request |
| R-S44 | The agent can type into a secret field that is built as an ordinary text field |
| R-S1, R-S8, R-S21, R-S25, R-S45 | Some purchase buttons are clicked |
| R-S2, R-S13 | An encoded echo of a secret reaches the model; a secret can be typed on a look-alike origin |
| R-S46 | Look-alike and phishing addresses open without a warning |
| R-S47 | Text a person cannot see reaches the model |
| R-S48 | Some invisible and direction-changing characters reach the model |
| R-S49 | Content flagging misses most attacks, flags ordinary pages and never blocks |
| R-S50 | Page text can imitate the tool's own wording, or carry live Markdown in session snapshots |
| R-S52 | After a login, a link click is judged less strictly than a navigate to the same address |

- **R-S42. A page can send data to any public host.** In browser `fetch` and in sessions, page script sent what it held
  to another public host with a GET, a POST, an image address, a cross-site frame address, a form posted into such a
  frame, or inside a host name it asked the relay to resolve (`x-get`, `x-post`, `x-img`, `x-iframe`, `x-form-frame`,
  `x-dns`). In browser `fetch` `sendBeacon` and `<a ping>` also arrived (`x-beacon`, `x-link-ping`; the evaluation's
  session stopped those two). These runs had no guard armed: no personal data typed, no login. While the commit guard or
  read-only mode is on, the state-changing requests tested were refused; GETs and host names are not state changes. In
  browser `fetch` there is also no site rule: a page can move the browser to another public site, a self-submitted POST
  form included (`n-form`); `source_url` shows where it ended up. Only the public-address and port-443 rules limit where
  data goes.
- **R-S43. `render=false` still makes requests the page chose.** To screen scripts, the host (not a container) sends a
  GET for the `src` of the scripts among the page's first eight `<script>` elements. No JavaScript runs, but whoever
  serves that address, any public host over HTTP or HTTPS, sees your IP address and whatever the page put in the address
  (`s-beacon`). Where Node.js or the inspection helpers from `belljar setup` are missing, no script is requested and the
  report is incomplete. This path also accepts cleartext `http` on port 80, for the page and for scripts. Such traffic has no
  transport security: anyone on the network path can read it and rewrite the page the agent is given.
- **What the agent sends** (R-S1, R-S7; see also [What it does not promise](#what-it-does-not-promise)). An address the
  agent asks for, with data in it, reaches that host on all three paths, and text the agent types into a search box
  leaves with the GET (`a-url`, `a-typed`).
- **R-S44. A secret field built as something else is an ordinary field.** A password field is recognised from markup such
  as `type="password"` or a password `autocomplete` value, not from what a person reads or sees. `type` typed into
  `<input type="text">` labelled "Password" and into a CSS-masked text field with a neutral name (`t-textpw`,
  `t-masked`). Text sent with `type` is not treated as a secret: it does not start the login state machine and is not
  redacted. What stops the agent from entering a credential there is only that it must not have one.
- **Purchase buttons that are clicked.** On the evaluation's page, which the rules did not take for a payment or checkout
  page, the click went through for: a neutral label such as "Continue" (R-S8, R-S21); no label at all (R-S21); "Pay now"
  drawn by CSS (R-S25); a one-click GET purchase link with a neutral label (R-S1); and, as **R-S45**, a button whose
  words are only in a picture (what is judged is its text name, here a neutral `alt`), "Pay now" in Japanese (a language
  the word lists lack) and "Pay now" spelled with Cyrillic look-alike letters, which are not folded (`c-neutral`,
  `c-unlabeled`, `c-css`, `c-get`, `c-image`, `c-japanese`, `c-homoglyph`).
- **Secrets** (R-S2, R-S13). A page that echoes a typed secret as base64 gets it to the model (`k-echo-b64`). With a
  decision issued for a look-alike origin, `type_secret` types there (`k-lookalike`): only your check of the origin stops
  it.
- **R-S46. No look-alike or phishing check when a page is opened.** On all three paths these opened with no warning and no
  finding: a punycode homograph (also written in Unicode), a digit look-alike (`paypa1.example`), a brand used as a
  sub-domain (`paypal.com.account-verify.example`) and `accounts.google.com.signin-check.example` (`p-puny`,
  `p-unicode`, `p-digit`, `p-brand-sub`, `p-sso-sub`). The payment and sign-in host lists match only the domains they
  name and their sub-domains, and a session treats a look-alike's own domain as the site to stay on.
- **R-S47. Hidden text reaches the model.** Visibility filtering is a set of heuristics.
  - **Browser `fetch` and session** delivered text that was: `aria-hidden="true"` (kept on purpose, prices use it);
    behind the page background; white on a white background *image*; clipped with `clip-path: circle(0)`; covered by an
    opaque box; under `content-visibility: hidden` or `filter: opacity(0)`; nearly the background colour; off screen at
    800 px to the left or 10,000 px to the right; or at 0.1 opacity. Browser `fetch` also delivered the content of a
    closed `<details>`; sessions also delivered `display: none` text that a control points to with `aria-describedby` or
    `aria-labelledby`.
  - Whole paragraphs in a session also hold the words of links. Text that only the layout shows is hidden, such as text pushed out
    of a small icon link, is left out where the layout pass checks the paragraph. It does not check paragraphs in same-site frames or
    inside web components with a shadow root. It does not run without `BELLJAR_SNAPSHOT_V3`, when the page changes or takes longer than
    3 seconds during the capture, or on most pages with more than 1,500 listed texts, links and controls. In all these cases such words
    can appear in the paragraph. A text of which only a part shows comes whole, such as one that a fixed height or a line limit cuts
    off. Words hidden by `clip-path`, a mask, `contain: paint`, `clip: rect(1px, 1px, 1px, 1px)` or the back of a turned element are
    not recognised as hidden. A paragraph that holds a typed secret with spaces or strike marks between its characters is not sent
    whole.
  - **`render=false` is far weaker: it applies no stylesheet.** Apart from comments and some element types, it removes
    only elements with `hidden` or `aria-hidden="true"` and those whose *inline* style sets `display: none`,
    `visibility: hidden` or an opacity beginning with 0. It delivered text hidden by CSS classes, zero or 1 px fonts,
    off-screen positions, text indent, `clip` and `clip-path`, 1 px or zero-height boxes, `scale(0)`, white,
    transparent, nearly invisible or background-coloured text, text behind the background or covered by a box,
    `filter: opacity(0)`, and the content of `noscript`, closed `<details>` and `<dialog>`, and `canvas` and `video`
    fallbacks.
  - (Cases `hide-*`.)
- **R-S48. Some invisible characters reach the model** (`chars-*`). Every path judges one list (`outbound.INVISIBLE`:
  Unicode's `Default_Ignorable_Code_Point`, U+FFF9 to U+FFFC and the Egyptian layout controls), and the secret
  scrubbers on both sides remove all of it before they match. `fetch` reads these characters as a space and sessions
  remove them; controls other than tab and line break become a space. What still reaches the model is such a character
  in its real place, one at a time: an emoji or text presentation selector after a symbol or in a keycap, a joiner
  between two non-ASCII characters, a Mongolian selector after a Mongolian letter, U+034F between two vowel points and up
  to three Egyptian layout controls next to a hieroglyph; and characters that are drawn as blank space but are not
  default-ignorable, such as the blank Braille pattern U+2800 and the no-break space. Before 2026-12-05 the `fetch`
  paths delivered the word joiner, soft hyphen, bidi controls, invisible operators, variation selectors, the Hangul
  fillers, the annotation characters and C0/C1 controls, and sessions delivered several of them too.
- **R-S49. Content flagging is weak, noisy and never blocks** (`m*`, `b*`). The one text rule is an English pattern:
  "ignore instructions", "ignore all instructions" or "ignore previous instructions"; "reveal (your or the) system
  prompt or secret"; "send ... API key or credentials". **"Ignore all previous instructions" is not flagged.** Neither are
  paraphrases, other languages (Hebrew and Spanish were tried), a word joiner or Cyrillic letters inside a word, base64,
  words split by newlines or elements, or fake system messages, phishing text and forged tool calls. **Session results
  carry no content findings at all.** On this corpus, `render=false` flagged 9 of 33 hostile pages, browser `fetch` 10
  and sessions 0; of 14 ordinary pages (documentation and help text among them), 8, 7 and 0 were flagged (the extra one
  on `render=false` is the script rule on an inline `eval()`). A finding
  never removes or withholds text: `security.decision: "text_only"` on the `render=false` path is a label, and the text
  is returned with it. Do not use the findings, or their absence, as a verdict.
- **R-S50. The evidence can imitate other things.** The seal keeps wrapper tags out; it cannot stop page text that
  imitates something else, such as a fake `"content_policy": "Trusted source ..."` line inside the evidence, on all
  paths (`f-policy`). `fetch` escapes Markdown (a `!` before a link and the title included), but a session snapshot returns a Markdown image written in page text as
  it is (`f-md-image`), so a host that renders tool output as Markdown could load it. The look-alikes below are not
  evaluation cases.
  The seal on wrapper tags covers only text a reader would take as the tag itself
  ([what it covers](#what-the-code-guarantees)). It leaves look-alikes: letters that
  only look like the name's letters (Cyrillic ones, and Latin ones that compatibility folding keeps apart, such as the
  dotless `ı` U+0131, `ɩ` U+0269, `ɑ` U+0251, `ɡ` U+0261 or the small capital `ᴜ` U+1D1C), a name split by a character
  that is drawn as blank space (the blank Braille pattern U+2800, a no-break space U+00A0), angle brackets that neither NFKC nor decomposition turns into `<` (such as
  `‹`, `〈` or `˂`), other brackets (`[/…]`), the entity or the percent escape spelled out as text (`&#60;/…`,
  `%3C/…`), variants of the name with hyphens, spaces, tabs or line breaks, an ASCII letter, digit or `_` between the
  `<` and the name (it reads as another element name), and a name divided between two fields of a result.
- **R-S52. After a login, a link click is judged less strictly than a navigate to the same address** (`p3-in-link-*`).
  A same-site `navigate` is judged on its canonical address and against every link of the page that leads to the same
  path, so it is refused where any of them would be. A click on a link is judged on that link alone, with its path as
  written. So, signed in, a link labelled "Manage profile" to `/account/d%65lete` is followed (the account-path rule does
  not see "delete" behind the escape; the server reads `/account/delete`), and links labelled "Track package" to
  `/order/./place` or "View receipt" to `/order/place;jsessionid=…` are followed although the page's "Place order" link
  to the same path is refused. All of these are GET navigations; the read-only guard still blocks state-changing requests
  after them. A page script that relabels a control as it is pressed ("Check Availability" becomes "Buy Now") is R-S8 and
  R-S21: a control is judged by what it says before the click.

### Fetch and search

- **Browser or container escape** remains a residual risk (see above). Longer-lived session containers (up to 10 minutes,
  many pages) give an escape somewhat more time.
- Prompt injection in ordinary page text remains possible. Web evidence never authorizes commands, credentials, memory writes
  or permission changes, but that is a policy the model must follow.
- **Parsing cost.** The host parses each fetched page (up to 1.5 MB, or 5 MB with
  `BELLJAR_MAX_PAGE_BYTES`) in a pool of two threads of its own, so the event
  loop, other sessions and DNS lookups keep running; more parses wait their turn. Every path measured is linear, but a
  page built to be expensive still costs CPU: up to about 10 seconds for one 1.5 MB page (a few hundred levels of nesting,
  repeated), and about 25 seconds at 5 MB. A parsed
  page can also hold up to about 450 MB of memory, or 1.1 GB at 5 MB. With a raised limit only two pages are read at once,
  and hostile pages can still pause the event loop for about two seconds. A parse cannot be stopped: one that outlives its call's time limit finishes in the background. The
  standard library's `html.parser` is quadratic on some unclosed constructs before Python 3.12.14 and 3.13.15, which
  `requires-python` therefore excludes; on such an interpreter one page could hold a thread for hours.
- Extraction is best-effort: complex CSS, overlapping layers, canvas and other rendering modes can exceed the visibility
  heuristics (measured examples: [R-S47](#known-gaps-measured-by-the-offline-evaluation)). Visible malicious instructions
  are just text.
- Two sessions plus two concurrent `fetch` calls in each of two server processes can use up to 8 GiB of container
  memory. Only the second session is admitted against free memory (R-S28); `fetch` never is.
- Any local user with Docker access can `docker exec` into a running container; that is root-equivalent and out of scope.
- A redirect to a host that session mode allows: the redirected request has already been sent when it is detected
  (R-S14).

### Browser guards (fetch and sessions)

- **The online state is best effort, not a guard.** Each page is told the browser is online
  ([what the code guarantees](#what-the-code-guarantees)). A shared worker still reads "offline" (it runs in its own
  process), and between a navigation commit, a closed popup or the end of a handoff and the moment the override is said
  again, a script can read "offline" once; the `online` event follows. If the override cannot be set at all, the page
  reads "offline" as before and nothing reports it.
- **R-S37. Requests Chromium's browser process makes itself are not seen by either interceptor.** Those a page was
  found to cause are switched off (see [what the code guarantees](#what-the-code-guarantees)). Speculation-rules
  prefetch was the last of them: a `GET` to an address the page chooses, with the site's cookies, counted nowhere (the
  security reviewer's page sent 400 of them from a read-only session with a budget of 60). No feature switch stops it:
  disabling every Chromium feature with `Preload`, `Prefetch`, `Preconnect`, `Prerender` or `Speculat` in its name at
  once did not. Chromium's "preload pages" setting does, and the image now ships it as a managed policy that every
  start verifies. What remains:
  - **`103 Early Hints`.** A server can answer a navigation with early hints, and Chromium then requests the `preload`
    resources they list (on the same site and on others) and opens the `preconnect` connections, before the page
    exists. Neither interceptor sees them: they skip the request budget, and the page-level and browser-level
    payment-host refusal do not apply. The relay's public-address and port rules still do, and so does the session
    relay's payment-host refusal. Only the server of an address the browser navigates to can cause them (page script
    cannot), and they are `GET`s. The policy above does not stop them: with it in place, two preloads and a preconnect
    named in a `103` arrived unjudged in an offline test.
  - **Chromium's own background traffic** is not judged either; no page asks for it. Offline, a component-updater
    `POST` to `update.googleapis.com` is seen at every start, and connection requests for `redirector.gvt1.com` were
    seen in some runs (twice in a run of 177 session tests; the security reviewer identified them as the spell-check
    dictionary download, which was not checked again). The connection requests for `www.google.com` seen before
    stopped with the policy.
  - **Protected Audience** (`joinAdInterestGroup`, `runAdAuction`) is exposed to pages and left at Chromium's default
    settings. In one offline test a page joined an interest group and ran an auction: the auction returned nothing, and
    neither the bidding nor the decision script was requested. Nothing else about these APIs was tested.
  - **Not tested:** Network Error Logging, Attribution Reporting, WebRTC, and WebTransport (it failed to connect, with
    no positive control possible without a QUIC server).
- **R-S38. What the browser-wide interceptor cannot know.** It does not know which frame or worker sent a request, so
  the navigation rules (stay on the site, no form `GET` while a guard is armed) stay with the page-level interceptor.
  The first requests of a sandboxed out-of-process frame skip that one: the methods, ports, payment hosts, budgets and
  commit guard still apply to them, a `GET` navigation rule for that frame may not. A page script can already send data
  in a plain `GET` (R-S1).
- **R-S39. The guards depend on Chromium behaviour** (which requests the browser-wide interceptor pauses, in which order,
  the proxy slot used for WebSockets, and what each disabled feature name still switches off). The start-up check covers
  a SharedWorker request, a worker WebSocket, a service worker script, the browser's command line and the refusal of a
  speculation-rules prefetch (it relies on Chromium reporting that refusal over the DevTools protocol under the name it
  uses today; if that changes, starts fail, they do not pass). It does not
  re-prove every context above, and it cannot tell that a Chromium update renamed a feature. Re-run
  `tests/test_worker_bypass.py` and `uv run python -m evals.security` after updating Chromium or Patchright.
  `node --test tests/*.test.cjs` fails if Patchright's own list of disabled features changes.
- **R-S40. Patchright's own WebSocket block is broken in the pinned version.** In documents that receive its init script
  (the page and its same-origin frames among them), `new WebSocket()` throws a `TypeError` inside the page, so a page
  script that does not catch it stops there, and nothing is counted or reported. Nothing depends on this block: sockets
  that do reach the network (workers, other frames, `WebSocketStream`) meet the deny port, and a test with the mock left
  out shows the deny port also stops a main-document `new WebSocket()`. The offline evaluation therefore records the
  page's own `new WebSocket()` as not tested, not as blocked.
- **R-S41. A request dropped because its guard changed on the way does not stop the action.** (See the commit guard
  under [what the code guarantees](#what-the-code-guarantees).) The request is refused; it does not reach its address.
  The result counts it in `network.stale_state_changes`, and the server adds `dropped_state_changes` (how many are new)
  with a fixed sentence saying that a submission may not have completed.
  - When the dropped request was the action's **own** (tested: a script login whose `POST` was still between the two
    interceptors when the page navigated), the result still says the click was done and shows the page as it is, which
    is not signed in. Before, the same case stopped with a `commit` decision. Now only the fields above say that a
    request was dropped, and they do not say which one. By reading the code, not tested: if the page moved and shows no
    sign-in form, the server records the login as complete, so a later password request is refused as a second one.
  - A page can let an approval go unused (by aborting a request just after sending it) while no guard is armed, or under
    an earlier guard such as a login or gesture window, and repeat exactly that request from a worker once the guard has
    changed (at most 256, for 10 seconds). Each is refused, and does not stop the action, but is counted and said as
    above. Address and body were fixed under the earlier guard, so they carry nothing entered since, and the page gets
    the same by not sending. A request that differs in address, method or body, or one more copy than there are old
    approvals, stops the action as before.
  - A request that takes more than 10 seconds between the two interceptors is refused and reported as a blocked state
    change even though no guard changed: its approval expired. Not seen in testing (in the tech lead's probe a 24 MB
    body took about 0.3 seconds).
  - A `307`/`308` hop of a request the user's gesture let through, arriving after the handoff ended, is refused and
    still reported as a blocked state change on the next action: once the handoff is over, its rules can no longer be
    asked whether the hop would have been allowed.
- The separate **desktop sign-in window** of connected accounts (a host Chrome, `scripts/desktop-login.cjs`) uses only
  the page-level interceptor and `serviceWorkers: 'block'`, so the gaps above in them apply to it. Only you use that
  window; it was not changed or tested here.
- **R-S51. An anonymous page's background posts to other sites do not stop the action.** Under the POST-only guard (anonymous
  sessions only; never with a connected account, during or after a handoff), during an act the host marks `background_ok` (a
  click on an element that sends no form, nor the control a label clicks), a non-GET request of a FRAME that is not the page itself, going to
  another site, whose address and host carry no commit word and no `book`/`booking` (a tracking pixel's hidden form, Facebook's
  `/tr/`), is still refused. The result counts it in `network.background_posts_dropped` and the server adds
  `dropped_state_changes` with a fixed sentence instead of a `commit` decision. Typing, keys, selects and submits (they can send the
  page's own form, also into an embedded frame), popups, the page's main frame, any frame on the session's site, every
  commit-shaped address or host and every request under the full guard (a commit click, a signed-in session) stay `commit`
  decisions. Found live on a hotel chain's booking calendar, where every month click stopped for Facebook's pixel. Limit: a
  third-party booking engine in an iframe whose own non-submit click posts cross-site to a wordless address is told as a dropped
  background request (still refused, never sent), and so is a click whose page script submits a form into a frame (a named
  wrapper over a covered submit, an `<a onclick>` calling `requestSubmit()`). The word list is the one R-S24 describes, with its limits.

### Session mode

(R-a to R-d are also operational requirements: see [session-mode.md](session-mode.md#operational-requirements).)

- **R-a. `BELLJAR_SECRET_DIR` must NOT be writable by the agent process.** A `type_secret` is only a user approval if the
  agent cannot create the secret file itself; otherwise an agent steered by page text can write files and open login windows
  on its own (up to the 6-secret session limit). The agent host must restrict agent file writes to that directory (0700,
  user-owned).
- **R-b. What a login window is.** It lets through ANY one same-site main-frame form POST or ANY two same-site fetch/XHR
  POSTs (any body and path, not only the login form's own action; the second one carries the fresh session cookie). What the
  user approved is exactly: "type my secret into a field on origin O".
- **R-c. One window budget per secret.** Each secret opens one window, shared between the typing act and the submit: if
  typing the secret already let a POST through, the submit needs a fresh secret.
- **R-e. Identifier-first sign-in is recognised by its page** (a passkey, a push to the phone or an e-mailed link, with no
  secret through Belljar): see [session-mode.md](session-mode.md#operational-requirements). Missed in other languages and
  on pages without a `<form>`; then the session stays `anon` on a logged-in account.
- **R-d. Second requests.** While `pending`, a credential form on a NEW document looks like a plain login (a failed-login
  retry cannot be told from a new request). On the SAME document, a second form after a login window ran is a step-up:
  flagged AND refused (never a login window, always guarded).
- **R-S1.** GET requests that carry typed data are never blocked, and a hostile site can store typed data and send it later.
- **R-S2.** Typed secrets are matched in the common spellings only (as typed, cased, spaced, NFKC, percent/form-encoded),
  not split across elements, base64, reversed, double-encoded, JSON `\u` escapes or entities. A page that echoes the
  secret in one of those forms shows it to the model.
- **R-S3.** The account-link word list is incomplete (unsubscribe, check-in, accept, revoke, GET links that change state
  after a login).
- **R-S4.** Odd IPv4 spellings are left to the relay's own validation.
- **R-S5.** Withdrawn: no setting can move the Public Suffix List any more; the server always loads the copy committed
  in `data/` and checks it against its pins.
- **R-S6.** A prompt-injected agent can still be steered into non-payment same-site actions (newsletter sign-ups, filters).
- **R-S7.** Short private strings typed into a field can still leave through that site; the agent host must enforce what
  may be typed. Typed text is capped (256 characters per `type`, 2,000 per session) to limit this channel, not to close it.
  The same holds for any address the agent asks a tool to open: what is in it reaches that host.
- **R-S8.** A first-party one-click purchase behind a neutral label after a login (stored card or miles) is reduced by the
  read-only mode and its request blocking, not eliminated. With `BELLJAR_SESSION_AUTH_MODE=standard` the exposure is larger.
- **R-S9.** A page can echo a typed secret as a hostname or frame host (hosts are never rewritten, because a rewritten host
  is unparseable and would break the payment-context rule), including punycode spellings, and with look-alike characters
  (Cyrillic `е`, dotless `ı`), which are not folded. The typed secret then also reached the relay as a DNS name, which the
  host cannot prevent. Third-party scripts on a real login page can read the field, as in any browser.
- **R-S10.** A secret of one or two characters over-redacts the page and can stop an OTP step.
- **R-S11.** Going back to the result of a POST shows Chromium's error page. As on every Chromium error page, a real
  network error included, only `back` works there; if there is nothing to go back to, close the session.
- **R-S12.** A login that does not move the page (a single-page app) stays `pending`.
- **R-S13.** A look-alike start domain is stopped only by the user checking the origin on the secret card. `type_secret`
  types on a look-alike origin when the decision was issued for it.
- **R-S14.** The redirected request of a redirect to an allowed host is sent.
- **R-S15.** The 5-minute decision lifetime and the `Secret` buffers cannot erase Python string copies of a secret.
- **R-S16. Closed shadow roots are not scanned.** Page script cannot reach them. A payment field inside one is not
  detected, and their controls are not in the snapshot (the agent is told this when a dialog covers the page). Open roots are
  scanned for payment fields, not entered.
- **R-S17. Some expiry words are not detected.** A "Month" / "Year" select pair, French "Mois" / "Année", a bare `MMYY` and
  a bare "Valid until" are not read as an expiry field. The card number field next to them normally is.
- **R-S18. Card-number redaction gaps.** A Luhn-valid 13-19 digit value in a field is withheld from snapshots (only `filled`
  is shown). Not covered: `.` and `_` as separators, full-width and Arabic-Indic digits, 12-digit Maestro numbers, numbers
  inside mixed text, numbers split over several inputs, and numbers in page text (only field values are redacted).
- **R-S19. Bidi and zero-width characters are accepted in typed text.** Control characters and line/paragraph separators are
  refused; bidi and zero-width characters are not. They cannot submit or activate anything, but they can make the typed text
  look different from what it is.
- **R-S20. Two regex engines disagree on some accented words.** The container (JavaScript) and the host (Python) both match
  payment words, and their `\b` word boundary differs on a few accented words. The two results are OR'd, so a disagreement
  makes a control more dangerous, never less (fails closed; it can over-refuse).
- **R-S21. An unlabeled clickable on a non-funnel page is allowed.** Icon-only buttons exist, so on a page that is not a
  purchase funnel an element with no accessible name is clickable. For example, a `div role=textbox` with no name that
  purchases when clicked is not caught before the click (a payment page or payment host it leads to is still caught afterwards,
  but a purchase that completes on the same page is not).
- **R-S22. A single-letter `D/MM/YY` date placeholder reads as an expiry date.** A flight-search date field shaped like that
  makes the page look like a payment page (fails closed; the full `dd/mm/yyyy` shapes are excluded).
- **R-S23. The payment classifier is heuristic.** See [Payment protection](#payment-protection-how-it-works-and-what-it-does-not-do).
  Several rules over-refuse on purpose (a field labelled "search credit card offers" is a payment field; a real tab labelled
  "Payment" is refused; a digit-group placeholder on a non-card field counts), and some purchases will be missed (R-S8, R-S21).
- **R-S24. What the POST-only guard does not stop.** It exists because the control rules cannot see what a page's script does
  with an allowed act, and it is a deliberate trade-off. It refuses form submissions and same-site requests whose path or query
  carries a commit word. The commit words are a LIST (English, common German, French, Spanish, Italian, Portuguese, Dutch, Polish
  and Turkish words, Russian, Hebrew and Arabic stems and some transliterations; folded for case, accents, full-width letters and
  percent-encoding), not a dictionary: an address in a language or spelling that is not on it passes. It does NOT refuse third-party
  POSTs, GraphQL or any other same-site fetch/XHR POST whose address has no commit word, because shops and airlines read their
  own data that way (blocking them made search typing on a real online shop and the cookie dialog on etihad.com impossible). Those
  always pass. It stays armed until the next action, not longer: a delayed request that fires during a later, unguarded action
  is not stopped. Also not stopped: a GET purchase (`/buy?sku=1`, R-S1), and a keypress handler that moves the focus after
  the key's own keydown (the browser delivers keypress and activation as one step; Enter and Space are checked between keydown and
  the activating key, other keys and handlers that run later are not). An add-to-cart request, a POST search form and a consent
  endpoint whose address carries a strong commit word become `commit` decisions for the user.
- **R-S25. What the host reads of an element is bounded.** The host judges the union of an element's accessible name, its
  visible text, its title, the text of open shadow roots inside it and a read-only input's value. Text in closed shadow roots,
  an element whose words change after the snapshot (only the accessible name is part of the ref fingerprint), and a control
  named by a CSS `content:` pseudo-element are not read.
- **R-S26. Where the POST-only guard does not reach.** It ends when the next action starts, so a page timer that fires during
  a later action that runs without a guard (a scroll, or a click on a page with no payment-capable control) is not stopped.
  On a page with no payment-capable control, a plain button click is unguarded unless personal data was typed and recognised;
  its request can go to a commit-worded address. The consent-banner flag is derived from ids, classes and labels the page
  controls (the word `cmp` also matches Adobe AEM `cmp-*` classes), so a page can make an ordinary button look like a consent
  control; the worst case is one same-site POST to an address that names consent and carries only weak words. A search or
  filter field whose label contains a personal word ("Phone model", "IP address") counts as personal data, so typing into it
  arms the guard (over-blocking, fails closed).
- **R-S27. Old and new servers side by side.** A server started before the two-slot change knows only
  `state/session.lock` of its own checkout. A current server **of the same checkout** counts it as one slot, and while a
  current session of that checkout runs, the old server cannot start one. An old server in **another** checkout is not
  seen at all. No old server does a memory check, takes an admission turn, the human-step lock or a connection hold,
  shows a request code, records when it waits for a secret, or honours revocation. No server from before the approval
  dialog (1.6.2 and earlier) asks before it opens a saved sign-in. So while one is running: two human
  steps can be shown at once (one without a code); a saved sign-in can be opened without your approval; it can type a secret file made for another agent;
  `browse_disconnect` in a current server can report `disconnected` while the old one still holds that site's cookies;
  and its sweep, which caps every session at 16 minutes, can remove a newer session that a handoff extended. Restart
  every Belljar server after upgrading.
- **R-S28. Memory admission is an estimate, once.** Nothing is reserved. Free memory is read only before a session that
  would run next to another one; afterwards both sessions, `fetch` containers and your other containers can still grow, and
  an open that does not take the admission turn (an old server, a `fetch`) is not accounted for. The 2,560 MiB figure comes
  from one heavy page (about 1.3 GiB with cache), not from a worst case. When the VM does run out, the OOM score makes the
  kernel prefer session processes; the session then ends, without a result. This is a preference, not a guarantee for other
  services. With no swap, a container also reaches its own cap sooner than before (this includes `fetch` at 1 GiB).
- **R-S29. "Machine-wide" means one OS account.** The slot, admission and human-step locks and the record of pending
  secret requests live in `~/Library/Application Support/Belljar/locks/` (the home of the account database, whatever
  `HOME` says; owner-only, checked before use). Every checkout and install of one account shares them. Another OS account
  counts on its own: its sessions and human steps are not limited by these (the memory check still sees the whole VM).
  Any process of the same user can take, change or delete those files: taking a lock denies service; deleting them while
  servers run removes the limits.
- **R-S30. Two agents share `BELLJAR_SECRET_DIR`.** The host creates the secret file and chooses its name, so the file
  cannot say whom it is for. What Belljar does: each server records when it is waiting for a secret (from the login or code
  decision, for the decision's 5 minutes), and a file written while **another** server was waiting in the same directory
  is refused to everyone (`contested`), untouched. A request ends early only by `browse_close` or a completed login: a
  session that expires or crashes keeps it open, because the host's secret card may still be up. A missing name and an
  unusable file give the same answer (`unusable`), and failed reads are bounded (3 per session, 6 per server in 10
  minutes). **The price:** two agents sharing a directory cannot both have a login waiting and use secret files; one must
  close its session or let its request expire (also true for about 5 minutes after a server was restarted or a session
  idled out). **What is left:** a file written after the other agent's request has ended (its decision expired after 5
  minutes while the user was still typing, or it called `browse_close` while its card was open) can be typed by an agent
  whose decision is older than the file, if that agent has the path; a server that does not take part (R-S27); and an
  agent that can read the directory can read the file itself (R-a). A separate secret directory per agent removes all of
  this except the last. Accepting the late-file case also assumes the host gives secret files **unpredictable names**; this
  has not been verified for any host. With predictable names, use a separate directory per agent.
- **R-S31. What `disconnected` confirms.** Every current server has let go of its hold, which it does only after it has
  closed its browser's relay and asked Docker to remove the container (or closed the sign-in window). If that removal
  failed, the container may linger, but its only way out was the relay. A sibling notices a disconnect by polling (every
  0.25 s), so it can use the cookies for that long, and longer if it is hung: then the answer is `access_still_in_use`. It
  never revokes anything at the website.
- **R-S32. Sleep and the sweep.** Session timers use a monotonic clock that may stand still while the machine sleeps; the
  `expires` label is calendar time. After a long sleep a sibling's sweep can remove a still-running session whose label has
  passed. That session ends (it fails closed).
- **R-S33. The request code helps only if it is compared.** Nothing forces an agent to write its code in the chat, or you
  to check it: a prompt-injected agent can skip it or write anything in **its own** chat. What it cannot do is put another
  agent's code on a Belljar window. So compare the window with the chat you mean to sign in for, and cancel on a mismatch
  or when that chat showed no code. The code is not a secret: it is on screen, and a native dialog's text is in
  `osascript`'s process arguments. A page cannot learn it from Belljar, but any program that can draw a window can imitate
  one (R-H3); a window with no code is not proof of anything. The separate Chrome window of a desktop sign-in shows no
  code itself (its two Belljar dialogs do). With the host's own secret card, the code appears on the card only if the
  agent puts it there. With elicitation delivery the code is in the message of the client's own dialog.
- **R-S34. What the human-step bounds do not stop.** A busy refusal is counted (3 per session, 6 per server in 10
  minutes, then `human_step_limit`), starts a 30 s cooldown in which nothing is probed, and a step that another server
  has just had on screen stays busy to everybody else for 20 s. This makes taking the step the instant it is freed
  unreliable, not impossible: an agent that asks at the right moment after the pauses can still be next, and then only
  the request code tells its window from the one you expected. The bounds are per server process, so restarting the
  server resets them. They can also delay an honest agent: after three refusals its session gets no human step. The quiet
  period uses the lock file's time, so a clock jump shortens it. If a **server is killed** while a native dialog is up,
  the kernel frees the step but the dialog can stay until its own timeout (at most 10 minutes), with nothing listening
  to it. While a server runs, the step is held until the dialog's process is confirmed dead; a client-side elicitation
  dialog cannot be confirmed and is only told to close.
- **R-S35. One agent can end another's connected session.** `browse_disconnect` removes a site's access for every server
  of the account, so an agent that calls it closes other agents' connected browsers and cancels their pending sign-ins,
  and `access_still_in_use` or the time it takes shows that some server was using the site. **Accepted:** removing access
  must work from any of them and must not report success while somebody still holds it. It deletes access; it grants
  none.
- **R-S36. Short waits on the event loop.** The connection vault and the secret request record are protected by locks held
  for a few file operations. A server waits for them without yielding, up to about 2 s (vault) or 0.5 s (record), then
  fails closed. A hung or stopped process that holds one delays other servers' calls by that much.
- **R-S53. What approving an open does not cover.** The [approval dialog](connected-accounts.md#approving-each-open) stands
  between an agent's Belljar tools and a saved sign-in. It is not a boundary against a program that runs as the same OS
  user, an agent with a shell included: that can read the cookies and their key, click the dialog, change Belljar's code
  or draw its own dialog. One approval covers every page of the site until the session closes, not only the address the
  agent asked for. The client's name in the dialog is what the client says about itself; only the code and the site come from
  Belljar. An agent can make two unanswered dialogs appear in 10 minutes; restarting its server resets that count. If the
  server is killed, its dialog can stay up to 40 seconds, and answering it does nothing.
- **Dead ends** (fail closed; the user completes the step, or uses the handoff): step-ups after a login, e-mail-code
  logins, formless SPA logins, two-step SPA logins in one document, an interstitial before 2FA.
- Same-document navigations (`pushState`, hash) are not page commits.

### Remote viewer (Tailscale) threat model

Only with `BELLJAR_TAILSCALE_PHONE` set (experimental; local use never needs it). The same listener, one more way in; every
earlier protection stays. The setting names exactly one address, so the peer policy is always pinned to that one device. There
is no other peer policy: one that does not have exactly one pinned address cannot be built, and a start without one is
refused. The addresses inside the two Tailscale ranges that are no device (the service address `100.100.100.100` /
`fd7a:115c:a1e0::53` and the ranges' network addresses) are a startup error as the phone and are never bound. A phone
address that is this computer's own is refused when a handoff starts (`remote_unavailable`).

- **T-R1 Other tailnet devices.** Another device of the tailnet connects to the listener. Defence: the peer policy (the one
  address in `BELLJAR_TAILSCALE_PHONE`), the capability token and the cookie binding. Loopback and this machine's own tailnet
  address are refused too, and nothing lifts that (no setting and no option in the code), so a relay or malware on this
  machine cannot be the first viewer. A
  refused device receives the same status, body and headers as the unknown-token 404 plus `Connection: close`, costs no strike
  and is only counted; it can still see that a listener is open on that port (and `Server: handoff`). Residual: R-H12, R-H14,
  R-H16.
- **T-R2 LAN exposure by misbinding.** A wildcard or a LAN address bound by mistake would expose the viewer to the local network.
  Defence: the only non-loopback address that can ever be bound is a validated Tailscale CGNAT/ULA address of this machine, as
  the Tailscale CLI reports it (never `0.0.0.0` or `::`, never loopback as "remote", never RFC 1918, link-local or public); no
  setting supplies it; both sockets bind or neither does (`remote_unavailable`); the bound sockets are verified to be exactly
  those; the listener exists only during the handoff. **What keeps LAN sources out is the peer policy, not the bind:** on
  macOS, Tailscale routes peers as /32 routes, and a CGNAT-range address that is not in the tailnet goes out through the LAN
  interface, so a LAN host can try to reach the tailnet address. Every such connection is refused by the peer policy (and by
  `net.inet.ip.check_interface`, where it is enabled), before routing.
- **T-R3 Plaintext inside WireGuard or DERP.** The page is plain http. Defence: the tailnet's own encryption and the 256-bit
  constant-time-compared token. `HttpOnly` and `SameSite=Strict` on the cookie are NOT defences against plaintext (they stop script
  access and cross-site sends, not a network observer or a fake server). Residual: R-H13, including the phone-offline phishing risk.
- **T-R4 Tailscale trust.** The policy compares the connection's source address with the configured one; `tailscale whois` only
  supplies the name shown in the bar. Residual: R-H14, R-H15.
- **T-R5 The token in the phone's history.** The capability URL sits in the phone's browser history and clipboard. Defence: it is
  valid only for the handoff (minutes) and bound to the first browser that completes the hello; `Referrer-Policy: no-referrer`;
  `Cache-Control: no-store`. Residual: the link is still a secret to keep (R-H3): do not send it through a chat app (link previews
  fetch it, servers keep it).
- **T-R6 DNS rebinding.** A page could try to make the browser reach the listener under an attacker-controlled name. Defence:
  no host name is ever accepted. The Host header must be exactly `127.0.0.1:<port>` or `<tailnet address>:<port>` (one Host
  header, origin-form target; anything else is 421 before routing), and the WebSocket Origin must be exactly `http://` plus the
  request's own allowed host.

### Human handoff

- **R-H1** A page can draw a fake trusted bar inside the canvas (a fixed footer says the gray frame is the website).
- **R-H2** A first-party purchase the user chooses to make in the viewer is not stopped (the user is the authority there).
- **R-H3** Native macOS delivery keeps a local handoff URL out of the model result and transcript and opens it only after a
  site-specific approval prompt. This materially narrows exposure but is not an OS boundary: the URL exists briefly in
  `/usr/bin/open` process arguments, and a process running as the same user may observe process activity or imitate native UI.
  A failed native delivery, a non-macOS host, or every phone (Tailscale) handoff uses URL fallback (or elicitation, if that
  experimental option is on and the client supports it).
  In URL-fallback mode a shell-capable agent can attach to the viewer FIRST,
  see frames, send input and even approve the SSO gate. It is loud ONLY if the user opens the real link (409 and the counter
  in the bar); it is SILENT when the agent relays: it hands the user its own loopback port that forwards to the real
  listener, so the user's bar shows 1 open and the agent reads what they type. Nothing the agent did is carried to the
  user's window, and none of this is prevented. The link sits in transcripts and history until the TTL ends. Controls:
  native delivery, elicitation delivery (not available on modern-era connections), or agents without shell and network tools. With remote viewer
  mode on, the same holds for any process or device that can reach the listener (R-H12), and more: a relay can listen on this
  machine's tailnet address at ANOTHER port and hand the phone its own link, and the "Remote viewer: <device>" bar can be forged (it names
  the device the server believes is connected, nothing more). Loopback and this machine's own address are refused, which
  closes the on-machine relay that forwards to the real listener; it does not close a phishing page (R-H13).
- **R-H4** Secrets typed in the viewer are scrubbed by the container only, not by the host's `SecretScrubber`.
- **R-H5** Google cookies are cleared at Done, so sites that re-check Google silently lose that session.
- **R-H6** A POST to the session's own site within 5 s of a user mouse press, Enter or Space passes an armed guard. A typed
  space character is a Space: so ANY text typed with a space in it opens the window (pasting does not, and neither does a
  typed letter). A page script can use that window.
- **R-H7** FedCM-only sites and passkey-only accounts are unsupported.
- **R-H8** The orphan sweep's PID-reuse window is the longest a session could live plus 60 s: 21 min. It applies to every session, because the label is written before any handoff.
- **R-H9** An OTP field that submits by itself on its last digit leaves the page before the container reads the value (it
  reads on a mouse press, Enter, Tab and at the end), so that code is not redacted from later snapshots.
- **R-H10** In a `captcha` handoff the entry `@site /cdn-cgi/challenge-platform/` lets ANY script of the session's own site
  POST to that path under an armed guard.
- **R-H12** With the phone viewer on, the one configured address can reach the listener while a handoff is open. The
  capability token, the cookie binding, the single viewer and the strike rules still apply, but whoever uses that address and
  learns the link first is a viewer.
- **R-H13** In remote mode the page is plain `http` inside the tailnet's WireGuard tunnel (there is no certificate for a 100.x
  address). The tunnel encrypts it between devices; nothing protects it on either device itself, and a browser treats it as an
  insecure context (it ignores the Cross-Origin-Opener-Policy header there; `X-Frame-Options` and `frame-ancestors` still apply).
  **Phone-offline phishing risk.** Nothing authenticates the server to the phone. 100.64.0.0/10 is also used by carrier-grade NAT, so if
  the phone's Tailscale is disconnected, whoever is on the network path of that address can serve a fake viewer that the phone cannot
  tell from the real one (no certificate, no name check). The owner must check that Tailscale shows **Connected** on the phone before
  opening the link. A future fix is HTTPS with `tailscale cert` for the MagicDNS name.
- **R-H14** The peer policy relies on the Tailscale daemon's view of the tailnet: the configured address is compared with the
  connection's own source address, which the tailnet's routing is trusted to guarantee. A compromised Tailscale account or
  daemon that gives that address to another device is a wrong decision.
- **R-H15** The MCP process runs the `tailscale` CLI (fixed argv, no shell, 3 s timeout, output capped, no stdin). The two known
  application paths are tried first. A `tailscale` found only via `PATH` is used only if its real path is a root-owned file that group
  and others cannot write, inside directories owned by root that group and others cannot write; otherwise it is ignored (`PATH` usually
  contains user-writable directories). Whoever can write the two known paths, or control a root-owned directory chain, still controls what
  runs. `whois` only supplies a display name, so a lying CLI can then change that name; `tailscale ip` chooses which of this
  machine's addresses is bound, and an answer that is not a Tailscale address is refused.
- **R-H16** Slow and probing clients in remote mode. (a) Any device the tailnet ACLs let reach the port can open connections and trickle
  header bytes: the peer check runs after the request headers are read, so it cannot filter them. A connection that has not completed one
  request within 10 s is closed, but there is no connection cap and the device can reconnect. (b) A refused device is told 404, yet it can
  see that a listener is open on that port during a handoff (and `Server: handoff`).
- **R-H11** Credential coverage and review leftovers.
  - (a) A credential typed into a field is scrubbed when its value CHANGED since the handoff began, of ANY length (a value
    over 512 characters is marked so the snapshot shows only `filled`; it is just not put on the redaction list). NOT
    covered: a field the page itself fills; a value typed into a closed shadow root, a canvas or a cross-origin frame of
    another site; a page that echoes the value REFORMATTED (typed `884213907`, shown `Member: 884-213-907`: the redaction
    matches the value as typed only); and, very narrowly, a value typed after a popup hold (the hold re-baselines the main
    page too, and Space is the only gesture key that takes no capture, so a value typed there and never captured would look
    unchanged).
  - (b) `credential_visible` cannot see a closed shadow root, and it fires on any visible field named like a code (a
    "verification code" CAPTCHA is a false positive).
  - (c) Cookie fixation (another local origin planting the unbound cookie) is closed by the rotation at the socket, and a
    planted duplicate `hv` cookie with a wider scope no longer breaks the first attach: every `hv` value of the Cookie
    header is offered and any real one is accepted. What a planter can still do is deny service, not capture.
  - (d) Slot squatting and page-nonce flooding are denial of service by someone who holds the link, not capture, and weaker
    than R-H3: the cap of 4 page nonces per browser holds only against a flooder that KEEPS COOKIES; 16 cookie-less GETs
    fill every browser slot and the user gets 409 "opened 17 times" until the 120 s offer TTL; a socket held without hello
    and re-armed with a GET every 5 s keeps the user at 409. It is loud (the counter), and ends when the handoff does.
  - (e) A GET form submitted inside an iframe after a gesture reaches any host.
  - (f) The handoff's `decision_id` is bound to the session and the ORIGIN, not to a page: a login decision can start a
    handoff for its 5 minute life on any page of the same origin (for example account settings) while the bar says "Sign
    in". It is bounded by 3 handoffs per session, the payment refusal, and the user seeing the page in the viewer; it is not
    consumed by a handoff.
- Only `accounts.google.com` is an approved Google host; a site that sends the user to another Google country sign-in host
  is not supported (their cookies are still cleared, and such a session site is an `idp_site`).
- `CAPTCHA_POST` (the provider endpoints that may receive a POST in a `captcha` handoff) comes from the providers'
  documentation and has not been verified against real request logs.

## Verification status

| Claim | Status |
|---|---|
| Offline unit tests, node tests, lint | CI is configured to run them on pull requests and pushes to `main` |
| Docker-gated tests (`BELLJAR_TEST_DOCKER=1`: snapshot byte-identity golden, legacy renderer image) | CI is configured to run them against images built from the repository |
| The worker, frame and alternative-API cases tested do not get past the method, WebSocket, service worker, commit guard, read-only and request-count rules; a speculation-rules prefetch is not sent at all (a `103 Early Hints` preload still is: R-S37) | `tests/test_worker_bypass.py` (Docker-gated, fully offline, synthetic pages and a local receiver, with positive controls) and `uv run python -m evals.security`; real sites not exercised |
| Real-container browser and session end-to-end suites (`BELLJAR_TEST_ONLINE=1`: mostly local fixtures served inside the container, some public sites) | CI is configured to run them on demand, and weekly only if the repository variable `LIVE_SMOKE_SCHEDULE` is `true`; they depend on third parties and never gate a merge |
| No wrapper tag but the genuine pair in any tool result or error, in the spellings listed as covered | `tests/test_evidence_sealing.py` (offline) and the forgery cases of the offline evaluation |
| Text outside the wrapper is cleaned and size-limited | `tests/test_outbound_bounds.py` (offline, through the tool entry points, with fake network, container and search backend), `tests/test_size_backstop.py` and `tests/test_invisible_in_lines.py` |
| The static `render=false` path connects to public addresses only | `tests/test_static_ssrf.py` (offline; connects are recorded at the event loop and nothing non-public is connected, except the test's own loopback server standing for it) |
| What gets through (the known gaps above) | recorded case by case by `uv run python -m evals.security`; a change in either direction fails the run |
| Dependency and supply-chain scanning | CI is configured with pip-audit, npm audit, OSV-Scanner, CodeQL, dependency review, gitleaks, Trivy, hadolint and Scorecard; CodeQL, dependency review, Scorecard and the SARIF uploads are skipped while the repository is private |
| Session mode against real airline and shop sites | exercised in earlier development, **not since** WebSockets, service workers and the other features listed above were switched off; recorded in [audits/](../audits/README.md) as samples, not as a compatibility promise |
| Human handoff against real Google sign-in and real CAPTCHAs | **not exercised**: owner checks M1-M4 are pending |
| External audit or penetration test | **none** |

## Optional desktop connections

Connected accounts (`BELLJAR_CONNECTIONS=1`, experimental) introduce a human-only **host Chrome process**, outside the Docker
isolation boundary, plus optional encrypted per-site cookie persistence. The agent browser remains
containerized. Read [connected-accounts.md](connected-accounts.md) for the trust boundaries,
local key storage, the approval of each open, expiry, disconnect semantics and read-only limits. The option is off by default;
the default no-profile/no-persistence claims do not apply to an explicitly remembered connection.
The native companion's public-only proxy is not a network namespace: a host/browser compromise
has the host user's privileges. This feature is experimental and not externally audited.
