# Human handoff and Google sign-in

**Off by default, and a separate option.** Some steps must be done by a person: a CAPTCHA, a login you do not want an
agent to touch, a "Sign in with Google" button. The human handoff shows the user a live view of the session's page in
their own browser; the user solves the step themselves, and the agent learns only the outcome.

**Status: experimental.** It has been built and reviewed (see [security-model.md](security-model.md)) and is covered by
automated tests that play the user with a scripted client against local fixtures. It has **not** been exercised against
a real Google sign-in or real CAPTCHA providers: those checks are listed in
[audits/session-handoff-manual.md](../audits/session-handoff-manual.md) (M1-M4) and are still owed.

Related: [session-mode.md](session-mode.md) (required: the handoff is part of session mode),
[security-model.md](security-model.md) (the residual risks R-H1 to R-H11).

Contents: [Enabling](#enabling) · [The two actions](#the-two-actions) · [How it works](#how-it-works) · [Time](#time) ·
[Refusals](#refusals) · [Guards during a handoff](#guards-during-a-handoff) · [Delivery of the link](#delivery-of-the-link) ·
[Recommendation](#recommendation) · [Google sign-in](#google-sign-in) · [Operational requirements](#operational-requirements) ·
[Residual risks](#residual-risks) · [Verification still owed](#verification-still-owed) · [Tests](#tests)

## Enabling

`BELLJAR_LOGIN=handoff`, together with `BELLJAR_SESSIONS=1` (without it the server refuses to start). Combine it with the
native password prompt as `BELLJAR_LOGIN=prompt,handoff`. With the handoff off the tool list, the schemas, the
descriptions and the server instructions are byte-identical to the build without the feature (pinned by sha256 in
`tests/test_session_tools.py`), and a CAPTCHA is `blocked` with `reason: "captcha"`.

**Using it on this computer is the standard setup and needs nothing else**: no Tailscale, no network configuration. The
viewer listens on `127.0.0.1` only. **Do not forward its port** by SSH, a reverse proxy, port mapping or anything else.
The [phone viewer](#using-the-viewer-from-your-phone-over-tailscale-experimental) is optional and experimental.

## The two actions

With the handoff on, `browse_act` gains two **action types** (never new tools), each alone in its call:

- `{"type":"handoff","decision_id":...}` starts a live view of the page for the **user**. **Every handoff starts from a
  decision the host issued for this page** (a login form, a CAPTCHA, a "Sign in with Google" link, a step-up): there is no
  bare reason, so the agent cannot start one by itself and the user only ever gets a link the page asked for. The result
  is `handoff_active` with `handoff.url` (a loopback link), the origin and the time left. The agent tells the user to open
  it and never opens it itself.
- `{"type":"await_handoff","timeout_ms":1000-45000}` waits. While the handoff runs the model learns only
  `{state, remaining_s}`; every other action returns `handoff_active` and nothing reaches the container.

A `needs_user_decision` for `login`, `otp`, `captcha`, `sso` (and a step-up after a login) carries
`handoff_available: true`. Choose the flow by who is where:

- **The user at the machine** uses the handoff: the agent never sees, types or logs the credential, the code or the
  solution.
- **The user remote** keeps `type_secret` with a secret file (unchanged; it still needs `BELLJAR_SECRET_DIR`). The viewer is
  on `127.0.0.1`, so it cannot be opened from a phone unless you set up the experimental
  [phone viewer](#using-the-viewer-from-your-phone-over-tailscale-experimental).

When a handoff ends (`done`, `cancelled`, `expired`, `not_opened`, `viewer_lost`, `agent_closed`, `listener_abuse`,
`session_ended`) the next call returns a fresh FULL snapshot, the `handoff` outcome
(`{handoff_id, outcome, ended_off_site, idp_used, idp_rejected_browser, duration_s}`) and `guard_state`
(`{login, auth_mode, payment_context, commit_guard_armed}`). Before that result the host re-checks the page like after
any action: the location (an off-site page is taken back to the site), the payment context, a still-visible credential
form (a failed login stays `pending`) and the guards. Unread commit-guard blocks are handed to the agent, not swallowed.

### What the agent sees, during and after (agent-blind)

- **During** the handoff every `browse_act` and every `browse_pack_call` returns `handoff_active` with only
  `{state, remaining_s}`: no snapshot, no address, no title, and nothing reaches the container or spends a budget. The
  first call after the end (an `await_handoff`, any other action or a `browse_pack_call`) reads the outcome; a pack does
  not run in that call (`pack_skipped: "handoff_ended"`).
- **On handback** the host forgets every ref, node and delta baseline it held, and the result is a FULL snapshot that
  nothing is diffed against. When the handoff ended on a new document, an old ref is `unknown_ref`. When it ended on the
  same document (a CAPTCHA solved in place, a single-page sign-in), the container may issue the same ids again for the
  elements of the new snapshot.
- **Typed values stay hidden.** From the first handoff on, the value of a field is never shown again, on any page of the
  session (`back` can restore a form the user filled in): a field only says it is `filled`. This covers what is typed
  into fields. Anything the site itself echoes (a search submitted as a GET is in the address and often in the page
  text) is not masked.
- **After a sign-in handoff** (`login`, `otp`, `sso`, or a `captcha` handoff in which the user typed a credential) the
  session is **read-only for the rest of its life**, whatever `BELLJAR_SESSION_AUTH_MODE` says and even if the sign-in
  did not visibly complete (cancelled, failed, never opened). `guard_state.auth_mode` is `readonly`. The agent gets links,
  scroll, wait and back; the site's own login form may still be submitted as after any login, but the agent types no
  secret (`type_secret` fails with `secret_not_allowed`, the native prompt is refused with `refusal: "readonly"`). Only
  `read_only` site packs are offered and run; an `interactive` one is `pack_unavailable` with `reason: "readonly"`, and
  a read-only pack's own clicks are still judged by the guards. Another `captcha` handoff does not change the mode.
- **Payment** is a hard stop unless the [payment handoff](#payment-handoff-experimental) is on.

## One human step at a time

Two agents can run sessions at once, but only one of them can ask for you at a time. While a handoff (any delivery mode,
including the phone and its private sign-in), a native secret prompt or a desktop login window is waiting, another one,
from any Belljar server of your account, is refused with `handoff_refused` / `refusal: human_step_busy` and a fixed hint
that says nothing about the other. Nothing is started, no handoff is counted and the decision is not used up, but the
refusals themselves are counted and paced (then `human_step_limit`). The step is freed when the handoff ends (its
listener and stream are gone and any native dialog's process is confirmed dead), even if that agent never asks for the
outcome, and when its server process dies. Details: [two sessions](session-mode.md#two-sessions-on-one-machine).

The macOS prompt, the viewer's trusted bar (and the private phone sign-in form) and the elicitation message show the
session's [request code](session-mode.md#request-codes). The agent was given it before anything opened. **Continue only
if the chat you are doing this for shows the same code.**

## How it works

The MCP opens a listener on `127.0.0.1:<random port>` only while a handoff runs. The link carries a 256-bit token.

- The listener answers every request that lacks the right token with the same 404 (and no strike, so a local process
  probing the port cannot end your handoff), checks `Host` and `Origin` exactly, and sends `frame-ancestors 'none'`,
  `no-referrer` and no CORS headers. A request that HAS the token and then misbehaves (wrong method, wrong `Origin`, a bad
  hello) counts as a strike; the 21st ends the handoff (`listener_abuse`). Malformed HTTP is answered by aiohttp itself
  (400) and is not counted.
- **The handoff belongs to the first browser that completes the viewer's hello.** That browser is bound by an HttpOnly,
  `SameSite=Strict` cookie scoped to this handoff's path, and every later page load or socket without it gets 409, even
  after the first viewer left (only the same browser may re-attach, within 30 s, and the SSO approval is never carried to
  anyone else). A socket needs a live page nonce (so a socket without a page load, or one that never says hello, cannot
  hold the slot: it needs a new, counted page load every time); each browser may hold 4 page nonces and at most 16 browsers
  may wait for the first hello; and the cookie is **rotated** in the WebSocket's 101 response before the bind (a cookie
  another local origin planted earlier is worthless).
- The trusted bar shows "This link has been opened N times" whenever N is more than one; N counts every GET of the page
  that carried the right token, a reload included. The model cannot influence it. A user whose page was loaded but whose
  socket is refused sees "Someone else has this link: if you did not open it elsewhere, tell the agent to stop." There is
  no client-side "trusted click" flag (the server cannot verify one): the protection is the arming delay (1.5 s) and this
  binding.
- **Top-level only.** The cookie is SameSite=Strict, so the viewer cannot work inside an iframe or a preview that blocks
  cookies (the page is `X-Frame-Options: DENY`, and no setting changes that). A browser that does not keep
  the cookie sees "This browser blocks cookies for the viewer, or the page is inside a frame" and never connects; a
  non-browser client without cookies gets the 409 page, which also names the cookie possibility.
- The container streams JPEG frames of the page (screencast, at most 10 fps, 600 KB per frame, at most two frames in
  flight, a stalled viewer pauses it) over the existing Docker stdio relay; the viewer sends back validated mouse and
  keyboard events that the container dispatches by CDP. Nothing is written to disk, and nothing is logged but the handoff
  id, reason, decision origin, outcome and counters (no frames, keystrokes, coordinates, token or URL).
- The viewer page names the requested task and gives the user one three-step path: check the requested and current
  addresses, complete only that step, then choose **Done — continue** (or **I’m signed in — continue** for login/SSO). The
  trusted area stays outside the canvas and states the protocol boundary precisely: live frames, clicks and typing are
  not returned through MCP; after the handoff, the agent receives the outcome and the page's updated state. A separate
  **Cancel** button is always available after arming.

## Time

A handoff lasts 300 s at most (the viewer's "+2 min" up to 600 s), must be opened within 180 s, and a dropped viewer may
re-attach within 30 s. It pauses the idle timer and extends the wall by its own duration, at most 600 s and never beyond
1,500 s in total; when less wall is left than the default the TTL is shortened. Under 30 s left is `handoff_refused`
`wall_budget`: 30 s plus the 5 s margin, so a session with under 35 s of wall left refuses. The "+2 min" can never push
the handoff past the session's wall: the wall is not paused by a handoff, so the handoff gets what is left of it (minus
the margin) as a hard ceiling. At most 3 handoffs per session (`handoff_limit`). These numbers are constants in
`src/belljar_web/session_limits.py`; no setting changes them. A stop that
the container never answers ends the session (no zombie container); the manager waits 20 s for it, longer than the
transport's own 15 s.

## Refusals

`handoff_refused` with `refusal`: `payment_context` (the viewer is for verification and sign-in, never checkout),
`bad_decision` (not a handoff ticket for this page), `idp_site`, `handoff_limit`, `wall_budget`, `start_failed`,
`unavailable`.

## Guards during a handoff

An armed commit guard stays armed, so a page timer cannot POST personal data while the user solves a CAPTCHA, and a user's
own navigation in the viewer cannot disarm it. A session with no guard armed stays that way during the handoff, so a
sign-in page that polls with POSTs while you approve on your phone keeps working; a login, code, SSO or payment handoff,
or a verification page where a credential was typed or shown, then **ends** with a full guard, so the logged-in (or
just-paid) page's scripts can change nothing before the agent's next action. The result's `guard_state.commit_guard_armed`
is the container's own guard at the end, and only that (a read-only session is not reported as armed by itself). While a guard is armed, a state-changing request passes only

- (a) within 5 s of a forwarded mouse PRESS, Enter or Space (typing, pasting and releasing a button do not count), and then
  only to the session's own site;
- (b) to the approved IdP hosts of a Google sign-in; or
- (c) in a `captcha` handoff, to the CAPTCHA providers' own endpoints.

Everything else is blocked and reported. Payment hosts stay aborted whatever the user does in the viewer.

A visible password, code or card field on a `captcha` page raises a red banner in the viewer ("Verification pages never
need your password"); it looks at every field including open shadow roots and fields that mask their text with CSS, in
every frame. A sign-in field on screen at any time (a password, one-time-code, username or passkey field, a field named
like a code or password such as `otp`, `passcode`, `verification code` or `2fa` (joined or camelCase too: `otpCode`,
`mfa_code`, `totp`), or one that masks its text with CSS, inside the viewport, in any frame) makes the session count as
logged in afterwards: a sign-in inside a cross-site frame is seen there, though what is typed into it is not captured. Card fields and a login form hidden in a closed menu raise the
banner (or not) but do not count. A card field is one with autocomplete `cc-*`, or whose name, label or placeholder
says card, cvv, cvc or csc, whatever its type or masking (a CVV typed as a password still does not count). The page's own
sign-in hint comes first: a field with autocomplete `current-password`, `one-time-code`, `username` or `webauthn` counts
whatever it is called (a bank's "Card number" login), and an element's id is page layout, never read as a card. A field called
only "Security code" cannot be told from a code sent by text message, so it counts as a sign-in.

**What is scrubbed.** The container remembers every text field's value when the handoff starts. At each mouse press,
Enter, Tab and at the end it takes the value of every field that CHANGED (or is new), is a password / one-time-code /
OTP-named field, or masks its text; adds it to the redaction list (values of three or more characters, or any
credential-like one); and marks the field so the snapshot says `filled` and never shows its value. So a PIN typed into a
field the classifier does not recognise is covered too (the username you type is scrubbed as well).

## Payment handoff (experimental)

**Off by default, a separate setting.** `BELLJAR_HANDOFF_PAYMENT=1` needs `handoff` in `BELLJAR_LOGIN`. Without it a payment
page or a purchase control stays a hard stop: `needs_user_decision` with `reason: "payment"`, no handoff offered, and a
handoff on a payment page is refused with `payment_context`.

With it, a payment stop carries `handoff_available: true`. The agent prepares the purchase up to the checkout and starts a
handoff from that decision, optionally saying what it expects to pay: `{"type":"handoff","decision_id":...,
"expected_amount":"EUR 412.80"}`. The format is strict: a currency code and a number, nothing else.

- **Who pays.** You do: you check the merchant, the items and the total, enter the card and any bank check (3-D Secure),
  and press Pay yourself. The agent is blind the whole time (`handoff_active` with `{state, remaining_s}` only).
- **The viewer** always shows the website you are on. When it is not the shop, it says so in red. If the agent gave an
  amount, the header shows **"Agent expects: EUR 412.80 — verify against merchant total"**. That is the agent's
  expectation, not the shop's total.
- **Where the browser may go**, only while this handoff runs:
  - Payment providers are reachable (Stripe, Adyen, PayPal and the other hosts Belljar normally blocks as payment hosts).
  - Off a payment provider's own pages, the page may leave the shop only when a payment provider, or a page a provider
    sent you to, starts the move (a redirect from it, or a page it opened, judged by the redirect's source or the
    request's Referer): a bank's 3-D Secure page, a wallet pop-up. The shop's page, an ad or a script cannot send you to
    an arbitrary site directly.
  - **What this does not stop.** Any page may send you to a payment provider's own pages, and those include checkouts
    anyone can create (a Stripe Checkout or PayPal order of someone else's account). A provider's redirect, a return
    address its customer chose, or an open redirect on its domain can then pass you on. **Read the address the viewer
    shows before you type a card number**: the viewer always names the current host and says in red when it is not the
    shop.
  - Everything else is as in any handoff: public addresses on port 443 only, through the same relay and budgets, and a
    state-changing request still needs your own click or key press within 5 s.
- **Done** works only when you are back on the shop's site ("Return to <shop> first" otherwise). **Cancel** always
  works.
- **Afterwards**, payment hosts and leaving the site are blocked again at once, every connection the page opened during
  the payment is closed as soon as the handoff ends (the relay ends every tunnel opened in the window, including one
  still connecting), and what the agent knew of the page is forgotten, in the browser and on the host.
  - By default the agent gets **only the outcome**, `payment: {state: "payment_completed", outcome: "done",
    auth_mode: "readonly"}`, with no snapshot, and the session is **closed**: a confirmation page lists your name,
    address and card digits, and any later snapshot would show it. Any end other than Done (Cancel, the time running out,
    a lost viewer) is `payment_unconfirmed`, because you may have paid before it. The agent is told never to buy again
    without asking you. The outcome is kept for the agent's next call even if the session expires first.
  - If you tick **"Share confirmation page with agent"** before Done, the agent gets a full snapshot of the confirmation
    page (typed values hidden), for an order or booking number, and the session stays open **read-only**: links,
    scroll, wait and back, no secrets, only `read_only` site packs, and every action under the full commit guard (no
    request that changes state), as after a sign-in.
  - A payment handoff that ends off the shop's site (cancelled, timed out, the viewer lost) closes the session
    (`session_expired`, `reason: "payment_handoff_ended_off_site"`).
- **Refused** with `handoff_refused`:
  - `payment_delivery`: the link would have to go into the agent's context. Only the native macOS prompt or a URL
    elicitation delivers it, and there is no fallback to a link in the result.
  - `payment_remote`: phone viewer mode.
  - `payment_limit`: one payment handoff per session.
  - `payment_unsupported`: an image without protocol v5.
  - `connected_readonly`: a connected account.
- **What passes through Belljar.** Your keystrokes travel from the viewer to the browser through this server's memory.
  They are never logged, stored or returned to the agent, and the server keeps none after forwarding them (pinned by
  tests). If that is not acceptable to you, pay outside Belljar.

## Delivery of the link

`src/belljar_web/session_tools.py` has one delivery interface (`HandoffDelivery`).

- On macOS, a local handoff uses `NativeHandoffDelivery`, always: no setting turns it off. A local dialog names the reason
  and exact origin and asks **Open handoff** or **Cancel**. The dialog never receives the capability URL. Only after
  approval does Belljar pass the URL to `/usr/bin/open`, which launches the default browser. The model-visible handoff says
  only `delivery: native`; it has no URL. Cancel ends the handoff with outcome `cancelled`, and so does a dialog nobody
  answers before the handoff would expire. The URL is the fallback only when the dialog fails to start (within its first
  half second, for example no desktop session), or when an immediate approval cannot open the browser. A dialog or browser
  that fails later ends the handoff as `cancelled`. Non-macOS systems never use it.
- `ElicitationDelivery` (MCP URL-mode elicitation, so the URL never enters the model's context) is an experimental option:
  it is used only when `BELLJAR_HANDOFF_PREFER_ELICITATION=1` (it needs the handoff; `1`, or unset, empty or `0`) **and**
  the client advertised URL elicitation. This explicit preference takes priority over native delivery. Any failure falls
  back to the URL, and the pending dialog is completed when the handoff ends. It is off by default because no real client
  has been verified with it; it is the only delivery that keeps the link out of the model's context on systems without the
  native prompt and in phone mode.
- `UrlDelivery` is the portable fallback: the URL is in the tool result, with loud wording that it is a capability, appears
  in transcripts, and must not be opened or fetched by the agent. Phone (Tailscale) handoffs never use the native prompt:
  they use this path, or elicitation if you chose it, because the link is for the phone and opening it on the Mac would be
  refused.

**Found with the pinned SDK (fastmcp 4.2.0 when this was written; re-checked unchanged on 4.2.4, which does not touch the MCP SDK):** on a 2026-07-28 (modern-era)
MCP connection a server cannot send `elicitation/create` at all (`NoBackChannelError`), even if the client advertised the
capability; only handshake-era connections can. So with a modern client elicitation fails; on macOS a local handoff then uses
the native prompt, while other systems and phone handoffs fall back into the tool result. Whether your client works at all is unknown until you try: `scripts/probe-t3-capabilities.py` is a small stdio
MCP server you can register in any client; its `caps` and `try_url_elicitation` tools show what the client really
advertises and what actually happens. If a client's preview frames the page, it cannot work (top-level only, see above).

## Recommendation

Native macOS delivery materially reduces exposure: the link is absent from the model result and transcript, and the user
must approve a site-specific local prompt before it is opened. It is not an OS security boundary. The URL exists briefly in
the `/usr/bin/open` process arguments, and another process running as the same user may observe process activity or imitate
native UI. In URL fallback the link is in the transcript, and an agent that has a shell can attach to the viewer FIRST. That
is loud **only if** the user then opens the real link (they get 409 and the bar's counter shows it). Two ways it is silent:

1. **Relay:** the agent gives the user its own loopback port that forwards to the real listener (the user's bar shows 1
   open, the agent reads everything they type).
2. **Self-handoff** in an anonymous session, which is now closed because every handoff needs a host-issued decision.

The real controls are elicitation delivery or agents with no shell and no network tools: **enable the flag only for such
agents.** An SSO approval given by an agent that attached first is exactly this residual (R-H3).

## Using the viewer from your phone over Tailscale (experimental)

**Experimental, optional, off by default.** The standard setup is the local viewer on `127.0.0.1` (with the native prompt
on macOS), and **without Tailscale everything local works**: you need this section only to finish a sign-in on your phone.
Never get the same effect by forwarding the local viewer's port. The phone viewer adds ONE more way in, for one phone on
your own tailnet. It does not replace anything: the capability token, the first-viewer cookie binding, the nonces, the
single viewer and the strike rules are the same.

**Setup**

1. Install Tailscale on this computer and on your phone, signed in to the same tailnet.
2. Find your phone's tailnet address: `tailscale status` lists every device with its 100.x address. Pick the phone's.
3. In the MCP server's environment:
   - `BELLJAR_SESSIONS=1`
   - `BELLJAR_LOGIN=handoff` (or `prompt,handoff`)
   - `BELLJAR_TAILSCALE_PHONE=<your phone's 100.x address>`. Exactly one address: the phone's Tailscale IPv4 address, or its
     Tailscale IPv6 address (the viewer then listens on this computer's IPv6 address, because that is how the phone
     connects). A list, a host name, any non-Tailscale address, Tailscale's service address (`100.100.100.100`,
     `fd7a:115c:a1e0::53`), a range's network address, or this setting without the handoff stops the server at start.
     This computer's own address is not a phone: every handoff is then refused with `remote_unavailable`.
4. Run `uv run python scripts/handoff-remote-check.py` with the same environment (it needs no Docker). It prints which
   address would be bound, whether the Tailscale CLI works, and which of your devices the policy would accept (names only:
   your phone and nothing else). Add `--self-test` to start the real listener for 10 seconds with a stand-in for the
   browser: it prints a URL you can open from the phone to see the viewer page and the trusted bar. The URL is a secret
   while it runs.

**What happens**

- When a handoff starts, the viewer listens on 127.0.0.1 AND on this computer's tailnet address (from `tailscale ip`), on
  the same port, for the length of the handoff only. The link uses the tailnet address
  (`http://<100.x>:<port>/h/<token>`): open it on the phone. There is no MagicDNS-name form of the link.
- **Only the phone can open it.** The same link with `127.0.0.1` does NOT work on this computer: loopback and this
  computer's own tailnet address are refused like any other device, so that a relay or malware on this computer cannot
  become the first viewer. No setting lifts this. While the phone viewer is configured you therefore finish every handoff
  on the phone; delete `BELLJAR_TAILSCALE_PHONE` to use this computer again.
- On the phone the trusted bar shows **Remote viewer: <the device's name>** (taken from `tailscale whois`, or the address
  when there is no name). It names the device the server believes is connected; it is not proof against a relay (R-H3).
- Any other device, including your own other devices, gets the same status, body and headers as the unknown-token 404, plus
  `Connection: close`, with no strike and no log of its address. It can still see that a listener is open on that port (and
  `Server: handoff`).
- A connection that has not completed one request within 10 seconds is closed (a client that trickles header bytes cannot
  hold the listener open); this is a cap per connection, not a connection limit (R-H16).

**Transport.** The page is plain `http` (there is no certificate for a 100.x address). Inside the tailnet the traffic is
WireGuard-encrypted end to end (or relayed, still encrypted, through a DERP server). A browser treats the page as an insecure
context; the viewer needs no secure-context API (paste uses the paste event, the WebSocket is `ws:`, the cookie is not `Secure`).
Tailscale Serve and HTTPS were not tried (they would terminate TLS in the Tailscale daemon, outside this model).

**If it refuses.** The handoff result says `handoff_refused` with `remote_unavailable` and a fixed hint. Common causes: Tailscale is
not running or not signed in; the CLI is not at the two usual macOS paths and a `tailscale` on `PATH` is not root-owned and unwritable (a
copy in a user-writable directory is ignored on purpose); the phone's address is IPv6 and this computer has no tailnet IPv6
address; the configured "phone" address is this computer's own; the port could not be bound on the tailnet address. The start is refused, never widened. Run the check script: it
says which, with the same fixed codes. To go back to a local-only viewer, delete `BELLJAR_TAILSCALE_PHONE`.

**Recommended practice**

- Before you open the link, check that Tailscale on the phone shows **Connected**. The link is plain http to a 100.x address, so an
  unconnected phone cannot tell a fake page from the real one (R-H13).
- Do it on cellular or a Wi-Fi you trust.
- Move the link by Universal Clipboard, AirDrop or typing it. Do **not** send it through Telegram, iMessage or Slack: link previews fetch
  it and their servers keep it.
- Expect "Remote viewer: <your phone>" in the bar and "opened 1 time". Anything else: close it.
- Do not use Tailscale Funnel or Serve on this port. Do not share this node with other tailnets. Grant no ACL that lets tagged devices
  or other users' devices reach this computer.
- Use an agent with NO shell or network tools (R-H3): it sees the link in the tool result.
- Delete `BELLJAR_TAILSCALE_PHONE` when you are done.

**Risk.** Read R-H12 to R-H16 in [security-model.md](security-model.md#human-handoff): while a handoff is open, the phone
can reach the listener over the tailnet (the token and the cookie binding still apply), the page is plain http inside
WireGuard, the address pin relies on Tailscale's own authentication of its addresses, and the MCP process runs the
Tailscale CLI. As with the local viewer, enable the handoff only for agents without shell and network tools (R-H3); the
URL still reaches the agent in the tool result.

### Trying it with a real site: `scripts/google-signin-check.py`

A plain script (not an AI agent, so a page cannot steer it) that runs one "Sign in with Google" handoff end to end with
the remote viewer pinned to your phone:

```sh
uv run python scripts/google-signin-check.py --url https://example.com/ --peer 100.x.y.z
```

It rejects a cookie dialog (never accepts), looks for a sign-in control and then a Google control by name, and prints the
viewer link. You open the link on the phone, approve Google in the viewer's bar, sign in yourself and press Done. The script
prints only step statuses, a few fixed result fields and the final origin: no page text, no snapshot and nothing you type.
This Mac cannot open the viewer in this mode (only the phone is accepted). If it cannot find the controls, add `--debug-names`: that
prints short control names, which are page text, so read them as data.

## Google sign-in

A "Sign in with Google" button is a navigation to `accounts.google.com`, which the session guard blocks and reports as
`needs_user_decision` `sso` (flag on; with the flag off it stays `external_navigation`). The `sso` decision names the
origin, the IdP (`google`) and the destination host, and offers `handoff_available`.

- **Approval inside the viewer.** An `sso` handoff (it needs the `decision_id` of the `sso` decision) starts with input
  disabled and a gate in the trusted bar: "<site> wants to use Google sign-in (accounts.google.com). Allow for this
  handoff only? Google's cookies are deleted when you click Done. Use a secondary Google account." Only a click on
  **Allow and continue** after the 1.5 s arming delay approves it. **Don't allow ends the handoff as `cancelled`.**
  Nothing about Google is reachable before that.
- **What is allowed.** The profile is a code constant (`guards.IDP_PROFILES`), mirrored in the container, never taken from
  the page or the agent: exact host `accounts.google.com` over https (no userinfo, port absent or 443, no trailing dot, no
  IDN, no suffix or prefix match; `accounts.google.com.evil.tld` is not it). Approval ends with the handoff. The container
  re-checks every host against its own table and the session's SSO list.
- **Popup variant.** One popup to an approved host is held and relayed through its own CDP session; a popup to any other
  host is refused. The opener receives the popup's `postMessage` as usual.
- **Google's session never outlives the handoff.** At Done the container clears the cookies of `google.com`,
  `youtube.com` and Google's country domains (`google.de`, `google.co.uk`, `google.com.au`, ...), their storage and the
  cache, and a page still on Google's address is taken back to the last site page (never to an error page). The relying
  party's own session cookie stays (read-only mode applies). The agent still cannot navigate to Google (the approval is
  gone, the host is blocked).
- **No Google sessions.** A session whose site is Google's, YouTube's or a Google country domain (`idp_site`) refuses an
  `sso` handoff: their account pages would be same-site, and clearing Google's cookies would wipe the session.
- **If Google refuses the browser** (`This browser or app may not be secure`, `Couldn't sign you in`) the outcome carries
  `idp_rejected_browser: true`. It is reported only. There is no stealth, no user-agent change, no evasion, no retry.
- **Passkeys and security keys:** nothing to do (no authenticator exists in the container, Google offers another method).
  FedCM is disabled (in every session, and in browser `fetch`) so sites fall back to the redirect/popup flow. A bar message about passkey prompts
  is not built: there is no virtual authenticator to detect (documented deviation).

Use a **secondary Google account** for the first runs: Google may flag automated browsers or a new location for the
account.

## Operational requirements

- `handoff` in `BELLJAR_LOGIN` needs `BELLJAR_SESSIONS=1`. Rebuild the image after any change under `sandbox/`
  (`sh scripts/setup-online.sh`); `session_handoff.cjs` is in the `COPY` line of `sandbox/Dockerfile.online`.
- Handoff and flag-off sessions start Chromium with the same feature switches. FedCM is off in both.
- The listener is loopback IPv4 only and exists only while a handoff runs. **Do not forward its port.**
- **Enable the flag only for agents without shell and network tools** (see the recommendation above).
- Sign-off and the manual runs below before the flag is enabled anywhere that matters to you.
- `CAPTCHA_POST` (the provider endpoints that may receive a POST in a `captcha` handoff) is taken from the providers'
  documentation and **not yet verified against real request logs** (M2).

## Residual risks

Full statements in [security-model.md](security-model.md#human-handoff). In one line each:

| Id | Summary |
|---|---|
| R-H1 | A page can draw a fake trusted bar inside the canvas. |
| R-H2 | A first-party purchase the user chooses to make in the viewer is not stopped. |
| R-H3 | Native macOS delivery reduces exposure but is not a same-user process boundary. In URL-fallback mode a shell-capable agent can attach to the viewer first; silent if it relays. |
| R-H4 | Secrets typed in the viewer are scrubbed by the container only, not by the host's `SecretScrubber`. |
| R-H5 | Google cookies are cleared at Done, so sites that re-check Google silently lose that session. |
| R-H6 | A POST to the session's own site within 5 s of a user mouse press, Enter or Space passes an armed guard. |
| R-H7 | FedCM-only sites and passkey-only accounts are unsupported. |
| R-H8 | The orphan sweep's PID-reuse window is 21 minutes. |
| R-H9 | An OTP field that submits itself on its last digit is not redacted from later snapshots. |
| R-H10 | In a `captcha` handoff any script of the session's own site may POST to the CAPTCHA challenge path. |
| R-H11 | Coverage limits of credential scrubbing and detection, cookie fixation, denial of service by a link holder, a GET form in an iframe, decision scope. |

## Verification still owed

Only the owner of an installation can do these; the checklist with results to fill in is
[audits/session-handoff-manual.md](../audits/session-handoff-manual.md). **None of them has been run.**

- **M1** a real Google sign-in with a secondary account (records the real host list for `IDP_PROFILES`);
- **M2** real reCAPTCHA, hCaptcha and Turnstile pages in the viewer, armed and unarmed (records the real POST hosts and
  paths for `CAPTCHA_POST`);
- **M3** the link in your MCP client's preview and in a normal browser, password-manager paste, latency, and the URL
  elicitation probe;
- **M4** optional: a second OS user cannot use the listener without the token.

## Tests

```sh
uv run pytest -q tests/test_session_tools.py tests/test_login_state_machine.py tests/test_guards.py \
  tests/test_handoff.py tests/test_handoff_server.py tests/test_handoff_engine.py tests/test_session_transport.py
node --test tests/*.test.cjs
# live, real container (a Python WebSocket client plays the user in the viewer; fixtures are served inside the container
# at https://accounts.google.com/fx/... and https://example.com/fx/..., nothing real is contacted):
BELLJAR_TEST_ONLINE=1 BELLJAR_TEST_DOCKER=1 uv run pytest -q tests/test_session_e2e_handoff.py tests/test_session_handoff_live.py
```
