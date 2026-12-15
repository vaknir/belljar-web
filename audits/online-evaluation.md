# Initial online browser evaluation — 2026-11-18

This historical report covers the first configuration. Google Flights was subsequently
verified with the windowed browser and corrected relay; see `google-flights-working-evaluation.md`.

The MCP now defaults to an isolated online Patchright browser. The real stdio client
confirmed `fetch.render` defaults to `true`.

## Verified behavior

- All 88 tests passed with `PHYLAX_TEST_ONLINE=1 PHYLAX_TEST_DOCKER=1`; no skipped tests.
- Ruff checks passed.
- A real page at `https://quotes.toscrape.com/scroll` loaded visible quotes from one
  successful XHR/fetch response. The stdio result contained 2,772 Markdown characters.
- A controlled document in the real browser loaded a public GET JSON response and
  POST JSON response through the production guarded TLS relay. It displayed the actual
  backend values. The fixture used JSONPlaceholder and HTTPBingo's echo endpoint;
  it did not submit a booking or account action.
- The same browser fixture confirmed private-network access and DELETE requests were
  blocked. CSS-hidden content did not appear in extracted Markdown.
- A direct TCP attempt inside the networkless image returned `ENETUNREACH`.
- Unit checks cover private/reserved destinations, mixed DNS answers, DNS changes,
  validated-IP pinning, actual transport byte relay/cleanup, MCP defaults, explicit
  static fetching, and challenge/empty/title-only page classification.
- Python/npm dependency audits found no known vulnerabilities in their checked scope;
  FastMCP 4.2.0 had no affected ranges among 24 reviewed published advisories.

## Booking.com outcome

The final real stdio MCP visit to `https://www.booking.com/` returned **unavailable**:
`No readable page content after bounded wait`. It made 44 routed requests, received
four successful XHR/fetch responses, and hit both the network-idle and readable-body
wait limits. No routed request or method was blocked in that sample. Elapsed time was
18.81 seconds. The final URL contained a `chal_t` challenge parameter.

This is not evidence that prices are absent, or that Patchright always fails on Booking.
It establishes that this fresh, isolated, headless session did not yield usable Booking
content. Four successful API responses do not prove hotel data loaded: they may include
verification/telemetry. No hotel, dates, guest count or price extraction was tested.

The initial GET-only version blocked verification POSTs. Those were allowed as normal
anonymous page traffic before the final evaluation. A title-only intermediate response
also exposed an extraction/classification bug; regression tests now ensure challenges,
empty documents and title-only documents cannot be reported as usable content.

## Decision and limits

Use online browsing as the default for dynamic public pages. Keep explicit static
fetching available with `render=false`. Do not advertise reliable Booking price lookup
on the basis of these results. Booking would need further work on browser/session
compatibility and verification handling before that use case can be considered supported.

The online path executes untrusted JavaScript inside isolation rather than relying on
pre-execution malware screening. It uses a fresh profile per call and normal certificate
verification, with no personal credentials/profile or host-browser fallback. Page scripts
can make POST requests, so the MCP does not claim a read-only guarantee. Agent-controlled
form filling, logins and booking actions are not exposed.

These are limited functional and boundary checks, not a bot-detection benchmark or a
browser/container security certification. Known-dependency audits exclude unknown flaws
and all-container/browser-binary vulnerability coverage.

Raw final evidence: `online-evaluation.json`. Initial limited-policy evidence is retained
as `online-first-evaluation.json`.
