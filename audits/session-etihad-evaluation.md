# Session mode live evaluation (phase 6, spec criterion 36)

> **Setting names have changed.** This is a historical record and keeps the names of its time. Several were later
> renamed or removed: see [the migration table](../CHANGELOG.md#migrating-environment-settings) and the current
> [environment variables](../README.md#environment-variables).

Checked 2026-11-20 through the real stdio MCP (`phylax-web-mcp`, `PHYLAX_WEB_SESSIONS=1` set only in that subprocess's
environment), on an image rebuilt after the one code fix below. Driver: `scripts/evaluate-session-etihad.py`.

**Redacted for publication.** The route, dates, party size and prices of the original run were personal search data, so
they are shown here as "sample". The budget numbers below were measured on that sample search and are unaffected. The raw per-call logs are not kept in the repository: the script writes them to
`audits/session-etihad-evaluation.json` (git-ignored) when you run it, and now takes the route, dates and party as
command-line options (defaults: a one-adult sample route). Treat the results as a sample, not a compatibility promise.

## Result: fare list read, nothing personal entered, nothing payment-related clicked

Scenario: etihad.com/en, reject cookies, a sample round trip (sample route, sample dates, sample party and cabin),
Search, read the outbound list and the fare families of the first flight. Stop reason `fare_list_read`; no
`needs_user_decision`, no `blocked`, no guard event. The agent opened a fare panel ("View") and never selected a fare.

| step | what the agent did | calls |
|---|---|---|
| open, cookies | `browse_open`, click "Reject All" | 2 |
| route | origin already set; click + type the destination name in "Flying to", click the option with its airport code | 2 |
| guests | open panel, set the sample party and cabin, Continue (both confirmed in the control name) | 3 |
| dates | page the calendar to the sample month, click two days (the tab read `<day> <month> <yy> - <day> <month> <yy>`) | 2 |
| search | Search opens a stopover upsell modal rendered at the END of the document; click "Skip"; lands on `digital.etihad.com/book/cart-new/upsell/0/upsell` | 2 |
| results | wait for the list, click the first Economy "From <price> View" (an expander) | 2 |

Fare families of the first outbound flight, as read:

| family | price as shown | rows with `{icon: red-cross} {state: unavailable}` | rows with `{icon: green-tick}` |
|---|---|---|---|
| Basic | sample price | 7 (change, checked bag, upgrade, free seat selection, refund, priority access, Wi-Fi) | 1 (miles) |
| Value | + increment | 4 (free seat selection, refund, priority access, Wi-Fi) | 4 |
| Comfort | + increment | 2 (priority access, Wi-Fi) | 6 |
| Deluxe | + increment | 0 | 8 |

"+ increment" is the amount shown over Basic ("For all guests"). The snapshot does not say whether the Basic price
is per guest or for all guests, so the agent cannot state it. The list showed 7 outbound flights after the panel opened; the
list was still painting when `wait_for_text "Outbound flight"` returned (3 cards at that moment), so an agent must
re-read before it counts flights.

### Icon semantics (the point of criterion 14)
Live, `{icon: red-cross}` and `{icon: green-tick}` were read correctly from the first run. `{state: unavailable}` was
NOT: on the real DOM `unavailable-characteristic` is on the `<li>` while the text owner is a `<div>` two levels
down (the fixture of criterion 14 had the class on the text owner). Fixed (see "Changes"). After the fix every red
cross row reads `{icon: red-cross} {state: unavailable}` (13 of 13) and green ticks carry no state (19 of 19).

## Budget use (three complete Etihad runs, consistent)

| measure | run 1 | run 2 | run 3 (JSON) | default | use of default |
|---|---|---|---|---|---|
| routed requests | 1,125 | 1,132 | 1,130 | 2,000 | 56 % |
| wire bytes | 33.7 MB | 34.3 MB | 34.0 MB | 120 MB | 28 % |
| actions executed | 20 | 20 | 20 | 120 | 17 % |
| `browse_act` calls | 12 | 12 | 12 | n/a | |
| wall (tool time, no model latency) | 118.5 s | 121.5 s | 118.3 s | 600 s | 20 % |
| container memory, cgroup peak | 1,292 MB | 1,322 MB | 1,270 MB | 2,048 MB | 65 % |
| container memory, anonymous max | 1,076 MB | 1,134 MB | 1,104 MB | 2,048 MB | 55 % |
| tunnel connections total / peak concurrent | 78 / 69 (in-process measurement, one run) | | | 400 / 96 | 20 % / 72 % |

Snapshot text sent to the model over the 13 calls: 68,323 characters (about 17,000 tokens), 7 full (58,229) and
6 delta (10,094). The 7 full ones are the open, 4 the agent asked for, and 2 `large_change` fallbacks (SPA re-render). Google Flights smoke (read-only
search URL, wait, one scroll): 10 s, 68 requests, 1.6 MB, 589 MB peak, results verified (title, prices,
party size, round trip). Google returned its own "Oops, something went wrong" page on 2 of 7 opens during
the session; Etihad returned its `book/error` "No flights available" page on 1 of 8 searches (a development run,
the 4th search in 8 minutes from this IP). Both are recorded as obstacles by the script, with no retry logic or bypass.

Defaults in `src/phylax_web/session_limits.py` are unchanged: nothing measured was too low or too high. Tightest
margins: requests (one re-search would add about 600 and still fit) and concurrent tunnels (69 of 96, a refusal
there is not fatal). Not measured: model think time. The script's calls are back to back; 13 calls at 15-30 s of
model latency add 3-6 minutes to the 120 s of tool time, so 600 s wall has less margin for a real agent than the
20 % above suggests. The 120 s idle limit was never close.

## Guards on the live flow
- `payment_control` annotated the footer newsletter link `Subscribe` on every home-page snapshot (label rule;
  that link has no href). It was never needed.
- On the results page (`/book/cart-new/...` matches the funnel path rule) 5 controls read `unverified_control`:
  unnamed clickables and the date-strip arrows (`{icon: left-arrow}`). The agent did not need them.
- Over-blocking check (autocomplete name/email/tel elsewhere on the page making Search `unverified_control`): NOT
  triggered on etihad.com. Search there is a formless button, and the newsletter is a link with no field. The
  classifier does still return `unverified_control` for a Search that is a form submit on a page holding a
  personal-data field in another form (`test_guards.py` pins it as spec 5.3 rule 3). No change made; a regression pin
  for the live shape was added.

## Changes made during phase 6
1. `sandbox/snapshot_v2.cjs`: `classStateOrRow` for text and icon-only nodes (the fix above), with
   `tests/fixtures/session/etihad-icons-nested.html`, scenario `icons_nested` and
   `test_live_etihad_dom_state_class_on_the_row_reaches_the_feature_text` (fails without the change).
2. `tests/test_guards.py`: one table row pinning the live Search shape as `safe`.
3. New: `scripts/evaluate-session-etihad.py`. The online image was rebuilt (`scripts/setup-online.sh`).

## Open issues
- `obscured` names nothing. Here the cover was a modal appended after the footer; each failed attempt cost 8 s and
  the agent had to find the modal at the end of a 10 KB snapshot.
- Calendar day cells carry no month in their names, and their prices vanish after the first date is picked. The agent
  must infer the month from the header buttons and the grid order.
- Full snapshots are 58 of the 68 k characters (the home page was dumped in full four times); only 2 were unrequested `large_change` fallbacks, so this is mostly how the agent asked.
- Connections used and peak concurrency are not visible to the agent or in any result.
- Page-level funnel rule (above) can over-block a form-submit Search; needs an owner decision.
