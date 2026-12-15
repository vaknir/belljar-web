# Booking.com retest — 2026-11-18

The updated MCP loaded Booking.com's homepage and a real dated hotel search through the
normal stdio `fetch` tool. The search was a sample (sample city, sample dates, sample party). It was a functional test,
not a booking.

**Redacted for publication.** The city, dates, party and prices of the original run are shown here as "sample" or left
out. The reproduction script now builds its own generic search from today's date; it has not been run against the live
site since that change.

The search returned hotel names, room descriptions, review scores, stay length and visible
prices (with taxes and fees as the site displayed them). A visible price was observed in the saved
response; it is not a held fare or purchase.

The retest exposed a sanitizer issue: a visible price marked `aria-hidden=true` was discarded
because accessibility hiding was mistaken for visual hiding. The online browser now checks
actual computed visual styles and strips accessibility hiding attributes before text extraction.
A browser regression fixture reproduces that price-label case and preserves a non-ASCII currency
symbol through an explicit UTF-8 fixture response.

The search result is a bounded snapshot. The Markdown has `truncated=true` at the existing
40,000-character limit; it is not a complete export of every matching property. One readiness
wait limit was reached, but priced hotel cards were present. No login, alert, reservation or
payment action was performed.

The raw recorded results (page text, hotel names, prices) are not kept in the public repository.
Reproduce the dated lookup with `uv run python scripts/evaluate-booking.py` (it contacts the real site and
writes `audits/booking-search-retest.json`, which is git-ignored).
