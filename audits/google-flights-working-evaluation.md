# Google Flights working evaluation — 2026-11-18

Google Flights returned real dated flight results through the normal stdio MCP in two
independently started browser sessions. Both calls used the default `fetch(url)` path.
The test search was a sample round trip (sample route, sample dates, sample party and cabin).
This was a sample validation query, not a user booking or travel recommendation.

**Redacted for publication.** The route, dates, party and prices of the original run are shown here as "sample" or left
out. The reproduction script now builds its own generic search from today's date; it has not been run against the live
site since that change.

The extracted document contained the matching route title, the exact departure/return dates,
10 flight results, airline names, departure/arrival times, durations, stops and round-trip
prices. Prices are snapshots, not held fares. No booking, login, price alert or account action was performed.

Both final sessions completed navigation on their first attempt and reported no failed
requests, failed API responses or blocked connections. The raw records (timestamps, image identity, diagnostics and the extracted text) are not
kept in the public repository.

## Changes that made the workflow usable

- Full windowed Chromium runs on a private virtual display inside the existing Docker
  sandbox, with its native User-Agent and normal page resources enabled. There is no personal
  profile, imported cookie store or unsandboxed host-browser fallback.
- Non-visible scripts, inline page state and non-content attributes are removed before
  checking the 1.5 MB output limit. Google's large inline data previously caused an internal
  output-limit error even when real content had loaded. The aggregate network budget stays 24 MB.
- The TCP relay no longer pauses the shared input channel when one browser socket applies
  backpressure. A deterministic regression test reproduced how that stalled unrelated tunnels;
  the fix preserves progress for independent connections while keeping the aggregate byte cap.
- The virtual display starts directly, with socket-readiness checking. This avoids the
  container-PID-1 signal wait that caused the initial xvfb-run integration to stall.
- Initial navigation gets at most one retry for recognized transient connection failures or
  a navigation timeout, within the existing overall time budget. HTTP refusals and verification
  challenges are not retried. Failure results expose a fixed phase/error category, not raw
  exception messages or a misleading successful page read.

## Verification and limits

All 93 checks passed with both live browser and Docker tests enabled; Ruff also passed.

Browser checks cover public GET/POST data, private-network blocking, disallowed DELETE,
hidden-content removal, oversized inline data, transient navigation recovery and sanitized
failure details. A separate relay test exercises interleaved connections under backpressure.

Public-address validation, DNS pinning, networkless container isolation, Chromium's sandbox,
fresh sessions, no credentials/host mounts and the existing resource limits remain in effect.
No CAPTCHA solver, proxy rotation, external scraping service or personal-browser attachment
was introduced.

Two successes on one route/date pair establish this workflow, not guaranteed access to every
Google Flights query in future. Site changes or future challenges can still return explicit
failures. The earlier Google/Booking reports describe the previous configuration; Booking
has not been revalidated after these browser/relay fixes.

Reproduce with (it contacts the real site and writes `audits/google-flights-working-evaluation.json`, which is
git-ignored):

```sh
uv run python scripts/evaluate-google-flights.py
```
