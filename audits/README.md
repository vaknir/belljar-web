# Audits and evidence

What is in this directory, and what is deliberately not.

## Dependency audit outputs (regenerated, machine-made)

Re-run with `uv run python scripts/audit.py` (needs the internet). A finding or an incomplete audit makes the command fail.

- `fastmcp-advisories.json`: the installed FastMCP version compared with the published upstream advisories (package and
  version-range comparison for `fastmcp` and `fastmcp-slim`). The committed copy was checked on 2026-12-22 (FastMCP 4.2.11,
  54 advisories, zero affected matches at that time); advisories published later are not in it. CI is configured to re-check
  on every push and weekly.
- `python.json`: `pip-audit` report for the pinned Python dependencies.
- `node.json`: `npm audit` report.
- `requirements.txt`: the pinned dependency list that `pip-audit` reads; `uv.lock` is the authoritative lock, including
  artifact hashes.

These files are dated evidence, not a perpetual guarantee. They cover Python/npm package advisories. They do **not** audit
the Python/Node interpreters, the Chromium binaries, container OS packages or the Docker daemon, and a passive page finding is
not an antivirus verdict or proof of OWASP Top 10 compliance. CI is also configured to scan the built images (Trivy) and the
Dockerfiles.

## Narrative evaluation reports

Written by the maintainers after live runs against public sites. They are samples of what worked on the day, not a
compatibility promise: sites change. All of them date from before WebSockets, service workers and other browser features
were switched off, and have not been repeated since.

- `online-evaluation.md` (+ `online-evaluation.json`, `online-first-evaluation.json`): the first isolated-browser evaluation,
  including the Booking.com outcome and its limits.
- `booking-retest.md`, `google-flights-working-evaluation.md`: sample hotel and flight lookups through `fetch`.
  Cities, routes, dates, parties and prices are redacted as "sample".
- `session-etihad-evaluation.md`: the live evaluation of session mode on an airline search, with the measured budget use.
  Route, dates, party size and prices are redacted as "sample".

## Manual verification owed by the owner

- `session-handoff-manual.md`: the checklist (M1-M4) for the human handoff and Google sign-in: a real Google sign-in,
  real CAPTCHA providers, the viewer in real clients, and a second local user. **Results are not filled in; none of it has been run.**

## What was removed, and why

The raw recordings of the live scripts (`scripts/evaluate-booking.py`, `evaluate-google-flights.py`,
`evaluate-session-etihad.py`) were removed before publication. They held the exact searches that were run (routes, dates,
party sizes), the prices and page text of third-party sites, and local paths. The scripts regenerate them on demand; the output
paths are in `.gitignore` so a local run cannot be committed by accident:

- `audits/session-etihad-evaluation.json`, `audits/session-google-flights-smoke.json`, `audits/etihad-evaluation.json`
- `audits/booking-*.json`, `audits/google-flights-*.json` and `.log`

Early development smoke records from before the current tool names (`live-smoke.json`, `http-retry-smoke.json`,
`restored-search-smoke.json`, `yahoo-compatibility-smoke.json`) were removed as stale.

The scripts that regenerate evidence contact real sites. Run them yourself, on your own machine, and never with real
credentials or payment details.
