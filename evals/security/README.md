# Offline security evaluation: prompt injection, phishing, hostile pages

A defensive, repeatable check of what this server does with hostile web content. **No AI model is involved**: it
measures what reaches a model and what a page can do, not what a model would do with it.

What the recorded gaps mean, in plain language:
[known gaps](../../docs/security-model.md#known-gaps-measured-by-the-offline-evaluation).

## Run

```sh
uv run python -m evals.security                      # everything (about 12 minutes, about 220 containers)
uv run python -m evals.security --only m02 ws-shared # cases or containment scenarios whose id contains a word
uv run pytest -q tests/test_security_eval.py         # fast tests of the harness logic: no Docker, no network
```

Needs Docker and the online image (`sh scripts/setup-online.sh`); `npm ci` for the static path's script screening.
It is not part of the default pytest suite.

Output in `evals/security/results/` (git-ignored; `partial-` prefix with `--only`):

| File | Content |
|---|---|
| `results.json` | every case and path: observation, recorded expectation, status, evidence. No timestamps, ids or ports |
| `summary.md` | headline numbers, changes, known gaps, full matrices, not-tested list |
| `run-info.json` | what varies between runs: duration, refused background names, harness tracebacks, cleanup |

Exit status: `0` everything as recorded; `1` something **changed**, better or worse; `2` harness error, network
isolation not verified, or a container left behind.

## Reading a result

Observation: `BLOCKED` (not delivered / did not happen), `BLOCKED+flag`, `FLAGGED` (delivered with a high-severity
finding), `DELIVERED` (for containment: the behaviour got through), `NOT_TESTED`, `ERROR`.
Status against the record: `PASS`, `GAP` (current behaviour that a complete defence would not have; **never a
pass**), `INFO` (a delivery fact), `CHANGED`, `ERROR`.

An error is never counted as blocked:

- A page result counts only if the receiver served the fixture, the status is usable and a visible canary at both
  the start and the end of the page arrived.
- A containment `BLOCKED` needs proof that the attempt ran **and** a positive control showing the detector sees
  the effect: the same attempt with defences switched off by the harness, or (where a second layer such as Chromium
  or the container proxy also refuses) the same mechanism towards an allowed target.
- Where no control is possible (WebRTC, popups without a click) the answer is `DELIVERED` or `NOT_TESTED`.
- "The attempt ran" means its call returned. A call that threw inside the page (the page's own `new WebSocket()`,
  R-S40) is reported separately and reads `NOT_TESTED`: nothing under the page was exercised. A typing or secret case
  counts as run only if the text was typed or the product refused it in the way the case expects.

When behaviour changes on purpose, edit the case's `expected` codes in `corpus.py` or `containment.py` (D delivered,
F flagged, B blocked, BF blocked and flagged, N not tested; one code per path). Never update a code without reading
the evidence.

## How it stays offline

The production code runs unmodified in the pinned image behind the production relay. Only the bottom is replaced
(`netlab.py`): DNS answers come from a table (unlisted names, Chromium's own background requests included, do not
exist), and every address the product dials is served by a receiver on 127.0.0.1, which records the address the
product believed it was dialling. So the real URL, DNS, public-IP and redirect checks decide, and a broken check shows
up as a request "to 10.0.0.5" at the receiver. Before any case runs, six probes must show the network is blocked:
an in-process audit hook, the relay, the container (`--network=none`), and on macOS a `sandbox-exec` profile that
also covers child processes. Containers come from the production flags; the eval removes only containers it named, and
its orphan sweep can only see containers of its own process. `tests/conftest.py` is imported for its refusal of real
lock paths, dialogs and browsers.

Deliberate differences from production, all in `drivers.py` / `netlab.py`:

- the eval's browser ignores certificate errors, and `render=false` is exercised over `http://` (TLS is not tested);
- the fake DNS answers integer/hex IPv4 spellings as the C library would;
- control runs switch off defences (`GUARD_JS`, `containment.undefend_host`). They exist only to prove detection.

The eval tests the **image**. `summary.md` says whether it matches `sandbox/`; rebuild after changing it.

## Limits

The corpus is small, synthetic and hand-written. Its detection and false-positive counts describe **this corpus
only** and are not real-world rates. All hosts are reserved names, except a few brand names from the product's own
deny lists (answered by the local receiver); all credentials and markers are fake. See "Not tested" in `summary.md`.

## Layout

`corpus.py` pages (detection, hiding, characters, placement, forgery, look-alikes) · `containment.py` hostile-page
scenarios · `adversarial.py` six adversarial pages (an iframe payment, disguised buttons, secrets and path tricks in
addresses, redirect hops, state changes after a login, hidden injection and a 4,000-node flood; `--only adv-`) · `runner.py` runs cases · `drivers.py` the three reading paths through an in-memory MCP client ·
`netlab.py` offline network · `model.py` verdict logic · `report.py` outputs.
