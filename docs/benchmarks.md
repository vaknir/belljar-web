# Browser benchmarks

## Correction: the other browsers ran headless

Our comparisons ran Vercel agent-browser and Playwright MCP without a browser window. Belljar always runs Chromium with a window, on a virtual display inside its container. Some sites refuse headless browsers, so those comparisons made Belljar look better at opening them than it is.

On 1 January 2027 we loaded three of those pages again on one Mac, with agent-browser 0.45.1 and Playwright MCP 0.0.87. We counted page loads that showed the answer. No AI model was involved.

| Site | Tool | Headless | Visible window |
|---|---|---:|---:|
| Yad2 | agent-browser | 0 of 2 | 2 of 2 |
| Yad2 | Playwright MCP | 0 of 4 | 4 of 4 |
| Booking.com | agent-browser | 0 of 2 | 2 of 2 |
| Booking.com | Playwright MCP | 0 of 4 | 4 of 4 |
| Google Flights | agent-browser | 0 of 2 | 2 of 2 |
| Google Flights | Playwright MCP | 0 of 2 | 2 of 2 |

Read the completion gaps on those pages in the 1.4 and 1.5 studies as a result of our setup. Suite 2 below also ran Playwright MCP headless, and it did read a Google Flights results list. We have not repeated the full agent studies with visible windows.

The [1.4 preview and 1.5.0 studies](https://belljar.dev/benchmarks/) had two more problems:

- **Most tools were switched off.** Agents could use 5 of Playwright MCP's 25 tools, 13 of agent-browser's 36 and 4 of Belljar's 9. `browser_find` and `browser_evaluate`, the Playwright MCP tools that return part of a page, were off. In 22 of 80 Claude Code runs with the other tools, at least one reply was so long that Claude Code saved it to a file the agent could not open, and we counted it in full. So their reply tokens can be higher than what the agent read. All three tools finished the same task in 35 cases. Belljar sent the shortest replies in 31 of them and used the fewest total tokens in 19.
- **A missing date went unnoticed.** Belljar's replies never showed the day the first crew reached the space station, because it cut long paragraphs at 300 characters without saying so. This is fixed in the version after 1.6.2. The scoring accepted month and year.

## Total tokens, with every Playwright MCP tool on

Short replies do not always mean fewer tokens overall. The agent reads the whole conversation again at each step, so the tool list and every extra step count too. On 1 January 2027, Claude Sonnet 5.6 (low effort) answered questions on 16 public pages on one Mac. Each run was a fresh Claude Code session. Belljar and Playwright MCP 0.0.87 answered the same question at the same moment, with all their tools on. Playwright MCP ran headless.

| Belljar version | Runs per page | Belljar tokens | Playwright MCP tokens | Difference |
|---|---:|---:|---:|---:|
| 1.6.2 with the first-run fixes | 3 to 5 | 3.02M | 2.31M | +30% |
| Whole paragraphs and shorter replies, first build | 3 to 5 | 2.04M | 2.31M | -12% |
| The same, after a first round of fixes | 3 | 2.23M | 2.33M | **-4%** |

The first two rows come from the same rounds. Each total is the sum of every page's median and includes what the client reads again from its cache. More fixes, to dialogs, tables and searches, came after the last row. We checked most of them with one more round of Belljar alone: 2.22M tokens, and every answer was right.

With the later build the two are close. In those rounds:

- Belljar needed 68 steps and Playwright MCP 73. The cost was about the same, at $0.98 and $0.96.
- **Playwright MCP was faster**, at 179s against 222s.
- Each had one run that ended before the agent wrote its answer. All other answers were right.
- Belljar used fewer tokens on 12 pages, mostly documents and plain lists.
- Playwright MCP used fewer on the four that need clicks, a search or several pages: a book catalogue (Belljar +88%), a table with a search box (+64%), a searchable results table (+35%) and a film list that opens on a click (+23%).

The gap between the last two rows is probably mostly chance. On the searchable results table, for example, the agent can read the address directly or open the browser, and the browser costs twice as much. This is one model on one Mac, and we chose the pages. Ten of them were also used while we made the changes. The other six were new.

In two extra rounds without Playwright MCP, Wikipedia refused four runs with "too many requests". Those rounds are not in the table.

## Agent-selected tools in the 1.3 preview

In a fresh four-site run on 16 December 2026, agents answered 36/36 questions with Belljar and 31/36 with Vercel agent-browser 0.45.1. All five misses were on DataTables. Haiku could not verify the row three times. Sonnet hit its ten-turn limit twice, once with the relevant evidence already in a reply. One Gemini answer used saved browser output from Vercel. Excluding it gives 36/36 and 30/36.

For the 31 pairs with two correct answers, Belljar returned fewer reply tokens in 22. Totals were 55,610 versus 131,352 (57.7% fewer), with 81 versus 142 browser calls. Median elapsed time was **longer** with Belljar at 14.99s versus 13.47s. Without DataTables the token reduction was 48.0%. On PostgreSQL Belljar returned 7,177 versus 7,129 tokens, down from 10,484 versus 7,113 in the earlier study. Runs vary and this comparison does not isolate the effect of any one change.

Each browser had three concurrent workers on one laptop. Vercel ran first with about eleven seconds of overlap at the transition. Claude Code used low effort, ten turns and a 145-second limit. Antigravity CLI had 158 seconds and could read its assigned tool schemas. We allowed reading, navigation and waiting through a restricted set of browser tools. [Methods and all attempts](https://belljar.dev/benchmarks/) · [Latest trial records](https://belljar.dev/agent-trials-review.csv).

### Earlier four-site run

On 16 December 2026, Claude Haiku 5.5, Claude Sonnet 5.5 and Gemini 4 Neon Low each tried four questions three times per browser. Both tools produced correct, sourced answers for all 27 PostgreSQL, Django and hockey attempts. On DataTables the agents answered 9/9 with Belljar and 5/9 with Vercel agent-browser 0.45.1. Three Gemini runs with Vercel read saved browser output. Counting those answers gives 36/36 versus 32/36. Under the earlier rule excluding extra file reads the result is 36/36 versus 29/36.

Across the 32 pairs with two correct responses, Belljar returned 67,875 browser reply tokens and Vercel returned 140,238, a 51.6% reduction. Paired median times were 13.35 and 13.50 seconds. Vercel was faster with Sonnet across all attempts. The batches ran separately on one laptop. Inference, network timing, task choice and concurrency affect the results. Counts use o200k_base on MCP reply text only.

See [all four studies](https://belljar.dev/benchmarks/) and the [72 trial records](https://belljar.dev/agent-trials-tables.csv). The scripted comparison below measures a different workload.

## Six matched tasks across five browser configurations

On 15 December 2026, all five configurations completed six tasks with page JavaScript enabled. Belljar
returned 85% fewer tokens than Playwright MCP across those tasks. These figures use the original comparison
run, before the follow-up changes to loading checks and JavaScript-disabled fallback text.

| Browser tool | Returned tokens | Calls | Tool time |
|---|---:|---:|---:|
| Belljar compact | 14,050 | 12 | 30.51 s |
| agent-browser | 68,351 | 24 | 13.69 s |
| agent-browser observe | 72,860 | 19 | 16.60 s |
| Chrome DevTools MCP | 65,412 | 24 | 13.89 s |
| Playwright MCP | 94,756 | 24 | 27.08 s |

We checked ten GitHub issue titles across two pages, the item and subtotal in a React cart, five Tokyo
records after sorting and paging through DataTables, the first 20 link labels on both Books to Scrape and
the Python tutorial, and one link on Example.org. Belljar returned the fewest tokens on five tasks.
On Example.org, Belljar returned 429 tokens and agent-browser returned 277.

We excluded Google Flights for every tool. The DevTools run showed Nonstop selected but returned an error
instead of fares. Later Belljar trials on both builds encountered the same problem.

Belljar used targeted reads and deltas. Other drivers returned more context. The two agent-browser entries
compare snapshot and observe modes. We counted each response text once with `o200k_base`, excluding
prompts, definitions, inputs, startup and cleanup. Each configuration ran once per task. Tool time excludes
pauses between calls and some trials ran concurrently, so these figures cannot establish a speed ranking.

With JavaScript disabled, every configuration read Books to Scrape and the Python tutorial. Only Belljar
and Playwright MCP reached GitHub page two. The cart and table controls required scripts, and no tool
completed the Flights filter. The Belljar test used a separate image. A subsequent fix made the cart’s
JavaScript requirement visible in the snapshot.

## Earlier Belljar and Playwright MCP comparisons

Measurements of what each server sends an agent for the same task on the same live pages: Belljar's session tools (`browse_*`:
folded lists, deltas after actions, refs in every result) against the Playwright MCP (`browser_*`: a full accessibility snapshot in
YAML). Run them yourself with [`scripts/compare-mcp-tokens.py`](../scripts/compare-mcp-tokens.py).

## Compact GitHub rerun

On 2026-12-15 the Docker Playwright MCP returned links to snapshot files. The driver counted the follow-up
`browser_snapshot` calls and used the advertised `target` parameter for clicks. The gateway refused the issue
detail snapshot at step 4. The driver counted the refusal, continued to the independent PR list and marked
the comparison incomplete. Belljar completed all five steps in five calls and returned 12,205 tokens.

The four steps with matching answers were the overview, five closed issues with counts, five titles on page two
and three open PRs. Both sides exclude the whole of step 4 here.

| Shared steps 1, 2, 3 and 5 | Belljar compact | Playwright MCP |
|---|---:|---:|
| Browser calls | 4 | 8 |
| Returned characters | 13,092 | 243,269 |
| Returned tokens | 3,552 | 59,094 |
| Sum of tool times | 15.91 s | 8.65 s |

This single trial compared targeted Belljar reads against whole-page Playwright MCP snapshots. The difference
depends on the read strategy. Direct Playwright code and scoped snapshots can return less text. Belljar spent
10.8 seconds on the first open alone. Timing varied with network conditions and concurrent tests.
Counts use `o200k_base` on each result's text once, excluding setup and cleanup. Billing and input costs were
not measured. The benchmark enables sessions, v3, site tools and same-site navigation in its own subprocess.
Enable compact queries explicitly when running the script from the shell. It does not read desktop MCP settings.

```sh
BELLJAR_COMPACT=1 BELLJAR_ADAPTIVE_READY=1 BELLJAR_TEXT_ONLY=1 \
  uv run --with tiktoken python scripts/compare-mcp-tokens.py --suite github --encoding o200k_base \
  --playwright-command "docker mcp gateway run --servers=playwright" --out benchmark-results/compact
```

## Historical measurements from 2026-12-13

These runs used a previous Playwright MCP that returned snapshots inline. The driver has since changed.

**How to read the numbers.** Character counts are exact: every tool result as the MCP client received it, saved and measured.
Token counts are estimates at 3.6 characters per token, the same ratio for both servers. This preserves character ratios.
Actual token ratios can differ with the encoding, language and output format. *Cumulative input tokens* is `sum((N - i + 1) * tokens_i)`: in a
multi-turn session every result is read again on every later turn.

Measured on 2026-12-13, one run per server and suite. Belljar ran with `BELLJAR_SESSIONS=1`, `BELLJAR_SNAPSHOT_V3=1`,
`BELLJAR_SITE_TOOLS=1` and `BELLJAR_SITE_NAVIGATE=1`; its figures are the full MCP JSON payload, escaped quotes included, which
slightly overstates it. The Playwright MCP ran through the Docker MCP gateway (`docker mcp gateway run`).

## Suite 1: GitHub (`fastapi/fastapi`, 5 deterministic steps)

Anonymous and read-only: (1) the repository overview; (2) closed issues sorted by most comments, titles and comment counts;
(3) **Next** to page 2, its top 5 titles; (4) the first issue of page 2, its problem and its resolution; (5) the open pull requests,
top 3. Both servers produced the same answers at every step.

| Step | Belljar | Playwright MCP | Playwright ÷ Belljar |
|---|---|---|---|
| 1. Repository overview | `browse_open`: 26,301 chars (≈7.3k tokens), 4.3 s | `browser_navigate`: 80,904 (≈22.5k), 2.6 s | **3.1×** |
| 2. Closed issues by comments | `navigate` 9,467 + `page.read_results` 11,407 = 20,874 (≈5.8k), 3.2 s | `browser_navigate`: 50,819 (≈14.1k), 2.0 s | **2.4×** |
| 3. Next (page 2) | `click`, a delta: 6,332 (≈1.8k), 1.9 s | `browser_click`: 35,312 (≈9.8k), 2.7 s | **5.6×** |
| 4. First issue of page 2 | `click`: 26,598 (≈7.4k), 2.8 s | `browser_click`: 99,280 (≈27.6k), 1.3 s | **3.7×** |
| 5. Pull requests | `navigate`: 7,778 (≈2.2k), 2.7 s | `browser_navigate`: 46,072 (≈12.8k), 1.2 s | **5.9×** |

| Totals | Belljar | Playwright MCP | Ratio |
|---|---|---|---|
| Tool calls | 6 | 5 | |
| Returned characters (≈ tokens) | 87,883 (≈24.4k) | 312,387 (≈86.8k) | **≈3.6× fewer with Belljar** |
| Cumulative input tokens | ≈91.9k | ≈266.2k | **≈2.9× fewer with Belljar** |
| Wall-clock | 15.1 s | 9.9 s | Playwright ≈1.5× faster |

What made the difference:

- **Deltas.** GitHub pages to page 2 in place (`history.pushState`); Belljar returned only the 25 new rows (5.6× smaller). Every
  Playwright result is the whole page again, also after a click.
- **Folded lists.** Belljar shows the first 10 rows of a long list and `page.read_results` returns all of them on request (one
  extra call in step 2; that step is still 2.4× smaller). No snapshot on either side was truncated.
- **Latency.** Playwright answers each call faster (1.2–2.7 s against 1.9–4.3 s). Belljar's time goes to its sandbox relay and to
  waiting for the page to settle before it answers.
- **Ref lookups.** None were needed on either side in this suite: each Playwright result already carried its page's refs, at the
  size above.

**Docker gateway note.** On its first clean attempt the Docker MCP gateway's own secret scanner refused to return the step 4 issue
page ("a secret is being returned by the browser_click tool"): the thread holds text that looks like a credential. The measured
Playwright run started the gateway with `--block-secrets=false` for that one process; the gateway's settings were not changed.
Belljar returned the same page unchanged.

## Suite 2: Google Flights and a hotel booking engine (dynamic pages and bot walls)

### Google Flights: round-trip search to the booking offers

| Page the agent reads | Belljar | Playwright MCP | Playwright ÷ Belljar |
|---|---|---|---|
| Full results list | 12,765 chars (≈3.5k tokens) | 38,092 (≈10.6k) | **≈3.0×** |
| Outbound flight details | 4,757 (≈1.3k) | 5,000 (≈1.4k) | ≈1.1× |
| Return list after choosing the outbound | 10,342 (≈2.9k) | 13,614 (≈3.8k) click result + 25,608 (≈7.1k) `browser_snapshot` to find the next ref | **≈3.8×** |
| Booking page with offers | 7,149 (≈2.0k) | not reached | |

- **Belljar end to end:** 7 calls, 57,735 chars (≈16.0k tokens), 57.7 s, through two recoveries from Google's transient error
  page, to the booking page. Both "Continue to book" offers on it were marked `payment_control`; nothing was clicked or submitted.
- **Playwright to the return-flight details:** ≈37.6k tokens, its extra waits and snapshots while results loaded included. Belljar
  at the same point: ≈14.1k with its two error-page reloads, ≈8.8k without them (≈2.7× and ≈4.3×).
- **Ref lookups.** Playwright needed a separate full `browser_snapshot` (≈7–10k tokens) to find the next ref more than once;
  Belljar's action results carried usable refs.

Belljar refuses a recognised purchase control before anything is sent: in a separate live check the same day, a click on
"Continue to book with … for … US dollars" returned `needs_user_decision` (`payment`) with the click skipped.

### Hotel booking engine (a hotel chain, a room search with dates and guests set)

- **Belljar:** 3 calls, 27,646 chars (≈7.7k tokens), 23 s, from the saved search to the exact price breakdown of the
  cheapest rate. Every "Reserve" button on the way was marked `payment_control`; none was clicked.
- **Playwright MCP:** `Access Denied` at once, served by Akamai (`errors.edgesuite.net`), on every attempt. Nothing to compare. We did not retry
  this site with a visible window.

## Methodology and caveats

- **One run per server and suite**, on one day. Pages change: GitHub's repository page measured between 79k and 99k characters
  across Playwright attempts within minutes.
- **Google rate limiting was active** throughout Suite 2. Both flows met Google's transient "Oops, something went wrong" page;
  later the same day, cumulative traffic from the test address brought a reCAPTCHA wall for the Playwright browser. Whether a site
  lets a browser in depends on its defences, the address's reputation and pacing; the hotel result is one site on one day.
- **Earlier Playwright attempts** that stopped on bugs in the test script (since fixed) are not counted; the figures are from the
  furthest valid run.
- **Token estimates** use one ratio for both servers. Exact counts need a tokenizer for the model in use.
- **Flows were scripted**, not driven by a model: the same choice at every step, so the numbers compare the servers, not two
  agents' judgement.

## Reading a subset of results

On the local Chromium flight-list fixture, the MCP client received 4,983 tokens for all 38 rows and 940 tokens for
rows 11–15 using `{"offset":10,"limit":5}`. That saves 81% on this one read when only the next five rows are needed.
Both counts use `o200k_base` on the entire returned text including metadata. They exclude the initial snapshot, tool
definitions and input arguments. Session IDs and cursors vary slightly between runs. This is a local measurement,
separate from the live comparisons above. See [result paging](site-tools.md#reading-fewer-rows).

## Local session measurements

On the 38-flight Chromium fixture, one open followed by three five-row reads at offsets 10, 15 and 20 produced
the following totals. Each compact call acknowledged the preceding catalog version. This was measured before replies after the
first one became shorter.

| View | Open | Three reads | Total returned tokens |
|---|---:|---:|---:|
| Default | 1,657 | 2,823 | 4,480 |
| Compact metadata, same rows | 1,542 | 2,547 | 4,089 |
| Compact with only two buttons requested on open | 419 | 2,547 | 2,966 |

Counts use `o200k_base` on the full MCP text in one run. The last row intentionally requests less information.
The compact option adds tool schema and argument tokens that are outside these returned-text counts.

In three paired Docker trials of [the polling fixture](../tests/test_adaptive_ready.py), the page replaced a disabled
control after 850 ms and issued a background request every 180 ms. Each trial opened the page and followed the
resulting link. All six runs reached the expected second-page control with no retries or stale refs.

| Time to returned snapshot | Default median | Adaptive median | Default p95 | Adaptive p95 |
|---|---:|---:|---:|---:|
| Open including browser startup | 10.00 s | 3.41 s | 10.14 s | 3.50 s |
| Link navigation | 8.19 s | 0.76 s | 8.19 s | 0.78 s |

The nearest-rank p95 is just the slowest of three observations. This fixture exercises the network-idle timeout.
Quiet pages may see little benefit. See [session settings](session-mode.md#adaptive-browser-readiness).

## Reproducing

To count text with a named tokenizer, use the optional dependency for this invocation.

```sh
uv run --with tiktoken python scripts/compare-mcp-tokens.py --suite github --encoding o200k_base
```

The alternative encoding is `cl100k_base`. Without `--encoding` the script uses the historical estimate.
The summary records the method. Cumulative input models a full replay of earlier results on each turn. It excludes
prompt caching, tool definitions and other conversation text.

Use `--repeat 3` for three trials with separate `run-01`, `run-02` and `run-03` folders. The script writes
`comparison.json` with per-run completion, agreement and the overall success rate. A missing answer or a disagreement
produces a nonzero exit code. Retries count explicit reloads and retry waits. Ref lookups also count as tool calls.

For GitHub the script compares the repository description, titles and comment counts for up to five closed issues,
the first five page-two titles, explicit resolution evidence for the selected first issue, and three PR titles.
A closed badge alone cannot supply a resolution. Flights compare provider and price pairs, and hotels compare displayed
euro totals. A single-server run checks completeness only. These are conservative text checks. Page layout changes,
differing wording or missing evidence can fail a run. Agreement alone cannot establish that both drivers read the
right thing. Review saved evidence before publishing a comparison.

The original commands use the character estimate.

```sh
uv run python scripts/compare-mcp-tokens.py --suite github
uv run python scripts/compare-mcp-tokens.py --suite flights --pause 150 \
  --flights-url 'https://www.google.com/travel/flights/search?tfs=...'
uv run python scripts/compare-mcp-tokens.py --suite hotel --hotel-url '<a booking-engine results address>' \
  --hotel-room '<the room name on that page>'
```

The flights and hotel suites take the search address you pass (copy it from the browser after searching), because it encodes your
own route, dates and party. Every result is saved under `benchmark-results/<suite>/`, with a `summary-<server>.json` per server.
The Playwright MCP is launched with `docker mcp gateway run` unless `--playwright-command` says otherwise.
