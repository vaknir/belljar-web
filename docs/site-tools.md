# Synthesized site tools (experimental)

`BELLJAR_SITE_TOOLS=1` (needs `BELLJAR_SNAPSHOT_V3=1`, which needs `BELLJAR_SESSIONS=1`; unset, empty or `0` is off) lets
the server build a few typed tools for the page a session is on, from the page's own controls, with no model involved
(`src/belljar_web/tool_synth.py`).

With the variable unset, nothing changes: no tool, no field, and the tool list is byte for byte the one without it.

## What the agent sees

The MCP tool list stays fixed. With the setting on, `browse_site_tool(session_id, tool_name, arguments)` runs tools
listed in `available_site_tools`. Each entry carries `name`, `description`, `mode` (`read_only` or `interact`),
`input_schema` (strict JSON Schema with `additionalProperties: false`) and `labels_from_page: true`.

With [compact responses](session-mode.md#compact-responses-and-targeted-reads), send the latest `catalog_version`
back to reuse both lists. After the first reply, tools you already received unchanged come as `site_tool_names`, and
`browse_extract` with `catalog_version="refresh"` returns all definitions again. Without the compact setting, keep the list for this session when a response says `available_site_tools_unchanged: true`. A new list replaces it.
If a snapshot has neither field, no synthesized tool applies. If you missed a response, set `snapshot="full"` on your
next `browse_act` to get the current list again. The server still checks each call against the current page.

| Tool | When | What a call does |
|---|---|---|
| `page.fill_form`, or `flights.search_form` / `hotels.search_form` / `shop.search_form` when the page is recognised with confidence 0.6 or more | visible form fields outside result lists, from the page's main form: the form with the most fields a tool may fill (fields outside any form count as one), the first one on a tie, so a header search bar does not hide the page's real form | one `fill_controls` for the text and select fields, one `click` per checkbox that must change. Never submits |
| `page.open_filter` | chips, toggles or options (never links) in a filter region, and every toggle of a folded list that is mostly toggles (a site that repeats its filter sections, such as Booking.com: such a list is filters, never results) (a text saying filter, refine or sort opens one; the next heading or result list closes it), or toggle chips (`aria-pressed`) | one `click` on the chosen label (`choose`, an enum of the live labels) |
| `page.apply_modal_filter` | a dialog is open (the v3 overlay focus) | like `fill_form`, but only with the dialog's own controls; optional `choose` (a toggle) and `then_press` (a button, pressed last) |
| `page.read_results` | the page has v3 result lists | Reads rows from the current snapshot without contacting the page, result lists before menus and link strips. Each response fits 24,000 characters including the evidence wrapper |

With the setting on, a snapshot shows only the first 10 rows of a list that `page.read_results` covers, each with a bounded
controls part, then `... +N more rows (call read_results)`: an ordinary action turn stays small and the tool adds the rest.
Lists the tool does not cover (a list of filters), and every list with the setting off, are shown as before (20 rows).

### Reading fewer rows

For one list with ten preview rows, read rows 11 through 15 with this call.

```json
{"session_id":"s_...","tool_name":"page.read_results","arguments":{"offset":10,"limit":5}}
```

- `limit` accepts 1–100 rows. With `{}`, the tool still returns as many rows as fit.
- `offset` skips visible rows from the start, across all covered lists in order. Headers and hidden rows do not count.
  Lists that look like results come first, then lists of short names with a number, then menus, filters and link strips.
  Lists of one kind keep the order of the page, whatever their size. For a mixed page, use the compact results extraction
  with a literal filter to select only the rows of interest across lists.
  Each list has its own preview, so an offset of ten skips only the first ten rows overall.
- `snapshot.rows` counts the returned rows. If `snapshot.next_cursor` is present, pass it as `arguments.cursor`
  instead of `offset` to continue. You may change the limit. Stop as soon as the requested count is reached.
  Compact mode marks a page ending at your requested limit with `limit_reached` when more rows are available.
  Continue only if you need more rows, before acting on the page.
- A new page snapshot invalidates the cursor even if the list looks the same. On `invalid_request` for a stale cursor,
  start again from the current snapshot. No continuation can recover content omitted by the browser itself.

Use a small limit for a short answer. For a full export, omit the limit to avoid paying for repeated metadata.

Property names (`field_1`, ...) and descriptions are written by the server. A field's label is its `title`, and filter
and button names are `enum` values: page text, cleaned to one visible line, HTML-escaped, defused like every result
(`VacuumSeal`), with no ref lookalike, at most 80 bytes each.

Caps: at most 6 tools per page, 16 values per enum, 8 actions per call (a `fill_controls` field counts as one, as in
`browse_act`).

`classify_page` names the page (`flight_search`, `hotel_search`, `ecommerce_search`, `generic_form`, `generic_page`) with
a confidence, from words in the address path, the labels of the visible controls, the headings and the presence of
result lists. It only chooses a tool's name and description; it never widens what a tool may do.

## What is never offered

- password, one-time-code, username and payment fields (the guards' field classes, autocomplete tokens such as `cc-*`,
  and the container's payment and OTP name checks, where unknown counts as a match);
- payment, purchase, account and unverified controls (the guards' control classes), submit buttons as chips, disabled or
  read-only controls, and controls the v3 layout shows are invisible;
- anything the guards would not run right now: each candidate is put to `guards.evaluate_action` when the tool is built;
- a filter or button whose label, once cleaned and capped, another candidate shares (case ignored): the agent could not
  tell which one it would get, so neither is offered; a label a call could not send back (a format character such as
  an emoji joiner) is left out too;
- anything at all on a payment page;
- with a read-only session (signed in under the default `BELLJAR_SESSION_AUTH_MODE`, after a handoff, a connected
  account), anything but `page.read_results`;
- while an operator's [site pack](site-packs.md) has tools for the page: anything but `page.read_results` (the pack
  takes priority).

## How a call runs

`browse_site_tool` builds the tools again from the host's latest snapshot. The named tool must be exactly the one the
last result advertised (same schema, same refs): otherwise the answer is `site_tool_stale` with the refreshed list, and
nothing is sent. With compact replies, a tool that changes the page also runs only after a reply has shown its current definition:
otherwise the answer is `site_tool_stale` with `reason: "schema_not_shown"` and the definitions. The arguments are checked against the schema (unknown names, wrong types, values outside an enum,
control characters: `invalid_request`), compiled to `fill_controls` / `click` actions and handed to `browse_act`'s own
code path. Every guard, decision, budget and seal applies as if the agent had sent those actions itself; the result has
the shape of a `browse_act` result plus `site_tool`.

Other answers: `site_tool_not_found` (not offered on this page), `site_tool_unavailable` (`payment_page`, or `readonly`
for an `interact` tool), and the `handoff_active` / `session_busy` answers of `browse_pack_call`.
