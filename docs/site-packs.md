# Site packs

A site pack is a small, operator-written description of a few actions on one site, such as "search for flights on
example.com". It is **not** a new capability. Each pack tool is compiled on the host into the same actions `browse_act`
takes (`click`, `type`, `select`, `press`, `scroll`, `wait_for_text`, `back`) and sent through the same entry point
(`SessionService.act()`), so every guard of a normal `browse_act` call applies: payment and purchase stops, login and
CAPTCHA decisions, read-only browsing after a sign-in, the session budgets and the evidence seal. A pack cannot make
an action allowed that the guards refuse.

## Turning it on

```sh
BELLJAR_SESSIONS=1
BELLJAR_PACK_DIR=/Users/you/belljar-packs     # absolute; yours; not writable by group or others
```

Packs are read at startup. A missing or writable directory, a link, or **any** invalid manifest stops the server with a
message that names the pack and the field (never a value). With `BELLJAR_PACK_DIR` unset nothing changes: the tool list
is byte-identical to a server without packs. The directory is never mounted into the browser container.

## Layout and manifest

`<BELLJAR_PACK_DIR>/<pack_id>/pack.json` (or `pack.toml`; exactly one). `pack_id` must equal the directory name.

```json
{
  "pack_id": "example-flights",
  "version": "1.0.0",
  "enabled": true,
  "origin": "https://www.example.com",
  "path_prefix": "/flights/",
  "tools": [
    {
      "name": "search",
      "description": "Search flights between two airports on a date.",
      "mode": "interactive",
      "input_schema": {
        "type": "object",
        "properties": {
          "from": {"type": "string", "maxLength": 3},
          "to": {"type": "string", "maxLength": 3}
        },
        "required": ["from", "to"],
        "additionalProperties": false
      },
      "output_cap": {"max_items": 10, "max_bytes": 2048},
      "steps": [
        {"action": "type", "target": {"role": "combobox", "label": "From"}, "text": "{from}"},
        {"action": "type", "target": {"role": "combobox", "label": "To"}, "text": "{to}"},
        {"action": "click", "target": {"role": "button", "name": "Search"}},
        {"action": "wait_for_text", "text": "results"}
      ],
      "extract": {"role": "link", "name_regex": ".*USD.*"}
    }
  ]
}
```

- **Where it applies.** `origin` is one exact `https://host[:port]` (lowercase; no wildcard, no HTTP). A tool is offered
  and accepted only while the committed page is on exactly that origin **and** its path starts with `path_prefix`
  (default `/`). That is narrower than the session's site scope: another subdomain or port, or a same-site redirect
  outside the prefix, matches nothing. A prefix ending in `/` matches the paths that start with it; any other prefix
  matches that exact path and what is below it on a segment boundary (`/travel/flights` matches `/travel/flights` and
  `/travel/flights/x`, not `/travel/flights-admin`). The query string is ignored.
- **Names.** The agent sees the tool as `<pack_id>.<name>`, so tools of different packs never collide.
- **Mode.** `read_only` tools may use `click`, `scroll`, `wait_for_text`, `back`. `interactive` adds `type`, `select`,
  `press`. There is no payment mode, no secret typing and no handoff step.
- **Input schema.** A strict subset of JSON Schema: an object with `additionalProperties: false` and up to 8 properties
  of type `string`, `integer`, `number` or `boolean` (`enum`, `minLength`, `maxLength` up to 256, `minimum`, `maximum`,
  `default`). Arguments are validated on the host before anything runs; nothing is coerced.
- **Steps.** 1 to 8. `{argument}` placeholders may appear in `text`, `option`, `name` and `label`.
  A target is `role` plus exactly one of `name`, `name_regex`, `label`, `label_regex` (exact text after collapsing
  spaces, or a whole-name regular expression), and an optional `nth` (0-based) to pick one of several. Only elements in
  the page itself or in a frame on the pack's own origin are considered: an ad or widget frame is never a target. A
  pattern runs against text the page controls, so it may not repeat a group, use a back-reference or look-around, or have
  more than 2 variable quantifiers (`*`, `+`, `?`, `{m,n}`). A `{argument}` placeholder must name an argument that is
  required or has a default.
- **`output_cap`** bounds what `extract` returns: `max_items` (at most 50) and `max_bytes` (at most 8,192).

## What the agent sees

`browse_open` and `browse_act` results carry `available_pack_tools` (name, description, mode, input_schema) **only**
when a tool applies on the page the session is on, and never on a payment page. The agent calls
`browse_pack_call(session_id, pack_tool, arguments)`. The result is a `browse_act` result plus `pack_tool` and, if the
tool declares `extract`, `extracted` (ref, role, cleaned name per element; page text, so untrusted like the snapshot).

| Result | Meaning |
|---|---|
| `pack_origin_mismatch` | The page is no longer under the tool's origin and prefix. Nothing was sent. The result has the current address and the refreshed list. |
| `pack_unavailable` | `reason: "payment_page"`: nothing is automated on a payment page. `reason: "readonly"`: the session is signed in (or a connected account) and read-only, so only `read_only` tools run; `interactive` ones are not offered either. |
| `handoff_active` | A person has the browser (human handoff): only `{state, remaining_s}`, nothing of the page. |
| `invalid_request` | The arguments do not satisfy the input schema (or an interpolated value is not allowed in the action). |
| `pack_mismatch` | A target was not found or was ambiguous (`reason`, and `pack_step`: which step). **Nothing was sent**, the session is alive, and the result has the latest snapshot to continue with `browse_act`. |
| anything `browse_act` returns | A guard, budget or decision stopped the batch exactly as it would for the agent's own actions. |

## Pilot pack: Google Flights

[`packs/google-flights/pack.json`](../packs/google-flights/pack.json) is a first pack to try. Open a results page directly
with a query URL (`https://www.google.com/travel/flights?q=Flights+to+LHR+from+JFK+on+2027-06-10+through+2027-06-24`)
instead of driving the search form, then use `read_results`, `open_stops_filter` and (once the filter is open)
`select_stop_option`. The filter is two tools because its options do not exist on the page until the button has been
clicked. To use it, copy the folder into your `BELLJAR_PACK_DIR`.

**Not yet run against the live site.** The element roles and names (`listitem` rows named `From ...`, a `Stops...`
button, `radio` options) are what Google Flights is expected to expose, and they vary by locale and experiment. On the
first live run, look at the snapshot once and adjust `extract.role`, `extract.name_regex` and the target names. A tool
that finds nothing returns `pack_mismatch` (nothing sent) or an empty `extracted`, never a guess.

## Limits worth knowing

- The origin and prefix are checked when the tool is called and, for `extract`, again afterwards. A page that changes
  its address without navigating (`pushState`) can leave the prefix between steps of one call; the guards still apply to
  every step.
- The pack directory and every manifest must belong to the user running the server and be writable by no one else; the
  manifest must be a plain file with one link, at most 64 KB.
- All steps are compiled against the **one** snapshot the host holds when the tool is called. A step cannot name an
  element that only appears after an earlier step: make that two tools.
- A pack describes where controls are, not whether they are safe. Payment recognition is the guards' job and has the
  gaps listed in [the security model](security-model.md). Keep packs to flows you would let the agent do by hand.
