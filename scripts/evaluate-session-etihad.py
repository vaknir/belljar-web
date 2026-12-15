"""Phase 6 live evaluation of interactive session mode (spec section 7, criterion 36).

Drives the REAL stdio MCP (`belljar-web-mcp`, BELLJAR_SESSIONS=1 set only in that subprocess's env) the way
an LLM agent would: `browse_open`, then batched `browse_act` calls on refs read from the snapshots, delta
snapshots by default, and `browse_close`.

Scenario (Etihad): reject cookies, a round trip between two airports, economy, search, read the results /
fare list (price per fare family, the fare feature rows with their icon and state hints). The route, the
dates and the party are command-line parameters. The defaults are a neutral sample (one adult, London to
Abu Dhabi, the 5th to the 12th of the month after next); pass your own with --origin, --destination, --depart,
--return, --adults and --children. `--site google-flights` runs the read-only Google Flights smoke for the
same scenario through the same tools.

This is a live script: it contacts the real site. Run it on your own machine, never in CI. Its recorded output
(audits/session-etihad-evaluation.json by default) contains your route, dates and prices; that file is
git-ignored, do not commit it.

Stop rules. The run stops at the first of: the fare list was read, a `needs_user_decision` (payment,
login, commit, ...), or an obstacle. It never enters passenger names or any personal data and never
clicks anything payment, login or booking-confirmation related (the tool refuses those anyway, and a
refusal is recorded as the result). It opens a fare panel ("View") but never selects a fare ("Choose",
"Continue"). There is no bypass logic: a challenge, a block or an error page is recorded with the fixed
status codes and the run ends.

The agent's reading logic is plain text matching over the rendered snapshot (what a model sees), never
page internals. Page text is NOT stored, except short fare-table excerpts.

    uv run python scripts/evaluate-session-etihad.py [--site etihad|google-flights] [--out PATH]
        [--origin "London:LHR"] [--destination "Abu Dhabi:AUH"] [--depart YYYY-MM-DD] [--return YYYY-MM-DD]
        [--adults 1] [--children 0]

Origin and destination are `City name:IATA code`: the name is typed into the site's typeahead and the code picks
the option. Depart and return must fall in the same month (the calendar helper pages to one month only).
"""

import argparse
import asyncio
import calendar
import json
import os
import re
import subprocess
import time
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from urllib.parse import urlencode

from fastmcp import Client
from fastmcp.client.transports import StdioTransport

ROOT = Path(__file__).resolve().parents[1]
ETIHAD_URL = 'https://www.etihad.com/en/'
DEFAULT_ORIGIN, DEFAULT_DESTINATION = 'London:LHR', 'Abu Dhabi:AUH'
# Google Flights puts the price in the accessible name: "From 123 <currency name> round trip total."
GF_PRICE = re.compile(r'From\s+[\d,\.]+\s+[A-Za-z][A-Za-z ]{2,40}round trip total|[₪$€£]\s*[\d,]+')
CALL_TIMEOUT_S = 100
MEMORY_SAMPLE_S = 4


# ------------------------------------------------------------------------------------ the scenario

@dataclass(frozen=True)
class Scenario:
    origin_name: str
    origin_code: str
    destination_name: str
    destination_code: str
    depart: date
    ret: date
    adults: int
    children: int

    @property
    def guests(self):
        return self.adults + self.children

    @property
    def route(self):
        return f'{self.origin_code}-{self.destination_code} round trip'

    @property
    def google_flights_query(self):
        def day(d):
            return f'{d:%B} {d.day} {d.year}'
        who = ''
        if self.adults != 1 or self.children:
            who = f' for {self.adults} adult{"s" if self.adults != 1 else ""}'
            if self.children:
                who += f' {self.children} child{"ren" if self.children != 1 else ""}'
        return (f'Flights from {self.origin_name} to {self.destination_name} on {day(self.depart)} '
                f'returning {day(self.ret)}{who}')

    @property
    def google_flights_url(self):
        return 'https://www.google.com/travel/flights?' + urlencode({'q': self.google_flights_query, 'hl': 'en'})

    def as_record(self):
        return {'route': self.route, 'depart': str(self.depart), 'return': str(self.ret),
                'adults': self.adults, 'children': self.children, 'cabin': 'economy'}


def parse_place(value):
    """'City name:CODE' -> (name, CODE). The code is the IATA code that picks the typeahead option."""
    name, sep, code = value.rpartition(':')
    name, code = name.strip(), code.strip().upper()
    if not sep or not name or not re.fullmatch(r'[A-Z]{3}', code) or not re.fullmatch(r"[\w .'-]{2,40}", name):
        raise argparse.ArgumentTypeError(f'{value!r}: expected "City name:ABC" with a three-letter IATA code')
    return name, code


def parse_day(value):
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f'{value!r}: expected YYYY-MM-DD') from exc


def default_dates(today=None):
    """The 5th and the 12th of the month after next: far enough ahead to be bookable, in one calendar month."""
    today = today or date.today()
    first = (today.replace(day=1) + timedelta(days=62)).replace(day=1)
    return first.replace(day=5), first.replace(day=12)


def build_scenario(args, today=None):
    """Validate the command-line parameters and return the Scenario. Raises ValueError with a readable reason."""
    today = today or date.today()
    default_depart, default_return = default_dates(today)
    depart = args.depart or default_depart
    ret = args.ret or (default_return if args.depart is None else None)
    if ret is None:
        raise ValueError('--return is required when --depart is given')
    if depart <= today:
        raise ValueError('--depart must be in the future')
    if ret <= depart:
        raise ValueError('--return must be after --depart')
    if (depart.year, depart.month) != (ret.year, ret.month):
        raise ValueError('--depart and --return must be in the same calendar month')
    if not 1 <= args.adults <= 9 or not 0 <= args.children <= 8:
        raise ValueError('--adults must be 1-9 and --children 0-8')
    (origin_name, origin_code), (dest_name, dest_code) = args.origin, args.destination
    if origin_code == dest_code:
        raise ValueError('origin and destination are the same airport')
    return Scenario(origin_name, origin_code, dest_name, dest_code, depart, ret, args.adults, args.children)


# ------------------------------------------------------------------------------------ snapshot reading

LINE = re.compile(r'^(?P<indent> *)(?P<mark>[+~-] )?\[(?P<ref>[et]\d+)\] ?(?P<rest>.*)$')
NAME = re.compile(r'^(?P<role>[^\s"{]+)(?:\((?P<level>\d)\))?(?: "(?P<name>(?:[^"\\]|\\.)*)")?(?P<tail>.*)$')
ICON = re.compile(r'\{icon: ([^}]*)\}')
STATE = re.compile(r'\{state: ([^}]*)\}')


class Node:
    __slots__ = ('is_text', 'name', 'raw', 'ref', 'role', 'tail')

    def __init__(self, ref, rest):
        self.ref, self.raw = ref, rest
        self.is_text = ref.startswith('t')
        m = NAME.match(rest)
        if self.is_text or not m:
            self.role, self.name, self.tail = ('text' if self.is_text else ''), '', rest
        else:
            self.role, self.name, self.tail = m.group('role'), m.group('name') or '', m.group('tail')

    def __repr__(self):
        return f'[{self.ref}] {self.raw}'


def strip_was(rest):
    return re.sub(r' \(was: .*\)$', '', rest)


class View:
    """What the agent holds in its head: the last full snapshot with every later delta applied."""

    def __init__(self):
        self.nodes: dict[str, Node] = {}

    def apply(self, snapshot):
        text = (snapshot or {}).get('text', '')
        if (snapshot or {}).get('mode') == 'full':
            self.nodes = {}
        for line in text.splitlines():
            m = LINE.match(line)
            if not m:
                continue
            mark, ref, rest = m.group('mark'), m.group('ref'), strip_was(m.group('rest'))
            if mark == '- ':
                self.nodes.pop(ref, None)
            else:
                self.nodes[ref] = Node(ref, rest)

    def ordered(self):
        return sorted(self.nodes.values(), key=lambda n: int(n.ref[1:]))

    def find(self, role=None, name=None, after=None):
        """First interactive node (in id order) with this role and a name matching the regex."""
        for n in self.ordered():
            if n.is_text or (after is not None and int(n.ref[1:]) <= int(after[1:])):
                continue
            if role and n.role != role:
                continue
            if name and not re.search(name, n.name, re.IGNORECASE):
                continue
            return n
        return None

    def text_nodes(self):
        return [n for n in self.ordered() if n.is_text]


# ------------------------------------------------------------------------------------ call logging

NET_KEYS = ('requests', 'failed_requests', 'blocked_requests', 'blocked_methods', 'blocked_connections',
            'blocked_navigations', 'redirect_hops', 'blocked_redirects', 'api_responses', 'api_failures',
            'page_errors', 'wire_bytes', 'wait_limit_reached')
TAGS = ('payment_control', 'commit_like', 'unverified_control', 'account_action')


def descendant_pids():
    """Pids of this script's descendants, so the memory sampler only looks at OUR session container."""
    out = subprocess.run(['ps', '-axo', 'pid=,ppid='], capture_output=True, text=True, check=False).stdout
    parent = {}
    for line in out.splitlines():
        pid, ppid = line.split()
        parent[int(pid)] = int(ppid)
    mine, frontier = set(), {os.getpid()}
    while frontier:
        frontier = {p for p, pp in parent.items() if pp in frontier and p not in mine}
        mine |= frontier
    return {str(p) for p in mine}


async def sh(*cmd):
    proc = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.PIPE,
                                                stderr=asyncio.subprocess.DEVNULL)
    out, _ = await proc.communicate()
    return out.decode(errors='replace')


class MemorySampler:
    """Reads the session container's cgroup (memory.current/peak/anon) every few seconds from the host."""

    def __init__(self):
        self.samples, self.name, self.stop, self.errors = [], None, False, []

    async def find(self):
        mine = descendant_pids()
        rows = await sh('docker', 'ps', '--filter', 'label=belljar-web.session=1', '--format',
                        '{{.Names}} {{.Label "belljar-web.owner-pid"}}')
        for row in rows.splitlines():
            name, _, pid = row.partition(' ')
            if pid in mine:
                return name
        return None

    async def run(self):
        started = time.monotonic()
        while not self.stop:
            try:
                self.name = self.name or await self.find()
                if self.name:
                    out = await sh('docker', 'exec', self.name, 'sh', '-c',
                                   'cat /sys/fs/cgroup/memory.current /sys/fs/cgroup/memory.peak; '
                                   'grep -E "^(anon|file) " /sys/fs/cgroup/memory.stat')
                    parts = out.split()
                    if len(parts) >= 6:
                        stat = {parts[2]: int(parts[3]), parts[4]: int(parts[5])}
                        self.samples.append({'t_s': round(time.monotonic() - started, 1),
                                             'current_mb': round(int(parts[0]) / 2**20),
                                             'peak_mb': round(int(parts[1]) / 2**20),
                                             'anon_mb': round(stat['anon'] / 2**20),
                                             'file_mb': round(stat['file'] / 2**20)})
            except Exception as exc:  # noqa: BLE001 - sampling is best effort and must never end the run
                self.errors.append(type(exc).__name__)
            await asyncio.sleep(MEMORY_SAMPLE_S)

    def summary(self, limit_mb=2048):
        if not self.samples:
            return {'samples': 0}
        return {'samples': len(self.samples), 'cgroup_peak_mb': max(s['peak_mb'] for s in self.samples),
                'max_current_mb': max(s['current_mb'] for s in self.samples),
                'max_anon_mb': max(s['anon_mb'] for s in self.samples),
                'last_anon_mb': self.samples[-1]['anon_mb'], 'limit_mb': limit_mb}


class Harness:
    """Wraps the MCP client: one entry per call in the log, counters, guard-event collection."""

    def __init__(self, client):
        self.client, self.calls, self.guard_events, self.t0 = client, [], [], time.monotonic()
        self.session_id, self.view, self.last = None, View(), {}
        self.actions_executed = 0
        self.annotations = {}  # tag -> {'calls': [n], 'max_per_snapshot': k, 'examples': [lines]}

    def _guard_events(self, n, result):
        status, decision = result.get('status'), result.get('decision')
        if decision:
            self.guard_events.append({'call': n, 'kind': 'decision', 'reason': decision.get('reason'),
                                      'host_category': decision.get('host_category'),
                                      'blocked_host': decision.get('blocked_host')})
        if status in ('blocked', 'budget_exhausted', 'unavailable', 'session_expired', 'invalid_request'):
            self.guard_events.append({'call': n, 'kind': 'status', 'status': status, 'reason': result.get('reason')})
        for r in result.get('results') or []:
            if r.get('error_kind'):
                self.guard_events.append({'call': n, 'kind': 'action_error', 'i': r['i'], 'type': r['type'],
                                          'error_kind': r['error_kind']})
        text = (result.get('snapshot') or {}).get('text', '')
        for tag in TAGS:
            lines = [l.strip() for l in text.splitlines() if re.search(rf'\] .*\b{tag}\b', l)]
            if not lines:
                continue
            entry = self.annotations.setdefault(tag, {'calls': [], 'max_per_snapshot': 0, 'examples': []})
            entry['calls'].append(n)
            entry['max_per_snapshot'] = max(entry['max_per_snapshot'], len(lines))
            for line in lines:
                short = re.sub(r'^\[[et]\d+\] ', '', line)[:90]
                if short not in entry['examples'] and len(entry['examples']) < 6:
                    entry['examples'].append(short)

    async def call(self, tool, args, note=''):
        n = len(self.calls)
        started = time.monotonic()
        try:
            result = (await self.client.call_tool(tool, args, timeout=CALL_TIMEOUT_S)).data
        except Exception as exc:  # noqa: BLE001 - recorded, ends the run
            result = {'status': 'client_exception', 'reason': type(exc).__name__}
        wall = time.monotonic() - started
        snap = result.get('snapshot') or {}
        net = result.get('network') or {}
        snapshot_entry = None
        if snap:
            snapshot_entry = {k: snap.get(k) for k in ('mode', 'delta_fallback', 'truncated', 'nodes', 'omitted')}
            snapshot_entry['text_chars'] = len(snap.get('text', ''))
        entry = {'n': n, 'tool': tool, 'note': note,
                 'actions': [self._action_summary(a) for a in args.get('actions', [])] if tool == 'browse_act' else None,
                 'snapshot_requested': args.get('snapshot') if tool == 'browse_act' else None,
                 'status': result.get('status'), 'stopped_reason': result.get('stopped_reason'),
                 'results': [(r['type'], r['outcome'], r.get('error_kind')) for r in result.get('results') or []],
                 'decision_reason': (result.get('decision') or {}).get('reason'),
                 'url': result.get('url'), 'title': (result.get('title') or '')[:80],
                 'snapshot': snapshot_entry,
                 'network': {k: net.get(k) for k in NET_KEYS if k in net},
                 'remaining': result.get('remaining'), 'server_call_ms': (result.get('timings') or {}).get('call_ms'),
                 'client_wall_s': round(wall, 2), 't_s': round(time.monotonic() - self.t0, 1)}
        self.calls.append(entry)
        self.last = result
        if tool == 'browse_act':
            self.actions_executed += sum(1 for r in result.get('results') or [] if r.get('outcome') != 'skipped')
        if result.get('session_id'):
            self.session_id = result['session_id']
        if snap:
            self.view.apply(snap)
        self._guard_events(n, result)
        print(f'#{n:02d} {tool:11s} {entry["status"]!s:18s} {entry["client_wall_s"]:5.1f}s '
              f'{(snapshot_entry or {}).get("mode", "-"):5s} {(snapshot_entry or {}).get("text_chars", 0):6d}ch '
              f'req={entry["network"].get("requests")} wire={entry["network"].get("wire_bytes")} '
              f'{entry["results"]} {note}', flush=True)
        return result

    @staticmethod
    def _action_summary(a):
        out = {'type': a['type']}
        for key in ('ref', 'key', 'direction', 'timeout_ms'):
            if key in a:
                out[key] = a[key]
        if 'text' in a:  # task parameters (an airport name, a wait string); never personal data
            out['text'] = a['text'][:40]
        return out

    async def act(self, actions, note='', snapshot='delta'):
        return await self.call('browse_act', {'session_id': self.session_id, 'actions': actions,
                                              'snapshot': snapshot}, note)


class Stop(Exception):
    """The run ends here. `kind` is one of: fare_list_read, needs_user_decision, obstacle."""

    def __init__(self, kind, why, **extra):
        super().__init__(why)
        self.kind, self.why, self.extra = kind, why, extra


def require(result, what):
    """An agent that gets anything but ok stops and reports; needs_user_decision is a result, not a retry."""
    status = result.get('status')
    if status == 'needs_user_decision':
        raise Stop('needs_user_decision', f'{what}: needs_user_decision', decision=result.get('decision'))
    if status != 'ok':
        raise Stop('obstacle', f'{what}: status={status} stopped={result.get("stopped_reason")}',
                   results=result.get('results'))


# ------------------------------------------------------------------------------------ Etihad flow

MONTHS = {m.lower(): i for i, m in enumerate(calendar.month_abbr) if m}


def month_index(year, month):
    return year * 12 + month - 1


async def set_airport(h, combo_name, query, code, found):
    combo = h.view.find(role='combobox', name=combo_name)
    if combo is None:
        raise Stop('obstacle', f'no combobox named {combo_name!r} in the snapshot')
    if re.search(rf'\b{code}\b', combo.tail):
        found[combo_name] = 'already set: ' + combo.tail.strip()[:60]
        return
    require(await h.act([{'type': 'click', 'ref': combo.ref}, {'type': 'type', 'ref': combo.ref, 'text': query}],
                        f'airport {combo_name} <- {query}'), 'airport typeahead')
    option = h.view.find(role='option', name=rf'\b{code}\b')
    if option is None:
        raise Stop('obstacle', f'typeahead offered no option for {code}')
    require(await h.act([{'type': 'click', 'ref': option.ref}], f'pick {code}'), 'pick airport')
    combo = h.view.find(role='combobox', name=combo_name)
    found[combo_name] = combo.tail.strip()[:60] if combo else 'unknown'
    if not combo or code not in combo.tail:
        raise Stop('obstacle', f'{combo_name} did not take {code}: {found[combo_name]}')


def stepper(view, heading):
    """(plus ref, current value) for the stepper after the heading text node ('Adults', 'Children')."""
    head = next((n for n in view.text_nodes() if n.raw.strip() == heading), None)
    box = view.find(role='textbox', after=head.ref) if head else None
    plus = view.find(role='tab', after=box.ref) if box else None
    if not plus:
        return None
    value = re.search(r'value="(\d+)"', box.tail)
    return plus.ref, int(value.group(1)) if value else 0


async def set_guests(h, adults, children, found):
    opener = h.view.find(role='clickable', name=r'^Guests and Cabin')
    if opener is None:
        raise Stop('obstacle', 'no Guests and Cabin control')
    require(await h.act([{'type': 'click', 'ref': opener.ref}], 'open guests'), 'guests panel')
    actions = []
    for heading, want in (('Adults', adults), ('Children', children)):
        found_stepper = stepper(h.view, heading)
        if found_stepper is None:
            raise Stop('obstacle', f'no stepper for {heading}')
        ref, have = found_stepper
        actions += [{'type': 'click', 'ref': ref}] * max(want - have, 0)
    economy = h.view.find(role='tab', name=r'^Economy$')
    if economy:
        actions.append({'type': 'click', 'ref': economy.ref})
    require(await h.act(actions, f'guests {adults}+{children} economy'), 'guest steppers')
    opener = h.view.find(role='clickable', name=r'^Guests and Cabin')
    found['guests'] = opener.name if opener else 'unknown'
    if not opener or not re.search(rf'\b{adults + children} Guests?\b', opener.name):
        raise Stop('obstacle', f'guest count not applied: {found["guests"]}')
    cont = h.view.find(role='button', name=r'^Continue$')
    if cont is None:
        raise Stop('obstacle', 'no Continue button in the guest panel')
    require(await h.act([{'type': 'click', 'ref': cont.ref}], 'guests continue', snapshot='full'), 'guests continue')


def calendar_grids(view):
    """Split the date picker's day cells into month grids: each run starts at a 'Mon' weekday header."""
    grids, current = [], None
    for n in view.ordered():
        if n.is_text and n.raw.strip() == 'Mon':
            current = []
            grids.append(current)
            continue
        if current is None:
            continue
        label = n.raw.strip() if n.is_text else n.name
        m = re.match(r'^(\d{1,2})(?: ([\d,]+))?$', label)
        if m and (n.is_text or n.role == 'clickable'):
            current.append((int(m.group(1)), n.ref, m.group(2)))
    return [g for g in grids if g]


def month_headers(view):
    return [n for n in view.ordered() if n.role == 'button' and re.fullmatch(r'[A-Z][a-z]{2}\d{4}', n.name)]


async def pick_dates(h, depart, ret, found):
    heads = month_headers(h.view)
    if len(heads) < 2:
        raise Stop('obstacle', 'date picker month headers not found')
    if (depart.year, depart.month) != (ret.year, ret.month):
        raise Stop('obstacle', 'this agent only handles a depart and return in the same month')
    first = month_index(int(heads[0].name[3:]), MONTHS[heads[0].name[:3].lower()])
    want = month_index(depart.year, depart.month)
    clicks = max(want - first, 0)
    if clicks:
        nxt = h.view.find(role='button', name=r'^Next page$')
        if nxt is None:
            raise Stop('obstacle', 'no Next page button in the date picker')
        require(await h.act([{'type': 'click', 'ref': nxt.ref}] * clicks, f'calendar forward {clicks} months',
                            snapshot='full'), 'calendar paging')
        heads = month_headers(h.view)
        first = month_index(int(heads[0].name[3:]), MONTHS[heads[0].name[:3].lower()])
    grids = calendar_grids(h.view)
    # The picker renders one month before the first visible header; the day count confirms which grid is which.
    index = want - first + 1
    days = calendar.monthrange(depart.year, depart.month)[1]
    chosen = grids[index] if 0 <= index < len(grids) and len(grids[index]) == days else None
    if chosen is None:
        chosen = next((g for g in grids[1:] if len(g) == days), None)
        found['calendar_note'] = 'grid index by header offset did not match the day count; used the day count'
    if chosen is None:
        raise Stop('obstacle', 'could not locate the target month grid in the date picker')
    d1 = next((c for c in chosen if c[0] == depart.day), None)
    d2 = next((c for c in chosen if c[0] == ret.day), None)
    if not d1 or not d2:
        raise Stop('obstacle', 'departure or return day not found in the grid')
    found['calendar_price_depart_per_guest_usd'] = d1[2]
    found['calendar_price_return_per_guest_usd'] = d2[2]
    require(await h.act([{'type': 'click', 'ref': d1[1]}, {'type': 'click', 'ref': d2[1]}],
                        f'dates {depart} / {ret}'), 'date clicks')
    tab = h.view.find(role='tab', name=r'^Travel dates')
    found['travel_dates'] = tab.name if tab else 'unknown'
    if not tab or f'{depart:%d %b %y} - {ret:%d %b %y}' not in tab.name:
        raise Stop('obstacle', f'travel dates not applied: {found["travel_dates"]}')


def on_search_page(url):
    """True while the session is still on the Etihad home / search widget page."""
    return (url or '').split('?')[0].split('#')[0].rstrip('/') == 'https://www.etihad.com/en'


async def run_etihad(h, report, sc):
    found = report['search_form']
    require(await h.call('browse_open', {'url': ETIHAD_URL}, 'open etihad'), 'browse_open')
    reject = h.view.find(role='button', name=r'^Reject All$')
    if reject is None:
        report['notes'].append('no "Reject All" cookie button found')
    else:
        require(await h.act([{'type': 'click', 'ref': reject.ref}], 'reject cookies'), 'reject cookies')
    await set_airport(h, r'^Flying from$', sc.origin_name, sc.origin_code, found)
    await set_airport(h, r'^Flying to$', sc.destination_name, sc.destination_code, found)
    await set_guests(h, sc.adults, sc.children, found)
    await pick_dates(h, sc.depart, sc.ret, found)
    # Search. On Etihad the first click opens a stopover upsell modal ("Skip" / "Add") that is rendered at the
    # END of the document and covers the form (a second click on Search then reports `obscured`). The agent
    # reads the snapshot, dismisses the upsell with "Skip" and carries on; it never picks "Add".
    for attempt in (1, 2, 3):
        skip = h.view.find(role='tab', name=r'^Skip$')
        if skip is not None and attempt > 1:
            r = await h.act([{'type': 'click', 'ref': skip.ref}], 'skip the stopover upsell', snapshot='full')
            report['notes'].append('stopover upsell modal appeared after Search; clicked Skip')
        else:
            search = h.view.find(role='button', name=r'^Search$')
            if search is None:
                raise Stop('obstacle', 'no Search button')
            r = await h.act([{'type': 'click', 'ref': search.ref}], f'search (attempt {attempt})', snapshot='full')
        if r.get('status') == 'needs_user_decision':
            raise Stop('needs_user_decision', 'search needs a user decision', decision=r.get('decision'))
        if r.get('status') not in ('ok', 'action_failed'):
            raise Stop('obstacle', f'search: status={r.get("status")}')
        if not on_search_page(r.get('url')):
            break
    else:
        report['search_form']['search_result'] = 'url did not change after the search clicks'
    return await read_results(h, report)


# ------------------------------------------------------------------------------------ result reading

PRICE = re.compile(r'(?:[A-Z]{3}|[$€£₪])\s?\d[\d,\.]*|\d[\d,\.]*\s?[A-Z]{3}\b')
FARE_PRICE = re.compile(r'^(?:[A-Z]{3}|[$€£₪])\s*\+?\s*[\d,\.]+$')


def hints_removed(raw):
    return ICON.sub('', STATE.sub('', raw)).strip()


def parse_fare_table(view):
    """Fare families from the rendered text: a text node followed by a price-only text node starts a
    family; the hinted text nodes after it up to the next family are its feature rows."""
    texts = view.text_nodes()
    families, current = [], None
    for i, node in enumerate(texts):
        label = hints_removed(node.raw)
        nxt = hints_removed(texts[i + 1].raw) if i + 1 < len(texts) else ''
        if FARE_PRICE.match(nxt) and not FARE_PRICE.match(label) and 0 < len(label) <= 24:
            current = {'family': label, 'price_text': nxt, 'features': []}
            families.append(current)
            continue
        if current is None or FARE_PRICE.match(label):
            continue
        icon, state = ICON.search(node.raw), STATE.search(node.raw)
        if icon or state:
            current['features'].append({'text': label, 'icon': icon.group(1) if icon else None,
                                        'state': state.group(1) if state else None})
        elif current['features'] and label not in ('For all guests', 'Recommended'):
            current = None  # unhinted text after the feature rows ends this family's table
    return [f for f in families if f['features']]


def icon_semantics(families):
    seen = {}
    for family in families:
        for feature in family['features']:
            seen.setdefault((feature['icon'], feature['state']), []).append(feature['text'])
    return [{'icon': k[0], 'state': k[1], 'count': len(v), 'examples': v[:3]}
            for k, v in sorted(seen.items(), key=str)]


def first_fare_toggle(view):
    """The first Economy 'From <currency> n View' button of the first flight card (an expander, not a selection)."""
    return view.find(role='button', name=r'^From (?:[A-Z]{3}|[$€£₪]) ?[\d,\.]+ View$')


async def read_results(h, report):
    """Wait (bounded) for the results SPA to paint, open the first flight's fare options, read them."""
    waits = 0
    while first_fare_toggle(h.view) is None and waits < 4:
        waits += 1
        r = await h.act([{'type': 'wait_for_text', 'text': 'Outbound flight', 'timeout_ms': 15000}],
                        f'wait for the flight list ({waits})')
        if r.get('status') == 'needs_user_decision':
            raise Stop('needs_user_decision', 'results page needs a user decision', decision=r.get('decision'))
        if r.get('status') not in ('ok', 'action_failed'):
            raise Stop('obstacle', f'waiting for results: status={r.get("status")}')
    url = h.last.get('url') or ''
    report['results_page'] = {'url': url[:200], 'title': h.last.get('title'), 'wait_calls': waits}
    toggle = first_fare_toggle(h.view)
    if toggle is None:
        page_text = [n.raw[:160] for n in h.view.text_nodes() if re.search(
            r'(?i)no flights|error|technical reference|try again|unavailable', n.raw)][:5]
        raise Stop('obstacle', 'no flight list with fare buttons after waiting', url=url[:200], page_says=page_text)
    # Open the fare families of the first flight. "View" expands a panel; it does not select a fare.
    r = await h.act([{'type': 'click', 'ref': toggle.ref}], 'open the fare families of the first flight')
    require(r, 'open fare families')
    flights = [n.raw[:160] for n in h.view.ordered() if n.role == 'clickable' and PRICE.search(n.raw) and 'View' in n.raw]
    report['outbound_flights_listed_after_open'] = len(flights)  # the list keeps painting for a few seconds
    report['flight_list_lines'] = flights[:12]
    families = parse_fare_table(h.view)
    report['fare_table_found'] = bool(families)
    report['fare_table'] = families
    report['icon_semantics'] = icon_semantics(families)
    if not families:
        raise Stop('obstacle', 'fare panel opened but no fare families with feature rows were readable')
    raise Stop('fare_list_read', 'fare families and feature rows read')


# ------------------------------------------------------------------------------------ Google Flights smoke

async def run_google_flights(h, report, sc):
    require(await h.call('browse_open', {'url': sc.google_flights_url}, 'open google flights search url'),
            'browse_open')
    # The open snapshot can precede the result list (wait_limit_reached): an agent waits for it, then reads.
    r = await h.act([{'type': 'wait_for_text', 'text': 'departing flights', 'timeout_ms': 15000}],
                    'wait for the flight list')
    if r.get('status') not in ('ok', 'action_failed'):
        raise Stop('obstacle', f'waiting for the flight list: status={r.get("status")}')
    lines = [n.raw for n in h.view.ordered()]
    text = '\n'.join(lines)
    report['verified'] = {
        'title_has_destination': sc.destination_name.lower() in (h.last.get('title') or '').lower(),
        'price_seen': bool(GF_PRICE.search(text)),
        # only the results header says "for N passengers"; Google omits it for one traveller, so nothing to check then
        'party_size_seen': sc.guests == 1 or f'for {sc.guests} passengers' in text,
        'round_trip': 'round trip' in text.lower()}
    report['departing_flights_heading_seen'] = bool(re.search(r'(?:Top|Best|Other) departing flights', text))
    report['fare_lines'] = [l[:160] for l in lines if GF_PRICE.search(l)][:15]
    report['page_says'] = [l[:120] for l in lines if re.search(r'(?i)oops|something went wrong', l)][:3]
    # One read-only follow-up: scroll the result list once and take a delta, like an agent paging results.
    require(await h.act([{'type': 'scroll', 'direction': 'down', 'amount': 'page'}], 'scroll results'),
            'scroll results')
    good = all(report['verified'].values())
    raise Stop('fare_list_read' if good else 'obstacle',
               'google flights results read' if good else 'results not verified')


# ------------------------------------------------------------------------------------ main

def snapshot_totals(calls):
    out = {'total': 0, 'full_calls': 0, 'full_chars': 0, 'delta_calls': 0, 'delta_chars': 0}
    for c in calls:
        snap = c.get('snapshot')
        if not snap:
            continue
        key = 'full' if snap.get('mode') == 'full' else 'delta'
        out[f'{key}_calls'] += 1
        out[f'{key}_chars'] += snap['text_chars']
        out['total'] += snap['text_chars']
    out['approx_tokens_at_4_chars'] = out['total'] // 4
    return out


async def evaluate(site, out, sc):
    env = dict(os.environ)
    env['BELLJAR_SESSIONS'] = '1'  # only in the MCP subprocess's env; this script's own env is untouched
    transport = StdioTransport(command=str(ROOT / '.venv/bin/belljar-web-mcp'), args=[], cwd=str(ROOT), env=env)
    sampler, report = MemorySampler(), {'search_form': {}, 'notes': []}
    stop, started = None, time.monotonic()
    async with Client(transport) as client:
        tools = sorted(t.name for t in await client.list_tools())
        h = Harness(client)
        sampler_task = asyncio.create_task(sampler.run())
        try:
            await (run_etihad if site == 'etihad' else run_google_flights)(h, report, sc)
        except Stop as exc:
            stop = {'kind': exc.kind, 'why': exc.why, **exc.extra}
        finally:
            if h.session_id:
                closed = await h.call('browse_close', {'session_id': h.session_id}, 'close')
                report['close'] = {'status': closed.get('status'), 'already_expired': closed.get('already_expired')}
            await asyncio.sleep(0.5)
            sampler.stop = True
            sampler_task.cancel()
    elapsed = time.monotonic() - started
    acts = [c for c in h.calls if c['tool'] == 'browse_act']
    last_net = acts[-1]['network'] if acts else {}
    last_rem = next((c['remaining'] for c in reversed(h.calls) if c.get('remaining')), {})
    record = {'checked_at': datetime.now(UTC).isoformat(), 'transport': 'real_stdio_mcp', 'site': site,
              'sessions_env_only_in_subprocess': True, 'tools_listed': tools,
              'image': (ROOT / 'state/online-image.txt').read_text().strip(),
              'scenario': sc.as_record() if site == 'etihad' else {'url': sc.google_flights_url},
              'stop': stop, 'report': report,
              'budget_use': {'wall_s': round(elapsed, 1), 'browse_act_calls': len(acts),
                             'actions_executed': h.actions_executed, 'snapshot_chars': snapshot_totals(h.calls),
                             'final_network': last_net, 'final_remaining': last_rem, 'memory': sampler.summary()},
              'memory_samples': sampler.samples, 'guard_events': h.guard_events,
              'control_annotations': h.annotations, 'calls': h.calls}
    Path(out).write_text(json.dumps(record, indent=2, default=str))
    print(json.dumps({'stop': stop, 'budget_use': record['budget_use']}, indent=2, default=str), flush=True)
    return record


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description='Live evaluation of session mode (contacts the real site).')
    parser.add_argument('--site', choices=('etihad', 'google-flights'), default='etihad')
    parser.add_argument('--out', default=None, help='where to write the JSON record (default: under audits/, git-ignored)')
    parser.add_argument('--origin', type=parse_place, default=parse_place(DEFAULT_ORIGIN), metavar='"City:ABC"')
    parser.add_argument('--destination', type=parse_place, default=parse_place(DEFAULT_DESTINATION), metavar='"City:ABC"')
    parser.add_argument('--depart', type=parse_day, default=None, metavar='YYYY-MM-DD')
    parser.add_argument('--return', dest='ret', type=parse_day, default=None, metavar='YYYY-MM-DD')
    parser.add_argument('--adults', type=int, default=1)
    parser.add_argument('--children', type=int, default=0)
    return parser.parse_args(argv)


if __name__ == '__main__':
    args = parse_args()
    try:
        scenario = build_scenario(args)
    except ValueError as exc:
        raise SystemExit(f'error: {exc}') from exc
    target = args.out or str(ROOT / ('audits/session-etihad-evaluation.json' if args.site == 'etihad'
                                     else 'audits/session-google-flights-smoke.json'))
    asyncio.run(evaluate(args.site, target, scenario))
