#!/usr/bin/env python3
"""Drive ONE "Sign in with Google" handoff from a phone over Tailscale.

A plain script, not an AI agent. That matters: the page and Google's own pages are untrusted, and a model
reading them could be steered. This script only looks for controls by their NAME with fixed patterns, prints
step statuses and the single viewer link, and never prints page text, snapshots, URLs with queries or anything
you type. You type the credential yourself, in the viewer, on your phone.

    uv run python scripts/google-signin-check.py --url https://example.com/ --peer 100.x.y.z

What it does
  1. starts this repository's server with sessions, handoff and the Tailscale phone viewer on, pinned to --peer
     (the phone's Tailscale address): this Mac itself is then refused as a viewer;
  2. opens --url, dismisses a cookie dialog by REJECTING (never "accept"), finds a sign-in control, then a Google
     control, and clicks it;
  3. the host stops with a decision; the script starts the handoff and prints the link;
  4. you open the link ON THE PHONE (Tailscale must show Connected), approve Google in the viewer's bar, sign in
     there yourself, and press Done;
  5. the script prints the outcome (a few fixed fields), then closes the session. Cookies die with the container.

Nothing is stored. Run `uv run python scripts/handoff-remote-check.py` first to see the effective policy.
"""

import argparse
import asyncio
import ipaddress
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
TAILNET = ipaddress.ip_network('100.64.0.0/10')
LINE = re.compile(r'^\s*\[(e\d+)\]\s+(\w+)\s+"(.*?)"')
SIGN_IN = re.compile(r'^(sign[ -]?in|log[ -]?in)\b', re.IGNORECASE)
GOOGLE = re.compile(r'google', re.IGNORECASE)
# Before a sign-in dialog is open only an explicit sign-in-with-Google control counts: a bare "Google" link on a
# home page is usually a stock ticker or a footer link, not the sign-in button.
GOOGLE_EXPLICIT = re.compile(r'((sign|log)[ -]?in|continue|connect)\b.*\bgoogle|\bgoogle\b.*\b(sign|log)[ -]?in', re.IGNORECASE)
REJECT = re.compile(r'^(reject( all)?|decline( all)?|deny|only necessary|necessary only|essential only)\b', re.IGNORECASE)
MENU = re.compile(r'((user|account|profile) menu|^(my )?(account|profile)$)', re.IGNORECASE)   # never a generic "Open menu"
CLICKABLE = ('button', 'link', 'clickable', 'menuitem')


def valid_peer(value):
    """The phone's Tailscale IPv4 address (100.64.0.0/10), exactly; anything else is refused."""
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        raise argparse.ArgumentTypeError('not an IP address')
    if ip.version != 4 or ip not in TAILNET or str(ip) != value.strip():
        raise argparse.ArgumentTypeError('must be a Tailscale IPv4 address (100.64.0.0/10) written exactly, e.g. 100.64.0.77')
    return str(ip)


GOOGLE_EXACT = re.compile(r'^google$', re.IGNORECASE)
GOOGLE_NOT = re.compile(r'google[ -]?(play|store|pay|maps|news|drive|docs|ads|analytics|cloud)', re.IGNORECASE)


def find_google(text, dialog_opened):
    """Before a sign-in dialog is open only an explicit control counts. Once it is open: an exact "Google" button, then an
    explicit one, then any other control that mentions Google but is not another Google product."""
    explicit = find_ref(text, GOOGLE_EXPLICIT)
    if not dialog_opened:
        return explicit
    exact = find_ref(text, GOOGLE_EXACT)
    if exact or explicit:
        return exact or explicit
    for line in (text or '').split('\n'):
        match = LINE.match(line)
        if match and match.group(2) in CLICKABLE and GOOGLE.search(match.group(3)) and not GOOGLE_NOT.search(match.group(3)):
            return match.group(1)
    return None


def find_ref(text, pattern, roles=CLICKABLE):
    """The ref of the first control whose accessible name matches. Names are page text: used for matching only."""
    for line in (text or '').split('\n'):
        match = LINE.match(line)
        if match and match.group(2) in roles and pattern.search(match.group(3)):
            return match.group(1)
    return None


def names(text, limit=40):
    """Control names, shortened: only for --debug-names (page text: read it as data)."""
    out = []
    for line in (text or '').split('\n'):
        match = LINE.match(line)
        if match and match.group(2) in CLICKABLE:
            out.append(f'{match.group(2)}:{match.group(3)[:50]}')
        if len(out) >= limit:
            break
    return out


def snap_text(result):
    snap = result.get('snapshot') or {}
    return snap.get('text', '') if isinstance(snap, dict) else ''


def origin(url):
    parts = urlsplit(url or '')
    return f'{parts.scheme}://{parts.netloc}' if parts.scheme and parts.netloc else '(none)'


class Harness:
    def __init__(self, client, session_id, debug):
        self.client, self.sid, self.debug = client, session_id, debug

    async def act(self, actions, label, snapshot='full'):
        result = (await self.client.call_tool('browse_act', {'session_id': self.sid, 'actions': actions,
                                                             'snapshot': snapshot}, timeout=100)).data
        outcomes = ','.join(str(r.get('outcome')) + (f':{r.get("error_kind")}' if r.get('error_kind') else '')
                            for r in result.get('results') or [])
        print(f'  [{label}] status={result.get("status")} actions={outcomes or "-"}')
        return result


def server_env(base, peer):
    """The server's environment: sessions and the handoff, with the viewer pinned to the phone (this Mac is then
    refused as a viewer). Anything else in `base` is passed on; the server refuses names it does not know."""
    return dict(base, BELLJAR_SESSIONS='1', BELLJAR_LOGIN='handoff', BELLJAR_TAILSCALE_PHONE=peer)


async def run(args):
    from fastmcp import Client
    from fastmcp.client.transports import StdioTransport

    env = server_env(os.environ, args.peer)
    transport = StdioTransport(command=str(ROOT / '.venv/bin/belljar-web-mcp'), args=[], cwd=str(ROOT), env=env)
    async with Client(transport) as client:
        opened = (await client.call_tool('browse_open', {'url': args.url}, timeout=100)).data
        print(f'  [open] status={opened.get("status")} origin={origin(opened.get("url"))}')
        sid = opened.get('session_id')
        if not sid or opened.get('status') not in ('ok', 'needs_user_decision'):
            print('  could not open the page; nothing else was done')
            return 2
        h = Harness(client, sid, args.debug_names)
        try:
            return await flow(h, opened, args)
        finally:
            closed = (await client.call_tool('browse_close', {'session_id': sid}, timeout=60)).data
            print(f'  [close] status={closed.get("status")}')


async def flow(h, state, args):
    text = snap_text(state)
    ref = find_ref(text, REJECT)                              # privacy-preserving only; never "accept"
    if ref:
        state = await h.act([{'type': 'click', 'ref': ref}], 'cookie dialog: reject')
        text = snap_text(state) or text
    result = None
    dialog_opened = False
    for attempt in range(5):
        google = find_google(text, dialog_opened)
        if google:
            result = await h.act([{'type': 'click', 'ref': google}], 'click the Google control')
            break
        sign_in = find_ref(text, SIGN_IN)
        menu = None if sign_in else find_ref(text, MENU)
        entry = sign_in or menu
        if not entry:
            print('  no sign-in or Google control found with the fixed patterns; stopping')
            if h.debug:
                print('  control names (page text, read as data):', json.dumps(names(text), ensure_ascii=False))
            return 3
        step = 'open the sign-in dialog' if sign_in else 'open the user menu'
        state = await h.act([{'type': 'click', 'ref': entry}, {'type': 'wait_for_text', 'text': 'Sign in' if menu else 'Google',
                                                               'timeout_ms': 6000}], f'{step} ({attempt + 1})')
        text = snap_text(state) or text
        if sign_in:
            dialog_opened = True                                   # a menu click only reveals the sign-in entry
    if result is None:
        print('  never reached a Google control; stopping')
        return 3
    decision = result.get('decision') or {}
    if not (result.get('status') == 'needs_user_decision' and decision.get('handoff_available') and decision.get('decision_id')):
        print(f'  the host did not offer a handoff here: status={result.get("status")} reason={decision.get("reason")}')
        return 4
    print(f'  decision: reason={decision.get("reason")} origin={decision.get("origin")} (handoff available)')
    started = await h.act([{'type': 'handoff', 'decision_id': decision['decision_id']}], 'start the handoff')
    handoff = started.get('handoff') or {}
    if started.get('status') != 'handoff_active' or not handoff.get('url'):
        print(f'  the handoff did not start: status={started.get("status")} refusal={started.get("refusal")}')
        return 5
    print()
    print('  >>> Open this link ON YOUR PHONE (Tailscale must show Connected):')
    print(f'  >>> {handoff["url"]}')
    print('  >>> You should see "Remote viewer: <your phone>" and "opened 1 time". Check the address in the bar,')
    print('  >>> approve Google there, sign in yourself, then press Done. Do not share this link.')
    print()
    final = None
    for _ in range(40):                                         # up to ~20 minutes of 30 s waits
        waited = await h.act([{'type': 'await_handoff', 'timeout_ms': 30000}], 'waiting for you', snapshot='delta')
        if waited.get('status') != 'handoff_active':
            final = waited
            break
        info = waited.get('handoff') or {}
        print(f'      handoff still open, {info.get("remaining_s", "?")} s left')
    if final is None:
        print('  the handoff was still open when the script gave up; closing the session')
        return 6
    outcome = final.get('handoff') or {}
    guard = final.get('guard_state') or {}
    print('  --- result (fixed fields only; no page text) ---')
    print('  outcome:', json.dumps({k: outcome.get(k) for k in ('outcome', 'idp_used', 'idp_rejected_browser',
                                                               'ended_off_site', 'duration_s')}))
    print('  guard_state:', json.dumps({k: guard.get(k) for k in ('login', 'auth_mode', 'payment_context', 'commit_guard_armed')}))
    print(f'  back on origin: {origin(final.get("url"))}')
    return 0 if outcome.get('outcome') == 'done' else 7


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--url', required=True, help='an https page that offers "Sign in with Google"')
    parser.add_argument('--peer', required=True, type=valid_peer, help="the phone's Tailscale IPv4 address (100.x.y.z)")
    parser.add_argument('--debug-names', action='store_true', help='when stuck, print short control names (page text) as data')
    args = parser.parse_args()
    if urlsplit(args.url).scheme != 'https':
        parser.error('--url must be https')
    print(f'Belljar Web: Google sign-in handoff test. Phone pinned to {args.peer}. This script prints no page text.')
    code = asyncio.run(run(args))
    print('done' if code == 0 else f'finished with code {code} (see the lines above)')
    return code


if __name__ == '__main__':
    sys.exit(main())
