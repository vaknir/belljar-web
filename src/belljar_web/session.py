"""Interactive browsing sessions: long-lived container relay plus a single-session manager.

Layering (spec §2):
- `SessionTransport` speaks the JSON-lines protocol with ONE container: public-only tunnels via
  `tunnel.Valve` (same validation as `fetch`), seq-correlated `act`/`snapshot` calls, frame
  caps, per-session budgets. It has no timers and no Docker knowledge.
- `SessionManager` owns this process's ONE session: its machine-wide slot (flocks under state/, see
  `locks.py`), second-session memory admission, the wall/idle reaper, container labels and the orphan
  sweep. One manager per MCP process; at most `slots` sessions across all processes.

Policy and snapshot semantics plug in through `SessionHooks` (see docs/design/session-seams.md):
`snapshot_fn`, `classify_fn` and `connect_guard`. `SessionTransport` alone defaults to inert placeholders
(so it can be tested without policy); `SessionManager` defaults to `default_hooks()`: strict snapshot
validation and the payment-host connect guard. Per-step guarding of actions is `session_tools.py`.

Failure model: every protocol violation, timeout or budget exhaustion terminates the whole
session (container killed and removed, slot released). Nothing is retried or resumed.
"""

import asyncio
import base64
import binascii
import contextlib
import json
import os
import re
import secrets
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from . import config, guards, locks, online
from .locks import try_lock, wait_lock
from .network import Blocked, validate_url
from .outbound import INT_LIMIT
from .private_login import REQUEST_ID, credential_offer, credential_values
from .runtime import WORK
from .session_limits import (
    ACTION_CAP_S,
    ADMISSION_WAIT_S,
    CAPABILITIES,
    CEILINGS,
    EXPIRED_ID_TTL_S,
    HANDOFF_FRAME_BYTES_CEILING,
    HANDOFF_TOTAL_WALL_CEILING_S,
    HANDOFF_WALL_FLOOR_S,
    HOST_FRAME_GRACE_S,
    HOST_FRAME_MAX_BYTES,
    MEMORY_PROBE_CONTAINER_MB,
    MEMORY_PROBE_TIMEOUT_S,
    OPEN_CAP_S,
    ORPHAN_AGE_MARGIN_S,
    PROTOCOL_VERSION,
    SESSION_OOM_SCORE_ADJ,
    STREAM_READER_LIMIT,
    HandoffLimits,
    container_limits,
    max_session_lifetime_s,
    second_session_min_available_mb,
)
from .snapshot import validate_snapshot
from .tunnel import BudgetExhausted, Valve

# After session_close + EOF the container gets this long to exit by itself before it is killed.
CLOSE_GRACE_S = 3
KILL_WAIT_S = 5
CLOSE_REPLY_S = 5

CONTAINER_PREFIX = 'belljar-web-session-'
MEMORY_PROBE_PREFIX = 'belljar-web-memprobe-'  # never the session prefix: the sweep must not mistake it
# The ONE lock of servers from before the two-slot change, in this checkout. See `SessionManager._claim_slot`.
LEGACY_LOCK_PATH = WORK / 'state/session.lock'
LABEL_NAMESPACE = 'belljar-web.'
LABEL_SESSION = LABEL_NAMESPACE + 'session'
LABEL_OWNER_PID = LABEL_NAMESPACE + 'owner-pid'
LABEL_OWNER_TOKEN = LABEL_NAMESPACE + 'owner-token'
LABEL_CREATED = LABEL_NAMESPACE + 'created'
LABEL_EXPIRES = LABEL_NAMESPACE + 'expires'
# Phylax Web was renamed Belljar. For one release the sweep also looks at session containers a Phylax build left, under
# exactly the same rules (pinned image, parseable labels, dead owner or past expiry). Nothing new is ever created with
# these names.
LEGACY_CONTAINER_PREFIX = 'phylax-web-session-'
LEGACY_LABEL_NAMESPACE = 'phylax-web.'

ERROR_KINDS = frozenset({
    'stale_ref', 'ref_changed', 'unknown_ref', 'not_visible', 'not_enabled', 'obscured', 'value_unchanged', 'navigation_limit',
    'not_editable', 'focus_changed', 'field_forbidden', 'error_page', 'option_not_found', 'text_not_found', 'no_history',
    'navigation_blocked', 'secret_in_url', 'invalid_secret_file', 'secret_not_allowed', 'timeout', 'output_limit',
    # Phase 1 only: the stub act dispatcher. Phase 3 removes the producer; the value stays valid.
    'not_implemented',
    # Failures while opening, same vocabulary as fetch's fixed phase/error categories.
    'http_error', 'rate_limited', 'browser_failure',
})
BUDGET_KINDS = frozenset({'requests', 'connections', 'wire_bytes', 'actions', 'typed_chars',
                          'secrets', 'wall'})


# ---------------------------------------------------------------------------------------------
# Errors. Phase 4 maps these to the spec's `status` values; the transport never builds results.

class SessionError(Exception):
    status = 'unavailable'


class SessionBusy(SessionError):
    status = 'session_busy'

    def __init__(self, session_id=None, why=None):
        super().__init__('A session is already open or a call is in flight')
        self.session_id = session_id  # only set when this process owns the session
        # None (a call is in flight), or why `open` refused: 'own_session', 'own_closing' (this process),
        # 'no_slot' or 'sibling_starting' (other processes). Each has its own fixed, truthful hint.
        self.why = why


class SessionNotFound(SessionError):
    status = 'session_not_found'


class SessionExpired(SessionError):
    status = 'session_expired'

    def __init__(self, reason):
        super().__init__(f'Session ended: {reason}')
        self.reason = reason


class SessionUnavailable(SessionError):
    status = 'unavailable'

    def __init__(self, reason):
        super().__init__(f'Session unavailable: {reason}')
        self.reason = reason


class SessionBudgetExhausted(SessionError):
    status = 'budget_exhausted'

    def __init__(self, kind, result=None):
        super().__init__(f'Session budget exhausted: {kind}')
        self.kind = kind
        self.result = result  # last good result frame, when one exists


class NeedsDecision(SessionError):
    status = 'needs_user_decision'

    def __init__(self, decision):
        super().__init__('A user decision is required')
        self.decision = decision


class SessionOpenFailed(SessionError):
    """The container opened but navigation failed (HTTP refusal, timeout, net error)."""

    def __init__(self, frame):
        super().__init__('Session could not open the page')
        self.frame = frame  # the failed session_opened frame: error_kind, http_status, phase, network


class FrameTooLarge(SessionError):
    status = 'invalid_request'


class HandoffActive(SessionError):
    """A human handoff is in progress: no act or snapshot may be sent (addendum 1.4)."""
    status = 'handoff_active'

    def __init__(self):
        super().__init__('A human handoff is in progress')


class HandoffStartFailed(SessionError):
    """The container could not start streaming (the session itself is still open)."""
    status = 'unavailable'
    reason = 'handoff_start_failed'


class ProtocolViolation(Exception):
    """Container sent something the protocol does not allow. Terminates the session."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


# ---------------------------------------------------------------------------------------------
# Hooks (the seams for phases 2 and 3).

def placeholder_snapshot_fn(payload):
    """Phase 1 stand-in: the container's snapshotPage() HTML under `html`. Phase 2 replaces
    this with snapshot.py's validate -> sanitize -> render -> diff."""
    return {'title': payload['title'], 'url': payload['url'], 'html': payload.get('html', ''),
            'nodes': payload['nodes'], 'truncated': payload['truncated'], 'omitted': payload['omitted']}


def allow_all_classify(action, snapshot):
    """Phase 3 stand-in. Return None to allow, or a decision dict to stop before sending."""


@dataclass(frozen=True)
class SessionHooks:
    # (container snapshot payload dict) -> host snapshot object. Runs on every opened/act_result.
    snapshot_fn: object = placeholder_snapshot_fn
    # (action dict, latest host snapshot or None) -> None | decision dict. Runs before any act
    # frame is sent; a decision raises NeedsDecision and nothing reaches the container.
    classify_fn: object = allow_all_classify
    # (hostname) -> None, or raises Blocked. Runs before the host dials a tunnel, so a denied
    # host is never contacted, including via redirect hops the browser route cannot see.
    connect_guard: object = None


def payment_connect_guard(host):
    """Host-side refusal before dialling (spec 5.1 rule 1). It sees redirect hops and subresources.
    Payment hosts are refused by name; IP literals are refused outright in session mode (real sites
    are reached by name, and a literal would skip the host lists)."""
    normalized = guards.normalize_host(host)
    if normalized is None or "." not in normalized or guards.host_category(normalized) == "payment":
        raise Blocked("Host is not allowed in session mode")


def default_hooks():
    return SessionHooks(snapshot_fn=validate_snapshot, connect_guard=payment_connect_guard)


# ---------------------------------------------------------------------------------------------
# Container -> host frame schema. Unknown ops, missing/mistyped required keys and unexpected
# values terminate the session. Unknown optional keys are dropped. Phase 3 extends these tables.

def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _str(limit):
    return lambda value: isinstance(value, str) and len(value) <= limit


def _opt(check):
    return lambda value: value is None or check(value)


def _counters(value):
    return (isinstance(value, dict) and len(value) <= 64 and
            all(isinstance(k, str) and re.fullmatch(r'[a-z_]{1,40}', k) and
                (isinstance(v, bool) or (_is_int(v) and abs(v) < INT_LIMIT)) for k, v in value.items()))


def _host_obj(value):
    return isinstance(value, dict) and isinstance(value.get('host'), str) and len(value['host']) <= 253


RESOURCE_TYPES = frozenset({'document', 'stylesheet', 'image', 'media', 'font', 'script', 'texttrack', 'xhr', 'fetch',
                            'eventsource', 'websocket', 'manifest', 'other', 'ping', 'cspviolationreport',
                            'prefetch'})
BLOCK_VIA = frozenset({'route', 'redirect', 'backstop', 'popup'})
_HOSTNAME = re.compile(r'[a-z0-9][a-z0-9._-]{0,252}\Z')


def _blocked_navigation(value):
    """{host, category, via, resource_type}: every field from a fixed vocabulary (L4)."""
    return (isinstance(value, dict) and set(value) <= {'host', 'category', 'via', 'resource_type'} and
            isinstance(value.get('host'), str) and _HOSTNAME.match(value['host']) is not None and
            value.get('category') in {None, 'payment', 'sso', 'consent'} and
            value.get('via') in BLOCK_VIA | {None} and
            value.get('resource_type') in RESOURCE_TYPES | {None})


def _popup(value):
    return (isinstance(value, dict) and set(value) <= {'host', 'followed'} and
            isinstance(value.get('host'), str) and _HOSTNAME.match(value['host']) is not None and
            isinstance(value.get('followed'), bool))


def _covered_by(value):
    return (isinstance(value, dict) and set(value) <= {'role', 'name', 'controls', 'shadow'} and
            value.get('role') in {'dialog', 'alertdialog', 'overlay'} and
            isinstance(value.get('name'), str) and len(value['name']) <= 80 and
            (value.get('controls') is None or (_is_int(value['controls']) and 0 <= value['controls'] <= 99)) and
            isinstance(value.get('shadow', False), bool))


def _snapshot(value):
    return (isinstance(value, dict) and isinstance(value.get('title'), str) and
            isinstance(value.get('url'), str) and isinstance(value.get('nodes'), list) and
            isinstance(value.get('truncated'), bool) and _is_int(value.get('omitted')) and
            len(value['nodes']) <= 1500 and isinstance(value.get('html', ''), str) and
            all(isinstance(node, dict) for node in value['nodes']))


def _error_kind(value):
    return value is None or (isinstance(value, str) and (value in ERROR_KINDS or
                             re.fullmatch(r'net::ERR_[A-Z_]{1,60}', value) is not None))


_RESULT = {
    'outcome': (lambda v: v in {'done', 'failed'}, True),
    'error_kind': (_error_kind, False),
    'navigated': (lambda v: isinstance(v, bool), True),
    'blocked_navigation': (_opt(_blocked_navigation), False),
    'blocked_state_changes': (_opt(_is_int), False),
    'login_posts': (_opt(_is_int), False),
    'covered_by': (_opt(_covered_by), False),
    'focus_shifted': (lambda v: isinstance(v, bool), False),   # `type`: the text landed in another field the page focused (a combobox popover)
    'popup': (_opt(_popup), False),
    'challenge': (lambda v: isinstance(v, bool), True),
    'url': (_str(4096), True),
    'http_status': (_opt(_is_int), False),
    'snapshot': (_snapshot, True),
    'network': (_counters, True),
    'phase': (_opt(_str(40)), False),
}
# ---- handoff frames (container -> host). docs/design/session-seams.md "Handoff frames" is the single source of truth.

HV_EVENT_KINDS = frozenset({'nav', 'popup_opened', 'popup_closed', 'popup_refused', 'blocked_navigation',
                            'credential_visible', 'idp_rejected_browser', 'allow_rejected'})
HV_STOP_WHY = frozenset({'done', 'cancelled', 'expired', 'not_opened', 'viewer_lost', 'agent_closed',
                         'listener_abuse', 'session_ended'})
HV_REASONS = frozenset({'login', 'captcha', 'sso', 'otp', 'payment'})
HV_TARGETS = frozenset({'page', 'popup'})
HID = re.compile(r'h_[A-Za-z0-9_-]{22}\Z')
_ORIGIN = re.compile(r'https://[a-z0-9][a-z0-9.-]{0,252}\Z')


def _hid(value):
    return isinstance(value, str) and HID.match(value) is not None


def _dim(value):
    return _is_int(value) and 1 <= value <= 8192


def _viewport(value):
    return isinstance(value, dict) and set(value) <= {'w', 'h'} and _dim(value.get('w')) and _dim(value.get('h'))


def _frame_meta(value):
    scale = value.get('scale') if isinstance(value, dict) else None
    return (isinstance(value, dict) and set(value) <= {'w', 'h', 'scale', 'offset_top'} and _dim(value.get('w')) and
            _dim(value.get('h')) and isinstance(scale, (int, float)) and not isinstance(scale, bool) and 0 < scale <= 16 and
            _is_int(value.get('offset_top')) and 0 <= value['offset_top'] <= 8192)


def _jpeg_b64(value):
    """Base64 of a JPEG: it must decode, start with the SOI marker and stay under the hard frame ceiling."""
    if not isinstance(value, str) or not 8 <= len(value) <= HANDOFF_FRAME_BYTES_CEILING * 4 // 3 + 8:
        return False
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return False
    return len(raw) <= HANDOFF_FRAME_BYTES_CEILING and raw[:2] == b'\xff\xd8'


_SUMMARY_INTS = ('frames', 'frame_bytes', 'inputs', 'main_commits', 'popups', 'blocked_state_changes',
                 'blocked_navigations', 'idp_cleared')


HV_ENDED_CATEGORIES = frozenset({'site', 'payment', 'other'})


def _hv_summary(value):
    # A payment handoff (protocol v5) adds `mode: "payment"` and where its main frame ended (`ended_host_category`).
    if isinstance(value, dict) and ('mode' in value or 'ended_host_category' in value):
        if value.get('mode') != 'payment' or value.get('ended_host_category') not in HV_ENDED_CATEGORIES:
            return False
        value = {k: v for k, v in value.items() if k not in {'mode', 'ended_host_category'}}
    return (isinstance(value, dict) and set(value) <= {*_SUMMARY_INTS, 'sensitive_typed', 'ended_off_site',
                                                       'idp_rejected_browser', 'commit_guard_armed', 'credential_seen'} and
            all(_is_int(value.get(k)) and value[k] >= 0 for k in _SUMMARY_INTS) and
            isinstance(value.get('sensitive_typed'), bool) and isinstance(value.get('ended_off_site', False), bool) and
            isinstance(value.get('idp_rejected_browser', False), bool) and isinstance(value.get('commit_guard_armed', False), bool)
            and isinstance(value.get('credential_seen', False), bool))


SCHEMAS = {
    'hv_started': {'hid': (_hid, True), 'viewport': (_viewport, True), 'blocked_state_changes': (_opt(_is_int), False)},
    'hv_frame': {'hid': (_hid, True), 'n': (lambda v: _is_int(v) and v >= 1, True),
                 'target': (lambda v: v in HV_TARGETS, True), 'jpeg_b64': (_jpeg_b64, True),
                 'meta': (_frame_meta, True)},
    'hv_event': {'hid': (_hid, True), 'kind': (lambda v: v in HV_EVENT_KINDS, True),
                 'origin': (lambda v: isinstance(v, str) and _ORIGIN.match(v) is not None, False),
                 'host': (lambda v: isinstance(v, str) and _HOSTNAME.match(v) is not None, False)},
    'hv_credentials': {'hid': (_hid, True), 'status': (lambda v: v in {'offer', 'filled', 'refused'}, True),
                       'request_id': (lambda v: isinstance(v, str) and REQUEST_ID.fullmatch(v) is not None, False),
                       'origin': (lambda v: isinstance(v, str) and _ORIGIN.fullmatch(v) is not None, False),
                       'fields': (lambda v: isinstance(v, list) and 1 <= len(v) <= 2
                                  and all(f in ('username', 'password') for f in v) and len(set(v)) == len(v), False)},
    'hv_stopped': {'hid': (_hid, True), 'why': (lambda v: v in {'stop', 'start_failed'}, True),
                   'summary': (_hv_summary, True)},
    'session_opened': {**_RESULT, 'refusal': (lambda v: isinstance(v, str) and v in (
        'challenge', 'auth_requested', 'plain_text', 'html', 'unspecified'), False)},
    'act_result': {'seq': (_is_int, True), **_RESULT},
    'session_closed': {'network': (_counters, True)},
    'budget_exhausted': {'kind': (lambda v: v in BUDGET_KINDS, True)},
}
HV_CONTAINER_OPS = frozenset({'hv_started', 'hv_frame', 'hv_event', 'hv_stopped', 'hv_credentials'})
CONTAINER_OPS = frozenset({'ready', 'open', 'data', 'close', 'error', *SCHEMAS})


def validate_frame(message):
    """Return a cleaned copy of a session-level frame or raise ProtocolViolation."""
    schema = SCHEMAS[message['op']]
    cleaned = {'op': message['op']}
    for key, (check, required) in schema.items():
        if key not in message:
            if required:
                raise ProtocolViolation(f'schema:{message["op"]}.{key}')
            continue
        if not check(message[key]):
            raise ProtocolViolation(f'schema:{message["op"]}.{key}')
        cleaned[key] = message[key]
    if message['op'] == 'hv_credentials' and cleaned['status'] == 'offer':
        offer = {k: v for k, v in cleaned.items() if k not in {'op', 'hid', 'status'}}
        if credential_offer(offer) is None:
            raise ProtocolViolation('schema:hv_credentials.offer')
    return cleaned


# ---------------------------------------------------------------------------------------------

class HandoffState:
    """Host-side state of ONE handoff on the pipe (the manager of the viewer lives in handoff.py, H3)."""

    def __init__(self, hid, reason, *, max_frame_bytes, on_frame, on_event):
        loop = asyncio.get_running_loop()
        self.hid, self.reason, self.max_frame_bytes = hid, reason, max_frame_bytes
        self.on_frame, self.on_event = on_frame, on_event
        self.phase = 'starting'          # starting -> active -> stopping -> ended
        self.viewport = None
        self.blocked_state_changes = 0   # unread commit-guard blocks the container handed over at the start
        self.frames = 0
        self.frame_bytes = 0
        self.last_n = 0
        self.last_seq = 0
        self.summary = None
        self.failed = False
        self.started = loop.create_future()
        self.stopped = loop.create_future()

    @property
    def live(self):
        return self.phase in {'starting', 'active', 'stopping'}

    def fail(self, error):
        self.phase = 'ended'
        for future in (self.started, self.stopped):
            if not future.done():
                future.set_exception(error)
                future.exception()  # mark retrieved: nobody may be waiting any more


HV_START_WAIT_S = 20
HV_STOP_WAIT_S = 15
HV_INPUT_MAX_BYTES = 2_048


class SessionTransport:
    """One container, one JSON-lines pipe. See module docstring."""

    def __init__(self, proc, *, limits=None, hooks=None, connect=None, on_end=None):
        self.proc = proc
        self.limits = limits or config.session_limits()
        self.hooks = hooks or SessionHooks()
        self._on_end = on_end
        self._send_lock = asyncio.Lock()
        # Late-bound so tests can patch online.open_public_connection (same as run_transport).
        self._connector = online.BrowserConnector() if connect is None else None
        connect = connect if connect is not None else self._connector
        self.mux = Valve(self._send, connect, wire_limit=self.limits.wire_bytes,
                             connection_limit=self.limits.connections,
                             concurrent_limit=self.limits.concurrent_tunnels,
                             host_filter=self.hooks.connect_guard,
                             on_exhausted=lambda kind: self._schedule_terminate('budget:' + kind))
        self.state = 'new'  # new -> starting -> open -> closing -> ended
        self.end_reason = None
        self.exhausted_kind = None
        self.network = {}
        self.last_snapshot = None
        self.counts = {'actions': 0, 'typed_chars': 0, 'secrets': 0}
        self.seq = 0
        self.http_status = None
        self.startup_ms = None
        self._started = time.monotonic()
        self._pending = None  # (kind, seq, future)
        self._pump_task = None
        self._ready = False
        self.requested_caps = list(CAPABILITIES)
        self.capabilities: frozenset = frozenset()   # what the container granted in `ready` (protocol v5)
        self._ending = None
        self._background = None
        self._handoff = None
        self.handoff_frame_bytes = 0

    # -- wire ---------------------------------------------------------------------------------

    async def _send(self, message):
        data = json.dumps(message, separators=(',', ':')).encode() + b'\n'
        if len(data) > HOST_FRAME_MAX_BYTES:
            raise FrameTooLarge('Host frame exceeds the container line cap')
        if self._ending is not None:
            raise SessionUnavailable(self.end_reason or 'ended')
        async with self._send_lock:
            try:
                self.proc.stdin.write(data)
                await self.proc.stdin.drain()
            except (BrokenPipeError, ConnectionError, OSError) as exc:
                # Scheduled, not awaited: _terminate waits for tunnel tasks, and a tunnel task
                # may be the caller of this very method.
                self._schedule_terminate('container_exited')
                raise SessionUnavailable('container_exited') from exc

    def _schedule_terminate(self, reason):
        if self._ending is None:
            self._background = asyncio.ensure_future(self._terminate(reason))

    async def _pump(self):
        try:
            while True:
                try:
                    line = await self.proc.stdout.readline()
                except (ValueError, asyncio.LimitOverrunError):
                    raise ProtocolViolation('frame_too_large') from None
                if not line:
                    raise ProtocolViolation('container_exited' if self.state != 'closing' else 'closed')
                await self._dispatch(json.loads(line))
        except ProtocolViolation as exc:
            await self._terminate(exc.reason)
        except BudgetExhausted as exc:
            await self._terminate('budget:' + exc.kind)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - any parse/shape error means "do not trust this container"
            await self._terminate('protocol')

    async def _dispatch(self, message):
        if not isinstance(message, dict) or message.get('op') not in CONTAINER_OPS:
            raise ProtocolViolation('unknown_op')
        op = message['op']
        if await self.mux.handle(message):
            return
        if op == 'ready':
            if self._ready:
                raise ProtocolViolation('duplicate_ready')
            # Protocol v5: the container says which version it speaks and echoes the capabilities it granted. Anything else is
            # an image older (or newer) than this server: refused before a single page is trusted.
            if message.get('v') != PROTOCOL_VERSION or message.get('capabilities') != self.requested_caps:
                raise ProtocolViolation('protocol_mismatch')
            self.capabilities = frozenset(self.requested_caps)
            self._ready = True
            self.startup_ms = round((time.monotonic() - self._started) * 1000, 2)
            return
        if op == 'error':
            # An error BEFORE `ready` is the container refusing the start request we built ourselves: the usual cause is an image older than
            # this server (a different protocol version). It gets its own reason so the tool can say "rebuild the image".
            raise ProtocolViolation('container_error' if self._ready else 'protocol_mismatch')
        if op in HV_CONTAINER_OPS:
            await self._dispatch_handoff(message)
            return
        frame = validate_frame(message)
        if op == 'budget_exhausted':
            self.exhausted_kind = frame['kind']
            raise ProtocolViolation('budget:' + frame['kind'])
        if op == 'session_closed':
            self.network = frame['network']
            if self.state == 'closing' and self._pending and self._pending[0] == 'close':
                self._resolve(frame)
                return
            raise ProtocolViolation('container_closed')
        kind = 'open' if op == 'session_opened' else 'act'
        if self._pending is None or self._pending[0] != kind:
            raise ProtocolViolation('unsolicited_' + op)
        if kind == 'act' and frame['seq'] != self._pending[1]:
            raise ProtocolViolation('seq_mismatch')
        self._resolve(frame)

    async def _dispatch_handoff(self, message):
        """Unsolicited handoff frames: outside seq correlation, but never outside an active handoff."""
        frame = validate_frame(message)
        state, op = self._handoff, frame['op']
        if state is None or not state.live or frame['hid'] != state.hid:
            raise ProtocolViolation('hv_unsolicited')
        if op == 'hv_started':
            if state.phase != 'starting':
                raise ProtocolViolation('hv_unsolicited')
            state.viewport = frame['viewport']
            state.blocked_state_changes = frame.get('blocked_state_changes') or 0
            state.phase = 'active'
            if not state.started.done():
                state.started.set_result(state.viewport)
            return
        if op == 'hv_stopped':
            state.summary = frame['summary']
            if state.phase == 'starting':       # the container could not start streaming
                state.failed = True
                if not state.started.done():
                    state.started.set_result(None)
            state.phase = 'ended'
            if not state.stopped.done():
                state.stopped.set_result((frame['why'], frame['summary']))
            return
        if state.phase not in {'active', 'stopping'}:
            raise ProtocolViolation('hv_unsolicited')
        if op == 'hv_frame':
            jpeg = base64.b64decode(frame.pop('jpeg_b64'))
            if len(jpeg) > state.max_frame_bytes:
                raise ProtocolViolation('hv_frame_too_large')
            if frame['n'] <= state.last_n:
                raise ProtocolViolation('hv_frame_order')
            state.last_n = frame['n']
            state.frames += 1
            state.frame_bytes += len(jpeg)
            self.handoff_frame_bytes += len(jpeg)
            frame['jpeg'] = jpeg
        callback = state.on_frame if op == 'hv_frame' else state.on_event
        if callback is not None:
            with contextlib.suppress(Exception):  # a viewer bug must not end the session
                result = callback(frame)
                if asyncio.iscoroutine(result):
                    await result

    def _resolve(self, frame):
        _, _, future = self._pending
        self._pending = None
        if not future.done():
            future.set_result(frame)

    async def _terminate(self, reason):
        """Idempotent. Kills the process, fails the in-flight call, notifies the owner once."""
        if self._ending is not None:
            return await asyncio.shield(self._ending)
        self._ending = asyncio.ensure_future(self._do_terminate(reason))
        return await asyncio.shield(self._ending)

    async def _do_terminate(self, reason):
        self.end_reason = reason
        self.state = 'ended'
        if reason.startswith('budget:'):
            self.exhausted_kind = reason.split(':', 1)[1]
        if self._pending is not None:
            future = self._pending[2]
            self._pending = None
            if not future.done():
                future.set_exception(self._error_for(reason))
                future.exception()  # mark retrieved: the awaiter may already be gone
        if self._handoff is not None and self._handoff.live:
            self._handoff.fail(self._error_for(reason))
        if self._pump_task is not None and self._pump_task is not asyncio.current_task():
            self._pump_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._pump_task
        if reason != 'closed':
            # Not a polite close: do not give a misbehaving container time. Killing the `docker
            # run` client also closes its stdin, so the container sees EOF and exits (§2.1 a);
            # the manager force-removes it regardless.
            with contextlib.suppress(ProcessLookupError, Exception):
                self.proc.kill()
        with contextlib.suppress(Exception):
            self.proc.stdin.close()  # EOF is the container's own shutdown signal (§2.1 a)
        if reason == 'closed':
            with contextlib.suppress(TimeoutError, Exception):
                await asyncio.wait_for(self.proc.wait(), CLOSE_GRACE_S)
        if self.proc.returncode is None:
            with contextlib.suppress(ProcessLookupError, Exception):
                self.proc.kill()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self.proc.wait(), KILL_WAIT_S)
        try:
            await self.mux.aclose()
        finally:
            if self._connector is not None:
                await self._connector.aclose()
        if self._on_end:
            with contextlib.suppress(Exception):
                await self._on_end(reason)

    @staticmethod
    def _error_for(reason):
        if reason.startswith('budget:'):
            return SessionBudgetExhausted(reason.split(':', 1)[1])
        if reason in {'idle', 'wall'}:
            return SessionExpired(reason)
        return SessionUnavailable(reason)

    async def _call(self, kind, seq, frame, timeout):
        future = asyncio.get_running_loop().create_future()
        self._pending = (kind, seq, future)
        try:
            await self._send(frame)
        except BaseException:
            if self._pending and self._pending[2] is future:
                self._pending = None
            raise
        try:
            return await asyncio.wait_for(asyncio.shield(future), timeout)
        except TimeoutError:
            await self._terminate('frame_timeout')
            raise SessionUnavailable('frame_timeout') from None
        except SessionError:
            # The call failed because the session is being torn down: do not return to the
            # caller until the container is actually dead.
            if self._ending is not None:
                await asyncio.shield(self._ending)
            raise

    # -- public API ---------------------------------------------------------------------------

    async def start(self, url, *, site=None, deny_hosts=None, handoff=False, connection_cookies=None, snapshot_v3=False, read_only=False):
        """Send session_start and wait for session_opened. Returns the opened result frame.

        ``handoff`` adds ``"handoff": true`` to the frame (with the handoff on only); off, the frame is unchanged.
        ``snapshot_v3`` (BELLJAR_SNAPSHOT_V3) adds ``"snapshot": "v3"``: the container adds layout marks to every snapshot. An
        image without v3 ignores the field and keeps sending v2, which the host renders exactly as before."""
        if self.state != 'new':
            raise SessionUnavailable('already_started')
        self.state = 'starting'
        self._pump_task = asyncio.create_task(self._pump())
        # The Public Suffix List rules below the site (guards.site_suffixes): the container's same-site test excludes them, so that
        # every hop, link click and redirect is judged by the registrable domain exactly (docs/design/session-navigate-and-lifetime.md).
        # Sent only when there are any (most sites have none): the container reads an absent list as empty.
        suffixes = list(guards.site_suffixes(site)) if site else []
        if read_only:
            self.requested_caps.append('research_only')
        frame = {'op': 'session_start', 'v': PROTOCOL_VERSION, 'capabilities': self.requested_caps, 'url': url, 'site': site,
                 'deny_hosts': deny_hosts or {'payment': [], 'sso': [], 'consent': []},
                 'limits': container_limits(self.limits)}
        if suffixes:
            frame['site_suffixes'] = suffixes
        if handoff:
            frame['handoff'] = True
        if config.settings().adaptive_ready:
            frame['adaptive_ready'] = True
        if snapshot_v3:
            frame['snapshot'] = 'v3'
        if connection_cookies:
            frame['connection_cookies'] = connection_cookies
        result = await self._call('open', 0, frame, OPEN_CAP_S)
        if self.state != 'starting':
            raise SessionUnavailable('session_ended')
        self.state = 'open'
        result = await self._absorb(result)
        await self._check_container_budgets(result)
        return result

    async def _absorb(self, frame):
        """Fold a result frame into transport state; run the snapshot hook."""
        self.network = frame['network']
        self.http_status = frame.get('http_status', self.http_status)
        try:
            snapshot = self.hooks.snapshot_fn(frame['snapshot'])
        except Exception:  # noqa: BLE001 - an unvalidatable snapshot means an untrusted container
            await self._terminate('snapshot_invalid')
            raise SessionUnavailable('snapshot_invalid') from None
        self.last_snapshot = snapshot
        return {**frame, 'snapshot': snapshot}

    async def _check_container_budgets(self, result):
        if self.network.get('requests', 0) > self.limits.requests:
            await self._terminate('budget:requests')
            raise SessionBudgetExhausted('requests', result)
        if self.mux.exhausted:
            await self._terminate('budget:' + self.mux.exhausted)
            raise SessionBudgetExhausted(self.mux.exhausted, result)

    async def act(self, action, *, expect=None, settle=None, commit_guard=False, strict=False,
                  login_submit=False, post_guard=False, consent_click=False, background_ok=False):
        """Run ONE primitive action. Never queued: a second concurrent call is session_busy."""
        self._require_open()
        if not isinstance(action, dict) or not isinstance(action.get('type'), str):
            raise FrameTooLarge('Malformed action')
        decision = self.hooks.classify_fn(action, self.last_snapshot)
        if decision:
            raise NeedsDecision(decision)
        frame = {'op': 'act', 'seq': self.seq + 1, 'action': action}
        if expect is not None:
            frame['expect'] = expect
        if settle is not None:
            frame['settle'] = settle
        if commit_guard:  # container blocks every state-changing request for this action's window
            frame['commit_guard'] = True
        if post_guard:  # anonymous page: container refuses non-GET requests, beacons, pings and WebSockets for this act's window only
            frame['post_guard'] = True
            if consent_click:  # a consent banner's own control: its endpoint may carry a weak commit word such as /consent/submit
                frame['consent_click'] = True
            if background_ok:  # not a submit: a frame's background post to another site is dropped without a decision (R-S51)
                frame['background_ok'] = True
        if strict:  # container applies the 50 % box-move rule to this target
            frame['strict'] = True
        if login_submit:  # the login/OTP form's own submit: runs unguarded and ends any earlier guard
            frame['login_submit'] = True
        self._check_frame_size(frame)  # a malformed/oversized request is refused, not a budget event
        kind = action['type']
        deltas = {'actions': 1,
                  'typed_chars': len(action['text']) if kind == 'type' and isinstance(action.get('text'), str) else 0,
                  'secrets': 1 if kind == 'type_secret' else 0}
        ceilings = {'actions': self.limits.actions, 'typed_chars': self.limits.typed_chars,
                    'secrets': self.limits.secrets}
        for counter, delta in deltas.items():
            if self.counts[counter] + delta > ceilings[counter]:
                await self._terminate('budget:' + counter)
                raise SessionBudgetExhausted(counter)
        return await self._exchange(frame, count=deltas)

    async def snapshot(self):
        """Re-snapshot without acting. Does not spend the action budget."""
        self._require_open()
        return await self._exchange({'op': 'snapshot', 'seq': self.seq + 1}, count=None)

    def _require_open(self):
        if self.state in {'ended'}:
            raise self._error_for(self.end_reason or 'ended')
        if self.state != 'open':
            raise SessionUnavailable('not_open')
        if self._handoff is not None and self._handoff.live:
            raise HandoffActive()
        if self._pending is not None:
            raise SessionBusy()

    @staticmethod
    def _check_frame_size(frame):
        if len(json.dumps(frame, separators=(',', ':'))) + 1 > HOST_FRAME_MAX_BYTES:
            raise FrameTooLarge('Host frame exceeds the container line cap')

    async def _exchange(self, frame, *, count):
        self.seq = frame['seq']
        for key, delta in (count or {}).items():
            self.counts[key] += delta
        raw = await self._call('act', frame['seq'], frame, ACTION_CAP_S + HOST_FRAME_GRACE_S)
        result = await self._absorb(raw)
        await self._check_container_budgets(result)
        return result

    # -- handoff (docs/design/session-seams.md "Handoff frames") --------------------------------------------------------------

    @property
    def handoff(self):
        """The live handoff state (starting, active or stopping), or None."""
        return self._handoff if self._handoff is not None and self._handoff.live else None

    def _require_handoff(self, phase=('active',)):
        state = self.handoff
        if state is None or state.phase not in phase:
            raise SessionUnavailable('no_handoff')
        return state

    async def hv_start(self, hid, reason, *, max_fps, quality, max_frame_bytes, gesture_window_ms, captcha_post=(),
                       on_frame=None, on_event=None):
        # The mode follows the reason (protocol v5): a payment handoff needs the capability the container granted in `ready`.
        """Start streaming. Returns the viewport ``{w, h}``; ``handoff.blocked_state_changes`` holds the unread guard blocks."""
        if self.state != 'open':
            raise SessionUnavailable('not_open')
        if self._pending is not None:
            raise SessionBusy()
        if self.handoff is not None:
            raise SessionUnavailable('handoff_in_progress')
        if not _hid(hid) or reason not in HV_REASONS:
            raise FrameTooLarge('Invalid handoff start')
        mode = 'payment' if reason == 'payment' else 'auth'
        if mode == 'payment' and 'payment_handoff' not in self.capabilities:
            raise SessionUnavailable('payment_handoff_unsupported')
        frame = {'op': 'hv_start', 'hid': hid, 'reason': reason, 'mode': mode, 'max_fps': max_fps, 'quality': quality,
                 'max_frame_bytes': max_frame_bytes, 'gesture_window_ms': gesture_window_ms,
                 'captcha_post': [dict(entry) for entry in captcha_post]}
        self._check_frame_size(frame)
        state = self._handoff = HandoffState(hid, reason, max_frame_bytes=max_frame_bytes, on_frame=on_frame,
                                             on_event=on_event)
        try:
            await self._send(frame)
            viewport = await asyncio.wait_for(asyncio.shield(state.started), HV_START_WAIT_S)
        except TimeoutError:
            await self._terminate('handoff_start_timeout')
            raise SessionUnavailable('handoff_start_timeout') from None
        except BaseException:
            # The caller was cancelled (or the pipe broke) while the container may already be streaming: the host no longer
            # knows what state it is in. Ending the session is the only safe answer (as for a cancelled act); leaving the
            # handoff `starting` would wedge every later call.
            if self._handoff is state and state.live:
                await asyncio.shield(self._terminate('handoff_start_aborted'))
            if self._handoff is state and not state.live:
                self._handoff = None
            raise
        if state.failed:
            self._handoff = None
            raise HandoffStartFailed('Handoff could not start')
        return viewport

    async def hv_credit(self, n):
        state = self._require_handoff()
        if not _is_int(n) or not 1 <= n <= 2:
            raise FrameTooLarge('Invalid credit')
        await self._send({'op': 'hv_credit', 'hid': state.hid, 'n': n})

    async def hv_refresh(self):
        state = self._require_handoff()
        await self._send({'op': 'hv_refresh', 'hid': state.hid})

    async def hv_input(self, seq, ev):
        """Forward ONE validated input event. ``seq`` must be strictly increasing; the frame must stay under 2 KB."""
        state = self._require_handoff()
        if not _is_int(seq) or seq <= state.last_seq:
            raise FrameTooLarge('Input out of order')
        frame = {'op': 'hv_input', 'hid': state.hid, 'seq': seq, 'ev': ev}
        if len(json.dumps(frame, separators=(',', ':'))) + 1 > HV_INPUT_MAX_BYTES:
            raise FrameTooLarge('Input frame too large')
        state.last_seq = seq
        await self._send(frame)

    async def hv_allow(self, idp, main_hosts, post_hosts):
        """DATA ONLY (the policy is H5): the container accepts hosts that are in its own profile and in deny_hosts.sso."""
        state = self._require_handoff()
        await self._send({'op': 'hv_allow', 'hid': state.hid, 'idp': idp, 'main_hosts': list(main_hosts),
                          'post_hosts': list(post_hosts)})

    async def hv_credentials_request(self):
        state = self._require_handoff()
        await self._send({'op': 'hv_credentials_request', 'hid': state.hid})

    async def hv_credentials_fill(self, request_id, values):
        state = self._require_handoff()
        if (not isinstance(request_id, str) or not REQUEST_ID.fullmatch(request_id)
                or not isinstance(values, dict) or not values or not set(values) <= {'username', 'password'}
                or not credential_values(values, list(values))):
            raise FrameTooLarge('Invalid private fill')
        await self._send({'op': 'hv_credentials_fill', 'hid': state.hid, 'request_id': request_id, 'values': values})

    async def hv_stop(self, why):
        """End the handoff and return the container's summary. Idempotent once ended (returns the last summary)."""
        if why not in HV_STOP_WHY:
            raise FrameTooLarge('Invalid stop reason')
        state = self._handoff
        if state is None:
            raise SessionUnavailable('no_handoff')
        if not state.live:
            return state.summary
        state.phase = 'stopping'
        try:
            await self._send({'op': 'hv_stop', 'hid': state.hid, 'why': why})
            await asyncio.wait_for(asyncio.shield(state.stopped), HV_STOP_WAIT_S)
        except TimeoutError:
            await self._terminate('handoff_stop_timeout')
            raise SessionUnavailable('handoff_stop_timeout') from None
        return state.summary

    async def wall_extend(self, wall_ms):
        """Move the in-container wall timer (absolute ms). Only meaningful after a handoff: the container refuses otherwise."""
        if not _is_int(wall_ms) or not 0 < wall_ms <= HANDOFF_TOTAL_WALL_CEILING_S * 1000:
            raise FrameTooLarge('Invalid wall extension')
        await self._send({'op': 'wall_extend', 'wall_ms': wall_ms})

    async def close(self):
        """Polite close: session_close, wait for session_closed, then EOF. Idempotent."""
        if self.state == 'ended':
            return self.network
        if self.state == 'open' and self._pending is None:
            self.state = 'closing'
            try:
                await self._call('close', 0, {'op': 'session_close'}, CLOSE_REPLY_S)
            except SessionError:
                pass
        await self._terminate('closed')
        return self.network

    async def terminate(self, reason):
        await self._terminate(reason)

    def wire_summary(self):
        """Network counters in the same shape fetch reports (container counters plus host side)."""
        summary = {**self.network, 'blocked_connections': self.mux.blocked_connections,
                   'wire_bytes': self.mux.wire_bytes, 'tunnels_opened': len(self.mux.seen),
                   'tunnels_peak': self.mux.peak}
        if self.handoff_frame_bytes:  # not wire bytes, and absent unless a handoff streamed something
            summary['handoff_frame_bytes'] = self.handoff_frame_bytes
        return summary

    def remaining(self):
        return {'requests': max(0, self.limits.requests - self.network.get('requests', 0)),
                'wire_bytes': max(0, self.limits.wire_bytes - self.mux.wire_bytes),
                'connections': max(0, self.limits.connections - len(self.mux.seen)),
                'actions': max(0, self.limits.actions - self.counts['actions']),
                'typed_chars': max(0, self.limits.typed_chars - self.counts['typed_chars']),
                'secrets': max(0, self.limits.secrets - self.counts['secrets'])}


# ---------------------------------------------------------------------------------------------
# Docker plumbing (injectable for tests).

EXIT_SWEEP_S = 2


class DockerCLI:
    async def _run(self, *args, timeout=15):
        try:
            proc = await asyncio.create_subprocess_exec('docker', *args, stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        except OSError:
            return None
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), timeout)
        except TimeoutError:
            return None
        finally:  # timed out or cancelled: a CLI waiting for a stuck daemon would otherwise outlive this server
            if proc.returncode is None:
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
        return out.decode(errors='replace') if proc.returncode == 0 else None

    async def session_containers(self):
        rows = []
        for namespace, prefix in ((LABEL_NAMESPACE, CONTAINER_PREFIX), (LEGACY_LABEL_NAMESPACE, LEGACY_CONTAINER_PREFIX)):
            labels = tuple(namespace + n for n in ('owner-pid', 'created', 'expires', 'owner-token'))
            fmt = '\t'.join(['{{.ID}}', '{{.Names}}', '{{.Image}}', *('{{.Label "' + label + '"}}' for label in labels)])
            out = await self._run('ps', '-a', '--no-trunc', '--filter', f'label={namespace}session=1',
                                  '--format', fmt)
            for line in (out or '').splitlines():
                parts = line.split('\t')
                if len(parts) == 7 and parts[1].startswith(prefix):  # each name prefix only with its own labels
                    rows.append(dict(zip(('id', 'name', 'image', 'pid', 'created', 'expires', 'token'), parts)))
        return rows

    async def remove(self, ident):
        return await self._run('rm', '-f', ident) is not None

    async def available_memory_mb(self, image):
        """MemAvailable of the machine Docker runs on (on macOS: the Linux VM), or None.

        The host cannot see inside the VM, and `docker stats` leaves out the kernel and every non-container
        process. /proc/meminfo is not namespaced by Docker, so a throwaway container reads the kernel's own
        estimate. It is built by `docker_command`, so it has exactly the isolation of every other container
        here (no network, no mounts, no capabilities, read-only, unprivileged, seccomp) and runs `cat`.
        A runtime that did virtualise meminfo would report the probe's own tiny cap, which refuses.
        """
        name = MEMORY_PROBE_PREFIX + uuid.uuid4().hex
        command = online.docker_command(name, image, memory_mb=MEMORY_PROBE_CONTAINER_MB)
        command = [*command[:-1], '--entrypoint=cat', command[-1], '/proc/meminfo']
        out = None
        try:
            out = await self._run(*command[1:], timeout=MEMORY_PROBE_TIMEOUT_S)
        finally:
            if out is None:  # failed, timed out or cancelled: killing the CLI does not stop the container
                await asyncio.shield(self.remove(name))
        found = re.search(r'^MemAvailable:\s+(\d{1,12}) kB$', out or '', re.MULTILINE)
        return int(found.group(1)) // 1024 if found else None


def pid_alive(pid):
    """True if `pid` names a live process. Never signals pid <= 1 (kill(0) hits a process group)."""
    if not isinstance(pid, int) or pid <= 1:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except (OSError, OverflowError):
        return False
    return True


def plan_sweep(containers, *, now, alive=pid_alive, max_age_s=None, image=None):
    """Pure: which labelled containers are orphans? Returns [(container, reason)].

    Only containers that are provably ours are ever candidates: the name starts with
    `belljar-web-session-` (or, for one release, `phylax-web-session-`) AND, when `image` is given, they run exactly
    that pinned image. A container with
    missing or unparseable labels is SKIPPED, never removed (a label is not proof of ownership and a
    parse failure is not proof of death).

    A candidate is kept only if its owner pid is alive AND it is younger than its own `expires` label
    (clamped to the absolute session ceiling). The label is the longest that session could ever live,
    handoff extensions included (`max_session_lifetime_s`), so a live sibling's session is not touched.
    A dead owner's container goes at the next sweep; pid reuse can protect it for at most that label
    (<= 1,500 s + margin = 26 minutes).
    """
    longest = max(CEILINGS.wall_s, HANDOFF_TOTAL_WALL_CEILING_S)
    ceiling = max_age_s if max_age_s is not None else longest + ORPHAN_AGE_MARGIN_S
    doomed = []
    for container in containers:
        if not str(container.get('name', '')).startswith((CONTAINER_PREFIX, LEGACY_CONTAINER_PREFIX)):
            continue
        if image is not None and container.get('image') != image:
            continue
        try:
            pid, created = int(container['pid']), int(container['created'])
        except (ValueError, KeyError, TypeError):
            continue
        try:
            expires = int(container.get('expires') or 0)
        except ValueError:
            expires = 0
        hard_deadline = created + ceiling
        deadline = min(expires, hard_deadline) if expires > created else hard_deadline
        if now > deadline:
            doomed.append((container, 'expired'))
        elif not alive(pid):
            doomed.append((container, 'owner_dead'))
    return doomed


# ---------------------------------------------------------------------------------------------

class Session:
    """A live session as seen by the tool layer. Calls are exclusive and touch the idle timer."""

    def __init__(self, manager, session_id, transport, name, opened_at, wall_deadline, slot):
        self._manager = manager
        self.slot = slot  # this session's machine-wide slot (and anything attached to it), until the container is gone
        self.id = session_id
        self.transport = transport
        self.name = name
        self.opened_at = opened_at
        self.wall_deadline = wall_deadline
        self.last_activity = opened_at
        self.in_flight = False
        self.handoffs = 0                # handoffs begun in this session
        self.handoff_wall_used_s = 0.0   # wall time handoffs added so far
        self._handoff_since = None
        self._handoff_extend_wall = False

    # -- handoff accounting (the transport only speaks frames; the clocks live here) ----------------------------------

    def can_handoff(self):
        """None, or why not: ``handoff_limit`` (count) or ``wall_budget`` (no wall allowance left)."""
        limits = self._manager.handoff_limits
        if self.handoffs >= limits.count:
            return 'handoff_limit'
        # A ceiling already at or past HANDOFF_WALL_FLOOR_S (BELLJAR_SESSION_MAX_S) leaves no room to extend, and needs none: the
        # handoff still runs, inside the time the session has left (the caller refuses one that is too short), and adds nothing.
        if self.handoff_wall_used_s >= self._wall_room_s() and self._manager.limits.wall_s < HANDOFF_WALL_FLOOR_S:
            return 'wall_budget'
        return None

    def _wall_room_s(self):
        """Wall time handoffs may add in all: the allowance, capped at max(the ceiling, 1,500 s); never below zero."""
        return max(0.0, float(self._manager.max_lifetime_s() - self._manager.limits.wall_s))

    def begin_handoff(self, *, count: bool = True):
        """The idle timer pauses (the session counts as busy) until ``end_handoff``."""
        if self.in_flight:
            raise SessionBusy(self.id)
        if count:
            self.handoffs += 1
        self.in_flight = True
        self._handoff_since = self._manager.clock()
        self._handoff_extend_wall = bool(count)
        self._manager._touch(self)

    def cancel_handoff(self, *, count: bool = True):
        """A handoff that never started (listener or engine failure): undo ``begin_handoff`` without touching the wall."""
        if self._handoff_since is None:
            return
        self._handoff_since = None
        self._handoff_extend_wall = False
        if count:
            self.handoffs = max(0, self.handoffs - 1)
        self.in_flight = False
        self._manager._touch(self)

    async def end_handoff(self):
        """Resume the idle timer and add the handoff's duration to the wall, within the allowance and the 1,500 s ceiling.
        Returns the seconds added."""
        started, self._handoff_since = self._handoff_since, None
        extend_wall, self._handoff_extend_wall = self._handoff_extend_wall, False
        now = self._manager.clock()
        added = 0.0
        if extend_wall and started is not None:
            added = max(0.0, min(now - started, self._wall_room_s() - self.handoff_wall_used_s))
        self.in_flight = False
        self.last_activity = now
        if added > 0:
            self.handoff_wall_used_s += added
            self.wall_deadline += added
        self._manager._touch(self)
        if added > 0 and self.transport.state == 'open':
            with contextlib.suppress(SessionError):
                await self.transport.wall_extend(round((self.wall_deadline - self.opened_at) * 1000))
        return added

    def touch(self):
        """A valid call found this session: the idle timer starts again (decision D4 of
        docs/design/session-navigate-and-lifetime.md), whether or not the call then sends anything to the browser. Never while
        a call or a human step is in flight (its end restarts it), and never past the ceiling, which nothing moves."""
        if self.in_flight:
            return
        self.last_activity = self._manager.clock()
        self._manager._touch(self)

    async def _run(self, coro_fn):
        if self.in_flight:
            raise SessionBusy(self.id)
        self.in_flight = True
        self._manager._touch(self)
        try:
            return await coro_fn()
        finally:
            self.in_flight = False
            self.last_activity = self._manager.clock()
            self._manager._touch(self)

    async def act(self, action, **kwargs):
        return await self._run(lambda: self.transport.act(action, **kwargs))

    async def snapshot(self):
        return await self._run(self.transport.snapshot)

    def remaining(self):
        now = self._manager.clock()
        return {**self.transport.remaining(),
                'wall_s': max(0, round(self.wall_deadline - now)),
                'idle_s': max(0, round(self.last_activity + self._manager.limits.idle_s - now))}


class SessionManager:
    """Process-wide owner of at most one session; machine-wide admission through slot flocks."""

    def __init__(self, *, limits=None, hooks=None, docker=None, lock_path=None, legacy_lock_path=None, spawn=None,
                 clock=time.monotonic, wall_clock=time.time, alive=pid_alive, connect=None, handoff=None,
                 handoff_limits=None, admission_wait_s=ADMISSION_WAIT_S, snapshot_v3=None):
        self.limits = limits or config.session_limits()
        # With the handoff on (BELLJAR_LOGIN), session_start carries "handoff": true. Off, nothing changes.
        self.handoff = config.settings().login_handoff if handoff is None else bool(handoff)
        self.snapshot_v3 = config.settings().snapshot_v3 if snapshot_v3 is None else bool(snapshot_v3)
        self.handoff_limits = handoff_limits or HandoffLimits()
        self.hooks = hooks or default_hooks()
        self.docker = docker or DockerCLI()
        # By default the machine-wide locks live in ONE directory per OS user, whatever checkout this server runs
        # from. An explicit `lock_path` (tests) moves all of them next to it and has no old-server lock unless given.
        self._per_user = lock_path is None
        if self._per_user:
            lock_path = locks.user_lock_dir() / 'session.lock'
            legacy_lock_path = legacy_lock_path or LEGACY_LOCK_PATH
        self.lock_path = Path(lock_path)
        self.legacy_lock_path = None if legacy_lock_path is None else Path(legacy_lock_path)
        stem, suffix = self.lock_path.stem, self.lock_path.suffix
        # Always as many files as the HARD ceiling, whatever this process's own setting is, so every process counts
        # the same set.
        self.slot_paths = (self.lock_path, *(self.lock_path.with_name(f'{stem}.{n}{suffix}')
                                             for n in range(2, CEILINGS.slots + 1)))
        self.admission_path = self.lock_path.with_name(f'{stem}.admission{suffix}')
        self.human_lock_path = self.lock_path.with_name('human-step.lock')
        self.secret_requests_path = self.lock_path.with_name('secret-requests.json')
        self.admission_wait_s = admission_wait_s
        self._spawn = spawn or self._spawn_docker
        self.clock, self.wall_clock, self._alive, self._connect = clock, wall_clock, alive, connect
        self.token = secrets.token_hex(8)
        self.session = None
        self._slot = None  # held from admission until the container is gone, which outlasts `self.session`
        self._reaper = None
        self._changed = asyncio.Event()
        self._ended = {}  # id -> (reason, ended_at, network)
        self._opening = False
        self._end_listeners = []

    def add_end_listener(self, listener):
        """``listener(session_id, reason)``, called once per session, synchronously, when it ENDS for any reason:
        close, idle or wall expiry, container crash, client cancel, manager.shutdown. It is how the service
        learns that a session ended by itself and can drop plaintext secrets and per-session state (round 3)."""
        self._end_listeners.append(listener)

    @staticmethod
    async def _spawn_docker(command):
        return await asyncio.create_subprocess_exec(*command, stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
            limit=STREAM_READER_LIMIT)

    def max_lifetime_s(self):
        return max_session_lifetime_s(self.limits.wall_s, self.handoff_limits.wall_allowance_s)

    # -- machine-wide admission ---------------------------------------------------------------

    def prepare_lock_dir(self):
        """Before any lock or record in the default directory is used: it must be this user's own and private."""
        if self._per_user:
            locks.private_dir(self.lock_path.parent)

    def _claim_slot(self):
        """(lease or None, slots other holders occupy). Call only while holding the admission gate: that makes
        counting and taking one step among current servers. A process configured for fewer slots than the
        ceiling takes one only while the machine-wide count stays within ITS setting.

        An old server knows only `legacy_lock_path` and takes it exclusively. Current servers take it SHARED and
        keep it with their slot: an old server that holds it is counted as one slot, and while any current session
        of this checkout runs, an old server cannot start one (it cannot see the per-user slots, so letting it in
        could make three). On any error nothing stays locked."""
        free, spare = [], []
        try:
            for path in self.slot_paths:
                lease = try_lock(path)
                if lease is not None:
                    free.append(lease)
            occupied = len(self.slot_paths) - len(free)
            legacy = None
            if self.legacy_lock_path is not None:
                legacy = try_lock(self.legacy_lock_path, shared=True)
                if legacy is None:
                    occupied += 1
                else:
                    spare.append(legacy)
            mine = free.pop(0) if free and occupied < self.limits.slots else None
            if mine is not None and legacy is not None:
                mine.attach(spare.pop())
            return mine, occupied
        finally:
            for lease in (*free, *spare):
                lease.release()

    def _release_slot(self, slot):
        if self._slot is slot:
            self._slot = None
        slot.release()

    async def _require_memory(self, image):
        """Only for a session that would run next to another one."""
        try:
            available = await self.docker.available_memory_mb(image)
        except Exception:  # noqa: BLE001 - whatever went wrong, headroom is unproven
            available = None
        if available is None:
            raise SessionUnavailable('memory_unmeasurable')
        if available < second_session_min_available_mb(self.limits.memory_mb):
            raise SessionUnavailable('insufficient_memory')

    # -- lifecycle ----------------------------------------------------------------------------

    async def open(self, url, *, site=None, deny_hosts=None, connection_cookies=None, holds=(), read_only=False):
        """Start this process's one session. Returns (Session, opened_result).

        ``holds`` are leases the session keeps until its container is gone. The manager owns them from the
        moment of this call and releases them on every path, refusals included."""
        unclaimed = list(holds)
        try:
            validate_url(url)
            if urlsplit(url).scheme != 'https':
                raise Blocked('Online browsing requires HTTPS')
            image = online.pinned_image()
            if image is None:
                raise SessionUnavailable('image_missing')
            if self.session is not None or self._opening:
                raise SessionBusy(self.session.id if self.session else None, why='own_session')
            if self._slot is not None:
                raise SessionBusy(why='own_closing')
            self._opening = True
            try:
                # Held until the session has opened or failed. A second opener therefore measures memory only
                # once the first one's container exists and has loaded its page.
                # A lock file or directory that cannot be used (wrong type, owner or mode) is a broken installation:
                # one fixed reason, never the OSError, whose text names a local path.
                deadline = time.monotonic() + self.admission_wait_s
                while True:
                    try:
                        self.prepare_lock_dir()
                        gate = await wait_lock(self.admission_path, max(0, deadline - time.monotonic()))
                        if gate is None:
                            raise SessionBusy(why='sibling_starting')
                        try:
                            slot, occupied = self._claim_slot()
                        except BaseException:
                            gate.release()
                            raise
                    except OSError:
                        raise SessionUnavailable('lock_unavailable') from None
                    if slot is not None:
                        break
                    # A full pool must not hold up other openers or extend the admission budget.
                    gate.release()
                    remaining = deadline - time.monotonic()
                    if not config.settings().compact or remaining <= 0:
                        raise SessionBusy(why='no_slot')
                    await asyncio.sleep(min(0.2, remaining))
                try:
                    self._slot = slot
                    slot.attach(*unclaimed)
                    unclaimed = []
                    started = []
                    try:
                        await self.sweep()  # first, so a dead owner's container is gone before memory is measured
                        if occupied:
                            await self._require_memory(image)
                        return await self._open_locked(url, image, site, deny_hosts, connection_cookies,
                                                       slot, started, read_only=read_only)
                    except BaseException:
                        # Once a Session exists, its end path (`_finish`) releases the slot, AFTER removing the
                        # container: releasing here as well could free it while the container still runs.
                        if not started:
                            self._release_slot(slot)
                        raise
                finally:
                    gate.release()
            finally:
                self._opening = False
        finally:
            for lease in unclaimed:
                lease.release()

    async def _open_locked(self, url, image, site, deny_hosts, connection_cookies, slot, started, read_only=False):
        session_id = 's_' + secrets.token_urlsafe(16)  # 22 urlsafe chars
        name = CONTAINER_PREFIX + uuid.uuid4().hex
        created = int(self.wall_clock())
        labels = [f'{LABEL_SESSION}=1', f'{LABEL_OWNER_PID}={os.getpid()}',
                  f'{LABEL_OWNER_TOKEN}={self.token}', f'{LABEL_CREATED}={created}',
                  f'{LABEL_EXPIRES}={created + self.max_lifetime_s() + ORPHAN_AGE_MARGIN_S}']
        command = online.docker_command(name, image, labels=labels, memory_mb=self.limits.memory_mb,
                                        oom_score_adj=SESSION_OOM_SCORE_ADJ)
        try:
            proc = await self._spawn(command)
        except OSError:
            raise SessionUnavailable('docker_unavailable') from None
        now = self.clock()
        session = None

        async def on_end(reason):
            if session is not None:
                await self._finish(session, reason)

        transport = SessionTransport(proc, limits=self.limits, hooks=self.hooks, connect=self._connect,
                                     on_end=on_end)
        session = Session(self, session_id, transport, name, now, now + self.limits.wall_s, slot)
        started.append(session)
        self.session = session
        # Opening is a call in flight: the idle timer starts when it completes, the wall timer
        # (container start) does not wait for it.
        session.in_flight = True
        self._reaper = asyncio.create_task(self._reap(session))
        try:
            opened = await transport.start(url, site=site, deny_hosts=deny_hosts, handoff=self.handoff and not read_only, snapshot_v3=self.snapshot_v3,
                                           read_only=read_only,
                                           connection_cookies=connection_cookies)
        except BaseException:
            await transport.terminate('open_failed')
            raise
        finally:
            session.in_flight = False
        if opened['outcome'] != 'done':
            await transport.terminate('open_failed')
            raise SessionOpenFailed(opened)
        session.last_activity = self.clock()
        self._touch(session)
        return session, opened

    def _touch(self, session):
        self._changed.set()

    async def _finish(self, session, reason):
        """Run exactly once per session, after its transport has terminated."""
        if self.session is not session:
            return
        self.session = None
        if self._reaper is not None and self._reaper is not asyncio.current_task():
            self._reaper.cancel()
        self._reaper = None
        # Record the end FIRST: a caller that arrives while docker is still removing the container must
        # already hear session_expired, not session_not_found.
        self._ended[session.id] = (reason, self.clock(), session.transport.wire_summary())
        self._prune()
        for listener in list(self._end_listeners):
            with contextlib.suppress(Exception):  # a listener must never keep the container or the slot alive
                listener(session.id, reason)
        # The container normally exits by itself (--rm). Force it anyway so "gone" never depends on
        # the docker CLI process surviving, then give the slot back.
        try:
            await self.docker.remove(session.name)
        finally:
            self._release_slot(session.slot)

    def _prune(self):
        cutoff = self.clock() - EXPIRED_ID_TTL_S
        for ident in [i for i, (_, at, _) in self._ended.items() if at < cutoff]:
            del self._ended[ident]

    async def _reap(self, session):
        """Wall and idle timers. Exits when the session ends."""
        while True:
            now = self.clock()
            wall_left = session.wall_deadline - now
            idle_left = (float('inf') if session.in_flight
                         else session.last_activity + self.limits.idle_s - now)
            wait = min(wall_left, idle_left)
            if wait <= 0:
                await session.transport.terminate('wall' if wall_left <= 0 else 'idle')
                return
            self._changed.clear()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._changed.wait(), wait)

    # -- lookup / close -----------------------------------------------------------------------

    def get(self, session_id):
        self._prune()
        if self.session is not None and self.session.id == session_id:
            return self.session
        if session_id in self._ended:
            reason = self._ended[session_id][0]
            raise SessionExpired(reason)
        raise SessionNotFound(session_id)

    async def close(self, session_id):
        """Idempotent. Returns {'network', 'already_expired'}; raises SessionNotFound if unknown."""
        self._prune()
        if self.session is not None and self.session.id == session_id:
            session = self.session
            network = await session.transport.close()
            return {'session_id': session_id, 'network': session.transport.wire_summary() or network,
                    'already_expired': False}
        if session_id in self._ended:
            reason, _, network = self._ended[session_id]
            return {'session_id': session_id, 'network': network,
                    'already_expired': reason != 'closed'}
        raise SessionNotFound(session_id)

    async def sweep(self):
        """Remove orphaned session containers; never touches a live sibling's session."""
        image = online.pinned_image()
        if image is None:
            return []  # cannot prove a container is ours without the pinned image
        rows = await self.docker.session_containers()
        removed = []
        for container, _reason in plan_sweep(rows, now=self.wall_clock(), alive=self._alive, image=image):
            if self.session is not None and container.get('name') == self.session.name:
                continue
            if await self.docker.remove(container.get('id') or container.get('name')):
                removed.append(container.get('name'))
        return removed

    async def shutdown(self):
        """MCP exit: close the live session, then sweep our own leftovers."""
        if self.session is not None:
            await self.session.transport.terminate('shutdown')
        # Best effort and short: the next server or session sweeps too, and a client that has to kill a server waiting
        # here for a stuck daemon would leave the `docker` process behind.
        with contextlib.suppress(TimeoutError):
            async with asyncio.timeout(EXIT_SWEEP_S):
                await self.sweep()

