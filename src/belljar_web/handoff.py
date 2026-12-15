"""Human handoff manager (addendum `docs/design/session-mode-addendum-handoff-sso.md`, phase H3).

One `HandoffManager` owns ONE handoff: the capability token, the single viewer, the state machine, the input
schema and rate limits, the frame relay to the viewer, the timers and the teardown. It speaks to the container
through an abstract `HandoffEngine` (H4 wires it to `SessionTransport`) and to the viewer through a `ViewerSink`
(`handoff_server.py` wraps an aiohttp WebSocket in one). Neither the model nor a tool argument can reach anything here:
the only inputs are the engine's frames and the viewer's messages.

States (`HandoffManager.state`)::

    requested  no viewer is bound (never opened, or the bound socket dropped and only the SAME browser may re-attach)
    armed      a viewer is bound, but the arming delay is still running or the approval gate is unanswered:
               input to the page is refused, controls (Allow/Done/Cancel/+2 min) are refused until the delay ends
    active     viewer bound, arming delay over, gate answered: input is forwarded, controls work
    done / cancelled / expired   terminal; `outcome` carries the finer reason (see `OUTCOMES`)

Never put in a log line, an exception, a result or the model's view: the token, the URL, frames, input events,
coordinates, typed characters. Validation returns fixed reason codes, never a value.

Importing this module is cheap and aiohttp is imported only when a listener is started (flag-off is unchanged).
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import hmac
import json
import logging
import math
import re
import secrets
import time
import unicodedata
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

from . import config, guards
from .handoff_remote import RemoteRuntime, RemoteUnavailable
from .private_login import (
    CREDENTIAL_TTL_S,
    credential_offer,
    credential_values,
)
from .session_limits import (
    HANDOFF_BYTES_PER_S_BUDGET,
    HANDOFF_FRAME_BYTES_CEILING,
    HANDOFF_TTL_CEILING_S,
    HandoffLimits,
)

log = logging.getLogger('belljar_web.handoff')

OUTCOMES = frozenset({'done', 'cancelled', 'expired', 'not_opened', 'viewer_lost', 'agent_closed',
                      'listener_abuse', 'session_ended'})
# outcome -> terminal state
_OUTCOME_STATE = {'done': 'done', 'cancelled': 'cancelled', 'agent_closed': 'cancelled', 'listener_abuse': 'cancelled',
                  'viewer_lost': 'cancelled', 'session_ended': 'cancelled', 'expired': 'expired',
                  'not_opened': 'expired'}
TERMINAL_STATES = frozenset({'done', 'cancelled', 'expired'})
REASONS = frozenset({'login', 'captcha', 'sso', 'otp', 'payment'})
REASON_LABELS = {'login': 'Sign in', 'otp': 'Verification code', 'captcha': 'Verification (CAPTCHA)',
                 'sso': 'Google sign-in', 'payment': 'Payment'}
# What a payment handoff may show as the agent's expected amount: an ISO 4217 code and a number, nothing else. It comes
# from the agent (untrusted) and is shown in the trusted area, labelled as the agent's expectation.
EXPECTED_AMOUNT = re.compile(r'[A-Z]{3} [0-9]{1,9}(?:\.[0-9]{1,2})?\Z')
IDP_LABELS = {'google': 'Google'}
EVENT_KINDS = frozenset({'nav', 'popup_opened', 'popup_closed', 'popup_refused', 'blocked_navigation',
                         'credential_visible', 'idp_rejected_browser', 'allow_rejected'})
TARGETS = frozenset({'page', 'popup'})
KEYS = frozenset({'Enter', 'Tab', 'Backspace', 'Delete', 'Escape', 'ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight',
                  'Home', 'End', 'PageUp', 'PageDown', 'Space'})
CREDENTIAL_BANNER = 'Verification pages never need your password. This page is asking for one.'

DROP_REASONS = ('bad_shape', 'bad_kind', 'bad_coords', 'out_of_bounds', 'bad_button', 'bad_clicks', 'bad_key',
                'bad_char', 'bad_text', 'too_large', 'no_frame', 'rate', 'limit', 'coalesced', 'bad_hid', 'bad_seq',
                'not_active')


@dataclass(frozen=True)
class ViewerPolicy:
    """Viewer-facing limits that are not part of `session_limits.HandoffLimits` (code constants, tests override)."""
    arming_delay_s: float = 1.5           # Allow / Done / Cancel / +2 min work this long after the viewer attached
    hello_timeout_s: float = 5.0          # the first WS message must be a valid hello within this
    bad_request_limit: int = 20           # bad HTTP requests tolerated; the next one ends the handoff (AC 48)
    invalid_message_limit: int = 50       # malformed viewer messages tolerated before the viewer is dropped
    extend_s: int = 120                   # the viewer's "+2 min"
    events_per_s: int = 60                # sustained input rate
    event_burst: int = 120
    moved_per_s: int = 30                 # pointer moves are coalesced to this
    max_events: int = 20_000              # per handoff
    max_text_chars: int = 8_192           # per handoff
    violation_close_s: float = 5.0        # this long over a limit closes the viewer (viewer_lost)
    violation_gap_s: float = 1.0          # a quiet gap this long starts a new violation window
    text_max: int = 1_024                 # `text` (paste / IME), in UTF-16 units like the container
    wheel_clamp: int = 2_000
    event_max_bytes: int = 2_048          # the whole `hv_input` line (non-ASCII text is \\uXXXX escaped on the wire)
    credits: int = 2                      # frames in flight (container credit balance + unacked frames)
    frame_burst: int = 3                  # host-side frame rate bucket: max_fps refill, this capacity
    bytes_per_s: int = HANDOFF_BYTES_PER_S_BUDGET
    bytes_window_s: int = 5
    # How long engine.end() (hv_stop -> hv_stopped) may take. It must outlast the transport's own bound (HV_STOP_WAIT_S, 15 s,
    # after which the transport terminates the session): giving up earlier would leave a half-stopped container behind.
    stop_wait_s: float = 20.0
    offer_ttl_s: float = 120.0            # a viewer page's hello nonce is valid this long
    max_cookies: int = 16                 # browsers (cookies) that may hold page nonces before the first hello
    max_nonces: int = 4                   # page nonces one browser may hold (its oldest is dropped): a GET flood evicts itself only
    tick_s: float = 0.25                  # watcher period; 0 or less disables the background watcher
    send_timeout_s: float = 5.0           # a viewer that cannot take a message in this long is dropped
    max_msg_bytes: int = 16 * 1024        # inbound WS message cap
    invalid_frame_limit: int = 20         # bad frames from the container tolerated before the handoff ends


class HandoffError(Exception):
    """Fixed-vocabulary failure while starting a handoff (no secrets, no values)."""


class HandoffEngine(Protocol):
    """What the manager needs from the container side. H4 implements it over `SessionTransport.hv_*`.

    `recv_frame` yields container frames as dicts: `{'op': 'hv_frame', 'n', 'target', 'meta', 'jpeg' (bytes, already
    decoded and FFD8-checked) or 'jpeg_b64'}` and `{'op': 'hv_event', 'kind', 'origin'?, 'host'?}`; it may also
    yield `hv_started` (ignored) and `hv_stopped` (the container ended the handoff itself). `None` means the stream
    is over (container gone). `end` sends hv_stop and returns the hv_stopped summary, or None.
    """

    async def start(self, hid: str, reason: str, params: Mapping[str, Any]) -> Mapping[str, Any] | None: ...
    async def send_input(self, hid: str, seq: int, event: Mapping[str, Any]) -> None: ...
    async def send_credit(self, hid: str, n: int) -> None: ...
    async def refresh(self, hid: str) -> None: ...
    async def allow(self, hid: str, idp: str) -> None: ...
    async def request_credentials(self, hid: str) -> None: ...
    async def fill_credentials(self, hid: str, request_id: str, values: Mapping[str, str]) -> None: ...
    async def recv_frame(self) -> Mapping[str, Any] | None: ...
    async def end(self, reason: str) -> Mapping[str, Any] | None: ...


class FrameQueue:
    """Helper for engines that are callback based: `push` from the callback, `recv_frame` for the manager."""

    def __init__(self, max_frames: int = 32):
        self._queue: asyncio.Queue = asyncio.Queue()
        self._max_frames = max_frames
        self._pending_frames = 0

    def push(self, frame):
        if isinstance(frame, Mapping) and frame.get('op') == 'hv_frame':
            if self._pending_frames >= self._max_frames:
                return
            self._pending_frames += 1
        self._queue.put_nowait(frame)

    def close(self):
        self._queue.put_nowait(None)

    async def recv_frame(self):
        item = await self._queue.get()
        if isinstance(item, Mapping) and item.get('op') == 'hv_frame':
            self._pending_frames = max(0, self._pending_frames - 1)
        return item


class ViewerSink(Protocol):
    async def send_json(self, message: Mapping[str, Any]) -> None: ...
    async def send_bytes(self, data: bytes) -> None: ...
    async def close(self, code: int = 1000) -> None: ...


@dataclass(frozen=True)
class ApprovalGate:
    """An SSO approval the viewer must answer before page input is enabled (policy and hosts are H5's)."""
    idp: str
    destination_host: str


@dataclass(frozen=True)
class StartInfo:
    handoff_id: str
    url: str | None = field(repr=False)     # the capability URL: handle like a secret, never log it
    expires_s: int
    request_code: str | None = None         # the requesting agent's code (human_step.py): every delivery shows it


@dataclass(frozen=True)
class HandoffResult:
    handoff_id: str
    outcome: str
    state: str
    duration_s: int
    idp_used: bool
    summary: Mapping[str, Any] | None      # the container's hv_stopped.summary, host/engine only (never the model)
    stats: Mapping[str, Any]               # counts only
    fault: str | None = None               # fixed code when the container or engine misbehaved (H4 ends the session)
    confirmation_shared: bool = False      # payment: the user ticked "Share confirmation page with agent" and chose Done


# ---------------------------------------------------------------------------------------------------
# Pure helpers (table-tested)
# ---------------------------------------------------------------------------------------------------

def display_origin(origin: object) -> dict | None:
    """What the trusted bar shows for an https origin: punycode, plus the Unicode form and a tag when they differ."""
    clean = guards.origin_of(origin) if isinstance(origin, str) else None
    host = guards.origin_host(clean)
    if host is None:
        return None
    try:
        unicode_host = host.encode('ascii').decode('idna')
    except UnicodeError:
        unicode_host = None
    unusual = unicode_host is None or unicode_host != host
    return {'origin': clean, 'host': host, 'unicode': unicode_host if unusual else None, 'unusual': unusual}


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _bad_char(ch):
    return unicodedata.category(ch) in ('Cc', 'Cf', 'Cs')


def _utf16_len(text):
    return len(text.encode('utf-16-le', 'surrogatepass')) // 2


def validate_input_event(ev: object, frame: Mapping[str, int] | None, policy: ViewerPolicy = ViewerPolicy()):
    """Validate a viewer input event (addendum 1.7 plus the H0 `char` kind). Returns `(event, None)` with the normalised
    event the container understands, or `(None, reason)` with a fixed reason code. Unknown fields are refused, so a
    Ctrl/Alt/Meta flag, a right button or any extra key can never reach the container. Never raises, never echoes a value."""
    if not isinstance(ev, dict):
        return None, 'bad_shape'
    kind = ev.get('kind')
    keys = set(ev)
    if kind == 'mouse':
        etype = ev.get('type')
        if etype not in ('pressed', 'released', 'moved', 'wheel'):
            return None, 'bad_kind'
        allowed = {'kind', 'type', 'x', 'y', 'button'}
        allowed |= {'clicks'} if etype in ('pressed', 'released') else set()
        allowed |= {'dx', 'dy'} if etype == 'wheel' else set()
        if not keys <= allowed or not {'type', 'x', 'y'} <= keys:
            return None, 'bad_shape'
        x, y = ev.get('x'), ev.get('y')
        if not _is_int(x) or not _is_int(y):
            return None, 'bad_coords'
        if frame is None:
            return None, 'no_frame'
        if x < 0 or y < 0 or x >= frame['w'] or y >= frame['h']:
            return None, 'out_of_bounds'
        button = ev.get('button', 'none' if etype in ('moved', 'wheel') else 'left')
        if button not in ('left', 'none') or (etype in ('pressed', 'released') and button != 'left'):
            return None, 'bad_button'
        out = {'kind': 'mouse', 'type': etype, 'x': x, 'y': y, 'button': button}
        if etype in ('pressed', 'released'):
            clicks = ev.get('clicks', 1)
            if not _is_int(clicks) or not 1 <= clicks <= 3:
                return None, 'bad_clicks'
            out['clicks'] = clicks
        if etype == 'wheel':
            dx, dy = ev.get('dx', 0), ev.get('dy', 0)
            if not _is_int(dx) or not _is_int(dy):
                return None, 'bad_coords'
            clamp = policy.wheel_clamp
            out['dx'], out['dy'] = max(-clamp, min(clamp, dx)), max(-clamp, min(clamp, dy))
        return out, None
    if kind == 'key':
        if not keys <= {'kind', 'key', 'type', 'shift'} or not {'key', 'type'} <= keys:
            return None, 'bad_shape'      # a ctrl/alt/meta field lands here
        key, etype, shift = ev.get('key'), ev.get('type'), ev.get('shift', False)
        if not isinstance(key, str) or key not in KEYS or etype not in ('down', 'up'):
            return None, 'bad_key'
        if not isinstance(shift, bool):
            return None, 'bad_shape'
        return {'kind': 'key', 'key': key, 'type': etype, 'shift': shift}, None
    if kind == 'char':
        if keys != {'kind', 'ch'}:
            return None, 'bad_shape'
        ch = ev.get('ch')
        if not isinstance(ch, str) or len(ch) != 1 or _bad_char(ch):
            return None, 'bad_char'
        return {'kind': 'char', 'ch': ch}, None
    if kind == 'text':
        if not keys <= {'kind', 'text', 'paste'} or 'text' not in keys:
            return None, 'bad_shape'
        text, paste = ev.get('text'), ev.get('paste', False)
        if not isinstance(text, str) or not isinstance(paste, bool):
            return None, 'bad_shape'
        limit = policy.text_max if paste else 64
        if not text or _utf16_len(text) > limit or any(_bad_char(c) for c in text):
            return None, 'bad_text'
        return {'kind': 'text', 'text': text}, None
    return None, 'bad_kind'


def _frame_size(hid, seq, event):
    """The `hv_input` line the transport will write (`SessionTransport.hv_input` measures it the same way), newline included."""
    return len(json.dumps({'op': 'hv_input', 'hid': hid, 'seq': seq, 'ev': event}, separators=(',', ':'))) + 1


class _Bucket:
    def __init__(self, rate, burst, now):
        self.rate, self.burst, self.tokens, self.stamp = float(rate), float(burst), float(burst), now

    def take(self, now):
        self.tokens = min(self.burst, self.tokens + max(0.0, now - self.stamp) * self.rate)
        self.stamp = now
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False


def _valid_meta(meta):
    if not isinstance(meta, Mapping):
        return None
    w, h, scale, top = meta.get('w'), meta.get('h'), meta.get('scale'), meta.get('offset_top', 0)
    if not (_is_int(w) and _is_int(h) and 1 <= w <= 8_192 and 1 <= h <= 8_192):
        return None
    def numeric(v, lo, hi):
        return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and lo <= v <= hi

    if not numeric(scale, 0.01, 16) or not numeric(top, 0, 20_000):
        return None
    return {'w': w, 'h': h, 'scale': scale, 'offset_top': top}


# ---------------------------------------------------------------------------------------------------
# The manager
# ---------------------------------------------------------------------------------------------------

class HandoffManager:
    def __init__(self, engine: HandoffEngine, *, reason: str, decision_origin: str,
                 limits: HandoffLimits | None = None, policy: ViewerPolicy | None = None,
                 approval: ApprovalGate | None = None, captcha_post: Sequence[Mapping[str, str]] = (),
                 max_total_s: int | None = None,
                 clock: Callable[[], float] = time.monotonic, server_factory: Callable[..., Any] | None = None,
                 remote: RemoteRuntime | None = None, private_credentials: bool | None = None,
                 request_code: str | None = None, merchant_site: str | None = None, expected_amount: str | None = None):
        if reason not in REASONS:
            raise HandoffError('bad_reason')
        if reason == 'payment':
            if not isinstance(merchant_site, str) or not merchant_site:
                raise HandoffError('bad_origin')
            if expected_amount is not None and (not isinstance(expected_amount, str) or not EXPECTED_AMOUNT.match(expected_amount)):
                raise HandoffError('bad_amount')
        elif expected_amount is not None:
            raise HandoffError('bad_amount')
        self.merchant_site = merchant_site if reason == 'payment' else None
        self.expected_amount = expected_amount
        self._share = False
        shown = display_origin(decision_origin)
        if shown is None:
            raise HandoffError('bad_origin')
        if approval is not None and approval.idp not in IDP_LABELS:
            raise HandoffError('bad_idp')
        self._engine = engine
        self.reason = reason
        self.decision = shown
        self.approval = approval
        self.request_code = request_code
        self.private_credentials = ((config.settings().handoff_credentials if private_credentials is None else private_credentials)
                                    and reason in {'login', 'sso'})
        self._credential_offer = None
        self._credential_pending = False
        self._credential_until = 0.0
        self._credential_last = -1e9
        self._credential_count = 0
        self.limits = limits or HandoffLimits()
        self.policy = policy or ViewerPolicy()
        self._captcha_post = [dict(e) for e in captcha_post]
        # The most this handoff may ever last from its start, "+2 min" included. The caller passes what is left of the
        # session's wall (minus a margin): the wall is not paused by a handoff, so an extension must never outrun it.
        ceiling = HANDOFF_TTL_CEILING_S if max_total_s is None else min(HANDOFF_TTL_CEILING_S, int(max_total_s))
        self._ceiling_s = max(self.limits.ttl_s, ceiling)
        self._clock = clock
        self._server_factory = server_factory
        self._remote = remote            # remote viewer mode (Tailscale), None = off: the listener is loopback only
        self.hid = 'h_' + secrets.token_urlsafe(16)
        self._token = secrets.token_urlsafe(32)
        self._token_bytes = self._token.encode('ascii')
        # Viewer binding (S-H1): the FIRST browser to complete hello is the only one that may ever attach. Each page load gets
        # its own cookie + single-use nonce (`_offers`: cookie -> {nonce: issued_at}); the cookie is HttpOnly, SameSite=Strict
        # and path-scoped, so a second party (another process, another browser) can never take the handoff over.
        self._offers: dict[str, dict[str, float]] = {}
        self._bind_cookie: str | None = None
        self._sink_cookie: str | None = None
        self._server = None
        # viewer
        self._sink: ViewerSink | None = None        # claimed slot (pending hello or bound)
        self._bound = False                         # hello accepted for _sink
        self._claimed_at = 0.0
        self._bound_at = 0.0
        self._detached_at: float | None = None
        self._ever_bound = False
        self._send_lock = asyncio.Lock()
        # lifecycle
        self._started_at = 0.0
        self._expires_at = 0.0
        self._engine_started = False
        self._engine_stopped = False
        self._outcome: str | None = None
        self._fault: str | None = None
        self._result: HandoffResult | None = None
        self._done = asyncio.Event()
        self._finish_task: asyncio.Task | None = None
        self._tasks: set[asyncio.Task] = set()
        self._pump_task: asyncio.Task | None = None
        self._watch_task: asyncio.Task | None = None
        self._approved = False
        self.idp_used = False
        self._summary = None
        self._active_sent = False
        # input
        self._seq_in = 0
        self._seq_out = 0
        self._bucket = _Bucket(self.policy.events_per_s, self.policy.event_burst, 0.0)
        self._last_moved = -1e9
        self._violation_since: float | None = None
        self._violation_last = -1e9
        self._events_total = 0
        self._text_chars = 0
        self._invalid_messages = 0
        self._strikes = 0
        # frames
        self._meta: dict | None = None
        self._credits = 0                            # balance we believe the container holds
        self._in_flight: set[int] = set()            # frame numbers sent to the viewer and not yet acked
        self._frame_bucket = _Bucket(self.limits.max_fps, self.policy.frame_burst, 0.0)
        self._bytes_window: deque[tuple[float, int]] = deque()
        self._invalid_frames = 0
        self.current = dict(self.decision)
        self.stats: dict[str, Any] = {
            'frames': 0, 'frame_bytes': 0, 'frames_dropped': dict.fromkeys(('size', 'invalid', 'rate', 'bytes', 'no_viewer', 'inflight'), 0),
            'inputs': dict.fromkeys(('mouse', 'key', 'char', 'text'), 0), 'inputs_dropped': dict.fromkeys(DROP_REASONS, 0),
            'events': 0, 'strikes': 0, 'viewers': 0, 'opens': 0}

    # ------------------------------------------------------------------ public surface (H4)

    @property
    def state(self) -> str:
        if self._outcome is not None:
            return _OUTCOME_STATE[self._outcome]
        if not self._bound:
            return 'requested'
        if self._clock() < self._bound_at + self.policy.arming_delay_s or not self._gate_open():
            return 'armed'
        return 'active'

    @property
    def outcome(self) -> str | None:
        return self._outcome

    @property
    def finished(self) -> bool:
        return self._outcome is not None

    @property
    def result(self) -> HandoffResult | None:
        return self._result

    def remaining_s(self) -> int:
        if self._outcome is not None:
            return 0
        return max(0, math.ceil(self._expires_at - self._clock()))

    def on_merchant(self) -> bool:
        """Payment: is the page the user sees now on the merchant's site (the session's registrable site)?"""
        current = self.current
        if self.merchant_site is None or current is None:
            return False
        host = str(current.get('host') or '').lower()
        origin = current.get('origin', '')
        default_port = origin.count(':') == 1 or origin.endswith(':443')   # https://host or https://host:443 only
        # The exact registrable domain (guards.host_in_site): a name under a Public Suffix List rule below it is not the merchant.
        return origin.startswith('https://') and default_port and guards.host_in_site(host, self.merchant_site)

    def status(self) -> dict:
        """What the MODEL may see while the handoff runs: nothing but this (addendum 1.3). The detailed `state` stays host-side."""
        return {'state': 'ended' if self.finished else 'active', 'remaining_s': self.remaining_s()}

    async def start(self) -> StartInfo:
        """Bring the listener up, send hv_start and arm the timers. Raises `HandoffError` with nothing left running."""
        if self._started_at:
            raise HandoffError('already_started')
        now = self._clock()
        self._started_at = now
        self._expires_at = now + self.limits.ttl_s
        self._bucket = _Bucket(self.policy.events_per_s, self.policy.event_burst, now)
        self._frame_bucket = _Bucket(self.limits.max_fps, self.policy.frame_burst, now)
        url = None
        try:
            if self._server_factory is not None:
                self._server = self._server_factory(self)
            else:
                self._server = _default_server_factory()(self, remote=self._remote)
            base = await self._server.start()
            url = f'{base}/h/{self._token}'
        except HandoffError:
            raise
        except RemoteUnavailable:             # nothing is bound (both sockets or none); fixed code, no detail
            await self._stop_server()
            raise HandoffError('remote_unavailable') from None
        except BaseException as error:        # a cancelled start must not leave the port bound either
            await self._stop_server()
            if not isinstance(error, Exception):
                raise
            log.warning('handoff %s listener failed: %s', self.hid, type(error).__name__)
            raise HandoffError('listener_failed') from error
        try:
            await self._engine.start(self.hid, self.reason, {
                'max_fps': self.limits.max_fps, 'quality': self.limits.quality,
                'max_frame_bytes': min(self.limits.max_frame_bytes, HANDOFF_FRAME_BYTES_CEILING),
                'gesture_window_ms': self.limits.gesture_window_ms, 'captcha_post': list(self._captcha_post)})
        except BaseException as error:        # incl. cancellation (the tool call was dropped while hv_start was in flight)
            await self._stop_server()
            if not isinstance(error, Exception):
                raise
            log.warning('handoff %s start failed: %s', self.hid, type(error).__name__)
            raise HandoffError('engine_start_failed') from error
        self._engine_started = True
        # No credits yet: frames would stream over the pipe with nobody to look at them. The first hello grants them.
        self._pump_task = self._spawn(self._pump())
        if self.policy.tick_s > 0:
            self._watch_task = self._spawn(self._watch())
        log.info('handoff %s started reason=%s origin=%s', self.hid, self.reason, self.decision['origin'])
        return StartInfo(self.hid, url, self.limits.ttl_s, self.request_code)

    async def wait(self, timeout_s: float | None = None) -> HandoffResult | None:
        """The result once the handoff has ended and been torn down, or None after `timeout_s`."""
        try:
            await asyncio.wait_for(self._done.wait(), timeout_s)
        except TimeoutError:
            return None
        return self._result

    async def end(self, outcome: str = 'agent_closed', *, fault: str | None = None) -> HandoffResult:
        """End the handoff from the host side (`browse_close`, session expiry or budget) and wait for the teardown."""
        if outcome not in OUTCOMES:
            raise HandoffError('bad_outcome')
        self._request_finish(outcome, fault=fault)
        await self._done.wait()
        assert self._result is not None
        return self._result

    async def tick(self) -> None:
        """Evaluate every deadline against the clock. The background watcher calls it; tests call it with a fake clock."""
        if self._outcome is not None or not self._started_at:
            return
        now = self._clock()
        sink = self._sink
        if sink is not None and not self._bound and now - self._claimed_at >= self.policy.hello_timeout_s:
            self._sink = None
            self._offers.pop(self._sink_cookie or '', None)      # a socket that never said hello needs a fresh page load to retry
            await self._close_sink(sink, 4408)
        if now >= self._expires_at:
            self._request_finish('expired')
        elif not self._ever_bound and now >= self._started_at + self.limits.open_s:
            self._request_finish('not_opened')
        elif self._ever_bound and not self._bound and self._detached_at is not None \
                and now >= self._detached_at + self.limits.viewer_lost_s:
            self._request_finish('viewer_lost')
        elif self._bound and not self._active_sent and self._sink is not None and self.state == 'active':
            await self._send(self._sink, self._state_message())     # the arming delay is over: input is enabled now

    # ------------------------------------------------------------------ server-facing (token, nonce, viewer slot)

    def check_token(self, candidate: str) -> bool:
        """Constant-time token comparison. A finished handoff matches nothing (the token is revoked)."""
        if self._outcome is not None or not isinstance(candidate, str):
            return False
        try:
            return hmac.compare_digest(candidate.encode('ascii'), self._token_bytes)
        except UnicodeEncodeError:
            return False

    def note_remote_rejected(self) -> None:
        """One more peer that the remote policy refused: an aggregate counter only (never the address)."""
        self.stats['remote_rejected'] = self.stats.get('remote_rejected', 0) + 1

    def strike(self) -> None:
        """Count one bad HTTP request. The one after `bad_request_limit` ends the handoff (`listener_abuse`)."""
        if self._outcome is not None:
            return
        self._strikes += 1
        self.stats['strikes'] = self._strikes
        if self._strikes > self.policy.bad_request_limit:
            self._request_finish('listener_abuse')

    def viewer_busy(self) -> bool:
        return self._sink is not None

    def _match(self, candidate, known) -> str | None:
        """The entry of `known` equal to `candidate` in constant time (every pair is always compared). `candidate` may be one
        string or several (a browser holding two `hv` cookies sends both): any of them may match."""
        candidates = [candidate] if isinstance(candidate, str) else list(candidate) if isinstance(candidate, (list, tuple)) else []
        found = None
        for one in candidates:
            if not isinstance(one, str):
                continue
            try:
                probe = one.encode('ascii')
            except UnicodeEncodeError:
                continue
            for entry in known:
                if hmac.compare_digest(probe, entry.encode('ascii', 'replace')):
                    found = entry
        return found

    def open_page(self, cookie: str | Sequence[str] | None) -> tuple[str, str] | None:
        """A GET of the viewer page with a valid token. Returns `(nonce, cookie)` for the page, or None (the server answers
        409) when a viewer is already bound and this opener does not hold its cookie, or when too many browsers are already
        waiting. EVERY such attempt is counted and shown in the trusted bar: the model cannot influence that number (S-H1)."""
        if self._outcome is not None:
            return None
        self.stats['opens'] += 1
        now = self._clock()
        self._prune_offers(now)
        if self._bind_cookie is not None:
            use = self._match(cookie, [self._bind_cookie])
        else:                                       # nobody has said hello yet: the opener keeps its cookie across reloads
            use = self._match(cookie, self._offers)
            if use is None and len(self._offers) < self.policy.max_cookies:
                use = secrets.token_urlsafe(24)
        self._announce_opens()
        if use is None:
            return None
        nonce = secrets.token_urlsafe(16)
        book = self._offers.setdefault(use, {})
        book[nonce] = now
        for old in sorted(book, key=book.get)[:max(0, len(book) - self.policy.max_nonces)]:
            del book[old]                           # one browser can only evict its OWN older pages
        return nonce, use

    def _prune_offers(self, now):
        ttl = self.policy.offer_ttl_s
        for book in self._offers.values():
            for nonce in [n for n, t in book.items() if now - t > ttl]:
                del book[nonce]
        for cookie in [c for c, b in self._offers.items() if not b and c != self._bind_cookie]:
            del self._offers[cookie]

    def _live_nonces(self, cookie, now):
        return [n for n, t in self._offers.get(cookie, {}).items() if now - t <= self.policy.offer_ttl_s]

    def _announce_opens(self):
        """The bound viewer learns at once that the link was opened again (a state message carries the count)."""
        sink = self._sink
        if self._bound and sink is not None:
            self._spawn(self._send(sink, self._state_message()))

    def claim_viewer(self, sink: ViewerSink, cookie: str | Sequence[str] | None = None) -> str | None:
        """Take the single viewer slot at WebSocket upgrade. Needs the browser's cookie AND a live page nonce (a socket cannot
        be opened without having loaded the page). Returns the cookie the browser must hold from now on, or None (the server
        answers 409). Before the first hello the cookie is ROTATED here (the 101 response sets the new one), so a cookie planted
        by another local origin before the bind is worthless afterwards."""
        if self._outcome is not None or self._sink is not None:
            return None
        now = self._clock()
        self._prune_offers(now)
        known = [self._bind_cookie] if self._bind_cookie is not None else list(self._offers)
        mine = self._match(cookie, known)
        if mine is None or not self._live_nonces(mine, now):
            return None
        if self._bind_cookie is None:
            fresh = secrets.token_urlsafe(24)
            self._offers[fresh] = self._offers.pop(mine)
            mine = fresh
        self._sink = sink
        self._sink_cookie = mine
        self._bound = False
        self._claimed_at = now
        return mine

    async def release_viewer(self, sink: ViewerSink) -> None:
        if sink is not self._sink:
            return
        self._sink = None
        self._sink_cookie = None
        self._credential_offer = None
        self._credential_pending = False
        was_bound, self._bound = self._bound, False
        if was_bound:
            self._detached_at = self._clock()
            self._in_flight.clear()          # the next hello restores the credit balance

    def boot_info(self) -> dict:
        """What a fresh viewer page needs to render the trusted bar (all values derived by the host)."""
        info = {'hid': self.hid, 'reason': self.reason, 'reason_label': REASON_LABELS[self.reason],
                'arming_ms': int(self.policy.arming_delay_s * 1000), 'decision': self.decision,
                'remaining_s': self.remaining_s(), 'can_extend': self._can_extend(), 'gate': None,
                'opens': self.stats['opens']}
        if self.request_code is not None:
            info['request_code'] = self.request_code     # trusted bar and private sign-in form: outside the website's frame
        if self.private_credentials:
            info['private_credentials'] = True
        if self.merchant_site is not None:
            info['payment'] = {'site': self.merchant_site, 'expected_amount': self.expected_amount}
        if self.approval is not None:
            info['gate'] = {'idp': IDP_LABELS[self.approval.idp], 'host': self.approval.destination_host,
                            'text': (f'{self.decision["host"]} wants to use {IDP_LABELS[self.approval.idp]} sign-in '
                                     f'({self.approval.destination_host}). Allow for this handoff only? '
                                     f"{IDP_LABELS[self.approval.idp]}'s cookies are deleted when you click Done. "
                                     f'Use a secondary {IDP_LABELS[self.approval.idp]} account.')}
        return info

    async def on_viewer_message(self, sink: ViewerSink, raw: str | bytes) -> None:
        """One inbound WebSocket message. Never raises for bad input: it counts and drops, or ends the handoff."""
        if sink is not self._sink or self._outcome is not None:
            return
        message = self._parse(raw)
        if message is None:
            return await self._invalid(sink, close=not self._bound)       # garbage before hello: closed at once
        kind = message.get('t')
        if not self._bound:
            if kind == 'hello':
                return await self._hello(sink, message)
            return await self._invalid(sink, close=True)
        if kind == 'in':
            return await self._on_input(message)
        if kind == 'ack':
            return await self._on_ack(sink, message)
        if kind in ('credentials_request', 'credentials_fill'):
            return await self._on_credentials(sink, message)
        if kind in ('done', 'cancel', 'extend', 'sso'):
            return await self._on_control(sink, kind, message)
        return await self._invalid(sink)

    # ------------------------------------------------------------------ viewer messages

    async def _on_credentials(self, sink, message):
        if not self.private_credentials or self.state != 'active':
            return await self._invalid(sink)
        now = self._clock()
        if message['t'] == 'credentials_request':
            if set(message) != {'t'} or now - self._credential_last < 1 or self._credential_count >= 10:
                return await self._invalid(sink)
            self._credential_last = now
            self._credential_count += 1
            self._credential_offer = None
            self._credential_pending = True
            try:
                await self._engine.request_credentials(self.hid)
            except Exception:  # noqa: BLE001 - never echo private channel exception text
                self._request_finish('session_ended', fault='engine_error')
            return
        offer, self._credential_offer = self._credential_offer, None  # burn before any await, including failed fills
        if (set(message) != {'t', 'request_id', 'values'} or offer is None or now > self._credential_until
                or self._match(message.get('request_id'), [offer['request_id']]) is None
                or not credential_values(message.get('values'), offer['fields'])):
            return await self._send(sink, {'t': 'credentials', 'status': 'refused'})
        try:
            await self._engine.fill_credentials(self.hid, offer['request_id'], message['values'])
        except Exception:  # noqa: BLE001 - credential errors must not include exception text
            self._request_finish('session_ended', fault='engine_error')

    async def _on_credential_frame(self, frame):
        if not self.private_credentials or self.state != 'active' or self._sink is None:
            return
        status = frame.get('status')
        if status == 'offer':
            if not self._credential_pending:
                return
            self._credential_pending = False
            offer = credential_offer({k: v for k, v in frame.items() if k not in {'op', 'hid', 'status'}})
            expected = self.current and self.current['origin']
            approved = (offer is not None and self._approved and self.approval is not None
                        and guards.origin_host(offer['origin']) in guards.IDP_PROFILES[self.approval.idp]['main_hosts'])
            if offer is None or (offer['origin'] != expected and not approved):
                return await self._send(self._sink, {'t': 'credentials', 'status': 'refused'})
            self._credential_offer = offer
            self._credential_until = self._clock() + CREDENTIAL_TTL_S
            return await self._send(self._sink, {'t': 'credentials', 'status': 'offer', **offer})
        if status in {'filled', 'refused'}:
            self._credential_offer = None
            self._credential_pending = False
            await self._send(self._sink, {'t': 'credentials', 'status': status})

    def _parse(self, raw):
        if not isinstance(raw, str) or len(raw.encode('utf-8', 'replace')) > self.policy.max_msg_bytes:
            return None
        try:
            message = json.loads(raw)
        except ValueError:
            return None
        return message if isinstance(message, dict) and isinstance(message.get('t'), str) else None

    async def _invalid(self, sink, *, close=False):
        self._invalid_messages += 1
        if close or self._invalid_messages > self.policy.invalid_message_limit:
            if sink is self._sink and not self._bound:
                self._sink = None
            await self._close_sink(sink, 1008)
            if self._bound and sink is self._sink:
                self._request_finish('viewer_lost')

    async def _hello(self, sink, message):
        nonce = message.get('nonce')
        now = self._clock()
        book = self._offers.get(self._sink_cookie or '', {})
        live = [n for n, t in book.items() if now - t <= self.policy.offer_ttl_s]
        found = self._match(nonce, live) if set(message) == {'t', 'nonce'} else None
        if found is not None:
            del book[found]                                # single use: a replayed hello finds no nonce
        else:
            if self._bind_cookie is None:
                self._offers.pop(self._sink_cookie or '', None)       # a failed hello burns this browser's pages
            self._sink = self._sink_cookie = None
            self.strike()
            await self._close_sink(sink, 4401)
            return
        if self._bind_cookie is None:                      # the first browser to say hello owns this handoff
            self._bind_cookie = self._sink_cookie
            self._offers = {self._bind_cookie: book}
        self._bound, self._ever_bound, self._bound_at, self._detached_at = True, True, now, None
        self._active_sent = False
        self._seq_in = 0                                   # a reloaded page starts counting again at 1 (B3)
        self._last_moved = -1e9
        self.stats['viewers'] += 1
        self._bucket = _Bucket(self.policy.events_per_s, self.policy.event_burst, now)
        self._violation_since = None
        await self._send(sink, self._state_message('ready'))
        await self._grant_credits()
        with contextlib.suppress(Exception):
            await self._engine.refresh(self.hid)     # a static page makes no frames by itself

    def _state_message(self, kind='state'):
        state = self.state
        if state == 'active':
            self._active_sent = True
        message = {'t': kind, 'state': state, 'input_enabled': state == 'active', 'remaining_s': self.remaining_s(),
                   'can_extend': self._can_extend(), 'opens': self.stats['opens'], 'gate': None if self.approval is None else
                   ('allowed' if self._approved else 'pending')}
        if kind == 'ready':
            message['hid'] = self.hid
            message['arming_ms'] = int(self.policy.arming_delay_s * 1000)
        return message

    def _gate_open(self):
        return self.approval is None or self._approved

    def _can_extend(self):
        return self._expires_at < self._started_at + self._ceiling_s

    def _controls_armed(self):
        return self._bound and self._clock() >= self._bound_at + self.policy.arming_delay_s

    async def _on_control(self, sink, kind, message):
        # Allow / Done / Cancel / +2 min, after the arming delay. There is NO client-side "trusted" flag: the server cannot
        # verify it (a script can send any JSON). What protects these controls is the arming delay and the binding to the first
        # viewer (a second party never gets a socket), and that is all this code claims.
        payment_done = kind == 'done' and self.merchant_site is not None
        expected = {'t'} | ({'allow'} if kind == 'sso' else set()) | ({'share'} if payment_done else set())
        if set(message) != expected or not self._controls_armed():
            self.stats['inputs_dropped']['not_active'] += 1
            return await self._invalid(sink)
        if payment_done:
            if not isinstance(message['share'], bool):
                return await self._invalid(sink)
            if not self.on_merchant():
                # Handback only on the merchant's site: a provider's or a bank's page is never handed to the agent.
                self.stats['done_refused'] = self.stats.get('done_refused', 0) + 1
                return await self._send(sink, {'t': 'done_refused'})
            self._share = message['share']
            return self._request_finish('done')
        if kind == 'done':
            return self._request_finish('done')
        if kind == 'cancel':
            return self._request_finish('cancelled')
        if kind == 'extend':
            if self._can_extend():
                self._expires_at = min(self._expires_at + self.policy.extend_s, self._started_at + self._ceiling_s)
            return await self._send(sink, self._state_message())
        allow = message.get('allow')
        if self.approval is None or self._approved or not isinstance(allow, bool):
            return await self._invalid(sink)
        if not allow:
            return self._request_finish('cancelled')       # "Don't allow" ends the handoff (decision for H5, see docs)
        try:
            await self._engine.allow(self.hid, self.approval.idp)
        except Exception as error:  # noqa: BLE001 - engine and listener faults end the handoff, only the type is logged
            log.warning('handoff %s allow failed: %s', self.hid, type(error).__name__)
            return self._request_finish('session_ended', fault='engine_error')
        self._approved = self.idp_used = True
        await self._send(sink, self._state_message())

    async def _on_ack(self, sink, message):
        n = message.get('n')
        if set(message) != {'t', 'n'} or not _is_int(n) or n not in self._in_flight:
            return await self._invalid(sink)       # an ack for a frame we never sent cannot mint credit
        self._in_flight.discard(n)
        await self._grant(1)

    # ------------------------------------------------------------------ input

    def _drop(self, reason):
        self.stats['inputs_dropped'][reason] += 1

    def _note_violation(self, now):
        if self._violation_since is None or now - self._violation_last > self.policy.violation_gap_s:
            self._violation_since = now
        self._violation_last = now
        if now - self._violation_since >= self.policy.violation_close_s:
            self._request_finish('viewer_lost')

    async def _on_input(self, message):
        now = self._clock()
        if self.state != 'active':
            return self._drop('not_active')           # armed (delay or gate), or detached: never forwarded
        if set(message) != {'t', 'hid', 'seq', 'ev'}:
            return self._drop('bad_shape')
        if message['hid'] != self.hid:
            return self._drop('bad_hid')
        seq = message['seq']
        if not _is_int(seq) or seq <= self._seq_in:
            return self._drop('bad_seq')              # replay or reorder
        self._seq_in = seq
        if not self._bucket.take(now):
            self._drop('rate')
            return self._note_violation(now)
        event, reason = validate_input_event(message['ev'], self._meta, self.policy)
        if event is None:
            return self._drop(reason)
        if _frame_size(self.hid, self._seq_out + 1, event) > self.policy.event_max_bytes:
            return self._drop('too_large')
        if event['kind'] == 'mouse' and event['type'] == 'moved':
            if now - self._last_moved < 1.0 / self.policy.moved_per_s:
                return self._drop('coalesced')
            self._last_moved = now
        chars = len(event.get('text', '')) + (1 if event['kind'] == 'char' else 0)
        if self._events_total >= self.policy.max_events or self._text_chars + chars > self.policy.max_text_chars:
            self._drop('limit')
            return self._note_violation(now)
        self._events_total += 1
        self._text_chars += chars
        self._seq_out += 1
        self.stats['inputs'][event['kind']] += 1
        try:
            await self._engine.send_input(self.hid, self._seq_out, event)
        except Exception as error:  # noqa: BLE001 - engine and listener faults end the handoff, only the type is logged
            log.warning('handoff %s input failed: %s', self.hid, type(error).__name__)
            self._request_finish('session_ended', fault='engine_error')

    # ------------------------------------------------------------------ container frames

    async def _pump(self):
        fault = None
        try:
            while True:
                frame = await self._engine.recv_frame()
                if frame is None:
                    break
                if await self._dispatch(frame):
                    return
        except asyncio.CancelledError:
            raise
        except Exception as error:  # noqa: BLE001 - engine and listener faults end the handoff, only the type is logged
            fault = 'engine_error'
            log.warning('handoff %s stream failed: %s', self.hid, type(error).__name__)
        self._request_finish('session_ended', fault=fault)

    async def _dispatch(self, frame) -> bool:
        """True when the handoff is over."""
        if self._outcome is not None:
            return True
        if not isinstance(frame, Mapping):
            return await self._bad_frame()
        hid = frame.get('hid', self.hid)
        if hid != self.hid:
            self._request_finish('session_ended', fault='bad_hid')
            return True
        op = frame.get('op')
        if op == 'hv_frame':
            return await self._on_frame(frame)
        if op == 'hv_event':
            await self._on_event(frame)
        elif op == 'hv_credentials':
            await self._on_credential_frame(frame)
        elif op == 'hv_stopped':
            self._engine_stopped = True
            self._summary = frame.get('summary') if isinstance(frame.get('summary'), Mapping) else None
            self._request_finish('session_ended')
            return True
        elif op != 'hv_started':
            return await self._bad_frame()
        return False

    async def _bad_frame(self):
        self._invalid_frames += 1
        self.stats['frames_dropped']['invalid'] += 1
        if self._invalid_frames > self.policy.invalid_frame_limit:
            self._request_finish('session_ended', fault='bad_frames')
            return True
        return False

    async def _on_frame(self, frame):
        self._credits = max(0, self._credits - 1)      # the container spent a credit on this frame, good or bad
        n, target = frame.get('n'), frame.get('target')
        meta = _valid_meta(frame.get('meta'))
        data = frame.get('jpeg')
        if data is None:
            try:
                data = base64.b64decode(frame.get('jpeg_b64') or '', validate=True)
            except (binascii.Error, ValueError, TypeError):
                data = None
        if not (_is_int(n) and n >= 1 and target in TARGETS and meta and isinstance(data, (bytes, bytearray))
                and bytes(data[:2]) == b'\xff\xd8'):
            finished = await self._bad_frame()
            if not finished:
                await self._grant(1)
            return finished
        if len(data) > min(self.limits.max_frame_bytes, HANDOFF_FRAME_BYTES_CEILING):
            return await self._regrant('size')
        sink = self._sink if self._bound else None
        if sink is None:                                   # nobody to show it to: no credit back until a viewer says hello
            self.stats['frames_dropped']['no_viewer'] += 1
            return False
        if len(self._in_flight) >= self.policy.credits:
            return await self._regrant('inflight')       # a container that ignores credits gets nothing more through
        now = self._clock()
        if not self._frame_bucket.take(now):
            return await self._regrant('rate')
        window = self.policy.bytes_window_s
        while self._bytes_window and now - self._bytes_window[0][0] > window:
            self._bytes_window.popleft()
        if sum(size for _, size in self._bytes_window) + len(data) > self.policy.bytes_per_s * window:
            return await self._regrant('bytes')
        self._bytes_window.append((now, len(data)))
        self._meta = {'w': meta['w'], 'h': meta['h']}
        self._in_flight.add(n)
        self.stats['frames'] += 1
        self.stats['frame_bytes'] += len(data)
        sent = await self._send(sink, {'t': 'meta', 'n': n, 'target': target, **meta}, bytes(data))
        if not sent:
            self._in_flight.discard(n)
        return False

    async def _regrant(self, why):
        self.stats['frames_dropped'][why] += 1
        await self._grant(1)
        return False

    async def _on_event(self, frame):
        kind = frame.get('kind')
        if kind not in EVENT_KINDS:
            return
        self.stats['events'] += 1
        message = {'t': 'event', 'kind': kind, 'origin': None, 'host': None, 'banner': None, 'changed': False}
        if frame.get('origin') is not None:
            message['origin'] = display_origin(frame.get('origin'))
        if frame.get('host') is not None:
            host = guards.normalize_host(frame.get('host'))
            message['host'] = display_origin(f'https://{host}') if host else None
        if kind == 'nav':
            self._credential_offer = None
            self._credential_pending = False
            self.current = message['origin']                  # None: a page we cannot name (blank, error, non-https)
            message['changed'] = self.current is None or self.current['origin'] != self.decision['origin']
            if self.merchant_site is not None:
                message['on_merchant'] = self.on_merchant()   # the viewer names the current host and warns when it is not the merchant
        if kind == 'credential_visible' and self.reason == 'captcha':
            message['banner'] = CREDENTIAL_BANNER
        if self._bound and self._sink is not None:
            await self._send(self._sink, message)

    # ------------------------------------------------------------------ credits

    async def _grant_credits(self):
        """Restore the container's credit balance to `credits` minus the frames the viewer still owes an ack for."""
        want = max(0, self.policy.credits - len(self._in_flight) - self._credits)
        if want:
            await self._grant(want)

    async def _grant(self, n):
        if not self._engine_started or self._engine_stopped or self._outcome is not None:
            return
        n = min(n, self.policy.credits - self._credits)
        while n > 0:
            step = min(2, n)
            try:
                await self._engine.send_credit(self.hid, step)
            except Exception as error:  # noqa: BLE001 - engine and listener faults end the handoff, only the type is logged
                log.warning('handoff %s credit failed: %s', self.hid, type(error).__name__)
                return self._request_finish('session_ended', fault='engine_error')
            self._credits += step
            n -= step

    # ------------------------------------------------------------------ viewer I/O

    async def _send(self, sink, message, data: bytes | None = None) -> bool:
        if sink is not self._sink:
            return False
        try:
            async with self._send_lock:
                await asyncio.wait_for(sink.send_json(message), self.policy.send_timeout_s)
                if data is not None:
                    await asyncio.wait_for(sink.send_bytes(data), self.policy.send_timeout_s)
            return True
        except Exception:  # noqa: BLE001 - a viewer that cannot take a message is dropped
            await self._viewer_failed(sink)
            return False

    async def _viewer_failed(self, sink):
        await self._close_sink(sink, 1011)
        await self.release_viewer(sink)

    @staticmethod
    async def _close_sink(sink, code):
        with contextlib.suppress(Exception):
            await asyncio.wait_for(sink.close(code), 2)

    # ------------------------------------------------------------------ end of life

    def _spawn(self, coroutine):
        task = asyncio.ensure_future(coroutine)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return task

    async def _watch(self):
        while self._outcome is None:
            await asyncio.sleep(self.policy.tick_s)
            await self.tick()

    def _request_finish(self, outcome, *, fault=None):
        """Leave `active` synchronously (nothing is forwarded after this line), then tear down in a task."""
        if self._outcome is not None:
            return
        self._outcome, self._fault = outcome, fault
        self._finish_task = self._spawn(self._finish())

    async def _finish(self):
        outcome = self._outcome
        assert outcome is not None
        sink, self._sink, self._bound = self._sink, None, False
        if sink is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(sink.send_json({'t': 'end', 'outcome': outcome}), 1)
            await self._close_sink(sink, 1000)
        await self._stop_server()                  # revokes the token and closes the port first
        for task in (self._pump_task, self._watch_task):
            if task is not None and task is not asyncio.current_task():
                task.cancel()
        if self._engine_started and not self._engine_stopped:
            try:
                summary = await asyncio.wait_for(self._engine.end(outcome), self.policy.stop_wait_s)
                self._summary = summary if isinstance(summary, Mapping) else self._summary
            except Exception as error:  # noqa: BLE001 - engine and listener faults end the handoff, only the type is logged
                self._fault = self._fault or 'engine_error'
                log.warning('handoff %s stop failed: %s', self.hid, type(error).__name__)
        for task in (self._pump_task, self._watch_task):
            if task is not None and task is not asyncio.current_task():
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task
        self._meta, self._in_flight, self._bytes_window = None, set(), deque()
        duration = max(0, round(self._clock() - self._started_at)) if self._started_at else 0
        stats = json.loads(json.dumps(self.stats))
        self._result = HandoffResult(self.hid, outcome, _OUTCOME_STATE[outcome], duration, self.idp_used,
                                     self._summary, stats, self._fault,
                                     confirmation_shared=bool(self._share and outcome == 'done'))
        log.info('handoff %s ended outcome=%s duration_s=%d frames=%d frame_bytes=%d inputs=%s dropped_inputs=%d '
                 'idp_used=%s opens=%d viewers=%d', self.hid, outcome, duration, stats['frames'], stats['frame_bytes'],
                 json.dumps(stats['inputs']), sum(stats['inputs_dropped'].values()), self.idp_used, stats['opens'],
                 stats['viewers'])
        self._done.set()

    async def _stop_server(self):
        server, self._server = self._server, None
        if server is not None:
            with contextlib.suppress(Exception):
                await server.stop()


def _default_server_factory() -> Callable[..., Any]:
    # Imported here so flag-off never loads aiohttp for this.
    from .handoff_server import HandoffServer

    return HandoffServer


__all__ = ['OUTCOMES', 'ApprovalGate', 'FrameQueue', 'HandoffEngine', 'HandoffError', 'HandoffManager',
           'HandoffResult', 'StartInfo', 'ViewerPolicy', 'ViewerSink', 'display_origin', 'validate_input_event']
