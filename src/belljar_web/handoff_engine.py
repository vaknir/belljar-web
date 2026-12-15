"""The `HandoffEngine` (see `handoff.py`) over a `SessionTransport`: the glue between H3's manager and H2's pipe.

`HandoffManager` speaks the abstract engine protocol; this class maps it onto `SessionTransport.hv_*`. The frames come
back through callbacks (`on_frame`, `on_event`), so they are queued in a `FrameQueue` for `recv_frame`; `close()`
ends that stream when the session dies. JPEG bytes arrive already decoded and checked by the transport.

Nothing here decides policy: which hosts an approval covers comes from `guards.IDP_PROFILES` (a code constant) and the
container re-checks it against its own table and the session's sso list.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from . import guards
from .handoff import FrameQueue
from .session import HV_STOP_WHY, SessionError, SessionTransport


class TransportHandoffEngine:
    def __init__(self, transport: SessionTransport):
        self.transport = transport
        self.queue = FrameQueue()
        self.viewport: Mapping[str, int] | None = None
        self.blocked_state_changes = 0     # unread commit-guard blocks the container handed over at the start

    # -- HandoffEngine protocol --------------------------------------------------------------------------------------

    async def start(self, hid: str, reason: str, params: Mapping[str, Any]) -> Mapping[str, Any] | None:
        self.viewport = await self.transport.hv_start(
            hid, reason, max_fps=params['max_fps'], quality=params['quality'], max_frame_bytes=params['max_frame_bytes'],
            gesture_window_ms=params['gesture_window_ms'], captcha_post=params.get('captcha_post') or (),
            on_frame=self.queue.push, on_event=self.queue.push)
        state = self.transport.handoff
        if state is not None:
            self.blocked_state_changes = state.blocked_state_changes
        return self.viewport

    async def send_input(self, hid: str, seq: int, event: Mapping[str, Any]) -> None:
        await self.transport.hv_input(seq, dict(event))

    async def send_credit(self, hid: str, n: int) -> None:
        await self.transport.hv_credit(n)

    async def refresh(self, hid: str) -> None:
        await self.transport.hv_refresh()

    async def allow(self, hid: str, idp: str) -> None:
        profile = guards.IDP_PROFILES[idp]            # a KeyError ends the handoff: only code-constant profiles exist
        await self.transport.hv_allow(idp, profile['main_hosts'], profile['post_hosts'])

    async def request_credentials(self, hid: str) -> None:
        await self.transport.hv_credentials_request()

    async def fill_credentials(self, hid: str, request_id: str, values: Mapping[str, str]) -> None:
        await self.transport.hv_credentials_fill(request_id, dict(values))

    async def recv_frame(self) -> Mapping[str, Any] | None:
        return await self.queue.recv_frame()

    async def end(self, reason: str) -> Mapping[str, Any] | None:
        """hv_stop and the container's summary. A session that is already gone has no summary (None)."""
        why = reason if reason in HV_STOP_WHY else 'session_ended'
        try:
            return await self.transport.hv_stop(why)
        except SessionError:
            return None
        finally:
            self.queue.close()

    # -- not part of the protocol ----------------------------------------------------------------------------------------

    def close(self) -> None:
        """The session ended under the handoff: the frame stream is over."""
        self.queue.close()
