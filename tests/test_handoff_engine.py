"""`TransportHandoffEngine`: the adapter between H3's `HandoffManager` and `SessionTransport.hv_*` (no Docker, no container)."""

import asyncio
from types import SimpleNamespace

import pytest

from belljar_web import guards
from belljar_web.handoff_engine import TransportHandoffEngine
from belljar_web.session import HV_STOP_WHY, SessionError

PARAMS = {'max_fps': 10, 'quality': 55, 'max_frame_bytes': 600_000, 'gesture_window_ms': 5000, 'captcha_post': [{'host': 'h', 'path_prefix': '/'}]}


class FakeTransport:
    def __init__(self, *, stop_error=None):
        self.calls = []
        self.handoff = None
        self.stop_error = stop_error
        self.on_frame = self.on_event = None

    async def hv_start(self, hid, reason, **kw):
        self.calls.append(('start', hid, reason, kw))
        self.on_frame, self.on_event = kw['on_frame'], kw['on_event']
        self.handoff = SimpleNamespace(blocked_state_changes=3)
        return {'w': 1280, 'h': 800}

    async def hv_input(self, seq, event):
        self.calls.append(('input', seq, event))

    async def hv_credit(self, n):
        self.calls.append(('credit', n))

    async def hv_refresh(self):
        self.calls.append(('refresh',))

    async def hv_allow(self, idp, main_hosts, post_hosts):
        self.calls.append(('allow', idp, tuple(main_hosts), tuple(post_hosts)))

    async def hv_stop(self, why):
        self.calls.append(('stop', why))
        if self.stop_error:
            raise self.stop_error
        return {'frames': 2}


async def test_start_passes_the_parameters_and_keeps_what_the_container_handed_over():
    transport = FakeTransport()
    engine = TransportHandoffEngine(transport)
    assert await engine.start('h1', 'captcha', PARAMS) == {'w': 1280, 'h': 800}
    kind, hid, reason, kw = transport.calls[0]
    assert (kind, hid, reason, kw['max_fps'], kw['captcha_post']) == ('start', 'h1', 'captcha', 10, PARAMS['captcha_post'])
    assert engine.viewport == {'w': 1280, 'h': 800} and engine.blocked_state_changes == 3


async def test_frames_and_events_from_the_transport_reach_recv_frame_in_order_and_close_ends_the_stream():
    transport = FakeTransport()
    engine = TransportHandoffEngine(transport)
    await engine.start('h1', 'login', PARAMS)
    transport.on_frame({'op': 'hv_frame', 'n': 1})
    transport.on_event({'op': 'hv_event', 'kind': 'nav'})
    assert (await engine.recv_frame())['n'] == 1 and (await engine.recv_frame())['kind'] == 'nav'
    engine.close()
    assert await asyncio.wait_for(engine.recv_frame(), 1) is None


async def test_input_credit_and_refresh_are_forwarded_as_they_are():
    transport = FakeTransport()
    engine = TransportHandoffEngine(transport)
    await engine.send_input('h1', 4, {'kind': 'mouse'})
    await engine.send_credit('h1', 2)
    await engine.refresh('h1')
    assert transport.calls == [('input', 4, {'kind': 'mouse'}), ('credit', 2), ('refresh',)]


async def test_allow_sends_the_hosts_of_the_code_constant_profile_and_nothing_else():
    transport = FakeTransport()
    engine = TransportHandoffEngine(transport)
    await engine.allow('h1', 'google')
    profile = guards.IDP_PROFILES['google']
    assert transport.calls == [('allow', 'google', tuple(profile['main_hosts']), tuple(profile['post_hosts']))]
    with pytest.raises(KeyError):
        await engine.allow('h1', 'someone-else')           # an unknown provider ends the handoff: only code-constant profiles exist
    assert len(transport.calls) == 1


@pytest.mark.parametrize('reason', sorted(HV_STOP_WHY))
async def test_end_passes_every_known_reason_through(reason):
    transport = FakeTransport()
    engine = TransportHandoffEngine(transport)
    assert await engine.end(reason) == {'frames': 2}
    assert transport.calls == [('stop', reason)]
    assert await engine.recv_frame() is None


async def test_end_maps_an_unknown_reason_to_session_ended_instead_of_sending_it():
    transport = FakeTransport()
    engine = TransportHandoffEngine(transport)
    await engine.end('something_new')
    assert transport.calls == [('stop', 'session_ended')]


async def test_end_of_a_session_that_is_already_gone_gives_no_summary_and_still_closes_the_stream():
    engine = TransportHandoffEngine(FakeTransport(stop_error=SessionError('gone')))
    assert await engine.end('done') is None
    assert await asyncio.wait_for(engine.recv_frame(), 1) is None


async def test_any_other_error_from_stop_is_not_swallowed():
    engine = TransportHandoffEngine(FakeTransport(stop_error=KeyError('bug')))
    with pytest.raises(KeyError):
        await engine.end('done')
    assert await asyncio.wait_for(engine.recv_frame(), 1) is None
