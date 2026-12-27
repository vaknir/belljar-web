import asyncio
from types import SimpleNamespace

from belljar_web import guards, handoff, secret_scrub, tunnel


async def test_ask_secret_end_handoff_never_sends_wall_extend():
    calls = []

    class FakeTransport:
        state = "open"

        async def wall_extend(self, wall_ms):
            calls.append(wall_ms)

    clock_val = [100.0]
    manager = SimpleNamespace(
        clock=lambda: clock_val[0],
        _changed=asyncio.Event(),
        max_lifetime_s=lambda: 1500,
        limits=SimpleNamespace(wall_s=600),
    )
    from belljar_web.session import Session

    live = Session(manager, "s1", FakeTransport(), "c1", 100.0, 700.0, None)
    live.begin_handoff(count=False)
    clock_val[0] = 115.0
    added = await live.end_handoff()
    assert added == 0.0
    assert calls == []


async def test_valve_handle_ignores_reset_tunnel_without_crashing():
    sent = []

    async def send(msg):
        sent.append(msg)

    async def connect(host, port):
        raise AssertionError("not used")

    valve = tunnel.Valve(send, connect, wire_limit=10_000, connection_limit=4)

    class BrokenWriter:
        def write(self, data):
            raise ConnectionResetError("reset")

        async def drain(self):
            raise ConnectionResetError("reset")

        def close(self):
            pass

    q = asyncio.Queue(maxsize=4)
    valve.writers[1] = BrokenWriter()
    valve._outboxes[1] = q
    # Must not raise OSError out of handle()
    handled = await valve.handle({"op": "data", "id": 1, "data": "aGVsbG8="})
    assert handled is True
    await valve._pump_outbound(1, BrokenWriter(), q)


def test_frame_queue_bounds_pending_hv_frames():
    q = handoff.FrameQueue(max_frames=2)
    q.push({"op": "hv_frame", "n": 1})
    q.push({"op": "hv_frame", "n": 2})
    q.push({"op": "hv_frame", "n": 3})
    q.push({"op": "hv_event", "kind": "done"})
    assert q._queue.qsize() == 3


def test_detect_browser_rejection_blocks_without_handoff():
    assert guards.detect_browser_rejection("Sign in", "There was a problem with verification. Error: 600010")
    assert not guards.detect_browser_rejection("Example", "Welcome to Example")


def test_secret_scrubber_add_many_scrubs_all():
    scrubber = secret_scrub.SecretScrubber()
    scrubber.add_many(["alpha-secret", "beta-secret"], in_urls=False)
    assert scrubber.scrub("token=alpha-secret&other=beta-secret") == "token=[redacted]&other=[redacted]"
