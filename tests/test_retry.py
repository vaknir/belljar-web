from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from types import SimpleNamespace

import pytest

from belljar_web import retry


class Response:
    def __init__(self, status, headers=None):
        self.status, self.headers = status, headers or {}
        self.closed = False

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        self.closed = True


class Session:
    def __init__(self, *responses):
        self.responses, self.calls = responses, 0

    def get(self, *args, **kwargs):
        assert kwargs["allow_redirects"] is False
        response = self.responses[min(self.calls, len(self.responses) - 1)]
        self.calls += 1
        return response


@pytest.fixture
def clock(monkeypatch):
    retry._cooldowns.clear()
    state = SimpleNamespace(now=100.0, sleeps=[])

    async def sleep(delay):
        state.sleeps.append(delay)
        state.now += delay

    monkeypatch.setattr(retry, "time", SimpleNamespace(monotonic=lambda: state.now))
    monkeypatch.setattr(retry, "asyncio", SimpleNamespace(sleep=sleep))
    monkeypatch.setattr(retry, "random", SimpleNamespace(uniform=lambda a, b: 0.1))
    yield state
    retry._cooldowns.clear()


def test_retry_after_seconds_date_and_invalid_values():
    now = datetime(2026, 11, 17, 12, tzinfo=UTC)
    assert retry.retry_after("0") == 0
    assert retry.retry_after("30") == 30
    assert retry.retry_after(format_datetime(now + timedelta(seconds=90), usegmt=True), now=now) == 90
    assert retry.retry_after(format_datetime(now - timedelta(seconds=10), usegmt=True), now=now) == 0
    for value in (None, "", "-1", "banana", "1.5"):
        assert retry.retry_after(value) is None


@pytest.mark.asyncio
async def test_429_wait_then_success(clock):
    limited = Response(429, {"Retry-After": "2"})
    session = Session(limited, Response(200))
    async with retry.get_with_retries(session, "https://example.com/") as response:
        assert response.status == 200
        assert limited.closed
    assert session.calls == 2
    assert clock.sleeps == [2.1]


@pytest.mark.asyncio
async def test_long_retry_after_returns_details_and_stops_new_calls(clock):
    session = Session(Response(429, {"Retry-After": "120"}))
    with pytest.raises(retry.HTTPFailure) as error:
        async with retry.get_with_retries(session, "https://example.com/"):
            pass
    result = error.value.result()
    assert result["status"] == "rate_limited" and result["retryable"]
    assert result["retry_after_seconds"] == 120 and result["attempts"] == 1
    with pytest.raises(retry.HTTPFailure) as second:
        async with retry.get_with_retries(session, "https://EXAMPLE.com/another-path"):
            pass
    assert second.value.attempts == 0
    assert session.calls == 1 and clock.sleeps == []


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [408, 500, 502, 503, 504])
async def test_temporary_errors_have_bounded_exponential_backoff(clock, status):
    session = Session(Response(status))
    with pytest.raises(retry.HTTPFailure) as error:
        async with retry.get_with_retries(session, "https://example.com/"):
            pass
    assert session.calls == 3
    assert clock.sleeps == [1.1, 2.1]
    assert error.value.result()["status"] == "temporary_error"
    assert error.value.result()["attempts"] == 3


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [400, 401, 403, 404, 410, 501])
async def test_permanent_errors_never_retried(clock, status):
    session = Session(Response(status, {"Retry-After": "1"}))
    with pytest.raises(retry.HTTPFailure) as error:
        async with retry.get_with_retries(session, "https://example.com/"):
            pass
    assert not error.value.result()["retryable"]
    assert session.calls == 1 and not clock.sleeps


@pytest.mark.asyncio
async def test_503_honors_server_delay_and_does_not_leak_cooldown_across_hosts(clock):
    session = Session(Response(503, {"Retry-After": "20"}))
    with pytest.raises(retry.HTTPFailure):
        async with retry.get_with_retries(session, "https://example.com/"):
            pass
    other = Session(Response(200))
    async with retry.get_with_retries(other, "https://other.example/") as response:
        assert response.status == 200
    assert other.calls == 1 and not clock.sleeps


@pytest.mark.asyncio
async def test_cancellation_keeps_cooldown_and_closes_response(clock, monkeypatch):
    import asyncio

    async def cancel(delay):
        raise asyncio.CancelledError

    monkeypatch.setattr(retry, "asyncio", SimpleNamespace(sleep=cancel))
    response = Response(429, {"Retry-After": "2"})
    with pytest.raises(asyncio.CancelledError):
        async with retry.get_with_retries(Session(response), "https://example.com/"):
            pass
    assert response.closed
    assert retry._cooldowns[retry.origin("https://example.com/")][1] > clock.now
