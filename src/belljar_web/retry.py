"""Bounded GET retries and explicit HTTP outcomes. Never replays write requests."""

import asyncio
import math
import random
import time
from collections import OrderedDict
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

RETRYABLE = {408, 429, 500, 502, 503, 504}
MAX_ATTEMPTS = 3
MAX_WAIT = 5.0
_cooldowns = OrderedDict()


def retry_after(value, *, now=None):
    if not value:
        return None
    value = value.strip()
    if value.isascii() and value.isdigit():
        return int(value) if len(value) <= 64 else math.inf
    try:
        date = parsedate_to_datetime(value)
        if date.tzinfo is None:
            return None
        return max(0, (date - (now or datetime.now(UTC))).total_seconds())
    except (ValueError, TypeError, OverflowError):
        return None


class HTTPFailure(Exception):
    def __init__(self, code, attempts, delay=None):
        super().__init__(f"HTTP {code} after {attempts} request attempt(s)")
        self.code, self.attempts, self.delay = code, attempts, delay

    def result(self):
        kind = {401: "authentication_required", 403: "forbidden", 404: "not_found",
                429: "rate_limited"}.get(self.code, "temporary_error" if self.code in RETRYABLE else "http_error")
        seconds = math.ceil(self.delay) if self.delay is not None and math.isfinite(self.delay) else None
        try:
            at = (datetime.now(UTC) + timedelta(seconds=seconds)).isoformat() if seconds is not None else None
        except OverflowError:
            at = None
        return {"status": kind, "http_status": self.code, "attempts": self.attempts,
                "retryable": self.code in RETRYABLE, "retry_after_seconds": seconds,
                "retry_at": at, "reason": str(self)}


def origin(url):
    p = urlsplit(url)
    return p.scheme.lower(), p.hostname.rstrip(".").lower(), p.port or (443 if p.scheme == "https" else 80)


def remember(key, code, delay):
    previous = _cooldowns.get(key)
    deadline = time.monotonic() + delay
    if previous is None or previous[1] < deadline:
        _cooldowns[key] = (code, deadline)
    _cooldowns.move_to_end(key)
    while len(_cooldowns) > 128:
        _cooldowns.popitem(last=False)


@asynccontextmanager
async def get_with_retries(session, url, *, params=None):
    """GET only. Close each response before waiting; retain per-origin cooldowns."""
    key = origin(url)
    for attempt in range(1, MAX_ATTEMPTS + 1):
        previous = _cooldowns.get(key)
        if previous and previous[1] > time.monotonic():
            raise HTTPFailure(previous[0], attempt - 1, previous[1] - time.monotonic())
        _cooldowns.pop(key, None)
        async with session.get(url, params=params, allow_redirects=False) as response:
            code = response.status
            if code < 400:
                yield response
                return
            delay = retry_after(response.headers.get("Retry-After"))
            if code not in RETRYABLE:
                raise HTTPFailure(code, attempt, delay)
            delay = delay if delay is not None else 2 ** (attempt - 1)
            wait = delay + random.uniform(0, 0.25)
            remember(key, code, delay)
            error = HTTPFailure(code, attempt, delay)
        if attempt == MAX_ATTEMPTS or wait > MAX_WAIT:
            raise error
        await asyncio.sleep(wait)
    raise AssertionError("Unreachable retry loop")
