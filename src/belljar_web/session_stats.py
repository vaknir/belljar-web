"""Opt-in, in-memory accounting for one stdio client and its browser sessions."""
import hashlib
import json
import os
import stat
import time
from dataclasses import dataclass
from pathlib import Path

from fastmcp.server.middleware import Middleware
from fastmcp.tools.base import ToolResult

from .config import tokenizer_cache_dir


def _cached_encoder():
    # Only use an already provisioned, verified vocabulary. Do not trigger a first-use download.
    cache = tokenizer_cache_dir()
    if not cache:
        return None
    try:
        vocab = Path(cache) / 'fb374d419588a4632f3f557e76b4b70aebbca790'
        # Reject links, shared writable caches and non-regular entries before reading.
        directory = vocab.parent.lstat()
        entry = vocab.lstat()
        if not stat.S_ISDIR(directory.st_mode) or not stat.S_ISREG(entry.st_mode):
            return None
        if any(item.st_uid != os.getuid() or item.st_mode & 0o022 for item in (directory, entry)):
            return None
        if entry.st_size != 3613922:
            return None
        if hashlib.sha256(vocab.read_bytes()).hexdigest() != '446a9538cb6c348e3516120d7c08b09f57c36495e2acfffe59a5bf8b0cfb1a2d':
            return None
        import tiktoken
        return tiktoken.get_encoding('o200k_base')
    except (ImportError, OSError, ValueError, RuntimeError):
        return None


@dataclass
class _Totals:
    start: float
    calls: int = 0
    failed: int = 0
    chars: int = 0
    tokens: int = 0

    def report(self, encoder):
        return {'session_duration_ms': round((time.monotonic() - self.start) * 1000),
                    'tool_calls': self.calls, 'failed_calls': self.failed, 'reply_chars': self.chars,
                    'estimated_reply_tokens': self.tokens if encoder else (self.chars + 3) // 4,
                    'tokenizer': 'o200k_base' if encoder else 'chars_div_4',
                    'excludes': 'statistics and model usage'}


class SessionStats(Middleware):
    """Observe sealed text. Keep counters only, never copies of pages or tool arguments."""

    def __init__(self):
        self.encoder = _cached_encoder()
        self.total = None
        self.sessions = {}

    def register(self, server):
        @server.tool(annotations={'readOnlyHint': True})
        async def session_stats() -> dict:
            """Report process totals since the first tool call. Excludes stats reports and model usage."""
            return (self.total or _Totals(time.monotonic())).report(self.encoder)

    async def on_call_tool(self, context, call_next):
        name = context.message.name
        if name == 'session_stats':
            return await call_next(context)
        start = time.monotonic()
        if self.total is None:
            self.total = _Totals(start)
        sid = (context.message.arguments or {}).get('session_id')
        current = self.sessions.get(sid) if isinstance(sid, str) and name.startswith('browse_') else None
        try:
            result = await call_next(context)
        except Exception:
            for counter in (self.total, current):
                if counter:
                    counter.calls += 1
                    counter.failed += 1
            raise
        blocks = [block.text for block in result.content if block.type == 'text']
        payload = result.structured_content
        if payload is None and name.startswith('browse_') and len(blocks) == 1:
            try:
                payload = json.loads(blocks[0])
            except ValueError:
                pass
        payload = payload if isinstance(payload, dict) else {}
        status = payload.get('status')
        if (name == 'browse_open' and status in ('ok', 'needs_user_decision')
                and isinstance(payload.get('session_id'), str)):
            if len(self.sessions) >= 128:
                self.sessions.pop(next(iter(self.sessions)))
            current = self.sessions[payload['session_id']] = _Totals(start)
        failed = result.is_error or status in ('error', 'action_failed', 'unavailable', 'invalid_request', 'session_not_found')
        chars = sum(map(len, blocks))
        tokens = 0
        if self.encoder:
            tokens = sum(len(self.encoder.encode_ordinary(text)) for text in blocks)
        for counter in (self.total, current):
            if counter:
                counter.calls += 1
                counter.failed += int(failed)
                counter.chars += chars
                counter.tokens += tokens
        if current and name == 'browse_close' and status in ('closed', 'session_not_found'):
            self.sessions.pop(sid, None)
            if status == 'closed':
                report = {**payload, 'session_stats': current.report(self.encoder)}
                if result.structured_content is None:
                    return ToolResult(content=report, meta=result.meta, is_error=result.is_error)
                return ToolResult(structured_content=report, meta=result.meta, is_error=result.is_error)
        return result
