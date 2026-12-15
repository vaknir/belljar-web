"""The `belljar-web-mcp` command: check the environment settings, then start the server.

With settings it cannot use, nothing of the server is built. The reason goes to stderr, and also to the MCP client:
a server that just exits shows a client only "Connection closed", with stderr in a log the user has to find. So the
client's requests, up to its opening one, are answered with a JSON-RPC error carrying the same text (names only, never
a value).

Telling is best effort and the exit is not: whatever the client does (floods, stops reading, goes away, sends
nonsense), the process ends within `REPLY_WINDOW_S` with the settings status.
"""

import contextlib
import json
import math
import os
import select
import threading
from typing import NoReturn

from . import config

EXIT_BAD_SETTINGS = 2
REPLY_WINDOW_S = 10          # the whole refusal: then the process exits, whatever it is blocked on
REPLY_MAX_BYTES = 1_000_000  # an opening request is tiny
REPLY_MAX_COUNT = 8          # a client's probes (ping, server/discover) and its initialize, with room to spare
ID_MAX_CHARS = 200           # a request id is echoed back: real ones are small
_INTERNAL_ERROR = -32603


def _write(fd: int, text: str) -> None:
    """Straight to the descriptor: nothing stays in a buffer for the interpreter to fail on while it exits."""
    data = memoryview(text.encode('utf-8', 'replace'))
    while data:
        select.select([], [fd], [])
        data = data[os.write(fd, data):]


def _usable_id(value: object) -> bool:
    """A JSON-RPC id that can be echoed: a short string or an ordinary number."""
    if isinstance(value, str):
        return len(value) <= ID_MAX_CHARS
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return abs(value) < 2 ** 63
    return isinstance(value, float) and math.isfinite(value)


def _request_in(line: bytes) -> dict | None:
    """The line as a request that wants an answer, or None (noise, a notification, anything unusable)."""
    try:
        request = json.loads(line)
    except (ValueError, RecursionError):   # RecursionError: JSON nested deeper than the parser goes
        return None
    if isinstance(request, dict) and isinstance(request.get('method'), str) and _usable_id(request.get('id')):
        return request
    return None


def _tell_client(message: str) -> None:
    """Answer requests on stdin with `message` until `initialize` has been answered, the client closes the pipe, or a
    cap on input or replies is reached. A person at a terminal has no client to answer."""
    if os.isatty(0):
        return
    buffer, received, replies = b'', 0, 0
    while True:
        select.select([0], [], [])
        chunk = os.read(0, 65536)
        received += len(chunk)
        if not chunk or received > REPLY_MAX_BYTES:
            return
        *lines, buffer = (buffer + chunk).split(b'\n')
        for line in lines:
            request = _request_in(line)
            if request is None:
                continue
            reply = {'jsonrpc': '2.0', 'id': request['id'], 'error': {'code': _INTERNAL_ERROR, 'message': message}}
            _write(1, json.dumps(reply) + '\n')
            replies += 1
            if request['method'] == 'initialize' or replies >= REPLY_MAX_COUNT:
                return


def _refuse(message: str) -> NoReturn:
    """Say why, then exit. The timer is the one time limit: it ends the process even while a read or a write on a pipe
    nobody serves is blocked. `os._exit` on both ways out, so that no cleanup of the interpreter (a flush to a pipe the
    client has closed) can add noise or change the status; nothing has been built that would need cleaning up."""
    deadline = threading.Timer(REPLY_WINDOW_S, os._exit, (EXIT_BAD_SETTINGS,))
    deadline.daemon = True
    deadline.start()
    try:
        with contextlib.suppress(Exception):   # a closed or missing stderr must not cost the client its reply
            _write(2, message + '\n')
        with contextlib.suppress(Exception):   # the client is gone or sent something unforeseen: stderr has the reason
            _tell_client(message)
    finally:
        os._exit(EXIT_BAD_SETTINGS)


def main():
    try:
        config.settings()
    except config.ConfigError as exc:
        _refuse(str(exc))
    from .server import main as serve  # builds the server from the checked settings

    serve()


if __name__ == '__main__':
    main()
