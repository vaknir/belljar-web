"""One-shot secret-file reader for ``type_secret`` (spec 5.4 steps 1-6).

The MCP never learns a path it is not told, never touches another file, and never lets the value
reach a repr, log, exception, pickle or result field. ``validate`` is the only entry point.

Every failure is a ``SecretFileError`` carrying one fixed code from ``SECRET_ERRORS``; nothing else
(no path, no errno text, no content) is attached. The error is raised outside the ``except`` block that
caught the underlying problem, so it carries no ``__context__`` and no traceback frame holding the
decoded secret.
"""

from __future__ import annotations

import base64
import errno
import os
import stat
import time
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from . import config

SECRET_DIR_ENV = config.SECRET_DIR
SECRET_ERRORS = ("not_configured", "outside_dir", "bad_dir", "not_regular", "bad_owner", "bad_mode",
                 "bad_links", "too_large", "empty", "stale", "invalid_encoding", "contested")

MAX_PATH_CHARS = 4096
MAX_FILE_BYTES = 1024
MAX_SECRET_CHARS = 512
FRESHNESS_SLACK_S = 5.0
_BASENAME = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")
_MAX_BASENAME = 128


class SecretFileError(Exception):
    """Carries only a fixed ``secret_error`` code."""

    def __init__(self, code: str):
        if code not in SECRET_ERRORS:
            code = "not_regular"
        self.code = code
        super().__init__(code)


class Secret:
    """Holds the secret bytes. repr/str/format/pickle/copy/iteration/JSON never reveal them.

    The only way out is ``b64()`` (for the single act frame) and ``clear()`` zeroes the buffer.
    There is intentionally no ``__len__``, ``__eq__`` or ``__bytes__``.
    """

    __slots__ = ("_buf",)

    def __init__(self, data: bytes | bytearray):
        object.__setattr__(self, "_buf", bytearray(data))

    def b64(self) -> str:
        return base64.b64encode(bytes(self._buf)).decode("ascii")

    def clear(self) -> None:
        for i in range(len(self._buf)):
            self._buf[i] = 0
        self._buf.clear()

    @property
    def cleared(self) -> bool:
        return not self._buf

    def __repr__(self) -> str:
        return "<Secret redacted>"

    __str__ = __repr__

    def __format__(self, spec: str) -> str:
        return "<Secret redacted>"

    def __setattr__(self, name, value):
        raise AttributeError("Secret is immutable")

    def __reduce__(self):
        raise TypeError("Secret cannot be serialized")

    def __reduce_ex__(self, protocol):
        raise TypeError("Secret cannot be serialized")

    def __getstate__(self):
        raise TypeError("Secret cannot be serialized")

    def __copy__(self):
        raise TypeError("Secret cannot be copied")

    def __deepcopy__(self, memo):
        raise TypeError("Secret cannot be copied")

    __hash__ = object.__hash__

    def __eq__(self, other):
        return self is other


@dataclass(frozen=True)
class SecretRead:
    secret: Secret
    file_retained: bool  # True when unlink failed: report ``secret_file_retained: true``


def _euid() -> int:
    return os.geteuid()


def _fail(code: str):
    raise SecretFileError(code)


def _open_dir(configured: str):
    """lstat the configured directory (symlink => bad_dir) and open it without following links."""
    try:
        st = os.lstat(configured)
    except OSError:
        _fail("bad_dir")
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != _euid() or stat.S_IMODE(st.st_mode) & 0o077:
        _fail("bad_dir")
    try:
        dfd = os.open(os.path.realpath(configured),
                      os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        _fail("bad_dir")
    dst = os.fstat(dfd)
    if dst.st_ino != st.st_ino or dst.st_dev != st.st_dev:  # swapped between lstat and open
        os.close(dfd)
        _fail("bad_dir")
    return dfd


def _check_path(path: object, configured: str) -> str:
    if (not isinstance(path, str) or not path or len(path) > MAX_PATH_CHARS or "\x00" in path
            or not os.path.isabs(path)):
        _fail("outside_dir")
    base = os.path.basename(path)
    # The ANCESTORS of the parent directory are canonicalized (so /var -> /private/var on macOS still
    # matches); the parent's own name and the file are never followed: a symlink named like the secret
    # directory, or a symlinked file, is rejected. The file is opened below with O_NOFOLLOW relative to
    # the pinned directory fd.
    parent = os.path.dirname(os.path.normpath(path))
    if (os.path.join(os.path.realpath(os.path.dirname(parent)), os.path.basename(parent))
            != os.path.realpath(configured)
            or os.path.basename(os.path.normpath(path)) != base or base in {"", ".", ".."}
            or len(base) > _MAX_BASENAME or not set(base) <= _BASENAME):
        _fail("outside_dir")
    return base


def _read_validated(path, issued_at, secret_dir, now, unclaimed) -> SecretRead:
    configured = secret_dir if secret_dir is not None else config.settings().secret_dir
    if isinstance(configured, Path):
        configured = str(configured)
    if not configured or not isinstance(configured, str):
        _fail("not_configured")
    if not os.path.isabs(configured):
        _fail("bad_dir")
    dfd = _open_dir(configured)
    fd = None
    try:
        # Path checks run after the directory is pinned open, so a later swap cannot redirect us.
        base = _check_path(path, configured)
        try:
            fd = os.open(base, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                _fail("bad_links")
            if exc.errno in {errno.EACCES, errno.EPERM}:
                _fail("bad_mode")
            _fail("not_regular")
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            _fail("not_regular")
        if st.st_uid != _euid():
            _fail("bad_owner")
        if st.st_nlink != 1:
            _fail("bad_links")
        if stat.S_IMODE(st.st_mode) & 0o077:
            _fail("bad_mode")
        if st.st_size < 1:
            _fail("empty")
        if st.st_size > MAX_FILE_BYTES:
            _fail("too_large")
        moment = time.time() if now is None else now
        if not (issued_at - FRESHNESS_SLACK_S <= st.st_mtime <= moment + FRESHNESS_SLACK_S):
            _fail("stale")
        # Last before anything is read or removed: another server may have been waiting for this very file.
        if unclaimed is not None and unclaimed(st.st_mtime) is not True:
            _fail("contested")
        raw = bytearray()
        while len(raw) <= st.st_size:
            chunk = os.read(fd, st.st_size + 1 - len(raw))
            if not chunk:
                break
            raw += chunk
        if len(raw) != st.st_size:
            _fail("stale")  # grew or shrank while reading
        data = bytes(raw)
        for i in range(len(raw)):
            raw[i] = 0
        if data.endswith(b"\r\n"):
            data = data[:-2]
        elif data.endswith(b"\n"):
            data = data[:-1]
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            _fail("invalid_encoding")
        if not text:
            _fail("empty")
        if len(text) > MAX_SECRET_CHARS:
            _fail("too_large")
        if any(unicodedata.category(c) in {"Cc", "Cf"} for c in text):
            _fail("invalid_encoding")
        try:
            now_st = os.stat(base, dir_fd=dfd, follow_symlinks=False)
        except OSError:
            _fail("stale")
        if (now_st.st_dev, now_st.st_ino) != (st.st_dev, st.st_ino):
            _fail("stale")
        secret = Secret(data)
        retained = False
        try:
            os.unlink(base, dir_fd=dfd)
        except OSError:
            retained = True
        return SecretRead(secret, retained)
    finally:
        if fd is not None:
            os.close(fd)
        os.close(dfd)


def validate(path: object, *, issued_at: float, secret_dir: str | Path | None = None,
             now: float | None = None, unclaimed: Callable[[float], bool] | None = None) -> SecretRead:
    """Validate, read once and unlink. Raises ``SecretFileError`` with a fixed code.

    ``secret_dir`` defaults to the ``BELLJAR_SECRET_DIR`` setting; ``issued_at`` is the decision's issue time
    (epoch seconds). ``unclaimed(mtime)`` must answer True or the file is refused (``contested``) untouched.
    ``now`` is injectable for tests.
    """
    code = "not_regular"
    try:
        return _read_validated(path, issued_at, secret_dir, now, unclaimed)
    except SecretFileError as exc:
        code = exc.code
    except Exception:  # noqa: BLE001 - never let an unexpected error carry content
        code = "not_regular"
    raise SecretFileError(code)  # outside the except block: no __context__, no secret-bearing frame
