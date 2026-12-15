"""When each Belljar server of this user was waiting for a secret file, per secret directory.

Two agents may share one BELLJAR_SECRET_DIR. The HOST creates the secret file and chooses its name, so a file cannot
say whom the user made it for, and the other agent's own decision accepts any file newer than itself. What the
servers do know is when each of them was waiting. A server opens a window when it issues a login or code decision;
a file written inside ANOTHER server's window could be that server's, so no one else reads it. When two servers wait at
once such a file is refused to both: fail closed, one agent at a time. Separate directories never meet.

A window ends early only when its server says the request is over (``browse_close``, or the login completed). A
session that merely expires, crashes or exits keeps its window to the end: the host's secret card can outlive it.

The record holds random and hashed identifiers, directory identities and times: no secret, file name, site or
request code. Anything that cannot be read or understood counts as "somebody may be waiting".
"""

import contextlib
import hashlib
import json
import os
import secrets
import stat
import tempfile
import time
from pathlib import Path

from .guards import DECISION_TTL_S
from .locks import brief_lock
from .secret_file import FRESHNESS_SLACK_S

WINDOW_S = DECISION_TTL_S      # as long as the decision that asked for the secret lives
AFTER_SLACK_S = 1.0            # a file written this long after a window ended can still be its server's
# A window that ended longer ago than this cannot hold a file that any living decision would still accept.
KEEP_S = DECISION_TTL_S + 10
MAX_BYTES = 200_000
_EVERY_DIRECTORY = '*'
_FIELDS = {'o': str, 'k': str, 'd': list, 'a': (int, float), 'z': (int, float)}


def directory_ids(directory) -> list[str]:
    """Names under which two servers recognise one directory: its resolved path, folded (macOS ignores case), and
    its device and inode when it exists."""
    real = os.path.realpath(str(directory))
    ids = [hashlib.sha256(real.casefold().encode('utf-8', 'surrogateescape')).hexdigest()]
    with contextlib.suppress(OSError):
        info = os.stat(real)
        ids.append(f'{info.st_dev}:{info.st_ino}')
    return ids


class SecretRequests:
    """One per server process. ``prepare`` checks the directory the record lives in."""

    def __init__(self, path, *, prepare=None, clock=time.time):
        self.path = Path(path)
        self.prepare = prepare
        self.clock = clock
        self._owner = secrets.token_hex(16)

    def _key(self, session_id: str) -> str:
        return hashlib.sha256(f'{self._owner}:{session_id}'.encode()).hexdigest()[:32]

    @contextlib.contextmanager
    def _locked(self):
        if self.prepare is not None:
            self.prepare()
        # Held only for one read and one replace. Waiting blocks the event loop, so it gives up after half a second.
        lease = brief_lock(self.path.with_suffix('.lock'), attempts=50)
        if lease is None:
            raise OSError('the secret request record is busy')
        try:
            yield
        finally:
            lease.release()

    def _read(self) -> list[dict]:
        """The windows. OSError when the file cannot be read; a damaged one becomes a window over everything."""
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return []
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError('the secret request record is not a file')
            data = os.read(fd, MAX_BYTES + 1)
        finally:
            os.close(fd)
        try:
            records = json.loads(data) if len(data) <= MAX_BYTES else None
        except ValueError:
            records = None
        if isinstance(records, list) and all(
                isinstance(r, dict) and set(r) == set(_FIELDS)
                and all(isinstance(r[name], kind) for name, kind in _FIELDS.items()) for r in records):
            return records
        now = self.clock()
        return [{'o': '', 'k': '', 'd': [_EVERY_DIRECTORY], 'a': now - WINDOW_S, 'z': now + WINDOW_S}]

    def _write(self, records: list[dict]) -> None:
        fd, temp = tempfile.mkstemp(dir=self.path.parent, prefix='.secret-requests-')
        try:
            with os.fdopen(fd, 'w') as f:
                json.dump(records, f)
            os.replace(temp, self.path)
        finally:
            if os.path.exists(temp):
                os.unlink(temp)

    def register(self, session_id: str, directory) -> None:
        """This server is waiting for a secret in `directory` for one more decision lifetime. Raises OSError."""
        with self._locked():
            now = self.clock()
            records = [r for r in self._read() if r['z'] >= now - KEEP_S]
            key = self._key(session_id)
            for record in records:
                if record['o'] == self._owner and record['k'] == key and record['z'] >= now:
                    record['z'] = now + WINDOW_S  # still waiting: one window, extended
                    break
            else:
                records.append({'o': self._owner, 'k': key, 'd': directory_ids(directory), 'a': now, 'z': now + WINDOW_S})
            self._write(records)

    def close(self, session_id: str) -> None:
        """This session's request is over now. A failure leaves the window to end by itself (the safe side)."""
        with contextlib.suppress(OSError), self._locked():
            now = self.clock()
            records = self._read()
            key, changed = self._key(session_id), False
            for record in records:
                if record['o'] == self._owner and record['k'] == key and record['z'] > now:
                    record['z'] = now
                    changed = True
            if changed:
                self._write(records)

    def contested(self, directory, written_at: float) -> bool:
        """Could a file in `directory` written at `written_at` be another server's? Unknown counts as yes."""
        try:
            with self._locked():
                records = self._read()
        except OSError:
            return True
        ids = set(directory_ids(directory)) | {_EVERY_DIRECTORY}
        return any(r['o'] != self._owner and ids.intersection(r['d'])
                   and r['a'] - FRESHNESS_SLACK_S <= written_at <= r['z'] + AFTER_SLACK_S
                   for r in records)
