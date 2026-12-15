"""Advisory file locks shared by every Belljar process of this user (session slots, session admission, the one
human step, connected-account holds), and the private per-user directory the machine-wide ones live in.

`flock` is the whole mechanism on purpose: the kernel drops a lock when its holder dies, however it dies, so
no path (crash, SIGKILL, power loss) can leave one stuck. It belongs to the open file, so two leases taken
by ONE process exclude each other exactly like leases of two processes.

Lock files are never deleted: unlinking one would let two processes lock two different files of one name.
"""

import asyncio
import contextlib
import fcntl
import os
import pwd
import stat
import time
from pathlib import Path


class NotPrivate(OSError):
    """A directory that must be private to this user is not. The message carries no path."""


APP_DIR = 'Belljar'
# Phylax Web was renamed Belljar. For one release a per-user folder left by a Phylax build is still used while it
# exists, so that an old and a new server share their locks and the connected accounts stay where they were. To finish
# the move: quit every server and rename the folder to Belljar.
LEGACY_APP_DIR = 'Phylax'


def app_dir(home: Path) -> Path:
    """The per-user application folder under `home`: the pre-rename one while anything by that name exists (a stray
    file there then makes every lock and the vault unavailable instead of splitting them between two folders), else
    Belljar."""
    base = home / 'Library' / 'Application Support'
    legacy = base / LEGACY_APP_DIR
    return legacy if os.path.lexists(legacy) else base / APP_DIR


def _split_app_dir(path: Path) -> bool:
    """True if `path` lies in a per-user application folder while BOTH the Phylax and the Belljar folder exist. Each
    server picks its folder when it starts, so a Phylax folder (re)created by an old build after a new server started
    would put later servers on other locks and another vault: then nobody may use either until they are merged."""
    for folder in (path, *path.parents):
        if folder.name in (APP_DIR, LEGACY_APP_DIR) and folder.parent.name == 'Application Support':
            return all(os.path.lexists(folder.parent / name) for name in (APP_DIR, LEGACY_APP_DIR))
    return False


def user_lock_dir() -> Path:
    """Where the locks that are "one per OS user" live: every checkout and install of one account counts together,
    like the person at the screen and the connected-account vault. The home comes from the account database, not
    from HOME, so a host configuration cannot move one server onto limits of its own."""
    return app_dir(Path(pwd.getpwuid(os.getuid()).pw_dir)) / 'locks'


def private_dir(path: Path) -> None:
    """Create `path` as 0700 if needed and require that it IS a directory (not a link to one), owned by this user,
    with no group or other bits. Refused while a Phylax and a Belljar folder both exist (see `_split_app_dir`)."""
    if _split_app_dir(path):
        raise NotPrivate('both a Phylax and a Belljar folder exist: quit every server and merge them into Belljar')
    try:
        path.mkdir(parents=True, mode=0o700, exist_ok=True)
    except FileExistsError:
        pass  # something that is not a directory: the check below says so
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise NotPrivate('not a private directory')


class Lease:
    """One held lock. ``release`` is idempotent. Leases attached to it are released with it."""

    def __init__(self, fd: int):
        self._fd = fd
        self._attached: list = []

    @property
    def released(self) -> bool:
        return self._fd is None

    @property
    def fd(self) -> int | None:
        """The locked file, for a holder that keeps a record in it. None once released."""
        return self._fd

    def attach(self, *others: 'Lease') -> None:
        self._attached.extend(others)

    def release(self) -> None:
        fd, self._fd = self._fd, None
        if fd is None:
            return
        attached, self._attached = self._attached, []
        for other in attached:
            other.release()
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        with contextlib.suppress(OSError):
            os.close(fd)


def try_lock(path, *, shared: bool = False) -> Lease | None:
    """A lease on `path`, or None when somebody holds it in a conflicting way. Never blocks. A lock file that
    cannot be opened at all raises ``OSError``: that is a broken installation, not a busy lock."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return None
    return Lease(fd)


async def wait_lock(path, timeout_s: float, *, poll_s: float = 0.1) -> Lease | None:
    """``try_lock`` until it succeeds or `timeout_s` passes. Polls, so the event loop stays free and a cancelled
    wait holds nothing."""
    deadline = time.monotonic() + timeout_s
    while True:
        lease = try_lock(path)
        if lease is not None or time.monotonic() >= deadline:
            return lease
        await asyncio.sleep(poll_s)


def brief_lock(path, *, shared: bool = False, attempts: int = 200, pause_s: float = 0.01) -> Lease | None:
    """For locks that are only ever held for a few file operations: retry for about two seconds without
    yielding (so the caller stays synchronous), then give up."""
    for _ in range(attempts):
        lease = try_lock(path, shared=shared)
        if lease is not None:
            return lease
        time.sleep(pause_s)
    return None
