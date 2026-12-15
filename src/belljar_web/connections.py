"""Human-approved, site-scoped cookie connections. Never returned as MCP evidence.

Disk records are authenticated encryption, seven-day retention. The separate local key
and vault are private to the OS user, NOT a boundary against other same-user processes.

Several MCP processes share one vault. Next to the records, per site:
- ``<hash>.revoked`` holds a random value that every disconnect replaces. Whatever was loaded, kept in
  memory or being signed in under an older value is revoked: it cannot be loaded or saved again.
- ``<hash>.use`` is flocked SHARED by every process while it holds the site's cookies in a browser (or is
  signing in to it). Disconnect reports success only once it can take that lock exclusively. Because it is created
  before a sign-in starts (and by every save) and never deleted, it is also the trace of "somebody here has had, or
  was obtaining, this access": a site with no ``.use``, ``.enc`` or ``.revoked`` file has nothing to revoke, and
  disconnecting it writes nothing.
Every change to the records happens under ``.vault.lock``. These files live WITH the vault, not under the
checkout's ``state/``, because separate installations share the vault.
"""
import contextlib
import hashlib
import json
import math
import os
import secrets
import stat
import tempfile
import time
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from . import guards
from .locks import NotPrivate, brief_lock, private_dir, try_lock

MAX_BYTES = 64_000
RETENTION_S = 7 * 86400
READ_ATTEMPTS = 5


class ConnectionError(ValueError):
    def __init__(self, reason='connection_unavailable'):
        super().__init__(reason)


def connection_site(site):
    decision = guards.evaluate_open('https://' + site + '/') if isinstance(site, str) else None
    if not decision or decision.status != 'ok' or decision.site != site or guards.idp_site(site):
        raise ConnectionError('invalid_site')
    return site


def site_cookies(site, cookies, *, now=None):
    connection_site(site)
    now = time.time() if now is None else now
    if not isinstance(cookies, list) or len(cookies) > 200:
        raise ConnectionError()
    result = []
    for c in cookies:
        if not isinstance(c, dict) or not isinstance(c.get('domain'), str):
            raise ConnectionError()
        domain = c['domain'].removeprefix('.')
        if not guards.host_in_site(domain, site):   # the exact registrable domain: another site's cookie is not imported
            continue
        if guards.normalize_host(domain) != domain or guards.host_category(domain):
            raise ConnectionError()
        required = {'name', 'value', 'domain', 'path', 'expires', 'httpOnly', 'secure', 'sameSite'}
        if ('partitionKey' in c or not required <= c.keys() or not all(isinstance(c[k], str) for k in ('name', 'value', 'path'))
                or not c['name'] or not c['path'].startswith('/') or c['secure'] is not True
                or not isinstance(c['httpOnly'], bool) or c['sameSite'] not in {'Strict', 'Lax', 'None'}
                or type(c['expires']) not in {int, float} or not math.isfinite(c['expires'])
                or c['expires'] < -1 or any(ord(ch) < 32 for k in ('name', 'value', 'path') for ch in c[k])):
            raise ConnectionError()
        if c['expires'] != -1 and c['expires'] <= now:
            continue
        # No localStorage, IdP storage, partition keys or browser profile material.
        result.append({k: c[k] for k in required})
    if len(json.dumps(result).encode()) > MAX_BYTES:
        raise ConnectionError()
    return result


def _private_dir(path):
    try:
        private_dir(path)
    except NotPrivate:
        raise ConnectionError() from None


def _read(path, limit=128_000):
    for _ in range(READ_ATTEMPTS):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as f:
            info = os.fstat(f.fileno())
            if info.st_nlink == 0:
                continue  # a sibling replaced or removed it after we opened it: read what is there NOW
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise ConnectionError()
            data = f.read(limit + 1)
            if len(data) > limit:
                raise ConnectionError()
            return data
    raise ConnectionError()


def _write_private(path, data):
    """Atomic and 0600: a concurrent reader sees the old file or the new one, never a part of either."""
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix='.connection-')
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if path.is_symlink():
            raise ConnectionError()
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


class ConnectionStore:
    def __init__(self, root, key_path, *, clock=time.time):
        self.root, self.key_path = Path(root), Path(key_path)
        if not self.root.is_absolute() or not self.key_path.is_absolute():
            raise ConnectionError()
        self.clock, self.memory = clock, {}
        self._memory_revision = {}  # site -> the revocation value its memory-only record was saved under

    def _path(self, site, suffix='.enc'):
        connection_site(site)
        return self.root / (hashlib.sha256(site.encode()).hexdigest() + suffix)

    @contextlib.contextmanager
    def _locked(self):
        _private_dir(self.root)
        lease = brief_lock(self.root / '.vault.lock')
        if lease is None:
            raise ConnectionError()
        try:
            yield
        finally:
            lease.release()

    # -- revocation and use across processes --------------------------------------------------

    def revision(self, site):
        """The site's current revocation value; empty until it has ever been disconnected."""
        try:
            return _read(self._path(site, '.revoked'), 64).decode('ascii')
        except FileNotFoundError:
            return ''
        except (OSError, UnicodeError):
            raise ConnectionError() from None

    def revoked(self, site, revision):
        """Has access loaded under `revision` been withdrawn since? Unreadable counts as yes."""
        try:
            return self.revision(site) != revision
        except ConnectionError:
            return True

    def has(self, site):
        """Might there be a record? Writes nothing: an unconnected site must leave no trace in the vault."""
        path = self._path(site)
        return site in self.memory or os.path.lexists(path)

    def hold(self, site):
        """A shared lease saying "this process holds, or is obtaining, this site's access", or None while a
        disconnect is checking. Take it BEFORE reading `revision` and the record (a sign-in cannot save without)."""
        path = self._path(site, '.use')
        try:
            _private_dir(self.root)
            return brief_lock(path, shared=True, attempts=20)
        except OSError:
            raise ConnectionError() from None

    def in_use(self, site):
        """Does any process still hold this site's access? The kernel drops the lease of a dead process."""
        path = self._path(site, '.use')
        if not os.path.lexists(path):
            return False  # asking must not create the trace
        try:
            _private_dir(self.root)
            lease = try_lock(path)
        except OSError:
            raise ConnectionError() from None
        if lease is None:
            return True
        lease.release()
        return False

    def _cipher(self, *, create=False):
        _private_dir(self.key_path.parent)
        try:
            key = _read(self.key_path, 100)
        except FileNotFoundError:
            if not create or any(self.root.glob('*.enc')):
                raise ConnectionError() from None
            key = Fernet.generate_key()
            fd = os.open(self.key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as f:
                f.write(key)
        return Fernet(key)

    def save(self, site, cookies, *, remember, revision=None):
        """``revision``: the value read when the sign-in started, AFTER `hold`. A disconnect since then refuses the
        save, and so does a missing hold: without its trace a disconnect would not have written a new value."""
        cookies = site_cookies(site, cookies)
        if not cookies:
            raise ConnectionError('no_site_cookies')
        record = {'site': site, 'expires': self.clock() + RETENTION_S, 'cookies': cookies}
        try:
            with self._locked():
                trace = self._path(site, '.use')
                current = self.revision(site)
                if revision is not None and (revision != current or not os.path.lexists(trace)):
                    raise ConnectionError('revoked')
                # Created, never replaced: holders flock this very file.
                os.close(os.open(trace, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600))
                if not remember:
                    self._remove(site)
                    self.memory[site] = record
                    self._memory_revision[site] = current
                    return
                ciphertext = self._cipher(create=True).encrypt(json.dumps(record).encode())
                _write_private(self._path(site), ciphertext)
                self.memory.pop(site, None)
        except (OSError, ValueError) as exc:
            if isinstance(exc, ConnectionError):
                raise
            raise ConnectionError() from None

    def _record(self, site):
        path = self._path(site)
        if site in self.memory:
            if not self.revoked(site, self._memory_revision.get(site)):
                return self.memory[site]
            del self.memory[site]  # another process disconnected the site
        if not self.root.exists():
            return None
        _private_dir(self.root)
        try:
            data = _read(path)
        except FileNotFoundError:
            return None
        try:
            record = json.loads(self._cipher().decrypt(data))
            if (not isinstance(record, dict) or set(record) != {'site', 'expires', 'cookies'}
                    or record['site'] != site or type(record['expires']) not in {int, float}
                    or not math.isfinite(record['expires'])):
                raise ConnectionError()
            return record
        except (OSError, ValueError, KeyError, TypeError, InvalidToken):
            raise ConnectionError() from None

    def load(self, site):
        try:
            if not self.has(site):
                return []
            with self._locked():  # an expired record is removed here: never one a sibling has just replaced
                record = self._record(site)
                if record is None:
                    return []
                if record['expires'] <= self.clock():
                    if self.memory.get(site) is record:
                        del self.memory[site]
                    else:
                        self._remove(site)
                    return []
            return site_cookies(site, record['cookies'])
        except OSError:
            raise ConnectionError() from None

    def _remove(self, site):
        """Delete the records. Call only while holding the vault lock."""
        # Decrypt and check ownership before deleting a record. Never follow symlinks.
        self._record(site)
        path = self._path(site)
        if path.is_symlink():
            raise ConnectionError()
        path.unlink(missing_ok=True)
        self.memory.pop(site, None)

    def _has_trace(self, site):
        return site in self.memory or any(os.path.lexists(self._path(site, suffix))
                                          for suffix in ('.use', '.enc', '.revoked'))

    def disconnect(self, site):
        try:
            mark = self._path(site, '.revoked')
            if site not in self.memory and not os.path.lexists(self.root):
                return  # no vault: nothing was ever connected here
            with self._locked():
                if not self._has_trace(site):
                    return  # never connected: browse_disconnect must not leave the site's trace behind
                # Revoke FIRST: even if the record cannot be removed, every holder lets go of what it loaded.
                _write_private(mark, secrets.token_hex(16).encode())
                self._remove(site)
        except OSError:
            raise ConnectionError() from None

    def list(self):
        sites = set(self.memory)
        if self.root.exists():
            _private_dir(self.root)
            for path in self.root.glob('*.enc'):
                try:
                    try:
                        data = _read(path)
                    except FileNotFoundError:
                        continue  # another process removed it while we were listing
                    record = json.loads(self._cipher().decrypt(data))
                    site = connection_site(record['site'])
                    if path != self._path(site):
                        raise ConnectionError()
                    sites.add(site)
                except (OSError, ValueError, KeyError, InvalidToken):
                    raise ConnectionError() from None
        return [{'site': site, 'remembered': site not in self.memory}
                for site in sorted(sites) if self.load(site)]
