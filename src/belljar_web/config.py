"""Every `BELLJAR_*` environment setting, parsed and validated in this one place, once per process.

The environment is the operator's: nothing a page or a tool argument does reaches it. A start is all or nothing:
a value that cannot be used, a setting whose prerequisite is missing, an old or removed name (whatever its value)
and a `BELLJAR_*` name nobody knows (a typo) each stop it. Otherwise a protection or a feature the operator believes
is set would be silently absent. `BELLJAR_TEST_*` names are test gates and are ignored.

Surrounding whitespace is ignored in every setting that holds a value (list, address, number, mode, path), and a blank
value is unset except for DNS, where blank is invalid to prevent accidental fallback. Spaces inside a path are part of it. An on/off switch is exact: 1, 0, empty or unset.

Error messages name the variable and never repeat its value: values hold paths and addresses, and the message ends up
in MCP client logs and possibly in a model's context.

Numbers other than the slot count are not settings: they are the constants in `session_limits.py`.
"""

from __future__ import annotations

import difflib
import functools
import os
import sys
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass, field

from .handoff_remote import valid_tailnet_address
from .session_limits import (
    CEILINGS,
    IDLE_MAX_S,
    SESSION_MAX_REQUESTS_DEFAULT,
    SESSION_MAX_REQUESTS_RANGE,
    SESSION_MAX_S_DEFAULT,
    SESSION_MAX_S_RANGE,
    ShelfLife,
)

# Main settings
DNS = 'BELLJAR_DNS'
MAX_PAGE_BYTES = 'BELLJAR_MAX_PAGE_BYTES'
READER = 'BELLJAR_READER'
SESSIONS = 'BELLJAR_SESSIONS'
LOGIN = 'BELLJAR_LOGIN'
SECRET_DIR = 'BELLJAR_SECRET_DIR'
PACK_DIR = 'BELLJAR_PACK_DIR'
TAILSCALE_PHONE = 'BELLJAR_TAILSCALE_PHONE'
# Advanced
SESSION_SLOTS = 'BELLJAR_SESSION_SLOTS'
SESSION_IDLE_S = 'BELLJAR_SESSION_IDLE_S'
SESSION_AUTH_MODE = 'BELLJAR_SESSION_AUTH_MODE'
# Experimental (documented in their feature guides)
CONNECTIONS = 'BELLJAR_CONNECTIONS'
CONNECTION_DIR = 'BELLJAR_CONNECTION_DIR'
CONNECTION_KEY_FILE = 'BELLJAR_CONNECTION_KEY_FILE'
HANDOFF_CREDENTIALS = 'BELLJAR_HANDOFF_CREDENTIALS'
PREFER_ELICITATION = 'BELLJAR_HANDOFF_PREFER_ELICITATION'
HANDOFF_PAYMENT = 'BELLJAR_HANDOFF_PAYMENT'
SNAPSHOT_V3 = 'BELLJAR_SNAPSHOT_V3'
COMPACT = 'BELLJAR_COMPACT'
TEXT_ONLY = 'BELLJAR_TEXT_ONLY'
# Guidance is optional client metadata. Older launchers reject all unknown BELLJAR_* keys.
RESEARCH_SKILL = 'MCP_BELLJAR_RESEARCH_SKILL'
_LEGACY_GUIDE = 'BELLJAR_RESEARCH_SKILL'
SESSION_STATS = 'BELLJAR_SESSION_STATS'
ADAPTIVE_READY = 'BELLJAR_ADAPTIVE_READY'
SITE_TOOLS = 'BELLJAR_SITE_TOOLS'
SITE_NAVIGATE = 'BELLJAR_SITE_NAVIGATE'
SESSION_MAX_S = 'BELLJAR_SESSION_MAX_S'
SESSION_MAX_REQUESTS = 'BELLJAR_SESSION_MAX_REQUESTS'

KNOWN = frozenset({DNS, MAX_PAGE_BYTES, READER, SESSIONS, LOGIN, SECRET_DIR, PACK_DIR, TAILSCALE_PHONE, SESSION_SLOTS, SESSION_IDLE_S, SESSION_AUTH_MODE,
                   CONNECTIONS, CONNECTION_DIR, CONNECTION_KEY_FILE, HANDOFF_CREDENTIALS, PREFER_ELICITATION,
                   HANDOFF_PAYMENT, COMPACT, TEXT_ONLY, RESEARCH_SKILL, SESSION_STATS, ADAPTIVE_READY, SNAPSHOT_V3, SITE_TOOLS, SITE_NAVIGATE, SESSION_MAX_S,
                   SESSION_MAX_REQUESTS})
PREFIX = 'BELLJAR_'
# A static page download. The ceiling bounds the parse, which costs CPU in proportion to the page.
MAX_PAGE_BYTES_DEFAULT = 1_500_000
MAX_PAGE_BYTES_RANGE = (MAX_PAGE_BYTES_DEFAULT, 5_000_000)
TEST_PREFIX = 'BELLJAR_TEST_'
# Phylax Web was renamed Belljar. For one release, every PHYLAX_* setting is REFUSED at startup with its new name: a setting
# that was silently ignored could leave a protection off (or on) without the operator knowing.
LEGACY_PREFIX = 'PHYLAX_'
LEGACY_TEST_PREFIX = 'PHYLAX_TEST_'

LOGIN_PROMPT = 'prompt'
LOGIN_HANDOFF = 'handoff'
LOGIN_METHODS = (LOGIN_PROMPT, LOGIN_HANDOFF)
AUTH_MODES = ('readonly', 'standard')
DEFAULT_AUTH_MODE = AUTH_MODES[0]

_FIXED_LIMIT = ('removed: this limit is no longer configurable. Delete the variable: the built-in default then applies, '
                'which may be LOOSER than what you had set.')
_FIXED_LIMIT_NAMES = (
    *('PHYLAX_SESSION_' + n for n in ('WALL_S', 'REQUESTS', 'WIRE_BYTES', 'CONNECTIONS', 'CONCURRENT_TUNNELS',
                                      'ACTIONS', 'TYPED_CHARS', 'SECRETS', 'MEMORY_MB')),
    *('PHYLAX_HANDOFF_' + n for n in ('TTL_S', 'OPEN_S', 'VIEWER_LOST_S', 'MAX_FPS', 'QUALITY', 'MAX_FRAME_BYTES',
                                      'GESTURE_WINDOW_MS', 'WALL_ALLOWANCE_S', 'COUNT')),
    *('PHYLAX_SECRET_PROMPT_' + n for n in ('PROMPTS', 'PROMPTS_PER_ORIGIN', 'OTP_PROMPTS', 'TTL_S', 'DECLINES')),
)

# Old and removed names (from Phylax builds, hence PHYLAX_*), each with what to do instead. Present with ANY value (empty and
# "0" included): refused.
REJECTED: dict[str, str] = {
    'PHYLAX_WEB_SESSIONS': f'renamed: use {SESSIONS}=1 (or delete it to keep sessions off).',
    'PHYLAX_SESSION_HANDOFF': f'replaced: add "{LOGIN_HANDOFF}" to {LOGIN} (or delete it to keep the handoff off).',
    'PHYLAX_LOGIN_SECRET_PROMPT': f'replaced: add "{LOGIN_PROMPT}" to {LOGIN}.',
    'PHYLAX_HANDOFF_REMOTE': f'replaced: set {TAILSCALE_PHONE} to your phone\'s Tailscale address (unset: no remote access).',
    'PHYLAX_HANDOFF_REMOTE_PEERS': f'replaced: use {TAILSCALE_PHONE}, which takes exactly one address.',
    'PHYLAX_HANDOFF_REMOTE_HOSTNAME': 'removed: the phone link always uses this computer\'s Tailscale address. Delete it.',
    'PHYLAX_HANDOFF_REMOTE_ADDR': 'removed: this computer\'s address always comes from the Tailscale CLI. Delete it.',
    'PHYLAX_HANDOFF_REMOTE_ALLOW_LOCAL': 'removed: with a phone configured this computer is always refused. Delete it.',
    'PHYLAX_HANDOFF_NATIVE': ('removed: on macOS a local handoff always uses the native approval prompt, with a link only if '
                              'the prompt fails to start. Delete it.'),
    'PHYLAX_PSL_DIR': 'removed: the Public Suffix List committed in data/ is always used. Delete it.',
    'PHYLAX_WEB_USER_AGENT': 'removed: static fetches always send the built-in User-Agent. Delete it.',
    'PHYLAX_HANDOFF_FRAME_ANCESTORS': 'removed: the handoff viewer can never be framed. Delete it.',
    **dict.fromkeys(_FIXED_LIMIT_NAMES, _FIXED_LIMIT),
}
# The only removed limits that could be set to 0, which turned a feature off: say how to keep it off.
REJECTED.update({name: f'{_FIXED_LIMIT} If 0 turned {what} off for you, {instead}.' for name, what, instead in (
    ('PHYLAX_SESSION_SECRETS', 'secret filling', f'leave {SECRET_DIR} unset and leave "{LOGIN_PROMPT}" out of {LOGIN}'),
    ('PHYLAX_HANDOFF_COUNT', 'the handoff', f'leave "{LOGIN_HANDOFF}" out of {LOGIN}'),
    ('PHYLAX_HANDOFF_WALL_ALLOWANCE_S', 'the handoff', f'leave "{LOGIN_HANDOFF}" out of {LOGIN}'),
    ('PHYLAX_SECRET_PROMPT_PROMPTS', 'the native secret prompt', f'leave "{LOGIN_PROMPT}" out of {LOGIN}'),
)})


class ConfigError(ValueError):
    """The environment settings cannot be used. ``problems`` is ``((name, reason), ...)``; no value is ever in it."""

    def __init__(self, problems):
        self.problems = tuple(problems)
        lines = ['Belljar Web did not start: invalid environment settings.']
        lines += [f'  {name}: {reason}' for name, reason in self.problems]
        lines.append('Settings are described in README.md, "Environment variables".')
        super().__init__('\n'.join(lines))


@dataclass(frozen=True)
class Settings:
    dns_endpoint: tuple[str, str] | None = field(default=None, repr=False)
    sessions: bool = False
    login_prompt: bool = False
    login_handoff: bool = False
    secret_dir: str | None = field(default=None, repr=False)
    pack_dir: str | None = field(default=None, repr=False)
    tailscale_phone: str | None = field(default=None, repr=False)   # canonical form; None: no remote access
    session_slots: int = CEILINGS.slots
    session_idle_s: int = ShelfLife().idle_s
    auth_mode: str = DEFAULT_AUTH_MODE
    prefer_elicitation: bool = False
    handoff_credentials: bool = False
    handoff_payment: bool = False
    connections: bool = False
    connection_dir: str | None = field(default=None, repr=False)
    connection_key_file: str | None = field(default=None, repr=False)
    snapshot_v3: bool = False
    reader: bool = False
    compact: bool = False
    text_only: bool = False
    research_skill: bool = False
    session_stats: bool = False
    adaptive_ready: bool = False
    site_tools: bool = False
    site_navigate: bool = False
    session_max_s: int = SESSION_MAX_S_DEFAULT
    session_max_requests: int = SESSION_MAX_REQUESTS_DEFAULT
    max_page_bytes: int = MAX_PAGE_BYTES_DEFAULT


def _shown(name: str) -> str:
    """A variable name that is safe to print: one line, printable, short."""
    return ''.join(c if c.isascii() and c.isprintable() else '?' for c in name)[:80]


def _name_problems(env: Mapping[str, str]) -> list[tuple[str, str]]:
    found = []
    for name in sorted(env):
        upper = name.upper()
        if upper.startswith(LEGACY_PREFIX) and not name.startswith(LEGACY_TEST_PREFIX):
            if name in REJECTED:
                found.append((name, REJECTED[name]))
                continue
            renamed = PREFIX + upper[len(LEGACY_PREFIX):]
            found.append((_shown(name), f'renamed: Phylax is now Belljar. Use {renamed} with the same value.'
                          if renamed in KNOWN else 'renamed: Phylax is now Belljar, and this setting does not exist. Delete it.'))
            continue
        if not upper.startswith(PREFIX) or name.startswith(TEST_PREFIX) or name in KNOWN:
            continue
        if name in REJECTED:
            found.append((name, REJECTED[name]))
            continue
        close = difflib.get_close_matches(name.upper(), sorted(KNOWN), n=1, cutoff=0.8)
        hint = f' Did you mean {close[0]}?' if close else ' Delete it.'
        found.append((_shown(name), 'unknown setting.' + hint))
    return found


def _pack_dir_problem(directory: str) -> str | None:
    from .packs import directory_problem

    return directory_problem(directory)


def _pack_manifest_problems(directory: str) -> list[tuple[str, str]]:
    from .packs import PackError, load_registry

    try:
        load_registry(directory)
    except PackError as exc:
        return [(PACK_DIR, str(exc))]
    return []


def load(env: Mapping[str, str] | None = None, *, platform: str | None = None) -> Settings:
    """Parse and validate. Pure apart from reading `env` (default: this process's); raises ``ConfigError``."""
    env = os.environ if env is None else env
    platform = sys.platform if platform is None else platform
    if _LEGACY_GUIDE in env:
        env = dict(env)
        legacy = env.pop(_LEGACY_GUIDE)
        if RESEARCH_SKILL in env and legacy != env[RESEARCH_SKILL]:
            raise ConfigError([(_LEGACY_GUIDE, 'conflicting research guide settings')])
        env[RESEARCH_SKILL] = legacy
    problems = _name_problems(env)
    dns_endpoint = None
    if DNS in env:
        from .doh import endpoint
        try:
            dns_endpoint = endpoint(env[DNS].strip())
        except ValueError as exc:
            problems.append((DNS, str(exc)))

    def flag(name):
        raw = env.get(name)
        if raw not in (None, '', '0', '1'):
            problems.append((name, 'must be 1 (on), or unset, empty or 0 (off).'))
        return raw == '1'

    def path(name):
        raw = (env.get(name) or '').strip() or None
        if raw is not None and not os.path.isabs(raw):
            problems.append((name, 'must be an absolute path.'))
        return raw

    sessions = flag(SESSIONS)

    methods: set[str] = set()
    raw = (env.get(LOGIN) or '').strip()
    if raw:
        tokens = [token.strip() for token in raw.split(',')]
        if any(token not in LOGIN_METHODS for token in tokens):
            problems.append((LOGIN, f'must be a comma-separated list of: {", ".join(LOGIN_METHODS)}.'))
        else:
            methods = set(tokens)
            if LOGIN_PROMPT in methods and platform != 'darwin':
                problems.append((LOGIN, f'"{LOGIN_PROMPT}" is a macOS dialog: it is not available on this system.'))

    secret_dir = path(SECRET_DIR)
    pack_dir = path(PACK_DIR)
    if pack_dir is not None and not problems:
        reason = _pack_dir_problem(pack_dir)
        if reason:
            problems.append((PACK_DIR, reason))

    phone = None
    raw = (env.get(TAILSCALE_PHONE) or '').strip()
    if raw:
        address = valid_tailnet_address(raw)
        if address is None:
            reason = ('must be exactly one device\'s Tailscale address (100.64.0.0/10 or fd7a:115c:a1e0::/48): no list, host '
                      'name, port or brackets, and not a service or network address of those ranges.')
            problems.append((TAILSCALE_PHONE, reason))
        else:
            phone = str(address)

    slots = CEILINGS.slots
    slots_raw = (env.get(SESSION_SLOTS) or '').strip()
    if slots_raw:
        allowed = {str(n): n for n in range(1, CEILINGS.slots + 1)}
        if slots_raw in allowed:
            slots = allowed[slots_raw]
        else:
            problems.append((SESSION_SLOTS, f'must be a whole number from 1 to {CEILINGS.slots}.'))

    # Idle seconds before a quiet session is closed. At most IDLE_MAX_S (600 s), whatever the runaway ceiling.
    idle_s = ShelfLife().idle_s
    idle_max = IDLE_MAX_S
    idle_raw = (env.get(SESSION_IDLE_S) or '').strip()
    if idle_raw:
        if idle_raw.isascii() and idle_raw.isdigit() and 1 <= int(idle_raw) <= idle_max:
            idle_s = int(idle_raw)
        else:
            problems.append((SESSION_IDLE_S, f'must be a whole number of seconds from 1 to {idle_max}.'))

    auth_mode_raw = (env.get(SESSION_AUTH_MODE) or '').strip().lower()
    auth_mode = auth_mode_raw or DEFAULT_AUTH_MODE
    if auth_mode not in AUTH_MODES:
        problems.append((SESSION_AUTH_MODE, f'must be one of: {", ".join(AUTH_MODES)}.'))

    prefer_elicitation = flag(PREFER_ELICITATION)
    handoff_credentials = flag(HANDOFF_CREDENTIALS)
    handoff_payment = flag(HANDOFF_PAYMENT)
    connections = flag(CONNECTIONS)
    snapshot_v3 = flag(SNAPSHOT_V3)
    reader = flag(READER)
    compact = flag(COMPACT)
    text_only = flag(TEXT_ONLY)
    research_skill = flag(RESEARCH_SKILL)
    session_stats = flag(SESSION_STATS)
    adaptive_ready = flag(ADAPTIVE_READY)
    site_tools = flag(SITE_TOOLS)
    site_navigate = flag(SITE_NAVIGATE)
    # The runaway ceiling: a hard limit from open that activity never moves (the idle timeout is separate).
    max_low, max_high = SESSION_MAX_S_RANGE
    session_max_s = SESSION_MAX_S_DEFAULT
    max_raw = (env.get(SESSION_MAX_S) or '').strip()
    if max_raw:
        if max_raw.isascii() and max_raw.isdigit() and max_low <= int(max_raw) <= max_high:
            session_max_s = int(max_raw)
        else:
            problems.append((SESSION_MAX_S, f'must be a whole number of seconds from {max_low} to {max_high}.'))
    # The per-session request budget (BELLJAR_SESSION_MAX_REQUESTS): unset keeps the default, and every limit with it.
    req_low, req_high = SESSION_MAX_REQUESTS_RANGE
    session_max_requests = SESSION_MAX_REQUESTS_DEFAULT
    req_raw = (env.get(SESSION_MAX_REQUESTS) or '').strip()
    if req_raw:
        if req_raw.isascii() and req_raw.isdigit() and req_low <= int(req_raw) <= req_high:
            session_max_requests = int(req_raw)
        else:
            problems.append((SESSION_MAX_REQUESTS, f'must be a whole number of requests from {req_low} to {req_high}.'))
    page_low, page_high = MAX_PAGE_BYTES_RANGE
    max_page_bytes = MAX_PAGE_BYTES_DEFAULT
    page_raw = (env.get(MAX_PAGE_BYTES) or '').strip()
    if page_raw:
        if page_raw.isascii() and page_raw.isdigit() and page_low <= int(page_raw) <= page_high:
            max_page_bytes = int(page_raw)
        else:
            problems.append((MAX_PAGE_BYTES, f'must be a whole number of bytes from {page_low} to {page_high}.'))
    if connections and platform != 'darwin':
        problems.append((CONNECTIONS, 'connected accounts need the macOS sign-in window: not available on this system.'))
    connection_dir = path(CONNECTION_DIR)
    connection_key_file = path(CONNECTION_KEY_FILE)

    # Prerequisites are judged only once names and values are fine: with an old name or a bad value still there,
    # "X needs Y" would only restate the first problem.
    if not problems:
        handoff = LOGIN_HANDOFF in methods
        needs = (
            (READER, reader and sessions, f'cannot be combined with {SESSIONS}=1.'),
            (LOGIN, bool(methods) and not sessions, f'requires {SESSIONS}=1.'),
            (SECRET_DIR, secret_dir is not None and not sessions, f'requires {SESSIONS}=1.'),
            (PACK_DIR, pack_dir is not None and not sessions, f'requires {SESSIONS}=1.'),
            (SESSION_SLOTS, bool(slots_raw) and not sessions, f'requires {SESSIONS}=1.'),
            (SESSION_IDLE_S, bool(idle_raw) and not sessions, f'requires {SESSIONS}=1.'),
            (SESSION_AUTH_MODE, bool(auth_mode_raw) and not sessions, f'requires {SESSIONS}=1.'),
            (TAILSCALE_PHONE, phone is not None and not handoff, f'requires "{LOGIN_HANDOFF}" in {LOGIN}.'),
            (PREFER_ELICITATION, prefer_elicitation and not handoff, f'requires "{LOGIN_HANDOFF}" in {LOGIN}.'),
            (HANDOFF_CREDENTIALS, handoff_credentials and not handoff, f'requires "{LOGIN_HANDOFF}" in {LOGIN}.'),
            (HANDOFF_PAYMENT, handoff_payment and not handoff, f'requires "{LOGIN_HANDOFF}" in {LOGIN}.'),
            (CONNECTIONS, connections and not sessions, f'requires {SESSIONS}=1.'),
            (RESEARCH_SKILL, research_skill and not (reader or compact), f'requires {READER}=1 or {COMPACT}=1.'),
            (TEXT_ONLY, text_only and not compact, f'requires {COMPACT}=1.'),
            (COMPACT, compact and not sessions, f'requires {SESSIONS}=1.'),
            (SNAPSHOT_V3, snapshot_v3 and not sessions, f'requires {SESSIONS}=1.'),
            # Synthesis reads the v3 layout (result lists, the active overlay); without it there is nothing to build from.
            (SITE_TOOLS, site_tools and not snapshot_v3, f'requires {SNAPSHOT_V3}=1 (and {SESSIONS}=1).'),
            (SITE_NAVIGATE, site_navigate and not sessions, f'requires {SESSIONS}=1.'),
            (SESSION_MAX_S, bool(max_raw) and not sessions, f'requires {SESSIONS}=1.'),
            (SESSION_MAX_REQUESTS, bool(req_raw) and not sessions, f'requires {SESSIONS}=1.'),
            (CONNECTION_DIR, connection_dir is not None and not connections, f'requires {CONNECTIONS}=1.'),
            (CONNECTION_KEY_FILE, connection_key_file is not None and not connections, f'requires {CONNECTIONS}=1.'),
        )
        problems += [(name, reason) for name, unmet, reason in needs if unmet]
        if pack_dir is not None and not problems:
            problems += _pack_manifest_problems(pack_dir)

    if problems:
        raise ConfigError(problems)
    return Settings(dns_endpoint=dns_endpoint, sessions=sessions, login_prompt=LOGIN_PROMPT in methods, login_handoff=LOGIN_HANDOFF in methods,
                    secret_dir=secret_dir, pack_dir=pack_dir, tailscale_phone=phone, session_slots=slots,
                    session_idle_s=idle_s, auth_mode=auth_mode,
                    prefer_elicitation=prefer_elicitation, handoff_credentials=handoff_credentials,
                    handoff_payment=handoff_payment,
                    connections=connections, connection_dir=connection_dir, connection_key_file=connection_key_file,
                    research_skill=research_skill,
                    session_stats=session_stats, reader=reader, compact=compact, text_only=text_only, adaptive_ready=adaptive_ready,
                    snapshot_v3=snapshot_v3, site_tools=site_tools, site_navigate=site_navigate, session_max_s=session_max_s,
                    session_max_requests=session_max_requests, max_page_bytes=max_page_bytes)


@functools.cache
def settings() -> Settings:
    """This process's settings, read once. A ``ConfigError`` is not cached: it is raised again every time."""
    return load()


def reset() -> None:
    """Test hook: read the environment again on the next ``settings()``."""
    settings.cache_clear()


def session_limits() -> ShelfLife:
    """The session budgets: fixed constants, plus the numbers the operator may set (slots, idle time, the runaway ceiling and the
    request budget)."""
    current = settings()
    return ShelfLife(slots=current.session_slots, idle_s=current.session_idle_s, wall_s=current.session_max_s,
                     requests=current.session_max_requests)


def tokenizer_cache_dir() -> str:
    # Mirror tiktoken's cache lookup, including an explicitly disabled cache.
    return os.getenv('TIKTOKEN_CACHE_DIR', os.getenv('DATA_GYM_CACHE_DIR',
                                                     os.path.join(tempfile.gettempdir(), 'data-gym-cache')))
