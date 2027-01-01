"""Interactive-session budgets and hard ceilings (spec §3.4 and §8).

Every number here is a constant: only a code change moves a limit, so nothing in the environment, a page or a tool
argument can. The exceptions are the slot count, which the operator may lower, and the idle time, which the operator
may set from 1 s up to the wall (both in `config.session_limits()`). This module reads nothing.
"""

from dataclasses import dataclass

# The protocol between this host and the session container. It changes when an older image would enforce less than this
# host expects while looking the same, so a stale image must be refused (interactive sessions and browser fetch).
PROTOCOL_VERSION = 6
# What this host asks every session container for. The container's `ready` must echo exactly these.
CAPABILITIES = ('payment_handoff', 'navigate')

# The keys a `press` action may send (browse_act and the site packs share this one list).
KEY_ALLOWLIST = ("Enter", "Tab", "Escape", "ArrowUp", "ArrowDown", "ArrowLeft", "ArrowRight", "PageUp",
                 "PageDown", "Home", "End", "Backspace", "Space")

# Host -> container frames are capped by online.cjs's input line limit (100,000 bytes).
HOST_FRAME_MAX_BYTES = 100_000
# Container -> host: snapshot-bearing frames are capped in the container, and the host
# StreamReader has headroom above that cap.
CONTAINER_FRAME_MAX_BYTES = 2_000_000
STREAM_READER_LIMIT = 2_500_000

# Container exits on its own this long after the wall limit whatever the host does (§2.1 b).
CONTAINER_WALL_GRACE_S = 30
# A container whose owner pid is dead, or older than the longest it could live + this, is an orphan (§6).
ORPHAN_AGE_MARGIN_S = 60

# How long browse_open waits for another process that is in the middle of starting a session. Together with the
# memory probe and OPEN_CAP_S it has to fit inside TOOL_TIMEOUT_S.
ADMISSION_WAIT_S = 20
# Memory admission for a session that would run NEXT TO another one (never for the only one). The figure is what
# Docker's VM reports as MemAvailable. It must cover the new container growing to its whole cap plus a reserve
# for the session already running, which was measured at up to about 1.3 GiB (anon plus cache) when heavy and
# may still be small when we look. With the 2 GiB default: 2,560 MiB. Only a code change moves these.
SECOND_SESSION_FLOOR_MB = 2560
SECOND_SESSION_RESERVE_MB = 512
MEMORY_PROBE_TIMEOUT_S = 10
MEMORY_PROBE_CONTAINER_MB = 128
# Session containers only: the kernel kills them before the user's other containers when the VM runs out.
SESSION_OOM_SCORE_ADJ = 500


def second_session_min_available_mb(memory_mb: int) -> int:
    return max(SECOND_SESSION_FLOOR_MB, memory_mb + SECOND_SESSION_RESERVE_MB)
# Expired and closed session ids are remembered so the agent gets session_expired, not not_found.
EXPIRED_ID_TTL_S = 15 * 60

ACTION_CAP_S = 25
CALL_CAP_S = 75
TOOL_TIMEOUT_S = 90
# Startup of the container + first navigation: fetch allows 55 s end to end.
OPEN_CAP_S = 55
# Grace for the host to wait on a container frame beyond the action cap before declaring it hung.
HOST_FRAME_GRACE_S = 10


@dataclass(frozen=True)
class ShelfLife:
    """A session's budgets and lifetime (wall, idle, requests, bytes, actions...): how long it keeps on the shelf."""

    wall_s: int = 600
    # Long enough for a model turn plus a user's reading pause; the operator may lower it or raise it to the wall.
    idle_s: int = 300
    requests: int = 2_000
    wire_bytes: int = 120_000_000
    connections: int = 400
    concurrent_tunnels: int = 96
    actions: int = 120
    typed_chars: int = 2_000
    secrets: int = 6
    # Sessions run 2 GiB, not fetch's 1 GiB: the Etihad homepage's origin typeahead crashes the
    # renderer at 1 GiB within ~30 s of interaction. See "Phase 0 findings" (spike d).
    memory_mb: int = 2048
    # Interactive sessions on the whole machine (one per MCP process). The ceiling stays 2 until three are measured.
    slots: int = 2


# The most any limit may ever be. The container mirrors these (sandbox/session.cjs, pinned by a test), and every
# process counts `CEILINGS.slots` slot files whatever its own setting is.
# wall_s is the RUNAWAY CEILING (a hard limit from open, never moved by activity; BELLJAR_SESSION_MAX_S, default 600 s). The idle
# timeout is separate (idle_s, BELLJAR_SESSION_IDLE_S, at most IDLE_MAX_S) and restarts on every valid call
# (docs/design/session-navigate-and-lifetime.md).
CEILINGS = ShelfLife(wall_s=3_600, idle_s=600, requests=6_000, wire_bytes=300_000_000,
                         connections=1_000, concurrent_tunnels=128, actions=300,
                         typed_chars=4_000, secrets=10, memory_mb=3072, slots=2)


def container_limits(value):
    """The `limits` object carried in the `session_start` frame (container-side enforcement)."""
    return {'requests': value.requests, 'connections': value.connections,
            'concurrent_tunnels': value.concurrent_tunnels, 'wall_ms': value.wall_s * 1000}


# ---------------------------------------------------------------------------------------------
# The most an operator may set the idle timeout to, whatever the ceiling: a quiet session never holds a machine slot longer.
IDLE_MAX_S = 600
# The default runaway ceiling, and the range BELLJAR_SESSION_MAX_S may set it in.
SESSION_MAX_S_DEFAULT = 600
SESSION_MAX_S_RANGE = (600, CEILINGS.wall_s)
# The per-session request budget (every request the browser makes), and the range BELLJAR_SESSION_MAX_REQUESTS may set it in. A
# long same-site scan (navigate) spends about 75 requests per Google Flights result page.
SESSION_MAX_REQUESTS_DEFAULT = 2_000
SESSION_MAX_REQUESTS_RANGE = (SESSION_MAX_REQUESTS_DEFAULT, CEILINGS.requests)

# Same-site navigate (BELLJAR_SITE_NAVIGATE): per session, and the least time between two (a sooner one waits).
NAVIGATE_LIMIT = 60
NAVIGATE_INTERVAL_S = 2

# When a budget is worth repeating to the agent (``low_budgets``): about two full calls before it ends the session.
LOW_LEFT = {"actions": 16, "navigations": 6, "secrets": 1, "wall_s": 180}
TYPED_PER_CALL = 2048   # eight actions of 256 characters: with less than this left, the next call may be refused
SHORT_IDLE_S = 120      # an idle limit under this is always shown; a longer one restarts with every valid call


def low_budgets(remaining: dict, limits: ShelfLife) -> dict:
    """The entries of ``remaining`` that can end this session soon. What the network spends is judged by its share of the limit and by
    what the pages so far cost: fewer than three more such pages, with the 35% reserve of a batch estimate. An entry this function
    does not know is always kept."""
    pages = 1 + NAVIGATE_LIMIT - remaining.get("navigations", NAVIGATE_LIMIT)

    def low(key, left):
        if key in LOW_LEFT:
            return left <= LOW_LEFT[key]
        if key == "typed_chars":
            return left < min(limits.typed_chars, TYPED_PER_CALL + 1)
        if key == "idle_s":
            return limits.idle_s < SHORT_IDLE_S
        if key in ("requests", "wire_bytes", "connections"):
            limit = getattr(limits, key)
            return left * 5 <= limit or left * pages * 20 < 3 * (limit - left) * 27
        return True

    return {key: left for key, left in remaining.items() if low(key, left)}


# Human handoff (docs/design/session-mode-addendum-handoff-sso.md).
# A handoff may extend a session's ceiling up to max(that ceiling, HANDOFF_WALL_FLOOR_S): never shorten a long session.
HANDOFF_WALL_FLOOR_S = 1_500
# Absolute ceiling of a session that had a handoff (the most the host and the container accept for any wall).
HANDOFF_TOTAL_WALL_CEILING_S = max(CEILINGS.wall_s, HANDOFF_WALL_FLOOR_S)
# The longest one handoff may last, however often the viewer's "+2 min" is pressed.
HANDOFF_TTL_CEILING_S = 600
# A hostile container must not be able to push a frame past what the code ever allows.
HANDOFF_FRAME_BYTES_CEILING = 600_000
HANDOFF_BYTES_PER_S_BUDGET = 2_000_000


@dataclass(frozen=True)
class HandoffLimits:
    ttl_s: int = 300               # handoff lifetime (the viewer's "+2 min" can raise it to HANDOFF_TTL_CEILING_S)
    open_s: int = 180              # the viewer must open it within this (outcome not_opened)
    viewer_lost_s: int = 30        # a dropped viewer may re-attach within this
    max_fps: int = 10
    quality: int = 55
    max_frame_bytes: int = HANDOFF_FRAME_BYTES_CEILING
    gesture_window_ms: int = 5_000
    wall_allowance_s: int = 600    # wall time a handoff may add to the session
    count: int = 3                 # handoffs per session


def handoff_wall_ceiling_s(wall_s, allowance_s):
    """The wall a session that had a handoff may reach: wall + allowance, never above max(wall, 1,500 s). A session whose ceiling is
    already above 1,500 s (BELLJAR_SESSION_MAX_S) keeps it: a handoff never shortens it, and adds nothing past it."""
    return min(max(wall_s, HANDOFF_WALL_FLOOR_S), wall_s + allowance_s)


def max_session_lifetime_s(wall_s, allowance_s):
    """The longest a session with these limits can ever live. The one source for BOTH how far a handoff (or a
    native secret prompt) may move the wall AND the container's ``expires`` label, which cannot be rewritten
    later: a sibling's orphan sweep trusts that label, so the two must never drift apart."""
    return max(wall_s, handoff_wall_ceiling_s(wall_s, allowance_s))


# ---------------------------------------------------------------------------------------------
# Rung 2 native secret prompt limits (docs/design/session-mode-addendum-login-ladder.md).

@dataclass(frozen=True)
class SecretPromptLimits:
    prompts: int = 6               # per session (also bounded by ShelfLife.secrets)
    prompts_per_origin: int = 2    # password prompts per origin
    otp_prompts: int = 3           # otp prompts per session
    ttl_s: int = 120               # dialog timeout
    declines: int = 2              # consecutive/total cancels or timeouts before rung 2 disables for session
