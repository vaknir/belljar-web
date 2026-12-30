"""The one human step on this machine, and telling the user WHICH agent is asking.

Several agents share one person. Two things follow:

* **One step at a time** (a handoff, a native password prompt or a desktop sign-in window): `HumanStepGate`.
* **The user must be able to tell whose step is on screen.** Site and origin do not: two agents can work on one site,
  and an agent that asks again the moment another's dialog closes shows an identical one. So every window of a request
  shows a short random REQUEST CODE that its own agent was given beforehand, to repeat in its chat. Each server draws
  its own codes; nothing from a page, a tool argument or another process goes into one, and no result, file or refusal
  carries another process's code. It is not a secret (it is on screen and in a process argument list): what it gives is
  that Belljar never shows agent A's code on a window that belongs to agent B.

"Busy" must not be a free signal either, or an agent could ask in a loop and take the step the instant it is freed.
So a busy refusal is bounded per session and per server, starts a cooldown during which nothing is even probed, and
after another server's step has been on screen the step stays "busy" to everybody else for a short quiet period.
All numbers are code constants, read at call time.
"""

import contextlib
import os
import secrets
import time
from collections import deque
from pathlib import Path

from .locks import Lease, try_lock

HUMAN_STEP_BUSY = 'human_step_busy'
HUMAN_STEP_LIMIT = 'human_step_limit'
UNAVAILABLE = 'unavailable'  # the lock itself cannot be used

# Fixed texts. The busy one says nothing about the other step: not what it is, whose it is, or whether it has just ended.
HUMAN_STEP_BUSY_HINT = (
    'Another human step (a handoff, a password prompt or a sign-in window) is waiting for the user on this machine, or has only '
    'just ended. Nothing was started and none of the session\'s handoff or prompt allowance was used, but this refusal is counted: '
    'after a few, human steps are refused. Ask the user to tell you when they have finished or cancelled the other one, wait at '
    'least 30 seconds, then try once. Never retry in a loop.')
HUMAN_STEP_LIMIT_HINT = (
    'Human steps were refused too often because another one was waiting for the user. No handoff, password prompt or sign-in '
    'window can be started from this session now. Tell the user, and do not retry.')
HUMAN_STEP_HINTS = {HUMAN_STEP_BUSY: HUMAN_STEP_BUSY_HINT, HUMAN_STEP_LIMIT: HUMAN_STEP_LIMIT_HINT}

BUSY_BUDGET_PER_SESSION = 3
BUSY_BUDGET_PER_PROCESS = 6   # in BUSY_WINDOW_S: closing and reopening a session does not buy a new allowance
BUSY_WINDOW_S = 600
BUSY_COOLDOWN_S = 30
QUIET_S = 20

# ---------------------------------------------------------------------------------------------
# The request code
# ---------------------------------------------------------------------------------------------

_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'  # nothing that reads as something else (0/O, 1/I/L)


def new_request_code() -> str:
    """About 30 bits, from the OS generator. Takes no argument on purpose: nothing can influence it."""
    return '-'.join(''.join(secrets.choice(_ALPHABET) for _ in range(3)) for _ in range(2))


def dialog_code_lines(request_code: str) -> str:
    """The FIRST lines of every Belljar dialog, above anything derived from an address."""
    return (f'Request code: {request_code}\n'
            'Continue only if the chat you are doing this for shows the same code. Otherwise choose Cancel.')


# For the agent, next to a decision that offers a human step and so BEFORE anything can be on screen.
AGENT_CODE_NOTE = (
    ' Request code: {code}. BEFORE you start any password prompt, secret request, handoff or sign-in window for this, write '
    'this code to the user in this chat, and tell them to use only a Belljar window or page that shows exactly this code (if '
    'your host\'s secret request has a description, put the code in it). A window with another code, or with none, belongs '
    'to another agent: they should cancel it.')
CONNECT_CODE_MESSAGE = (
    'Nothing is open yet. Request code: {code}. Write this code to the user in this chat now and tell them that a sign-in '
    'window for {site} will show it, and to use it only if the code is exactly this one. After you have told them, call '
    'browse_connect again with the same URL.')
OPEN_CODE_MESSAGE = (
    'Nothing is open yet. {site} has a saved sign-in, and the user approves every open of it. Request code: {code}. Write this '
    'code to the user in this chat now and tell them that a Belljar dialog for {site} will show it, and to choose Open only if '
    'the code is exactly this one. After you have told them, call browse_open again with the same URL. The dialog closes by '
    'itself after {seconds} seconds.')


# ---------------------------------------------------------------------------------------------
# The gate
# ---------------------------------------------------------------------------------------------

class BusyBudget:
    """One session's count of busy refusals."""

    def __init__(self):
        self.refused = 0


class HumanStep:
    """The held step. Release it once nothing of it can be on screen any more. If `shown` was called, the release
    leaves a record in the lock file (who, and through the file time when), which starts the quiet period."""

    def __init__(self, lease: Lease, owner: str):
        self._lease, self._owner, self._shown = lease, owner.encode('ascii'), False

    def shown(self) -> None:
        self._shown = True

    def attach(self, *others: Lease) -> None:
        self._lease.attach(*others)

    def release(self) -> None:
        fd = self._lease.fd
        if self._shown and fd is not None:
            with contextlib.suppress(OSError):
                os.ftruncate(fd, 0)
                os.pwrite(fd, self._owner, 0)
        self._lease.release()


class HumanStepGate:
    """One per server process. `prepare` checks the lock directory before the lock in it is used."""

    def __init__(self, path, *, prepare=None, clock=time.monotonic, wall_clock=time.time):
        self.path = Path(path)
        self.prepare = prepare
        self.clock, self.wall_clock = clock, wall_clock
        self._owner = secrets.token_hex(16)  # random and meaningless: identifies "the same server" in the lock file
        self._refused: deque = deque()
        self._cooldown_until = float('-inf')

    def exhausted(self, budget: BusyBudget | None = None) -> bool:
        now = self.clock()
        while self._refused and now - self._refused[0] >= BUSY_WINDOW_S:
            self._refused.popleft()
        return (len(self._refused) >= BUSY_BUDGET_PER_PROCESS
                or (budget is not None and budget.refused >= BUSY_BUDGET_PER_SESSION))

    def acquire(self, budget: BusyBudget | None = None):
        """(step, None) or (None, refusal). Never blocks."""
        if self.exhausted(budget):
            return None, HUMAN_STEP_LIMIT
        if self.clock() < self._cooldown_until:
            return None, self._busy(budget)  # not probed: the answer cannot show when the step was freed
        try:
            if self.prepare is not None:
                self.prepare()
            lease = try_lock(self.path)
        except OSError:
            return None, UNAVAILABLE
        if lease is not None and self._others_quiet_period(lease.fd):
            lease.release()
            lease = None
        if lease is None:
            self._cooldown_until = self.clock() + BUSY_COOLDOWN_S
            return None, self._busy(budget)
        return HumanStep(lease, self._owner), None

    def _busy(self, budget):
        self._refused.append(self.clock())
        if budget is not None:
            budget.refused += 1
        return HUMAN_STEP_BUSY

    def _others_quiet_period(self, fd: int) -> bool:
        try:
            record = os.pread(fd, 64, 0)
            age = self.wall_clock() - os.fstat(fd).st_mtime
        except OSError:
            return True
        # A file time far in the future (the clock was set back) must not keep the step busy for hours.
        return bool(record) and record != self._owner.encode('ascii') and -QUIET_S < age < QUIET_S
