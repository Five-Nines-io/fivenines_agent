"""The two connections of a session to our relay, as the agent tells of them.

The agent holds them: this end says when to open one and when to close it, and
learns when one is up or lost. Nothing is sent for one that is down.
"""

from collections.abc import Callable

from fivenines_agent.shell import local
from fivenines_agent.shell.forms import Fault
from fivenines_agent.shell.local import MACHINE, RECORDING
from fivenines_agent.shell.session import ERROR, NOT_STORED, SILENT_PAGE, Session

ENDED_BY_SERVER = 10

NEVER = float("inf")
DIAL_EVERY = 1.0  # each connection that comes back is written in the recording
WORDS_LIMIT = 10.0  # for the agent to take what is left for a page that is over
STOP_LIMIT = 10.0  # for the end of the recording to leave, after a TERM

# What our server says of an end that leaves the person trusted. For any other
# word, one that we do not know included, nothing of the session goes on.
TRUSTED = ("ended", "host_deleted", "plan", "server_unreachable")

ENDED, ENDED_BY_US, NOT_WRITTEN, NEVER_CAME = 1000, 4003, 4004, 4005
# A message that is not allowed, or too big. Others below 4000 are drops.
BROKEN = (1008, 1009)
DROPS = (4001, 4002)


def is_drop(code: int) -> bool:
    """Whether to open the connection again after this close."""
    if code < 4000:
        return code != ENDED and code not in BROKEN
    return code in DROPS


class _Side:
    def __init__(self, up: bool, dial_at: float) -> None:
        self.up = up
        self.asked = False  # the agent was told to open it
        self.done = False  # nothing more to say or to hear
        self.dial_at = dial_at
        self.dialled_at = -NEVER

    def lost(self, now: float) -> None:
        self.up = False
        if not self.done:
            self.dial_at = max(now, self.dialled_at + DIAL_EVERY)


class Relayed:
    def __init__(self, session: Session, say: Callable[[str], None], now: float):
        self._session = session
        self._say = say
        self.leave_at = self._words_until = NEVER  # `leave_at`: after a TERM
        # Whether nothing of the session may go on after its end, not even a
        # package manager at work.
        self.all_at_once = False
        # The request came on the first one, which is up then.
        self._machine = _Side(True, NEVER)
        self._recording = _Side(False, now)
        self._sides = {MACHINE: self._machine, RECORDING: self._recording}
        self._ours: list[bytes] = []
        self._page_next = True

    @property
    def over(self) -> bool:
        return self._machine.done and self._recording.done

    def next_time(self) -> float:
        session = self._session
        until = NEVER if self._recording.done else session.store_until
        dials = [side.dial_at for side in self._sides.values()]
        words = NEVER if self._machine.done else self._words_until
        return min(session.next_time(), until, self.leave_at, words, *dials)

    # --- what the agent says ----------------------------------------------------

    def receive(self, now: float, message: bytes) -> None:
        kind = message[0]
        if kind > local.HANG_UP:
            return  # from a newer agent
        which = local.side(message)
        if which is not None:
            self._relayed(now, which, message)
        elif kind == local.CONNECTED:
            self._connected(now, local.read_connected(message))
        elif kind == local.LOST:
            self._lost(now, *local.read_lost(message))
        else:
            raise Fault("not a message for a session")

    def _relayed(self, now: float, which: int, message: bytes) -> None:
        side = self._sides[which]
        if side.done or not side.up:
            return  # it was on its way when we hung up
        if which == MACHINE:
            self._session.page_message(now, message)
        else:
            self._session.store_message(now, message)

    def _connected(self, now: float, which: int) -> None:
        side = self._sides[which]
        if side.done:
            return
        if not side.asked:
            raise Fault("a connection that was not asked for")
        side.asked, side.up = False, True
        if which == MACHINE:
            self._session.page_back(now)

    def _down(self, now: float, which: int) -> None:
        self._sides[which].lost(now)
        if which == MACHINE:
            self._session.page_lost(now)
        else:
            self._session.store_lost()

    def _lost(self, now: float, which: int, code: int, reason: str) -> None:
        side = self._sides[which]
        if side.done or not side.up:
            # Also a dial that fails: the agent tries it again by itself, until it
            # works or we hang up. We ask once.
            return
        final = not is_drop(code)
        if code == ENDED_BY_US and reason not in TRUSTED:
            self.all_at_once = True
        # A session that is ended by our server still sends its recording.
        if final and which == MACHINE:
            self._hang_up(which, "over")  # the agent would take it for a crash
        side.done = side.done or (final and code != ENDED_BY_US)
        self._down(now, which)
        if not final:
            return
        name = "page" if which == MACHINE else "recording"
        if not (which == RECORDING and self._session.recording_whole):
            self._say(f"the connection of the {name} is over: {code} {reason}")
        if self._session.reason is None:
            self._session.end(now, self._why(which, code))

    @staticmethod
    def _why(which: int, code: int) -> int:
        """The reason that the recording keeps."""
        if code == ENDED_BY_US:
            return ENDED_BY_SERVER
        if which == RECORDING or code == NOT_WRITTEN:
            return NOT_STORED
        return SILENT_PAGE if code in (ENDED, NEVER_CAME) else ERROR

    def agent_gone(self, now: float) -> None:
        """Its connection to us is over, and with it the two that it held."""
        self._ours.clear()
        for which, side in self._sides.items():
            side.asked = False
            if side.up:
                self._down(now, which)

    def agent_back(self, now: float) -> None:
        """Another connection of the agent, which has neither of the two."""
        self.agent_gone(now)
        for side in self._sides.values():
            side.lost(now)

    # --- what we say --------------------------------------------------------------

    def stop(self, now: float, reason: int, wait: float = 0.0) -> None:
        """A TERM: the session ends, and we leave soon, whatever is left. After `wait`
        seconds when a package manager may finish first."""
        self.leave_at = min(self.leave_at, now + wait + STOP_LIMIT)
        self.all_at_once = self.all_at_once or not wait
        if self._session.reason is None:
            self._session.end(now, reason)

    def leave_soon(self, now: float) -> None:
        self.leave_at = min(self.leave_at, now + STOP_LIMIT)

    def _hang_up(self, which: int, word: str) -> None:
        side = self._sides[which]
        if not side.done:
            side.done, side.up, side.dial_at = True, False, NEVER
            self._ours.append(local.hang_up(which, 1000, word))

    def tick(self, now: float) -> None:
        session = self._session
        session.tick(now)
        # The last words leave before the end of their connection, unless the agent
        # takes nothing any more.
        if session.page_over:
            self._words_until = min(self._words_until, now + WORDS_LIMIT)
            if not session.to_page or now >= self._words_until:
                self._hang_up(MACHINE, "ended")
        if session.store_over:
            self._hang_up(RECORDING, "broken")
        elif session.reason is not None:
            if not (session.has_recording or self._recording.up):
                self._hang_up(RECORDING, "no_recording")
            elif now >= session.store_until:
                self._hang_up(RECORDING, "too_late")
        if now >= self.leave_at:
            self._hang_up(MACHINE, "stopping")
            self._hang_up(RECORDING, "stopping")
        for which, side in self._sides.items():
            if not side.done and now >= side.dial_at:
                side.dial_at, side.dialled_at, side.asked = NEVER, now, True
                self._ours.append(local.dial(which))

    def take(self, room: int) -> list[bytes]:
        """What goes to the agent now, about `room` bytes: a message of the page
        and one of the recording in turns."""
        left, self._ours = self._ours, []
        page, store = self._session.to_page, self._session.to_store
        while room > 0 and (page or store):
            box = page if page and (self._page_next or not store) else store
            self._page_next = box is store
            left.append(box.pop(0))
            room -= len(left[-1])
        return left
