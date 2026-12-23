"""An accepted session on this machine: its terminal, its processes, the agent's
connection, and one loop for all of it. The decisions are in session.py (the
protocol) and relayed.py (the connections)."""

import select
import time
from collections.abc import Callable

from fivenines_agent.shell import local
from fivenines_agent.shell.forms import Fault, fingerprint
from fivenines_agent.shell.link import Link, Wake, wait
from fivenines_agent.shell.opening import Accepted, why_stopped
from fivenines_agent.shell.processes import (
    children,
    end_all,
    has_ended,
    take_away_others,
)
from fivenines_agent.shell.relayed import Relayed
from fivenines_agent.shell.session import ERROR, NEVER, Session
from fivenines_agent.shell.settings import Machine
from fivenines_agent.shell.terminal import Terminal, start_shell

FIRST_LINE = b"[fivenines] This session is recorded.\r\n"
OUT_MOST = 131_072  # what waits for the agent, beside what the session keeps
WRITE_MOST = 4096
# Of 32,768 bytes each. The kernel holds less than one of them for a terminal (8 KB, and
# the 4 KB of the line discipline): the others are for a read that comes back short.
LAST_READS = 4
END_EVERY = 0.05
END_LIMIT = 10.0  # for a process that the kernel holds
SEAL_LIMIT = 2.0  # for the recording, which does not wait for that one

WORDS = {
    1: "exit",
    2: "closed",
    3: "time_limit",
    4: "idle",
    5: "page_silent",
    6: "recording_full",
    7: "shell_off",
    8: "key_removed",
    9: "recording_not_stored",
    10: "ended_by_server",
    11: "machine_stopping",
    12: "error",
}


class Running:
    def __init__(
        self,
        accepted: Accepted,
        link: Link,
        wake: Wake,
        machine: Machine,
        network: int | None,
        say: Callable[[str], None],
        clock: Callable[[], float],
    ) -> None:
        self._opened = accepted.opened
        self._place = accepted.place
        self._way_back = accepted.way_back
        self.link: Link | None = link
        self._wake = wake
        self._machine = machine
        self._network = network
        self._log = say
        self._clock = clock
        now = clock()
        self._session = Session(
            accepted.opened, accepted.identity, accepted.settings.recipient, now
        )
        self._relayed = Relayed(self._session, self._say, now)
        self._spare = children()
        self._terminal: Terminal | None = None
        self._clean = False  # the terminal is closed and nothing is left of it
        self._clean_at = NEVER
        self._clean_until = self._seal_until = NEVER
        self._more_dead = False

    def _say(self, text: str) -> None:
        self._log(f"session {self._opened.session}: {text}")

    @property
    def leave_at(self) -> float:
        """The latest, after a TERM."""
        return self._relayed.leave_at

    def run(self, messages: list[bytes], stopped: bool) -> None:
        """`messages` came right behind the request, `stopped` is a TERM that
        came with it: both count before any terminal is started."""
        try:
            self._hear(self._clock(), messages)
            self._look(stopped)
            while not (self._relayed.over and self._clean):
                self._wait()
                self._come_back(self._clock())
                messages = self.link.heard() if self.link else []
                self._hear(self._clock(), messages)
                self._look(self._wake.told_to_stop())
            self._say_what_is_kept()
        finally:
            self._way_back.leave()
            if not self._clean:  # an error of ours
                self._end_processes(self._clock() + END_LIMIT)

    def _look(self, stopped: bool) -> None:
        if stopped:
            key = fingerprint(self._opened.account.point)
            why = why_stopped(self._machine, key)
            self._relayed.stop(self._clock(), why)
        # Read here, after all that can take time: what was typed too long ago
        # never reaches the terminal.
        now = self._clock()
        self._relayed.tick(now)
        self._work(now)
        self._relayed.tick(now)
        room = OUT_MOST - (self.link.waits if self.link else 0)
        messages = self._relayed.take(room)
        if self.link:
            self.link.say(messages)

    def _wait(self) -> None:
        wants = {self._wake.fileno(): select.POLLIN}
        wants[self._way_back.fileno()] = select.POLLIN
        if self.link:
            wants[self.link.fileno()] = self.link.events
        if self._terminal:
            events = select.POLLIN if self._session.reads_terminal else 0
            events |= select.POLLOUT if events and self._session.to_terminal else 0
            if events:  # without it the kernel would still say that it is over
                wants[self._terminal.fileno()] = events
        until = min(self._relayed.next_time(), self._clean_at)
        wait(0 if self._more_dead else until - self._clock(), wants)

    # --- the agent ------------------------------------------------------------------

    def _come_back(self, now: float) -> None:
        """The agent after a restart, by the way back: the newest one counts."""
        came = self._way_back.accept()
        if came is None:
            return
        try:
            wanted = self._machine.user(self._machine.agent).pw_uid
            found = local.peer_uid(came)
        except KeyError:
            wanted, found = 0, -1
        if found != wanted:
            came.close()
            return
        if self.link:
            self.link.close()
        self.link = Link(came)
        self._relayed.agent_back(now)
        self._say("the agent came back")

    def _hear(self, now: float, messages: list[bytes]) -> None:
        if not self.link:
            return
        try:
            for message in messages:
                self._relayed.receive(now, message)
        except Fault as fault:
            self.link.over = f"it broke the rules between us: {fault}"
        if self.link.over:
            self._say(f"the agent's connection ended: {self.link.over}")
            self.link.close()
            self.link = None
            self._relayed.agent_gone(now)

    # --- the terminal ---------------------------------------------------------------

    def _work(self, now: float) -> None:
        session = self._session
        if session.wants_terminal:
            self._start(now)
        elif self._terminal and session.reason is None:
            self._carry(now, self._terminal)
        if session.reason is not None and not self._clean:
            self._end(now)

    def _start(self, now: float) -> None:
        session, user = self._session, self._opened.account.user
        try:
            self._terminal = start_shell(
                self._machine, user, session.size, self._network
            )
        except (OSError, KeyError) as error:
            self._say(f"no terminal could be opened: {error}")
            session.end(now, ERROR)
            return
        session.terminal_started(now, int(time.time()))
        session.output(now, FIRST_LINE)
        self._say(f"the shell of {user} is process {self._terminal.pid}")

    def _carry(self, now: float, terminal: Terminal) -> None:
        session = self._session
        self._more_dead = take_away_others({terminal.pid, *self._spare})
        if terminal.over or has_ended(terminal.pid):
            for _ in range(LAST_READS):
                data = terminal.read()
                if data:
                    session.output(now, data)
            session.exited(now)
            return
        terminal.resize(session.size)
        if session.to_terminal and session.reads_terminal:
            # The session was asked just before (`tick`): typing that is too late
            # is gone. Nothing runs whose output would not be read.
            session.taken(now, terminal.write(bytes(session.to_terminal[:WRITE_MOST])))
        if session.reads_terminal and (data := terminal.read()):
            session.output(now, data)

    # --- the end ----------------------------------------------------------------------

    def _end(self, now: float) -> None:
        """Nobody types any more, then nothing of it is left, then its place is
        another's. The recording can still be on its way."""
        self._more_dead = False
        if self._clean_until == NEVER:
            self._clean_until = now + END_LIMIT
            self._seal_until = now + SEAL_LIMIT
        self._clean_at = now + END_EVERY
        left = end_all(self._spare)
        if self._seal_until != NEVER and (not left or now >= self._seal_until):
            self._seal_until = NEVER
            self._seal(now)
        if left and now < self._clean_until:
            return
        if left:
            self._say(f"{left} of its processes do not end")
        self._clean, self._clean_at = True, NEVER
        self._place.leave()

    def _seal(self, now: float) -> None:
        """What was shown until the last program ended is in the recording."""
        session, terminal = self._session, self._terminal
        for _ in range(LAST_READS if terminal else 0):
            data = terminal.read() if terminal else b""
            if data:
                session.last_output(now, data)
        self._close_terminal()
        session.seal(now)
        word = WORDS[session.reason or ERROR]
        seal = session.recording_hash or "nothing was recorded"
        self._say(f"ended: {word}. The recording's hash: {seal}")

    def _close_terminal(self) -> None:
        if self._terminal:
            self._terminal.close()
            self._terminal = None

    def _end_processes(self, until: float) -> None:
        self._close_terminal()
        while end_all(self._spare) and self._clock() < until:
            wait(END_EVERY, {})
        self._place.leave()

    def _say_what_is_kept(self) -> None:
        stored, whole = self._session.recording_sizes
        if self._session.has_recording:
            self._say(f"the server has {stored} of the recording's {whole} bytes")
