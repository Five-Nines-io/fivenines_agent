"""An accepted session on this machine: its terminal, its processes, the agent's
connection, and one loop for all of it. The decisions are in session.py (the
protocol) and relayed.py (the connections)."""

import errno
import os
import pwd
import select
import time
from collections.abc import Callable

from fivenines_agent.shell import local
from fivenines_agent.shell.files import Unusable
from fivenines_agent.shell.forms import Fault, fingerprint
from fivenines_agent.shell.link import Link, Wake, wait
from fivenines_agent.shell.machine import Machine
from fivenines_agent.shell.opening import MACHINE_STOPPING, Accepted, why_stopped
from fivenines_agent.shell.packages import (
    TICKS,
    Named,
    Process,
    holders,
    may_run,
    repair,
    ticks,
)
from fivenines_agent.shell.processes import (
    NO_NUMBER,
    audit_session,
    end_all,
    hang_up,
    has_ended,
    is_left,
    is_stopped,
    take_away_others,
    terminals_of,
    wake,
    whom_to_wake,
)
from fivenines_agent.shell.relayed import Relayed
from fivenines_agent.shell.session import ERROR, NEVER, Session
from fivenines_agent.shell.settings import why_not
from fivenines_agent.shell.terminal import Terminal, leave_no_background, start_shell

FIRST_LINES = (
    b"[fivenines] This session is recorded.\r\n"
    b"[fivenines] All that you start here ends with it.\r\n"
)
FOR_SUDO = (
    b"[fivenines] To keep a command running after it: sudo systemd-run COMMAND\r\n"
)
OUT_MOST = 131_072  # what waits for the agent, beside what the session keeps
WRITE_MOST = 4096
# Of 32,768 bytes each. A terminal that nobody reads was seen to hold 69,376 bytes on
# Linux 3.10, 25,644 on 6.8 and 20,480 on 5.14 and 6.1. These are no limits: other writes
# can give more, and nothing is measured between 3.10 and 5.14. Four reads take 131,072.
LAST_READS = 4
END_EVERY = 0.05
END_LIMIT = 10.0  # for a process that the kernel holds
SEAL_LIMIT = 2.0  # for the recording, which does not wait for that one
LOCKS_EVERY = 2.0
FINISH_EVERY = 0.5
FINISH_LIMIT = 600.0  # for a package manager at work when the session ends
# Ctrl-Q, after a Ctrl-S. A terminal in this one (sudo makes some) gets it as well: this
# one hands every key on then.
SHOW_AGAIN = b"\x11"
STOP_FINISH = 90.0  # for the same when the machine stops, as systemd gives a login
# dnf lets go of the lock before it writes what it did. One that had it less than this
# ago is still at work; later, it can be a shell of root that took it once.
AFTER_LOCK = 60.0
UNSURE_LIMIT = 10.0  # when it cannot be known whether there is one
HANG_UP_LIMIT = 5.0  # for a program to clean, once it is hung up
OTHERS_AFTER = 2.0  # of it, when the shell and what is in front were told
HANG_UP_EVERY = 0.01  # and a tenth of the time since then
OVER = 0.0  # that time, for good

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


class Stopped(Exception):
    """A TERM, or the end of the session, came before the shell ran anything."""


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
        self._terminal: Terminal | None = None
        self._began = now  # the recording, with the shell
        self._clean = False  # the terminal is closed and nothing is left of it
        self._clean_at = NEVER
        self._clean_until = self._seal_until = NEVER
        self._more_dead = False
        self._locks_at = now
        self._holds: dict[Process, str] = {}  # who is waited for, and its lock
        # All that were seen with a lock, and until when each counts without it.
        self._seen: dict[Process, tuple[str, float]] = {}
        self._at_work: dict[Process, str] = {}  # who holds the idle clock
        self._unplaced: Named = {}  # had it, and can be of this session
        self._unsure = False  # the last look for it failed
        self._unsure_until = NEVER
        self._finish_until = self._stop_until = NEVER
        self._shows = False  # it was told to go on, if a Ctrl-S had stopped it
        self._finished = False  # nobody is waited for any more
        self._hung_up_at = self._others_at = self._hang_up_until = NEVER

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
                self._listen()
                if self._look_for_locks():
                    self._listen()  # to what came meanwhile: it counts first
                self._look(self._wake.told_to_stop())
            self._say_what_is_kept()
        finally:
            self._way_back.leave()
            if not self._clean:
                self._end_after_an_error()

    def _listen(self) -> None:
        self._come_back(self._clock())
        messages = self.link.heard() if self.link else []
        self._hear(self._clock(), messages)

    def _look_for_locks(self) -> bool:
        """Whether it was the time to look. It can take long on a busy machine, so
        nothing that is asked before it is used after it."""
        now = self._clock()
        over = not self._terminal or self._session.reason is not None
        if over or now < self._locks_at:
            return False
        since = ticks() - AFTER_LOCK * TICKS
        self._unplaced = {
            pid: named for pid, named in self._unplaced.items() if named[1] > since
        }
        held = self._holders(now)
        if self._unsure:  # who was at work is, for as long as it runs
            last = self._at_work.items()
            held = {one: path for one, path in last if may_run(one)} | held
        self._at_work = held
        self._seen = {one: said for one, said in self._seen.items() if now < said[1]}
        for one, path in held.items():
            self._seen[one] = path, now + AFTER_LOCK
        self._session.hold_idle(now, bool(held))
        # From the end of this look, which can take longer than that: what is typed
        # goes in between two looks.
        self._locks_at = self._clock() + LOCKS_EVERY
        return True

    def _look(self, stopped: bool) -> None:
        if stopped:
            why, waits = self._told()
            self._relayed.stop(self._clock(), why, waits)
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

    def _told(self) -> tuple[int, float]:
        """What a TERM means, and how long a package manager may still go on. Only
        when the machine stops: root who signals for another reason wants an end."""
        why = why_stopped(self._machine, fingerprint(self._opened.account.point))
        if why != MACHINE_STOPPING or self._finished and self._hang_up_until == OVER:
            return why, 0.0
        self._stop_until = min(self._stop_until, self._clock() + STOP_FINISH)
        return why, STOP_FINISH

    def _wait(self) -> None:
        wants = {self._wake.fileno(): select.POLLIN}
        wants[self._way_back.fileno()] = select.POLLIN
        if self.link:
            wants[self.link.fileno()] = self.link.events
        if self._terminal:
            unsure = self._unsure_until != NEVER
            reads = self._session.reads_terminal or self._holds or unsure
            events = select.POLLIN if reads and not self._terminal.over else 0
            events |= select.POLLOUT if events and self._session.to_terminal else 0
            if events:  # without it the kernel would still say that it is over
                wants[self._terminal.fileno()] = events
        until = min(self._relayed.next_time(), self._clean_at)
        if self._terminal and self._session.reason is None:
            until = min(until, self._locks_at)  # before the idle limit comes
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
        elif self._clean:
            # What goes on in another unit can end while the recording is on its way.
            self._more_dead = take_away_others()

    def _start(self, now: float) -> None:
        session, account = self._session, self._opened.account
        user = account.user
        self._began = now  # of a shell that never asks for the word
        try:
            self._terminal = start_shell(
                self._machine, user, session.size, self._network, self._let_it_run
            )
        except Stopped as why:
            self._say(f"{why} before the shell ran anything")
            return  # the loop looks at once why
        except (OSError, KeyError, Unusable) as error:
            self._say(f"no terminal could be opened: {error}")
            session.end(self._clock(), ERROR)
            return
        # The time at which the limits were asked. One that was reached since is
        # for the next look, when there is something to end.
        session.terminal_started(self._began, int(time.time()))
        session.output(self._began, FIRST_LINES + FOR_SUDO * account.sudo)
        self._say(f"the shell of {user} is process {self._terminal.pid}")

    def _let_it_run(
        self, pid: int, account: pwd.struct_passwd, groups: list[int]
    ) -> tuple[int, int]:
        """The last thing before the shell runs. What must be true then is asked here:
        the request was accepted some time ago. The new process was made ready with the
        numbers of `account` and with `groups`: they must be the account's still.

        Its number is written in the place, for the one that looks after a kill
        (`cleaner.py`): what could not be found again then is never started.

        The size of its terminal is the page's last one, as the recording says it."""
        user = self._opened.account.user
        if why := why_not(self._machine, user):
            raise PermissionError(why)
        now = self._machine.user(user)
        same = (now.pw_uid, now.pw_gid) == (account.pw_uid, account.pw_gid)
        if not same or set(os.getgrouplist(user, now.pw_gid)) != set(groups):
            raise PermissionError(f"{user} has other numbers or groups now")
        number = audit_session(pid)
        if number is None or number == audit_session("self"):
            raise OSError(errno.ENOTSUP, NO_NUMBER)
        self._place.add(audit=number)
        self._listen()  # to a word of our server, or a close of the page
        self._began = self._clock()
        self._relayed.tick(self._began)
        if self._session.reason is not None:
            raise Stopped("the session ended")
        if self._wake.is_told:  # the last thing that is asked
            raise Stopped("told to stop")
        return self._session.size

    def _carry(self, now: float, terminal: Terminal) -> None:
        session = self._session
        self._more_dead = take_away_others(terminal.pid)
        if terminal.over or has_ended(terminal.pid):
            for _ in range(LAST_READS):
                # Once the session has ended (its recording is full), `_end` reads.
                if session.reason is None and (data := terminal.read()):
                    session.output(now, data)
            session.exited(now)
            return
        terminal.resize(session.size)
        # A TERM can have come since the loop looked for one: it counts first.
        writes = session.reads_terminal and not self._wake.is_told
        if session.to_terminal and writes:
            # The session was asked just before (`tick`): typing that is too late
            # is gone. Nothing runs whose output would not be read.
            session.taken(now, terminal.write(bytes(session.to_terminal[:WRITE_MOST])))
        if session.reads_terminal and (data := terminal.read()):
            session.output(now, data)

    # --- the end ----------------------------------------------------------------------

    def _end(self, now: float) -> None:
        """Nobody types any more, then what runs is hung up and has a few seconds to
        clean, then nothing of it is left, then its place is another's. A process that
        the kernel holds is waited for until `END_LIMIT`: if it has not ended by then,
        the place stays taken. The recording can still be on its way.
        """
        self._more_dead = False
        if self._finish_until == NEVER:
            self._end_begins(now)
            self._say(f"ended: {WORDS[self._session.reason or ERROR]}")
            # What was shown until now is recorded whole. What comes while a package
            # manager is looked for or waited for can be left out.
            self._read_last(now, LAST_READS)
        if self._lets_finish(now):
            # A package can stop a daemon and wait until its number is gone.
            self._more_dead = take_away_others()
            self._read_last(now, 1, whole=False)
            return
        if self._lets_clean():
            return
        now = self._clock()  # the look can have taken long
        if self._clean_until == NEVER:
            self._waits_no_more(now)
            self._clean_until = now + END_LIMIT
            self._seal_until = now + SEAL_LIMIT
        self._clean_at = now + END_EVERY
        left = end_all()
        if self._seal_until != NEVER and (not left or now >= self._seal_until):
            self._seal_until = NEVER
            self._seal(now)
        if left and now < self._clean_until:
            return
        self._clean, self._clean_at = True, NEVER
        self._leave_place(left)

    def _end_begins(self, now: float) -> None:
        self._finish_until = now + FINISH_LIMIT
        self._place.wait_begins()

    def _seal(self, now: float) -> None:
        """What was shown until the last program ended, or until `SEAL_LIMIT`, is in the
        recording."""
        self._read_last(now, LAST_READS)
        self._close_terminal()
        self._session.seal(now)
        seal = self._session.recording_hash
        self._say(f"the recording's hash: {seal}" if seal else "nothing was recorded")

    def _read_last(self, now: float, reads: int, whole: bool = True) -> None:
        for _ in range(reads if self._terminal else 0):
            if data := self._terminal.read() if self._terminal else b"":
                self._session.last_output(now, data, whole)

    def _close_terminal(self) -> None:
        if self._terminal:
            self._terminal.close()
            self._terminal = None

    def _holders(self, now: float, sure: bool = False) -> dict[Process, str]:
        """Who of the session holds the package manager's lock and, when the session is
        over, who had it and still runs: one that was seen with it counts, unless it is
        known that it ended."""
        found = self._had_it(now) if sure else {}
        held, missed = holders(self._machine, sure, self._unplaced)
        if missed and not self._unsure:
            self._say(f"the package manager's lock cannot be read: {missed}")
        self._unsure = missed is not None  # whoever was found
        return found | held

    def _had_it(self, now: float) -> dict[Process, str]:
        """Who was seen with the lock and still runs. One that had it at the last look
        counts however long ago that was: the machine can have been suspended."""
        return {
            one: path
            for one, (path, until) in self._seen.items()
            if (now < until or one in self._at_work) and may_run(one)
        }

    def _lets_finish(self, now: float) -> bool:
        """Whether a package manager is still at work, and may be. Until all are done
        nothing is ended, since what reads its output counts too. It is done when it
        ends: dnf lets go of the lock first, and then writes what it did."""
        if self._finished:
            return False
        waits = self._holds or self._unsure_until != NEVER
        until = min(self._finish_until, self._stop_until)
        may = now < until and not self._relayed.all_at_once
        if waits and now < self._clean_at and may:
            return True  # its output woke us, and it was looked at just now
        held: dict[Process, str] = {}
        if may:
            held = self._holders(now, sure=True)
            # From the end of a look, which can take longer: the terminal is read
            # meanwhile, or what writes a lot would wait for us.
            self._clean_at = min(self._clock() + FINISH_EVERY, until)
            if self._unsure and not held:
                self._unsure_until = min(self._unsure_until, now + UNSURE_LIMIT)
                if now < self._unsure_until:
                    return True
        self._let_go_on(held)
        for one, path in held.items():
            if one not in self._holds:
                self._say(f"process {one[0]} holds {path}: it may finish")
        cut = self._say_who_is_cut(now) if not held else set()
        for one in self._holds.keys() - held.keys() - cut:
            self._say(f"process {one[0]} is waited for no more")
        self._holds = held
        self._seen = {one: (path, NEVER) for one, path in held.items()}
        self._unsure_until = NEVER
        self._finished = not held
        return not self._finished

    def _lets_clean(self) -> bool:
        """Whether something of the session still runs, and has time to clean. As ssh
        does, we close the terminal: that hangs up the shell, its jobs and what is in
        front. Whoever is left is told by us, once: a little later, for a second hang-up
        can cut short what the first one began, and at once when the shell had ended,
        since nobody was told then. A package manager that began meanwhile finishes
        first, and then the time is over.

        A stop of the machine leaves what is left of that time, within what it leaves a
        package manager."""
        now, begins = self._clock(), self._hang_up_until == NEVER
        if self._hang_up_until == OVER:
            return False
        until = min(self._hang_up_until, self._stop_until)
        if now < until and not self._relayed.all_at_once:
            self._more_dead = take_away_others()
            if not begins and now < self._clean_at:
                return True
            if is_left():
                if begins:
                    told = self._terminal is not None and self._terminal.has_a_shell()
                    self._read_last(now, LAST_READS)
                    self._close_terminal()
                    now = self._hung_up_at = self._clock()
                    self._others_at = self._hung_up_at + OTHERS_AFTER * told
                    self._hang_up_until = self._hung_up_at + HANG_UP_LIMIT
                elif now >= self._others_at and self._has_begun(now):
                    return True
                if now >= self._others_at:
                    self._others_at = NEVER
                    hang_up()
                every = max(HANG_UP_EVERY, (now - self._hung_up_at) / 10)
                until = min(self._hang_up_until, self._stop_until)
                self._clean_at = min(self._clock() + every, until)
                return True
        elif self._has_begun(now):
            return True
        self._hang_up_until = OVER
        return False

    def _has_begun(self, now: float) -> bool:
        """Whether a package manager is at work, and may be, though nobody was waited for
        any more. It is then, within the time that runs."""
        may = now < min(self._finish_until, self._stop_until)
        if may and not self._relayed.all_at_once and (held := self._holders(now, True)):
            self._seen = {one: (path, NEVER) for one, path in held.items()}
            self._finished, self._hang_up_until = False, OVER
        return not self._finished

    def _waits_no_more(self, now: float) -> None:
        """Right before anybody is killed. The cleaner waits for nobody from then on,
        should we be killed, and what is left to send has the time of a stop."""
        self._place.no_wait()
        if self._stop_until != NEVER:
            self._relayed.leave_soon(now)

    def _say_who_is_cut(self, now: float) -> set[Process]:
        """Those that are at work when nobody may be waited for any more. One in a unit
        of its own can go on, so it is not said that all of them end."""
        why, cut = "its time is over", self._had_it(now)
        if self._relayed.all_at_once:
            why = "nothing of this session may go on"
            cut |= self._holders(now)  # it can have begun since the last look
        elif now < min(self._finish_until, self._stop_until):
            return set()  # they ended
        for one, path in cut.items():
            what = f"process {one[0]} had {path} and still runs, and {why}"
            self._say(f"{what}: {repair(path)}")
        return set(cut)

    def _let_go_on(self, held: dict[Process, str]) -> None:
        """A page is often closed because nothing moves any more: after a Ctrl-S what
        writes waits, and after a Ctrl-Z it is stopped. Nobody is there to say that
        it goes on, and it could never finish. Once for each, and again when it is
        stopped again: a sudo that was stopped before it read the Ctrl-Z hands it on once
        it is awake."""
        if not (held and self._terminal):
            return
        if not self._shows:
            self._shows = self._terminal.write(SHOW_AGAIN) > 0
        new = [one for one in held if one not in self._holds or is_stopped(one)]
        if new and (found := whom_to_wake([pid for pid, _ in new])):
            # Only theirs: a sudo between them and the session may have made it, and
            # goes on carrying what they say to the session's own.
            for number in terminals_of(new):
                leave_no_background(number)
            wake(found)

    def _end_after_an_error(self) -> None:
        """The loop is broken, and only a TERM is still heard. A package manager that
        could not write what it does would fail: it is read, and goes nowhere. The rest
        has no time to clean: nobody would hear that it may not go on."""
        now = self._clock()
        if self._finish_until == NEVER:
            self._end_begins(now)
        while self._lets_finish(now):
            wants = {self._wake.fileno(): select.POLLIN}
            if self._terminal and not self._terminal.over:
                self._terminal.read()
                wants[self._terminal.fileno()] = select.POLLIN
            dead = take_away_others()
            wait(0 if dead else self._clean_at - self._clock(), wants)
            if self._wake.told_to_stop() and not self._told()[1]:
                self._relayed.all_at_once = True
            now = self._clock()
        self._waits_no_more(now)
        self._close_terminal()
        until = self._clock() + END_LIMIT
        while (left := end_all()) and self._clock() < until:
            wait(END_EVERY, {})
        self._leave_place(left)

    def _leave_place(self, left: int) -> None:
        if left:
            self._say(f"{left} of its processes do not end")
        self._place.leave(clean=not left)

    def _say_what_is_kept(self) -> None:
        stored, whole = self._session.recording_sizes
        if self._session.has_recording:
            self._say(f"the server has {stored} of the recording's {whole} bytes")
