"""From the agent's `start` to a request that is accepted, or to why it is not.

Like `Session`, it opens no connection: messages come in with the time, and what to
send is in `to_agent`. It waits for a place, a little over 2 seconds at most, and for
the locks of the places and of the sockets. It reads root's files, at the moment the
protocol says, and writes in the system log what root can act on.
"""

import json
import os
import time
from collections.abc import Callable
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import ec

from fivenines_agent.shell import cleaner, local, proof
from fivenines_agent.shell.files import Unusable
from fivenines_agent.shell.forms import Fault, fingerprint
from fivenines_agent.shell.handshake import (
    Offer,
    Opened,
    cut_request,
    refusal,
)
from fivenines_agent.shell.machine import Machine
from fivenines_agent.shell.places import Count, Place, Places
from fivenines_agent.shell.report import report
from fivenines_agent.shell.settings import (
    Settings,
    read_identity,
    read_people,
    read_settings,
    why_not,
)
from fivenines_agent.shell.wayback import WayBack, is_open
from fivenines_agent.shell.webauthn import Refused

NEVER = float("inf")
FIRST_LIMIT = 10.0  # for the agent's first message
DIAL_LIMIT = 120.0  # for the connection to the relay
REQUEST_LIMIT = 120.0  # for the person, from the connection
ROOM_LIMIT, ROOM_EVERY = 2.0, 0.05  # for a place that a killed session left

SHELL_OFF, KEY_REMOVED, MACHINE_STOPPING = 7, 8, 11


class Stop(Exception):
    """No session: the word the page is told, and why, for root."""

    def __init__(self, word: str, why: str) -> None:
        super().__init__(why)
        self.word = word


@dataclass(frozen=True)
class Accepted:
    """What the session goes on with. The place is held until it is left."""

    opened: Opened
    settings: Settings
    identity: ec.EllipticCurvePrivateKey
    place: Place
    way_back: WayBack


@dataclass(frozen=True)
class _Ready:
    """What the hello was made with."""

    offer: Offer
    settings: Settings
    identity: ec.EllipticCurvePrivateKey
    places: Places
    no_cleaner: str  # why none may come for what a killed session left, or nothing


def _said(error: Exception) -> tuple[str, str]:
    """The word for the page, and the reason for root."""
    if isinstance(error, Refused):
        return error.word, "the request does not pass this check"
    return (error.word if isinstance(error, Stop) else "error"), str(error)


def why_stopped(machine: Machine, key: str) -> int:
    """What a TERM means. It does not say: `off` and `remove` write their file
    first and signal after, so root's files do. `key` is a fingerprint."""
    try:
        if machine.is_off():
            return SHELL_OFF
        return MACHINE_STOPPING if machine.has_key(key) else KEY_REMOVED
    except (Unusable, OSError):
        return MACHINE_STOPPING


class Opening:
    def __init__(
        self,
        machine: Machine,
        log: Callable[[str], None],
        now: float,
        instance: str = "",
        root: bool = False,
    ) -> None:
        self._machine = machine
        self._instance = instance  # of the unit
        self._root = root  # who connected: root's own programs, and no agent
        self._say = log
        self._limit = now + FIRST_LIMIT
        self._session = ""
        self._ready: _Ready | None = None

        self.to_agent: list[bytes] = []
        self.over = False  # nothing more to say to the agent: hang up
        self.accepted: Accepted | None = None

    def next_time(self) -> float:
        return NEVER if self.over or self.accepted else self._limit

    def _log(self, text: str) -> None:
        self._say(f"session {self._session or '(none)'}: {text}")

    def _end(self, why: str) -> None:
        self._log(why)
        self.over = True

    def _refuse(self, word: str, why: str, who: str = "") -> None:
        """The page is told a word, root is told why."""
        self.to_agent.append(refusal(word))
        self.to_agent.append(local.hang_up(local.MACHINE, 1000, "refused"))
        self._end(f"refused ({word}): {why}{who}")

    # --- what arrives -----------------------------------------------------------

    def tick(self, now: float) -> None:
        """At `next_time`, and before anything that arrives is used."""
        if now < self.next_time():
            return
        if self._ready:
            self._refuse("timeout", "no request came in 120 seconds")
        elif self._session:
            self.to_agent.append(local.hang_up(local.MACHINE, 1000, "never_came"))
            self._end("the connection to the relay never came")
        else:
            self._end("the agent did not say why it came")

    def receive(self, now: float, message: bytes) -> None:
        self.tick(now)
        if self.over or self.accepted:
            return
        try:
            self._read(now, message)
        except Fault as fault:
            self._end(f"the agent broke the rules between us: {fault}")

    def _read(self, now: float, message: bytes) -> None:
        kind = message[0]
        if self._root:
            if kind == local.PROVE:
                said = proof.answer(self._machine, self._instance)
                self.to_agent.append(bytes([local.REPORT]) + said)
            self.over = True
            return
        if kind > local.HANG_UP:
            return  # from a newer agent
        if not self._session:
            if kind == local.STATUS:
                self._report()
                return
            if kind != local.START:
                raise Fault("it did not begin with a start")
            self._session = local.read_start(message)
            self._limit = now + DIAL_LIMIT
            self._dial()
        elif kind == local.LOST:
            local.read_lost(message)
            self._end("the connection was lost before a request was accepted")
        elif self._ready is None:
            if kind != local.CONNECTED:
                raise Fault("something before the connection")
            if local.read_connected(message) != local.MACHINE:
                raise Fault("a connection that was not asked for")
            self._hello(now)
        elif local.side(message) == local.MACHINE:
            self._request(self._ready, message)
        else:
            raise Fault("not a request")

    def _report(self) -> None:
        """The agent asks every few minutes: it is not a line in the log."""
        said = report(self._machine, self._say)
        text = json.dumps(said, separators=(",", ":")).encode("ascii")
        self.to_agent.append(bytes([local.REPORT]) + text)
        self.over = True

    def _dial(self) -> None:
        """Never for a session that is open: a second connection of its name
        would take the place of the one it has."""
        try:
            opened = is_open(self._machine, self._session)
        except (Unusable, OSError, KeyError):
            opened = False  # it cannot be told: the page hears of it at the request
        if opened:
            self.to_agent.append(local.hang_up(local.MACHINE, 1000, "already_open"))
            self._end("this session is open already")
        else:
            self.to_agent.append(local.dial(local.MACHINE))

    def stop(self) -> None:
        """A TERM came before a request was accepted."""
        if self.over or self.accepted:
            return
        if self._ready:
            try:
                word = "off" if self._machine.is_off() else "error"
            except Unusable:
                word = "error"
            why = "the shell was turned off" if word == "off" else None
            self._refuse(word, why or "this program was told to stop")
        else:
            if self._session:
                self.to_agent.append(local.hang_up(local.MACHINE, 1000, "stopping"))
            self._end("this program was told to stop")

    def agent_left(self, why: str = "") -> None:
        """Its connection is over, or it cannot be read any more."""
        if not (self.over or self.accepted):
            self._end(f"the agent's connection ended{why and ': ' + why}")

    # --- the hello --------------------------------------------------------------

    def _hello(self, now: float) -> None:
        try:
            self._ready = self._prepare()
        except (Stop, Unusable, OSError) as error:
            self._refuse(*_said(error))
        else:
            self._limit = now + REQUEST_LIMIT
            self.to_agent.append(self._ready.offer.message)

    def _prepare(self) -> _Ready:
        machine = self._machine
        if machine.is_off():
            raise self._off()
        if why := proof.why_closed(machine):
            raise Stop("error", f"this machine cannot have the shell: {why}")
        settings = read_settings(machine)
        people, wrong = read_people(machine)
        for note in wrong:
            self._log(note)
        if not people:
            raise Stop("no_key", f"no key in {machine.file('authorized_keys')}")
        identity, changed = read_identity(machine)
        if changed:
            raise Stop(
                "machine_changed",
                f"{changed} is not the one the machine's key was made with: this "
                "machine is a copy (`fivenines_agent shell on` makes a key of its own)",
            )
        places = Places(machine.run, machine.top, machine.root, self._log)
        no_cleaner = self._find_room(places, settings.max_sessions)
        offer = Offer(
            identity,
            self._session,
            settings.name,
            people,
            settings.max_minutes,
            settings.idle_minutes,
            settings.site,
        )
        return _Ready(offer, settings, identity, places, no_cleaner)

    def _off(self) -> Stop:
        return Stop("off", f"root turned the shell off ({self._machine.file('off')})")

    def _find_room(self, places: Places, most: int) -> str:
        """Nothing is ended here: a place that a killed session left is the cleaner's,
        and systemd is asked for one each time. With room, only the answer to that is
        waited for, and whatever becomes of the cleaner, the session opens. Why none
        may come is returned: the last place can be taken before the request."""
        until = time.monotonic() + ROOM_LIMIT
        count, why = places.count(), ""
        if count.left:
            cleaner.give_back(self._machine, places, self._log)
            why = cleaner.ask(ROOM_LIMIT)
            if why:
                self._log(f"what a killed session left: {why}")
            count = places.count()
        while count.left and count.taken >= most and time.monotonic() < until:
            time.sleep(ROOM_EVERY)
            count = places.count()
        if count.taken >= most:
            raise self._full(count, why)
        return why

    @staticmethod
    def _full(count: Count, no_cleaner: str) -> Stop:
        """`cleaning` when it is worth to try again in a few seconds."""
        if not count.left:
            why = f"{count.taken} sessions are open already (max_sessions)"
            return Stop("busy", why)
        why = f"killed sessions left {count.left} of the {count.taken} places taken"
        if not no_cleaner and count.late < count.left:
            return Stop("cleaning", f"{why}, and they are being ended")
        look = "journalctl _UID=0 -u 'fivenines-shell*'"
        why = f"{why}, and {no_cleaner or 'they do not end'} (`{look}`)"
        return Stop("not_cleaned", why)

    # --- the request ------------------------------------------------------------

    def _request(self, ready: _Ready, message: bytes) -> None:
        """The place comes first, the mark of `off` and the keys are read after.
        `off` and `remove` write their file first and look for the sessions after:
        one of the two sees the other, whatever becomes of a signal."""
        try:
            key = fingerprint(cut_request(message)[0])
        except ValueError:
            self._refuse("malformed", "the request does not cut into its parts")
            return
        place = None
        try:
            taken = ready.places.take(ready.settings.max_sessions, os.getpid(), key)
            if isinstance(taken, Count):
                raise self._full(taken, ready.no_cleaner)
            place = taken
            opened = self._accept(ready.offer, message)
            place.add(user=opened.account.user)
            way_back = WayBack(self._machine, self._session)
        except (Stop, Refused, Unusable, OSError, KeyError) as error:
            if place:
                place.leave()
            self._refuse(*_said(error), f" (the key SHA256:{key})")
        else:
            label = opened.account.user.removeprefix("shell-")
            self._log(f"accepted: {label}, with the key SHA256:{key}")
            self.accepted = Accepted(
                opened, ready.settings, ready.identity, place, way_back
            )

    def _accept(self, offer: Offer, message: bytes) -> Opened:
        if self._machine.is_off():
            raise self._off()
        people, _ = read_people(self._machine)
        opened = offer.answer(message, people)
        why = why_not(self._machine, opened.account.user)
        if why:
            raise Stop("account", why)
        return opened
