"""A session, once its request is accepted: sections 7 to 10 of the protocol.

It opens nothing and waits for nothing. The program around it brings what
arrives, with the time of a clock that counts a suspended machine
(CLOCK_BOOTTIME), calls `tick` at `next_time`, and carries away what is in
`to_page`, `to_store` and `to_terminal`.

It calls `tick` right before it starts the terminal too, then asks
`wants_terminal` again, which looks at no clock; and right before it gives
`to_terminal` to the terminal: typing that is too late is gone then. It gives it
only while `reads_terminal` says so: what runs is seen, or does not run.

Once there is a `reason`, it ends what still runs, brings what the terminal held
to `last_output`, then calls `seal`: only then is the recording whole.

It leaves in `to_page` and `to_store` what the socket has not taken yet. An
`ack` and a `stored` prove nothing, so what is still there counts by itself:
too much of it, and the terminal is not read.
"""

from cryptography.hazmat.primitives.asymmetric import ec

from fivenines_agent.shell.clock import Clock
from fivenines_agent.shell.forms import Fault, point_of
from fivenines_agent.shell.frames import (
    ALIVE,
    ANSWER,
    BODY_MAX,
    PAGE_CLOSE,
    RESIZE,
    STAY,
    TYPED,
    MachineFrames,
    PageFrames,
    check_output,
    read_size,
)
from fivenines_agent.shell.handshake import Opened
from fivenines_agent.shell.recording import SealedFile, Text
from fivenines_agent.shell.sending import EXITED, Sending
from fivenines_agent.shell.storage import FULL, Storage
from fivenines_agent.shell.transport import WINDOW, Transport

CLOSED_BY_PERSON, TIME_LIMIT, IDLE, SILENT_PAGE = 2, 3, 4, 5
RECORDING_FULL, NOT_STORED, ERROR = 6, 9, 12

NEVER = float("inf")
KEEPALIVE_EVERY = 10.0
START_LIMIT = 60.0
ACK_AFTER = 0.05
ACK_AT_ONCE = 32_768  # half of the page's window
CHUNK_AFTER = 5.0
SIGN_EVERY = 300.0
CLOSE_LIMIT = 180.0
STORE_AFTER_END = 600.0

TYPING_WAITS = 1_048_576
TYPING_MOST = TYPING_WAITS + 65_536

# What was displayed, and the sealed file: the first of the two that is reached.
SHOWN_WARN, SHOWN_MAX = 400_000_000, 500_000_000
FILE_WARN, FILE_MAX = 1_500_000_000, 1_900_000_000
LAST_MOST = 8 << 20  # shown after the end: what is full then still has room for it
LAST_TRY = 1200.0  # to store the recording, from the end, whatever came between
CHARACTER_MAX = 4  # bytes, in UTF-8
NEAR_LIMIT = (
    b"\r\n[fivenines] The recording of this session is almost full. "
    b"The session ends when it is.\r\n"
)


class Session:
    def __init__(
        self,
        opened: Opened,
        identity: ec.EllipticCurvePrivateKey,
        recipient: ec.EllipticCurvePublicKey,
        now: float,
    ) -> None:
        self._opened = opened
        self._identity = identity
        self._transport = Transport()
        self._page_frames = PageFrames(opened.key_from_page)
        self._sending = Sending(MachineFrames(opened.key_to_page), self._transport)
        self._clock = Clock()
        self._storage = Storage()
        self._sealed = SealedFile(
            recipient, opened.session, point_of(identity.public_key())
        )
        self._text: Text | None = None
        self._size_said = (0, 0)  # the last one that the recording has
        self._chunk = bytearray()
        self._chunk_since = 0.0
        self._sign_at = NEVER

        self.to_page: list[bytes] = []
        self.to_store: list[bytes] = []
        self.to_terminal = bytearray()
        self.size: tuple[int, int] = (80, 24)
        self.reason: int | None = None  # why it ended: nothing is typed any more
        self.recording_hash = ""  # once it is sealed
        self._last = 0  # shown after the end, and recorded
        self._left_out = False  # what came last was not
        self._last_try = NEVER
        self.page_over = False  # nothing more to say to the page: hang up
        self.store_over = False  # the server that stores broke the protocol

        self._page_up = True
        self._answered = False
        self._start_limit = now + START_LIMIT
        self._time_limit = now + 60 * opened.max_minutes
        self._idle = 60.0 * opened.idle_minutes
        self._idle_limit = now + self._idle
        self._idle_held: float | None = None  # since when it stands still
        self._shown = 0
        self._warned = False
        self._warning_is_due = False  # and waits for the end of a character
        self._may_wait = CHARACTER_MAX - 1  # bytes of output
        self._ack_at = NEVER
        self._unacknowledged = 0
        self._closed_at = NEVER
        self._ended_at = NEVER
        self._keepalive_at = now
        self.tick(now)

    # --- what the program around asks -----------------------------------------

    @property
    def wants_terminal(self) -> bool:
        """The page has the keys and the recording has somewhere to go."""
        return (
            self._text is None
            and self.reason is None
            and self._answered
            and self._storage.answered
        )

    @property
    def has_recording(self) -> bool:
        """A terminal was started: something was written down."""
        return self._text is not None

    @property
    def recording_sizes(self) -> tuple[int, int]:
        """What the server has of the sealed file, and the whole of it."""
        return self._storage.stored, self._storage.sealed

    @property
    def reads_terminal(self) -> bool:
        """Whether the terminal's output may be read now."""
        return (
            self._text is not None
            and self.reason is None
            and not self._sending.waits
            and not self._store_is_full
            and sum(map(len, self.to_page)) < WINDOW
            and sum(map(len, self.to_store)) < FULL
        )

    @property
    def _store_is_full(self) -> bool:
        return self._storage.is_full(len(self._chunk))

    @property
    def recording_whole(self) -> bool:
        """The server said that it has every byte, and the end is in `to_store`, or
        left. It then closes with 1000: only that says that it read the end too. The
        program hangs up then, or at `store_until`, and not before."""
        return self._storage.whole

    @property
    def store_until(self) -> float:
        """When to stop trying to store what is left, once the session ended."""
        if self._text is not None and not self.recording_hash:
            return self._last_try  # a package manager still shows what it does
        return min(self._ended_at + STORE_AFTER_END, self._last_try)

    def next_time(self) -> float:
        """When `tick` has something to do, if nothing arrives before."""
        times = [self._sign_at, self._chunk_at]
        if not self._sending.over:
            times += [at for at, _ in self._limits()]
            times += [self._keepalive_at, self._ack_at]
        elif not self.page_over:
            times.append(self._closed_at + CLOSE_LIMIT)
        return min(times)

    # --- the time ---------------------------------------------------------------

    @property
    def _chunk_at(self) -> float:
        return self._chunk_since + CHUNK_AFTER if self._chunk else NEVER

    def _limits(self) -> list[tuple[float, int]]:
        """The first of two that fall together is the one that is said."""
        limits = []
        if self._text is None and self.reason is None:
            why = SILENT_PAGE if self._storage.answered else NOT_STORED
            limits.append((self._start_limit, why))
        # An exited shell has only its last output left to send: the two that end a
        # silent page are enough.
        if self.reason is None:
            limits.append((self._time_limit, TIME_LIMIT))
        limits.append((self._clock.ends_at, SILENT_PAGE))
        limits.append((self._transport.ends_at, SILENT_PAGE))
        if self.reason is None:
            limits.append((self._storage.ends_at, NOT_STORED))
            if self._idle_held is None:
                limits.append((self._idle_limit, IDLE))
        return limits

    def _look(self, now: float) -> None:
        """At the time, before anything that arrives is used."""
        if self._sending.over:
            if now >= self._closed_at + CLOSE_LIMIT:
                self.page_over = True
            return
        at, why = min(self._limits(), key=lambda limit: limit[0])
        if now >= at:
            self._close(now, why)
        self._look_at_size(now)

    def _look_at_size(self, now: float) -> None:
        """Whatever made the recording grow: output, resizes, marks."""
        if self._text is None or self.reason is not None:
            return
        size = self._storage.sealed + len(self._chunk)
        if self._shown >= SHOWN_MAX or size >= FILE_MAX:
            self._close(now, RECORDING_FULL)
        elif not self._warned and (self._shown >= SHOWN_WARN or size >= FILE_WARN):
            if self._may_wait and self._text.is_inside_a_character:
                self._warning_is_due = True
                return
            self._warned, self._warning_is_due = True, False
            self._say_size(now)  # the one that it is shown at
            self._text.mark(now, "near_limit")
            self._show(now, NEAR_LIMIT)

    def tick(self, now: float) -> None:
        self._look(now)
        if self._text is not None and now >= self._sign_at:
            self._sign_at = now + SIGN_EVERY
            self._text.sign(now)
        self._record(now)
        if self._sending.over:
            return
        if now >= self._keepalive_at:
            self._keepalive_at = now + KEEPALIVE_EVERY
            left = max(0, int(self._time_limit - now))
            idle_from = now if self._idle_held is None else self._idle_held
            idle = max(0, int(self._idle_limit - idle_from))
            self.to_page += self._sending.keepalive(now, idle, left)
            self._clock.keepalive(now, left)
        self._acknowledge(now)

    # --- the end ------------------------------------------------------------------

    def _finish(self, now: float, reason: int) -> None:
        """Nothing is typed any more. The recording waits for its last output."""
        self._say_size(now)  # the last one may still wait for room in the store
        self.reason, self._ended_at = reason, now
        self._last_try = now + LAST_TRY
        self.to_terminal.clear()
        if self._text is None:
            self.to_store += self._storage.finish(reason)

    def last_output(self, now: float, data: bytes, whole: bool = True) -> None:
        """What the terminal shows after the end: the page has its `close`.

        Not `whole`: a package manager is at work, which would wait for ever if
        nobody read it. What there is no room for is left out, and the recording
        says so."""
        check_output(data)
        if self.reason is None or self._text is None or self.recording_hash:
            raise ValueError("not the time of the last output")
        if not whole and self._last + len(data) > LAST_MOST:
            self._last = LAST_MOST  # full from now on, for a shorter one too
        room = self._last < LAST_MOST and not self._store_is_full
        if whole or room:
            self._last += len(data)
            self._text.output(now, data)
        elif not self._left_out:
            self._text.left_out(now)
        self._left_out = not (whole or room)
        self._record(now)

    def seal(self, now: float) -> None:
        """Nobody can show anything more: the recording ends, once."""
        if self.reason is None or self._text is None or self.recording_hash:
            return
        self._ended_at, self._sign_at = now, NEVER
        self.recording_hash = self._text.end(now)
        self._record(now)
        self.to_store += self._storage.finish(self.reason)

    def _close(self, now: float, reason: int) -> None:
        if self.reason is None:
            self._finish(now, reason)
        self._sent_close(now, self._sending.close(now, reason))

    def _sent_close(self, now: float, messages: list[bytes]) -> None:
        self.to_page += messages
        if self._sending.over:
            self._closed_at = now

    def end(self, now: float, reason: int) -> None:
        """For a reason that comes from outside."""
        if reason == EXITED:  # what the shell showed last leaves first
            return self.exited(now)
        self._look(now)
        if not self._sending.over:
            self._close(now, reason)

    def exited(self, now: float) -> None:
        """The shell exited, and its output was read to the end."""
        self._look(now)
        if self.reason is None:
            self._finish(now, EXITED)
            self._sent_close(now, self._sending.exited(now))

    # --- the terminal -------------------------------------------------------------

    def terminal_started(self, now: float, timestamp: int) -> None:
        """At `size`. `timestamp` is the time of day, in seconds.

        A session that ended meanwhile has a `reason`: the terminal is closed.
        """
        self._look(now)
        if self.reason is not None:
            return
        if not self.wants_terminal:
            raise ValueError("not the time to start a terminal")
        opened = self._opened
        self._text = Text(
            self._identity,
            opened.session,
            opened.name,
            opened.account.user,
            self.size,
            now,
            timestamp,
        )
        self._size_said = self.size
        self._sign_at = now + SIGN_EVERY
        self.to_store += self._storage.add(now, self._sealed.head)
        if not self._page_up:
            self._text.mark(now, "connection_lost")
        self._record(now)

    def output(self, now: float, data: bytes) -> None:
        """What was read from the terminal: 1 to 32,768 bytes."""
        check_output(data)
        was_over = self.reason is not None
        self._look(now)
        if was_over or self._text is None:
            return
        if self.reason is not None:  # since the terminal was read
            self.last_output(now, data)
            return
        self._say_size(now)
        while data and self.reason is None:
            size = len(data)
            if self._warning_is_due:  # one by one, to the end of the character
                self._may_wait -= 1
                size = 1
            self._show(now, data[:size])
            data = data[size:]
            self._look_at_size(now)

    def _show(self, now: float, data: bytes) -> None:
        assert self._text is not None  # nosec B101  # for the type checker
        self._shown += len(data)
        self._text.output(now, data)
        self._record(now)
        self.to_page += self._sending.output(now, data)

    def taken(self, now: float, size: int) -> None:
        """The terminal took the first `size` bytes of `to_terminal`."""
        del self.to_terminal[:size]
        self._look(now)
        if not self._sending.over:
            self._may_acknowledge(now)

    def hold_idle(self, now: float, held: bool) -> None:
        """The idle clock stands still while the package manager works."""
        self._look(now)
        if held and self._idle_held is None:
            self._idle_held = now
        elif not held and self._idle_held is not None:
            self._idle_limit += now - self._idle_held
            self._idle_held = None

    # --- the recording --------------------------------------------------------------

    def _say_size(self, now: float) -> None:
        """Only a size that is new: nobody makes the recording grow with the same."""
        if self._text is not None and self.size != self._size_said:
            self._size_said = self.size
            self._text.resize(now, self.size)
            self._record(now)

    def _resized(self, now: float) -> None:
        # While too much waits to be stored the terminal shows nothing, so the last
        # size is the only one that counts: it is said once there is room again.
        if self.reason is None and not self._store_is_full:
            self._say_size(now)

    def _record(self, now: float) -> None:
        """Seals the text that waited 5 seconds, or that fills a chunk, or the last."""
        if self._text is None:
            return
        text = self._text.take()
        if text and not self._chunk:
            self._chunk_since = now
        self._chunk += text
        over = bool(self.recording_hash)
        while self._chunk and (
            over or len(self._chunk) >= BODY_MAX or now >= self._chunk_at
        ):
            piece = bytes(self._chunk[:BODY_MAX])
            del self._chunk[:BODY_MAX]
            self._chunk_since = now
            last = over and not self._chunk
            self.to_store += self._storage.add(now, self._sealed.chunk(piece, last))

    def store_message(self, now: float, message: bytes) -> None:
        self._look(now)
        try:
            self.to_store += self._storage.read(message)
            self._resized(now)
        except Fault:
            self.end(now, NOT_STORED)
            self.store_over = True

    def store_lost(self) -> None:
        """The next connection starts with the server's `stored`."""
        self.to_store.clear()
        self._storage.lost()

    # --- the page --------------------------------------------------------------------

    def page_lost(self, now: float) -> None:
        self._look(now)
        self.to_page.clear()
        self._transport.lost()
        self._ack_at = NEVER
        if self._page_up:
            self._page_up = False
            self._mark(now, "connection_lost")

    def page_back(self, now: float) -> None:
        self.page_lost(now)
        self._page_up = True
        self.to_page.append(self._transport.back())
        self._unacknowledged = 0
        self._mark(now, "connection_back")

    def _mark(self, now: float, word: str) -> None:
        if self._text is not None and self.reason is None:
            self._text.mark(now, word)
            self._record(now)

    def page_message(self, now: float, message: bytes) -> None:
        self._look(now)
        if self.page_over:
            return
        try:
            sealed, again = self._transport.read(message)
            self.to_page += again
            if self._sending.over:
                # Only what it acknowledges still matters.
                self.page_over = self._transport.all_held
                return
            if sealed is not None:
                self._read(now, *self._page_frames.open(sealed))
        except Fault:
            self.page_over = self._sending.over
            self.end(now, ERROR)
            return
        if self._sending.over:
            return
        self._sent_close(now, self._sending.go_on(now))
        self._unacknowledged += len(message) if sealed is not None else 0
        self._may_acknowledge(now)

    def _read(self, now: float, kind: int, body: bytes) -> None:
        if kind == PAGE_CLOSE:
            self._close(now, CLOSED_BY_PERSON)
        elif kind == ALIVE:
            self._clock.alive(int.from_bytes(body, "big"))
            self._answered = True
        elif kind == RESIZE:
            self.size = read_size(body)
            self._resized(now)
        elif kind in (TYPED, STAY):
            self._idle_limit = now + self._idle
            self._idle_held = None if self._idle_held is None else now
        if kind in (TYPED, ANSWER) and self.reason is None:
            self.to_terminal += body
            if len(self.to_terminal) > TYPING_MOST:
                raise Fault("more typing than the page's window lets through")

    # --- what the page is told of its own frames ---------------------------------------

    def _may_acknowledge(self, now: float) -> None:
        if len(self.to_terminal) <= TYPING_WAITS:
            self._transport.release()
        if self._transport.owes_ack and self._transport.ready:
            at_once = self._unacknowledged >= ACK_AT_ONCE
            self._ack_at = min(self._ack_at, now if at_once else now + ACK_AFTER)
            self._acknowledge(now)

    def _acknowledge(self, now: float) -> None:
        if now >= self._ack_at:
            self._ack_at = NEVER
            self._unacknowledged = 0
            self.to_page.append(self._transport.ack())
