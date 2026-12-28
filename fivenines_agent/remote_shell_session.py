"""The sessions of the remote shell: the agent carries their bytes.

The relay's line or /collect names a session somebody asked for. The agent
gives the id to the root side, on the root side's socket, and from then on does
what that connection says: open one of the session's two WebSockets (/machine
for the terminal, /recording for its recording), close it, send this message on
it. What the relay sends goes the other way. The agent reads nothing of what it
carries: only the first byte, the type, says on which side a message belongs.

The root side decides, the agent paces: it dials again until a connection works
or the root side hangs up. It keeps nothing for a connection that is down: the
root side holds what was not acknowledged and sends it again itself.

Everything held is bounded (sessions, starts, messages waiting), whatever the
relay or the root side does.
"""

import asyncio
import struct
import time
import uuid
from collections import deque
from contextlib import suppress

from websockets.exceptions import ConnectionClosed

from fivenines_agent import remote_shell
from fivenines_agent import remote_shell_relay as relay
from fivenines_agent.debug import log
from fivenines_agent.remote_shell import Refused
from fivenines_agent.scrub import log_safe

# The two WebSockets of a session, by the number the root side gives them.
MACHINE, RECORDING = 1, 2
PATHS = {MACHINE: "/machine/", RECORDING: "/recording/"}

# On the root side's socket. Types below LOCAL are the relay's: carried as they
# are, known or not.
LOCAL = 0x80
START = 0x80  # ours: the session's id
CONNECTED = 0x83  # ours: that WebSocket is up
LOST = 0x84  # ours: it was up and is not any more; code and reason
DIAL = 0x85  # theirs: open it, or open it again
HANG_UP = 0x86  # theirs: close it; code and reason
ENDING = struct.Struct("!BH")  # which WebSocket, close code
REASON_MAX = 123  # bytes, in a WebSocket's close

# Dialling again: at once, then these seconds, each wait between half and whole.
FIRST_WAIT = 0.25
LAST_WAIT = 5
STEADY = 10  # a connection that lasted this long starts the waits over
RETRY_AFTER_MAX = 60

# A relay that stopped answering.
PING_EVERY = 15
PATIENCE = 10
# When something was sent since the relay was last heard: it stops reading a
# machine whose page is slow, and the ping waits behind what was sent.
PATIENCE_SENDING = 60

# What the relay may send that is not for us, which TLS keeps for itself: this
# much, and three bytes for each one it hands over. A record costs 22 to 29 bytes
# and an `ack`, the smallest message that comes in numbers, is 11 with its frame.
TLS_MAX_BYTES = 1 << 20
TLS_GIVES_BACK = 1 + 3

# Messages waiting for the relay to read them, in bytes: past these the root side
# does not keep its word. It has at most 256 KB of the session on their way. Of the
# recording it keeps at most 3,650,000 bytes, and sends them all again on a new
# connection, 3,650,514 with their heads and the end.
WAITING_MAX = {MACHINE: 1 << 19, RECORDING: 1 << 22}

GOODBYE = 10  # to send what waits, then close
JOIN_TIMEOUT = 10  # to reach the root side
IDLE = 60  # a session without a WebSocket to open, hold or close

SESSIONS_MAX = 10
# An id is started once: both the line and /collect bring it.
REMEMBERED = 600
STARTS_MAX = 64  # within that time

# One that was given to the root side right before the agent started has its socket
# a moment later: it is looked for again, for a minute.
LOOK_EVERY = 5
LOOK_AGAIN = 60


class Pace:
    """The waits between two dials of one WebSocket."""

    def __init__(self):
        self.within = 0

    def next(self):
        within = self.within
        self.within = min(max(within * 2, FIRST_WAIT), LAST_WAIT)
        return relay._random.uniform(within / 2, within)

    def lasted(self, seconds):
        """A connection that is over held for *seconds*."""
        if seconds >= STEADY:
            self.within = 0


def belongs(message, which):
    """Whether a message the relay sent may come on that WebSocket."""
    if not isinstance(message, bytes) or not message or message[0] >= LOCAL:
        return False
    return _side(message[0]) == which


def _side(kind):
    return RECORDING if 0x20 <= kind <= 0x2F else MACHINE


def ending(link):
    """(code, reason) of a connection that is over: what we closed it with when
    we did (1008, or the library's 1009), else what the relay said, 1006 when it
    said nothing."""
    protocol = link.protocol
    if protocol.close_sent is not None and not protocol.close_rcvd_then_sent:
        return protocol.close_sent.code, protocol.close_sent.reason
    return link.close_code or 1006, link.close_reason or ""


class Wire:
    """One WebSocket of a session, and what waits to be sent on it."""

    def __init__(self, session, which):
        self.session = session
        self.which = which
        self.path = PATHS[which] + session.id
        self.link = None  # while it is up
        self._goodbye = None  # (code, reason) once the root side hung up
        self._task = None
        self._pace = Pace()
        self._waiting = deque()
        self._size = 0
        self._more = asyncio.Event()
        self._wrote = 0.0

    @property
    def busy(self):
        return self._task is not None and not self._task.done()

    async def over(self):
        """Wait until nothing is left to do here."""
        if self._task is not None:
            await asyncio.wait([self._task])

    def dial(self):
        """Open it, or open it again."""
        if self.busy:
            if self.link is None:
                return  # at it already
            self._task.cancel()
        self.link = self._goodbye = None
        self._task = asyncio.create_task(self._hold())

    def send(self, message):
        """Nothing waits for a connection that is down."""
        if self.link is None or self._goodbye is not None:
            return
        self._waiting.append(message)
        self._size += len(message)
        if self._size > WAITING_MAX[self.which]:
            self._forget()
            self.link.transport.abort()
        self._more.set()

    def hang_up(self, code=1000, reason=""):
        """Send what waits, then close. Or stop dialling."""
        if not self.busy or self._goodbye is not None:
            return
        if self.link is None:
            self._task.cancel()
            self._task = None  # at once: a dial may come right behind
            return
        self._goodbye = (code, reason)
        self._more.set()
        loop = asyncio.get_running_loop()
        loop.call_later(GOODBYE, self.link.transport.abort)

    def _forget(self):
        self._waiting.clear()
        self._size = 0

    async def _hold(self):
        """Dial, carry until the connection is over, and say so."""
        link = await self._dial()
        since = link.loop.time()
        self.link = link
        self.session.tell(CONNECTED, bytes([self.which]))
        tasks = [
            asyncio.create_task(self._send(link)),
            asyncio.create_task(self._keep_alive(link)),
        ]
        try:
            await self._read(link)
        finally:
            for task in tasks:
                task.cancel()
            link.transport.abort()
            self._forget()
        self.link = None
        self._pace.lasted(link.loop.time() - since)
        if self._goodbye is None:
            code, reason = ending(link)
            told = reason.encode("utf-8")[:REASON_MAX]
            self.session.tell(LOST, ENDING.pack(self.which, code) + told)

    async def _dial(self):
        """A connection, however long it takes. The root side is not told that a
        dial fails: its own limits end what never comes."""
        worker = self.session.worker
        said = None
        while True:
            await asyncio.sleep(self._pace.next())
            # Before the settings: one that lands in between is then a newer one.
            configs = worker.shell.configs
            settings = await self.session.settings()
            try:
                return await relay.dial(
                    settings, self.path, TLS_MAX_BYTES, TLS_GIVES_BACK
                )
            except relay.DialFailed as e:
                log(f"Remote shell: {self.path}: {e.error}", "debug")
                if e.error == "http_401":  # until /collect brings another token
                    await worker.until(lambda: worker.shell.configs != configs)
                await asyncio.sleep(min(e.retry_after, RETRY_AFTER_MAX))
            except Exception as e:  # out of threads, say: that passes
                why = f"{type(e).__name__}: {log_safe(e)}"
                level = "debug" if why == said else "error"
                said = why
                log(f"Remote shell: {self.path}: {why}", level)

    async def _read(self, link):
        with suppress(ConnectionClosed):
            while True:
                message = await link.recv()
                if self._goodbye is not None:
                    continue  # the root side has left
                if not belongs(message, self.which):
                    await link.close(1008, "not_allowed")
                    return
                await self.session.give(message)

    async def _send(self, link):
        with suppress(ConnectionClosed):
            while self._waiting or self._goodbye is None:
                if not self._waiting:
                    self._more.clear()
                    await self._more.wait()
                    continue
                message = self._waiting.popleft()
                self._size -= len(message)
                self._wrote = link.loop.time()
                await link.send(message)
            await link.close(*self._goodbye)

    async def _keep_alive(self, link):
        """Ping, and drop a relay that stopped answering."""
        now = link.loop.time
        while True:
            await asyncio.sleep(PING_EVERY)
            pinged = now()
            # Out of time: it waits behind what was sent. Closed: _read ends too.
            with suppress(TimeoutError, ConnectionClosed):
                async with asyncio.timeout(PATIENCE):
                    await link.ping()
            while link.heard < pinged:
                if link.recv_messages.paused:
                    # The root side does not read, so nor do we: the relay's
                    # answer may be there already.
                    link.heard = now()
                    break
                if self._wrote > link.heard:
                    left = link.heard + PATIENCE_SENDING - now()
                else:
                    left = pinged + PATIENCE - now()
                if left <= 0:
                    link.transport.abort()
                    return
                await asyncio.sleep(min(left, 1))  # what is sent changes it


class Session:
    """One session, for as long as the root side keeps our connection."""

    def __init__(self, sessions, session_id):
        self.id = session_id
        self.worker = sessions.worker
        self.settings = sessions.settings
        # The root side hung up /machine: an end. Without it, a crash.
        self.ended = False
        self._wires = {which: Wire(self, which) for which in PATHS}
        self._writer = None

    async def run(self, fresh):
        """*fresh*: start it. Else take it back, by its own socket: the agent
        restarted and the root side did not."""
        path = remote_shell.SOCKET_PATH
        if not fresh:
            path = f"{remote_shell.SESSIONS_PATH}/{self.id}.sock"
        async with asyncio.timeout(JOIN_TIMEOUT):
            reader, self._writer = await asyncio.open_unix_connection(path)
        idle = asyncio.create_task(self._watch_idle())
        try:
            if fresh:
                self.tell(START, uuid.UUID(self.id).bytes)
            await self._listen(reader)
        finally:
            idle.cancel()
            self._writer.transport.abort()
            for wire in self._wires.values():
                wire.hang_up()
            for wire in self._wires.values():
                await wire.over()

    def tell(self, kind, content):
        if not self._writer.is_closing():
            self._writer.write(relay.HEADER.pack(kind, len(content)) + content)

    async def give(self, message):
        """A message of the relay's, to the root side. Not reading further while
        it waits is what stops the relay."""
        self.tell(message[0], message[1:])
        try:
            await self._writer.drain()
        except OSError:
            pass  # it left: _listen ends the session

    async def _listen(self, reader):
        while True:
            try:
                head = await reader.readexactly(relay.HEADER.size)
                kind, size = relay.HEADER.unpack(head)
                if size > relay.MAX_CONTENT:
                    raise Refused("a message too long")
                content = await reader.readexactly(size)
            except (OSError, asyncio.IncompleteReadError):
                return
            if kind < LOCAL:
                self._wires[_side(kind)].send(bytes([kind]) + content)
            elif kind == DIAL and len(content) == 1 and content[0] in PATHS:
                self._wires[content[0]].dial()
            elif kind == HANG_UP and len(content) >= ENDING.size:
                self._hang_up(content)

    def _hang_up(self, content):
        which, code = ENDING.unpack_from(content)
        if which not in PATHS:
            return
        if which == MACHINE:
            self.ended = True
        if not 3000 <= code < 5000:
            code = 1000  # the only other one the contract has us send
        size = ENDING.size
        reason = content[size:][:REASON_MAX].decode("utf-8", "ignore")
        self._wires[which].hang_up(code, reason)

    async def _watch_idle(self):
        """Leave a root side that asks for nothing."""
        since = time.monotonic()
        while time.monotonic() - since < IDLE:
            await asyncio.sleep(min(IDLE, 5))
            if any(wire.busy for wire in self._wires.values()):
                since = time.monotonic()
        self._writer.transport.abort()


class Sessions:
    """The sessions this agent carries."""

    def __init__(self, worker):
        self.worker = worker
        worker.on_open = self.open
        self._tasks = {}
        self._known = {}  # when each id was started, on the monotonic clock
        self._starts = deque(maxlen=STARTS_MAX)
        self._said_full = None  # when the log was told that they are too many
        self._settings = None

    async def settings(self):
        """The newest address and token. The server that sends none any more
        closes the line, never a session that is open."""
        shell = self.worker.shell
        if self._settings is None:
            await self.worker.until(lambda: shell.settings is not None)
        self._settings = shell.settings or self._settings
        return self._settings

    async def watch(self):
        """Take back what the root side still holds, then open what each
        configuration names."""
        shell = self.worker.shell
        taken, until = set(), time.monotonic() + LOOK_AGAIN
        while True:
            early = time.monotonic() < until
            for session_id in remote_shell.session_ids() or () if early else ():
                if session_id not in taken:
                    taken.add(session_id)
                    self.open(session_id, fresh=False)
            configs, settings = shell.configs, shell.settings
            if settings is not None:
                self._settings = settings
                for session_id in settings.open:
                    self.open(session_id)
            pause = LOOK_EVERY if early else None
            await self.worker.pause(pause, lambda: shell.configs != configs)

    def open(self, session_id, fresh=True):
        """Start a session, once, or take it back."""
        now = time.monotonic()
        started = self._known.get(session_id)
        if session_id in self._tasks or len(self._tasks) >= SESSIONS_MAX:
            return
        if fresh:
            if self.worker.shell.stopping():
                return
            if started is not None and now - started < REMEMBERED:
                return
            if len(self._starts) == STARTS_MAX and now - self._starts[0] < REMEMBERED:
                if self._said_full is None or now - self._said_full >= REMEMBERED:
                    self._said_full = now
                    log(
                        f"Remote shell: a session is not started, {STARTS_MAX} were in "
                        f"the last {REMEMBERED} seconds",
                        "error",
                    )
                return
            self._starts.append(now)
        self._known = {i: t for i, t in self._known.items() if now - t < REMEMBERED}
        self._known[session_id] = now
        self._tasks[session_id] = asyncio.create_task(self._carry(session_id, fresh))

    async def _carry(self, session_id, fresh):
        """One session, from its start to its end. An error in it ends it, and
        nothing else."""
        session = Session(self, session_id)
        said = "asked for" if fresh else "taken back"
        log(f"Remote shell: session {session_id} {said}", "info")
        why = ""
        try:
            await session.run(fresh)
        except Exception as e:
            why = f": {type(e).__name__}: {log_safe(e)}"
        finally:
            del self._tasks[session_id]
        if not session.ended:
            # The root side is not there, or crashed: a new start is not a second.
            self._known.pop(session_id, None)
        log(f"Remote shell: session {session_id} over{why}", "info")


def run(shell):
    """The thread's work, until an error it cannot go on from."""

    async def main():
        # asyncio would print what a broken connection raises, traceback and all.
        asyncio.get_running_loop().set_exception_handler(
            lambda _loop, context: log(
                f"Remote shell: {log_safe(context.get('message'))}", "debug"
            )
        )
        worker = relay.Worker(shell)
        await worker.run(Sessions(worker).watch)

    asyncio.run(main())
