"""A connection to the relay, the line, and the root side's report.

Loaded with remote_shell_session.py by remote_shell.py, on its own thread, only
where root set the shell up: importing them costs a few megabytes (asyncio,
websockets).

The line is one idle WebSocket to the relay, so that a shell opens in a second
or two instead of at the next /collect. It is held while the server's
configuration has `remote_shell`, the root side answers `ready` and there is a
token. The agent sends nothing on it but pings.

Every wait here has an end, and what the relay can make the agent read (Socket),
hold (Link) or compute (Share) is bounded: the relay is not trusted with the
monitoring either.
"""

import asyncio
import logging
import os
import re
import secrets
import socket
import ssl
import struct
import time
import uuid

from websockets.asyncio.client import ClientConnection
from websockets.client import ClientProtocol
from websockets.exceptions import (
    ConnectionClosed,
    InvalidHandshake,
    InvalidStatus,
    WebSocketException,
)
from websockets.typing import Subprotocol
from websockets.uri import parse_uri

from fivenines_agent import ip, remote_shell, synchronizer
from fivenines_agent.debug import log
from fivenines_agent.dns_resolver import DNSResolver, forget_after_connect_failure
from fivenines_agent.env import remote_shell_domain
from fivenines_agent.remote_shell import LineState, Refused
from fivenines_agent.scrub import log_safe

SUBPROTOCOL = Subprotocol("fn-shell.v1")
MAX_MESSAGE = 65536

# On the line, the first byte of a message is its type.
OPEN = 0x30
BYE = 0x31

# On the root side's socket: type (1 byte), length (4), content.
HEADER = struct.Struct("!BI")
MAX_CONTENT = 65535
STATUS = 0x81
REPORT = 0x82

# Dialling, one step at a time.
CONNECT_TIMEOUT = 5
TLS_TIMEOUT = 10
UPGRADE_TIMEOUT = 10
# How long the relay gets to end the TCP connection after a close.
CLOSE_TIMEOUT = 5

# The line.
PING_EVERY = 30
PING_PATIENCE = 10
FIRST_RETURN = 5
LAST_RETURN = 60
STEADY = 60  # a line that lasted this long starts the pace over
REPLACED_WAIT = 300
LONGEST_WAIT = 600  # whatever a `bye` or a Retry-After says
# All that a relay may send on one line, counted on the socket: the handshakes, a
# few bytes for each session, a pong every 30 seconds (about 28 bytes with what
# TLS adds: 13 days of them). Past it the line is dropped, and comes back at its
# pace.
LINE_MAX_BYTES = 1 << 20
# What may wait to be written to a relay that stopped reading.
UNSENT_MAX_BYTES = 1 << 20
# How fast the agent reads what the relay sends, all connections together: this
# many units a second, a unit being a message or 2 KB of a larger one (4 MB/s),
# and at once what a tenth of a second is worth. The thread shares the agent's
# processor with the collection. What comes faster waits in TCP. People stay far
# below: their keys, an acknowledgement every 50 ms, a paste.
UNITS_PER_SECOND = 2000
UNIT = 2048
AT_ONCE = 0.1
# The part of a processor the thread may take, and how many seconds of it are kept
# for a burst. A quarter, by measure: the smallest with which a key typed beside a
# shell that prints without end comes back within 150 ms, 95 times in 100. One
# sleep is far shorter than the patience of any ping.
SHARE = 0.25
SHARE_SAVED = 0.1
LONGEST_SLEEP = 1
READ_AT_ONCE = 16384  # bytes, in one read of a socket

# The root side.
ASK_EVERY = 300
ASK_AGAIN = 60  # after a question without an answer
LOOK_EVERY = 5
ASK_TIMEOUT = 20
WATCHED = (
    remote_shell.CONFIG_PATH,
    remote_shell.KEYS_PATH,
    remote_shell.OFF_PATH,
    remote_shell.CONFIG_PATH + "/config",
    remote_shell.CONFIG_PATH + "/machine_key",
    remote_shell.CONFIG_PATH + "/accounts",
    remote_shell.SOCKET_PATH,
)

# After an unexpected error in one of the loops.
REST = 60

_random = secrets.SystemRandom()
_SECONDS = re.compile(r"[0-9]{1,6}")

# The library logs each connection's errors, with a traceback: what matters is
# said here, once.
_silent = logging.getLogger("fivenines_agent.remote_shell.websockets")
_silent.addHandler(logging.NullHandler())
_silent.propagate = False
_silent.setLevel(logging.CRITICAL)


class DialFailed(Exception):
    """A connection that did not come up. `error` is the report's word for it."""

    def __init__(self, error, retry_after=0):
        super().__init__(error)
        self.error = error
        self.retry_after = retry_after


class Share:
    """The part of a processor the thread may take, whatever makes it work: what
    no message shows too, as records or segments of a few bytes. Past it the
    whole thread sleeps, and what comes meanwhile waits in TCP."""

    def __init__(self):
        self.left = SHARE_SAVED  # seconds of processor it may still take
        self.used = time.thread_time()  # the imports before us are not counted
        self.seen = time.monotonic()

    def keep(self):
        """Sleep when too much was taken."""
        used, now = time.thread_time(), time.monotonic()
        gained = (now - self.seen) * SHARE
        # Never less than nothing: a new thread's clock starts again at 0.
        spent = max(0.0, used - self.used)
        self.left = min(SHARE_SAVED, self.left + gained) - spent
        self.used, self.seen = used, now
        if self.left < 0:
            time.sleep(min(-self.left / SHARE, LONGEST_SLEEP))


_share = Share()


class Socket(socket.socket):
    """A socket that stops reading once its budget is spent. Counted here and not
    on what TLS hands over: TLS has messages of its own, which it never shows."""

    budget = None  # in bytes; None: not counted
    back = 0  # what each byte handed to the application gives back

    def count(self, budget, back):
        self.budget = self._most = budget
        self.back = back

    def handed(self, size):
        """TLS handed *size* bytes over."""
        if self.back:
            self.budget = min(self._most, self.budget + size * self.back)

    # asyncio reads with one or the other, by the version of Python. A little at a
    # time: Share is asked before what came is worked on, and one sleep must be
    # able to pay for it, on a slow machine too.

    def recv(self, size):
        data = super().recv(min(size, READ_AT_ONCE))
        self._spend(len(data))
        return data

    def recv_into(self, buffer):
        size = super().recv_into(buffer, min(len(buffer), READ_AT_ONCE))
        self._spend(size)
        return size

    def _spend(self, size):
        _share.keep()
        if self.budget is not None:
            self.budget -= size
            if self.budget < 0:
                raise ConnectionAbortedError("more than this connection may read")


class Reading:
    """When the next unit may be read, by any Link."""

    def __init__(self):
        self.due = 0.0

    def turn(self, now):
        """The time of one unit, kept for who asks: the connections that have
        something to read go in turn, whatever comes on one of them."""
        turn = max(self.due, now - AT_ONCE)
        self.due = turn
        self.took(1)
        return turn

    def took(self, units):
        self.due += units / UNITS_PER_SECOND


_reading = Reading()


class Link(ClientConnection):
    """One WebSocket to the relay, bounded in what it holds and in how fast it
    reads."""

    def __init__(self, protocol, sock):
        super().__init__(
            protocol,
            ping_interval=None,  # keep_alive() knows what the relay does
            close_timeout=CLOSE_TIMEOUT,
            max_queue=4,
        )
        self.heard = self.loop.time()
        self._sock = sock
        self._ending = False
        self._unread = bytearray()  # came, and not given to the library yet
        self._turn = None  # when the next unit of ours is
        self._later = None
        self._messages = 0

    def connection_made(self, transport):
        super().connection_made(transport)
        # The library's queue has room again: first what waits here. Soon, since
        # it says so from inside recv().
        self.recv_messages.resume = lambda: self.loop.call_soon(self._feed)

    def data_received(self, data):
        self.heard = self.loop.time()
        self._sock.handed(len(data))
        self._unread += data
        self._feed()

    # Over: the library takes nothing more.

    def eof_received(self):
        self._unread.clear()
        return super().eof_received()

    def connection_lost(self, exc):
        self._unread.clear()
        super().connection_lost(exc)

    def process_event(self, event):
        self._messages += 1  # pings and parts of messages too
        super().process_event(event)

    def _feed(self):
        """Give the library what came, piece by piece, no faster than _reading
        allows. Nothing more is read until that is done and its queue has room."""
        if self._later is not None:
            self._later.cancel()
            self._later = None
        now = self.loop.time()
        queue = self.recv_messages
        while self._unread and not queue.paused:
            if self._turn is None:
                self._turn = _reading.turn(now)
            if self._turn > now:
                self._later = self.loop.call_at(self._turn, self._feed)
                break
            self._turn = None
            piece = bytes(self._unread[:UNIT])
            del self._unread[:UNIT]
            self.heard = now  # it waited here: not a silence of the relay's
            self._messages = 0
            self._give(piece)
            _reading.took(max(0, self._messages - 1))
        if self._unread:
            self.transport.pause_reading()
        elif not queue.paused:
            self.transport.resume_reading()

    def _give(self, data):
        super().data_received(data)
        # The library answers each ping: a relay that sends them and reads
        # nothing would fill this buffer.
        if self.transport.get_write_buffer_size() > UNSENT_MAX_BYTES:
            self.transport.abort()
        elif self.protocol.close_expected() and not self._ending:
            # recv() returns only once the TCP connection is gone, which is the
            # relay's to do.
            self._ending = True
            self.loop.call_later(CLOSE_TIMEOUT, self.transport.abort)


def lookup(host, family):
    """(address, the resolver that gave it) of *host*, or None. Blocks: on a
    thread."""
    if host == "localhost":  # only when the machine's own setting names it
        return ("127.0.0.1", None) if family == "A" else None
    resolver = DNSResolver(host)
    answers = resolver.resolve(family)
    return (answers[0].address, resolver.used) if answers else None


async def dial(settings, path, budget=None, back=0):
    """A Link to *path*, up and speaking our sub-protocol. Raises DialFailed.
    *budget* and *back*: Socket.count's.

    By hand rather than with websockets.connect(), which would use the system's
    resolver, follow a redirect and take a proxy from the environment. The
    name is looked up in DNS, as /collect does for fivenines.io, and the
    certificate checked as _get_ssl_context says.
    """
    failure = DialFailed("dns")
    for family, record in ((socket.AF_INET, "A"), (socket.AF_INET6, "AAAA")):
        found = await asyncio.to_thread(lookup, settings.host, record)
        if found is None:
            continue
        address, resolver = found
        try:
            link = await _connect(settings, path, family, address, budget, back)
        except DialFailed as e:
            # A machine without IPv6 says `tcp` for the second address: it must
            # not hide what the first one said.
            if failure.error in ("dns", "tcp"):
                failure = e
            if resolver is not None:
                forget_after_connect_failure(settings.host, resolver)
            continue
        return await _upgrade(link, settings.token)
    raise failure


def _get_ssl_context():
    """Who may vouch for the relay: the public authorities the agent bundles,
    and nobody else. An authority added on this machine for a customer's own
    Fivenines server (API_URL, API_CA_FILE) counts only when another domain
    is named for the relay too (REMOTE_SHELL_DOMAIN)."""
    if remote_shell_domain() == remote_shell.DEFAULT_DOMAIN:
        return ip._get_ssl_context()
    return synchronizer._get_ssl_context()


async def _connect(settings, path, family, address, budget, back):
    """TCP, then TLS."""
    loop = asyncio.get_running_loop()
    protocol = ClientProtocol(
        parse_uri(f"wss://{settings.host}:{settings.port}{path}"),
        subprotocols=[SUBPROTOCOL],
        max_size=MAX_MESSAGE,
        logger=_silent,
    )
    try:
        sock = Socket(family, socket.SOCK_STREAM)
    except OSError:  # a kernel without IPv6, or no descriptor left
        raise DialFailed("tcp") from None
    try:
        sock.count(budget, back)
        sock.setblocking(False)
        try:
            async with asyncio.timeout(CONNECT_TIMEOUT):
                await loop.sock_connect(sock, (address, settings.port))
        except TimeoutError:
            raise DialFailed("timeout") from None
        except OSError:
            raise DialFailed("tcp") from None
        try:
            async with asyncio.timeout(TLS_TIMEOUT):
                _transport, link = await loop.create_connection(
                    lambda: Link(protocol, sock),
                    sock=sock,
                    ssl=_get_ssl_context(),
                    server_hostname=settings.host,
                )
        except TimeoutError:
            raise DialFailed("timeout") from None
        except (OSError, ssl.SSLError):
            raise DialFailed("tls") from None
    except BaseException:
        sock.close()
        raise
    return link


async def _upgrade(link, token):
    """From HTTP to a WebSocket."""
    up = False
    try:
        async with asyncio.timeout(UPGRADE_TIMEOUT):
            await link.handshake(
                {"Authorization": f"Bearer {token}"}, "fivenines-agent"
            )
        up = link.subprotocol == SUBPROTOCOL
    except TimeoutError:
        raise DialFailed("timeout") from None
    except InvalidStatus as e:
        status = e.response.status_code
        waits = e.response.headers.get_all("Retry-After")  # get() refuses two
        seconds = int(waits[0]) if waits and _SECONDS.fullmatch(waits[0]) else 0
        raise DialFailed(f"http_{status}", min(seconds, LONGEST_WAIT)) from None
    except InvalidHandshake as e:
        cut = isinstance(e.__cause__, EOFError)
        raise DialFailed("closed_1006" if cut else "closed_1002") from None
    except (OSError, EOFError, WebSocketException):
        raise DialFailed("closed_1006") from None
    finally:
        if not up:
            link.transport.abort()
    if not up:
        raise DialFailed("closed_1002")
    return link


async def keep_alive(link, every, patience):
    """Ping, and drop the connection when nothing at all comes back in time."""
    pause = every
    while True:
        await asyncio.sleep(pause)
        sent = link.loop.time()
        try:
            async with asyncio.timeout(patience):
                await link.ping()
        except TimeoutError:
            pass  # not even written
        except ConnectionClosed:
            return
        await asyncio.sleep(sent + patience - link.loop.time())
        if link.heard < sent:
            link.transport.abort()
            return
        pause = every - patience


async def ask(path):
    """The root side's report, as it came. Raises OSError, Refused, or
    TimeoutError when there is no whole answer in time."""
    async with asyncio.timeout(ASK_TIMEOUT):
        reader, writer = await asyncio.open_unix_connection(path)
        try:
            writer.write(HEADER.pack(STATUS, 0))
            while True:
                kind, size = HEADER.unpack(await reader.readexactly(HEADER.size))
                if size > MAX_CONTENT:
                    raise Refused("a message too long")
                content = await reader.readexactly(size)
                if kind == REPORT:
                    return content
        except asyncio.IncompleteReadError:
            raise Refused("no answer") from None
        finally:
            writer.close()


async def read_root_side():
    """What the root side is, as the report says it, and None; or None and why
    it is unknown."""
    try:
        try:
            content = await ask(remote_shell.SOCKET_PATH)
        except (FileNotFoundError, ConnectionRefusedError):
            return remote_shell.answer_alone(), None
        return remote_shell.read_answer(content), None
    except (OSError, Refused) as e:  # TimeoutError is an OSError
        return None, f"{type(e).__name__}: {log_safe(e)}"


def stamps(paths):
    """What tells that one of *paths* changed. Reads none of them."""
    seen = []
    for path in paths:
        try:
            s = os.stat(path)
            seen.append((s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns))
        except OSError as e:
            seen.append(e.errno)
    return seen


class Pace:
    """When the line comes back after a drop. All the machines lose the relay at
    once: each wait is drawn at random."""

    def __init__(self):
        self.within = FIRST_RETURN

    def next(self, at_least=0):
        within, self.within = self.within, min(self.within * 2, LAST_RETURN)
        return at_least + _random.uniform(0, within)

    def restart(self):
        self.within = FIRST_RETURN


class Worker:
    """What runs on the shell's thread. Its loops share a RemoteShell."""

    def __init__(self, shell):
        self.shell = shell
        self.loop = asyncio.get_running_loop()
        # Whether the root side said `ready` last. No answer changes nothing:
        # a question that failed once must not cost the line.
        self.ready = False
        # Told of each session the line asks for: Sessions.open().
        self.on_open = lambda _session_id: None
        self._changed = asyncio.Event()

    def wake(self):
        """Something the loops wait for changed. From any thread."""
        try:
            self.loop.call_soon_threadsafe(self._wake)
        except RuntimeError:  # the loop ended meanwhile; a new one will look
            pass

    def _wake(self):
        # One event for each change: every loop that waits sees it once.
        changed, self._changed = self._changed, asyncio.Event()
        changed.set()

    async def until(self, true):
        """Wait until *true()* holds."""
        while not true():
            await self._changed.wait()

    async def pause(self, seconds, unless):
        """Sleep, or less when *unless()* comes to hold."""
        try:
            async with asyncio.timeout(seconds):
                await self.until(unless)
        except TimeoutError:
            pass

    async def run(self, *others):
        self.shell.worker = self
        loops = (self.watch_root_side, self.hold_line, *others)
        await asyncio.gather(*(self._forever(loop) for loop in loops))

    async def _forever(self, loop):
        """An unexpected error in one loop never ends the other."""
        while True:
            try:
                await loop()
            except Exception as e:
                problem = f"{type(e).__name__}: {log_safe(e)}"
                log(f"Remote shell: {loop.__name__} failed: {problem}", "error")
            await asyncio.sleep(REST)

    # --- the root side

    async def watch_root_side(self):
        """Ask the root side at the start, every 5 minutes, and as soon as one
        of its files changed: a copied machine, a key removed or `off` must not
        wait for somebody to try."""
        seen, due, said = None, 0.0, None
        while True:
            now = self.loop.time()
            # Taken before the question: a change during it asks again.
            stamp = stamps(WATCHED)
            if stamp != seen or now >= due:
                seen = stamp
                answer, problem = await read_root_side()
                self.shell.answer = answer
                if problem != said:
                    said = problem
                    if problem:
                        log(f"Remote shell: root side unknown: {problem}", "warn")
                due = now + (ASK_AGAIN if answer is None else ASK_EVERY)
                if answer is not None:
                    self.ready = answer["state"] == "ready"
                    self._wake()
            ids = remote_shell.session_ids()
            self.shell.sessions = None if ids is None else len(ids)
            await asyncio.sleep(LOOK_EVERY)

    # --- the line

    def wanted(self):
        """The Settings to dial with, None when no line is to be held."""
        return self.shell.settings if self.ready else None

    def _elsewhere(self, settings):
        """Whether the line to *settings*' address is no longer the one to hold.
        Another token alone changes nothing."""
        wanted = self.wanted()
        return wanted is None or wanted[:2] != settings[:2]

    def _line_is(self, state, error=None):
        line = self.shell.line
        if (line.state, line.error) != (state, error):
            since = line.since if line.state == state else time.monotonic()
            self.shell.line = LineState(state, since, error)
            said = f"{state} ({error})" if error else state
            log(f"Remote shell: line {said}", "info")

    async def hold_line(self):
        pace = Pace()
        while True:
            # Before the settings: one that lands in between is then a newer
            # one, never one the wait after a 401 would miss.
            configs = self.shell.configs
            settings = self.wanted()
            if settings is None:
                self._line_is("off" if self.shell.settings is None else "down")
                await self._changed.wait()  # whatever it is: the word may change
                continue
            if self.shell.line.state != "down":  # new, or moved: not a failure
                self._line_is("down")
            try:
                error, wait = await self._one_line(settings, pace)
            except DialFailed as e:
                error, wait = e.error, pace.next(e.retry_after)
            except Exception:  # _forever's: it must not find the line `up`
                self._line_is("down")
                raise
            if self._elsewhere(settings):
                pace.restart()
            else:
                self._line_is("down", error)
                await self.pause(wait, lambda: self._elsewhere(settings))
                if error == "http_401":
                    # The token is refused: the next /collect brings another.
                    # After the pace: late ticks bring the same one in a burst.
                    await self.until(
                        lambda: self.shell.configs != configs
                        or self._elsewhere(settings)
                    )

    async def _one_line(self, settings, pace):
        """Dial, and hold the line until it ends. (error, seconds to wait)."""
        link = await dial(settings, "/line", LINE_MAX_BYTES)
        if self._elsewhere(settings):  # turned off or moved during the dial
            link.transport.abort()
            return None, 0
        self._line_is("up")
        since = self.loop.time()
        spread = None
        tasks = [
            asyncio.create_task(keep_alive(link, PING_EVERY, PING_PATIENCE)),
            asyncio.create_task(self._leave(link, settings)),
        ]
        try:
            while True:
                message = await link.recv()
                if message[:1] == bytes([BYE]) and len(message) == 3:
                    spread = int.from_bytes(message[1:], "big")
                elif message[:1] == bytes([OPEN]) and len(message) == 17:
                    self.on_open(str(uuid.UUID(bytes=message[1:])))
        except ConnectionClosed:
            pass
        finally:
            for task in tasks:
                task.cancel()
            link.transport.abort()
        code = link.close_code
        steady = self.loop.time() - since >= STEADY
        if steady:
            pace.restart()
        if spread is not None:
            wait = _random.uniform(0, min(spread, LONGEST_WAIT))
            if not steady:  # a relay that says 0 again and again
                wait = max(wait, pace.next())
        elif code == 4009:
            wait = REPLACED_WAIT + pace.next()
        else:
            wait = pace.next()
        return f"closed_{code}", wait

    async def _leave(self, link, settings):
        """Close the line once it is no longer the one to hold."""
        await self.until(lambda: self._elsewhere(settings))
        await link.close()
