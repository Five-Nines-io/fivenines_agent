"""The agent's end of a session, with the relay, the page and the server that
stores behind it: they answer by themselves, and the test says what else comes."""

import base64
import contextlib
import json
import os
import re
import select
import socket
import struct
import threading
import time

from fivenines_agent.shell import local, processes, program
from tests import remote_shell_reference as reference
from tests.shell_machine import SESSION_RAW, connected, request_for, start
from tests.shell_page import ALIVE_BODY, Page, Store

BOTH = (local.MACHINE, local.RECORDING)


def lost(which, code=1006, reason=""):
    return bytes([local.LOST, which]) + code.to_bytes(2, "big") + reason.encode()


def keys_of(hello, request):
    """What the page derives, from the texts that both ends have."""
    at, text = 66, b""
    for _ in range(4):
        size = int.from_bytes(request[at : at + 2], "big")
        text = request[at + 2 : at + 2 + size]
        at += 2 + size
    once = base64.urlsafe_b64decode(json.loads(hello[65:])["once_key"] + "=")
    challenge = reference.sha(reference.LABEL_REQUEST + text)
    return reference.derive(reference.PAGE_KEY, once, challenge)


LOOKS = re.compile(rb"\x1b\[[0-9;]*m")  # the colour of a text


class Agent:
    def __init__(self, here):
        self.here = here
        self.here.settimeout(20)
        self.reader = local.Reader()
        self.up = {local.MACHINE}
        self.dials, self.hung_up = [], []
        self.page, self.store = None, Store()
        self.answers = set(BOTH)  # the dials that work
        self.stores = self.acks = True
        self.gone = False
        self.waiting = []
        self.passkey = reference.PASSKEY

    # --- what it says -----------------------------------------------------------------

    def send(self, *messages):
        # One that was killed takes nothing more. What it said before is read all the
        # same, then that it is gone.
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):
            self.here.sendall(b"".join(local.pack(message) for message in messages))

    def _wait(self):
        """In short waits. On Python 3.11 a thread that is traced, as coverage does it,
        turns in place while a signal is there for this one, and one that comes right
        before a wait is seen after it only: the program would stand still meanwhile."""
        here, until = select.poll(), time.monotonic() + self.here.gettimeout()
        here.register(self.here, select.POLLIN)
        while not here.poll(100):
            assert time.monotonic() < until, "the program says nothing"

    def _message(self):
        while not self.waiting:
            self._wait()
            try:
                data = self.here.recv(65_536)
            except ConnectionResetError:
                data = b""  # it was killed, with something of ours unread
            if not data:
                self.gone = True
                return None
            self.waiting += self.reader.feed(data)
        return self.waiting.pop(0)

    def request(self, values=None, session=SESSION_RAW):
        """Up to a request that is ready, and the page's keys."""
        self.send(start(session))
        assert self._message() == local.dial(local.MACHINE)
        self.send(connected())
        hello = self._message()
        assert hello and hello[:1] == b"\x01", f"no hello but {hello!r}"
        request = request_for(hello, values, passkey=self.passkey)
        self.page = Page(keys_of(hello, request))
        return request

    def open(self, values=None, size=(80, 24), session=SESSION_RAW):
        """Up to a terminal."""
        self.send(self.request(values, session))
        self.type("resize", struct.pack(">HH", *size))
        self.until(self.is_asked)
        return self

    def is_asked(self):
        """The shell's prompt is the last thing shown. Some end with the code that takes
        the colour away, between the sign and the blank."""
        return LOOKS.sub(b"", self.page.shown)[-2:] in (b"$ ", b"# ")

    def type(self, kind, body=b""):
        message = self.page.make(kind, body)
        if local.MACHINE in self.up:
            self.send(message)

    def lose(self, which, code=1006, reason=""):
        self.up.discard(which)
        self.send(lost(which, code, reason))

    # --- what it hears ----------------------------------------------------------------

    def answer(self):
        """The word a request is refused with, or None: it is accepted."""
        before = []
        while (message := self._message()) and message[0] >= local.LOCAL:
            before.append(message)
        assert message, "the program left"
        if message[0] == reference.REFUSAL:
            return message[1:].decode()
        self.waiting[:0] = [*before, message]
        return None

    def step(self):
        message = self._message()
        if message is None:
            return
        kind = message[0]
        if kind == local.DIAL:
            self.dial(message[1])
        elif kind == local.HANG_UP:
            code = int.from_bytes(message[2:4], "big")
            self.hung_up.append((message[1], code, message[4:].decode()))
            self.up.discard(message[1])
        elif kind < local.LOCAL:
            self.carry(local.side(message), message)

    def dial(self, which):
        self.dials.append(which)
        if which not in self.answers:
            return
        self.up.add(which)
        self.send(connected(which))
        if which == local.RECORDING:
            self.send(self.store.stored())
        else:
            self.send(self.page.back())

    def carry(self, which, message):
        if which not in self.up:
            return
        if which == local.RECORDING:
            self.store.read(message)
            if self.stores:
                self.send(self.store.stored())
                if self.store.ended is not None:
                    self.lose(which, 1000)
            return
        asked = len(self.page.keepalives)
        for again in self.page.read(message):
            self.send(again)
        if self.acks and message[0] == reference.FRAME:
            self.send(self.page.ack())
        for _, left in self.page.keepalives[asked:]:
            self.type("alive", ALIVE_BODY.pack(left))

    def until(self, what):
        while not what():
            assert not self.gone, "the program left"
            self.step()

    def shows(self, text):
        self.until(lambda: text in self.page.shown)

    def end(self):
        """Until it leaves."""
        while not self.gone:
            self.step()
        return self


def here(fake, clock=program.now, **more):
    """The program on a thread of this process."""
    ours, theirs = socket.socketpair()
    agent = Agent(ours)
    agent.lines = []
    agent.program = program.Program(
        theirs, fake.machine, agent.lines.append, clock, **more
    )
    agent.thread = threading.Thread(target=agent.program.run)
    agent.thread.start()
    return agent


def way_back(fake):
    path = fake.path(f"run/sessions/{reference.SESSION}.sock")
    came = socket.socket(socket.AF_UNIX)
    back = os.open(os.path.dirname(path), os.O_RDONLY)
    try:
        came.connect(f"/proc/self/fd/{back}/{os.path.basename(path)}")
    finally:
        os.close(back)
    return came


def children():
    """Of this process, dead ones too."""
    table, me = processes._table()[0], os.getpid()
    return {pid for pid, one in table.items() if one.parent == me}


def is_alive(pid):
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            return f.read().rpartition(b")")[2].split()[0] != b"Z"
    except FileNotFoundError:
        return False


def wait_for(what, seconds=20, every=0.01):
    limit = time.monotonic() + seconds
    while not what():
        if time.monotonic() >= limit:
            raise TimeoutError("it did not come")
        time.sleep(every)
