"""The other two ends of a session, for the tests: a page and a server that
stores. They are written from docs/remote-shell-protocol.md with the reference,
not with the program under test."""

import struct

from fivenines_agent.shell.handshake import Account, Opened
from fivenines_agent.shell.session import Session
from tests import remote_shell_reference as reference

KEYS = {"page": b"\1" * 32, "machine": b"\2" * 32}
KIND = reference.KINDS["page"]
ALIVE_BODY = struct.Struct(">I")


def open_session(now=0.0, max_minutes=60, idle_minutes=15):
    account = Account(reference.point(reference.PASSKEY), "shell-seb", False)
    opened = Opened(
        session=reference.SESSION,
        name="web-1",
        account=account,
        max_minutes=max_minutes,
        idle_minutes=idle_minutes,
        key_from_page=KEYS["page"],
        key_to_page=KEYS["machine"],
    )
    return Session(opened, reference.IDENTITY, reference.RECIPIENT.public_key(), now)


class Page:
    """Seals frames, keeps them until they are acknowledged, reads the machine's."""

    def __init__(self, keys=KEYS):
        self.keys = keys
        self.made = 0
        self.kept = {}
        self.held = 0
        self.acknowledged = 0
        self.first = False  # the machine must say first what it holds
        self.shown = b""
        self.keepalives = []
        self.closed = None

    def make(self, kind, body=b""):
        """The message of a new frame, kept too."""
        self.made += 1
        text = reference.plaintext(KIND[kind], body)
        self.kept[self.made] = reference.frame(self.keys["page"], self.made, text)
        return self.kept[self.made]

    def ack(self):
        return struct.pack(">BQ", reference.ACK, self.held)

    def back(self):
        self.first = True
        return self.ack()

    def read(self, message):
        """What the machine sent. Returns what to send again after a drop."""
        number = struct.unpack_from(">Q", message, 1)[0]
        if message[0] == reference.ACK:
            assert len(message) == 9 and self.acknowledged <= number <= self.made
            self.acknowledged = number
            for n in [n for n in self.kept if n <= number]:
                del self.kept[n]
            again, self.first = self.first, False
            return list(self.kept.values()) if again else []
        assert message[0] == reference.FRAME and not self.first
        assert len(message) <= 65_536
        if number <= self.held:
            return []
        assert number == self.held + 1 and self.closed is None
        self.held = number
        kind, body = reference.open_frame(
            self.keys["machine"], number, "machine", message[9:]
        )
        if kind == "output":
            self.shown += body
        elif kind == "keepalive":
            self.keepalives.append(struct.unpack(">II", body))
        else:
            self.closed = body[0]
        return []


class Store:
    """The server that keeps the sealed file."""

    def __init__(self):
        self.file = b""
        self.ended = None

    def stored(self):
        return struct.pack(">BQ", reference.STORED, len(self.file))

    def read(self, message):
        said = reference.read_message("machine", "recording", message)
        assert said is not None
        if said["type"] == "recording end":
            assert said["total"] == len(self.file)
            self.ended = said["reason"]
        else:
            assert said["offset"] == len(self.file)
            self.file += bytes.fromhex(said["bytes"])

    def verdict(self):
        machine = reference.sha(reference.point(reference.IDENTITY))
        return reference.sealed_verdict(
            self.file, reference.RECIPIENT, reference.SESSION, machine
        )


def empty(box):
    """What was in it."""
    messages = list(box)
    box.clear()
    return messages


def outputs(text):
    """What a recording shows, in one piece: a line of it can be in two writes."""
    lines = [reference.event(line) for line in text.splitlines()[1:]]
    return "".join(data for kind, data in lines if kind == "o")


class Both:
    """A session, with a page and a store that answer at once."""

    def __init__(self, now=0.0, **limits):
        self.session = open_session(now, **limits)
        self.page, self.store = Page(), Store()
        self.answers = True  # the page answers the keepalives
        self.acks = self.stores = True

    def send(self, now, kind, body=b""):
        self.session.page_message(now, self.page.make(kind, body))

    def carry(self, now):
        """Everything both ways, until nobody has anything to say."""
        session, page, store = self.session, self.page, self.store
        session.seal(now)  # as the program does, once nothing runs any more
        while session.to_page or session.to_store:
            messages = empty(session.to_page)
            asked = len(page.keepalives)
            for message in messages:
                page.read(message)
            if self.acks and any(m[0] == reference.FRAME for m in messages):
                session.page_message(now, page.ack())
            if self.answers and page.closed is None:
                for _, left in page.keepalives[asked:]:
                    self.send(now, "alive", ALIVE_BODY.pack(left))
            messages = empty(session.to_store)
            for message in messages:
                store.read(message)
            if self.stores and messages:
                session.store_message(now, store.stored())

    def start(self, now=0.0, size=(80, 24)):
        self.send(now, "resize", struct.pack(">HH", *size))
        self.carry(now)
        self.session.store_message(now, self.store.stored())
        assert self.session.wants_terminal and self.session.size == size
        self.session.terminal_started(now, 1_798_000_000)
        self.carry(now)
        return self

    def run(self, now, until):
        """The hours that pass, one thing to do after the other."""
        session = self.session
        while session.next_time() <= until:
            now = max(now, session.next_time())
            session.tick(now)
            self.carry(now)
        return until
