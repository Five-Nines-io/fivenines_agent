"""A journal, a clock and a server for log_lines.py.

`given()` answers as journalctl does, for the arguments that the agent uses.
Run as a program (`python -m tests.log_lines_world FILE ARGS`), it is a
journalctl whose journal is FILE, an entry a line."""

import copy
import gzip
import heapq
import json
import re
import sys
from bisect import bisect_left, bisect_right
from functools import cmp_to_key
from itertools import islice

from fivenines_agent import log_lines, log_lines_journal, state_file
from fivenines_agent.log_lines_door import NO_ANSWER, Answer

BOOT = "0f" * 16
ALL_ON = {
    "units": ["nginx.service", "postgresql.service"],
    "url": "https://logs.fivenines.io/logs/v1/lines",
    "wait_s": 15,
    "batch_lines": 5000,
    "batch_bytes": 1_000_000,
    "line_bytes": 16_384,
    "minute_lines": 20_000,
    "minute_bytes": 4_000_000,
    "catch_up_s": 21_600,
}


def number(cursor):
    return int(cursor.split(";")[1][2:], 16)


def wanted(words):
    """Tells whether an entry is asked for: two values of one field are an
    "or", two fields an "and", "+" an "or"."""
    groups = [{}]
    for word in words:
        if word == "+":
            groups.append({})
            continue
        field, value = word.split("=", 1)
        groups[-1].setdefault(field, set()).add(value)

    def is_wanted(entry):
        return any(
            all(entry.get(field) in values for field, values in group.items())
            for group in groups
        )

    return is_wanted


class Part:
    """The entries of one journal, what journald numbered in one go, and what
    is looked for in them."""

    def __init__(self):
        self.entries = []
        self.times = []
        self.ups = {}  # of each boot: its first entry here, the clock of all
        self.written = {}  # the entries of each file: of the system, of a user

    def add(self, entry):
        _, ups = self.ups.setdefault(entry["_BOOT_ID"], (len(self.entries), []))
        ups.append(int(entry["__MONOTONIC_TIMESTAMP"] or 0))
        self.entries.append(entry)
        self.times.append(int(entry["__REALTIME_TIMESTAMP"]))
        self.written.setdefault(entry.get("writes", "system"), []).append(entry)


KNOWN = {"list": None, "seen": 0, "last": None, "parts": {}}


def files(entries):
    """The Part of each journal, by its count. It is asked again and again of a
    list that grows."""
    seen = KNOWN["seen"]
    grew = KNOWN["list"] is entries and 0 < seen <= len(entries)
    if not grew or entries[seen - 1] is not KNOWN["last"]:
        KNOWN.update(list=entries, seen=0, last=None, parts={})
    for entry in entries[KNOWN["seen"] :]:
        count = entry["__CURSOR"].split(";", 1)[0]
        KNOWN["parts"].setdefault(count, Part()).add(entry)
    if entries:
        KNOWN.update(seen=len(entries), last=entries[-1])
    return KNOWN["parts"]


def comes_after(one, other):
    """Which of two entries journalctl gives first, as it tells it: by their
    numbers when they are of one count, by the clock of their boot when it is
    the same one, else by the machine's."""
    count, other_count = (e["__CURSOR"].split(";", 1)[0] for e in (one, other))
    if count == other_count:
        return number(one["__CURSOR"]) - number(other["__CURSOR"])
    clock = "__REALTIME_TIMESTAMP"
    if one["_BOOT_ID"] == other["_BOOT_ID"]:
        clock = "__MONOTONIC_TIMESTAMP"
    return int(one[clock] or 0) - int(other[clock] or 0)


def merged(parts, back):
    """One after the other: each time the first one of those that come next in
    each journal."""
    return heapq.merge(*parts, key=cmp_to_key(comes_after), reverse=back)


def sought(cursor, count, part, back):
    """Where journalctl goes in one journal for *cursor*: by its number when it
    is of this one, else by the clock of its boot, else by the machine's."""
    side = bisect_right if back else bisect_left
    if cursor.split(";")[0] == count:
        return side(part.entries, number(cursor), key=lambda e: number(e["__CURSOR"]))
    said = dict(re.findall(r";([bmt])=([0-9a-f]+)", cursor))
    if said["b"] in part.ups:
        first, ups = part.ups[said["b"]]
        return first + side(ups, int(said["m"], 16))
    t, times = int(said["t"], 16), part.times
    if back:
        return next((n for n in range(len(times), 0, -1) if times[n - 1] <= t), 0)
    return next((n for n, time in enumerate(times) if time >= t), len(times))


def given(args, entries):
    """What journalctl prints for *args*, of a list of entries."""
    words = [arg for arg in args if not arg.startswith("-") and arg != "1"]
    back = "-r" in args or "-n" in args
    (cursor,) = [arg[9:] for arg in args if arg.startswith("--cursor=")] or [None]
    parts = []
    for count, part in files(entries).items():
        of = part.entries
        at = len(of) if back else 0
        if cursor is not None:
            at = sought(cursor, count, part, back)
        found = map(of.__getitem__, reversed(range(at)) if back else range(at, len(of)))
        parts.append(filter(wanted(words), found))
    yield from islice(merged(parts, back), 1 if "-n" in args else None)


def boots(entries):
    """What `journalctl -F _BOOT_ID` prints."""
    return sorted({entry["_BOOT_ID"] for entry in entries}, reverse=True)


def headers(entries, known):
    """What `journalctl --header` prints. *known*: of whom each count is, in
    which folder, and all the numbers that it ever had there, in order."""
    parts = files(entries)
    # journald writes in the file of the last count, which is never deleted.
    written_in = {key[:2]: key for key in known}
    for key, numbers in known.items():
        folder, writes, count = key
        part = parts.get(f"s={count}")
        of = part.written.get(writes, []) if part else []
        if not of and written_in[key[:2]] != key:
            continue
        half = len(of) // 2
        # The oldest file, and the one that journald writes in.
        ends = [(0, half - 1), (half, -1)] if half else [(0, -1)]
        for n, (start, end) in enumerate(ends):
            head = number(of[start]["__CURSOR"]) if of else 0
            t = int(of[start]["__REALTIME_TIMESTAMP"]) if of else 0
            tail = number(of[end]["__CURSOR"]) if of else numbers[-1]
            # A file is told by what was deleted before it.
            before = bisect_left(numbers, head) if of else len(numbers)
            name = f"f{numbers[before - 1]:x}" if before else ""
            yield f"File path: {folder}/{writes}{'@1' if n else ''}.journal"
            yield f"File ID: {count}{name}"
            yield f"Sequential number ID: {count}"
            yield f"Head sequential number: {head} ({head:x})"
            yield f"Tail sequential number: {tail} ({tail:x})"
            yield f"Head realtime timestamp: a date ({t:x})"
            yield ""


def all_known(entries):
    """That of a journal in which nothing was ever deleted."""
    known = {}
    for entry in entries:
        count, at = entry["__CURSOR"].split(";")[0][2:], number(entry["__CURSOR"])
        known.setdefault(("/run/log", entry.get("writes", "system"), count), []).append(
            at
        )
    return known


class Clock:
    """The time module of the two modules under test."""

    def __init__(self):
        self.up = 100_000.0
        self.offset = 1_798_570_000.0 - self.up
        # No processor is used: a slow machine would make the agent wait.
        self.thread_time = lambda: 0.0
        self.slept = 0.0

    def monotonic(self):
        return self.up

    def time(self):
        return self.up + self.offset

    def time_ns(self):
        return round(self.time() * 1e6) * 1000

    def sleep(self, seconds):
        self.slept += seconds
        self.up += seconds


class FakeJournal(log_lines_journal.Journal):
    """All of it but the child process."""

    def __init__(self, world):
        super().__init__(lambda: world.agent.stopped())
        self._boot_id = world.boot
        self.world = world
        self.runs = []
        # True, or which question from now on fails, with the one before it.
        self.broken = False

    def _run(self, args, fields):
        self.runs.append(args)
        left = self.broken
        if left is not True:
            self.broken = max(0, left - 1)
        if left in (1, 2):  # True is 1
            raise log_lines_journal.JournalError("broken")
        seen = self.world.seen()
        if "-F" in args:
            yield from [boot.encode() for boot in boots(seen)]
            return
        if "--header" in args:
            known = {
                key: ends
                for key, ends in self.world.known.items()
                if key[0] not in self.world.hidden
            }
            yield from [line.encode() for line in headers(seen, known)]
            return
        for entry in given(args, seen):
            if self.world.agent.stopped():
                raise log_lines_journal.JournalError("the agent stops")
            if fields != log_lines_journal.PLACE_FIELDS:
                if str(entry["MESSAGE"]).startswith("oversized"):
                    yield log_lines_journal.LOST
                    continue
            else:
                # The numbers of an entry are always given.
                entry = {
                    name: value
                    for name, value in entry.items()
                    if name[:2] == "__" or name in fields.split(",")
                }
            yield json.dumps(entry)


class Server:
    """The door, as the contract says it answers."""

    def __init__(self, world):
        self.world = world
        self.requests = []
        self.after = []  # of each one, how many entries were written before it
        self.stored = []
        self.holes = []
        self.taken = {}
        self.wait_s = 15
        # What it answers next: an Answer, or "lost" for a batch that is
        # stored and whose answer never comes. The last one stays.
        self.next = [None]

    def post(self, data, token, address):
        request = json.loads(gzip.decompress(data))
        request["token"], request["address"] = token, address
        request["at"] = self.world.clock.up
        self.after.append(len(self.world.written))
        self.requests.append(request)
        answer = self.next.pop(0) if len(self.next) > 1 else self.next[0]
        if callable(answer):
            answer = answer(request)
        if isinstance(answer, Answer) and answer.status in (400, 413):
            # What it took once it does not refuse the second time.
            if (request["stream"], request["seq"]) in self.taken:
                answer = None
        if answer in (None, "lost"):
            taken = self.take(request)
            return taken if answer is None else NO_ANSWER
        return answer

    def take(self, request):
        assert request["v"] == 1 and request["source"] == "journal"
        key = request["stream"], request["seq"]
        if key not in self.taken:
            self.taken[key] = len(request["lines"])
            self.stored += request["lines"]
            self.holes += request.get("holes", [])
        said = {
            "seq": request["seq"],
            "stored": self.taken[key],
            "left_out": {"unit": 0, "empty": 0},
            "wait_s": self.wait_s,
        }
        return Answer(200, said, None)


class World:
    # Who writes what is too long to be read, not the one whose next line is
    # looked at.
    oversized = "77"

    def __init__(self, tmp_path, monkeypatch):
        self.clock = Clock()
        monkeypatch.setattr(log_lines, "time", self.clock)
        monkeypatch.setattr(log_lines_journal, "time", self.clock)
        # Played fast: a disk of its own is asked for each write otherwise.
        monkeypatch.setattr(state_file.os, "fsync", lambda fd: None)
        self.path = tmp_path / "log_lines_cursor"
        self.entries = []
        self.written = []
        self.unwritten = []  # what a power cut took
        self.count = self.ever = 0
        self.known = {}  # what each file of the journal ever had
        self.hidden = set()  # folders that are not there now
        self.one_count = False  # as of systemd 254, for every file
        self.token = "made-up-1"
        self.config = {"log_lines": dict(ALL_ON)}
        self.can_read = True
        self.server = Server(self)
        self.later = []
        self.stopping = False
        self.boot = BOOT
        self.numbered = self.home = "a1"
        self.agent = None
        self.start()
        # It is turned on later: this agent saw it off.
        self.agent.configure({"enabled": True})
        self.agent.update(True)

    def start(self):
        """An agent, as after a start of the machine's service."""
        self.agent = log_lines.LogLines(
            None,
            lambda: self.token,
            str(self.path),
            lambda: self.stopping,
            journal=FakeJournal(self),
            door=self.server,
        )
        self.ticked = -1e9

    def reboot(self, set_back=0, kept=False, lost=0, apart=False, unclean=False):
        """The machine starts again, its clock *set_back* seconds behind until
        somebody sets it. Its journal is *kept*, but for its *lost* last
        entries, whose numbers are given again, or was in memory only: what an
        older directory holds stays. *apart*: it goes on in a directory of its
        own, the one of before being kept. *unclean*: it goes on in the same
        one, but numbers anew, as before systemd 250 after a power cut."""
        self.boot = f"{int(self.boot, 16) + 1:032x}"
        if not kept:
            mine = [key for key in self.known if key[0] == self.folder]
            counts = {f"s={self.known.pop(key) and key[2]}" for key in mine}
            self.entries[:] = [
                entry
                for entry in self.entries
                if entry["__CURSOR"].split(";")[0] not in counts
            ]
            self._number_anew()
        elif lost:
            # Never on the disk: they are no line that the journal had.
            self.unwritten += [entry["__CURSOR"] for entry in self.entries[-lost:]]
            for entry in self.entries[-lost:]:
                self._never_written(entry)
            del self.entries[-lost:]
            self.count = number(self.entries[-1]["__CURSOR"]) if self.entries else 0
        if kept and (apart or unclean):
            self._number_anew(apart)
        self.clock.offset += self.clock.up - 10 - set_back
        self.clock.up = 10.0
        self.start()

    def _number_anew(self, apart=True):
        self.numbered = f"{int(self.numbered, 16) + 1:x}"
        self.count = 0
        if apart:
            self.home = self.numbered

    def _never_written(self, entry):
        count, at = entry["__CURSOR"].split(";")[0][2:], number(entry["__CURSOR"])
        for key, numbers in list(self.known.items()):
            if key[1:] == (entry["writes"], count) and at in numbers:
                numbers.remove(at)
                if not numbers:
                    del self.known[key]

    @property
    def folder(self):
        return f"/log/{self.home}"

    def seen(self):
        """The entries of the folders that are there."""
        gone = {f"s={key[2]}" for key in self.known if key[0] in self.hidden}
        if not gone:
            return self.entries
        return [e for e in self.entries if e["__CURSOR"].split(";")[0] not in gone]

    def delete(self, count):
        """The machine deletes the file that begins first: up to *count*
        entries of one writer."""
        oldest = min(self.entries, key=lambda e: int(e["__REALTIME_TIMESTAMP"]))
        same = oldest["__CURSOR"].split(";")[0], oldest.get("writes")
        for entry in list(self.entries):
            of = entry["__CURSOR"].split(";")[0], entry.get("writes")
            if count and of == same:
                self.entries.remove(entry)
                count -= 1

    @property
    def now(self):
        """The machine's clock, in microseconds."""
        return self.clock.time_ns() // 1000

    def write(self, message, unit="nginx.service", pid="812", user=None, **fields):
        """An entry of the journal's, now, in the file of *user* when it has
        one."""
        if str(message).startswith("oversized"):
            pid = self.oversized or pid
        self.count += 1
        self.ever += 1
        up = round(self.clock.up * 1e6)
        boot = fields.get("_BOOT_ID", self.boot)
        writes = f"user-{user}" if user else "system"
        of = self.numbered + (str(user) if user and not self.one_count else "")
        self.known.setdefault((self.folder, writes, of), []).append(self.count)
        cursor = f"s={of};i={self.count:x};b={boot};"
        cursor += f"m={up:x};t={self.now:x};x={self.ever:x}"
        entry = {
            "__CURSOR": cursor,
            "__REALTIME_TIMESTAMP": str(self.now),
            "__MONOTONIC_TIMESTAMP": str(up),
            "_BOOT_ID": self.boot,
            "_PID": pid,
            "_SYSTEMD_UNIT": unit,
            "SYSLOG_IDENTIFIER": unit.split(".")[0],
            "PRIORITY": "6",
            "MESSAGE": message,
            "writes": writes,
            **fields,
        }
        self.entries.append(entry)
        self.written.append(entry)
        return entry

    def tick(self):
        self.ticked = self.clock.up
        self.clock.up += 1e-5  # what was written comes before the answer
        # Each answer of /collect is a config of its own.
        config = {"enabled": True, **copy.deepcopy(self.config)}
        self.answer(config)
        self.agent.update(self.can_read)

    def answer(self, config):
        """What the synchronizer does of an answer of /collect."""
        said = self.agent.configure(config)
        if said:
            log_lines.log(said, "error")

    def run(self, seconds, every=None, each=None):
        """Let time pass. *each* is called *every* seconds."""
        end = self.clock.up + seconds
        due = self.clock.up
        still = 0
        while self.clock.up < end:
            if self.clock.up >= self.ticked + 60:
                self.tick()
            if each is not None and self.clock.up >= due:
                each()
                due += every
            wait = self.agent._guarded_step()
            if self.stopping:
                return
            upto = [end, self.ticked + 60]
            if each is not None:
                upto.append(due)
            if wait is not None:
                upto.append(self.clock.up + wait)
            still = 0 if min(upto) > self.clock.up else still + 1
            assert still < 3000, "it does not rest"
            self.clock.up = max(self.clock.up, min(upto))

    def texts(self):
        return [line["m"] for line in self.server.stored]

    def missing(self, units=("nginx.service", "postgresql.service"), since=0):
        """The entries neither stored nor in a hole that the server knows, but
        for the first *since* ones."""
        stored = {(line["t"], line["m"]) for line in self.server.stored}
        out = []
        for entry in self.written[since:]:
            t = int(entry["__REALTIME_TIMESTAMP"])
            if entry["_SYSTEMD_UNIT"] not in units:
                continue
            if entry["__CURSOR"] in self.unwritten:
                continue
            if {(t, entry["MESSAGE"]), (t, "[REDACTED]")} & stored:
                continue
            if any(hole["from"] <= t <= hole["to"] for hole in self.server.holes):
                continue
            out.append(entry["MESSAGE"])
        return out


def main():
    path, *args = sys.argv[1:]
    with open(path, encoding="utf-8") as file:
        entries = [json.loads(line) for line in file]
    if args and "-F" in args:
        print(*boots(entries), sep="\n")
        return
    if "--header" in args:
        print(*headers(entries, all_known(entries)), sep="\n")
        return
    for entry in given(args, entries):
        print(json.dumps(entry), flush=True)


if __name__ == "__main__":
    main()
