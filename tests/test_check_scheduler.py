"""CheckScheduler: what is due, what waits, what is reported (#494)."""

import gc
import socket
import threading
import time

import pytest

from fivenines_agent import check_scheduler
from fivenines_agent.check_scheduler import Check, CheckScheduler

SOON = 5


@pytest.fixture
def scheduler():
    one = CheckScheduler()
    yield one
    one.forget()


def make(name="a", run=lambda address: address, host="10.0.0.1", **more):
    fields = {"version": "1", "interval": 60, **more}
    return Check(id=name, host=host, run=run, **fields)


def finished(scheduler, wait=SOON):
    return scheduler.finished(time.monotonic() + wait)


def idle(scheduler):
    """Wait for the scheduler's threads to end."""
    end = time.monotonic() + SOON
    while scheduler._runs.threads or scheduler._lookups.threads:
        assert time.monotonic() < end
        time.sleep(0.01)


def told(results):
    return [(one.check.id, one.result, one.error) for one in results]


def test_a_new_check_runs_at_once_then_at_its_interval(scheduler):
    check = make()
    scheduler.begin([check], 1000.0)
    first = finished(scheduler)
    assert told(first) == [("a", "10.0.0.1", None)]
    scheduler.begin([check], 1059.9)
    assert finished(scheduler) == []
    scheduler.begin([check], 1060.0)
    second = finished(scheduler)
    assert told(second) == [("a", "10.0.0.1", None)]
    assert first[0].run != second[0].run


def test_times_are_the_checks_own(scheduler):
    before = time.monotonic()
    scheduler.begin([make(run=lambda address: time.sleep(0.05))], before)
    (one,) = finished(scheduler)
    # 0.03: Windows' clock moves by 16 ms at a time.
    assert before <= one.started <= one.ended - 0.03 <= time.monotonic()
    assert 30 <= one.offset_ms(before) < 5000
    assert isinstance(one.offset_ms(before), int)
    # Carried by a later tick, it ended before that tick started.
    assert one._replace(ended=100.0).offset_ms(151.5) == -51500


def test_a_changed_version_runs_at_once(scheduler):
    scheduler.begin([make()], 1000.0)
    finished(scheduler)
    scheduler.begin([make(version="2")], 1001.0)
    assert [one.check.version for one in finished(scheduler)] == ["2"]


def test_a_check_that_left_and_came_back_runs_at_once(scheduler):
    scheduler.begin([make()], 1000.0)
    finished(scheduler)
    scheduler.begin([], 1001.0)
    scheduler.begin([make()], 1002.0)
    assert told(finished(scheduler)) == [("a", "10.0.0.1", None)]


def test_a_refused_check_answers_at_each_turn_without_running(scheduler):
    check = make(run=None, refused="no")
    scheduler.begin([check], 1000.0)
    assert told(finished(scheduler)) == [("a", None, "no")]
    scheduler.begin([check], 1010.0)
    assert finished(scheduler) == []
    scheduler.begin([check], 1060.0)
    (one,) = finished(scheduler)
    assert (one.started, one.ended) == (1060.0, 1060.0)


def test_a_check_that_becomes_refused_ends_its_job(monkeypatch):
    """Same id and version: over the limit now, or no ping any more."""
    release = threading.Event()
    ran = []
    scheduler = CheckScheduler(run_threads=1)

    def run(address):
        ran.append(address)
        release.wait(SOON)
        return "late"

    checks = [make("a", run=run), make("b", run=run)]
    scheduler.begin(checks, 1000.0)
    while not ran:
        time.sleep(0.01)
    refused = [one._replace(run=None, refused="no") for one in checks]
    scheduler.begin(refused, 1010.0)
    # Neither the one that runs nor the one that waits is waited for.
    before = time.monotonic()
    assert finished(scheduler) == []
    assert time.monotonic() - before < SOON
    release.set()
    idle(scheduler)
    assert ran == ["10.0.0.1"]
    assert finished(scheduler, 0) == []
    scheduler.begin(refused, 1060.0)
    assert told(finished(scheduler)) == [("a", None, "no"), ("b", None, "no")]


def test_a_check_still_running_when_due_again_is_over_budget_once(scheduler):
    release = threading.Event()
    calls = []

    def run(address):
        calls.append(address)
        release.wait(SOON)
        return "late"

    check = make(run=run)
    scheduler.begin([check], 1000.0)
    scheduler.begin([check], 1060.0)
    scheduler.begin([check], 1070.0)
    assert told(finished(scheduler, 0)) == [("a", None, "over_budget")]
    release.set()
    assert told(finished(scheduler)) == [("a", "late", None)]
    assert calls == ["10.0.0.1"]
    # Its turn at 1060 was spent: the next one is at 1120.
    scheduler.begin([check], 1119.0)
    assert finished(scheduler) == []
    scheduler.begin([check], 1120.0)
    assert told(finished(scheduler)) == [("a", "late", None)]


def test_the_longest_waiting_goes_first():
    order = []
    one_thread = CheckScheduler(run_threads=1)

    def check(name, interval):
        return make(name, run=lambda _a: order.append(name), interval=interval)

    slow, fast = check("slow", 100), check("fast", 60)
    one_thread.begin([slow, fast], 1000.0)
    finished(one_thread)
    order.clear()
    # At 1110: fast has waited since 1060, slow since 1100, new since now.
    one_thread.begin([check("new", 60), slow, fast], 1110.0)
    finished(one_thread)
    assert order == ["fast", "slow", "new"]


def test_finished_stops_waiting_at_the_deadline_and_on_stop(scheduler):
    release = threading.Event()
    scheduler.begin([make(run=lambda _a: release.wait(SOON))], 1000.0)
    start = time.monotonic()
    assert scheduler.finished(start + 0.1) == []
    assert 0.1 <= time.monotonic() - start < 2
    stop = threading.Event()
    threading.Timer(0.1, stop.set).start()
    start = time.monotonic()
    assert scheduler.finished(start + 30, stop.is_set) == []
    assert time.monotonic() - start < 5
    release.set()


def test_a_check_that_raises_is_an_agent_error_and_quotes_nothing(scheduler, capsys):
    def run(_address):
        raise ValueError("secret.lan")

    scheduler.begin([make(run=run)], 1000.0)
    assert told(finished(scheduler)) == [("a", None, "agent_error")]
    out = capsys.readouterr().out
    assert "ValueError" in out and "secret" not in out


def test_a_trouble_that_lasts_is_said_once_an_hour(scheduler, monkeypatch, capsys):
    # A local firewall that drops every ping, on every check, at every turn.
    codes = [check_scheduler.errno.EPERM] * 9 + [check_scheduler.errno.ENOBUFS]

    def run(_address):
        raise OSError(codes.pop(0), "to 10.0.0.1")

    def turn(checks, at):
        scheduler.begin([make(str(n), run=run) for n in range(checks)], at)
        assert len(finished(scheduler)) == checks
        return capsys.readouterr().out.splitlines()

    (line,) = turn(3, 1000.0)
    assert "PermissionError EPERM" in line and "10.0.0.1" not in line
    assert turn(3, 1060.0) == []
    monkeypatch.setattr(check_scheduler, "_SAY_AGAIN", 0)
    assert turn(1, 1120.0) != []
    monkeypatch.undo()
    assert turn(2, 1180.0) == []
    # Another trouble is another line.
    assert "ENOBUFS" in turn(1, 1240.0)[0]


@pytest.mark.parametrize("error", [MemoryError(), SystemExit()])
@pytest.mark.parametrize("breaks", ["log", "result"])
def test_a_trouble_that_cannot_be_told_costs_no_thread(monkeypatch, error, breaks):
    """No memory left: the f-string of the log line, or the result, raises."""
    scheduler = CheckScheduler(run_threads=2)
    broken = [True]

    def run(address):
        if broken:
            raise error
        return address

    def raises(*_args, **_more):
        raise MemoryError

    monkeypatch.setattr(threading, "excepthook", lambda _args: None)
    checks = [make(str(n), run=run) for n in range(4)]
    with monkeypatch.context() as patch:
        if breaks == "log":
            patch.setattr(check_scheduler, "log", raises)
        else:
            patch.setattr(check_scheduler, "Finished", raises)
        for turn in range(3):
            scheduler.begin(checks, 1000.0 + 60 * turn)
            for _ in range(4):
                idle(scheduler)
                # What still waits gets its threads at the next tick.
                scheduler.begin(checks, 1000.0 + 60 * turn)
            assert not scheduler._any_busy()
        broken.clear()
    scheduler.forget()
    scheduler.begin(checks, 2000.0)
    assert [one.error for one in finished(scheduler)] == [None] * 4


def test_at_most_25_checks_run_at_once(scheduler):
    lock = threading.Lock()
    running = []
    most = []

    def run(address):
        with lock:
            running.append(address)
            most.append(len(running))
        time.sleep(0.02)
        with lock:
            running.remove(address)

    scheduler.begin([make(str(n), run=run) for n in range(60)], 1000.0)
    assert len(finished(scheduler)) == 60
    assert max(most) == check_scheduler.RUN_THREADS == 25


def test_a_name_is_resolved_first(scheduler, monkeypatch):
    monkeypatch.setattr(check_scheduler, "resolve", lambda name: "10.9.9.9")
    scheduler.begin([make(host="printer.lan")], 1000.0)
    (one,) = finished(scheduler)
    assert (one.result, one.error) == ("10.9.9.9", None)


def test_the_first_address_the_system_gives(monkeypatch):
    asked = []

    def getaddrinfo(name, port, type=0):
        asked.append((name, port, type))
        return [
            (socket.AF_INET6, type, 6, "", ("fd00::1", 0, 0, 0)),
            (socket.AF_INET, type, 6, "", ("10.0.0.1", 0)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    assert check_scheduler.resolve("printer.lan") == "fd00::1"
    assert asked == [("printer.lan", None, socket.SOCK_STREAM)]


@pytest.mark.parametrize(
    "error, expected",
    [
        (socket.gaierror(socket.EAI_NONAME, "unknown"), "dns_failed"),
        (socket.gaierror(socket.EAI_AGAIN, "try again"), "dns_failed"),
        (socket.gaierror(socket.EAI_FAIL, "failed"), "dns_failed"),
        # The name exists and has no address: glibc's number, then Windows'.
        (socket.gaierror(-5, "no address"), "dns_failed"),
        (socket.gaierror(11004, "no data"), "dns_failed"),
        (OSError(check_scheduler.errno.ECONNREFUSED, "refused"), "dns_failed"),
        # This machine's trouble, not the name's.
        (socket.gaierror(socket.EAI_MEMORY, "memory"), "agent_error"),
        (socket.gaierror(socket.EAI_FAMILY, "family"), "agent_error"),
        (OSError(check_scheduler.errno.EMFILE, "files"), "agent_error"),
        (OSError(check_scheduler.errno.EACCES, "denied"), "agent_error"),
        (MemoryError(), "agent_error"),
        (UnicodeError("label"), "agent_error"),
    ],
)
def test_a_lookup_that_fails(scheduler, monkeypatch, error, expected):
    def resolve(_name):
        raise error

    monkeypatch.setattr(check_scheduler, "resolve", resolve)
    scheduler.begin([make(host="printer.lan")], 1000.0)
    assert told(finished(scheduler)) == [("a", None, expected)]


def test_a_lookup_without_an_answer_is_dns_failed_and_its_late_answer_dropped(
    scheduler, monkeypatch
):
    release = threading.Event()
    ran = []

    def resolve(_name):
        release.wait(SOON)
        return "10.0.0.1"

    monkeypatch.setattr(check_scheduler, "resolve", resolve)
    monkeypatch.setattr(check_scheduler, "RESOLVE_TIMEOUT", 0.2)
    scheduler.begin([make(host="printer.lan", run=ran.append)], 1000.0)
    (one,) = finished(scheduler)
    assert (one.result, one.error) == (None, "dns_failed")
    # At the moment its time ran out, whenever somebody looked.
    assert one.ended - one.started == pytest.approx(0.2)
    release.set()
    idle(scheduler)
    assert ran == [] and finished(scheduler, 0) == []


def test_a_late_answer_nobody_was_waiting_for_is_dns_failed_too(scheduler, monkeypatch):
    # No finished() ran meanwhile: the lookup's own thread finds it is late.
    monkeypatch.setattr(check_scheduler, "RESOLVE_TIMEOUT", 0.05)
    monkeypatch.setattr(
        check_scheduler, "resolve", lambda _n: time.sleep(0.2) or "10.0.0.1"
    )
    scheduler.begin([make(host="printer.lan")], 1000.0)
    idle(scheduler)
    (one,) = finished(scheduler, 0)
    assert one.error == "dns_failed"
    assert one.ended - one.started == pytest.approx(0.05)


def test_stuck_lookups_never_hold_the_addresses(scheduler, monkeypatch):
    """Ten names take the ten lookup threads for good. The addresses go on,
    the names that wait say over_budget, and once a thread is free they take
    their turn, the longest waiting first."""
    stuck = threading.Event()
    resolved = []

    def resolve(name):
        if name.startswith("stuck"):
            stuck.wait(SOON * 4)
        resolved.append(name)
        return "10.0.0.1"

    monkeypatch.setattr(check_scheduler, "resolve", resolve)
    monkeypatch.setattr(check_scheduler, "RESOLVE_TIMEOUT", 0.2)
    names = [make(f"s{n}", host=f"stuck{n}.lan") for n in range(10)]
    waiting = [make(f"w{n}", host=f"w{n}.lan") for n in range(3)]
    addresses = [make(f"ip{n}") for n in range(50)]
    # The waiting names came one tick after another.
    scheduler.begin(names, 1000.0)
    scheduler.begin(names + waiting[:1] + addresses, 1010.0)
    scheduler.begin(names + waiting[:2] + addresses, 1020.0)
    scheduler.begin(names + waiting + addresses, 1030.0)
    first = finished(scheduler, 1)
    assert sorted(one.check.id for one in first if one.error is None) == sorted(
        check.id for check in addresses
    )
    assert {one.check.id for one in first if one.error == "dns_failed"} == {
        check.id for check in names
    }
    # Every one of them is due again: the threads are still stuck.
    scheduler.begin(names + waiting + addresses, 1090.0)
    second = finished(scheduler, 1)
    assert {one.check.id for one in second if one.error == "over_budget"} == {
        "w0",
        "w1",
        "w2",
    }
    assert sum(one.error is None for one in second) == 50
    stuck.set()
    finished(scheduler)
    # Queued since 1010, 1020 and 1030: before the ten that came back at 1090.
    assert [name for name in resolved if name[0] == "w"] == [
        "w0.lan",
        "w1.lan",
        "w2.lan",
    ]


def test_a_check_that_leaves_the_list_is_not_run_any_more(monkeypatch):
    monkeypatch.setattr(check_scheduler, "resolve", lambda _n: looked.wait(SOON) and "")
    looked = threading.Event()
    release = threading.Event()
    ran = []
    scheduler = CheckScheduler(run_threads=1)

    def run(address):
        ran.append(address)
        release.wait(SOON)

    scheduler.begin(
        [make("a", run=run), make("b", run=ran.append), make("c", host="c.lan")]
        + [make("d", run=None, refused="no")],
        1000.0,
    )
    while not ran:
        time.sleep(0.01)
    # b waits for the thread, c for its lookup, a runs, d ended and nobody
    # read it: none counts any more.
    scheduler.forget()
    release.set()
    looked.set()
    idle(scheduler)
    assert ran == ["10.0.0.1"]
    assert finished(scheduler) == []


def test_a_lookup_forgotten_before_its_turn_is_not_made(monkeypatch):
    release = threading.Event()
    asked = []

    def resolve(name):
        asked.append(name)
        release.wait(SOON)
        return "10.0.0.1"

    monkeypatch.setattr(check_scheduler, "resolve", resolve)
    scheduler = CheckScheduler(lookup_threads=1)
    scheduler.begin([make("a", host="a.lan"), make("b", host="b.lan")], 1000.0)
    while not asked:
        time.sleep(0.01)
    scheduler.forget()
    release.set()
    idle(scheduler)
    assert asked == ["a.lan"]


class NoThreads:
    """Threads the host refuses to start, after the first `allowed`."""

    def __init__(self, monkeypatch, error, allowed=0):
        self.error = error
        self.allowed = allowed
        self.start = threading.Thread.start
        monkeypatch.setattr(threading.Thread, "start", lambda one: self(one))

    def __call__(self, thread):
        if self.allowed == 0:
            raise self.error
        self.allowed -= 1
        self.start(thread)


@pytest.mark.parametrize(
    "error", [RuntimeError("can't start new thread"), MemoryError()]
)
@pytest.mark.parametrize("host", ["10.0.0.1", "printer.lan"])
def test_no_thread_left_is_an_agent_error_until_there_is_one(
    scheduler, monkeypatch, error, host
):
    monkeypatch.setattr(check_scheduler, "resolve", lambda _n: "10.0.0.1")
    ran = []
    checks = [make(str(n), run=ran.append, host=host) for n in range(3)]
    refused = NoThreads(monkeypatch, error)
    for turn in (1000.0, 1060.0):
        scheduler.begin(checks, turn)
        first = finished(scheduler, 0)
        assert [one.error for one in first] == ["agent_error"] * 3
        assert all(one.started == one.ended for one in first)
    refused.allowed = 100
    scheduler.begin(checks, 1120.0)
    assert [one.error for one in finished(scheduler)] == [None] * 3
    # What could not start did not run later either.
    assert ran == ["10.0.0.1"] * 3


def test_the_threads_already_there_take_what_waits(scheduler, monkeypatch):
    ran = []
    release = threading.Event()

    def run(address):
        release.wait(SOON)
        ran.append(address)

    NoThreads(monkeypatch, RuntimeError("no thread"), allowed=1)
    scheduler.begin([make(str(n), run=run) for n in range(5)], 1000.0)
    assert finished(scheduler, 0) == []
    release.set()
    assert [one.error for one in finished(scheduler)] == [None] * 5
    assert len(ran) == 5


def test_what_no_longer_counts_does_not_stay_in_the_queue(monkeypatch):
    """Behind a dead resolver, configs that keep changing."""
    stuck = threading.Event()
    monkeypatch.setattr(check_scheduler, "resolve", lambda _n: stuck.wait(SOON) and "")
    scheduler = CheckScheduler()

    def kept():
        gc.collect()
        return sum(type(one) is check_scheduler._Job for one in gc.get_objects())

    before = kept()
    for turn in range(5):
        scheduler.begin(
            [make(str(n), version=str(turn), host="a.lan") for n in range(300)],
            1000.0 + turn,
        )
        # The last config's, and what the ten stuck threads hold.
        assert kept() - before <= 310
    scheduler.forget()
    assert kept() - before <= 10
    stuck.set()


def test_a_host_without_checks_has_no_thread(scheduler):
    before = threading.active_count()
    scheduler.begin([], 1000.0)
    assert finished(scheduler) == []
    assert threading.active_count() == before


def test_no_thread_stays_between_two_ticks(scheduler, monkeypatch):
    # A new thread also reads /etc/resolv.conf again, which glibc before 2.26
    # does once per thread.
    monkeypatch.setattr(check_scheduler, "resolve", lambda _n: "10.0.0.1")
    before = threading.active_count()
    scheduler.begin([make("a"), make("b", host="b.lan")], 1000.0)
    assert len(finished(scheduler)) == 2
    end = time.monotonic() + SOON
    while threading.active_count() > before:
        assert time.monotonic() < end
        time.sleep(0.01)
