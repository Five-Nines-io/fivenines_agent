import datetime
import io
import subprocess
import threading
import time
from unittest.mock import MagicMock, mock_open, patch

import pytest

from fivenines_agent import cache as cache_mod
from fivenines_agent import collectors, raid_storage, subprocess_utils
from fivenines_agent.debug import start_log_capture, stop_log_capture


def _completed(stdout):
    proc = MagicMock()
    proc.returncode = 0
    proc.stdout = stdout
    return proc


class _FakeClock:
    def __init__(self):
        self.t = 1000.0

    def monotonic(self):
        return self.t


@pytest.fixture
def clock(monkeypatch):
    c = _FakeClock()
    monkeypatch.setattr(cache_mod, "time", c)
    raid_storage._cache._entries.clear()
    yield c
    raid_storage._cache._entries.clear()


def test_health_unavailable_returns_empty(clock):
    # mdadm unusable surfaces as no devices parsed from /proc/mdstat (or a
    # failed read); there is no separate availability spawn anymore.
    with patch.multiple(raid_storage, list_raid_devices=lambda: []):
        assert raid_storage.raid_storage_health() == []


def test_health_no_devices_returns_empty(clock):
    with patch.multiple(
        raid_storage,
        get_mdadm_version=lambda: "4.1",
        list_raid_devices=lambda: [],
    ):
        assert raid_storage.raid_storage_health() == []


def test_health_adds_the_mdadm_version_to_every_array(clock):
    with patch.multiple(
        raid_storage,
        get_mdadm_version=lambda: "4.1",
        list_raid_devices=lambda: ["/dev/md0", "/dev/md1"],
        get_raid_info=lambda dev, _deadline: {"device": dev.split("/")[-1]},
    ):
        result = raid_storage.raid_storage_health()

    assert result == [
        {"device": "md0", "mdadm_version": "4.1"},
        {"device": "md1", "mdadm_version": "4.1"},
    ]


@pytest.mark.parametrize(
    "failure, word",
    [
        (subprocess.TimeoutExpired(["mdadm"], 30), "timeout"),
        (subprocess.CalledProcessError(1, ["mdadm"]), "failed"),
        (subprocess.CalledProcessError(-9, ["mdadm"]), "failed"),
        (
            UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"),
            "unparsable",
        ),
        (_completed("/dev/md1:\n    Active Devices : two\n"), "unparsable"),
    ],
    ids=["timeout", "mdadm failed", "mdadm killed", "not text", "not a count"],
)
@pytest.mark.parametrize(
    "failing",
    [("/dev/md1",), ("/dev/md0", "/dev/md1")],
    ids=["one array", "every array"],
)
def test_an_array_whose_read_fails_is_listed_and_the_others_report(
    clock, monkeypatch, failure, word, failing
):
    """Value: protects=an array /proc/mdstat lists and whose read fails is
    shipped as {device, read_error}, no state and no count, and the others
    with their data, from the first collection on; the next good read ships
    it whole; fails_when=one failed read makes the collection null (a second
    array degrading meanwhile raises nothing, #421), the array is left out
    (the server deletes it and resolves its raid_status incident, #329), or
    it ships as an array of 0 disks; why_new=#421; seam=run_privileged;
    no_claim=the server side."""
    monkeypatch.setattr(raid_storage, "log", MagicMock())
    failing = list(failing)

    def run(cmd, **_kwargs):
        if cmd[-1] in failing:
            if isinstance(failure, Exception):
                raise failure
            return failure
        return _completed(DETAIL_RAID1_REBUILDING)

    monkeypatch.setattr(raid_storage, "run_privileged", run)
    monkeypatch.setattr(raid_storage, "get_mdadm_version", lambda: "4.1")
    monkeypatch.setattr(
        raid_storage, "list_raid_devices", lambda: ["/dev/md0", "/dev/md1"]
    )

    md0, md1 = raid_storage.raid_storage_health()
    assert md1 == {"device": "md1", "read_error": word}
    if len(failing) == 2:
        assert md0 == {"device": "md0", "read_error": word}
    else:
        assert (md0["device"], md0["active_devices"], md0["mdadm_version"]) == (
            "md0",
            1,
            "4.1",
        )

    failing.clear()
    clock.t += 61
    again = raid_storage.raid_storage_health()
    assert [(r["device"], r["active_devices"]) for r in again] == [
        ("md0", 1),
        ("md1", 1),
    ]
    assert not any("read_error" in r for r in again)


def test_a_failure_to_start_sudo_fails_the_collection(clock, monkeypatch):
    """Value: protects=what says nothing of one array (sudo cannot be
    started, no thread or memory left) fails the collection, logged at error,
    and nothing is cached; fails_when=every array is reported as not read, or
    one is left out of the list; why_new=#421 (only a read sudo or mdadm
    answered for is an array's own); seam=run_privileged; no_claim=none
    beyond protects."""
    log = MagicMock()
    monkeypatch.setattr(raid_storage, "log", log)

    def run(cmd, **_kwargs):
        if cmd[-1] == "/dev/md1":
            raise OSError(11, "Resource temporarily unavailable")
        return _completed(DETAIL_RAID1_REBUILDING)

    monkeypatch.setattr(raid_storage, "run_privileged", run)
    monkeypatch.setattr(raid_storage, "get_mdadm_version", lambda: "4.1")
    monkeypatch.setattr(
        raid_storage, "list_raid_devices", lambda: ["/dev/md0", "/dev/md1"]
    )

    with pytest.raises(OSError):
        raid_storage.raid_storage_health()
    assert raid_storage._cache._entries == {}
    message, level = log.call_args.args
    assert level == "error"
    assert "/dev/md1" in message


def test_the_arrays_are_read_side_by_side(clock, monkeypatch):
    """Value: protects=two arrays that do not answer cost the tick one
    timeout, not two, and their error lines reach the collector's telemetry
    although they are logged on reader threads; fails_when=the reads run one
    after the other (three blocked arrays take the tick past the 90 s
    watchdog, and the agent restarts for ever), or the telemetry loses the
    lines; why_new=#421: a blocked array no longer ends the collection;
    seam=run_privileged; no_claim=real sudo children."""
    both = threading.Barrier(2, timeout=10)

    def run(cmd, **_kwargs):
        both.wait()
        raise subprocess.TimeoutExpired(cmd, 30)

    monkeypatch.setattr(raid_storage, "run_privileged", run)
    monkeypatch.setattr(raid_storage, "get_mdadm_version", lambda: "4.1")
    monkeypatch.setattr(
        raid_storage, "list_raid_devices", lambda: ["/dev/md0", "/dev/md1"]
    )

    start_log_capture()
    result = raid_storage.raid_storage_health()
    lines = stop_log_capture()
    assert [r["read_error"] for r in result] == ["timeout", "timeout"]
    assert sorted(line.split(";")[0].split()[-1] for line in lines) == [
        "/dev/md0",
        "/dev/md1",
    ]


def test_all_the_reads_end_within_one_budget(monkeypatch):
    """Value: protects=a host whose every array stops answering, more of them
    than there are readers, still ends its tick: the late reads have what is
    left of the budget, the last ones are not started, each is listed as
    timeout, and the next collection starts with the arrays not reached;
    fails_when=each group of 16 waits its own timeout (64 s for 20 arrays,
    then SMART's own 30: past the 90 s watchdog, killed again at every start),
    an array is left out of the list, or the same arrays are never reached;
    why_new=#421: the first blocked array no longer ends the collection;
    seam=subprocess.run under the real run_privileged, times scaled;
    no_claim=real sudo children."""
    monkeypatch.setattr(raid_storage, "log", MagicMock())
    monkeypatch.setattr(raid_storage, "_MAX_READERS", 4)
    monkeypatch.setattr(raid_storage, "_DATA_SUBPROCESS_TIMEOUT", 0.6)
    monkeypatch.setattr(raid_storage, "_ALL_READS_BUDGET", 0.9)
    monkeypatch.setattr(subprocess_utils, "_ABANDON_GRACE", 0.05)
    monkeypatch.setattr(raid_storage, "get_mdadm_version", lambda: "4.1")
    arrays = [f"/dev/md{n}" for n in range(12)]
    monkeypatch.setattr(raid_storage, "list_raid_devices", lambda: arrays)
    release = threading.Event()
    asked = []

    def run(cmd, timeout, **_kwargs):
        asked.append((cmd[-1], timeout))
        release.wait(30)
        return _completed(DETAIL_RAID1_REBUILDING)

    monkeypatch.setattr(subprocess_utils.subprocess, "run", run)

    started = time.monotonic()
    first = raid_storage._compute_raid_storage_health()
    took = time.monotonic() - started
    assert first == [{"device": f"md{n}", "read_error": "timeout"} for n in range(12)]
    assert 0.6 <= took < 1.8
    assert sorted(device for device, _ in asked) == sorted(arrays[:8])
    assert all(timeout < 0.6 for device, timeout in asked if device in arrays[4:8])

    asked.clear()
    second = raid_storage._compute_raid_storage_health()
    assert [entry["device"] for entry in second] == [f"md{n}" for n in range(12)]
    assert sorted(device for device, _ in asked) == sorted(arrays[8:])

    release.set()
    for worker in list(raid_storage._stalled.values()):
        worker.join(10)
    third = raid_storage._compute_raid_storage_health()
    assert all("read_error" not in entry for entry in third)


def test_every_array_gets_its_whole_time_in_turn(monkeypatch):
    """Value: protects=with more slow arrays than one collection has time
    for, each one still has its whole time every few collections, and the
    list keeps /proc/mdstat's order; fails_when=every collection begins with
    the same arrays, and the last ones read timeout for ever although their
    disks answer; why_new=the order of the reads was fixed;
    seam=run_privileged, time.monotonic; no_claim=real sudo children."""
    monkeypatch.setattr(raid_storage, "log", MagicMock())
    monkeypatch.setattr(raid_storage, "_MAX_READERS", 1)
    monkeypatch.setattr(raid_storage, "get_mdadm_version", lambda: "4.1")
    arrays = [f"/dev/md{n}" for n in range(3)]
    monkeypatch.setattr(raid_storage, "list_raid_devices", lambda: arrays)
    clock = MagicMock()
    clock.monotonic.return_value = 0.0
    monkeypatch.setattr(raid_storage, "time", clock)

    def run(cmd, timeout, **_kwargs):
        # Each array answers after 25 s: one fits in 40 s, not two.
        clock.monotonic.return_value += min(timeout, 25)
        if timeout < 25:
            raise subprocess.TimeoutExpired(cmd, timeout)
        return _completed(DETAIL_RAID1_REBUILDING)

    monkeypatch.setattr(raid_storage, "run_privileged", run)

    read = []
    for _tick in range(4):
        result = raid_storage._compute_raid_storage_health()
        assert [info["device"] for info in result] == ["md0", "md1", "md2"]
        read.append([i["device"] for i in result if "read_error" not in i])
    assert read == [["md0"], ["md1"], ["md2"], ["md0"]]

    monkeypatch.setattr(raid_storage, "list_raid_devices", lambda: [])
    raid_storage._compute_raid_storage_health()
    assert raid_storage._waited == {}


@pytest.mark.parametrize("fails", ["exits non-zero", "unparsable"])
def test_an_array_whose_read_ended_gives_its_turn_back(monkeypatch, fails):
    """Value: protects=an array whose read ends without its data, however
    often, does not go before the others for that; fails_when=its turn is kept
    from round to round, and the arrays that do answer are read less and less;
    why_new=only a reading or a whole timeout gave the turn back;
    seam=run_privileged, time.monotonic; no_claim=real sudo children."""
    monkeypatch.setattr(raid_storage, "log", MagicMock())
    monkeypatch.setattr(raid_storage, "_MAX_READERS", 1)
    monkeypatch.setattr(raid_storage, "get_mdadm_version", lambda: "4.1")
    monkeypatch.setattr(
        raid_storage, "list_raid_devices", lambda: ["/dev/md0", "/dev/md1"]
    )
    clock = MagicMock()
    clock.monotonic.return_value = 0.0
    monkeypatch.setattr(raid_storage, "time", clock)

    def run(cmd, timeout, **_kwargs):
        clock.monotonic.return_value += min(timeout, 25)
        if timeout < 25:
            raise subprocess.TimeoutExpired(cmd, timeout)
        if cmd[-1] == "/dev/md0":
            return _completed(DETAIL_RAID1_REBUILDING)
        if fails == "unparsable":
            return _completed("    Active Devices : two\n")
        raise subprocess.CalledProcessError(4, cmd, "", "mdadm: no such device")

    monkeypatch.setattr(raid_storage, "run_privileged", run)

    read = []
    for _tick in range(8):
        md0, _md1 = raid_storage._compute_raid_storage_health()
        read.append("read_error" not in md0)
    assert read == [True, False] * 4


def test_an_array_still_blocked_is_not_read_again(clock, monkeypatch):
    """Value: protects=while an abandoned `sudo mdadm --detail` still runs on
    an array, that array reads timeout at once and no second one is started;
    once it has ended the array is read again; fails_when=each collection
    starts one more on a dead disk (a process and a thread leaked per
    minute) and waits 32 s for it; why_new=#421: such an array no longer
    stops the collection; seam=raid_storage._DATA_SUBPROCESS_TIMEOUT and
    subprocess.run under the real run_privileged; no_claim=a real blocked
    child."""
    monkeypatch.setattr(raid_storage, "log", MagicMock())
    monkeypatch.setattr(raid_storage, "_DATA_SUBPROCESS_TIMEOUT", 0.05)
    monkeypatch.setattr(subprocess_utils, "_ABANDON_GRACE", 0.05)
    release = threading.Event()
    runs = []

    def run(cmd, **_kwargs):
        runs.append(cmd[-1])
        if len(runs) == 1:
            release.wait(30)
        return _completed(DETAIL_RAID1_REBUILDING)

    monkeypatch.setattr(subprocess_utils.subprocess, "run", run)

    not_read = {"device": "md0", "read_error": "timeout"}
    assert raid_storage.get_raid_info("/dev/md0") == not_read
    assert raid_storage.get_raid_info("/dev/md0") == not_read
    assert runs == ["/dev/md0"]

    worker = raid_storage._stalled["/dev/md0"]
    release.set()
    worker.join(10)
    assert raid_storage.get_raid_info("/dev/md0")["active_devices"] == 1
    assert runs == ["/dev/md0", "/dev/md0"]
    assert raid_storage._stalled == {}


def test_health_cache_hit_within_ttl(clock):
    calls = []

    def fake_info(dev):
        calls.append(dev)
        return {"device": dev.split("/")[-1]}

    with patch.multiple(
        raid_storage,
        get_mdadm_version=lambda: "4.1",
        list_raid_devices=lambda: ["/dev/md0"],
        get_raid_info=fake_info,
    ):
        first = raid_storage.raid_storage_health()
        clock.t += 30  # inside 60s TTL
        second = raid_storage.raid_storage_health()

    assert first == second == [{"device": "md0", "mdadm_version": "4.1"}]
    assert calls == ["/dev/md0"]  # computed once


def test_an_array_that_did_not_answer_is_read_again_on_the_next_tick(
    clock, monkeypatch
):
    """Value: protects=when an array did not answer, the next tick reads
    every array again, however late in its tick the read ended, and the
    mdadm version is asked for only once an array was read; fails_when=the
    healthy arrays' values are served again from the cache a tick later (a
    state that came and went is never reported), or mdadm --version waits
    for a sudo that gives no answer; why_new=#421: before it such a read
    failed the collection, never cached; seam=clock, run_privileged;
    no_claim=none beyond protects."""
    monkeypatch.setattr(raid_storage, "log", MagicMock())
    monkeypatch.setattr(
        raid_storage, "list_raid_devices", lambda: ["/dev/md0", "/dev/md1"]
    )
    ran, silent = [], ["/dev/md0", "/dev/md1"]

    def run(cmd, **_kwargs):
        ran.append(cmd[-1])
        if cmd[-1] in silent:
            raise subprocess.TimeoutExpired(cmd, 30)
        if cmd[-1] == "--version":
            return subprocess.CompletedProcess(cmd, 0, "mdadm - v4.2\n")
        return _completed(DETAIL_RAID1_REBUILDING)

    monkeypatch.setattr(raid_storage, "run_privileged", run)
    monkeypatch.setattr(raid_storage, "_mdadm_version", None)

    raid_storage.raid_storage_health()
    assert sorted(ran) == ["/dev/md0", "/dev/md1"]

    silent.remove("/dev/md0")
    ran.clear()
    clock.t += 28  # the read before ended 32s into its tick
    raid_storage.raid_storage_health()
    assert sorted(ran) == ["--version", "/dev/md0", "/dev/md1"]

    silent.clear()
    ran.clear()
    clock.t += 28
    raid_storage.raid_storage_health()
    clock.t += 28
    raid_storage.raid_storage_health()
    assert sorted(ran) == ["/dev/md0", "/dev/md1"]


def test_health_recomputes_after_ttl(clock):
    calls = []

    def fake_info(dev):
        calls.append(dev)
        return {"device": dev.split("/")[-1]}

    with patch.multiple(
        raid_storage,
        get_mdadm_version=lambda: "4.1",
        list_raid_devices=lambda: ["/dev/md0"],
        get_raid_info=fake_info,
    ):
        raid_storage.raid_storage_health()
        clock.t += raid_storage._HEALTH_TTL
        raid_storage.raid_storage_health()

    assert calls == ["/dev/md0", "/dev/md0"]  # recomputed


MDSTAT_RAID1 = (
    "Personalities : [raid1]\n"
    "md0 : active raid1 sdb1[1] sda1[0]\n"
    "      976630464 blocks super 1.2 [2/2] [UU]\n"
    "{under}"
    "      bitmap: {pages}/8 pages [{kb}KB], 65536KB chunk\n"
    "\n"
    "unused devices: <none>\n"
)


def _mdstat_raid1(under="", pages=0):
    return MDSTAT_RAID1.format(under=under, pages=pages, kb=4 * pages)


def _progress(action, percent, finish):
    bar = "=" * (percent // 5) + ">" + "." * (20 - percent // 5)
    return (
        f"      [{bar}]  {action} = {percent:2d}.6% (37043392/976630464)"
        f" finish={finish}min speed=33440K/sec\n"
    )


@pytest.fixture
def mdstat_host(clock, monkeypatch):
    """A host whose /proc/mdstat says host["mdstat"], each `mdadm --detail` in
    host["read"]; host["tick"]() collects, a minute after the start of the one
    before, half a second early as a loop's can be."""
    host = {"mdstat": _mdstat_raid1(), "read": [], "answers": True, "seconds": 0.2}
    monkeypatch.setattr(
        raid_storage, "open", lambda *a, **k: io.StringIO(host["mdstat"]), raising=False
    )
    monkeypatch.setattr(raid_storage, "log", MagicMock())
    monkeypatch.setattr(raid_storage, "_has_node", lambda d: True)
    monkeypatch.setattr(raid_storage, "get_mdadm_version", lambda: "4.2")

    def run(cmd, timeout, **_kwargs):
        host["read"].append(cmd[-1])
        clock.t += host["seconds"]
        if host["answers"] == "refused":
            raise subprocess.CalledProcessError(1, cmd, "", SUDO_REFUSED[0])
        if not host["answers"]:
            raise subprocess.TimeoutExpired(cmd, timeout)
        return _completed(DETAIL_RAID1_REBUILDING)

    monkeypatch.setattr(raid_storage, "run_privileged", run)
    monkeypatch.setattr(raid_storage, "time", clock)

    def tick(on=True):
        host["read"].clear()
        started, data = clock.t, {}
        collectors.collect_metrics({"raid_storage_health": on}, data)
        clock.t = started + 59.5
        infos = data.get("raid_storage_health") or []
        return [(info["device"], info.get("read_error")) for info in infos]

    host["tick"] = tick
    return host


def test_the_arrays_are_read_every_5_minutes_while_mdstat_says_the_same(mdstat_host):
    """Value: protects=with ticks a minute apart, each array is read once in 5
    minutes and sent at every tick, whatever moves in /proc/mdstat while nothing
    happens to it: the pages of its write bitmap, how far a check is; fails_when=
    a busy array, or one under its monthly check, is read every minute (a line,
    or three, in the host's journal each time); why_new=server #4644; seam=open,
    run_privileged; no_claim=what sudo writes."""
    reads = []
    for minute in range(60):
        under = _progress("check", minute, 90 - minute) if minute >= 30 else ""
        mdstat_host["mdstat"] = _mdstat_raid1(under, pages=minute % 8)
        assert mdstat_host["tick"]() == [("md0", None)]
        if mdstat_host["read"]:
            reads.append(minute)
    assert reads == [0, 5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55]


@pytest.mark.parametrize(
    "before, after",
    [
        (_mdstat_raid1(), _mdstat_raid1().replace("sdb1[1]", "sdb1[1](F)")),
        (_mdstat_raid1(), _mdstat_raid1().replace("[2/2] [UU]", "[2/1] [U_]")),
        (_mdstat_raid1(), _mdstat_raid1(_progress("recovery", 0, 500))),
        (_mdstat_raid1(_progress("recovery", 99, 1)), _mdstat_raid1()),
        (
            _mdstat_raid1(_progress("recovery", 99, 1)),
            _mdstat_raid1(_progress("resync", 0, 500)),
        ),
        (_mdstat_raid1(), _mdstat_raid1("      \tresync=PENDING\n")),
        (
            _mdstat_raid1(),
            _mdstat_raid1().replace("active raid1", "active (read-only) raid1"),
        ),
    ],
    ids=[
        "a disk failed",
        "degraded",
        "a recovery starts",
        "a recovery ends",
        "a resync follows",
        "a resync waits",
        "read-only",
    ],
)
def test_an_array_mdstat_says_something_else_of_is_read_at_once(
    mdstat_host, before, after
):
    """Value: protects=the tick that finds something new in /proc/mdstat reads
    the arrays, so no array is known degraded later than before server #4644;
    fails_when=it waits for the 5 minutes to end; why_new=server #4644; seam=open,
    run_privileged; no_claim=when the server opens the incident."""
    mdstat_host["mdstat"] = before
    mdstat_host["tick"]()
    mdstat_host["tick"]()
    assert mdstat_host["read"] == []
    mdstat_host["mdstat"] = after
    mdstat_host["tick"]()
    assert mdstat_host["read"] == ["/dev/md0"]
    mdstat_host["tick"]()
    assert mdstat_host["read"] == []


def test_a_change_after_a_slow_read_is_read_at_once(mdstat_host):
    """Value: protects=an array that changes in the minute after a read that
    took 40s is read at the next tick; fails_when=the age of the list, counted
    from the end of that read, makes the change wait a tick more; why_new=
    server #4644; seam=open, run_privileged; no_claim=none
    beyond protects."""
    mdstat_host["seconds"] = 40
    mdstat_host["tick"]()
    mdstat_host["mdstat"] = _mdstat_raid1().replace("[2/2] [UU]", "[2/1] [U_]")
    mdstat_host["tick"]()
    assert mdstat_host["read"] == ["/dev/md0"]


@pytest.mark.parametrize("why", ["refused", "no node"])
def test_an_array_left_out_is_tried_again_a_minute_later(mdstat_host, monkeypatch, why):
    """Value: protects=after a restart, a list without an array that could not
    be read yet (sudo refused it, udev had not made its node) is kept a minute,
    as before server #4644; fails_when=it is sent for 5 minutes, and the server,
    which deletes an array a list does not name, resolves its incident for as
    long; why_new=server #4644; seam=open, run_privileged,
    _has_node; no_claim=the server side."""
    mdstat_host["mdstat"] = _mdstat_raid1().replace(
        "md0 :",
        "md1 : active raid1 sdd1[1] sdc1[0]\n      9 blocks [2/2] [UU]\n\nmd0 :",
    )
    ready = [False]
    real_run = raid_storage.run_privileged

    def run(cmd, **kwargs):
        if cmd[-1] == "/dev/md1" and not ready[0]:
            raise subprocess.CalledProcessError(1, cmd, "", SUDO_REFUSED[0])
        return real_run(cmd, **kwargs)

    if why == "refused":
        monkeypatch.setattr(raid_storage, "run_privileged", run)
    else:
        monkeypatch.setattr(
            raid_storage, "_has_node", lambda d: d == "/dev/md0" or ready[0]
        )
    assert mdstat_host["tick"]() == [("md0", None)]
    ready[0] = True
    sent = [sorted(name for name, _error in mdstat_host["tick"]()) for _ in range(2)]
    assert sent[-1] == ["md0", "md1"]
    # Every array read: 5 minutes again.
    mdstat_host["tick"]()
    assert mdstat_host["read"] == []


def test_a_list_read_before_an_array_stopped_answering_is_never_sent_again(mdstat_host):
    """Value: protects=an array that did not answer is read at every tick until
    it does, also when /proc/mdstat is back to what it said when it last
    answered; fails_when=the list kept from before is sent again and the array
    reads healthy while mdadm still hangs on it; why_new=server #4644; seam=open,
    run_privileged; no_claim=none beyond protects."""
    assert mdstat_host["tick"]() == [("md0", None)]
    mdstat_host["mdstat"] = _mdstat_raid1(_progress("check", 0, 90))
    mdstat_host["answers"] = False
    assert mdstat_host["tick"]() == [("md0", "timeout")]
    mdstat_host["mdstat"] = _mdstat_raid1()
    assert mdstat_host["tick"]() == [("md0", "timeout")]
    mdstat_host["answers"] = True
    assert mdstat_host["tick"]() == [("md0", None)]


def test_the_arrays_are_read_again_once_the_collector_was_off(mdstat_host):
    """Value: protects=after a tick with the collector off, the first list is a
    new read; fails_when=the arrays read before are sent again to a server that
    dropped them at the toggle; why_new=server #4644; seam=collect_metrics, open;
    no_claim=the server side."""
    assert mdstat_host["tick"]() == [("md0", None)]
    assert mdstat_host["tick"](on=False) == []
    mdstat_host["tick"]()
    assert mdstat_host["read"] == ["/dev/md0"]


def test_get_mdadm_version_cached_after_first_success(monkeypatch):
    """The version fetch is one sudo spawn; it only changes on upgrade, so the
    first successful read is cached for the process lifetime."""
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)

        class P:
            stdout = "mdadm - v4.2 - 2021-12-30\nextra\n"

        return P()

    monkeypatch.setattr(raid_storage.subprocess, "run", fake_run)
    assert raid_storage.get_mdadm_version() == "mdadm - v4.2 - 2021-12-30"
    assert raid_storage.get_mdadm_version() == "mdadm - v4.2 - 2021-12-30"
    assert len(calls) == 1
    # sudo -n (non-interactive) and a timeout: a wedged sudo/mdadm must not
    # stall the collection loop.
    assert calls[0][:3] == ["sudo", "-n", "mdadm"]


def test_get_mdadm_version_failure_not_cached(monkeypatch):
    def boom(cmd, **kwargs):
        raise OSError("no sudo")

    monkeypatch.setattr(raid_storage.subprocess, "run", boom)
    assert raid_storage.get_mdadm_version() is None

    def ok(cmd, **kwargs):
        class P:
            stdout = "mdadm - v4.2\n"

        return P()

    monkeypatch.setattr(raid_storage.subprocess, "run", ok)
    assert raid_storage.get_mdadm_version() == "mdadm - v4.2"  # retried


def test_get_raid_info_passes_timeout(monkeypatch):
    """mdadm --detail is bounded: unbounded, a dying member disk could park the
    whole collection loop in uninterruptible I/O past the systemd watchdog."""
    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["timeout"] = kwargs.get("timeout")

        class P:
            stdout = "/dev/md0:\n        Raid Level : raid1\n"

        return P()

    monkeypatch.setattr(raid_storage.subprocess, "run", fake_run)
    info = raid_storage.get_raid_info("/dev/md0")
    assert info["raid_level"] == "raid1"
    assert captured["timeout"] == raid_storage._DATA_SUBPROCESS_TIMEOUT
    assert captured["cmd"][:3] == ["sudo", "-n", "mdadm"]


# --- realistic mdadm / mdstat output ---------------------------------------

MDSTAT = (
    "Personalities : [raid1] [raid6] [raid5] [raid4] [linear] [multipath]"
    " [raid0] [raid10]\n"
    "md127 : active raid5 sdd1[3] sdc1[1] sdb1[0]\n"
    "      1953260544 blocks super 1.2 level 5, 512k chunk, algorithm 2"
    " [3/3] [UUU]\n"
    "      bitmap: 0/8 pages [0KB], 65536KB chunk\n"
    "\n"
    "md0 : active raid1 sdb2[2] sda2[0]\n"
    "      976630464 blocks super 1.2 [2/1] [U_]\n"
    "      [====>................]  recovery = 21.4% (209715200/976630464)"
    " finish=63.2min speed=202216K/sec\n"
    "\n"
    "unused devices: <none>\n"
)

# `mdadm --detail /dev/md0` for a RAID1 rebuilding onto a replacement disk,
# with the slot it replaces still listed as "removed".
DETAIL_RAID1_REBUILDING = """\
/dev/md0:
           Version : 1.2
     Creation Time : Mon Jan  8 09:15:42 2024
        Raid Level : raid1
        Array Size : 976630464 (931.39 GiB 1000.07 GB)
     Used Dev Size : 976630464 (931.39 GiB 1000.07 GB)
      Raid Devices : 2
     Total Devices : 2
       Persistence : Superblock is persistent

     Intent Bitmap : Internal

       Update Time : Tue Feb 13 08:15:30 2024
             State : clean, degraded, recovering
    Active Devices : 1
   Working Devices : 2
    Failed Devices : 0
     Spare Devices : 1

Consistency Policy : bitmap

    Rebuild Status : 21% complete

              Name : host1:0  (local to host host1)
              UUID : 3b5c9f2e:1a2b3c4d:5e6f7a8b:9c0d1e2f
            Events : 48211

    Number   Major   Minor   RaidDevice State
       0       8        2        0      active sync   /dev/sda2
       2       8       18        1      spare rebuilding   /dev/sdb2
       -       0        0        2      removed
"""


@pytest.fixture(autouse=True)
def _arrays_have_nodes(monkeypatch):
    """Every array /proc/mdstat lists has its /dev node unless a test says
    otherwise (the runner has no /dev/md*), and no read or failure is
    remembered."""
    monkeypatch.setattr(raid_storage, "_has_node", lambda device: True)
    monkeypatch.setattr(raid_storage, "_last_failure", {})
    monkeypatch.setattr(raid_storage, "_listed_arrays", set())
    monkeypatch.setattr(raid_storage, "_stalled", {})
    monkeypatch.setattr(raid_storage, "_waited", {})
    monkeypatch.setattr(raid_storage, "_refusals", {})
    monkeypatch.setattr(raid_storage, "_refused_arrays", set())


# The real lookup, which the autouse fixture above replaces.
HAS_NODE = raid_storage._has_node


# --- list_raid_devices ------------------------------------------------------


def test_list_raid_devices_reads_array_names_from_mdstat(monkeypatch):
    """Every `mdN :` line is an array; the Personalities header, member
    detail lines and the `unused devices` footer are not."""
    fake_open = mock_open(read_data=MDSTAT)
    monkeypatch.setattr(raid_storage, "open", fake_open, raising=False)

    assert raid_storage.list_raid_devices() == ["/dev/md127", "/dev/md0"]
    fake_open.assert_called_once_with("/proc/mdstat", "r")


def test_list_raid_devices_empty_without_mdstat(monkeypatch):
    """No /proc/mdstat (md module not loaded) reads as zero arrays, the
    server's "no array"."""
    missing = FileNotFoundError(2, "No such file or directory", "/proc/mdstat")
    monkeypatch.setattr(
        raid_storage, "open", MagicMock(side_effect=missing), raising=False
    )
    log = MagicMock()
    monkeypatch.setattr(raid_storage, "log", log)

    assert raid_storage.list_raid_devices() == []
    message, level = log.call_args.args
    assert level == "debug"
    assert "/proc/mdstat" in message


def test_an_unreadable_mdstat_fails_the_collection(clock, monkeypatch):
    """Value: protects=a /proc/mdstat that exists but cannot be read (an
    SELinux denial, an I/O error) fails the collection (null, every array
    kept) with an error line; fails_when=it reads as zero arrays and [] ships,
    which the server reads as "no array" and deletes every array; why_new=
    #329; seam=open; no_claim=none beyond protects."""
    denied = PermissionError(13, "Permission denied", "/proc/mdstat")
    monkeypatch.setattr(
        raid_storage, "open", MagicMock(side_effect=denied), raising=False
    )
    log = MagicMock()
    monkeypatch.setattr(raid_storage, "log", log)

    with pytest.raises(PermissionError):
        raid_storage.raid_storage_health()
    message, level = log.call_args.args
    assert level == "error"
    assert "/proc/mdstat" in message


# --- value parsers ----------------------------------------------------------


def test_parse_size_with_units_takes_the_leading_number():
    parse = raid_storage._parse_size_with_units
    assert parse("976630464 (931.39 GiB 1000.07 GB)") == 976630464
    assert parse("512K") == 512
    assert parse("") is None
    assert parse(None) is None
    assert parse("unknown") is None


def test_parse_timestamp_reads_mdadm_format():
    """mdadm prints asctime-style time (day padded with a space); anything
    else is unparseable."""
    expected = int(datetime.datetime(2024, 1, 8, 9, 15, 42).timestamp())
    assert raid_storage._parse_timestamp("Mon Jan  8 09:15:42 2024") == expected
    assert raid_storage._parse_timestamp("") is None
    assert raid_storage._parse_timestamp(None) is None
    assert raid_storage._parse_timestamp("2024-01-08T09:15:42") is None


@pytest.mark.skipif(not hasattr(time, "tzset"), reason="needs time.tzset (POSIX)")
def test_parse_timestamp_reads_the_host_zone_not_utc(monkeypatch):
    """mdadm writes LOCAL time. CI hosts run in UTC, where local and UTC
    agree, so the zone is pinned to one that differs: 09:15:42 EST is
    14:15:42 UTC. EST5 is a POSIX zone string, so no tzdata is needed (an
    unknown zone name silently falls back to UTC)."""
    try:
        with monkeypatch.context() as m:
            m.setenv("TZ", "EST5")
            time.tzset()
            ts = raid_storage._parse_timestamp("Mon Jan  8 09:15:42 2024")
            assert ts == 1704723342
    finally:
        time.tzset()


# --- get_raid_info ----------------------------------------------------------


def test_get_raid_info_parses_rebuilding_raid1(monkeypatch):
    run = MagicMock(return_value=_completed(DETAIL_RAID1_REBUILDING))
    monkeypatch.setattr(raid_storage, "run_privileged", run)

    info = raid_storage.get_raid_info("/dev/md0")

    assert run.call_args.args[0] == ["sudo", "-n", "mdadm", "--detail", "/dev/md0"]
    assert info["device"] == "md0"
    assert info["version"] == "1.2"
    assert info["raid_level"] == "raid1"
    assert info["state"] == ["clean", "degraded", "recovering"]
    assert info["active_devices"] == 1
    assert info["total_devices"] == 2
    assert info["working_devices"] == 2
    assert info["failed_devices"] == 0
    assert info["spare_devices"] == 1
    assert info["creation_time"] == "Mon Jan  8 09:15:42 2024"
    assert info["creation_time_epoch"] == int(
        datetime.datetime(2024, 1, 8, 9, 15, 42).timestamp()
    )
    assert info["update_time"] == "Tue Feb 13 08:15:30 2024"
    assert info["update_time_epoch"] == int(
        datetime.datetime(2024, 2, 13, 8, 15, 30).timestamp()
    )
    assert info["array_size"] == "976630464 (931.39 GiB 1000.07 GB)"
    assert info["array_size_num"] == 976630464
    assert info["used_dev_size_num"] == 976630464
    assert info["persistence"] == "Superblock is persistent"
    assert info["consistency_policy"] == "bitmap"
    assert info["rebuild_status"] == "21% complete"
    assert info["rebuild_status_percent"] == 21
    assert info["resync_status"] is None
    assert info["check_status"] is None
    assert info["name"] == "host1:0  (local to host host1)"
    assert info["uuid"] == "3b5c9f2e:1a2b3c4d:5e6f7a8b:9c0d1e2f"
    assert info["events"] == "48211"
    assert info["events_num"] == 48211
    # The header row is not a device; the "-" removed slot carries no device
    # (the array-level counts above already say it is degraded).
    assert info["component_devices"] == [
        {
            "number": 0,
            "major": 8,
            "minor": 2,
            "raid_device": 0,
            "state": ["active", "sync"],
            "device": "/dev/sda2",
        },
        {
            "number": 2,
            "major": 8,
            "minor": 18,
            "raid_device": 1,
            "state": ["spare", "rebuilding"],
            "device": "/dev/sdb2",
        },
    ]


def test_get_raid_info_parses_raid5_resync_and_check_fields(monkeypatch):
    """Chunk size, each sync-action status line into its own field, and a
    faulty member whose RaidDevice column is "-"."""
    detail = """\
/dev/md127:
           Version : 1.2
        Raid Level : raid5
        Array Size : 1953260544 (1862.77 GiB 2000.14 GB)
             State : active, resyncing
        Chunk Size : 512K
     Resync Status : 37% complete
      Check Status : 5% complete
            Events : 0.9047

    Number   Major   Minor   RaidDevice State
       0       8       17        0      active sync   /dev/sdb1
       3       8       49        -      faulty   /dev/sdd1
"""
    monkeypatch.setattr(
        raid_storage, "run_privileged", MagicMock(return_value=_completed(detail))
    )

    info = raid_storage.get_raid_info("/dev/md127")

    assert info["device"] == "md127"
    assert info["state"] == ["active", "resyncing"]
    assert info["chunk_size"] == "512K"
    assert info["chunk_size_num"] == 512
    assert info["resync_status_percent"] == 37
    assert info["check_status"] == "5% complete"
    assert info["check_status_percent"] == 5
    # A non-integer event count (0.90-era "major.minor") keeps the string only.
    assert info["events"] == "0.9047"
    assert info["events_num"] is None
    assert info["component_devices"][1] == {
        "number": 3,
        "major": 8,
        "minor": 49,
        "raid_device": None,
        "state": ["faulty"],
        "device": "/dev/sdd1",
    }


def test_get_raid_info_status_without_percent_leaves_percent_unset(monkeypatch):
    detail = (
        "/dev/md1:\n"
        "     Resync Status : DELAYED\n"
        "      Check Status : PENDING\n"
        "    Rebuild Status : DELAYED\n"
    )
    monkeypatch.setattr(
        raid_storage, "run_privileged", MagicMock(return_value=_completed(detail))
    )

    info = raid_storage.get_raid_info("/dev/md1")

    assert info["resync_status"] == "DELAYED"
    assert info["check_status"] == "PENDING"
    assert info["rebuild_status"] == "DELAYED"
    assert info["resync_status_percent"] is None
    assert info["check_status_percent"] is None
    assert info["rebuild_status_percent"] is None
    # No device table in the output -> the default empty list.
    assert info["component_devices"] == []


def test_get_raid_info_legacy_and_container_fields(monkeypatch):
    """The less common Preferred Minor (0.90 metadata) and Physical Disks
    fields, and a device table header without the State column (containers).
    Short table rows are tolerated: four columns give a row with no device,
    fewer are not a row."""
    detail = """\
/dev/md126:
           Version : 0.90
   Preferred Minor : 126
    Physical Disks : 2

    Number   Major   Minor   RaidDevice

       0       8        0        0
       1       8
"""
    monkeypatch.setattr(
        raid_storage, "run_privileged", MagicMock(return_value=_completed(detail))
    )

    info = raid_storage.get_raid_info("/dev/md126")

    assert info["version"] == "0.90"
    assert info["preferred_minor"] == 126
    assert info["physical_disks"] == 2
    assert info["component_devices"] == [
        {
            "number": 0,
            "major": 8,
            "minor": 0,
            "raid_device": 0,
            "state": [],
            "device": None,
        }
    ]


# --- raid_storage_health end to end ----------------------------------------


def test_health_end_to_end_from_mdstat_and_mdadm(clock, monkeypatch):
    """mdstat lists two arrays; mdadm answers the version once and --detail
    per array, each shipped in mdstat's order with the mdadm version stamped
    on it."""
    monkeypatch.setattr(
        raid_storage, "open", mock_open(read_data=MDSTAT), raising=False
    )
    monkeypatch.setattr(raid_storage, "log", MagicMock())
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if cmd == ["sudo", "-n", "mdadm", "--version"]:
            return _completed("mdadm - v4.2 - 2021-12-30\n")
        return _completed(DETAIL_RAID1_REBUILDING)

    monkeypatch.setattr(raid_storage, "run_privileged", fake_run)

    result = raid_storage.raid_storage_health()

    assert [r["device"] for r in result] == ["md127", "md0"]
    assert result[1]["mdadm_version"] == "mdadm - v4.2 - 2021-12-30"
    assert result[1]["rebuild_status_percent"] == 21
    assert calls[-1] == ["sudo", "-n", "mdadm", "--version"]
    assert sorted(calls[:-1]) == [
        ["sudo", "-n", "mdadm", "--detail", "/dev/md0"],
        ["sudo", "-n", "mdadm", "--detail", "/dev/md127"],
    ]


# --- arrays that are not this host's to read, mdstat sanity, log noise ----


SUDO_REFUSED = (
    "sudo: a password is required\n",
    "sudo: interactive authentication is required\n",
)


@pytest.mark.parametrize("refusal", SUDO_REFUSED, ids=["sudo", "sudo-rs"])
def test_an_array_sudo_refuses_is_left_out_and_the_others_report(
    clock, monkeypatch, refusal
):
    """Value: protects=an array whose `mdadm --detail` sudo refuses (it
    never ran: a rule naming only the arrays of install time, under sudo-rs)
    is left out, as before #329, and the arrays sudo lets mdadm read still
    report; the refusal is logged at error once with sudo's line and the
    --with-sudoers hint, then at debug; fails_when=one refused array makes
    the whole collection null, so a degrading md0 is never reported, or the
    refusal logs an error every tick; why_new=lead decision on #329 (a sudo
    refusal is "not monitored"); seam=run_privileged; no_claim=sudo's real
    wording, taken from sudo_refusals.REFUSAL_MESSAGES."""
    monkeypatch.setattr(
        raid_storage, "open", mock_open(read_data=MDSTAT), raising=False
    )
    monkeypatch.setattr(raid_storage, "get_mdadm_version", lambda: "4.2")
    log = MagicMock()
    monkeypatch.setattr(raid_storage, "log", log)

    def fake_run(cmd, **kwargs):
        if cmd[-1] == "/dev/md127":
            raise subprocess.CalledProcessError(1, cmd, "", refusal)
        return _completed(DETAIL_RAID1_REBUILDING)

    monkeypatch.setattr(raid_storage, "run_privileged", fake_run)

    for tick in range(2):
        raid_storage._cache._entries.clear()
        result = raid_storage.raid_storage_health()
        assert [r["device"] for r in result] == ["md0"]
        refused = [c.args for c in log.call_args_list if "md127" in c.args[0]]
        assert refused[-1][1] == ("error" if tick == 0 else "debug")
        assert refusal.strip() in refused[-1][0]
        assert "--with-sudoers" in refused[-1][0]


def test_a_failure_of_mdadm_itself_is_not_a_refusal(monkeypatch):
    """Value: protects=a non-zero exit whose stderr is mdadm's, not sudo's
    refusal (sudo ran it), lists the array as not read, never leaves it out,
    and its log line quotes mdadm's last stderr line, at error once, then
    debug; fails_when=any non-zero exit is read as a refusal and the array
    left out (the server deletes it), or the line hides mdadm's words;
    why_new=lead decision on #329; seam=run_privileged; no_claim=none beyond
    protects."""
    log = MagicMock()
    monkeypatch.setattr(raid_storage, "log", log)
    said = "mdadm: md127 does not appear to be active.\n"
    monkeypatch.setattr(
        raid_storage,
        "run_privileged",
        MagicMock(
            side_effect=lambda cmd, **_: _raise(
                subprocess.CalledProcessError(1, cmd, "", said)
            )
        ),
    )

    for level in ("error", "debug"):
        assert raid_storage.get_raid_info("/dev/md127") == {
            "device": "md127",
            "read_error": "failed",
        }
        message, logged = log.call_args.args
        assert logged == level
        assert "/dev/md127" in message
        assert said.strip() in message


def _raise(error):
    raise error


def test_a_read_that_works_logs_the_next_failure_at_error(clock, monkeypatch):
    """Value: protects=once an array reads again, its next failure is an
    error line again; fails_when=the failure memory outlives a good read and
    a new outage is logged at debug only; why_new=the log throttle of this
    change; seam=run_privileged; no_claim=none beyond protects."""
    monkeypatch.setattr(raid_storage, "log", MagicMock())
    run = MagicMock(
        side_effect=[
            subprocess.TimeoutExpired(["mdadm"], 30),
            _completed(DETAIL_RAID1_REBUILDING),
            subprocess.TimeoutExpired(["mdadm"], 30),
        ]
    )
    monkeypatch.setattr(raid_storage, "run_privileged", run)

    levels = []
    for _ in range(3):
        if "read_error" in raid_storage.get_raid_info("/dev/md0"):
            levels.append(raid_storage.log.call_args.args[1])
    assert levels == ["error", "error"]


def test_an_array_without_a_device_node_is_not_read(clock, monkeypatch):
    """Value: protects=an array /proc/mdstat lists without a /dev node (a
    container sees the host's mdstat, not its devices) is left out without
    running mdadm, as before #329, so a container ships [] rather than
    null; fails_when=mdadm runs on a node that is not there and the
    collection fails on every tick; why_new=lead decision on #329;
    seam=_has_node; no_claim=a real container."""
    monkeypatch.setattr(
        raid_storage, "open", mock_open(read_data=MDSTAT), raising=False
    )
    monkeypatch.setattr(raid_storage, "_has_node", lambda device: False)
    monkeypatch.setattr(raid_storage, "get_mdadm_version", lambda: "4.2")
    monkeypatch.setattr(raid_storage, "log", MagicMock())
    run = MagicMock()
    monkeypatch.setattr(raid_storage, "run_privileged", run)

    assert raid_storage.raid_storage_health() == []
    run.assert_not_called()


@pytest.mark.parametrize(
    "content",
    [
        "",
        "md0 : active raid1 sda1[0] sdb1[1]\n",
        "Personalities : [raid1]\n",
        MDSTAT.split("unused devices")[0],
    ],
    ids=["empty", "no header", "header only", "cut before its footer"],
)
def test_an_incomplete_mdstat_fails_the_collection(clock, monkeypatch, content):
    """Value: protects=a /proc/mdstat read without the Personalities line
    the md driver always writes first or the unused devices line it always
    writes last (empty, cut) fails the collection; fails_when=it reads as
    the arrays it shows, [] when empty or header-only, and the server
    deletes the arrays it does not name; why_new=the Codex reviews of #329;
    seam=open; no_claim=a real cut read."""
    monkeypatch.setattr(
        raid_storage, "open", mock_open(read_data=content), raising=False
    )
    monkeypatch.setattr(raid_storage, "log", MagicMock())

    with pytest.raises(ValueError):
        raid_storage.raid_storage_health()


def test_has_node_tells_a_missing_node_from_an_unreadable_one(tmp_path):
    """Value: protects=only a node that is not there reads as no node; any
    other error (EACCES on /dev) raises, so the array is never left out on
    a lookup that failed; fails_when=os.path.exists-style lookups read every
    error as absent and the server deletes the array; why_new=the Codex
    review of #329; seam=os.stat; no_claim=a real /dev."""
    present = tmp_path / "md0"
    present.write_text("")
    assert HAS_NODE(str(present)) is True
    assert HAS_NODE(str(tmp_path / "md1")) is False
    with patch.object(raid_storage.os, "stat", side_effect=PermissionError):
        with pytest.raises(PermissionError):
            HAS_NODE(str(present))


@pytest.mark.parametrize("read", [True, False], ids=["read before", "timed out before"])
def test_an_array_listed_before_is_never_left_out(clock, monkeypatch, read):
    """Value: protects=an array this process has listed, read or not (the
    server holds it), is listed with a read_error when sudo later refuses
    its read (a rule removed, an sssd backend down) or its node goes,
    instead of being left out and deleted, the others reported; an array
    never listed is still left out; fails_when=a refusal or a missing node
    drops an array the server stores, and its raid_status incident is
    resolved, or fails the whole collection; why_new=the review of #329,
    #421; seam=run_privileged, _has_node; no_claim=none beyond protects."""
    monkeypatch.setattr(
        raid_storage, "open", mock_open(read_data=MDSTAT), raising=False
    )
    monkeypatch.setattr(raid_storage, "get_mdadm_version", lambda: "4.2")
    log = MagicMock()
    monkeypatch.setattr(raid_storage, "log", log)
    answer = [None if read else subprocess.TimeoutExpired(["mdadm"], 30)]

    def fake_run(cmd, **kwargs):
        if cmd[-1] == "/dev/md127" and answer[0]:
            raise answer[0]
        return _completed(DETAIL_RAID1_REBUILDING)

    monkeypatch.setattr(raid_storage, "run_privileged", fake_run)

    def listed():
        raid_storage._cache._entries.clear()
        return [
            (r["device"], r.get("read_error"))
            for r in raid_storage.raid_storage_health()
        ]

    assert listed() == [("md127", None if read else "timeout"), ("md0", None)]

    answer[0] = subprocess.CalledProcessError(1, ["sudo"], "", SUDO_REFUSED[0])
    assert listed() == [("md127", "refused"), ("md0", None)]
    message, level = [c.args for c in log.call_args_list if "md127" in c.args[0]][-1]
    assert "it was read before" in message and "--with-sudoers" in message
    assert level == "error"

    monkeypatch.setattr(raid_storage, "_has_node", lambda d: d != "/dev/md127")
    assert listed() == [("md127", "failed"), ("md0", None)]
    assert [c.args[1] for c in log.call_args_list if "no device node" in c.args[0]] == [
        "error"
    ]


@pytest.mark.parametrize("left_out", ["refused", "failed"], ids=["refused", "no node"])
def test_an_array_left_out_is_named_while_another_is_not_read(
    clock, monkeypatch, left_out
):
    """Value: protects=right after a restart, while an array does not
    answer, one that would be left out (sudo refuses it, or it has no device
    node: the agent has forgotten it was read) is listed as not read, the
    others with their data, and still is once every other one is read, for
    the server holds it; fails_when=the list does not name it, and the server
    deletes it,
    its incident resolved, or the collection fails, and an array degrading
    meanwhile raises nothing; why_new=#421: before it the unreadable one
    failed the collection; seam=run_privileged, _has_node; no_claim=the
    server side."""
    monkeypatch.setattr(raid_storage, "log", MagicMock())
    monkeypatch.setattr(raid_storage, "get_mdadm_version", lambda: "4.2")
    monkeypatch.setattr(
        raid_storage, "list_raid_devices", lambda: ["/dev/md0", "/dev/md1", "/dev/md2"]
    )
    monkeypatch.setattr(
        raid_storage, "_has_node", lambda d: left_out == "refused" or d != "/dev/md0"
    )
    answers = False

    def fake_run(cmd, **kwargs):
        if cmd[-1] == "/dev/md0":
            raise subprocess.CalledProcessError(1, cmd, "", SUDO_REFUSED[0])
        if cmd[-1] == "/dev/md1" and not answers:
            raise subprocess.TimeoutExpired(cmd, 30)
        return _completed(DETAIL_RAID1_REBUILDING)

    monkeypatch.setattr(raid_storage, "run_privileged", fake_run)

    for _tick in range(2):
        md0, md1, md2 = raid_storage.raid_storage_health()
        assert md0 == {"device": "md0", "read_error": left_out}
        assert md1 == {"device": "md1", "read_error": "timeout"}
        assert (md2["device"], md2["active_devices"]) == ("md2", 1)

    answers = True
    infos = raid_storage.raid_storage_health()
    assert [(i["device"], i.get("read_error")) for i in infos] == [
        ("md0", left_out),
        ("md1", None),
        ("md2", None),
    ]


@pytest.mark.parametrize("node", [True, False], ids=["refused", "and no node"])
def test_sudo_refusing_every_array_fails_the_collection(clock, monkeypatch, node):
    """Value: protects=when sudo refuses every array it is asked to read
    and none is read (a policy backend down after a restart), the
    collection fails rather than ship [], which the server reads as no
    array; an array without a node beside them changes nothing; a read that
    works again forgets the refusal; fails_when=[] ships and every stored
    array is deleted; why_new=the review of #329; seam=run_privileged;
    no_claim=none beyond protects."""
    monkeypatch.setattr(
        raid_storage, "open", mock_open(read_data=MDSTAT), raising=False
    )
    monkeypatch.setattr(raid_storage, "get_mdadm_version", lambda: "4.2")
    monkeypatch.setattr(raid_storage, "log", MagicMock())
    monkeypatch.setattr(raid_storage, "_has_node", lambda d: node or d != "/dev/md0")
    refusing = True

    def fake_run(cmd, **kwargs):
        if refusing:
            raise subprocess.CalledProcessError(1, cmd, "", SUDO_REFUSED[1])
        return _completed(DETAIL_RAID1_REBUILDING)

    monkeypatch.setattr(raid_storage, "run_privileged", fake_run)

    with pytest.raises(PermissionError):
        raid_storage.raid_storage_health()

    refusing = False
    raid_storage._cache._entries.clear()
    raid_storage._refusals.clear()  # a minute later
    assert len(raid_storage.raid_storage_health()) == (2 if node else 1)
    assert raid_storage._refused_arrays == set()


@pytest.mark.parametrize(
    "read_before", [True, False], ids=["read before", "never read"]
)
def test_a_refused_array_is_asked_again_a_minute_later(monkeypatch, read_before):
    """Value: protects=sudo is asked once a minute for an array it refuses,
    whatever the collection interval, also beside an array that has no device
    node (the list is then not kept), and the answer is the same meanwhile;
    fails_when=each collection asks again, and each refusal mails root on
    Debian and Ubuntu; why_new=only a kept list held the question back;
    seam=run_privileged, time.monotonic; no_claim=sudo's mail."""
    monkeypatch.setattr(raid_storage, "log", MagicMock())
    monkeypatch.setattr(raid_storage, "get_mdadm_version", lambda: "4.2")
    monkeypatch.setattr(raid_storage, "_has_node", lambda d: d != "/dev/md1")
    monkeypatch.setattr(
        raid_storage, "list_raid_devices", lambda: ["/dev/md0", "/dev/md1"]
    )
    if read_before:
        raid_storage._listed_arrays.update(["/dev/md0", "/dev/md1"])
    clock = _FakeClock()
    monkeypatch.setattr(raid_storage, "time", clock)
    monkeypatch.setattr(cache_mod, "time", clock)
    raid_storage._cache._entries.clear()
    asked = []

    def run(cmd, **_kwargs):
        asked.append(cmd[-1])
        raise subprocess.CalledProcessError(1, cmd, "", SUDO_REFUSED[0])

    monkeypatch.setattr(raid_storage, "run_privileged", run)

    def collect():
        try:
            infos = raid_storage.raid_storage_health()
        except PermissionError:
            return None
        return [(info["device"], info["read_error"]) for info in infos]

    expected = [("md0", "refused"), ("md1", "failed")] if read_before else None
    for _tick in range(4):  # 0, 15, 30 and 45 s
        assert collect() == expected
        clock.t += 15
    assert asked == ["/dev/md0"]
    clock.t -= 1  # a round a little early
    assert collect() == expected
    assert asked == ["/dev/md0", "/dev/md0"]


def test_a_refusal_not_asked_again_keeps_the_array_in_the_list(clock, monkeypatch):
    """Value: protects=after a restart, an array sudo refused beside one that
    did not answer stays in the next list, whose round comes before sudo is
    asked again; fails_when=the list has the other array alone, and the server
    deletes this one, its incident resolved; why_new=the refusal is remembered
    beyond the list that named it; seam=run_privileged, time.monotonic;
    no_claim=the server side."""
    monkeypatch.setattr(raid_storage, "log", MagicMock())
    monkeypatch.setattr(raid_storage, "get_mdadm_version", lambda: "4.2")
    monkeypatch.setattr(raid_storage, "_has_node", lambda d: True)
    monkeypatch.setattr(
        raid_storage, "list_raid_devices", lambda: ["/dev/md0", "/dev/md1"]
    )
    monkeypatch.setattr(raid_storage, "time", clock)
    down = True

    def run(cmd, timeout, **_kwargs):
        if down and cmd[-1] == "/dev/md0":
            raise subprocess.CalledProcessError(1, cmd, "", SUDO_REFUSED[0])
        if down:
            raise subprocess.TimeoutExpired(cmd, timeout)
        return _completed(DETAIL_RAID1_REBUILDING)

    monkeypatch.setattr(raid_storage, "run_privileged", run)

    def collect():
        infos = raid_storage.raid_storage_health()
        return [(info["device"], info.get("read_error")) for info in infos]

    assert collect() == [("md0", "refused"), ("md1", "timeout")]
    down = False
    clock.t += 50
    assert collect() == [("md0", "refused"), ("md1", None)]
    clock.t += 60
    assert collect() == [("md0", None), ("md1", None)]


MDSTAT_EMPTY = "Personalities : [raid1]\nunused devices: <none>\n"
MDSTAT_MD127 = MDSTAT.split("md0 :")[0] + "unused devices: <none>\n"


def test_an_array_mdstat_dropped_is_forgotten(clock, monkeypatch):
    """Value: protects=an array /proc/mdstat no longer lists is forgotten,
    so a new array reusing its name is left out like any array never read
    (sudo refuses it) while the others report; fails_when=the old array's
    read history makes the newcomer's refusal fail every collection, and
    md127 is never reported again; why_new=the Codex fix-check of #329;
    seam=open, run_privileged; no_claim=none beyond protects."""
    mdstat = {"content": MDSTAT}
    monkeypatch.setattr(
        raid_storage,
        "open",
        lambda *a, **k: io.StringIO(mdstat["content"]),
        raising=False,
    )
    monkeypatch.setattr(raid_storage, "get_mdadm_version", lambda: "4.2")
    monkeypatch.setattr(raid_storage, "log", MagicMock())
    refused = set()

    def fake_run(cmd, **kwargs):
        if cmd[-1] in refused:
            raise subprocess.CalledProcessError(1, cmd, "", SUDO_REFUSED[0])
        return _completed(DETAIL_RAID1_REBUILDING)

    monkeypatch.setattr(raid_storage, "run_privileged", fake_run)

    assert len(raid_storage.raid_storage_health()) == 2
    mdstat["content"] = MDSTAT_EMPTY
    raid_storage._cache._entries.clear()
    assert raid_storage.raid_storage_health() == []

    mdstat["content"] = MDSTAT
    refused.add("/dev/md0")
    raid_storage._cache._entries.clear()
    assert [r["device"] for r in raid_storage.raid_storage_health()] == ["md127"]


def test_a_refusal_counts_in_its_own_collection_only(clock, monkeypatch):
    """Value: protects=a refusal of an earlier collection does not fail a
    later one where no array was refused (md127 refused beside a readable
    md0, then mdstat lists md127 alone, without a node: []); fails_when=the
    refusal is remembered across collections and the server never hears
    md0 is gone; why_new=the Codex fix-check of #329; seam=open,
    run_privileged, _has_node; no_claim=none beyond protects."""
    mdstat = {"content": MDSTAT}
    monkeypatch.setattr(
        raid_storage,
        "open",
        lambda *a, **k: io.StringIO(mdstat["content"]),
        raising=False,
    )
    monkeypatch.setattr(raid_storage, "get_mdadm_version", lambda: "4.2")
    monkeypatch.setattr(raid_storage, "log", MagicMock())

    def fake_run(cmd, **kwargs):
        if cmd[-1] == "/dev/md127":
            raise subprocess.CalledProcessError(1, cmd, "", SUDO_REFUSED[0])
        return _completed(DETAIL_RAID1_REBUILDING)

    monkeypatch.setattr(raid_storage, "run_privileged", fake_run)

    assert len(raid_storage.raid_storage_health()) == 1
    mdstat["content"] = MDSTAT_MD127
    monkeypatch.setattr(raid_storage, "_has_node", lambda device: False)
    raid_storage._cache._entries.clear()
    assert raid_storage.raid_storage_health() == []


def test_a_failed_collection_forgets_no_array(clock, monkeypatch):
    """Value: protects=an array read before stays remembered across a
    collection that fails (null: the server still holds it), even one whose
    mdstat did not list it (reassembling), so its missing node later lists
    it as not read instead of leaving it out; a collection that ships
    forgets an unlisted array's failure log state too, so a new array
    reusing its name logs its refusal at error; fails_when=the read history
    is pruned before the collection ships and the array is deleted, or a
    newcomer's first refusal is logged at debug; why_new=the Codex
    fix-check of #329; seam=open, run_privileged, _has_node; no_claim=none
    beyond protects."""
    mdstat = {"content": MDSTAT}
    monkeypatch.setattr(
        raid_storage,
        "open",
        lambda *a, **k: io.StringIO(mdstat["content"]),
        raising=False,
    )
    monkeypatch.setattr(raid_storage, "get_mdadm_version", lambda: "4.2")
    log = MagicMock()
    monkeypatch.setattr(raid_storage, "log", log)
    failing = set()

    def fake_run(cmd, **kwargs):
        if cmd[-1] in failing:
            raise OSError(11, "Resource temporarily unavailable")
        return _completed(DETAIL_RAID1_REBUILDING)

    monkeypatch.setattr(raid_storage, "run_privileged", fake_run)

    assert len(raid_storage.raid_storage_health()) == 2

    mdstat["content"] = MDSTAT_MD127
    failing.add("/dev/md127")
    raid_storage._cache._entries.clear()
    with pytest.raises(OSError):
        raid_storage.raid_storage_health()

    mdstat["content"] = MDSTAT
    failing.clear()
    monkeypatch.setattr(raid_storage, "_has_node", lambda d: d != "/dev/md0")
    raid_storage._cache._entries.clear()
    assert [r.get("read_error") for r in raid_storage.raid_storage_health()] == [
        None,
        "failed",
    ]

    raid_storage._last_failure["/dev/md0"] = ("refused", "sudo: x")
    mdstat["content"] = MDSTAT_MD127
    raid_storage._cache._entries.clear()
    assert len(raid_storage.raid_storage_health()) == 1
    assert "/dev/md0" not in raid_storage._last_failure
    assert "/dev/md0" not in raid_storage._listed_arrays
