"""The package-state worker (DNF.3, YUM.1): which reader each read uses, and
the messages it posts for each (E1, E7, E26, Y2, Y20, Y34, Y43; rulings
A1-A3, R2)."""

import json
import os
import time

import pytest

from fivenines_agent import apt_state, dnf_state, package_state, yum_state
from tests.test_apt_state import _CountedWake


@pytest.fixture
def host(monkeypatch):
    """A host: apt-get on PATH or not, what dnf_state.detect() finds, and
    what yum_state.choice() decides on a yum release."""
    state = {"apt": False, "dnf": ("dnf", 4), "yum": ("yum", 3)}
    monkeypatch.setattr(apt_state, "apt_available", lambda: state["apt"])
    monkeypatch.setattr(dnf_state, "read_os_release", lambda: {"ID": "host"})
    monkeypatch.setattr(dnf_state, "detect", lambda osr: state["dnf"])
    monkeypatch.setattr(yum_state, "choice", lambda osr: state["yum"])
    return state


def test_requested():
    assert package_state.requested({"apt": True})
    assert package_state.requested({"dnf": True})
    assert package_state.requested({"yum": True})
    assert not package_state.requested({"apt": False, "dnf": False})
    assert not package_state.requested({})


@pytest.mark.parametrize(
    "apt_get,found,config,choice",
    [
        # Nothing asked: nothing to post.
        (True, ("dnf", 4), {}, None),
        (False, ("dnf", 4), {}, None),
        # A2: the apt pick is unchanged, whatever dnf finds.
        (True, ("dnf", 5), {"apt": True}, ("apt", None)),
        (True, ("dnf", 5), {"apt": True, "dnf": True}, ("apt", None)),
        # Only dnf asked of a host apt reads: nothing.
        (True, ("dnf", 5), {"dnf": True}, None),
        # E1: dnf only under its key.
        (False, ("dnf", 4), {"dnf": True}, ("dnf", 4)),
        (False, ("dnf", 5), {"apt": True, "dnf": True}, ("dnf", 5)),
        # A1: without the dnf key, 1.24.3's unavailable, no manager.
        (False, ("dnf", 5), {"apt": True}, ("unavailable", None)),
        (False, ("yum", None), {"apt": True}, ("unavailable", None)),
        # Under it, the manager that cannot be read is named.
        (False, ("yum", None), {"dnf": True}, ("unavailable", "yum")),
        (False, ("dnf", None), {"dnf": True}, ("unavailable", "dnf")),
        (False, None, {"dnf": True}, ("unavailable", None)),
        (False, None, {"apt": True, "dnf": True}, ("unavailable", None)),
        # An os-release that cannot be read: an error, never unavailable.
        (False, ("error", 4), {"dnf": True}, ("error", 4)),
        (False, ("error", None), {"dnf": True}, ("error", None)),
        (False, ("error", 4), {"apt": True}, ("unavailable", None)),
    ],
)
def test_choose(host, apt_get, found, config, choice):
    host.update(apt=apt_get, dnf=found)
    assert package_state.choose(config) == choice


def test_dry_run_payload(host, monkeypatch):
    monkeypatch.setattr(
        apt_state, "dry_run_payload", lambda journal_readable: {"apt": journal_readable}
    )
    seen = []

    def collect(checks, version, check_budget):
        seen.append((type(checks), version, check_budget))
        return {"status": "ok"}

    monkeypatch.setattr(dnf_state, "collect", collect)
    host.update(apt=True)
    assert package_state.dry_run_payload(True) == {"apt": True}
    assert package_state.dry_run_payload(False, {"apt": True, "dnf": True}) == {
        "apt": False
    }
    assert package_state.dry_run_payload(True, {"dnf": True}) is None
    host.update(apt=False)
    assert package_state.dry_run_payload(True) == {"status": "unavailable"}
    assert package_state.dry_run_payload(True, {"apt": True, "dnf": True}) == {
        "status": "ok"
    }
    assert seen == [(dnf_state.RepositoryChecks, 4, apt_state.DRY_RUN_CHECK_BUDGET)]
    host.update(dnf=("yum", None))
    assert package_state.dry_run_payload(True, {"dnf": True}) == {
        "status": "unavailable",
        "manager": "yum",
    }
    host.update(dnf=("error", 5))
    assert package_state.dry_run_payload(True, {"dnf": True}) == {
        "status": "error",
        "reason": "command_failed",
        "manager": "dnf",
        "dnf_version": 5,
    }


def worker(send=None):
    return package_state.PackageStateWorker(send or (lambda message: {}))


def test_update_wakes_on_apt_or_dnf(host):
    w = worker()
    w.update({"dnf": True}, False)
    assert w._wake.is_set() and w._enabled
    w._wake.clear()
    w._next_run = 1e12
    # The dnf key appearing beside apt on a host dnf reads wakes the worker
    # at once.
    w.update({"apt": True}, False)
    w.update({"apt": True, "dnf": True}, False)
    assert w._wake.is_set() and w._next_run == 0.0
    w._wake.clear()
    w.update({"apt": True, "dnf": True}, False)
    assert not w._wake.is_set()
    w.update({}, False)
    assert not w._enabled


def test_first_enablement_wakes_once(host):
    """Both keys arriving at once on a host dnf reads: one wake, so the
    first cycle sets the hourly schedule (two wakes read and posted twice)."""
    w = worker()
    w.update({"apt": True, "dnf": True}, False)
    assert w._wakes == 1 and w._wake.is_set()


def test_dnf_appearing_on_an_apt_host_moves_no_apt_read(host, monkeypatch):
    # The DNF.4 rollout: a host apt reads gets `dnf` added to its config. No
    # extra read, no extra POST: apt's schedule stays.
    host.update(apt=True)
    reads = []
    monkeypatch.setattr(
        apt_state.AptStateWorker,
        "message",
        lambda self, config, journal_readable: reads.append(config) or {"h": 1},
    )
    sent = []
    w = package_state.PackageStateWorker(sent.append)
    w.update({"apt": True}, False)
    assert w._wake.is_set()
    w._wake.clear()
    w._next_run = 1e12
    w.update({"apt": True, "dnf": True}, False)
    assert not w._wake.is_set()
    assert w._next_run == 1e12
    # `apt` swapped for `dnf` in one update: nothing to post here, no wake.
    w.update({"apt": True}, False)
    w.update({"dnf": True}, False)
    assert not w._wake.is_set()
    assert w._next_run == 1e12
    assert reads == [] and sent == []


def test_message_apt_path_is_apt_states(host, monkeypatch):
    host.update(apt=True)
    monkeypatch.setattr(
        apt_state.AptStateWorker,
        "message",
        lambda self, config, journal_readable: {"apt": config},
    )
    w = worker()
    w.update({"apt": True, "dnf": True}, False)
    assert w.message({"apt": True, "dnf": True}, True) == {
        "apt": {"apt": True, "dnf": True}
    }
    assert w.message({"dnf": True}, True) is None
    assert w.message({}, True) is None


def test_a_key_withdrawn_during_the_read_posts_nothing(host, monkeypatch, dnf_reads):
    """The server drops `apt` (or `dnf`) while a read of that reader runs,
    the other key kept: the read's payload is not posted."""
    payloads, _ = dnf_reads
    host.update(apt=True)
    w = worker()
    w.update({"apt": True, "dnf": True}, False)

    def apt_read(self, config, journal_readable):
        w.update({"dnf": True}, False)
        return {"apt": True}

    monkeypatch.setattr(apt_state.AptStateWorker, "message", apt_read)
    assert w.message({"apt": True, "dnf": True}, True) is None
    host.update(apt=False)
    w.update({"apt": True, "dnf": True}, False)

    def dnf_read(checks, version):
        w.update({"apt": True}, False)
        return full()

    monkeypatch.setattr(dnf_state, "collect", dnf_read)
    assert w.message({"apt": True, "dnf": True}, True) is None


def test_dnf_withdrawn_while_detecting_names_no_manager(host, monkeypatch):
    """`dnf` withdrawn while the host is detected, `apt` kept: the manager
    word is named only under `dnf` (A1), so nothing is posted."""
    w = worker()
    w.update({"apt": True, "dnf": True}, False)

    def detect(osr):
        w.update({"apt": True}, False)
        return ("yum", None)

    monkeypatch.setattr(dnf_state, "detect", detect)
    assert w.message({"apt": True, "dnf": True}, True) is None
    # Without the withdrawal, the manager is named.
    monkeypatch.setattr(dnf_state, "detect", lambda osr: ("yum", None))
    w.update({"apt": True, "dnf": True}, False)
    assert w.message({"apt": True, "dnf": True}, True) == {
        "status": "unavailable",
        "manager": "yum",
    }


def test_an_unavailable_rechecks_the_latest_config_and_the_stop(host, monkeypatch):
    """Every unavailable is decided after detection: the keys withdrawn
    (switched off) or the worker stopped meanwhile posts nothing, since an
    unavailable clears what the server stored."""
    w = worker()
    w.update({"dnf": True}, False)

    def detect(osr):
        w.update({}, False)
        return None

    monkeypatch.setattr(dnf_state, "detect", detect)
    assert w.message({"dnf": True}, True) is None
    monkeypatch.setattr(dnf_state, "detect", lambda osr: None)
    w.update({"dnf": True}, False)
    w._stop_event.set()
    assert w.message({"dnf": True}, True) is None
    w._stop_event.clear()
    assert w.message({"dnf": True}, True) == {"status": "unavailable"}


def test_an_unreadable_os_release_is_an_error_never_unavailable(host, monkeypatch):
    """An os-release that cannot be read (EIO, out of descriptors) leaves the
    system unknown: an error keeps what the server stored, where an
    unavailable would clear it; `dnf` withdrawn meanwhile posts nothing."""
    w = worker()
    host.update(dnf=("error", 4))
    w.update({"dnf": True}, False)
    error = {
        "status": "error",
        "reason": "command_failed",
        "manager": "dnf",
        "dnf_version": 4,
    }
    assert w.message({"dnf": True}, True) == error
    # Hourly like any error, never throttled to once a day.
    assert w.message({"dnf": True}, True) == error

    def detect(osr):
        w.update({}, False)
        return ("error", 4)

    monkeypatch.setattr(dnf_state, "detect", detect)
    assert w.message({"dnf": True}, True) is None


def test_apt_appearing_after_dnf_on_an_apt_host_reads_at_once(host):
    """`dnf` alone on a host apt reads posts nothing and waits an hour;
    `apt` added then wakes the worker for an apt read at once."""
    host.update(apt=True)
    w = worker()
    w.update({"dnf": True}, False)
    w._wake.clear()
    w._next_run = 1e12
    w.update({"dnf": True, "apt": True}, False)
    assert w._wake.is_set() and w._next_run == 0.0
    # Kept: no wake while neither key newly appears.
    w._wake.clear()
    w._next_run = 1e12
    w.update({"dnf": True, "apt": True}, False)
    assert not w._wake.is_set() and w._next_run == 1e12
    # `apt` newly on a host apt does not read (dnf chosen) moves nothing.
    host.update(apt=False)
    w.update({"dnf": True}, False)
    w.update({"dnf": True, "apt": True}, False)
    assert not w._wake.is_set() and w._next_run == 1e12


def test_dnf_wake_during_a_cycle_keeps_its_read(host, monkeypatch):
    """`dnf` appearing beside `apt` while a read runs: the read it asked for
    comes at once, not after the running read's schedule."""
    w = worker()
    w.update({"apt": True}, False)
    reads = []

    def cycle(config, journal_readable):
        reads.append(config)
        if len(reads) == 1:
            w.update({"apt": True, "dnf": True}, False)
        return True

    monkeypatch.setattr(w, "cycle", cycle)
    w._wake = _CountedWake(w, 3)
    w.run()
    assert reads == [{"apt": True}, {"apt": True, "dnf": True}]
    assert w._wake.timeouts[1] == 0.0


def test_unavailable_once_a_day_and_again_when_it_changes(host, monkeypatch):
    host.update(dnf=("yum", None))
    sent = []
    w = worker(lambda message: sent.append(message) or {})
    w.update({"apt": True}, False)
    assert w.cycle({"apt": True}, False)
    assert w.cycle({"apt": True}, False)
    assert sent == [{"status": "unavailable"}]
    # The server starts reading rpm: the manager is named at once.
    w.update({"apt": True, "dnf": True}, False)
    assert w.cycle({"apt": True, "dnf": True}, False)
    assert w.cycle({"apt": True, "dnf": True}, False)
    assert sent[1:] == [{"status": "unavailable", "manager": "yum"}]
    real = time.monotonic
    monkeypatch.setattr(
        time, "monotonic", lambda: real() + apt_state.UNAVAILABLE_INTERVAL
    )
    assert w.cycle({"apt": True, "dnf": True}, False)
    assert sent[2:] == [{"status": "unavailable", "manager": "yum"}]


@pytest.fixture
def dnf_reads(host, monkeypatch):
    """dnf_state.collect answering the payloads queued in the list."""
    payloads = []
    calls = []

    def collect(checks, version):
        calls.append((checks, version))
        return payloads.pop(0)

    monkeypatch.setattr(dnf_state, "collect", collect)
    return payloads, calls


def full(hash_="h1"):
    return {
        "hash": hash_,
        "status": "ok",
        "manager": "dnf",
        "dnf_version": 4,
        "repositories": [],
    }


def test_dnf_full_unchanged_and_error(dnf_reads, monkeypatch):
    payloads, calls = dnf_reads
    errors = []
    monkeypatch.setattr(
        package_state, "log", lambda message, level: errors.append(message)
    )
    w = worker()
    w.update({"dnf": True}, False)
    w._unavailable_sent_at = 1.0
    payloads.append(full())
    assert w.message({"dnf": True}, False) == full()
    assert w._unavailable_sent_at is None
    payloads.append(full())
    assert w.message({"dnf": True, "apt_state_hash": "h1"}, False) == {
        "hash": "h1",
        "unchanged": True,
        "manager": "dnf",
        "dnf_version": 4,
    }
    payloads.append(full("h2"))
    assert w.message({"dnf": True, "apt_state_hash": "h1"}, False)["hash"] == "h2"
    error = {"status": "error", "reason": "busy", "manager": "dnf", "dnf_version": 4}
    payloads.append(dict(error))
    assert w.message({"dnf": True}, False) == error
    assert errors == ["package_state: dnf read failed: busy"]
    # One RepositoryChecks per reader, kept between reads.
    assert len({id(checks) for checks, _version in calls}) == 1
    assert isinstance(calls[0][0], dnf_state.RepositoryChecks)


def test_a_dnf_the_reader_cannot_read_is_unavailable_once_a_day(dnf_reads, monkeypatch):
    """The reader answering unavailable (a dnf5 whose listing takes no
    --json) is posted once a day, like a host with no manager to read, and a
    full read after it posts at once."""
    payloads, _ = dnf_reads
    sent = []
    w = worker(lambda message: sent.append(message) or {})
    w.update({"dnf": True}, False)
    unavailable = {"status": "unavailable", "manager": "dnf"}
    payloads.extend([dict(unavailable), dict(unavailable)])
    assert w.cycle({"dnf": True}, False)
    assert w.cycle({"dnf": True}, False)
    assert sent == [unavailable]
    real = time.monotonic
    monkeypatch.setattr(
        time, "monotonic", lambda: real() + apt_state.UNAVAILABLE_INTERVAL
    )
    payloads.append(dict(unavailable))
    assert w.cycle({"dnf": True}, False)
    assert sent[1:] == [unavailable]
    payloads.append(full())
    assert w.cycle({"dnf": True}, False)
    assert sent[2:] == [full()]
    assert w._unavailable_sent_at is None


def test_dnf_section_stored_under_another_hash_is_sent_whole(dnf_reads):
    payloads, _ = dnf_reads
    payload = full()
    payload["policy"] = {"hash": "p", "rows": []}
    payloads.append(payload)
    w = worker()
    w.update({"dnf": True}, False)
    config = {"dnf": True, "apt_state_hash": "h1", "apt_policy_hash": "other"}
    assert w.message(config, False)["policy"] == {"hash": "p", "rows": []}


def test_dnf_posts_nothing_when_stopped_or_switched_off(dnf_reads):
    payloads, _ = dnf_reads
    w = worker()
    payloads.append(full())
    assert w.message({"dnf": True}, False) is None
    w.update({"dnf": True}, False)
    w.stop()
    payloads.append(full())
    assert w.message({"dnf": True}, False) is None


def test_a_dnf_message_never_commits_the_dpkg_cursor(dnf_reads, monkeypatch):
    payloads, _ = dnf_reads
    commits = []
    w = worker(lambda message: {"status": "ok", "dpkg_events": "stored"})
    monkeypatch.setattr(w._dpkg_log, "commit", lambda: commits.append(1))
    w.update({"dnf": True}, False)
    payloads.append(full())
    assert w.cycle({"dnf": True}, False)
    payloads.append(full())
    assert w.cycle({"dnf": True, "apt_state_hash": "h1"}, False)
    assert commits == []


def test_the_thread_reads_dnf(dnf_reads):
    payloads, _ = dnf_reads
    payloads.append(full())
    sent = []
    w = worker(lambda message: sent.append(message) or {})
    w.start()
    try:
        w.update({"dnf": True}, False)
        deadline = time.monotonic() + 5
        while not sent and time.monotonic() < deadline:
            time.sleep(0.01)
    finally:
        w.stop()
        w.join(5)
    assert sent == [full()]


# --- yum (YUM.1) --------------------------------------------------------------

ROOT = ("unavailable", {"manager": "yum", "reason": "root"})
YUM = ("yum", None)


@pytest.mark.parametrize(
    "apt_get,found,yum,config,choice",
    [
        # Y43: apt-get first, whatever the other keys.
        (True, YUM, ("yum", 3), {"apt": True, "dnf": True, "yum": True}, ("apt", None)),
        (True, YUM, ("yum", 3), {"yum": True}, None),
        # Under `yum`, a release of the reader's set reads yum, the key
        # alone enough (R2).
        (False, YUM, ("yum", 3), {"yum": True}, ("yum", 3)),
        (False, YUM, ("yum", 3), {"apt": True, "dnf": True, "yum": True}, ("yum", 3)),
        # Y20: as root or without yum, the reader's own unavailable.
        (False, YUM, ROOT, {"dnf": True, "yum": True}, ROOT),
        (False, YUM, ROOT, {"yum": True}, ROOT),
        # Without `yum`, DNF.3's messages, byte for byte.
        (False, YUM, ("yum", 3), {"dnf": True}, ("unavailable", "yum")),
        (False, YUM, ("yum", 3), {"apt": True}, ("unavailable", None)),
        # R2: outside the reader's set (EL 6, an ID_LIKE-only derivative),
        # `yum` reads as absent.
        (False, YUM, None, {"dnf": True, "yum": True}, ("unavailable", "yum")),
        (False, YUM, None, {"apt": True, "yum": True}, ("unavailable", None)),
        (False, YUM, None, {"yum": True}, None),
        # A dnf release is never read by the yum reader (its yum is dnf).
        (False, ("dnf", 4), ("yum", 3), {"dnf": True, "yum": True}, ("dnf", 4)),
        (False, ("dnf", 4), ("yum", 3), {"yum": True}, None),
        (False, None, ("yum", 3), {"yum": True}, None),
        # p3/outside-voice#2: the system unknown under `yum` is the error
        # read naming yum, never an unavailable (which clears what the
        # server stored); under `dnf`, dnf's error as before.
        (False, ("error", 4), ("yum", 3), {"yum": True}, ("error", {"manager": "yum"})),
        (
            False,
            ("error", None),
            ("yum", 3),
            {"apt": True, "yum": True},
            ("error", {"manager": "yum"}),
        ),
        (False, ("error", 4), ("yum", 3), {"dnf": True, "yum": True}, ("error", 4)),
        (False, ("error", None), ("yum", 3), {"apt": True}, ("unavailable", None)),
    ],
)
def test_choose_yum(host, apt_get, found, yum, config, choice):
    host.update(apt=apt_get, dnf=found, yum=yum)
    assert package_state.choose(config) == choice


@pytest.mark.parametrize(
    "osr, choice",
    [
        # Y34, Y43: the OL7 and SL7 images' os-release (tests/fixtures/
        # yum_state/ol7, sl7), Amazon Linux 2.
        ({"ID": "ol", "ID_LIKE": "fedora", "VERSION_ID": "7.9"}, ("yum", 3)),
        (
            {"ID": "scientific", "ID_LIKE": "rhel centos fedora", "VERSION_ID": "7.9"},
            ("yum", 3),
        ),
        (
            {"ID": "amzn", "ID_LIKE": "centos rhel fedora", "VERSION_ID": "2"},
            ("yum", 3),
        ),
        # An ID_LIKE-only host keeps DNF.3's daily unavailable.
        (
            {"ID": "virtuozzo", "ID_LIKE": "rhel centos", "VERSION_ID": "7"},
            ("unavailable", "yum"),
        ),
        ({"ID": "centos", "VERSION_ID": "6.10"}, ("unavailable", "yum")),
    ],
)
def test_choose_by_the_real_detection(monkeypatch, osr, choice):
    monkeypatch.setattr(apt_state, "apt_available", lambda: False)
    monkeypatch.setattr(dnf_state, "read_os_release", lambda: osr)
    monkeypatch.setattr(dnf_state, "_euid", lambda: 1000)
    monkeypatch.setattr(dnf_state, "_which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(yum_state, "_which", lambda name: "/usr/bin/" + name)
    assert package_state.choose({"dnf": True, "yum": True}) == choice


def test_dry_run_reads_yum(host, monkeypatch):
    host.update(dnf=YUM)
    seen = []

    def collect(checks, version, check_budget):
        seen.append((type(checks), version, check_budget))
        return {"status": "ok", "manager": "yum"}

    monkeypatch.setattr(yum_state, "collect", collect)
    assert package_state.dry_run_payload(
        True, {"apt": True, "dnf": True, "yum": True}
    ) == {
        "status": "ok",
        "manager": "yum",
    }
    assert seen == [(yum_state.RepositoryChecks, 3, apt_state.DRY_RUN_CHECK_BUDGET)]
    host.update(yum=ROOT)
    assert package_state.dry_run_payload(True, {"yum": True}) == {
        "status": "unavailable",
        "manager": "yum",
        "reason": "root",
    }


def test_the_agent_s_dry_run_config_asks_yum():
    from fivenines_agent import agent

    assert agent._DRY_RUN_CONFIG["yum"] is True


def test_yum_appearing_on_a_yum_host_reads_at_once(host):
    """YUM.2's flip: `yum` added beside `dnf` wakes the worker for a yum
    read at once; `dnf` appearing on a host yum reads moves nothing; `yum`
    on an apt host moves nothing (A2)."""
    host.update(dnf=YUM)
    w = worker()
    w.update({"dnf": True}, False)
    w._wake.clear()
    w._next_run = 1e12
    w.update({"dnf": True, "yum": True}, False)
    assert w._wake.is_set() and w._next_run == 0.0
    w._wake.clear()
    w._next_run = 1e12
    w.update({"yum": True}, False)
    w.update({"yum": True, "dnf": True}, False)
    assert not w._wake.is_set() and w._next_run == 1e12
    host.update(apt=True)
    w.update({"apt": True}, False)
    w._wake.clear()
    w._next_run = 1e12
    w.update({"apt": True, "yum": True}, False)
    assert not w._wake.is_set() and w._next_run == 1e12


def test_yum_unavailable_carries_its_reason_and_rechecks_the_key(host, monkeypatch):
    """Y20; an unavailable decided after `yum` was withdrawn posts nothing."""
    host.update(dnf=YUM, yum=ROOT)
    w = worker()
    w.update({"yum": True}, False)
    assert w.message({"yum": True}, False) == {
        "status": "unavailable",
        "manager": "yum",
        "reason": "root",
    }

    def choice(osr):
        w.update({"dnf": True}, False)
        return ROOT

    monkeypatch.setattr(yum_state, "choice", choice)
    w.update({"yum": True, "dnf": True}, False)
    assert w.message({"yum": True, "dnf": True}, False) is None


def test_yum_unavailable_replaces_dnf_s_at_once(host, monkeypatch):
    """The `yum` key appearing on a root agent: DNF.3's reasonless message
    gives way at once to the reasoned one, then once a day."""
    host.update(dnf=YUM, yum=ROOT)
    sent = []
    w = worker(lambda message: sent.append(message) or {})
    w.update({"dnf": True}, False)
    assert w.cycle({"dnf": True}, False)
    w.update({"dnf": True, "yum": True}, False)
    assert w.cycle({"dnf": True, "yum": True}, False)
    assert w.cycle({"dnf": True, "yum": True}, False)
    assert sent == [
        {"status": "unavailable", "manager": "yum"},
        {"status": "unavailable", "manager": "yum", "reason": "root"},
    ]


@pytest.fixture
def yum_reads(host, monkeypatch):
    payloads = []
    calls = []

    def collect(checks, version):
        calls.append((checks, version))
        return payloads.pop(0)

    host.update(dnf=YUM)
    monkeypatch.setattr(yum_state, "collect", collect)
    return payloads, calls


def yum_full(hash_="y1"):
    return {"hash": hash_, "status": "ok", "manager": "yum", "repositories": []}


def test_yum_full_unchanged_and_error(yum_reads):
    """E26: every message names yum, with no version field."""
    payloads, calls = yum_reads
    w = worker()
    w.update({"yum": True}, False)
    payloads.append(yum_full())
    assert w.message({"yum": True}, False) == yum_full()
    payloads.append(yum_full())
    assert w.message({"yum": True, "apt_state_hash": "y1"}, False) == {
        "hash": "y1",
        "unchanged": True,
        "manager": "yum",
    }
    error = {"status": "error", "reason": "yum_failed", "manager": "yum"}
    payloads.append(dict(error))
    assert w.message({"yum": True}, False) == error
    assert {type(checks) for checks, _version in calls} == {yum_state.RepositoryChecks}
    assert {version for _checks, version in calls} == {3}


def test_yum_withdrawn_during_the_read_posts_nothing(yum_reads, monkeypatch):
    payloads, _ = yum_reads
    w = worker()
    w.update({"dnf": True, "yum": True}, False)

    def read(checks, version):
        w.update({"dnf": True}, False)
        return yum_full()

    monkeypatch.setattr(yum_state, "collect", read)
    assert w.message({"dnf": True, "yum": True}, False) is None


def test_a_yum_message_never_commits_the_dpkg_cursor(yum_reads, monkeypatch):
    payloads, _ = yum_reads
    commits = []
    w = worker(lambda message: {"status": "ok", "dpkg_events": "stored"})
    monkeypatch.setattr(w._dpkg_log, "commit", lambda: commits.append(1))
    w.update({"yum": True}, False)
    payloads.append(yum_full())
    assert w.cycle({"yum": True}, False)
    assert commits == []


def test_reader_of_and_asked():
    assert package_state._reader_of(("yum", 3)) == "yum"
    assert package_state._reader_of(ROOT) == "yum"
    assert package_state._reader_of(("unavailable", "yum")) == "dnf"
    assert package_state._reader_of(("dnf", 4)) == "dnf"
    assert package_state._reader_of(("apt", None)) == "apt"
    assert package_state._asked(ROOT[1]) is yum_state.yum_requested
    assert package_state._asked("yum") is dnf_state.dnf_requested
    asked = package_state._asked(None)
    assert asked({"apt": True}) and asked({"dnf": True})
    assert not asked({"yum": True}) and not asked({})


def test_a_reasonless_unavailable_posts_nothing_once_only_yum_is_asked(
    host, monkeypatch
):
    """O5: 1.24.3's reasonless unavailable, decided under `dnf`, is not
    posted when the latest config asks `yum` alone (a yum read follows)."""
    w = worker()
    w.update({"dnf": True}, False)

    def detect(osr):
        w.update({"yum": True}, False)
        return None

    monkeypatch.setattr(dnf_state, "detect", detect)
    assert w.message({"dnf": True}, True) is None


def test_os_release_is_read_once_for_dnf_and_yum(monkeypatch):
    """O1: one os-release read feeds dnf's detection and yum's choice; a
    second read failing never turns a yum host into an unavailable."""
    reads = []

    def read_os_release():
        reads.append(1)
        return {"ID": "centos", "VERSION_ID": "7"} if len(reads) == 1 else None

    monkeypatch.setattr(apt_state, "apt_available", lambda: False)
    monkeypatch.setattr(dnf_state, "read_os_release", read_os_release)
    monkeypatch.setattr(dnf_state, "_euid", lambda: 1000)
    monkeypatch.setattr(yum_state, "_which", lambda name: "/usr/bin/" + name)
    assert package_state.choose({"dnf": True, "yum": True}) == ("yum", 3)
    assert reads == [1]


def test_yum_turned_on_during_a_dnf_asked_read_drops_its_unavailable(host, monkeypatch):
    """p3/outside-voice#3: a read chosen under `dnf` alone on a yum host
    decides the unavailable naming yum; the config turns `yum` on while it
    runs (dnf kept, so the key check alone passes), and the latest config
    now chooses the yum reader: the stale unavailable, which would clear
    what the server stored, is dropped (the wake re-reads)."""
    w = worker()
    host.update(dnf=("yum", None))
    w.update({"dnf": True}, False)
    seen = []

    def detect(osr):
        if not seen:
            seen.append(1)
            w.update({"dnf": True, "yum": True}, False)
        return ("yum", None)

    monkeypatch.setattr(dnf_state, "detect", detect)
    assert w.message({"dnf": True}, True) is None
    # The wake's read is the yum reader's.
    assert package_state.choose(w._config) == ("yum", 3)


def test_an_unavailable_posts_only_when_the_latest_config_chooses_its_reader(
    host, monkeypatch
):
    """The same race without a wake (the yum key already on in the latest
    config, its update before the read began): the latest config's choice is
    checked too."""
    w = worker()
    w.update({"dnf": True, "yum": True}, False)
    host.update(dnf=("yum", None))
    assert w.message({"dnf": True}, True) is None
    w.update({"dnf": True}, False)
    assert w.message({"dnf": True}, True) == {
        "status": "unavailable",
        "manager": "yum",
    }


def test_a_read_during_which_a_wake_landed_drops_its_unavailable(host, monkeypatch):
    """A config wake during the read (switched off and on again) drops the
    unavailable even when the latest config chooses the same reader: the
    wake reads again at once."""
    w = worker()
    host.update(dnf=("yum", None))
    w.update({"dnf": True}, False)
    seen = []

    def detect(osr):
        if not seen:
            seen.append(1)
            w.update({}, False)
            w.update({"dnf": True}, False)
        return ("yum", None)

    monkeypatch.setattr(dnf_state, "detect", detect)
    assert w.message({"dnf": True}, True) is None
    assert w.message({"dnf": True}, True) == {
        "status": "unavailable",
        "manager": "yum",
    }


NOT_FOUND = ("unavailable", {"manager": "yum", "reason": "not_found"})


def test_a_wake_during_the_recheck_drops_its_unavailable(host, monkeypatch):
    """r51/outside-voice#1: the wake lands during the recheck's own
    detection, after the read's: the unavailable is dropped (the wake reads
    again)."""
    w = worker()
    host.update(dnf=("yum", None))
    w.update({"dnf": True}, False)
    calls = []

    def detect(osr):
        calls.append(1)
        if len(calls) == 2:
            w.update({}, False)
            w.update({"dnf": True}, False)
        return ("yum", None)

    monkeypatch.setattr(dnf_state, "detect", detect)
    assert w.message({"dnf": True}, True) is None
    assert len(calls) == 2


@pytest.mark.parametrize(
    "recheck",
    [
        # yum installed between the read and its recheck: a read follows.
        ("yum", 3),
        # the same reader, another reason.
        ROOT,
    ],
)
def test_an_unavailable_the_recheck_does_not_confirm_is_dropped(
    host, monkeypatch, recheck
):
    """r51/outside-voice#2: the recheck must choose the read's own
    unavailable, not only the same reader."""
    w = worker()
    host.update(dnf=("yum", None))
    w.update({"yum": True}, False)
    answers = [NOT_FOUND, recheck]
    monkeypatch.setattr(yum_state, "choice", lambda osr: answers.pop(0))
    assert w.message({"yum": True}, True) is None
    assert answers == []


def test_an_unreadable_os_release_at_the_recheck_drops_the_unavailable(
    host, monkeypatch
):
    """r51/outside-voice#2: the recheck reads the error naming yum, never a
    confirmation of the read's not_found."""
    w = worker()
    host.update(dnf=("yum", None), yum=NOT_FOUND)
    w.update({"yum": True}, False)
    answers = [("yum", None), ("error", None)]
    monkeypatch.setattr(dnf_state, "detect", lambda osr: answers.pop(0))
    assert w.message({"yum": True}, True) is None
    assert answers == []


@pytest.mark.parametrize("stop", [False, True])
def test_a_withdrawal_during_the_recheck_drops_its_unavailable(host, monkeypatch, stop):
    """fix-check/outside-voice#1: `yum` withdrawn (dnf kept), or the worker
    stopped, during the recheck's own detection: a withdrawal is no wake,
    so the key and the stop are checked again after it."""
    w = worker()
    host.update(dnf=("yum", None), yum=NOT_FOUND)
    w.update({"dnf": True, "yum": True}, False)
    calls = []

    def detect(osr):
        calls.append(1)
        if len(calls) == 2:
            if stop:
                w._stop_event.set()
            else:
                w.update({"dnf": True}, False)
        return ("yum", None)

    monkeypatch.setattr(dnf_state, "detect", detect)
    assert w.message({"dnf": True, "yum": True}, True) is None
    assert len(calls) == 2


def test_a_confirmed_not_found_is_posted(host, monkeypatch):
    w = worker()
    host.update(dnf=("yum", None), yum=NOT_FOUND)
    w.update({"yum": True}, False)
    assert w.message({"yum": True}, True) == {
        "status": "unavailable",
        "manager": "yum",
        "reason": "not_found",
    }


def test_an_unreadable_os_release_under_yum_is_an_error_naming_yum(host, monkeypatch):
    """p3/outside-voice#2: `apt` and `yum` asked, no apt-get, an os-release
    the agent cannot read: the error read (it keeps the stored yum state),
    rechecked against `yum`; `yum` withdrawn meanwhile posts nothing."""
    w = worker()
    host.update(dnf=("error", None))
    config = {"apt": True, "yum": True}
    w.update(config, False)
    assert w.message(config, True) == {
        "status": "error",
        "reason": "command_failed",
        "manager": "yum",
    }

    def detect(osr):
        w.update({"apt": True}, False)
        return ("error", None)

    monkeypatch.setattr(dnf_state, "detect", detect)
    assert w.message(config, True) is None


def test_dnf_pending_appearing_on_a_dnf_host_reads_at_once(host):
    """DNF.6's flip: `dnf_pending` added beside `dnf` wakes the worker once,
    so the step 2 sections come at once; again, or withdrawn, moves
    nothing."""
    w = worker()
    w.update({"dnf": True}, False)
    w._wake.clear()
    w._next_run = 1e12
    wakes = w._wakes
    w.update({"dnf": True, "dnf_pending": True}, False)
    assert w._wake.is_set() and w._next_run == 0.0 and w._wakes == wakes + 1
    w._wake.clear()
    w._next_run = 1e12
    w.update({"dnf": True, "dnf_pending": True}, False)
    w.update({"dnf": True}, False)
    assert not w._wake.is_set() and w._wakes == wakes + 1
    # Both keys at once: one wake.
    fresh = worker()
    fresh.update({"dnf": True, "dnf_pending": True}, False)
    assert fresh._wakes == 1


@pytest.mark.parametrize(
    "apt_get,found,yum",
    [(True, ("dnf", 4), None), (False, YUM, ("yum", 3))],
)
def test_dnf_pending_on_a_host_dnf_does_not_read_moves_nothing(
    host, apt_get, found, yum
):
    """An apt host or a yum host (Y46) never reads a pending list: the key
    appearing wakes nothing."""
    host.update(apt=apt_get, dnf=found, yum=yum)
    w = worker()
    config = {"apt": True, "dnf": True, "yum": True}
    w.update(config, False)
    w._wake.clear()
    w._next_run = 1e12
    wakes = w._wakes
    w.update(dict(config, dnf_pending=True), False)
    assert not w._wake.is_set() and w._wakes == wakes


def test_reader_options():
    pending = {"dnf": True, "dnf_pending": True}
    assert package_state._reader_options("dnf", pending) == {"pending": True}
    assert package_state._reader_options("dnf", {"dnf": True}) == {}
    assert package_state._reader_options("yum", pending) == {}


def test_dry_run_reads_step_2_under_dnf_pending(host, monkeypatch):
    host.update(apt=False)
    seen = []

    def collect(checks, version, check_budget, **options):
        seen.append(options)
        return {"status": "ok"}

    monkeypatch.setattr(dnf_state, "collect", collect)
    package_state.dry_run_payload(True, {"dnf": True, "dnf_pending": True})
    package_state.dry_run_payload(True, {"dnf": True})
    assert seen == [{"pending": True}, {}]


def test_the_agent_s_dry_run_config_asks_step_2():
    from fivenines_agent import agent

    assert agent._DRY_RUN_CONFIG["dnf_pending"] is True


@pytest.mark.parametrize(
    "before,after",
    [
        ({"dnf": True, "dnf_pending": True}, {"dnf": True}),
        ({"dnf": True}, {"dnf": True, "dnf_pending": True}),
    ],
)
def test_dnf_pending_changing_during_the_read_posts_nothing(
    host, monkeypatch, before, after
):
    """p2 outside-voice#1: `dnf_pending` withdrawn (or given) while a dnf
    read runs: the read answered another question, so nothing is posted
    and the worker reads again at once."""
    w = worker()
    w.update(before, False)
    w._wake.clear()
    w._next_run = 1e12

    def collect(checks, version, **options):
        w.update(after, False)
        w._wake.clear()
        w._next_run = 1e12
        return full()

    monkeypatch.setattr(dnf_state, "collect", collect)
    wakes = w._wakes
    assert w.message(before, True) is None
    # (`dnf_pending` given also wakes through update: one wake or two.)
    assert w._wake.is_set() and w._next_run == 0.0 and w._wakes > wakes
    # The same keys throughout: the read is posted.
    w.update(after, False)
    monkeypatch.setattr(dnf_state, "collect", lambda checks, version, **o: full())
    assert w.message(after, True)["hash"] == "h1"


# --- step 3 (DNF.7) -----------------------------------------------------------

STORED = {"status": "ok", "package_events": "stored"}
EVENT = {
    "key": "k1",
    "time": "2026-12-21T19:44:05Z",
    "transaction": "2026-12-21T19:44:05Z",
    "action": "install",
    "name": "a",
    "arch": "noarch",
    "from": None,
    "to": "1-1",
}


def test_dnf_events_appearing_on_a_dnf_host_reads_at_once(host):
    """DNF.8's flip: `dnf_events` added beside `dnf` wakes the worker once;
    again, or withdrawn, moves nothing; with `dnf_pending` at once, one
    wake."""
    w = worker()
    w.update({"dnf": True}, False)
    w._wake.clear()
    w._next_run = 1e12
    wakes = w._wakes
    w.update({"dnf": True, "dnf_events": True}, False)
    assert w._wake.is_set() and w._next_run == 0.0 and w._wakes == wakes + 1
    w._wake.clear()
    w._next_run = 1e12
    w.update({"dnf": True, "dnf_events": True}, False)
    w.update({"dnf": True}, False)
    assert not w._wake.is_set() and w._wakes == wakes + 1
    fresh = worker()
    fresh.update({"dnf": True, "dnf_pending": True, "dnf_events": True}, False)
    assert fresh._wakes == 1
    fresh._wake.clear()
    fresh._next_run = 1e12
    fresh.update({"dnf": True}, False)
    fresh.update({"dnf": True, "dnf_pending": True, "dnf_events": True}, False)
    assert fresh._wakes == 2


@pytest.mark.parametrize(
    "apt_get,found,yum",
    [(True, ("dnf", 4), None), (False, YUM, ("yum", 3))],
)
def test_dnf_events_on_a_host_dnf_does_not_read_moves_nothing(
    host, apt_get, found, yum
):
    """An apt host or a yum host never reads a change history through dnf:
    the key appearing wakes nothing."""
    host.update(apt=apt_get, dnf=found, yum=yum)
    w = worker()
    config = {"apt": True, "dnf": True, "yum": True}
    w.update(config, False)
    w._wake.clear()
    w._next_run = 1e12
    wakes = w._wakes
    w.update(dict(config, dnf_events=True), False)
    assert not w._wake.is_set() and w._wakes == wakes


def test_reader_options_step_3():
    both = {"dnf": True, "dnf_pending": True, "dnf_events": True}
    assert package_state._reader_options("dnf", both) == {
        "pending": True,
        "events": True,
    }
    assert package_state._reader_options("dnf", {"dnf": True, "dnf_events": 1}) == {
        "events": True
    }
    assert package_state._reader_options("yum", both) == {}
    assert package_state._reader_options("dnf", {"dnf_events": False}) == {}


def test_events_log_per_version(tmp_path):
    from fivenines_agent import dnf_events

    four = package_state.events_log(4)
    assert type(four) is dnf_events.DnfRpmLog and four.cursor_path is None
    five = package_state.events_log(5, str(tmp_path / "c"), newest=True)
    assert type(five) is dnf_events.Dnf5History
    assert five.cursor_path == str(tmp_path / "c") and five.newest


@pytest.mark.parametrize("version", [4, 5])
def test_dry_run_reads_step_3_under_dnf_events(host, monkeypatch, version):
    """The dry run's step 3: the last transactions, no cursor read or
    written."""
    from fivenines_agent import dnf_events

    host.update(apt=False, dnf=("dnf", version))
    seen = []

    def collect(checks, version, check_budget, **options):
        seen.append(options)
        return {"status": "ok"}

    monkeypatch.setattr(dnf_state, "collect", collect)
    package_state.dry_run_payload(True, {"dnf": True, "dnf_events": True})
    package_state.dry_run_payload(True, {"dnf": True})
    reader = seen[0]["events"]
    source = dnf_events.Dnf5History if version == 5 else dnf_events.DnfRpmLog
    assert type(reader) is source
    assert reader.newest and reader.cursor_path is None
    assert seen[1] == {}


def test_the_agent_s_dry_run_config_asks_step_3():
    from fivenines_agent import agent

    assert agent._DRY_RUN_CONFIG["dnf_events"] is True


@pytest.fixture
def events_reads(host, monkeypatch, tmp_path):
    """dnf_state.collect answering the queued payloads; each read with
    `events` marks a cursor pending (and cut when the payload says so), as
    the real reader does."""
    monkeypatch.setenv("CONFIG_DIR", str(tmp_path))
    payloads = []
    readers = []

    def collect(checks, version, events=None, **options):
        payload = payloads.pop(0)
        readers.append(events)
        if events is not None and payload.get("status") == "ok":
            # A null read keeps no cursor (dnf_events: pending None).
            events.pending = (
                None if payload["package_events"] is None else {"marker": len(readers)}
            )
            events.pending_truncated = payload["truncated"]["package_events"]
        return payload

    monkeypatch.setattr(dnf_state, "collect", collect)
    return payloads, readers


def events_full(hash_="h1", events=(), cut=False):
    payload = full(hash_)
    payload["truncated"] = {"package_events": cut}
    payload["package_events"] = None if events is None else list(events)
    return payload


def committed(tmp_path):
    from fivenines_agent import dnf_events

    path = tmp_path / dnf_events.CURSOR_FILE
    return json.loads(path.read_text()) if path.exists() else None


def test_step_3_commits_only_on_package_events_stored(events_reads, tmp_path):
    from fivenines_agent import dnf_events

    payloads, readers = events_reads
    answers = []
    w = worker(lambda message: answers.pop(0))
    config = {"dnf": True, "dnf_events": True}
    w.update(config, False)
    for answer in (
        {"status": "ok"},
        {"status": "ok", "dpkg_events": "stored"},
        {"status": "ignored", "package_events": "stored"},
        {"status": "ok", "package_events": "ignored"},
        {},
    ):
        payloads.append(events_full(events=[EVENT]))
        answers.append(answer)
        assert w.cycle(config, False)
        assert committed(tmp_path) is None
    payloads.append(events_full(events=[EVENT]))
    answers.append(dict(STORED))
    assert w.cycle(config, False)
    assert committed(tmp_path) == {"marker": 6}
    # One reader per version, kept between reads, its cursor in the config
    # dir.
    assert len({id(r) for r in readers}) == 1
    assert readers[0].cursor_path == str(tmp_path / dnf_events.CURSOR_FILE)
    assert type(readers[0]) is dnf_events.DnfRpmLog


def test_a_failed_send_or_read_commits_nothing(events_reads, tmp_path):
    payloads, _ = events_reads
    w = worker(lambda message: None)
    config = {"dnf": True, "dnf_events": True}
    w.update(config, False)
    payloads.append(events_full(events=[EVENT]))
    assert not w.cycle(config, False)
    assert committed(tmp_path) is None
    error = {"status": "error", "reason": "busy", "manager": "dnf", "dnf_version": 4}
    w = worker(lambda message: dict(STORED))
    w.update(config, False)
    payloads.append(error)
    assert w.cycle(config, False)
    assert committed(tmp_path) is None


def test_no_unchanged_ping_while_events_wait(events_reads, tmp_path):
    """R6: under the stored hash the full payload goes while events are
    pending; with none ([] or null) the unchanged ping goes, and its
    acknowledgment moves the cursor."""
    payloads, _ = events_reads
    sent = []
    w = worker(lambda message: sent.append(message) or dict(STORED))
    config = {"dnf": True, "dnf_events": True, "apt_state_hash": "h1"}
    w.update(config, False)
    payloads.append(events_full(events=[EVENT]))
    assert w.cycle(config, False)
    assert sent[-1]["package_events"] == [EVENT]
    assert committed(tmp_path) == {"marker": 1}
    for events, marker in (([], 2), (None, 3)):
        payloads.append(events_full(events=events))
        assert w.cycle(config, False)
        assert sent[-1] == {
            "hash": "h1",
            "unchanged": True,
            "manager": "dnf",
            "dnf_version": 4,
        }
    assert committed(tmp_path) == {"marker": 2}


def test_a_cut_read_drains_ten_minutes_later(events_reads, tmp_path):
    payloads, _ = events_reads
    w = worker(lambda message: dict(STORED))
    config = {"dnf": True, "dnf_events": True}
    w.update(config, False)
    payloads.append(events_full(events=[EVENT], cut=True))
    assert w.cycle(config, False)
    assert w._draining()
    payloads.append(events_full(events=[EVENT]))
    assert w.cycle(config, False)
    assert not w._draining()
    # Cut but not acknowledged: no drain (the retry is the POST's).
    w = worker(lambda message: {"status": "ok"})
    w.update(config, False)
    payloads.append(events_full(events=[EVENT], cut=True))
    assert w.cycle(config, False)
    assert not w._draining()


# Value: protects=a drain ends once the server stops storing the events
# (each cycle forgets the last read's `more` before it reads);
# fails_when=PackageStateWorker.cycle no longer resets each reader's `more`,
# so an earlier acknowledged cut keeps the worker reading every 10 minutes
# while the server answers without "stored"; why_new=the drain test ends its
# drain with a stored uncut read (commit resets `more` itself) and checks the
# unacknowledged cut on a fresh worker; seam=none; no_claim=the interval a
# failed POST takes (RETRY_INTERVAL, apt's rule)
def test_a_drain_ends_when_the_next_read_is_not_stored(events_reads):
    payloads, _ = events_reads
    answers = [dict(STORED), {"status": "ok"}]
    w = worker(lambda message: answers.pop(0))
    config = {"dnf": True, "dnf_events": True}
    w.update(config, False)
    payloads.append(events_full(events=[EVENT], cut=True))
    assert w.cycle(config, False)
    assert w._draining()
    payloads.append(events_full(events=[EVENT], cut=True))
    assert w.cycle(config, False)
    assert not w._draining()


def test_the_drain_sets_the_schedule(events_reads, monkeypatch):
    payloads, _ = events_reads
    w = worker(lambda message: dict(STORED))
    config = {"dnf": True, "dnf_events": True}
    payloads.append(events_full(events=[EVENT], cut=True))
    w.update(config, False)

    def cycle(config, journal_readable):
        ok = package_state.PackageStateWorker.cycle(w, config, journal_readable)
        w._stop_event.set()
        return ok

    monkeypatch.setattr(w, "cycle", cycle)
    monkeypatch.setattr(apt_state.time, "monotonic", lambda: 1000.0)
    w.run()
    assert w._next_run == 1000.0 + apt_state.DRAIN_INTERVAL


def test_without_the_key_no_cursor_and_no_commit(events_reads, tmp_path):
    """G2 at the worker: no reader passed, nothing committed whatever the
    answer, no cursor file."""
    payloads, readers = events_reads
    w = worker(lambda message: dict(STORED))
    config = {"dnf": True}
    w.update(config, False)
    payloads.append(full())
    assert w.cycle(config, False)
    assert readers == [None]
    assert w._events_used is None
    assert os.listdir(tmp_path) == []


def test_a_cycle_without_step_3_commits_no_earlier_reader(events_reads, tmp_path):
    payloads, _ = events_reads
    w = worker(lambda message: dict(STORED))
    w.update({"dnf": True, "dnf_events": True}, False)
    payloads.append(events_full(events=[EVENT], cut=True))
    assert w.cycle({"dnf": True, "dnf_events": True}, False)
    reader = w._events_used
    reader.pending = {"stale": True}
    payloads.append(full())
    assert w.cycle({"dnf": True}, False)
    assert w._events_used is None and not w._draining()
    assert committed(tmp_path) == {"marker": 1}


def test_an_apt_message_never_commits_the_dnf_cursor(host, monkeypatch, tmp_path):
    monkeypatch.setenv("CONFIG_DIR", str(tmp_path))
    host.update(apt=True)
    monkeypatch.setattr(
        apt_state,
        "collect_apt_state",
        lambda *a, **k: {"status": "ok", "hash": "a1"},
    )
    w = worker(lambda message: {"status": "ok", "package_events": "stored"})
    reader = w._events_log(4)
    reader.pending = {"x": 1}
    w._events_used = reader
    config = {"apt": True, "dnf": True, "dnf_events": True}
    w.update(config, False)
    assert w.cycle(config, False)
    assert committed(tmp_path) is None


def test_a_dnf_message_without_a_hash_commits_nothing(events_reads, tmp_path):
    w = worker()
    reader = w._events_log(4)
    reader.pending = {"x": 1}
    w._events_used = reader
    w._acknowledge({"status": "unavailable", "manager": "dnf"}, dict(STORED))
    w._acknowledge({"hash": "h", "manager": "yum"}, dict(STORED))
    assert committed(tmp_path) is None
    w._acknowledge({"hash": "h", "manager": "dnf"}, dict(STORED))
    assert committed(tmp_path) == {"x": 1}


def test_yum_never_reads_step_3(yum_reads, monkeypatch, tmp_path):
    """A yum host reads no change history whatever the server sends: its
    collect gets no reader (yum_reads' takes none), nothing is committed,
    no cursor file."""
    monkeypatch.setenv("CONFIG_DIR", str(tmp_path))
    payloads, calls = yum_reads
    w = worker(lambda message: dict(STORED))
    config = {"yum": True, "dnf": True, "dnf_events": True, "dnf_pending": True}
    w.update(config, False)
    payloads.append(yum_full())
    assert w.cycle(config, False)
    assert len(calls) == 1 and w._events_used is None
    assert w._events_logs == {} and os.listdir(tmp_path) == []
    seen = []

    def collect(checks, version, check_budget, **options):
        seen.append(options)
        return {"status": "ok"}

    monkeypatch.setattr(yum_state, "collect", collect)
    package_state.dry_run_payload(True, config)
    assert seen == [{}]
