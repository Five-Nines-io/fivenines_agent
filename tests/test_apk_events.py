"""Unit tests for fivenines_agent/apk_events.py: the change history of an
Alpine host. fixtures/apk_events/ holds what real apk 2.14 and 3 did to a real
root, read after each command; its events are in the contract."""

import json
import os
import sys

import pytest

from fivenines_agent import (
    agent,
    apk_events,
    apk_state,
    apt_state,
    dnf_state,
    package_state,
)
from tests import apk_state_replay

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="apk_state reads Alpine hosts"
)

HERE = os.path.join(os.path.dirname(__file__), "fixtures")
HISTORY = apk_state_replay.load_contract()["history"]
NOW = 1_800_000_000


@pytest.fixture
def root(tmp_path, monkeypatch):
    monkeypatch.setattr(apt_state, "_ROOT", str(tmp_path / "root"))
    (tmp_path / "root/var/log").mkdir(parents=True)
    return tmp_path


def write_log(root, text):
    (root / "root/var/log/apk.log").write_text(text)


def reader(root, **kwargs):
    return apk_events.ApkEvents(str(root / "apk_events_state"), **kwargs)


def kept(root):
    return json.loads((root / "apk_events_state").read_text())


def at(text):
    return int(apt_state._epoch(f"2026-12-26T{text}Z"))


def packages(**versions):
    return {name: (version, "x86_64") for name, version in versions.items()}


def shown(events):
    return [(e["action"], e["name"], e["from"], e["to"]) for e in events]


# --- Real histories -----------------------------------------------------------


@pytest.mark.parametrize("name", ["apk2", "apk3"])
def test_a_real_history(root, name):
    with open(os.path.join(HERE, "apk_events", f"{name}.json")) as f:
        steps = json.load(f)["steps"]
    log = reader(root)
    found = []
    for step in steps:
        if "command" in step:
            found.append({"command": step["command"]})
            continue
        if step["log"] is not None:
            write_log(root, step["log"])
        events, cut = log.read(step["packages"], step["read_at"], step["changed_at"])
        log.commit()
        assert not cut
        found.append({"package_events": events})
    assert found == HISTORY["scenarios"][name]["steps"]


def test_nothing_of_the_log_s_command_lines_is_sent(root):
    write_log(
        root,
        "Running `apk add -X https://u:p@h.example.org/a b` at 2026-12-26 10:00:00\n"
        "(1/1) Installing b (1-r0)\n",
    )
    log = reader(root)
    log.read({}, at("09:00:00"), 0)
    events, _cut = log.read(packages(b="1-r0"), at("11:00:00"), at("10:00:01"))
    assert events[0]["after"] is None
    assert "example.org" not in json.dumps(events) + json.dumps(kept(root))


# --- apk's log ----------------------------------------------------------------


def test_the_log(root):
    write_log(
        root,
        "(1/1) Installing before (1-r0)\n"
        "Running `apk add old` at 2026-12-26 09:59:59\n(1/1) Installing old (1-r0)\n"
        "Running `apk upgrade` at 2026-12-26 10:00:00\n"
        "( 1/12) Upgrading a@edge (1-r0 -> 2-r0)\n(2/12) Purging b (1-r0)\n"
        "(3/12) Downgrading c (2-r0 -> 1-r0)\n(4/12) Installing d (1-r0)\n"
        "(5/12) Replacing e (1-r0 -> 1-r0)\nExecuting x.trigger\nOK: 1 MiB\n"
        "Running `apk upgrade` at 2026-12-26 11:00:00\n(1/1) Installing d (1-r0)\n"
        "Running `apk upgrade` at 2026-13-45 11:00:00\n(1/1) Installing never (1-r0)\n",
    )
    ten, eleven = at("10:00:00"), at("11:00:00")
    # A run started within the second of the read before may be what it read.
    assert list(apk_events.logged_changes(ten, eleven)) == [("d", None, "1-r0")]
    # The last change of d comes after this read: the one before it is no answer.
    assert ("d", None, "1-r0") not in apk_events.logged_changes(ten - 1, eleven - 1)
    assert apk_events.logged_changes(ten - 1, eleven) == {
        ("a", "1-r0", "2-r0"): ten,
        ("b", "1-r0", None): ten,
        ("c", "2-r0", "1-r0"): ten,
        ("d", None, "1-r0"): eleven,
    }


def test_the_end_of_a_long_log(root, monkeypatch):
    run = "Running `apk add {0}` at 2026-12-26 10:00:00\n(1/1) Installing {0} (1-r0)\n"
    write_log(root, run.format("a") + run.format("b"))
    monkeypatch.setattr(apk_events, "LOG_TAIL_BYTES", len(run.format("b")) + 5)
    assert list(apk_events.logged_changes(0, NOW)) == [("b", None, "1-r0")]


def test_a_log_that_is_not_one(root):
    assert apk_events.logged_changes(0, NOW) == {}
    write_log(root, "")
    assert apk_events.logged_changes(0, NOW) == {}
    os.unlink(root / "root/var/log/apk.log")
    (root / "root/var/log/apk.log").mkdir()
    assert apk_events.logged_changes(0, NOW) == {}


def test_an_old_run_does_not_date_a_new_change(root):
    """a went 1 to 2 last month, back to 1 since, and to 2 again under -q."""
    write_log(
        root,
        "Running `apk upgrade` at 2026-12-26 08:00:00\n(1/1) Upgrading a (1 -> 2)\n",
    )
    log = reader(root)
    log.read(packages(a="1"), at("10:00:00"), at("09:00:00"))
    events, _cut = log.read(packages(a="2"), at("11:00:00"), at("10:30:00"))
    assert events[0]["after"] == "2026-12-26T10:00:00Z"
    assert events[0]["time"] == "2026-12-26T10:30:00Z"


def test_a_list_put_back_does_not_bring_an_old_run_back(root):
    """a went 1 to 2 (told), an older installed list was put back with its old
    time, then a went to 2 again under -q: a new event, under a key of its own."""
    log = reader(root)
    log.read(packages(a="1"), at("09:30:00"), at("09:00:00"))
    write_log(
        root,
        "Running `apk upgrade` at 2026-12-26 10:00:00\n(1/1) Upgrading a (1 -> 2)\n",
    )
    told, _cut = log.read(packages(a="2"), at("10:30:00"), at("10:00:01"))
    log.commit()
    assert told[0]["after"] is None and told[0]["time"] == "2026-12-26T10:00:00Z"
    log.read(packages(a="1"), at("11:30:00"), at("09:00:00"))
    log.commit()
    again, _cut = log.read(packages(a="2"), at("12:30:00"), at("12:00:00"))
    assert again[0]["key"] != told[0]["key"]
    assert again[0]["after"] == "2026-12-26T11:30:00Z"
    assert again[0]["time"] == "2026-12-26T12:00:00Z"


def test_a_run_dated_after_the_read_dates_nothing(root):
    """The clock was ahead when apk ran, and was set right since."""
    write_log(
        root,
        "Running `apk add a` at 2026-12-26 15:00:00\n(1/1) Installing a (1)\n",
    )
    log = reader(root)
    log.read({}, at("10:00:00"), at("09:00:00"))
    events, _cut = log.read(packages(a="1"), at("11:00:00"), at("15:00:01"))
    assert events[0]["after"] == "2026-12-26T10:00:00Z"
    assert events[0]["time"] == "2026-12-26T11:00:00Z"


def test_a_change_undone_in_the_log_dates_nothing(root):
    """1 to 2, back to 1, both logged, then 1 to 2 again under -q."""
    write_log(
        root,
        "Running `apk upgrade` at 2026-12-26 10:10:00\n"
        "(1/2) Upgrading a (1 -> 2)\n(2/2) Upgrading b (1 -> 2)\n"
        "Running `apk add a=1` at 2026-12-26 10:20:00\n"
        "(1/1) Downgrading a (2 -> 1)\n",
    )
    log = reader(root)
    log.read(packages(a="1", b="1"), at("10:00:00"), at("09:00:00"))
    now = packages(a="2", b="2")
    events, _cut = log.read(now, at("11:00:00"), at("10:30:00"))
    assert {e["name"]: (e["after"], e["time"]) for e in events} == {
        "a": ("2026-12-26T10:00:00Z", "2026-12-26T10:30:00Z"),
        # The other package of that run keeps its time.
        "b": (None, "2026-12-26T10:10:00Z"),
    }


def test_a_run_begun_before_the_read_before_is_between(root):
    write_log(
        root,
        "Running `apk upgrade` at 2026-12-26 09:59:58\n(1/1) Upgrading a (1 -> 2)\n",
    )
    log = reader(root)
    log.read(packages(a="1"), at("10:00:00"), at("09:00:00"))
    events, _cut = log.read(packages(a="2"), at("11:00:00"), at("10:00:09"))
    assert events[0]["after"] == "2026-12-26T10:00:00Z"
    assert events[0]["time"] == "2026-12-26T10:00:09Z"


# --- The comparison -----------------------------------------------------------


def test_the_changes(root):
    log = reader(root)
    first = packages(up="1.0-r9", down="1.1-r0", gone="1-r0", same="1-r0")
    assert log.read(first, NOW, NOW - 60) == ([], False)
    # Another architecture of one version is no change of version.
    second = {**packages(up="1.0-r10", down="1.01-r0", new="1-r0")}
    second["same"] = ("1-r0", "noarch")
    second["up"] = ("1.0-r10", "noarch")
    events, cut = log.read(second, NOW + 3600, NOW + 60)
    assert not cut and shown(events) == [
        ("downgrade", "down", "1.1-r0", "1.01-r0"),
        ("remove", "gone", "1-r0", None),
        ("install", "new", None, "1-r0"),
        ("upgrade", "up", "1.0-r9", "1.0-r10"),
    ]
    for event in events:
        assert event["time"] == event["transaction"] == dnf_state._iso(NOW + 60)
        assert event["after"] == dnf_state._iso(NOW)
        # The one it has now.
        assert event["arch"] == ("noarch" if event["name"] == "up" else "x86_64")
    assert len({e["key"] for e in events}) == 4


@pytest.mark.parametrize(
    "read_at, changed_at, after, time",
    [
        # A list put back from elsewhere keeps its old time.
        (NOW + 3600, NOW - 90000, NOW, NOW + 3600),
        # A list dated ahead of the clock.
        (NOW + 3600, NOW + 99999, NOW, NOW + 3600),
        # A clock set back since the last read.
        (NOW - 500, NOW - 600, NOW - 500, NOW - 500),
    ],
)
def test_a_time_out_of_the_interval_is_the_read_s(
    root, read_at, changed_at, after, time
):
    log = reader(root)
    log.read({}, NOW, NOW - 60)
    events, _cut = log.read(packages(a="1"), read_at, changed_at)
    assert (events[0]["after"], events[0]["time"]) == (
        dnf_state._iso(after),
        dnf_state._iso(time),
    )


def test_the_order_is_apk_s():
    """3.0's answer where the generations differ (numbers padded with zeros)."""

    def sign(a, b):
        a, b = apk_events.version_key(a), apk_events.version_key(b)
        return (a > b) - (a < b)

    wrong, count = [], 0
    with open(os.path.join(HERE, "apk_compare_versions.tsv"), encoding="utf-8") as f:
        for line in f:
            if line.startswith("#"):
                continue
            a, b, verdict = line.rstrip("\n").split("\t")[:3]
            count += 1
            if sign(a, b) != int(verdict):
                wrong.append(line)
    assert count > 500 and wrong == []
    # apk refuses these: an order all the same, never an exception.
    assert sign("", "1") == -1 and sign("git", "git") == 0


# --- What waits ---------------------------------------------------------------


def test_an_event_waits_for_its_answer(root):
    log = reader(root)
    log.read(packages(a="1"), NOW, NOW)
    first, _cut = log.read(packages(a="2"), NOW + 10, NOW + 5)
    # No answer, and the agent started again: the same event, the same key.
    log = reader(root)
    again, _cut = log.read(packages(a="2"), NOW + 20, NOW + 5)
    assert again == first and len(first) == 1
    # One more change, while the first one waits.
    both, _cut = log.read(packages(a="3"), NOW + 30, NOW + 25)
    assert both[0] == first[0] and shown(both)[1] == ("upgrade", "a", "2", "3")
    log.commit()
    assert log.read(packages(a="3"), NOW + 40, NOW + 25) == ([], False)
    assert kept(root)["events"] == [] and not log.more


def test_a_commit_takes_only_what_was_sent(root):
    log = reader(root)
    log.read({}, NOW, NOW)
    log.read(packages(a="1"), NOW + 10, NOW + 5)
    late = log._sent
    log.commit()
    log.commit()
    log.read(packages(a="1", b="1"), NOW + 20, NOW + 15)
    log._sent = late
    log.commit()
    assert shown(kept(root)["events"]) == [("install", "b", None, "1")]


@pytest.mark.parametrize("limit", ["MAX_EVENTS", "MAX_EVENTS_BYTES"])
def test_a_message_takes_the_oldest_and_the_rest_follows(root, monkeypatch, limit):
    log = reader(root)
    log.read({}, NOW, NOW)
    sizes = {"MAX_EVENTS": 2, "MAX_EVENTS_BYTES": 700}
    monkeypatch.setattr(apk_events, limit, sizes[limit])
    many = packages(a="1", b="1", c="1")
    events, cut = log.read(many, NOW + 10, NOW + 5)
    assert cut and [e["name"] for e in events] == ["a", "b"]
    assert not log.more
    log.commit()
    assert log.more
    events, cut = log.read(many, NOW + 20, NOW + 5)
    assert not cut and [e["name"] for e in events] == ["c"]
    log.commit()
    assert not log.more


def test_events_no_server_takes(root, monkeypatch):
    monkeypatch.setattr(apk_events, "MAX_WAITING", 2)
    log = reader(root)
    log.read({}, NOW, NOW)
    events, _cut = log.read(packages(a="1", b="1", c="1"), NOW + 10, NOW + 5)
    assert [e["name"] for e in events] == ["b", "c"]


# --- The file -----------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "",
        "{",
        "[]",
        '{"version":2}',
        '{"version":1,"read_at":"x","changed_at":1,"packages":{},"events":[]}',
        '{"version":1,"read_at":1,"changed_at":1,"packages":[],"events":[]}',
        '{"version":1,"read_at":1,"changed_at":1,"packages":{"a":[1]},"events":[]}',
        '{"version":1,"read_at":1,"changed_at":1,"packages":{"a":["1"]},"events":[]}',
        '{"version":1,"read_at":1,"changed_at":1,"packages":{"a":[1,"b"]},"events":[]}',
        '{"version":1,"read_at":1,"changed_at":1,"packages":{"a":["1",2]},"events":[]}',
        '{"version":1,"read_at":1,"changed_at":1,"packages":{},"events":{}}',
        '{"version":1,"read_at":1,"changed_at":1,"packages":{},"events":[{"key":1}]}',
        '{"version":1,"read_at":1,"changed_at":1,"packages":{},"events":[{}]}',
    ],
)
def test_a_file_that_is_not_ours_starts_again(root, text):
    (root / "apk_events_state").write_text(text)
    log = reader(root)
    assert log.read(packages(a="1"), NOW, NOW) == ([], False)
    assert kept(root)["packages"] == {"a": ["1", "x86_64"]}
    assert os.stat(root / "apk_events_state").st_mode & 0o777 == 0o600


def test_a_file_that_cannot_be_kept_is_null(root, monkeypatch):
    def refuse(*args, **kwargs):
        raise OSError(28, "No space left on device")

    log = reader(root)
    log.read(packages(a="1"), NOW, NOW)
    with monkeypatch.context() as patch:
        patch.setattr(apk_events, "replace_file", refuse)
        assert log.read(packages(a="2"), NOW + 10, NOW + 5) == (None, False)
        log.commit()
        assert not log.more
    # Kept again: the change is still there to see.
    events, _cut = log.read(packages(a="2"), NOW + 20, NOW + 5)
    assert shown(events) == [("upgrade", "a", "1", "2")]
    with monkeypatch.context() as patch:
        patch.setattr(apk_events, "replace_file", refuse)
        log.commit()
    assert len(kept(root)["events"]) == 1


def test_a_file_there_and_unreadable_is_not_replaced(root, monkeypatch):
    log = reader(root)
    log.read(packages(a="1"), NOW, NOW)
    before = kept(root)
    monkeypatch.setattr(apt_state, "_read_file", lambda path, limit: None)
    assert log.read(packages(a="2"), NOW + 10, NOW + 5) == (None, False)
    assert kept(root) == before


def test_an_unexpected_error_is_null_and_loses_nothing(root, monkeypatch, capsys):
    log = reader(root)
    log.read(packages(a="1"), NOW, NOW)
    before = kept(root)

    def broken(*args):
        raise TypeError("what the list holds")

    with monkeypatch.context() as patch:
        patch.setattr(apk_events, "changes_between", broken)
        assert log.read(packages(a="2"), NOW + 10, NOW + 5) == (None, False)
    said = capsys.readouterr()
    lines = [x for x in (said.out + said.err).splitlines() if "apk_events" in x]
    assert len(lines) == 1 and "TypeError" in lines[0] and "holds" not in lines[0]
    assert kept(root) == before
    events, _cut = log.read(packages(a="2"), NOW + 20, NOW + 5)
    assert shown(events) == [("upgrade", "a", "1", "2")]
    with monkeypatch.context() as patch:
        patch.setattr(log, "_load", broken)
        log.commit()
    assert shown(kept(root)["events"]) == [("upgrade", "a", "1", "2")]


def test_a_kept_architecture_may_be_unknown(root):
    log = reader(root)
    log.read({"a": ("1", None)}, NOW, NOW)
    events, _cut = log.read({"a": ("2", None)}, NOW + 10, NOW + 5)
    assert shown(events) == [("upgrade", "a", "1", "2")] and events[0]["arch"] is None


def test_a_file_gone_before_the_answer(root):
    log = reader(root)
    log.read({}, NOW, NOW)
    log.read(packages(a="1"), NOW + 10, NOW + 5)
    os.unlink(root / "apk_events_state")
    log.commit()
    assert not (root / "apk_events_state").exists()


def test_the_dry_run_writes_nothing(root):
    reader(root).read(packages(a="1"), NOW, NOW)
    before = kept(root)
    events, _cut = reader(root, newest=True).read(packages(), NOW + 9, NOW + 5)
    assert shown(events) == [("remove", "a", "1", None)]
    assert kept(root) == before


# --- The worker ---------------------------------------------------------------

KEYS = {"apk": True, "apk_events": True}


@pytest.fixture
def host(tmp_path, monkeypatch):
    monkeypatch.setattr(package_state, "config_dir", lambda: str(tmp_path))
    monkeypatch.setattr(
        apk_state,
        "choice",
        lambda osr: ("apk", None) if osr["ID"] == "alpine" else None,
    )
    monkeypatch.setattr(apt_state, "apt_available", lambda: False)
    return tmp_path


def replayed(host, name):
    folder = host / name
    folder.mkdir()
    return apk_state_replay.replayed("apk3_container", folder)


def read(config):
    w = package_state.PackageStateWorker(lambda message: {})
    w.update(config, False)
    return w.message(config, False)


def test_history_in_the_payload(host):
    """Its first read; without the key, no field at all."""
    with replayed(host, "with"):
        payload = read(KEYS)
    assert payload["package_events"] == []
    assert payload["truncated"] == {"repositories": False, "package_events": False}
    with replayed(host, "without"):
        payload = read({"apk": True})
    assert "package_events" not in payload
    assert payload["truncated"] == {"repositories": False}


def test_the_worker_commits_on_stored_alone(host):
    log = package_state.apk_events_log()
    log.read({"gone": ("1-r0", "x86_64")}, 1, 1)
    sent, answers = [], [{"status": "ok"}, {"status": "ok", "package_events": "stored"}]

    def send(message):
        sent.append(message)
        return answers.pop(0) if answers else {"status": "ok"}

    w = package_state.PackageStateWorker(send)
    with replayed(host, "x"):
        w.update(KEYS, False)
        w.cycle(KEYS, False)
        count = len(sent[0]["package_events"])
        assert count == len(sent[0]["policy"]["rows"]) + 1
        # Between the read before and the installed list's own time.
        inputs = apk_state_replay.load_inputs("apk3_container")
        changed = inputs["files"][apk_state.INSTALLED]["mtime_ns"] // 10**9
        assert {(e["after"], e["time"]) for e in sent[0]["package_events"]} == {
            (dnf_state._iso(1), dnf_state._iso(changed))
        }
        with open(host / apk_events.STATE_FILE, encoding="utf-8") as f:
            assert json.load(f)["read_at"] == inputs["now"]
        # The same hash: never an unchanged ping while events wait.
        w.cycle({**KEYS, "apt_state_hash": sent[0]["hash"]}, False)
        assert sent[1]["package_events"] == sent[0]["package_events"]
        w.cycle(KEYS, False)
        assert sent[2]["package_events"] == []


def test_the_key_wakes_the_worker_once(host):
    with replayed(host, "x"):
        w = package_state.PackageStateWorker(lambda message: {})
        w.update({"apk": True}, False)
        w._wake.clear()
        w.update(KEYS, False)
        assert w._wake.is_set()
        w._wake.clear()
        w.update(KEYS, False)
        assert not w._wake.is_set()


def test_the_dry_run_shows_the_history(host):
    assert agent._DRY_RUN_CONFIG["apk_events"] is True
    with replayed(host, "x"):
        payload = package_state.dry_run_payload(False, KEYS)
    assert payload["package_events"] == []
    assert not (host / apk_events.STATE_FILE).exists()


def test_a_list_cut_in_a_record_moves_nothing(host):
    """Read while it is written: neither a false removal, nor a new kept list."""
    w = package_state.PackageStateWorker(lambda message: {})
    with replayed(host, "x"):
        w.update(KEYS, False)
        w.message(KEYS, False)
        with open(host / apk_events.STATE_FILE, "rb") as f:
            before = f.read()
        path = apt_state._path(apk_state.INSTALLED)
        st = os.stat(path)
        with open(path, "rb") as f:
            whole = f.read()
        last = whole.rindex(b"\nV:")
        with open(path, "wb") as f:
            f.write(whole[: last + 1])
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
        message = w.message(KEYS, False)
        assert message["status"] == "error" and message["reason"] == "apk_failed"
        with open(host / apk_events.STATE_FILE, "rb") as f:
            assert f.read() == before
