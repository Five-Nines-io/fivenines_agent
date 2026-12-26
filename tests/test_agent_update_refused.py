"""What becomes of `update_request` when the server refuses the agent: the
real loop, Synchronizer, UpdateRequest and UserUpdater; only the connection
to the server, the clock of the user updater and its process are stand-ins."""

import json
from unittest.mock import MagicMock, patch

import pytest

from fivenines_agent import agent_update
from fivenines_agent.agent_update import UpdateRequest, UserUpdater
from fivenines_agent.package_state import PackageStateWorker
from fivenines_agent.synchronizer import QueuedPayload, Synchronizer
from tests.test_agent_update_wiring import make_agent, run_one_tick
from tests.test_synchronizer_single_flight import _stdout_nobody_reads as stdout_lines

ASKED = "version=9.9.9\nretry=\n"
OPTIONS = {"timeout": 5, "retry": 1, "retry_interval": 0}


class _Answer:
    def __init__(self, status, body):
        self.status = status
        self._body = body

    def read(self, *_args):
        if isinstance(self._body, Exception):
            raise self._body
        return self._body

    def isclosed(self):
        return True

    def getheader(self, _name, default=None):
        return default


class _Connection:
    def __init__(self, host):
        self._host = host

    def request(self, *_args, **_kwargs):
        pass

    def getresponse(self):
        self._host.asked += 1
        answer = self._host.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return _Answer(*answer)

    def close(self):
        pass


def _config(**config):
    return 200, json.dumps({"config": config}).encode()


ASKS = _config(enabled=True, agent_update={"version": "9.9.9"})
UNAUTHORIZED = (401, b'{"error": "x"}')
PAYMENT = (402, b'{"error": "x"}')


class Host:
    """One host: its directory outlives the agents started on it."""

    def __init__(self, directory):
        self.directory = directory
        self.request = directory / "update_request"
        self.now = 1000.0
        self.updater_starts = 0
        self.updater_runs = False
        self.start_agent()

    def start_agent(self):
        self.answers = []
        self.sync = Synchronizer("t", MagicMock())
        self.sync.config["request_options"] = dict(OPTIONS)
        self.sync.get_conn = lambda: _Connection(self)
        self.agent = make_agent({})
        self.agent.synchronizer.get_config.side_effect = self.sync.get_config
        self.agent.synchronizer.with_config.side_effect = self.sync.with_config
        self.agent.update_request = UpdateRequest("1.0.0", str(self.directory))
        self.sync.before_install = self.agent.update_request.withdraw
        self.agent.user_updater = UserUpdater(
            str(self.directory), str(self.request), clock=lambda: self.now
        )

    def popen(self, *_args, **_kwargs):
        self.updater_starts += 1
        child = MagicMock()
        child.poll.side_effect = lambda: None if self.updater_runs else 0
        return child

    def send(self, *answers, payload=None):
        """One send to /collect, its attempts answered in turn."""
        self.answered(
            answers, self.sync.send_metrics, payload or QueuedPayload(b"blob", 1.0)
        )

    def answered(self, answers, call, *args):
        """`call`, which must ask the server for these answers and no other."""
        self.sync._discard_conn()
        self.answers, self.asked = list(answers), 0
        call(*args)
        assert self.asked == len(answers)

    def refuse(self, times):
        for _ in range(times):
            self.send(UNAUTHORIZED)

    def loop(self, passes=1, answers=()):
        """Passes of the loop; `answers` for its own fetches (no config yet)."""
        self.answered(answers, lambda: [self.a_pass() for _ in range(passes)])

    def a_pass(self):
        run_one_tick(self.agent)
        self.sync._discard_conn()


@pytest.fixture
def host(tmp_path, monkeypatch):
    host = Host(tmp_path)
    monkeypatch.setattr(agent_update.subprocess, "Popen", host.popen)
    with patch("fivenines_agent.agent.dry_run", return_value=False), patch(
        "fivenines_agent.agent.collect_metrics"
    ) as host.collect, patch("fivenines_agent.agent.packages_sync"), patch(
        "fivenines_agent.agent.systemd_inventory_sync", return_value=True
    ), patch(
        "fivenines_agent.agent.updater_status", return_value=None
    ):
        yield host


def _asked(host):
    host.send(ASKS)
    host.loop()
    assert host.request.read_text() == ASKED
    assert host.updater_starts == 1


@pytest.mark.parametrize("refusal", [UNAUTHORIZED, PAYMENT])
@pytest.mark.parametrize("enabled", [True, False])
def test_three_refusals_in_a_row_remove_the_request(host, refusal, enabled):
    host.send(_config(enabled=enabled, agent_update={"version": "9.9.9"}))
    host.loop()
    for _ in range(2):
        host.send(refusal)
    host.loop()
    assert host.request.read_text() == ASKED
    host.send(refusal)
    # Gone at the next pass, and it stays gone.
    host.loop()
    assert not host.request.exists()
    host.send(refusal)
    host.loop(2)
    assert not host.request.exists()


@pytest.mark.parametrize("stopping", [False, True])
def test_the_third_refusal_removes_the_request_itself(host, stopping):
    """No pass of the loop is needed, and a stop does not hold it back."""
    _asked(host)
    host.agent.update_request._stopping = lambda: stopping
    host.refuse(2)
    assert host.request.exists()
    host.refuse(1)
    assert not host.request.exists()


def test_a_removal_that_raises_still_leaves_a_config_that_asks_for_nothing(
    host, capsys
):
    _asked(host)
    with patch("fivenines_agent.agent_update._remove", side_effect=MemoryError):
        host.refuse(3)
    assert host.sync.config["agent_update"] is None
    assert "before_install: MemoryError" in capsys.readouterr().out
    host.loop()
    assert not host.request.exists()


def test_the_lines_of_the_third_refusal_wait_for_the_lock(host, monkeypatch):
    """A stdout nobody reads would hold every thread that wants the lock."""
    _asked(host)
    lines = stdout_lines(monkeypatch, host.sync)
    with patch("fivenines_agent.agent_update._remove", side_effect=MemoryError):
        host.refuse(3)
    assert ("Synchronizer Error: before_install: MemoryError", False) in lines
    assert not any(held for _line, held in lines)


class _Stdout:
    """What the agent writes, one word a line; what was done by then."""

    def __init__(self, host, monkeypatch):
        self.host, self.seen, self.done = host, [], []
        monkeypatch.setattr("sys.stdout", self)

    def write(self, text):
        for word in ("HTTP 40", "HTTP 500", "unreachable", "Retrying", "refused by"):
            if word in text:
                sync = self.host.sync
                self.seen.append(word)
                self.done.append(
                    (self.host.asked, sync._refusals, sync.config["agent_update"])
                )

    def flush(self):
        pass


@pytest.mark.parametrize("refusal", [UNAUTHORIZED, PAYMENT])
@pytest.mark.parametrize("retry", [1, 3])
def test_a_refusal_is_counted_before_any_line_about_it(
    host, monkeypatch, retry, refusal
):
    """And what the third one brings is done."""
    _asked(host)
    host.refuse(2)
    host.sync.config["request_options"] = {**OPTIONS, "retry": retry}
    stdout = _Stdout(host, monkeypatch)
    host.send(*[refusal] * retry)
    assert stdout.seen == ["HTTP 40", "Retrying"] * retry + ["refused by"]
    assert set(stdout.done) == {(retry, 3, None)}


# A kept connection that breaks is made again first, at no attempt's cost.
@pytest.mark.parametrize(
    "word, first, last",
    [
        ("HTTP 500", (500, b"x"), [(500, b"x")]),
        ("unreachable", OSError("unreachable"), [OSError("unreachable")] * 2),
    ],
)
def test_another_failures_lines_come_at_once_unless_a_refusal_came_before(
    host, monkeypatch, word, first, last
):
    """In the same send. Every line comes in the order of what it tells."""
    _asked(host)
    host.sync.config["request_options"] = {**OPTIONS, "retry": 3}
    stdout, rested = _Stdout(host, monkeypatch), []
    host.sync._rest = lambda _seconds: rested.append(len(stdout.seen))
    host.send(first, UNAUTHORIZED, *last)
    lines = [word, "Retrying", "HTTP 40", "Retrying", word, "Retrying"]
    assert stdout.seen == lines
    assert rested == [2, 2, 2]


def test_a_config_without_enabled_is_followed_until_the_file_is_gone(host):
    _asked(host)
    with patch("fivenines_agent.agent_update._remove", return_value=False):
        host.send(_config(interval=60))
        assert host.request.exists()
    host.loop(1, [OSError("unreachable")])
    assert not host.request.exists()


def test_a_config_that_asks_again_in_the_same_words_is_followed(host):
    _asked(host)
    host.refuse(3)
    host.loop()
    host.now += agent_update.USER_UPDATER_RECHECK
    host.loop()
    assert not host.request.exists() and host.updater_starts == 1
    host.send(ASKS)
    host.loop()
    assert host.request.read_text() == ASKED
    assert host.updater_starts == 2


def test_a_config_starts_the_count_again(host):
    _asked(host)
    host.refuse(2)
    host.send(ASKS)
    host.refuse(2)
    host.loop()
    assert host.request.exists()
    host.refuse(1)
    host.loop()
    assert not host.request.exists()


def test_an_agent_started_again_counts_three_of_its_own(host):
    _asked(host)
    host.refuse(2)
    host.start_agent()
    host.loop(2, [UNAUTHORIZED] * 2)
    assert host.request.read_text() == ASKED
    host.loop(1, [UNAUTHORIZED])
    assert not host.request.exists()
    host.loop(2, [UNAUTHORIZED] * 2)
    assert not host.request.exists()
    assert host.updater_starts == 1
    host.loop(1, [ASKS])
    assert host.request.read_text() == ASKED
    assert host.updater_starts == 2


def test_an_agent_started_after_the_removal_does_not_write_it_again(host):
    _asked(host)
    host.refuse(3)
    host.loop()
    host.start_agent()
    host.loop(5, [UNAUTHORIZED] * 5)
    assert not host.request.exists()
    assert host.updater_starts == 1


def test_a_send_is_one_refusal_whatever_its_attempts(host):
    _asked(host)
    host.sync.config["request_options"]["retry"] = 3
    host.send(*[UNAUTHORIZED] * 3)
    host.send(*[UNAUTHORIZED] * 3)
    host.loop()
    assert host.request.exists()
    # The last attempt alone tells how a send ended.
    host.send(UNAUTHORIZED, UNAUTHORIZED, (500, b"down"))
    # On a kept connection a reset is first taken for a stale one: sent again.
    host.send(UNAUTHORIZED, UNAUTHORIZED, OSError("stale"), OSError("reset"))
    host.loop()
    assert host.request.exists()
    host.send((500, b"down"), (403, b"no"), UNAUTHORIZED)
    host.loop()
    assert not host.request.exists()


@pytest.mark.parametrize(
    "other",
    [
        (500, b"down"),
        (403, b"no"),
        OSError("unreachable"),
        (200, b'{"status": "ok"}'),
        (200, b"null"),
    ],
)
def test_other_failures_neither_count_nor_start_the_count_again(host, other):
    _asked(host)
    host.send(other)
    host.send(other)
    host.send(other)
    host.refuse(2)
    host.loop()
    assert host.request.exists()
    host.send(other)
    host.refuse(1)
    host.loop()
    assert not host.request.exists()


def test_a_refusal_counts_from_its_status_even_if_its_body_breaks(host):
    _asked(host)
    for _ in range(3):
        host.send((401, OSError("cut")))
    host.loop()
    assert not host.request.exists()


def test_a_config_fetch_counts_like_a_payload(host):
    _asked(host)
    for _ in range(3):
        host.send(UNAUTHORIZED, payload={"get_config": True})
    host.loop()
    assert not host.request.exists()


def test_a_refusal_on_another_endpoint_does_not_count(host):
    _asked(host)
    for _ in range(3):
        host.answered([PAYMENT], host.sync.send_image_packages, {"image": "x"})
    host.loop()
    assert host.request.exists()
    host.refuse(2)
    host.answered([PAYMENT], host.sync.send_image_packages, {"image": "x"})
    host.loop()
    assert host.request.exists()


@pytest.mark.parametrize(
    "config",
    [
        {"interval": 60},
        {"interval": 60, "agent_update": {"version": "9.9.9"}},
        {"enabled": None, "agent_update": {"version": "9.9.9"}},
    ],
)
def test_a_config_of_the_server_without_enabled_asks_for_nothing(host, config):
    _asked(host)
    host.send(_config(**config))
    host.loop(1, [_config(**config)])
    assert not host.request.exists()


def test_before_any_answer_the_request_stays_and_starts_nothing(host):
    host.request.write_bytes(ASKED.encode())
    host.loop(3, [OSError("unreachable")] * 3)
    host.now += agent_update.USER_UPDATER_RECHECK
    host.loop(1, [(500, b"down")])
    assert host.request.read_text() == ASKED
    assert host.updater_starts == 0
    # The first config that asks for it, in the words already on disk.
    host.loop(1, [ASKS])
    assert host.request.read_text() == ASKED
    assert host.updater_starts == 1
    host.loop(2)
    assert host.updater_starts == 1


def test_an_unfinished_install_is_taken_up_before_any_answer(host):
    (host.directory / "updater").mkdir()
    (host.directory / "updater" / "journal").write_text("phase=switching\n")
    host.loop(1, [OSError("unreachable")])
    assert host.updater_starts == 1


def test_an_unfinished_install_goes_on_after_the_third_refusal(host):
    host.updater_runs = True
    _asked(host)
    (host.directory / "updater").mkdir()
    (host.directory / "updater" / "journal").write_text("phase=switching\n")
    host.now += agent_update.USER_UPDATER_RECHECK
    host.loop()
    host.refuse(3)
    host.loop()
    assert not host.request.exists()
    host.updater_runs = False
    host.now += agent_update.USER_UPDATER_GAP
    host.loop()
    assert host.updater_starts == 2


def test_a_request_still_there_after_the_third_refusal_starts_nothing(host):
    """The updater wanted for it had not started yet: it is not started."""
    _asked(host)
    host.updater_runs = True
    host.now += agent_update.USER_UPDATER_GAP
    host.send(_config(enabled=True, agent_update={"version": "9.9.9", "retry": "a"}))
    host.agent.user_updater._child = host.popen()
    starts = host.updater_starts
    host.loop()
    assert host.updater_starts == starts
    host.updater_runs = False
    with patch("fivenines_agent.agent_update._remove", return_value=False):
        host.refuse(3)
        host.loop()
        assert host.request.exists()
        host.now += agent_update.USER_UPDATER_RECHECK
        host.loop()
    assert host.updater_starts == starts
    host.loop()
    assert not host.request.exists()


def test_a_file_that_holds_another_request_starts_nothing(host):
    _asked(host)
    host.now += agent_update.USER_UPDATER_RECHECK
    with patch(
        "fivenines_agent.agent_update.replace_file", side_effect=OSError("full")
    ), patch("fivenines_agent.agent_update._remove", return_value=False):
        host.send(_config(enabled=True, agent_update={"version": "9.9.10"}))
        host.loop(2)
    assert host.request.read_text() == ASKED
    assert host.updater_starts == 1
    # Asked for again, it is work again.
    host.send(ASKS)
    host.loop()
    assert host.updater_starts == 2
    host.now += agent_update.USER_UPDATER_GAP
    host.send(_config(enabled=True, agent_update={"version": "9.9.10"}))
    host.loop()
    assert host.request.read_text() == "version=9.9.10\nretry=\n"
    assert host.updater_starts == 3


def test_an_unfinished_install_waits_while_the_file_holds_another_request(host):
    _asked(host)
    (host.directory / "updater").mkdir()
    (host.directory / "updater" / "journal").write_text("phase=switching\n")
    host.now += agent_update.USER_UPDATER_RECHECK
    with patch("fivenines_agent.agent_update._remove", return_value=False):
        host.refuse(3)
        host.loop(2)
    assert host.request.exists()
    assert host.updater_starts == 1
    host.loop()
    assert not host.request.exists()
    assert host.updater_starts == 2


def test_an_unfinished_install_is_taken_up_when_there_is_no_file(host):
    (host.directory / "updater").mkdir()
    (host.directory / "updater" / "journal").write_text("phase=switching\n")
    host.send(ASKS)
    with patch(
        "fivenines_agent.agent_update.replace_file", side_effect=OSError("full")
    ):
        host.loop()
    assert not host.request.exists()
    assert host.updater_starts == 1


def test_the_request_follows_the_config_before_the_permissions_are_probed(host):
    seen = []
    host.send(ASKS)
    with patch.object(
        host.agent,
        "_apply_config_driven_refresh",
        side_effect=lambda _config: seen.append(host.request.exists()),
    ):
        host.loop()
    assert seen == [True]


def test_a_server_that_never_sends_the_key_asks_for_nothing_as_before(host):
    """No key means no request, refused or not."""
    host.request.write_bytes(ASKED.encode())
    host.send(_config(enabled=True, interval=60))
    host.loop()
    assert not host.request.exists()
    host.refuse(3)
    host.loop()
    assert not host.request.exists()
    assert host.updater_starts == 0


def test_the_third_refusal_changes_nothing_else_of_the_config(host):
    sent = {
        "enabled": True,
        "interval": 60,
        "cpu": True,
        "apt": True,
        "packages": {"scan": True},
        "systemd": {"scan": True},
        "mqtt": [{"broker_id": 1}],
        "permissions_recheck_token": "x",
        "agent_update": {"version": "9.9.9"},
    }
    host.send(_config(**sent))
    with patch("fivenines_agent.agent.mqtt_metrics", return_value=None):
        host.loop()
        host.refuse(2)
        before = host.sync.config
        host.refuse(1)
        after = host.sync.config
        host.loop()
    assert set(after) == set(before)
    # The very same objects, for every reader of a part of it.
    assert [k for k in after if after[k] is not before[k]] == ["agent_update"]
    assert host.collect.call_count == 2
    host.agent.permissions.force_refresh.assert_not_called()
    worker = PackageStateWorker(MagicMock())
    worker.update(before, True)
    worker._wake.clear()
    worker.update(after, True)
    assert not worker._wake.is_set()
