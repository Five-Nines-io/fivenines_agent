"""Tests for the digests of the machine id and the boot id."""

import gzip
import json
import sys
from unittest.mock import MagicMock, patch

import pytest

import fivenines_agent.agent as agent_module
from fivenines_agent import machine_identity
from fivenines_agent.machine_identity import get_machine_identity
from fivenines_agent.synchronizer import Synchronizer

# The contract's vectors, shared with the other implementation: literals,
# never recomputed here.
MACHINE_RAW = b"0123456789ABCDEF0123456789abcdef\n"
MACHINE_DIGEST = "8808804715966feb1181de66c6299d51d0e4cb6bdeb5b4424810891cd694834f"
BOOT_RAW = b"89abcdef-0123-4567-89ab-cdef01234567\n"
BOOT_DIGEST = "a15f9690ee4aa3c0b9f202e17a90e6b4e8f2d272faad37ea547eade989c664ba"

OTHER_RAW = b"fedcba9876543210fedcba9876543210\n"


class Files:
    """The three files, under tmp_path."""

    def __init__(self, directory):
        self.etc = directory / "etc-machine-id"
        self.dbus = directory / "dbus-machine-id"
        self.boot = directory / "boot_id"


@pytest.fixture
def files(tmp_path, monkeypatch):
    found = Files(tmp_path)
    monkeypatch.setattr(
        machine_identity, "MACHINE_ID_PATHS", (str(found.etc), str(found.dbus))
    )
    monkeypatch.setattr(machine_identity, "BOOT_ID_PATHS", (str(found.boot),))
    monkeypatch.setattr(machine_identity, "os_family", lambda: "linux")
    monkeypatch.setenv("LOG_LEVEL", "debug")
    return found


def test_the_files_read_are_the_contracts():
    assert machine_identity.MACHINE_ID_PATHS == (
        "/etc/machine-id",
        "/var/lib/dbus/machine-id",
    )
    assert machine_identity.BOOT_ID_PATHS == ("/proc/sys/kernel/random/boot_id",)


def test_the_contracts_vectors(files, capsys):
    files.etc.write_bytes(MACHINE_RAW)
    files.dbus.write_bytes(OTHER_RAW)
    files.boot.write_bytes(BOOT_RAW)
    assert get_machine_identity() == {
        "machine_digest": MACHINE_DIGEST,
        "boot_digest": BOOT_DIGEST,
    }
    assert capsys.readouterr().out == ""


def test_the_second_file_is_read_when_the_first_does_not_exist(files, capsys):
    files.dbus.write_bytes(MACHINE_RAW)
    files.boot.write_bytes(BOOT_RAW)
    assert get_machine_identity() == {
        "machine_digest": MACHINE_DIGEST,
        "boot_digest": BOOT_DIGEST,
    }
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"\n",
        b"uninitialized\n",
        b"0" * 32,
        b"00000000-0000-0000-0000-000000000000\n",
        b"0123456789abcdef0123456789abcde\n",
        b"0123456789abcdef0123456789abcdef0\n",
        b"0123456789abcdef0123456789abcdeg\n",
        b"0123456789abcdef\n0123456789abcdef\n",
        b"0123456789abcdef0123456789abcde\xff\n",
        b"0123456789abcdef0123456789abcdef" + b"\n" * machine_identity.MAX_BYTES,
    ],
)
def test_a_bad_first_file_never_moves_on_to_the_second(files, capsys, content):
    files.etc.write_bytes(content)
    files.dbus.write_bytes(OTHER_RAW)
    files.boot.write_bytes(BOOT_RAW)
    assert get_machine_identity() == {"boot_digest": BOOT_DIGEST}
    (line,) = capsys.readouterr().out.splitlines()
    assert "no machine_digest" in line and str(files.etc) in line
    assert "0123456789abcde" not in line and "uninitialized" not in line


def test_an_unreadable_first_file_never_moves_on_to_the_second(
    files, monkeypatch, capsys
):
    # Raised, not chmod'ed: root reads a 0000 file.
    real = machine_identity._read_bounded

    def read(path, max_bytes, nofollow=True):
        if path == str(files.etc):
            raise PermissionError(13, "Permission denied", path)
        return real(path, max_bytes, nofollow=nofollow)

    monkeypatch.setattr(machine_identity, "_read_bounded", read)
    files.dbus.write_bytes(OTHER_RAW)
    files.boot.write_bytes(BOOT_RAW)
    assert get_machine_identity() == {"boot_digest": BOOT_DIGEST}
    (line,) = capsys.readouterr().out.splitlines()
    assert f"no machine_digest ({files.etc}: Permission denied)" in line


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need a privilege")
def test_a_first_file_that_is_a_link_is_followed(files, tmp_path):
    target = tmp_path / "elsewhere"
    target.write_bytes(MACHINE_RAW)
    files.etc.symlink_to(target)
    assert get_machine_identity() == {"machine_digest": MACHINE_DIGEST}


def test_an_all_zeros_boot_id_gives_no_digest(files, capsys):
    files.etc.write_bytes(MACHINE_RAW)
    files.boot.write_bytes(b"00000000-0000-0000-0000-000000000000\n")
    assert get_machine_identity() == {"machine_digest": MACHINE_DIGEST}
    (line,) = capsys.readouterr().out.splitlines()
    assert "no boot_digest" in line and "machine_digest" not in line


def test_no_file_at_all_is_no_field_and_one_line(files, capsys):
    assert get_machine_identity() is None
    (line,) = capsys.readouterr().out.splitlines()
    assert "no machine_digest" in line and "no boot_digest" in line
    assert "no such file" in line


@pytest.mark.parametrize("family", ["windows", "darwin"])
def test_other_systems_look_for_no_file(files, monkeypatch, capsys, family):
    monkeypatch.setattr(machine_identity, "os_family", lambda: family)
    read = MagicMock()
    monkeypatch.setattr(machine_identity, "_read_bounded", read)
    assert get_machine_identity() is None
    read.assert_not_called()
    assert capsys.readouterr().out == ""


def test_an_unexpected_failure_costs_the_field_alone(files, monkeypatch, capsys):
    secret = MACHINE_RAW.decode("ascii").strip()
    monkeypatch.setattr(
        machine_identity, "_read_bounded", MagicMock(side_effect=RuntimeError(secret))
    )
    assert get_machine_identity() is None
    (line,) = capsys.readouterr().out.splitlines()
    assert "RuntimeError" in line and secret not in line


# --- in the agent ------------------------------------------------------------


def _construct(tmp_path):
    """An Agent whose synchronizer is a real one, never started."""
    (tmp_path / "TOKEN").write_text("token\n")
    perms = MagicMock()
    perms.get_all.return_value = {}
    perms.get_reasons.return_value = {}
    perms.refresh_due.return_value = False
    with patch.object(agent_module, "setup_signals"), patch.object(
        agent_module, "get_permissions", return_value=perms
    ), patch.object(agent_module, "print_capabilities_banner"), patch.object(
        agent_module, "CONFIG_DIR", str(tmp_path)
    ), patch.object(
        agent_module, "dry_run", return_value=False
    ), patch.object(
        Synchronizer, "start"
    ), patch.object(
        agent_module, "get_machine_id", return_value="machine"
    ), patch.object(
        agent_module, "PackageStateWorker"
    ), patch.object(
        agent_module, "WindowsUpdateWorker"
    ), patch.object(
        agent_module, "LogUploader"
    ), patch.object(
        agent_module, "ImageInventoryUploader"
    ):
        return agent_module.Agent()


def _get_config_body(agent):
    with patch.object(Synchronizer, "_post", return_value=None) as post:
        agent.synchronizer._fetch_config_once()
    endpoint, body = post.call_args.args[:2]
    assert endpoint == "/collect" and body["get_config"] is True
    return body


def _tick_payload(agent):
    """The payload one enabled tick queues, as the server reads it."""
    queued = []
    agent.queue = MagicMock()
    agent.queue.put.side_effect = queued.append
    agent.synchronizer = MagicMock()
    agent.synchronizer.get_config.return_value = {"enabled": True, "interval": 60}
    agent._wait_interval = lambda _t: agent_module.exit_event.set()
    agent_module.exit_event.clear()
    try:
        with patch.object(agent_module, "systemd_watchdog", None), patch.object(
            agent_module, "dry_run", return_value=False
        ), patch.object(agent_module, "collect_metrics"), patch.object(
            agent_module, "packages_sync"
        ), patch.object(
            agent_module, "systemd_inventory_sync"
        ), pytest.raises(
            SystemExit
        ):
            agent.run()
    finally:
        agent_module.exit_event.clear()
    return json.loads(gzip.decompress(queued[0].body))


def test_the_field_goes_with_the_get_config_and_every_tick(files, tmp_path, capsys):
    files.etc.write_bytes(MACHINE_RAW)
    files.boot.write_bytes(BOOT_RAW)
    agent = _construct(tmp_path)
    # Read once: what the files say later changes nothing.
    files.etc.write_bytes(OTHER_RAW)
    files.boot.unlink()

    body = _get_config_body(agent)
    tick = _tick_payload(agent)
    expected = {"machine_digest": MACHINE_DIGEST, "boot_digest": BOOT_DIGEST}
    for payload in (body, tick):
        assert payload["machine_identity"] == expected
        assert payload["machine_id"] == "machine"

    # LOG_LEVEL is debug, so the log holds the full payload dump too.
    log = capsys.readouterr().out
    assert MACHINE_DIGEST in log
    for text in (json.dumps(body), json.dumps(tick), log):
        for raw in (MACHINE_RAW, BOOT_RAW):
            value = raw.decode("ascii").strip().lower()
            assert value not in text.lower()
            assert value.replace("-", "") not in text.lower()


def test_the_agent_starts_without_the_files(files, tmp_path):
    agent = _construct(tmp_path)
    assert "machine_identity" not in agent.static_data
    assert "machine_identity" not in _get_config_body(agent)
    assert "machine_identity" not in _tick_payload(agent)
