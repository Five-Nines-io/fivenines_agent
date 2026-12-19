"""Tests for sudo_refusals: ask sudo only what mails nothing, and never twice.

On Debian/Ubuntu (stock `Defaults mail_badpass`) every `sudo -n` that sudo
refuses mails root, and the capability probes used to repeat each refused call
every one to five minutes. These tests pin the fix: a question about the
account (`sudo -n -v`, or `sudo -n -l` for an admin-group member) decides first
whether it can use sudo without a password at all, a command sudoers does not
list (or lists only with a password) is never run, and a refusal -- kept in the
config directory across restarts -- is asked again only once the sudo policy
fingerprint changes, a recheck resets it, or its retry interval has passed.
"""

import json
import os
import stat
import subprocess
import sys
from unittest.mock import MagicMock, patch

import pytest

from fivenines_agent import sudo_refusals
from fivenines_agent.sudo_refusals import GATE, SudoRefusals
from fivenines_agent.sudo_refusals import _in_admin_group as real_in_admin_group

REFUSED = "sudo: a password is required"
NOT_KNOWN = "Sorry, user norule may not run sudo on box."
FP = "fingerprint-1"
OTHER_FP = "fingerprint-2"

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes/FIFOs")


class _Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now


@pytest.fixture
def policy(tmp_path, monkeypatch):
    """A sudoers file, a group file and a sudoers.d directory of our own."""
    sudoers = tmp_path / "sudoers"
    group = tmp_path / "group"
    sudoers_d = tmp_path / "sudoers.d"
    sudoers.write_text("root ALL=(ALL) ALL\n")
    group.write_text("sudo:x:27:\n")
    sudoers_d.mkdir()
    (sudoers_d / "README").write_text("#\n")
    monkeypatch.setattr(sudo_refusals, "POLICY_FILES", (str(sudoers), str(group)))
    monkeypatch.setattr(sudo_refusals, "POLICY_DIR", str(sudoers_d))
    return tmp_path


def _state_file():
    return os.path.join(os.environ["CONFIG_DIR"], sudo_refusals.STATE_FILE)


def _completed(returncode=0, stdout=b"", stderr=b""):
    result = MagicMock(returncode=returncode)
    result.stdout = stdout
    result.stderr = stderr
    return result


# --- refusal_line ---


def test_refusal_line_none_on_success():
    assert sudo_refusals.refusal_line(0, REFUSED) is None


def test_refusal_line_is_the_refusal_not_the_warning_before_it():
    """sudo warns first on a host whose name does not resolve."""
    stderr = "sudo: unable to resolve host box: Name or service not known\n" + REFUSED
    assert sudo_refusals.refusal_line(1, stderr) == REFUSED


def test_refusal_line_none_when_the_command_failed_on_its_own():
    """fail2ban-client with fail2ban stopped: sudo ran it, it failed."""
    assert sudo_refusals.refusal_line(255, "Failed to access socket path") is None


def test_refusal_line_needs_sudo_to_say_it():
    """The command quoting the words is not sudo refusing it."""
    assert sudo_refusals.refusal_line(1, "error: a password is required") is None
    assert sudo_refusals.refusal_line(1, "sudo: unable to resolve host box") is None


# --- policy_fingerprint ---


def test_fingerprint_stable_while_nothing_changes(policy):
    assert sudo_refusals.policy_fingerprint() == sudo_refusals.policy_fingerprint()


@pytest.mark.parametrize(
    "change",
    [
        "add_rule_file",
        "edit_rule_file",
        "touch_rule_file",
        "edit_sudoers",
        "edit_group",
        "remove_rule_file",
    ],
)
def test_fingerprint_changes_with_the_policy(policy, change):
    rule = policy / "sudoers.d" / "fivenines"
    if change != "add_rule_file":
        rule.write_text("fivenines ALL=(ALL) NOPASSWD: /usr/sbin/smartctl\n")
    before = sudo_refusals.policy_fingerprint()
    if change == "add_rule_file":
        rule.write_text("fivenines ALL=(ALL) NOPASSWD: /usr/sbin/smartctl\n")
    elif change == "edit_rule_file":
        rule.write_text("fivenines ALL=(ALL) NOPASSWD: /sbin/mdadm\n")
    elif change == "touch_rule_file":
        # Same content, later modification time.
        st = rule.stat()
        os.utime(rule, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))
    elif change == "edit_sudoers":
        (policy / "sudoers").write_text("root ALL=(ALL) ALL\n#includedir x\n")
    elif change == "edit_group":
        (policy / "group").write_text("sudo:x:27:fivenines\n")
    else:
        rule.unlink()
    assert sudo_refusals.policy_fingerprint() != before


def test_fingerprint_counts_the_change_time():
    """chmod moves only the change time: a 0640 rule sudo ignored, then fixed
    to 0440, must read as a policy change."""
    stat_before = MagicMock(st_ino=1, st_size=10, st_mtime_ns=5, st_ctime_ns=5)
    chmodded = MagicMock(st_ino=1, st_size=10, st_mtime_ns=5, st_ctime_ns=6)
    with patch.object(sudo_refusals.os, "stat", side_effect=[stat_before, chmodded]):
        assert sudo_refusals._stat_key("/etc/sudoers.d/x") != sudo_refusals._stat_key(
            "/etc/sudoers.d/x"
        )


def test_fingerprint_unreadable_directory_still_fingerprints(monkeypatch, tmp_path):
    """RHEL's 0750 sudoers.d cannot be listed: its own stat still counts."""
    sudoers_d = tmp_path / "sudoers.d"
    sudoers_d.mkdir()
    monkeypatch.setattr(sudo_refusals, "POLICY_FILES", ())
    monkeypatch.setattr(sudo_refusals, "POLICY_DIR", str(sudoers_d))
    with patch.object(sudo_refusals.os, "listdir", side_effect=PermissionError):
        stats = sudo_refusals._policy_stats()
    assert len(stats) == 1
    assert stats[0][0] == str(sudoers_d)
    assert len(stats[0]) == 5


def test_fingerprint_missing_file_is_its_errno(monkeypatch, tmp_path):
    missing = str(tmp_path / "nope")
    monkeypatch.setattr(sudo_refusals, "POLICY_FILES", (missing,))
    monkeypatch.setattr(sudo_refusals, "POLICY_DIR", str(tmp_path / "nodir"))
    assert sudo_refusals._policy_stats()[0] == (missing, 2)


# --- SudoRefusals ---


def test_recall_none_until_a_refusal_is_remembered():
    refusals = SudoRefusals(clock=_Clock())
    assert refusals.recall(("wg",), 60, FP) is None
    refusals.remember(("wg",), None, FP)
    assert refusals.recall(("wg",), 60, FP) is None


def test_a_refusal_holds_while_nothing_changes():
    clock = _Clock()
    refusals = SudoRefusals(clock=clock)
    refusals.remember(("smartctl", "--version"), REFUSED, FP)
    clock.now += 3599
    assert refusals.recall(("smartctl", "--version"), 3600, FP) == REFUSED
    # Another command is its own key.
    assert refusals.recall(("mdadm", "--version"), 3600, FP) is None


def test_a_refusal_ends_when_its_retry_interval_has_passed():
    clock = _Clock()
    refusals = SudoRefusals(clock=clock)
    refusals.remember(("smartctl",), "refused", FP)
    clock.now += 3600
    assert refusals.recall(("smartctl",), 3600, FP) is None
    # Dropped: it does not come back on the next call either.
    assert refusals.recall(("smartctl",), 3600, FP) is None


def test_a_clock_that_went_back_retries():
    """Wall-clock times outlive the process; a clock stepped back must not
    hold a refusal until it catches up."""
    clock = _Clock()
    refusals = SudoRefusals(clock=clock)
    refusals.remember(("smartctl",), "refused", FP)
    clock.now -= 60
    assert refusals.recall(("smartctl",), 3600, FP) is None


def test_no_retry_interval_never_retries_on_time_alone():
    """A feature that is not enabled: no daily retry, only a policy change."""
    clock = _Clock()
    refusals = SudoRefusals(clock=clock)
    refusals.remember(("fail2ban-client", "status"), "refused", FP)
    clock.now += 10 * 365 * 86400
    assert refusals.recall(("fail2ban-client", "status"), None, FP) == "refused"


def test_a_refusal_ends_when_the_policy_changes():
    refusals = SudoRefusals(clock=_Clock())
    refusals.remember(("smartctl",), "refused", FP)
    assert refusals.recall(("smartctl",), None, OTHER_FP) is None
    assert refusals.recall(("smartctl",), None, FP) is None


def test_passed_holds_under_the_same_policy_only():
    refusals = SudoRefusals(clock=_Clock())
    assert refusals.passed(GATE, FP) is None
    refusals.remember(GATE, None, FP)
    assert refusals.passed(GATE, FP) == ""
    refusals.remember(GATE, None, FP, "User x may run the following commands")
    assert refusals.passed(GATE, FP) == "User x may run the following commands"
    assert refusals.passed(GATE, OTHER_FP) is None
    # A refusal ends the pass.
    refusals.remember(GATE, REFUSED, FP)
    assert refusals.passed(GATE, FP) is None


def test_allowed_after_a_refusal_drops_it():
    refusals = SudoRefusals(clock=_Clock())
    refusals.remember(("smartctl",), "refused", FP)
    refusals.remember(("smartctl",), None, OTHER_FP)
    assert refusals.recall(("smartctl",), None, FP) is None
    with open(_state_file()) as f:
        assert json.load(f) == []


def test_reset_forgets_every_answer():
    refusals = SudoRefusals(clock=_Clock())
    refusals.remember(("smartctl",), "refused", FP)
    refusals.remember(GATE, None, FP)
    refusals.reset()
    assert refusals.recall(("smartctl",), None, FP) is None
    assert refusals.passed(GATE, FP) is None
    # Persisted too: a restart after a recheck does not bring it back.
    assert SudoRefusals().recall(("smartctl",), None, FP) is None


def test_module_reset_resets_the_process_memory():
    sudo_refusals._refusals.remember(("smartctl",), "refused", FP)
    sudo_refusals.reset()
    assert sudo_refusals._refusals.recall(("smartctl",), None, FP) is None


# --- the state file ---


def test_a_restart_remembers_the_refusals():
    """An update or a reboot restarts the agent: on a sudo older than
    1.9.16p1 asking again would mail root again."""
    clock = _Clock()
    SudoRefusals(clock=clock).remember(("smartctl", "--version"), REFUSED, FP)
    clock.now += 60
    restarted = SudoRefusals(clock=clock)
    assert restarted.recall(("smartctl", "--version"), 3600, FP) == REFUSED
    assert restarted.recall(("smartctl", "--version"), 3600, OTHER_FP) is None
    # The drop is persisted as well.
    again = SudoRefusals(clock=clock)
    assert again.recall(("smartctl", "--version"), 3600, FP) is None


def test_a_pass_is_not_persisted():
    SudoRefusals().remember(GATE, None, FP)
    assert SudoRefusals().passed(GATE, FP) is None


def test_the_state_file_round_trips_a_real_fingerprint(policy):
    SudoRefusals().remember(GATE, REFUSED, sudo_refusals.policy_fingerprint())
    restarted = SudoRefusals()
    assert restarted.recall(GATE, None, sudo_refusals.policy_fingerprint()) == REFUSED


@posix_only
def test_the_state_file_is_owner_only():
    path = _state_file()
    with open(path, "w") as f:
        f.write("[]")
    os.chmod(path, 0o644)
    SudoRefusals().remember(("smartctl",), REFUSED, FP)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


@pytest.mark.parametrize(
    "content",
    [
        b"not json",
        b'{"argv": ["smartctl"]}',
        b'[{"argv": ["smartctl"]}]',
        b'[{"argv": 5, "fingerprint": [], "refused_at": 1, "detail": "x"}]',
        b'[{"argv": ["x"], "fingerprint": [], "refused_at": "soon", "detail": "x"}]',
        b"[" * 5000,
    ],
    ids=["not-json", "not-a-list", "missing-keys", "bad-argv", "bad-time", "nested"],
)
def test_an_unreadable_state_file_is_no_refusal(content):
    with open(_state_file(), "wb") as f:
        f.write(content)
    assert SudoRefusals().recall(("smartctl",), None, FP) is None


def test_an_oversized_state_file_is_not_read():
    entry = {"argv": ["smartctl"], "fingerprint": [], "refused_at": 1, "detail": "x"}
    with open(_state_file(), "w") as f:
        json.dump([entry], f)
        f.write(" " * sudo_refusals.MAX_STATE_BYTES)
    assert SudoRefusals().recall(("smartctl",), None, ()) is None


def test_a_state_path_that_is_not_a_file_is_not_read():
    os.mkdir(_state_file())
    assert SudoRefusals().recall(("smartctl",), None, FP) is None


@posix_only
def test_a_fifo_state_file_never_blocks():
    """open() on a FIFO blocks without O_NONBLOCK, and read() would after it:
    the probes run on the watchdog-bounded collection loop."""
    os.mkfifo(_state_file())
    assert SudoRefusals().recall(("smartctl",), None, FP) is None


def test_a_state_file_that_cannot_be_opened_is_no_refusal():
    with patch.object(sudo_refusals.os, "open", side_effect=PermissionError("denied")):
        assert SudoRefusals().recall(("smartctl",), None, FP) is None


def test_a_state_file_that_cannot_be_written_keeps_the_memory(monkeypatch, tmp_path):
    monkeypatch.setenv("CONFIG_DIR", str(tmp_path / "missing"))
    refusals = SudoRefusals()
    with patch("fivenines_agent.sudo_refusals.log") as log:
        refusals.remember(("smartctl",), REFUSED, FP)
    assert refusals.recall(("smartctl",), None, FP) == REFUSED
    assert "cannot save" in log.call_args.args[0]


# --- run_checked ---


def test_run_checked_asks_the_account_then_the_command_then_runs(policy):
    calls = []

    def fake(argv, **kwargs):
        calls.append((argv, kwargs))
        return _completed(0, b"smartctl 7.4\n")

    with patch.object(sudo_refusals, "run_privileged", side_effect=fake):
        result, refusal = sudo_refusals.run_checked(
            ["smartctl", "--version"], timeout=7
        )

    assert refusal is None
    assert result.stdout == b"smartctl 7.4\n"
    assert [argv for argv, _ in calls] == [
        ["sudo", "-n", "-v"],
        ["sudo", "-n", "-l", "smartctl", "--version"],
        ["sudo", "-n", "smartctl", "--version"],
    ]
    # The questions are capped at QUESTION_TIMEOUT; the command keeps its own.
    assert [kwargs["timeout"] for _, kwargs in calls] == [5, 5, 7]
    for _, kwargs in calls:
        assert kwargs["stderr"] == subprocess.PIPE
        assert kwargs["env"]["LC_ALL"] == "C"
    assert calls[0][1]["stdout"] == subprocess.PIPE
    assert calls[1][1]["stdout"] == subprocess.PIPE
    assert calls[2][1]["stdout"] == subprocess.PIPE


# Value: protects=the fail2ban capability probe runs fail2ban-client in the
# UTF-8 locale like the collector (#212: under C a Python 3.6 fail2ban-client
# exits 255 on a non-ASCII jail and the probe read the capability False),
# while sudo's own questions stay in C; fails_when=the run gets get_clean_env()
# or a question gets the UTF-8 locale; why_new=only a C-locale program was
# probed here; seam=run_privileged; no_claim=the real sudo.
def test_run_checked_runs_fail2ban_client_in_the_utf8_locale(policy):
    calls = []

    def fake(argv, **kwargs):
        calls.append((argv, kwargs["env"]["LC_ALL"]))
        return _completed(0, b"Status\n")

    with patch.object(sudo_refusals, "run_privileged", side_effect=fake):
        result, refusal = sudo_refusals.run_checked(
            ["fail2ban-client", "status"], timeout=5
        )

    assert refusal is None
    assert calls == [
        (["sudo", "-n", "-v"], "C"),
        (["sudo", "-n", "-l", "fail2ban-client", "status"], "C"),
        (["sudo", "-n", "fail2ban-client", "status"], "C.UTF-8"),
    ]


def test_run_checked_asks_the_account_once_per_policy(policy):
    with patch.object(
        sudo_refusals, "run_privileged", return_value=_completed(0)
    ) as run:
        sudo_refusals.run_checked(["smartctl", "--version"], timeout=5)
        sudo_refusals.run_checked(["mdadm", "--version"], timeout=5)
        (policy / "sudoers.d" / "fivenines").write_text("rule\n")
        sudo_refusals.run_checked(["mdadm", "--version"], timeout=5)
    asked = [call.args[0] for call in run.call_args_list]
    assert asked.count(["sudo", "-n", "-v"]) == 2
    assert len(asked) == 3 + 2 + 3


def test_run_checked_an_account_with_password_rules_asks_no_command(policy):
    """Rules that all need a password: -v is refused for a password, so the
    listing decides; refused too, no command is asked, until the policy
    changes."""
    refused = _completed(1, stderr=REFUSED.encode())
    with patch.object(sudo_refusals, "run_privileged", return_value=refused) as run:
        first = sudo_refusals.run_checked(["smartctl", "--version"], timeout=5)
        others = [
            sudo_refusals.run_checked(argv, timeout=5)
            for argv in (["mdadm", "--version"], ["fail2ban-client", "status"])
        ]

    assert first == (None, "sudo -n smartctl: " + REFUSED)
    assert others == [
        (None, "sudo -n mdadm: " + REFUSED),
        (None, "sudo -n fail2ban-client: " + REFUSED),
    ]
    assert [call.args[0] for call in run.call_args_list] == [
        ["sudo", "-n", "-v"],
        ["sudo", "-n", "-l"],
    ]


def test_run_checked_an_account_sudoers_does_not_know_asks_only_v(policy):
    """The default install: `sudo -n -v` mails nothing for it and names it,
    while `sudo -n -l` would mail on a sudo older than 1.9.16p1."""
    not_known = _completed(1, stderr=NOT_KNOWN.encode())
    with patch.object(sudo_refusals, "run_privileged", return_value=not_known) as run:
        assert sudo_refusals.run_checked(["smartctl", "--version"], timeout=5) == (
            None,
            "sudo -n smartctl: " + NOT_KNOWN,
        )
        sudo_refusals.run_checked(["mdadm", "--version"], timeout=5)
    assert [call.args[0] for call in run.call_args_list] == [["sudo", "-n", "-v"]]


def test_run_checked_an_admin_group_member_is_asked_l_first(policy, monkeypatch):
    """A member of sudo or wheel has a rule that needs a password: -v would
    mail; the listing is free once one of its rules is NOPASSWD (the README's
    user installation)."""
    monkeypatch.setattr(sudo_refusals, "_in_admin_group", lambda: True)
    with patch.object(
        sudo_refusals, "run_privileged", return_value=_completed(0)
    ) as run:
        sudo_refusals.run_checked(["smartctl", "--version"], timeout=5)
    assert [call.args[0] for call in run.call_args_list] == [
        ["sudo", "-n", "-l"],
        ["sudo", "-n", "-l", "smartctl", "--version"],
        ["sudo", "-n", "smartctl", "--version"],
    ]


def test_run_checked_never_runs_what_sudoers_does_not_list(policy):
    """The README case: a NOPASSWD rule for smartctl, none for fail2ban. The
    listings need no password, so no authentication fails and nothing mails;
    the command itself is never run, and the next probe asks nothing."""
    not_listed = _completed(
        1,
        stderr=b"sudo: unable to resolve host box\nSorry, user fivenines is not allowed\n",
    )
    with patch.object(
        sudo_refusals, "run_privileged", side_effect=[_completed(0), not_listed]
    ) as run:
        first = sudo_refusals.run_checked(["fail2ban-client", "status"], timeout=5)
        second = sudo_refusals.run_checked(["fail2ban-client", "status"], timeout=5)

    reason = "sudo -n fail2ban-client: Sorry, user fivenines is not allowed"
    assert first == (None, reason)
    assert second == (None, reason)
    assert run.call_count == 2
    assert run.call_args.args[0] == ["sudo", "-n", "-l", "fail2ban-client", "status"]


def test_run_checked_silent_listing_refusal_has_a_reason(policy):
    with patch.object(
        sudo_refusals, "run_privileged", side_effect=[_completed(0), _completed(1)]
    ):
        assert sudo_refusals.run_checked(["mdadm", "--version"], timeout=5) == (
            None,
            "sudo -n mdadm: not allowed by sudoers",
        )


def test_run_checked_remembers_a_run_sudo_refused(policy):
    """Listed, but the rule needs a password: the run itself is refused (and
    mails on Debian). It is a refusal, and it is not sent again."""
    responses = [_completed(0), _completed(0), _completed(1, stderr=REFUSED.encode())]
    with patch.object(sudo_refusals, "run_privileged", side_effect=responses) as run:
        first = sudo_refusals.run_checked(["fail2ban-client", "status"], 5)
        again = sudo_refusals.run_checked(["fail2ban-client", "status"], 5)

    assert first == again == (None, "sudo -n fail2ban-client: " + REFUSED)
    assert run.call_count == 3


def test_run_checked_remembers_a_run_sudo_rs_refused(policy):
    """sudo-rs words it its own way."""
    refused = b"sudo: interactive authentication is required"
    responses = [_completed(0), _completed(0), _completed(1, stderr=refused)]
    with patch.object(sudo_refusals, "run_privileged", side_effect=responses):
        assert sudo_refusals.run_checked(["fail2ban-client", "status"], 5) == (
            None,
            "sudo -n fail2ban-client: sudo: interactive authentication is required",
        )


def test_run_checked_retries_a_command_that_failed_on_its_own(policy):
    """fail2ban stopped: sudo ran the command, so the next probe runs it again."""
    failed = _completed(255, stderr=b"Failed to access socket path")
    responses = [_completed(0), _completed(0), failed, failed]
    with patch.object(sudo_refusals, "run_privileged", side_effect=responses) as run:
        sudo_refusals.run_checked(["fail2ban-client", "status"], 5)
        result, refusal = sudo_refusals.run_checked(["fail2ban-client", "status"], 5)
    assert refusal is None
    assert result is failed
    # The second call is not listed again: sudo allowed it under this policy.
    assert [call.args[0][-2:] for call in run.call_args_list] == [
        ["-n", "-v"],
        ["fail2ban-client", "status"],
        ["fail2ban-client", "status"],
        ["fail2ban-client", "status"],
    ]


def test_run_checked_passes_stdout_through(policy):
    """wg's dump is key material: the probe sends it to DEVNULL."""
    with patch.object(
        sudo_refusals, "run_privileged", return_value=_completed(0)
    ) as run:
        sudo_refusals.run_checked(
            ["wg", "show", "all", "dump"], timeout=10, stdout=subprocess.DEVNULL
        )
    assert run.call_args_list[-1].kwargs["stdout"] == subprocess.DEVNULL


def test_run_checked_retry_interval_reaches_recall(policy):
    with patch.object(sudo_refusals._refusals, "recall", return_value="held") as recall:
        assert sudo_refusals.run_checked(["smartctl"], 5, retry_interval=None) == (
            None,
            "sudo -n smartctl: held",
        )
    assert recall.call_args.args[:2] == (GATE, None)
    with patch.object(sudo_refusals._refusals, "recall", return_value="held") as recall:
        sudo_refusals.run_checked(["smartctl"], 5)
    assert recall.call_args.args[:2] == (GATE, sudo_refusals.REFUSAL_RETRY_INTERVAL)


def test_run_checked_remembers_nothing_when_sudo_times_out(policy):
    with patch.object(
        sudo_refusals,
        "run_privileged",
        side_effect=subprocess.TimeoutExpired(["sudo"], 5),
    ):
        with pytest.raises(subprocess.TimeoutExpired):
            sudo_refusals.run_checked(["smartctl"], 5)
    with patch.object(
        sudo_refusals, "run_privileged", return_value=_completed(0)
    ) as run:
        sudo_refusals.run_checked(["smartctl"], 5)
    assert run.call_count == 3


# --- _in_admin_group ---


class _Group:
    def __init__(self, name):
        self.gr_name = name


@pytest.mark.skipif(sys.platform == "win32", reason="grp is Unix-only")
@pytest.mark.parametrize(
    "groups, expected",
    [
        ({1000: "paseo", 27: "sudo"}, True),
        ({1000: "paseo", 10: "wheel"}, True),
        ({1000: "paseo", 4: "adm"}, False),
        ({1000: "paseo"}, False),
    ],
)
def test_in_admin_group_reads_the_process_groups(groups, expected):
    import grp

    def getgrgid(gid):
        if gid not in groups:
            raise KeyError(gid)
        return _Group(groups[gid])

    with patch.object(
        sudo_refusals.os, "getgroups", return_value=[*groups, 999]
    ), patch.object(sudo_refusals.os, "getegid", return_value=1000), patch.object(
        grp, "getgrgid", side_effect=getgrgid
    ):
        assert real_in_admin_group() is expected


# --- an account with rules that need a password (_needs_a_password) ---

ALICE = """Matching Defaults entries for alice on box:
    env_reset, mail_badpass, secure_path=/usr/sbin\\:/usr/bin, use_pty

User alice may run the following commands on box:
    (ALL : ALL) ALL
    (ALL) NOPASSWD: /usr/sbin/smartctl, /sbin/mdadm
    (root) NOPASSWD: NOLOG_OUTPUT: /usr/bin/wg show all dump
    (root) /usr/bin/journalctl, NOPASSWD: /usr/bin/uptime, PASSWD: /usr/bin/id
"""


LISTED = {
    "smartctl": "/usr/sbin/smartctl",
    "mdadm": "/sbin/mdadm",
    "fail2ban-client": "/usr/bin/fail2ban-client",
    "nvme": "/usr/sbin/nvme",
}


@pytest.fixture
def tools(monkeypatch, tmp_path):
    """Each probed tool a file of its own, behind the paths a listing names;
    /sbin/mdadm and /usr/sbin/mdadm are one file (merged /usr)."""
    paths = {}
    for name in ("smartctl", "mdadm", "wg", "fail2ban-client", "nvme", "uptime", "id"):
        path = tmp_path / name
        path.write_text("")
        paths[name] = str(path)
    real = {
        "/usr/sbin/smartctl": paths["smartctl"],
        "/sbin/mdadm": paths["mdadm"],
        "/usr/sbin/mdadm": paths["mdadm"],
        "/usr/bin/wg": paths["wg"],
        "/usr/bin/fail2ban-client": paths["fail2ban-client"],
        "/usr/sbin/nvme": paths["nvme"],
        "/usr/bin/uptime": paths["uptime"],
        "/usr/bin/id": paths["id"],
    }
    monkeypatch.setattr(sudo_refusals.shutil, "which", paths.get)
    real_realpath = os.path.realpath
    monkeypatch.setattr(
        sudo_refusals.os.path, "realpath", lambda p: real_realpath(real.get(p, p))
    )
    return paths


def _sudo_for(listing, runs=("smartctl",), validate=0):
    """A fake run_privileged: `-v` exits *validate*, `-l` prints *listing*,
    `-l <command>` lists every command at its path (an admin group's ALL),
    and only the commands in *runs* run without a password."""

    def fake(argv, **_kwargs):
        options = argv[2:]
        if options == ["-v"]:
            stderr = b"" if validate == 0 else REFUSED.encode()
            return _completed(validate, stderr=stderr)
        if options == ["-l"]:
            return _completed(0, listing.encode())
        if options[0] == "-l":
            return _completed(0, (LISTED[options[1]] + " ...\n").encode())
        if options[0] in runs:
            return _completed(0)
        return _completed(1, stderr=REFUSED.encode())

    return fake


def _asked(run):
    return [call.args[0][2:] for call in run.call_args_list]


def test_nopasswd_commands_reads_tags_per_item():
    assert sudo_refusals._nopasswd_commands(ALICE) == [
        "/usr/sbin/smartctl",
        "/sbin/mdadm",
        "/usr/bin/wg show all dump",
        "/usr/bin/uptime",
    ]


def test_nopasswd_commands_skips_options_before_tags():
    """sudo prints an entry's options before its tags: a NOPASSWD rule with a
    CWD or TIMEOUT is still NOPASSWD."""
    listing = (
        "User alice may run the following commands on box:\n"
        "    (ALL : ALL) ALL\n"
        "    (root) CWD=/ TIMEOUT=60 NOPASSWD: /usr/sbin/smartctl\n"
    )
    assert sudo_refusals._nopasswd_commands(listing) == ["/usr/sbin/smartctl"]


@pytest.mark.parametrize(
    "listing",
    [
        "Matching Defaults entries for alice on box:\n    !authenticate\n" + ALICE,
        "Matching Defaults entries for alice on box:\n    exempt_group=ops\n" + ALICE,
        "alice may do things:\n    NOPASSWD: /usr/sbin/smartctl\n",
    ],
    ids=["no-authenticate", "exempt-group", "unknown-format"],
)
def test_nopasswd_commands_none_when_it_cannot_tell(listing):
    assert sudo_refusals._nopasswd_commands(listing) is None


@pytest.mark.parametrize(
    "path, needs",
    [
        ("/usr/sbin/smartctl", False),
        ("/usr/sbin/mdadm", False),  # the rule names /sbin/mdadm, the same file
        ("/usr/bin/wg", False),
        ("/usr/bin/uptime", False),
        ("/usr/bin/fail2ban-client", True),
        ("/usr/sbin/nvme", True),
        ("/usr/bin/id", True),  # PASSWD: undoes the NOPASSWD before it
    ],
)
def test_needs_a_password_only_when_no_nopasswd_rule_names_it(tools, path, needs):
    assert sudo_refusals._needs_a_password(path, ALICE) is needs


@pytest.mark.parametrize(
    "rule",
    [
        "(ALL) NOPASSWD: ALL",
        "(ALL) NOPASSWD: SMART_TOOLS",
        "(ALL) NOPASSWD: /usr/sbin/*",
        "(ALL) NOPASSWD: !/usr/bin/su",
        "(ALL) NOPASSWD: /usr/bin/",
        "(ALL : ALL) ALL",
    ],
    ids=["all", "alias", "wildcard", "negation", "directory", "no-nopasswd-entry"],
)
def test_needs_a_password_never_guesses(tools, rule):
    """ALL, an alias, a wildcard or a negation could cover the command, and an
    account whose listing passed with no NOPASSWD entry at all is one sudo
    does not authenticate (root, an exempt group): run it, as before, rather
    than call a working tool unavailable."""
    listing = "User alice may run the following commands on box:\n    " + rule + "\n"
    assert sudo_refusals._needs_a_password("/usr/bin/fail2ban-client", listing) is False


def test_needs_a_password_never_guesses_a_program_not_found(tools):
    assert sudo_refusals._needs_a_password(None, ALICE) is False


def test_resolved_is_the_path_sudo_lists(tools):
    """sudo resolves the command with its own secure_path, which the agent's
    PATH may not match."""
    resolved = sudo_refusals._resolved
    assert (
        resolved("/usr/sbin/smartctl --version\n", "smartctl") == "/usr/sbin/smartctl"
    )
    assert resolved("", "smartctl") == tools["smartctl"]
    assert resolved("ALL", "smartctl") == tools["smartctl"]


def test_run_checked_an_admin_group_member_with_a_nopasswd_rule(
    policy, tools, monkeypatch
):
    """The README's user installation: a sudo-group member with a NOPASSWD
    rule for smartctl. `sudo -n -l fail2ban-client status` says yes (the
    group's ALL, with a password), and running it would mail: the listing
    shows no NOPASSWD rule for it, so it is refused without running."""
    monkeypatch.setattr(sudo_refusals, "_in_admin_group", lambda: True)
    with patch.object(
        sudo_refusals, "run_privileged", side_effect=_sudo_for(ALICE)
    ) as run:
        assert sudo_refusals.run_checked(["fail2ban-client", "status"], timeout=5) == (
            None,
            "sudo -n fail2ban-client: " + sudo_refusals.NEEDS_AUTHENTICATION,
        )
        result, refusal = sudo_refusals.run_checked(
            ["smartctl", "--version"], timeout=5
        )
        assert (
            sudo_refusals.run_checked(["fail2ban-client", "status"], timeout=5)[0]
            is None
        )

    assert refusal is None
    assert _asked(run) == [
        ["-l"],
        ["-l", "fail2ban-client", "status"],
        ["-l", "smartctl", "--version"],
        ["smartctl", "--version"],
    ]


def test_run_checked_root_in_an_admin_group_runs_its_tools(policy, tools, monkeypatch):
    """Root is in wheel on Alpine: its listing has no NOPASSWD entry, as sudo
    never authenticates it. Its tools run, as before."""
    monkeypatch.setattr(sudo_refusals, "_in_admin_group", lambda: True)
    root = "User root may run the following commands on box:\n    (ALL : ALL) ALL\n"
    with patch.object(
        sudo_refusals,
        "run_privileged",
        side_effect=_sudo_for(root, runs=("smartctl", "fail2ban-client")),
    ):
        result, refusal = sudo_refusals.run_checked(["fail2ban-client", "status"], 5)
    assert refusal is None
    assert result.returncode == 0


def test_run_checked_a_listing_that_asks_a_password_leaves_it_to_the_run(policy):
    """Under a listpw other than the default, listing a NOPASSWD command asks a
    password: the run decides."""
    responses = [
        _completed(0),  # -v: every rule is NOPASSWD
        _completed(1, stderr=REFUSED.encode()),  # -l smartctl: listpw=always
        _completed(0, b"smartctl 7.4"),
    ]
    with patch.object(sudo_refusals, "run_privileged", side_effect=responses):
        result, refusal = sudo_refusals.run_checked(["smartctl", "--version"], 5)
    assert refusal is None
    assert result.stdout == b"smartctl 7.4"


def test_run_checked_an_allowed_command_is_listed_again_once_a_day(policy):
    """Probed every hour, a command is listed once a day, not once ever: its
    runs reuse the pass without renewing it."""
    # Value: protects=the daily re-listing of a command that keeps running;
    # fails_when=every allowed run renews the pass; why_new=the clock never
    # moved between runs before; seam=none; no_claim=real sudo
    clock = _Clock()
    sudo_refusals._refusals = SudoRefusals(clock=clock)
    with patch.object(
        sudo_refusals, "run_privileged", return_value=_completed(0)
    ) as run:
        for _ in range(25):
            sudo_refusals.run_checked(["smartctl", "--version"], 5)
            clock.now += 3600
    listed = [i for i, argv in enumerate(_asked(run)) if argv[0] == "-l"]
    assert len(listed) == 2
    assert _asked(run).count(["-v"]) == 2


def test_run_checked_a_run_refused_after_a_pass_is_remembered(policy):
    """A rule withdrawn where no file shows it: the run reusing the pass is
    refused, and that refusal is kept like any other."""
    responses = [_completed(0), _completed(0), _completed(0)]
    responses.append(_completed(1, stderr=REFUSED.encode()))
    with patch.object(sudo_refusals, "run_privileged", side_effect=responses) as run:
        assert sudo_refusals.run_checked(["smartctl"], 5)[1] is None
        assert sudo_refusals.run_checked(["smartctl"], 5) == (
            None,
            "sudo -n smartctl: " + REFUSED,
        )
        assert sudo_refusals.run_checked(["smartctl"], 5)[0] is None
    assert run.call_count == 4


# --- what ends a refusal, through run_checked ---


def _alice_refused(monkeypatch):
    """An admin-group member refused fail2ban-client for a password rule."""
    monkeypatch.setattr(sudo_refusals, "_in_admin_group", lambda: True)
    with patch.object(sudo_refusals, "run_privileged", side_effect=_sudo_for(ALICE)):
        assert sudo_refusals.run_checked(["fail2ban-client", "status"], 5)[0] is None


ALICE_WITH_FAIL2BAN = ALICE.replace(
    "/sbin/mdadm", "/sbin/mdadm, /usr/bin/fail2ban-client"
)


def test_a_needs_password_refusal_is_held_across_a_restart(policy, tools, monkeypatch):
    _alice_refused(monkeypatch)
    sudo_refusals._refusals = SudoRefusals()
    with patch.object(sudo_refusals, "run_privileged") as run:
        result, refusal = sudo_refusals.run_checked(["fail2ban-client", "status"], 5)
    assert result is None
    assert refusal.endswith(sudo_refusals.NEEDS_AUTHENTICATION)
    run.assert_not_called()


@pytest.mark.parametrize("ends", ["policy-change", "reset", "a-day-later"])
def test_a_needs_password_refusal_ends_with_a_fresh_listing(
    policy, tools, monkeypatch, ends
):
    """The rule is given in the meantime: in a file (the policy changes), or
    where no file shows it, LDAP or sssd (a reset, or the daily retry of an
    enabled feature): the account's listing is read again, not reused."""
    clock = _Clock()
    sudo_refusals._refusals = SudoRefusals(clock=clock)
    _alice_refused(monkeypatch)
    if ends == "policy-change":
        (policy / "sudoers.d" / "alice").write_text("rule\n")
    elif ends == "reset":
        sudo_refusals.reset()
    else:
        clock.now += sudo_refusals.REFUSAL_RETRY_INTERVAL
    with patch.object(
        sudo_refusals,
        "run_privileged",
        side_effect=_sudo_for(ALICE_WITH_FAIL2BAN, runs=("fail2ban-client",)),
    ) as run:
        result, refusal = sudo_refusals.run_checked(["fail2ban-client", "status"], 5)
    assert refusal is None
    assert _asked(run)[0] == ["-l"]


@pytest.mark.parametrize(
    "retry_interval, asked",
    [(sudo_refusals.REFUSAL_RETRY_INTERVAL, [["-v"]]), (None, [])],
    ids=["enabled-feature", "disabled-feature"],
)
def test_an_account_refusal_is_retried_daily_only_for_an_enabled_feature(
    policy, retry_interval, asked
):
    clock = _Clock()
    sudo_refusals._refusals = SudoRefusals(clock=clock)
    not_known = _completed(1, stderr=NOT_KNOWN.encode())
    with patch.object(sudo_refusals, "run_privileged", return_value=not_known):
        sudo_refusals.run_checked(["smartctl"], 5, retry_interval=retry_interval)
    clock.now += sudo_refusals.REFUSAL_RETRY_INTERVAL
    with patch.object(sudo_refusals, "run_privileged", return_value=not_known) as run:
        sudo_refusals.run_checked(["smartctl"], 5, retry_interval=retry_interval)
    assert _asked(run) == asked


def test_an_account_refusal_is_asked_again_after_a_reset(policy):
    not_known = _completed(1, stderr=NOT_KNOWN.encode())
    with patch.object(sudo_refusals, "run_privileged", return_value=not_known):
        sudo_refusals.run_checked(["smartctl"], 5)
    sudo_refusals.reset()
    with patch.object(sudo_refusals, "run_privileged", return_value=not_known) as run:
        sudo_refusals.run_checked(["smartctl"], 5)
    assert _asked(run) == [["-v"]]


def test_an_account_whose_v_needs_a_password_is_asked_l_after_a_restart(policy, tools):
    """Outside an admin group, with a NOPASSWD rule and a rule that needs a
    password (a custom group's ALL): -v mails, so it is asked once, not at
    every start."""
    with patch.object(
        sudo_refusals, "run_privileged", side_effect=_sudo_for(ALICE, validate=1)
    ) as run:
        sudo_refusals.run_checked(["smartctl", "--version"], 5)
    assert _asked(run)[:2] == [["-v"], ["-l"]]
    sudo_refusals._refusals = SudoRefusals()
    with patch.object(
        sudo_refusals, "run_privileged", side_effect=_sudo_for(ALICE, validate=1)
    ) as run:
        result, refusal = sudo_refusals.run_checked(["smartctl", "--version"], 5)
    assert refusal is None
    assert _asked(run)[0] == ["-l"]


# --- who asks, and the state file's own limits ---


@posix_only
def test_fingerprint_counts_who_asks(policy):
    """sudo matches %group rules against the process's groups, which change
    only at a restart: a restart with a new group asks again."""
    with patch.object(sudo_refusals.os, "getgroups", return_value=[1000]):
        before = sudo_refusals.policy_fingerprint()
    with patch.object(sudo_refusals.os, "getgroups", return_value=[1000, 27]):
        assert sudo_refusals.policy_fingerprint() != before


def test_identity_is_empty_without_groups(monkeypatch):
    monkeypatch.delattr(sudo_refusals.os, "getgroups", raising=False)
    assert sudo_refusals._identity() == ()


def test_many_sudoers_d_files_keep_the_state_file_small(policy):
    for i in range(300):
        (policy / "sudoers.d" / f"rule{i:03}").write_text("x\n")
    fingerprint = sudo_refusals.policy_fingerprint()
    refusals = SudoRefusals()
    for name in ("smartctl", "mdadm", "fail2ban-client", "wg", "nvme"):
        refusals.remember((name,), REFUSED, fingerprint)
    assert os.path.getsize(_state_file()) < 4096
    assert SudoRefusals().recall(("nvme",), None, fingerprint) == REFUSED


def test_a_dry_run_neither_reads_nor_writes_the_state_file(monkeypatch):
    """`--dry-run` is the operator checking a rule: it asks sudo afresh, and
    leaves the service's refusals alone."""
    SudoRefusals().remember(("smartctl",), REFUSED, FP)
    with open(_state_file()) as f:
        saved = f.read()
    monkeypatch.setattr(sudo_refusals, "dry_run", lambda: True)
    dry = SudoRefusals()
    assert dry.recall(("smartctl",), None, FP) is None
    dry.remember(("mdadm",), REFUSED, FP)
    dry.reset()
    with open(_state_file()) as f:
        assert f.read() == saved


def test_a_failed_save_leaves_no_temp_file(monkeypatch):
    monkeypatch.setattr(
        sudo_refusals.os, "replace", MagicMock(side_effect=OSError("read-only"))
    )
    SudoRefusals().remember(("smartctl",), REFUSED, FP)
    assert os.listdir(os.environ["CONFIG_DIR"]) == []


def test_run_checked_compares_the_path_sudo_lists(policy, tools, monkeypatch):
    """The agent's PATH can name another smartctl than sudo's secure_path:
    the NOPASSWD rule is checked against the program sudo would run."""
    # Value: protects=_resolved wiring in run_checked; fails_when=run_checked
    # reverts to shutil.which(args[0]) and refuses a working tool;
    # why_new=the tools fixture maps both paths to one file; seam=none;
    # no_claim=real secure_path (fake sudo)
    other = tools["smartctl"] + "-local"
    open(other, "w").close()
    monkeypatch.setattr(
        sudo_refusals.shutil,
        "which",
        lambda name: other if name == "smartctl" else None,
    )
    monkeypatch.setattr(sudo_refusals, "_in_admin_group", lambda: True)
    with patch.object(sudo_refusals, "run_privileged", side_effect=_sudo_for(ALICE)):
        result, refusal = sudo_refusals.run_checked(["smartctl", "--version"], 5)
    assert refusal is None
    assert result.returncode == 0


def test_run_checked_questions_keep_a_shorter_caller_timeout(policy):
    # Value: protects=min() in question_timeout; fails_when=QUESTION_TIMEOUT
    # replaces min() and lengthens a short caller's questions; why_new=only a
    # timeout above 5 was tested; seam=none; no_claim=watchdog budget
    with patch.object(
        sudo_refusals, "run_privileged", return_value=_completed(0)
    ) as run:
        sudo_refusals.run_checked(["smartctl", "--version"], timeout=2)
    assert [call.kwargs["timeout"] for call in run.call_args_list] == [2, 2, 2]


@posix_only
def test_fingerprint_counts_the_effective_uid(policy):
    # Value: protects=euid in _identity; fails_when=_identity drops geteuid
    # and two accounts share refusals; why_new=only groups were varied;
    # seam=none; no_claim=sudo's own uid matching
    with patch.object(sudo_refusals.os, "geteuid", return_value=1000):
        before = sudo_refusals.policy_fingerprint()
    with patch.object(sudo_refusals.os, "geteuid", return_value=0):
        assert sudo_refusals.policy_fingerprint() != before


def test_run_checked_root_runs_its_tools_beside_a_specific_nopasswd_rule(
    policy, tools, monkeypatch
):
    """Root in wheel, whose listing also shows a NOPASSWD rule for one command
    (`%wheel ALL=(ALL) NOPASSWD: /sbin/reboot`): sudo never asks root a
    password, so the listing is not read for one."""
    # Value: protects=root never refused by the NOPASSWD heuristic;
    # fails_when=_is_root() is dropped from run_checked; why_new=the other
    # root test has no NOPASSWD entry at all; seam=none; no_claim=real sudo
    monkeypatch.setattr(sudo_refusals, "_in_admin_group", lambda: True)
    monkeypatch.setattr(sudo_refusals, "_is_root", lambda: True)
    root = (
        "User root may run the following commands on box:\n"
        "    (ALL : ALL) ALL\n"
        "    (ALL) NOPASSWD: /sbin/reboot\n"
    )
    with patch.object(sudo_refusals, "run_privileged", side_effect=_sudo_for(root)):
        result, refusal = sudo_refusals.run_checked(["smartctl", "--version"], 5)
    assert refusal is None
    assert result.returncode == 0


@posix_only
@pytest.mark.parametrize("euid, root", [(0, True), (1000, False)])
def test_is_root_reads_the_effective_uid(euid, root):
    with patch.object(sudo_refusals.os, "geteuid", return_value=euid):
        assert sudo_refusals._is_root() is root


def test_is_root_is_false_without_uids(monkeypatch):
    monkeypatch.delattr(sudo_refusals.os, "geteuid", raising=False)
    assert sudo_refusals._is_root() is False
