"""The updater's own records, and the room its directories have for a switch.

clean_state_dir removes what a killed run left of a write (.<record>.XXXXXX)
by the list of its records alone, so one left out of it would leave its
orphans.
"""

import os
import re
import shutil
import subprocess
import sys
import time

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="runs a shell script")

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

with open(os.path.join(_ROOT, "fivenines_updater.sh")) as _f:
    UPDATER = _f.read()
with open(os.path.join(_ROOT, "fivenines_uninstall.sh")) as _f:
    UNINSTALLER = _f.read()
with open(os.path.join(_ROOT, "fivenines_uninstall_user.sh")) as _f:
    USER_UNINSTALLER = _f.read()


def test_the_list_names_every_record_written():
    listed = re.search(r'^STATE_RECORDS="([a-z_ ]+)"$', UPDATER, re.M).group(1).split()
    # state_write "$1" is replace_line's own call, whose callers are read here.
    calls = re.findall(
        r"^[^#\n]*\b(?:state_write|replace_line) (\S+)", UPDATER, re.MULTILINE
    )
    written = {name for name in calls if name != '"$1"'}
    assert all(re.fullmatch(r"[a-z_]+", name) for name in written), written
    assert listed == sorted(written)


@pytest.mark.parametrize("mode", ["0", "1"])
@pytest.mark.parametrize("wrote", ["0", "1"])
@pytest.mark.parametrize("now, says", [("0", "0"), ("1", "1"), (None, "1")])
def test_the_status_says_whether_updates_are_on_now(tmp_path, mode, wrote, now, says):
    """Not what the last run found, an hour ago. Its file stays as it is."""
    rest = "last_run=1767000000\nlast_reason=not_enabled=1\n"
    status, conf = tmp_path / "status", tmp_path / "updater.conf"
    status.write_text(f"updater=systemd\nenabled={wrote}\n{rest}")
    if now is not None:
        conf.write_text(f"enabled={now}\n")
        conf.chmod(0o644)
    result = _sh(
        f"USER_MODE={mode}\nSTATE_DIR={tmp_path}\nUPDATER_CONF={conf}\n"
        "root_only_chain() { return 0; }\nowner_only_path() { return 0; }\n"
        + _function("kv")
        + _function("updater_enabled")
        + _function("print_status")
        + "print_status\n"
    )
    assert result.stdout == f"updater=systemd\nenabled={says}\n{rest}"
    assert (result.returncode, result.stderr) == (0, "")
    assert f"enabled={wrote}\n" in status.read_text()


def test_no_status_before_the_first_run(tmp_path):
    result = _sh(
        f"USER_MODE=0\nSTATE_DIR={tmp_path}\nupdater_enabled() {{ return 0; }}\n"
        + _function("print_status")
        + "print_status\n"
    )
    assert (result.returncode, result.stdout, result.stderr) == (0, "", "")


ROOM_DIRS = {
    "AGENT_CONFIG_DIR": "/etc/agent",
    "STATE_DIR": "/var/lib/updater",
    "INSTALL_DIR": "/opt/agent",
    "ACTIVE_DIR": "/usr/local/libexec/agent",
    "AGENT_UNIT": "/etc/systemd/system/agent.service",
}


def _function(name, script=UPDATER):
    return re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", script, re.M | re.S).group(0)


def _sh(script):
    return subprocess.run(
        ["sh", "-c", script], capture_output=True, text=True, timeout=30
    )


def _room_for_switch(full, free=0, quota=False, inodes="1000 1000"):
    """room_for_switch, with FREE KB in one directory and 1 GB in the others,
    and the agent's account over its own quota or not."""
    script = (
        "SWITCH_ROOM_KB=20480\nSWITCH_ROOM_INODES=100\n"
        + "".join(f"{name}={path}\n" for name, path in ROOM_DIRS.items())
        + 'log() { echo "$1"; }\n'
        + _function("valid_uint")
        + f"stat() {{ echo '{inodes}'; }}\n"
        + f"agent_out_of_room() {{ return {0 if quota else 1}; }}\n"
        + f'df() {{ a=999999; if [ "$2" = "{full}" ]; then a={free}; fi; '
        + 'printf "h\\nfs 1 1 %s 1 /\\n" "$a"; }\n'
        + _function("room_for_switch")
        + "room_for_switch\n"
    )
    return _sh(script)


# The second one: a file system that counts no inode (btrfs).
@pytest.mark.parametrize("inodes", ["1000 1000", "0 0"])
def test_a_switch_with_room_everywhere(inodes):
    result = _room_for_switch("nowhere", inodes=inodes)
    assert (result.returncode, result.stdout, result.stderr) == (0, "", "")


@pytest.mark.parametrize("name", ROOM_DIRS)
def test_no_switch_when_one_of_its_directories_is_full(name):
    path = ROOM_DIRS[name]
    if name == "AGENT_UNIT":
        path = os.path.dirname(path)
    result = _room_for_switch(path)
    assert result.returncode == 1
    assert f"not enough room in {path} " in result.stdout


# Value: protects=an agent whose account is over its own quota, switched and put back at each try for nothing; fails_when=the room is measured on the disk alone; why_new=found by a review; seam=agent_out_of_room replaced; no_claim=what a real quota answers
def test_no_switch_when_the_agents_account_cannot_write():
    result = _room_for_switch("nowhere", quota=True)
    assert result.returncode == 1
    assert "the agent's account has no room to write in" in result.stdout


@pytest.mark.parametrize("name", ROOM_DIRS)
def test_a_directory_with_a_petabyte_free_has_room(name):
    path = ROOM_DIRS[name]
    if name == "AGENT_UNIT":
        path = os.path.dirname(path)
    result = _room_for_switch(path, free=10**12)
    assert (result.returncode, result.stdout, result.stderr) == (0, "", "")


@pytest.mark.parametrize(
    "value, valid", [("9" * 15, True), ("9" * 16, False), ("-1", False), ("1 2", False)]
)
def test_a_number_the_updater_reads(value, valid):
    result = _sh(
        _function("valid_uint") + f"valid_uint '{value}' && echo $(({value} * 1024))"
    )
    assert result.stdout == (f"{int(value) * 1024}\n" if valid else "")


@pytest.mark.parametrize(
    "said, full",
    [
        ("dd: error writing 'standard output': No space left on device", True),
        ("sh: 1: cannot create /etc/agent/f: Disk quota exceeded", True),
        ("sh: can't create /etc/agent/f: Quota exceeded", True),
        ("sh: 1: cannot create /etc/agent/f: Permission denied", False),
        ("sh: 1: cannot create /etc/agent/f: Read-only file system", False),
        ("1+0 records in", False),
    ],
)
def test_only_a_full_disk_or_a_quota_is_no_room_for_the_agent(said, full):
    result = _sh(
        f'as_agent() {{ echo "{said}" >&2; }}; AGENT_CONFIG_DIR=/etc/agent\n'
        + _function("agent_out_of_room")
        + "agent_out_of_room"
    )
    assert result.returncode == (0 if full else 1)


def test_the_download_is_capped_by_the_room_left_after_the_manifest():
    """300 MB are free before the manifest is read, FREE KB after."""
    result = _sh(
        "\n".join(
            [
                "STATE_DIR=/state BINARY_NAME=agent TARGET=1.2.3 TXN_DEADLINE=9",
                "DOWNLOAD_ROOM_KB=307200 DOWNLOAD_SPARE_KB=51200 TARBALL_CAP=524288000",
                "FREE=999999",
                "make_work_dir() { echo /work; }; now() { echo 1; }; log() { :; }",
                "remove_leftover_trees() { :; }; room_for_switch() { :; }",
                _function("valid_uint"),
                "load_manifest() { FREE=310000; }",
                'df() { echo header; echo "fs 1 1 $FREE 1 /"; }',
                'check_artifact() { echo "cap=$3"; return 1; }',
                _function("fetch_and_stage"),
                "fetch_and_stage",
            ]
        )
    )
    assert result.stdout == f"cap={(310000 - 51200) * 1024}\n", result.stderr


def test_a_switch_that_met_a_full_disk_makes_room_before_it_puts_its_count_back():
    refused = _function("run_switch").split('if [ "$rs_rc" -eq 2 ]; then\n')[1]
    refused = refused.split("        return 1\n")[0]
    assert refused.index("discard_staged") < refused.index("forget_switch")


def _counted_switches(tmp_path, before, script):
    """The updater's own functions around the count of a version's switches,
    BEFORE of them ended on a full disk, all else a stub. REFUSED names the
    records that cannot be written."""
    names = "valid_uint field_of kv replace_line state_write disk_tries refuse_for_disk"
    names += " clear_disk_tries counted_switch count_switch forget_switch run_switch"
    names += " journal_load journal_save last_record finish_rolled_back reconcile"
    names += " finish_commit finish_commit_steps"
    done = "recover_replaced drop_way_back discard_staged write_status end_switch_hold"
    done += " load_release_policy switch_back_off mark_committed raise_high_water"
    done += " clear_failed clear_backoff seed_min_version write_release_record"
    done += " prune_releases back_off_doubling room_for_switch hold_user_signals"
    fails = "release_dir_of legacy_launcher valid_release_dir start_user_agent"
    return _sh(
        "\n".join(
            [
                f"STATE_DIR={tmp_path} TARGET=1.2.3 STAGED_DIR=1.2.3-x REQ_RETRY=r-2",
                "J_MODE=update J_TARGET=1.2.3 J_DIR=1.2.3-x J_FROM=1.2.2 MODE=run",
                f"J_TRIES={before} J_FINISHED=0 J_REASON=interrupted J_RESULT=failed",
                f"cd {tmp_path}; : > disk_tries",
                f"[ {before} = 0 ] || echo '1.2.3 {before} r-1' > disk_tries",
                "CLOCK=1; now() { echo $CLOCK; }; live_version() { echo 1.2.2; }",
                'live_target() { echo /live; }; log() { echo "$*" >&2; }',
                *(f"{name}() {{ :; }}" for name in done.split()),
                *(f"{name}() {{ return 1; }}" for name in fails.split()),
                *(_function(name) for name in names.split()),
                _function("state_write").replace("state_write()", "really_write()"),
                'state_write() { case " $REFUSED " in *" $1 "*) return 1 ;; esac',
                'echo "$1" >> written; really_write "$@"; }',
                *script,
            ]
        )
    )


# How a counted switch ends otherwise than on a full disk, and the journal's
# phase then: cut short (its count written), or failed in this very run.
ENDS = [
    ("J_PHASE=staged", "closed"),
    ("J_PHASE=restarted", "closed"),
    ("J_PHASE=rolled_back", "rolled_back"),
    ("J_PHASE=committed", "committed"),
    ("code=2", "closed"),
    ("code=3", "closed"),
]


def _ends(how, refused):
    if how.startswith("J_PHASE"):
        run = f"REFUSED={refused}; journal_save; reconcile"
        return f"count_switch; {how}; {{ {run}; }} > /dev/null"
    fails = f"switch_to_target() {{ REFUSED={refused}; return $code; }}"
    return f"J_TRIES=; {how}; {fails}; run_switch > /dev/null"


@pytest.mark.parametrize("before", [0, 4])
@pytest.mark.parametrize("how, phase", ENDS)
def test_a_switch_something_else_ended_is_not_counted(tmp_path, how, phase, before):
    result = _counted_switches(
        tmp_path,
        before,
        [_ends(how, ""), "cat disk_tries; kv journal phase; kv journal tries"],
    )
    # With the retry nonce of the request that counted it.
    kept = [f"1.2.3 {before} r-2"] if before and phase != "committed" else []
    assert result.stdout.splitlines() == [*kept, phase, ""], result.stderr


@pytest.mark.parametrize("before", [0, 4])
@pytest.mark.parametrize("how, phase", ENDS)
def test_a_try_that_cannot_be_taken_back_is_by_the_next_run(
    tmp_path, how, phase, before
):
    """The record of the counts alone cannot be written: the transaction ends
    all the same, its operator is told, and the next run that can puts the
    count back, once."""
    result = _counted_switches(
        tmp_path,
        before,
        [
            _ends(how, "disk_tries"),
            # A run later, still refused.
            "CLOCK=2; reconcile; echo $?",
            "cat disk_tries; kv last at; kv journal phase; kv journal tries",
            # Then written again, but for the journal; then it too.
            "REFUSED=journal; reconcile; echo $?; cat disk_tries",
            "REFUSED=; reconcile; echo $?; cat disk_tries",
            "kv journal phase; kv journal tries",
            ": > written; reconcile; echo $?; cat written",
        ],
    )
    owed = 0 if phase == "committed" else before
    kept = [f"1.2.3 {owed} r-2"] if owed else []
    assert result.stdout.splitlines() == [
        *("0", f"1.2.3 {before + 1} r-2", "1", phase, str(owed)),
        *("0", *kept),
        *("0", *kept, phase, ""),
        "0",
    ], result.stderr
    assert "1.2.3 may keep tries it should not" in result.stderr


@pytest.mark.parametrize(
    "mode, owed, refused, starts, left",
    [
        # Neither could this one be counted.
        ("update", "2", "disk_tries", False, 2),
        ("switch", "2", "disk_tries", False, 2),
        # An installer's is not, and its journal replaces that debt.
        ("install", "2", "disk_tries", True, 3),
        ("no-service", "2", "disk_tries", True, 3),
        # Written again since the start of this run.
        ("update", "2", "", True, 2),
        # No debt: a damaged record, a count that did not move, none.
        ("update", "x1", "", True, 3),
        ("update", "3", "", True, 3),
        ("update", "", "", True, 3),
    ],
)
def test_a_switch_starts_once_the_try_before_it_is_settled(
    tmp_path, mode, owed, refused, starts, left
):
    result = _counted_switches(
        tmp_path,
        3,
        [
            f"J_MODE={mode} J_TRIES={owed} J_PHASE=closed; journal_save",
            f"REFUSED={refused}",
            "switch_to_target() { echo started; return 2; }",
            "run_switch; kv last reason; REFUSED=; reconcile",
            "field_of disk_tries 1.2.3 2",
        ],
    )
    assert result.stdout.splitlines() == [
        *(["started"] if starts else []),
        *("disk_space", str(left)),
    ], result.stderr


def test_a_count_that_never_moved_asks_for_no_write(tmp_path):
    """The run died before it could count its switch, that record refused."""
    result = _counted_switches(
        tmp_path,
        2,
        [
            "J_PHASE=staged; journal_save; REFUSED=disk_tries; reconcile; echo $?",
            "cat disk_tries; kv journal phase; kv journal tries",
        ],
    )
    assert result.stdout.splitlines() == ["0", "1.2.3 2 r-1", "closed", ""]


def test_a_try_a_full_disk_ended_is_never_taken_back(tmp_path):
    names = "valid_uint field_of kv replace_line state_write disk_tries forget_switch"
    names += " clear_disk_tries counted_switch count_switch set_aside_for_disk"
    names += " journal_load journal_save last_record finish_rolled_back reconcile"
    result = _sh(
        "\n".join(
            [
                f"STATE_DIR={tmp_path} TARGET=1.2.3 REQ_RETRY= DISK_TRIES_MAX=5",
                "J_MODE=update J_TARGET=1.2.3 J_FROM=1.2.2 J_FINISHED=0",
                "J_REASON=disk_space J_RESULT=failed J_PHASE=rolled_back J_TRIES=2",
                *(
                    f"{name}() {{ :; }}"
                    for name in "recover_replaced drop_way_back back_off_doubling log now".split()
                ),
                *(_function(name) for name in names.split()),
                f"echo '1.2.3 2 -' > {tmp_path}/disk_tries",
                "count_switch; journal_save; reconcile; echo $?; reconcile; echo $?",
                f"cat {tmp_path}/disk_tries; kv {tmp_path}/journal finished",
            ]
        )
    )
    assert result.stdout.splitlines() == ["0", "0", "1.2.3 3 -", "1"], result.stderr


def _switch_until_the_journal(tmp_path, brings, refuses=False):
    """switch_to_target from its start to its first journal write, which
    stands for the switch here: nothing live has changed before it."""
    state, release = tmp_path / "state", tmp_path / "r/x/agent/updater"
    units = tmp_path / "units"
    for directory in (state, release, units):
        directory.mkdir(parents=True)
    (units / "agent.service").write_text("unit A")
    (release / "agent.service").write_text(brings)
    if refuses:
        units.chmod(0o555)
        if os.access(units, os.W_OK):
            pytest.skip("this account writes in any directory")
    result = _sh(
        "\n".join(
            [
                f"STATE_DIR={state} RELEASES_DIR={tmp_path / 'r'} J_DIR=x",
                f"AGENT_UNIT={units / 'agent.service'} RELEASE_UNIT=agent.service",
                f"BINARY_NAME=agent LAUNCHER={tmp_path / 'agent'} USER_MODE=1",
                "read_progress() { :; }; live_target() { echo /r/old; }",
                "swap_launcher() { echo switched; }; log() { :; }",
                'journal_save() { echo "$J_PHASE"; return 1; }',
                'compute_sha256() { sha256sum < "$1"; }',
                _function("same_content"),
                _function("copy_file"),
                _function("make_link"),
                _function("drop_way_back"),
                _function("prepare_way_back"),
                _function("switch_to_target"),
                "switch_to_target; rc=$?",
                '[ -z "$SW_UNIT_REFUSED" ] || echo locked; exit $rc',
            ]
        )
    )
    units.chmod(0o755)
    assert result.returncode == 2
    assert (units / "agent.service").read_text() == "unit A"
    return result.stdout, (units / "agent.service.fivenines-back").exists()


@pytest.mark.parametrize("brings, prepared", [("unit A", False), ("unit B", True)])
def test_the_way_back_of_the_unit_is_for_a_release_that_changes_it(
    tmp_path, brings, prepared
):
    assert _switch_until_the_journal(tmp_path, brings) == ("switching\n", prepared)


@pytest.mark.parametrize(
    "brings, reached", [("unit A", "switching\n"), ("unit B", "locked\n")]
)
def test_a_unit_directory_that_takes_no_file_stops_only_a_switch_that_changes_the_unit(
    tmp_path, brings, reached
):
    """It stops before the journal: nothing to roll back, nothing changed."""
    switched = _switch_until_the_journal(tmp_path, brings, refuses=True)
    assert switched == (reached, False)


def test_nothing_that_takes_time_follows_the_last_check_of_the_lock():
    """The agent's room is probed by a write, which may take seconds."""
    loop = _function("await_health").split("while :; do\n")[1]
    assert loop.count("agent_out_of_room") == 1
    assert loop.index("agent_out_of_room") < loop.rindex("if ! keep_lock; then")


@pytest.mark.parametrize("made", ["link", "directory"])
def test_the_uninstaller_removes_the_way_back_only_when_it_is_a_link(tmp_path, made):
    way_back = tmp_path / "fivenines_agent.fivenines-back"
    if made == "link":
        way_back.symlink_to("/nowhere")
    else:
        way_back.mkdir()
        (way_back / "notes").write_text("the operator's")
    result = _sh(
        "\n".join(
            [
                'chown() { :; }; id() { return 1; }; step_failed() { echo "$1"; }',
                'remove_as_owner() { rm -rf "$1"; }',
                _function("remove_agent_entries", UNINSTALLER),
                f"remove_agent_entries {tmp_path}",
            ]
        )
    )
    assert (result.returncode, result.stderr) == (0, ""), result.stdout
    if made == "link":
        assert not os.path.lexists(way_back)
        assert result.stdout.endswith("itself is left in place, empty.\n")
    else:
        assert (way_back / "notes").read_text() == "the operator's"
        assert result.stdout.endswith("else it holds: fivenines_agent.fivenines-back\n")


@pytest.mark.parametrize("stated, read", [("90", 90), ("08", 60), ("0", 60), ("", 60)])
def test_an_interval_the_shell_cannot_compute_with_is_not_read(stated, read):
    """08 is an error in $((...)), which would end the updater's run."""
    result = _sh(
        "\n".join(
            [
                "AGENT_CONFIG_DIR=/etc/agent HEALTH_MIN=1 HEALTH_MAX=3600",
                f"agent_read() {{ printf 'pid=5\\ninterval={stated}\\n'; }}",
                "valid_version() { :; }",
                _function("kv_text"),
                _function("valid_uint"),
                _function("read_progress"),
                _function("health_timeout"),
                'read_progress; health_timeout; echo " and goes on"',
            ]
        )
    )
    assert (result.stdout, result.stderr) == (f"{read * 3} and goes on\n", "")


LOCK_LOST = [
    "log() { :; }; keep_lock() { return 1; }",
    _function("hold_lock_or_end"),
]


def test_a_switch_cut_short_is_not_rolled_back_once_the_lock_is_lost():
    result = _sh(
        "\n".join(
            [
                *LOCK_LOST,
                "agent_out_of_room() { echo probed; }",
                _function("switch_cut_short"),
                "switch_cut_short; echo rolled back",
            ]
        )
    )
    assert (result.returncode, result.stdout) == (1, "probed\n"), result.stderr


def test_a_rollback_deletes_nothing_once_the_lock_is_lost():
    result = _sh(
        "\n".join(
            [
                *LOCK_LOST,
                "J_REASON=interrupted J_FROM_LINK= J_UNIT_SAVED= J_MODE= J_DIR=x",
                "journal_save() { :; }; release_dir_of() { :; }",
                "restart_agent() { echo restarted; }",
                "discard_staged() { echo deleted; }",
                _function("roll_back"),
                "roll_back",
            ]
        )
    )
    assert (result.returncode, result.stdout) == (1, "restarted\n"), result.stderr


@pytest.mark.parametrize("held_by", ["link", "file"])
def test_the_way_back_takes_the_place_of_a_link_only(tmp_path, held_by):
    way_back = tmp_path / "current.fivenines-back"
    if held_by == "link":
        way_back.symlink_to("/nowhere")
    else:
        way_back.write_text("the operator's")
    functions = "".join(
        _function(name) for name in ("make_link", "drop_way_back", "prepare_way_back")
    )
    settings = f"LAUNCHER={tmp_path / 'current'} USER_MODE=1 J_FROM_LINK=/r/old\n"
    result = _sh(settings + functions + "prepare_way_back")
    assert (result.returncode, result.stderr) == (0, "")
    if held_by == "link":
        assert os.readlink(way_back) == "/r/old"
    _sh(settings + functions + "drop_way_back")
    if held_by == "link":
        assert not os.path.lexists(way_back)
    else:
        assert way_back.read_text() == "the operator's"


def _resumed(
    boot,
    deadline,
    reopened="",
    runs=True,
    stated=60,
    up=1000,
    start=0,
    main="",
    length="",
):
    """reconcile() 1000 s after a boot, for a release whose window was opened on
    the boot BOOT ("now": this one). Its agent RUNS or not, and its record states
    a report every STATED s; the machine says it is UP for so long, and the
    agent's process began START clock ticks after its boot. MAIN: what the
    service's main process looks like. LENGTH: the seconds the window was opened
    for. Prints the boot and the end of the window it is judged in, then the note
    that the window was opened again on one boot."""
    result = _sh(
        "\n".join(
            [
                "MODE=run J_FROM_LINK=/r/old HEALTH_POLL=0 J_DIR=x J_TARGET=1.2.3",
                "HEALTH_MIN=300 HEALTH_MAX=3600 REQUIRED_TICKS=2 TICK_MARGIN=120",
                f"J_PHASE=restarted J_BOOT={boot} J_DEADLINE={deadline}",
                f"J_REOPENED={reopened} P_INTERVAL=60 J_TIMEOUT={length}",
                "recover_replaced() { :; }; journal_load() { :; }; log() { :; }",
                "live_target() { echo /r/x; }; release_dir_of() { echo x; }",
                f"boot_id() {{ echo now; }}; uptime_s() {{ echo {up}; }}",
                f"proc_start() {{ echo {start}; }}",
                f"service_main_process() {{ SM_PID= SM_ENDED=; {main} }}",
                "own_agent_pids() { echo 5; }",
                f"agent_process_of() {{ {'true' if runs else 'false'}; }}",
                f"read_progress() {{ P_INTERVAL={stated}; }}; journal_save() {{ :; }}",
                'judge_target() { echo "$J_BOOT $J_DEADLINE $J_REOPENED"; J_PHASE=closed; }',
                _function("valid_uint"),
                _function("health_timeout"),
                _function("start_health_window"),
                _function("window_to_reopen"),
                _function("reconcile"),
                "reconcile",
            ]
        )
    )
    assert (result.returncode, result.stderr) == (0, "")
    return result.stdout


@pytest.mark.parametrize("reopened", ["", "1"])
@pytest.mark.parametrize("runs", [True, False])
def test_every_reboot_opens_the_whole_window_again(reopened, runs):
    """The first and the second one, whatever the agent does: the end of the
    window is on another boot's clock."""
    assert _resumed("before", 99999, reopened, runs) == f"now 1300 {reopened}\n"


@pytest.mark.parametrize("stated, end", [(3600, 4600), (300, 1900)])
def test_a_reboot_leaves_the_time_of_two_reports_to_a_new_interval(stated, end):
    """From a report an hour to one every 5 minutes, across a second reboot:
    the record still states the hour, or already the 5 minutes. Two reports
    and the margin take 420 s from the start of the agent, at 990."""
    assert _resumed("before", 99999, "1", stated=stated) == f"now {end} 1\n"
    assert end >= 990 + 300 + 120


@pytest.mark.parametrize("deadline", [500, 1001, 1299])
def test_on_one_boot_the_window_is_opened_again_once(deadline):
    """Over or not: nobody watched the agent, or knows how long it ran."""
    assert _resumed("now", deadline) == "now 1300 1\n"
    assert _resumed("now", deadline, reopened="1") == f"now {deadline} 1\n"


# No agent's record: read as one report a minute. Then the longest window, one
# no updater opens, and one that is no number.
@pytest.mark.parametrize(
    "length, end", [(2700, 3700), (3600, 4600), (3601, 1300), ("2700s", 1300)]
)
def test_on_one_boot_a_window_opened_again_is_never_a_shorter_one(length, end):
    """The one it had was sized by a report every 15 minutes; it ended at 2800,
    or an hour from now for the longest."""
    assert _resumed("now", 2800, length=length) == f"now {end} 1\n"
    assert _resumed("before", 2800, length=length) == "now 1300 \n"


@pytest.mark.parametrize("start", [100, 99_900, 10**9])
@pytest.mark.parametrize("up", [5, 1000, 10**6])
def test_the_clocks_of_a_container_change_nothing(up, start):
    """Its uptime can be its own, far behind or ahead of the clock that dates
    its processes: a young agent and an old one get the same window."""
    assert _resumed("now", 500, up=up, start=start) == f"now {up + 300} 1\n"


def test_an_agent_met_between_two_starts_gets_its_window():
    """Its service starts it again a few seconds after a crash."""
    main = (
        "looks=$((looks + 1)); if [ $looks -lt 3 ]; then SM_ENDED=1; else SM_PID=7; fi;"
    )
    alive = "agent_process_of() { [ $1 = 7 ]; };"
    assert _resumed("now", 500, main=alive + main) == "now 1300 1\n"


def test_on_one_boot_only_while_an_agent_of_the_release_runs():
    assert _resumed("now", 500, runs=False) == "now 500 \n"


def _watched(tmp_path, looks, reports_at=99, watch="", agents="", init="systemd"):
    """await_health() with a window that ends at 1300, its looks at the uptimes
    LOOKS (the first one before the loop). The agent reports at look REPORTS_AT;
    AGENTS: how many of its processes each look finds (user installation).
    Prints each end of the window written to the journal, then the verdict, the
    look it came at and the end of the window."""
    uptimes = tmp_path / "uptimes"
    uptimes.write_text("".join(f"{look}\n" for look in looks))
    result = _sh(
        "\n".join(
            [
                f"INIT={init} HEALTH_POLL=0 J_DEADLINE=1300 USER_GONE_GRACE=30",
                *re.findall(r"^(?:HEALTH_GAP|CRASH_LIFE).*$", UPDATER, re.M),
                "service_main_process() { :; }; start_ended_late() { false; }",
                f"LOOK=0; AGENTS='{agents}'",
                f"uptime_s() {{ head -n 1 {uptimes}; sed -i 1d {uptimes}; }}",
                "keep_lock() { :; }; agent_out_of_room() { false; }",
                "watch_main_process() { false; }; version_of_dir() { echo 1.2.3; }",
                "await_health_once() {",
                "  LOOK=$((LOOK + 1)); H_VERDICT=healthy",
                f'  [ "$LOOK" -ge {reports_at} ]',
                "}",
                'own_agent_pids() { echo "$AGENTS" | cut -c "$LOOK" | tr -d 0; }',
                'journal_save() { echo "$J_DEADLINE"; }; log() { :; }',
                _function("valid_uint"),
                _function("await_health"),
                f"await_health x '' {watch}",
                'echo "$H_VERDICT $LOOK $J_DEADLINE"',
            ]
        )
    )
    assert (result.returncode, result.stderr) == (0, "")
    return result.stdout.splitlines()


def test_time_nobody_ran_is_given_back_to_the_window(tmp_path):
    """The machine was away from 1005 to 1425. The agent, which its init system
    starts again then, has the rest of the window to report."""
    looks = [1000, 1005, 1425, 1430, 1500]
    assert _watched(tmp_path, looks, reports_at=4) == ["1720", "healthy 4 1720"]


def test_the_window_ends_when_its_time_was_watched(tmp_path):
    looks = [1000, *range(1060, 1301, 60)]
    assert _watched(tmp_path, looks) == ["timeout 5 1300"]


def test_time_is_given_back_three_times_at_most(tmp_path):
    """Else a clock that never stops jumping would keep a release unjudged."""
    looks = [1000, *range(1100, 2001, 100)]
    assert _watched(tmp_path, looks) == ["1400", "1500", "1600", "timeout 6 1600"]


def test_a_rollbacks_wait_gets_its_time_back_and_writes_nothing(tmp_path):
    looks = [1000, 1005, 1425, 1430]
    assert _watched(tmp_path, looks, 3, "local") == ["healthy 3 1720"]


@pytest.mark.parametrize(
    "looks, verdict",
    [
        ([1000, 1005, 1425, 1430, 1440], ["1720", "healthy 5 1720"]),
        ([1000, 1005, 1010, 1040, 1045], ["crash_loop 3 1300"]),
    ],
)
def test_a_user_agent_is_not_gone_for_the_time_nobody_ran(tmp_path, looks, verdict):
    """None runs at the first three looks: 5 seconds of it were watched, or 35."""
    assert _watched(tmp_path, looks, 5, agents="00011", init="user") == verdict


def _judged(tmp_path, processes, opened, deadline="", watch="", asleep=(0, 0)):
    """await_health() on a clock of its own, over the PROCESSES systemd starts
    one after another: (start, ready, end), ready or end None for never. An
    agent reports as soon as it is ready, then each minute. The run looks from
    OPENED on, at a window it opens there, or at one that ended at DEADLINE.
    The machine is suspended from ASLEEP's first time to its second.
    Prints the verdict, the time it came at, and the processes counted as
    ended by themselves."""
    rows = []
    for pid, (start, ready, end) in enumerate(processes, 101):
        after = processes[pid - 100][0] if pid - 100 < len(processes) else 10**6
        ready, end = ready or 10**6, end or 10**6
        times = f"{start}000000"
        rows += [
            f"{start} {min(ready, end)} {pid} start {times} 0 0",
            f"{ready} {end} {pid} running {times} 0 {ready}",
            f"{end} {after} {pid} auto-restart {times} {end}000000 0",
        ]
    table = tmp_path / "service"
    table.write_text("\n".join(rows) + "\n")
    names = """valid_uint kv_text health_timeout start_health_window required_ticks
        widen_health_window acked_matches process_reported watch_main_process
        service_main_process await_health_once await_health"""
    if "\nstart_ended_late() {" in UPDATER:
        names += " start_ended_late"
    result = _sh(
        "\n".join(
            [
                *re.findall(
                    r"^(?:HEALTH|CRASH|START|REQUIRED|TICK|ANSWER)_\w+=\d+$",
                    UPDATER,
                    re.M,
                ),
                f"INIT=systemd NOW={opened} P_INTERVAL=60 LOG= SW_RESTARTED=1",
                f"row() {{ awk -v now=$NOW '$1 <= now && now < $2' {table}; }}",
                "uptime_s() { echo $NOW; }; sleep() { NOW=$((NOW + $1)); suspend; }",
                f"suspend() {{ [ $NOW -lt {asleep[0]} ] || [ $NOW -ge {asleep[1]} ]"
                f" || NOW={asleep[1]}; }}",
                "timeout() {",
                '  row | awk \'{ print "ExecMainPID=" $3 "\\nSubState=" $4;',
                '    print "ExecMainStartTimestampMonotonic=" $5;',
                '    print "ExecMainExitTimestampMonotonic=" $6 }\'',
                "}",
                "read_progress() {",
                "  set -- $(row); [ ${7:-0} -gt 0 ] || return 1",
                f"  awake=$NOW; [ $NOW -lt {asleep[1]} ]"
                f" || awake=$((NOW - {asleep[1] - asleep[0]}))",
                "  P_PID=$3 P_TICKS=$(((awake - $7) / 60 + 1)) P_IDLE=0",
                "  P_INTERVAL=60 P_VERSION=1.2.3 P_BOOT=now",
                "}",
                "read_acked() { A_PID=$P_PID A_BOOT=now A_VERSION=1.2.3 A_OK=1; }",
                "boot_id() { echo now; }; version_of_dir() { echo 1.2.3; }",
                "agent_process_running() { :; }; agent_out_of_room() { false; }",
                "keep_lock() { :; }; journal_save() { :; }; log() { :; }",
                *map(_function, names.split()),
                "start_health_window",
                f"J_DEADLINE={deadline or '$J_DEADLINE'}",
                f"await_health x '' {watch}",
                'echo "$H_VERDICT $NOW $ah_ends"',
            ]
        )
    )
    assert (result.returncode, result.stderr) == (0, "")
    return result.stdout.strip()


# Value: protects=a release on a slow machine, whose start systemd ends at its limit, then starts again; fails_when=a process that ended before the first look is dated from that look; why_new=every earlier check had processes that began under the updater's eyes; seam=systemctl answers from a table, on the test's clock; no_claim=what a real systemd answers
@pytest.mark.parametrize("limit", [90, 300])
def test_a_start_cut_at_its_limit_is_no_crash(tmp_path, limit):
    """The switch waits for that start: the window opens as it is cut. Then two
    real crashes, and a start that works."""
    again = limit + 5
    processes = [
        (1, None, limit),
        (again, None, again + 2),
        (again + 7, None, again + 9),
        (again + 14, again + 20, None),
    ]
    assert _judged(tmp_path, processes, limit) == f"healthy {limit + 85} 2"


def test_three_quick_crashes_roll_back_at_once(tmp_path):
    processes = [(1, None, 2), (7, None, 9), (14, None, 16), (21, None, 23)]
    assert _judged(tmp_path, processes, 0) == "crash_loop 20 3"


# Value: protects=a release that a machine restarted meanwhile starts slowly, judged before systemd gave up on it; fails_when=the window ends while systemd still waits for the agent, or before its two reports; why_new=the switch waits for the start, these waits do not; seam=as above; no_claim=as above
def test_a_slow_start_after_a_reboot_is_judged_once_it_reported(tmp_path):
    """The window opens again at 1000 and the agent is ready 250 s later."""
    assert _judged(tmp_path, [(995, 1245, None)], 1000) == "healthy 1305 0"


def test_a_slow_start_before_the_machine_was_suspended_is_waited_for(tmp_path):
    """Ready at 290 of a window of 300, asleep from 300 to 700."""
    processes = [(0, 290, None)]
    assert _judged(tmp_path, processes, 0, asleep=(300, 700)) == "healthy 750 0"


def test_a_slow_start_met_by_a_later_run_is_judged_once_it_reported(tmp_path):
    """The window ended long before that run, which does not open it again."""
    assert _judged(tmp_path, [(1900, 2100, None)], 2000, 500) == "healthy 2160 0"


def test_a_rollbacks_wait_outlasts_a_slow_start(tmp_path):
    """The first start of the version put back was cut, the second is slow."""
    processes = [(1, None, 300), (305, 604, None)]
    assert _judged(tmp_path, processes, 300, watch="local") == "healthy 605 0"


@pytest.mark.parametrize("deadline, end", [("", 905), (100, 605)])
def test_starts_that_never_end_do_not_hold_the_window_for_ever(tmp_path, deadline, end):
    processes = [(n * 305 + 1, None, n * 305 + 300) for n in range(9)]
    assert _judged(tmp_path, processes, 300, deadline) == f"timeout {end} 0"


def test_the_updater_knows_the_longest_start_of_the_agents_unit():
    with open(os.path.join(_ROOT, "fivenines-agent.service")) as f:
        unit = dict(re.findall(r"^(\w+)=(\d+)$", f.read(), re.M))
    longest = int(unit["TimeoutStartSec"]) + int(unit["RestartSec"])
    assert re.search(r"^START_MAX=(\d+)$", UPDATER, re.M).group(1) == str(longest)


# What systemctl show answers, measured on systemd 257: a stop reads loaded,
# inactive, success; one that ends by systemd's own KILL failed, timeout; one
# whose agent is sent a KILL by hand failed, signal; an agent that ends by
# itself activating, signal while it is started again, then failed, exit-code.
# systemd starts none of the failed ones again.
def _systemd(load, active, restart="always", result="success"):
    return f"Result={result}\\nRestart={restart}\\nLoadState={load}\\nActiveState={active}\\n"


@pytest.mark.parametrize(
    "init, says, launcher, stopped",
    [
        ("systemd", _systemd("loaded", "inactive"), True, True),
        ("systemd", _systemd("masked", "inactive", "no"), True, True),
        # A stop whose agent did not end in time.
        ("systemd", _systemd("loaded", "failed", result="timeout"), True, True),
        ("systemd", _systemd("masked", "failed", "no", "signal"), True, True),
        # Ended by itself, too often for systemd to start it again.
        ("systemd", _systemd("loaded", "failed", result="exit-code"), True, False),
        # The same, or a KILL sent by hand during a stop: nothing tells them apart.
        ("systemd", _systemd("loaded", "failed", result="signal"), True, False),
        # A unit of the operator's that starts nothing again.
        ("systemd", _systemd("loaded", "failed", "no", "timeout"), True, False),
        ("systemd", _systemd("loaded", "active"), True, False),
        ("systemd", _systemd("masked", "active"), True, False),
        ("systemd", _systemd("loaded", "activating", result="signal"), True, False),
        ("systemd", _systemd("not-found", "inactive", "no"), True, False),
        ("systemd", "", True, False),
        ("openrc", 0, True, False),
        ("openrc", 3, True, True),
        ("openrc", 3, False, False),
        ("openrc", 32, True, False),
        ("user", 3, True, False),
    ],
)
@pytest.mark.parametrize("mode", ["auto", "update-now"])
def test_an_automatic_run_leaves_a_stopped_service_alone(
    tmp_path, init, says, launcher, stopped, mode
):
    """A switch would start again what an operator stopped. A service that
    failed by itself gets its new version, and --update-now is the operator's
    own word."""
    for name in ("systemctl", "rc-service"):
        answer = f"printf '{says}'" if init == "systemd" else f"exit {says}"
        (tmp_path / name).write_text(f"#!/bin/sh\n{answer}\n")
        (tmp_path / name).chmod(0o755)
    outcome = _sh(
        "\n".join(
            [
                f"INIT={init} MODE={mode} TARGET=1.2.3 PATH={tmp_path}:$PATH",
                f"LAUNCHER={tmp_path}/{'systemctl' if launcher else 'none'}",
                'live_version() { echo "$LIVE"; }; log() { echo "$*"; }',
                "live_target() { echo releases/x; }; release_dir_of() { echo x; }",
                # The first thing asked about a version that may be installed.
                'below_min_version() { echo "looks at $1"; exit 0; }',
                _function("kv_text"),
                _function("agent_stopped_by_hand"),
                _function("handle_request"),
                "LIVE=1.2.3; handle_request; LIVE=1.2.2; handle_request",
            ]
        )
    )
    waits = "the agent's service is stopped: 1.2.3 waits until it runs again\n"
    expected = waits if stopped and mode == "auto" else "looks at 1.2.3\n"
    assert (outcome.returncode, outcome.stdout) == (0, expected), outcome.stderr


@pytest.mark.parametrize(
    "then, stopped",
    [("inactive", True), ("active", False), ("activating", False), ("", True)],
)
@pytest.mark.parametrize("init", ["systemd", "openrc"])
def test_a_service_that_is_stopping_is_waited_for(tmp_path, init, then, stopped):
    """An operator's stop takes the agent's time to end: what it ends in tells
    it from a restart. One that never ends is a stop."""
    if init == "systemd":
        stopping, ends = (
            f"printf '{_systemd('loaded', x)}'" for x in ("deactivating", then)
        )
    else:
        ends = {"inactive": "exit 3", "active": "exit 0", "activating": "exit 8"}.get(
            then
        )
        stopping = "exit 4"
    ended = (
        f"[ $(wc -l < {tmp_path}/slept) -lt 3 ] || {{ {ends}; exit; }}\n"
        if then
        else ""
    )
    for name in ("systemctl", "rc-service"):
        (tmp_path / name).write_text(f"#!/bin/sh\n{ended}{stopping}\n")
        (tmp_path / name).chmod(0o755)
    (tmp_path / "slept").write_text("")
    outcome = _sh(
        "\n".join(
            [
                f"INIT={init} PATH={tmp_path}:$PATH LAUNCHER={tmp_path}/systemctl",
                f"sleep() {{ echo $1 >> {tmp_path}/slept; }}",
                next(x for x in UPDATER.splitlines() if x.startswith("STOP_WAIT=")),
                _function("kv_text"),
                _function("agent_stopped_by_hand"),
                "agent_stopped_by_hand && echo stopped",
                f"awk '{{ s += $1 }} END {{ print s }}' {tmp_path}/slept",
            ]
        )
    )
    said = ["stopped"] * stopped + ["6" if then else "120"]
    assert (outcome.stdout.split(), outcome.stderr) == (said, "")


@pytest.mark.parametrize("fails_with", [1, 124])
@pytest.mark.parametrize("seen, stopped", [(["deactivating"], True), ([], False)])
def test_a_service_seen_stopping_that_no_longer_answers_is_stopped(
    tmp_path, seen, stopped, fails_with
):
    """systemctl fails, or its ten seconds are over. Silent from the first
    look, nothing tells that somebody stopped the service."""
    (tmp_path / "looks").write_text("".join(f"{state}\n" for state in seen))
    outcome = _sh(
        "\n".join(
            [
                f"INIT=systemd STOP_WAIT=120; cd {tmp_path}",
                'timeout() { shift; "$@"; }; sleep() { echo "$1" >> slept; }',
                "systemctl() {",
                "    state=$(head -n 1 looks); sed -i 1d looks",
                f'    [ -n "$state" ] || {{ echo refused >&2; return {fails_with}; }}',
                f"    printf '{_systemd('loaded', '%s')}' \"$state\"",
                "}",
                _function("kv_text"),
                _function("agent_stopped_by_hand"),
                "if agent_stopped_by_hand; then echo stopped; else echo runs; fi",
                "cat slept 2> /dev/null",
            ]
        )
    )
    said = ["stopped", "2"] if stopped else ["runs"]
    assert (outcome.stdout.split(), outcome.stderr) == (said, "")


# What rc-service status ends with, measured on OpenRC 0.48 to 0.64: 0, 3, 4,
# 8, 16, 32 or 64 for a state; 1 when it cannot run, 137 once it is killed; when
# timeout ends it, 124 with GNU's and 1 with BusyBox's.
@pytest.mark.parametrize(
    "codes, stopped",
    [
        ("4 1", True),
        ("4 4 137", True),
        ("4 never", True),
        ("1", False),
        ("never", False),
        ("4 16", False),
        ("4 32", False),
        ("4 64", False),
    ],
)
def test_a_stop_seen_stands_when_openrc_no_longer_says_a_state(
    tmp_path, codes, stopped
):
    """A failure from the first look tells nothing, and a code of OpenRC's own
    is an answer. A look that never answers is ended by the system's timeout,
    here after one of its ten seconds."""
    (tmp_path / "looks").write_text("\n".join(codes.split()) + "\n")
    (tmp_path / "rc-service").write_text(
        f"#!/bin/sh\ncd {tmp_path}\ncode=$(head -n 1 looks); sed -i 1d looks\n"
        '[ "$code" != never ] || { sleep 5; exit 0; }\nexit "$code"\n'
    )
    (tmp_path / "timeout").write_text(
        f'#!/bin/sh\necho "$*" >> {tmp_path}/asked\nshift\n'
        f'exec {shutil.which("timeout")} 1 "$@"\n'
    )
    for name in ("rc-service", "timeout"):
        (tmp_path / name).chmod(0o755)
    outcome = _sh(
        "\n".join(
            [
                f"INIT=openrc STOP_WAIT=120 PATH={tmp_path}:$PATH",
                f"LAUNCHER={tmp_path}/rc-service",
                "sleep() { :; }",
                _function("agent_stopped_by_hand"),
                "if agent_stopped_by_hand; then echo stopped; else echo runs; fi",
            ]
        )
    )
    said = "stopped\n" if stopped else "runs\n"
    assert (outcome.stdout, outcome.stderr) == (said, "")
    assert (tmp_path / "looks").read_text() == "", "a look more or less than told"
    asked = ["10 rc-service fivenines-agent status"] * len(codes.split())
    assert (tmp_path / "asked").read_text().splitlines() == asked


@pytest.mark.parametrize(
    "result, open_switch, then",
    [
        ("in_progress", False, "1.2.3 1.2.2 failed interrupted"),
        ("in_progress", True, "1.2.3 1.2.2 in_progress "),
        ("installed", False, "1.2.3 1.2.2 installed "),
        ("", False, "1.2.3 1.2.2  "),
    ],
)
def test_an_attempt_left_in_progress_is_closed_by_the_next_run(
    tmp_path, result, open_switch, then
):
    """Its last word was refused (a full disk) or never came (a kill): the
    status says so, unless the switch itself is still open."""
    (tmp_path / "last").write_text(
        f"version=1.2.3\nfrom=1.2.2\nresult={result}\nreason=\nat=5\n"
    )
    read = "echo " + " ".join(
        f'"$(kv "$STATE_DIR/last" {key})"'
        for key in ("version", "from", "result", "reason")
    )
    outcome = _sh(
        "\n".join(
            [
                f"STATE_DIR={tmp_path} MODE=auto",
                'state_write() { printf %s "$3" > "$STATE_DIR/$1"; }',
                f"now() {{ echo 9; }}; reconcile() {{ return {int(open_switch)}; }}",
                "read_release_source() { :; }; updater_enabled() { false; }",
                f"log() {{ :; }}; write_status() {{ {read}; }}",
                _function("kv"),
                _function("last_record"),
                _function("close_last_record"),
                _function("run_once"),
                "run_once",
            ]
        )
    )
    assert (outcome.stdout, outcome.stderr) == (then + "\n", "")


def _way_back_of_the_unit(tmp_path, then, live=0o644):
    """prepare_way_back() for a release that brings another definition, then
    THEN; the mode of each copy as it is made is printed."""
    state, release = tmp_path / "state", tmp_path / "r/x/agent/updater"
    for directory in (state, release):
        directory.mkdir(parents=True)
    unit = tmp_path / "agent.unit"
    for path, text in (
        (state / "previous-unit", "unit A"),
        (unit, "unit A"),
        (release / "agent.unit", "unit B"),
    ):
        path.write_text(text)
        path.chmod(live)
    result = _sh(
        "\n".join(
            [
                "umask 022",
                f"STATE_DIR={state} RELEASES_DIR={tmp_path / 'r'} J_DIR=x",
                f"AGENT_UNIT={unit} RELEASE_UNIT=agent.unit BINARY_NAME=agent",
                f"LAUNCHER={tmp_path / 'agent'} USER_MODE=1 J_FROM_LINK= J_UNIT_SAVED=1",
                'compute_sha256() { sha256sum < "$1"; }',
                "place_file() { echo placed; }",
                # What the copy says is read by the updater: another way out.
                'exec 3>&1; cp() { command cp "$@" && stat -c %a "$2" >&3; }',
                _function("same_content"),
                _function("copy_file"),
                _function("drop_way_back"),
                _function("prepare_way_back"),
                _function("restore_unit"),
                "prepare_way_back || echo refused",
                then,
            ]
        )
    )
    assert (result.returncode, result.stderr) == (0, "")
    return result.stdout, unit


@pytest.mark.parametrize("live", [0o600, 0o644, 0o755])
def test_the_copy_of_the_unit_is_made_readable_by_its_owner_alone(tmp_path, live):
    """Whatever the mode of the one in place: an operator may have restricted
    it, and the copy waits beside it."""
    printed, unit = _way_back_of_the_unit(tmp_path, ":", live)
    way_back = tmp_path / "agent.unit.fivenines-back"
    assert printed == "600\n"
    assert way_back.stat().st_mode & 0o7777 == 0o600
    assert unit.stat().st_mode & 0o7777 == live


@pytest.mark.parametrize("mode", [0o755, 0o644])
def test_a_rollback_puts_the_unit_back_with_the_mode_its_init_system_needs(
    tmp_path, mode
):
    """OpenRC runs its file (755), systemd reads its own (644)."""
    printed, unit = _way_back_of_the_unit(
        tmp_path, f'echo "unit B" > "$AGENT_UNIT"; restore_unit {mode:o}'
    )
    assert printed == "600\n"
    assert unit.read_text() == "unit A"
    assert unit.stat().st_mode & 0o7777 == mode
    assert not (tmp_path / "agent.unit.fivenines-back").exists()


def test_a_directory_of_the_name_of_the_copy_receives_nothing(tmp_path):
    held = tmp_path / "agent.unit.fivenines-back"
    held.mkdir(mode=0o755)
    printed, unit = _way_back_of_the_unit(
        tmp_path, 'echo "unit B" > "$AGENT_UNIT"; restore_unit 644'
    )
    assert printed == "placed\n"
    assert (list(held.iterdir()), held.stat().st_mode & 0o7777) == ([], 0o755)


@pytest.mark.parametrize(
    "init, unit",
    [
        ("systemd", "systemd/system/fivenines-agent.service"),
        ("openrc", "init.d/fivenines-agent"),
    ],
)
@pytest.mark.parametrize("live", [True, False])
def test_the_uninstaller_removes_the_copy_of_the_unit_a_cut_switch_left(
    tmp_path, init, unit, live
):
    """Whether the unit itself is still there or not, and nothing else."""
    start = UNINSTALLER.index("# Service management (skip in test mode)")
    end = UNINSTALLER.index("# Remove the /etc/fivenines_agent directory", start)
    here = tmp_path / unit
    here.parent.mkdir(parents=True)
    names = [f"{here.name}.fivenines-back", "other"] + [here.name] * live
    for name in names:
        (here.parent / name).write_text("a unit")
    for command in ("systemctl", "rc-service", "rc-update"):
        (tmp_path / command).write_text("#!/bin/sh\n")
        (tmp_path / command).chmod(0o755)
    result = _sh(
        f'SYSTEM_TYPE={init} PATH="{tmp_path}:$PATH"\n'
        "step_failed() { echo $1; exit 1; }\n"
        + UNINSTALLER[start:end].replace("/etc/", f"{tmp_path}/")
    )
    assert (result.returncode, result.stderr) == (0, "")
    assert [path.name for path in here.parent.iterdir()] == ["other"]


@pytest.mark.parametrize("made", ["link", "file"])
def test_the_user_uninstaller_removes_the_way_back_only_when_it_is_a_link(
    tmp_path, made
):
    install, config = tmp_path / "inst", tmp_path / "cfg"
    for directory in (install, config, tmp_path / "bin"):
        directory.mkdir()
    # No crontab of the account that runs the tests.
    crontab = tmp_path / "bin/crontab"
    crontab.write_text("#!/bin/sh\necho 'no crontab for me' >&2\nexit 1\n")
    crontab.chmod(0o755)
    (install / "start.sh").write_text(f"export CONFIG_DIR='{config}'\n")
    (install / "current.fivenines-new").symlink_to("/nowhere")
    way_back = install / "current.fivenines-back"
    if made == "link":
        way_back.symlink_to("/nowhere")
    else:
        way_back.write_text("the user's")
    # It deletes itself: a copy.
    script = tmp_path / "uninstall.sh"
    script.write_text(USER_UNINSTALLER)
    result = subprocess.run(
        ["sh", str(script)],
        env={
            "PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}",
            "HOME": str(tmp_path),
            "FIVENINES_INSTALL_DIR": str(install),
            "FIVENINES_CONFIG_DIR": str(config),
        },
        input="y\n",
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    if made == "link":
        assert not install.exists()
    else:
        assert [entry.name for entry in install.iterdir()] == [way_back.name]
        assert way_back.read_text() == "the user's"


# What refuses a record: its new file, the bytes in it, or its rename.
_REFUSALS = {
    "mktemp": "mktemp() { return 1; }\nmv() { :; }\n",
    "write": 'mktemp() { ln -s /dev/full "$STATE_DIR/new" && echo "$STATE_DIR/new"; }\n'
    "mv() { :; }\n",
    "mv": "mv() { return 1; }\n",
}


def _not_written(
    tmp_path, free, inodes, writes="state_write journal 600 x", refused="mv"
):
    """What is said of a record that is REFUSED, with FREE KB there."""
    return _sh(
        f"STATE_DIR={tmp_path} USER_MODE=0 RECORD_ROOM_KB=64 RECORD_ROOM_INODES=8\n"
        'NOT_WRITTEN=""\nlog() { echo "$1"; }\nsync() { :; }\n'
        + _REFUSALS[refused]
        + f"df() {{ printf 'h\\nfs 1 1 {free} 1 /\\n'; }}\n"
        f"stat() {{ echo '{inodes}'; }}\n"
        + _function("valid_uint")
        + _function("say_not_written")
        + _function("state_write")
        + writes
    )


# Value: protects=the operator whose disk is full, told where to make room and not only that a file was refused; fails_when=a full disk, one without inodes and a file refused for another reason read the same; why_new=new message; seam=df, stat, mktemp and mv replaced; no_claim=what a real full disk refuses, played in ci/test-updater.sh
@pytest.mark.parametrize("refused", _REFUSALS)
@pytest.mark.parametrize(
    "free, inodes, said",
    [
        (4, "1000 900", "the disk is full (4 KB free)"),
        (900000, "1000 0", "the disk has no inode left (0 free)"),
        (900000, "1000 900", "with 900000 KB free: something else holds this file"),
        # A file system that counts no inode (btrfs).
        (900000, "0 0", "with 900000 KB free: something else holds this file"),
    ],
)
def test_a_record_not_written_says_why(tmp_path, free, inodes, said, refused):
    result = _not_written(tmp_path, free, inodes, refused=refused)
    assert result.returncode == 1
    assert result.stdout.startswith(f"could not write {tmp_path}/journal")
    assert said in result.stdout
    assert os.listdir(tmp_path) == []


# Value: protects=an hourly log that stays readable while the disk is full; fails_when=each refused write of a run adds its line, or a second record's refusal is not said; why_new=new message; seam=as above; no_claim=nothing across runs
def test_a_record_not_written_is_said_once_a_run(tmp_path):
    writes = "\n".join(
        f"state_write {name} 600 x" for name in ("last", "last", "status")
    )
    result = _not_written(tmp_path, 0, "1000 900", writes)
    assert [
        line.split(":")[0].rsplit("/", 1)[1] for line in result.stdout.splitlines()
    ] == ["last", "status"]


# Value: protects=a person who reads why an installed release's update did not end; fails_when=the updater ends there without a line; why_new=systemd that answers too late was met on a slow machine; seam=systemctl and the records' writers are stubs; no_claim=what the next run does (ci/test-updater.sh)
@pytest.mark.parametrize(
    "fails, step",
    [
        ("systemctl", "systemctl daemon-reload"),
        ("place_file", "the updater's own files"),
        ("raise_high_water", "the updater's records"),
        ("seed_min_version", "the updater's records"),
    ],
)
def test_an_update_whose_end_fails_names_the_step(tmp_path, fails, step):
    updater = tmp_path / "x" / "agent" / "updater"
    updater.mkdir(parents=True)
    (updater / "fivenines_updater.sh").touch()
    done = "mark_committed raise_high_water clear_failed clear_backoff forget_switch"
    done += " drop_way_back place_file state_write refresh_shell_units systemctl"
    done += " seed_min_version write_release_record prune_releases last_record"
    result = _sh(
        "\n".join(
            [
                f"RELEASES_DIR={tmp_path} BINARY_NAME=agent J_DIR=x J_TARGET=1.2.3",
                f"INIT=systemd SYSTEMD_DIR={tmp_path}/none USER_MODE=0 J_MODE=run",
                *(f"{name}() {{ :; }}" for name in done.split()),
                "journal_save() { :; }; older_than_updater() { false; }",
                'log() { echo "$1"; }',
                f"{fails}() {{ return 1; }}",
                _function("install_updater_units"),
                _function("finish_commit_steps"),
                "INSTALLED_UNFINISHED=4",
                _function("finish_commit"),
                "finish_commit",
            ]
        )
    )
    assert (result.returncode, result.stderr) == (4, "")
    assert result.stdout == (
        "1.2.3 is installed, but the end of its update did not finish "
        f"({step}): the next run goes on with it\n"
    )


# Value: protects=an agent stopped for an update that never began: its script must read a failure and start it again; fails_when=the status of an earlier update's unfinished end is the one of a release this run installed; why_new=one status told both; seam=the last steps fail, all else is a stub; no_claim=what the scripts do of it (ci/test-signing.sh)
@pytest.mark.parametrize("call, code", [("judge_target", 4), ("reconcile", 1)])
def test_only_a_release_this_run_installed_reads_as_unfinished(call, code):
    names = "judge_target commit_target finish_commit reconcile"
    script = [
        "INSTALLED_UNFINISHED=4 J_MODE=no-service J_PHASE=committed J_FINISHED=0",
        "recover_replaced() { :; }; journal_load() { :; }; journal_save() { :; }",
        "log() { :; }; finish_commit_steps() { return 1; }; hold_lock_or_end() { :; }",
        "forget_switch() { :; }; valid_uint() { false; }",
        *(_function(name) for name in names.split()),
        call,
    ]
    result = _sh("\n".join(script))
    assert (result.returncode, result.stderr) == (code, "")


# Value: protects=an update that two runs would judge or roll back at once; fails_when=the lock is not looked at after the last reading of the agent's records, or after a start that took minutes; why_new=both waits got longer than the looks around them; seam=await_health and the restart are stubs; no_claim=who takes the lock (the next test)
@pytest.mark.parametrize("verdict", ["healthy", "timeout"])
def test_a_verdict_is_never_acted_on_without_the_lock(verdict):
    script = [
        f"await_health() {{ H_VERDICT={verdict} AH_NO_ROOM=; }}",
        "keep_lock() { return 1; }; log() { :; }",
        "commit_target() { echo committed; }; roll_back() { echo back; }",
        _function("hold_lock_or_end"),
        _function("judge_target"),
        "J_MODE=run; judge_target",
    ]
    result = _sh("\n".join(script))
    assert (result.returncode, result.stdout, result.stderr) == (1, "", "")


def test_a_switch_whose_start_outlived_its_installer_asks_for_the_lock():
    script = [
        "INIT=systemd J_MODE=install AGENT_UNIT= RELEASES_DIR=/x BINARY_NAME=a J_DIR=d",
        "for f in read_progress live_target prepare_way_back swap_launcher; do",
        '  eval "$f() { :; }"; done; legacy_launcher() { false; }; log() { :; }',
        "journal_save() { echo $J_PHASE; }; restart_agent() { echo started; }",
        "start_health_window() { :; }; keep_lock() { return 1; }",
        _function("hold_lock_or_end"),
        _function("switch_to_target"),
        "switch_to_target",
    ]
    result = _sh("\n".join(script))
    assert (result.returncode, result.stdout) == (1, "switching\nstarted\n")


@pytest.mark.parametrize("shell", ["sh", "bash"])
def test_a_long_list_of_committed_releases_is_read_without_a_word(tmp_path, shell):
    """The name is the first of a list longer than a pipe holds."""
    if not shutil.which(shell):
        pytest.skip(f"no {shell}")
    names = [f"1.2.{n}-0123456789ab" for n in range(9999)]
    (tmp_path / "committed").write_text("\n".join(names) + "\n")
    script = [
        f"trap '' PIPE; STATE_DIR={tmp_path}; valid_release_dir() {{ :; }}",
        _function("committed_dirs"),
        _function("is_committed"),
        f"is_committed {names[0]}; echo $?; is_committed 9.9.9-x; echo $?",
    ]
    result = subprocess.run(
        [shell, "-c", "\n".join(script)], capture_output=True, text=True, timeout=30
    )
    assert (result.stdout, result.stderr) == ("0\n1\n", "")


# Value: protects=a host whose installer ends while the system updater still judges a release; fails_when=the run goes on without the lock, beside the next automatic one; why_new=only the user updater was asked; seam=the lock's path is rewritten, the caller is a sleep; no_claim=a whole update (ci/test-updater-user.sh plays the user one)
@pytest.mark.parametrize(
    "caller, code, holder",
    [
        ("alive", 0, "caller"),
        ("released", 0, "run"),
        ("killed", 0, "run"),
        ("replaced", 1, "other"),
        ("resumed", 1, ""),
    ],
)
def test_a_system_run_never_goes_on_without_its_installers_lock(
    tmp_path, caller, code, holder
):
    lock = tmp_path / "fivenines_setup.lock"
    (tmp_path / "journal").write_text(
        "phase=restarted\ntarget=1.2.3\ndir=x\nfinished=0\n"
    )
    others = [subprocess.Popen(["sleep", "60"]) for _ in range(2)]
    try:
        names = {str(others[0].pid): "caller", str(others[1].pid): "other"}
        lock.symlink_to(str(others[1 if caller == "replaced" else 0].pid))
        if caller != "alive":
            others[0].kill()
            others[0].wait()
        if caller in ("released", "resumed"):
            lock.unlink()
        phase = "committed" if caller == "resumed" else "restarted"
        result = _sh(
            f"USER_MODE=0 LOCK_HELD=1 LOCK_CALLER={others[0].pid} CALLER_LOCK={lock}\n"
            f"STATE_DIR={tmp_path} LAST_LAUNCHER='' SETUP_LOCK=''\n"
            f"J_PHASE={phase} J_TARGET=1.2.3 J_DIR=x J_FINISHED=0\n"
            "log() { :; }\n"
            + _function("kv")
            + _function("setup_lock_script").replace(
                "/run/fivenines_setup.lock", str(lock)
            )
            + _function("keep_lock")
            + f'keep_lock; echo "$? $$ $(readlink {lock})"'
        )
        returned, run, held = (result.stdout.strip() + " ").split(" ")[:3]
        names[run] = "run"
        assert (int(returned), names.get(held, held)) == (code, holder), result.stderr
    finally:
        for process in others:
            process.kill()
            process.wait()


@pytest.mark.parametrize("old", ["mine", "shared"])
def test_an_old_work_directory_is_removed_once_the_state_directory_was_checked(
    tmp_path, old
):
    """One of root's alone goes, a recent one stays; one that is not root's
    alone is set aside whole. A directory the group may write stands for that,
    and stat names root for the account of this test."""
    state = tmp_path / "state"
    for name, mode in (
        ("tmp.old", 0o770 if old == "shared" else 0o700),
        ("tmp.new", 0o700),
    ):
        (state / name / "dir").mkdir(parents=True)
        (state / name / "dir" / "file").write_text(name)
        (state / name).chmod(mode)
    three_hours_ago = time.time() - 3 * 3600
    os.utime(state / "tmp.old", (three_hours_ago, three_hours_ago))
    names = "clean_state_dir foreign_state set_aside_foreign_state remove_tree remove_as_owner"
    result = _sh(
        "\n".join(
            [_function(name) for name in names.split()]
            + [
                f"STATE_DIR={state} USER_MODE=0 STATE_RECORDS=last",
                "stat() { echo root; }",
                'log() { echo "$*" | cut -d, -f1; }',
                "clean_state_dir",
            ]
        ).replace("! -user 0 -o", "")
    )
    kept = sorted(
        str(path.relative_to(state)).split("/", 1) for path in state.rglob("file")
    )
    assert (result.returncode, result.stderr) == (0, "")
    if old == "mine":
        assert kept == [["tmp.new", "dir/file"]]
        assert os.listdir(state) == ["tmp.new"] and result.stdout == ""
    else:
        aside = next(name for name in os.listdir(state) if name != "tmp.new")
        assert aside.startswith("set-aside.")
        assert kept == [[aside, "tmp.old/dir/file"], ["tmp.new", "dir/file"]]
        assert result.stdout == f"not root's alone in {state}\n"


def test_prepare_removes_no_work_directory():
    """It runs before the lock, and before the state directory is checked."""
    assert "mmin" not in _function("prepare") and "rm -rf" not in _function("prepare")


def test_a_window_is_watched_from_its_start(tmp_path):
    """The machine is suspended right after the window opened, before the first
    look: it was opened at 1000, for 300 seconds, and the first look is at
    1425."""
    uptimes = tmp_path / "uptimes"
    uptimes.write_text("1000\n1425\n1430\n1435\n1440\n1445\n")
    result = _sh(
        "\n".join(
            [
                "INIT=systemd CRASH_LIFE_MAX=60 HEALTH_POLL=5 HW_LOOK=''",
                *re.findall(r"^HEALTH_GAP.*$", UPDATER, re.M),
                f"uptime_s() {{ head -n 1 {uptimes}; sed -i 1d {uptimes}; }}",
                "boot_id() { echo b; }; sleep() { :; }; keep_lock() { :; }",
                "agent_out_of_room() { false; }; watch_main_process() { false; }",
                "version_of_dir() { echo 1.2.3; }; journal_save() { :; }; log() { :; }",
                "LOOK=0; agent_process_running() { false; }",
                "await_health_once() { LOOK=$((LOOK + 1)); H_VERDICT=healthy; [ $LOOK -ge 3 ]; }",
                _function("valid_uint"),
                _function("start_health_window"),
                _function("await_health"),
                'start_health_window 300; await_health x; echo "$H_VERDICT $LOOK"',
            ]
        )
    )
    assert (result.returncode, result.stderr) == (0, "")
    assert result.stdout == "healthy 3\n"
