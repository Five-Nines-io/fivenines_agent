"""The updater's own records, and the room its directories have for a switch.

clean_state_dir removes what a killed run left of a write (.<record>.XXXXXX)
by the list of its records alone, so one left out of it would leave its
orphans.
"""

import os
import re
import subprocess
import sys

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


def _room_for_switch(full, free=0):
    """room_for_switch, with FREE KB in one directory and 1 GB in the others."""
    script = (
        "SWITCH_ROOM_KB=20480\nSWITCH_ROOM_INODES=100\n"
        + "".join(f"{name}={path}\n" for name, path in ROOM_DIRS.items())
        + 'log() { echo "$1"; }\n'
        + _function("valid_uint")
        + "stat() { echo '1000 1000'; }\n"
        + f'df() {{ a=999999; if [ "$2" = "{full}" ]; then a={free}; fi; '
        + 'printf "h\\nfs 1 1 %s 1 /\\n" "$a"; }\n'
        + _function("room_for_switch")
        + "room_for_switch\n"
    )
    return _sh(script)


def test_a_switch_with_room_everywhere():
    result = _room_for_switch("nowhere")
    assert (result.returncode, result.stdout, result.stderr) == (0, "", "")


@pytest.mark.parametrize("name", ROOM_DIRS)
def test_no_switch_when_one_of_its_directories_is_full(name):
    path = ROOM_DIRS[name]
    if name == "AGENT_UNIT":
        path = os.path.dirname(path)
    result = _room_for_switch(path)
    assert result.returncode == 1
    assert f"not enough room in {path} " in result.stdout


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
    names += " finish_commit"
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
    assert f"tries of 1.2.3 back to {owed}" in result.stderr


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
                "swap_launcher() { echo switched; }",
                'journal_save() { echo "$J_PHASE"; return 1; }',
                'compute_sha256() { sha256sum < "$1"; }',
                _function("same_content"),
                _function("copy_file"),
                _function("make_link"),
                _function("drop_way_back"),
                _function("prepare_way_back"),
                _function("switch_to_target"),
                "switch_to_target",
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


@pytest.mark.parametrize("brings, reached", [("unit A", "switching\n"), ("unit B", "")])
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


def _resumed(boot, deadline, reopened="", started=990, stated=60):
    """reconcile() 1000 s after a boot, for a release whose window was opened on
    the boot BOOT ("now": this one). Its agent started STARTED s after this
    boot (None: no agent runs), and its record states a report every STATED s.
    Prints the boot and the end of the window it is judged in, then the note
    that the window was opened again on one boot."""
    agent = "" if started is None else f"echo {started}00"
    result = _sh(
        "\n".join(
            [
                "MODE=run J_FROM_LINK=/r/old HEALTH_POLL=0 J_DIR=x J_TARGET=1.2.3",
                "HEALTH_MIN=300 HEALTH_MAX=3600 REQUIRED_TICKS=2 TICK_MARGIN=120",
                f"J_PHASE=restarted J_BOOT={boot} J_DEADLINE={deadline}",
                f"J_REOPENED={reopened} P_INTERVAL=60",
                "recover_replaced() { :; }; journal_load() { :; }; log() { :; }",
                "live_target() { echo /r/x; }; release_dir_of() { echo x; }",
                "boot_id() { echo now; }; uptime_s() { echo 1000; }",
                "service_main_process() { SM_PID= SM_ENDED=; }",
                "own_agent_pids() { echo 5; }; agent_process_of() { :; }",
                f"proc_start() {{ :; {agent}\n}}",
                f"read_progress() {{ P_INTERVAL={stated}; }}; journal_save() {{ :; }}",
                'judge_target() { echo "$J_BOOT $J_DEADLINE $J_REOPENED"; J_PHASE=closed; }',
                _function("valid_uint"),
                _function("health_timeout"),
                _function("start_health_window"),
                _function("required_ticks"),
                _function("window_to_reopen"),
                _function("reconcile"),
                "reconcile",
            ]
        )
    )
    assert (result.returncode, result.stderr) == (0, "")
    return result.stdout


@pytest.mark.parametrize("reopened", ["", "1"])
@pytest.mark.parametrize("started", [990, 100, None])
def test_every_reboot_opens_the_whole_window_again(reopened, started):
    """The first and the second one, whatever the agent does: the end of the
    window is on another boot's clock."""
    assert _resumed("before", 99999, reopened, started) == f"now 1300 {reopened}\n"


@pytest.mark.parametrize("stated, end", [(3600, 4600), (300, 1900)])
def test_a_reboot_leaves_the_time_of_two_reports_to_a_new_interval(stated, end):
    """From a report an hour to one every 5 minutes, across a second reboot:
    the record still states the hour, or already the 5 minutes. Two reports
    and the margin take 420 s from the start of the agent, at 990."""
    assert _resumed("before", 99999, "1", stated=stated) == f"now {end} 1\n"
    assert end >= 990 + 300 + 120


def test_on_one_boot_a_window_that_ended_is_opened_again_once():
    assert _resumed("now", 500) == "now 1300 1\n"
    assert _resumed("now", 500, reopened="1") == "now 500 1\n"


@pytest.mark.parametrize("started", [100, None])
def test_on_one_boot_only_for_an_agent_that_has_just_started(started):
    assert _resumed("now", 500, started=started) == "now 500 \n"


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
                'cp() { command cp "$@" && stat -c %a "$2"; }',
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
