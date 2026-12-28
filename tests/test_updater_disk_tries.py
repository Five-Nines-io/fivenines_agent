"""A version whose switches keep ending on a full disk: tried less and less
often, and never lost to a count left too high. And one whose service is
stopped, or whose request changes, while it downloads.

The updater itself, whole but for its last line, on a state directory of its
own. Stubs stand for the clock, the service, the download and what each switch
meets.

Then what makes any wait shorter (a new retry) or longer (a services directory
that takes no file).
"""

import os
import subprocess
import sys

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="runs a shell script")

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

HARNESS = r"""
D=$1
set --
. "$D/updater.sh"
STATE_DIR=$D/state INSTALL_DIR=$D/opt RELEASES_DIR=$D/opt/releases
ACTIVE_DIR=$D/active AGENT_CONFIG_DIR=$D/cfg LAUNCHER=$D/opt/agent
USER_MODE=0 INIT=systemd MODE=auto NO_SERVICE=0 AGENT_UNIT="" RELEASE_UNIT=""
mkdir -p "$STATE_DIR" "$RELEASES_DIR" "$ACTIVE_DIR" "$AGENT_CONFIG_DIR"
LIVE=1.0.0 CLOCK=1000000 REFUSED="" UNREAD="" CUT="" TRIES=0 STOPPED="" FETCHED=0
now() { echo "$CLOCK"; }
log() { echo "$*" >> "$D/log"; }
live_version() { echo "$LIVE"; }
live_target() { echo "$RELEASES_DIR/$LIVE-aaaaaaaaaaaa/x/y"; }
release_dir_of() { b=${1#"$RELEASES_DIR"/}; echo "${b%%/*}"; }
committed_dir_of() { [ -f "$D/committed.$1" ] && echo "$1-aaaaaaaaaaaa"; }
mark_committed() { : > "$D/committed.${1%-*}"; }
high_water() { cat "$D/high_water" 2> /dev/null; }
raise_high_water() { echo "$1" > "$D/high_water"; }
agent_stopped_by_hand() { [ -n "$STOPPED" ]; }
# As the agent writes it: a new file each time.
request() {
    printf 'version=%s\nretry=%s\n' "$1" "${2:-}" > "$AGENT_CONFIG_DIR/r"
    mv "$AGENT_CONFIG_DIR/r" "$AGENT_CONFIG_DIR/update_request"
}
agent_read() { [ -z "$CUT" ] && cat "$1"; }
last() { echo "$(kv "$STATE_DIR/last" version) $(kv "$STATE_DIR/last" result) $(kv "$STATE_DIR/last" reason)"; }
fetch_and_stage() {
    FETCHED=$((FETCHED + 1))
    case $MEETS in
        download) FAIL_RESULT=failed FAIL_REASON=download; return 1 ;;
        signature) FAIL_RESULT=refused FAIL_REASON=signature; return 1 ;;
        stopped) STOPPED=1 ;;
        withdrawn) rm "$AGENT_CONFIG_DIR/update_request" ;;
        unread) CUT=1 ;;
        changed) request 1.3.0 ;;
        disabled) updater_enabled() { return 1; } ;;
        renewed) request 1.2.0 r-2; MEETS=judged ;;
        pressed) request 1.2.0 r-2; MEETS=$NEXT FAIL_REASON=download; return 1 ;;
    esac
    STAGED_DIR=$TARGET-aaaaaaaaaaaa
    mkdir -p "$RELEASES_DIR/$STAGED_DIR"
}
for f in sync chgrp room_for_switch load_release_policy \
    drop_way_back recover_replaced restart_agent start_health_window \
    hold_lock_or_end prune_releases seed_min_version write_release_record \
    write_status restore_launcher hold_user_signals committed_dirs \
    detect_user_mode prepare take_lock release_lock clean_state_dir \
    updater_enabled read_release_source; do
    eval "$f() { :; }"
done
below_min_version() { return 1; }
legacy_launcher() { return 1; }
room_for_switch() { [ "$MEETS" != noroom ]; }
eval "really_$(sed -n '/^state_write() {/,/^}/p' "$D/updater.sh")"
state_write() {
    [ "$1" != "$REFUSED" ] || return 1
    really_state_write "$@"
}
awk() {
    case "$UNREAD $*" in
        disk_tries*/disk_tries*) return 2 ;;
    esac
    command awk "$@"
}
# What a switch meets: ok; loses (the record of the tries, once switched);
# judged (the disk fills while the release is judged); silent (it never
# reports, with room on the disk); switching (it fills
# before anything is swapped); cut (the run dies there).
switch_to_target() {
    TRIES=$((TRIES + 1))
    J_PHASE=switching J_FROM_LINK=$(live_target)
    journal_save
    case $MEETS in
        switching) return 1 ;;
        cut) exit 0 ;;
        loses) REFUSED=disk_tries ;;
        next) MEETS=ok; request 1.3.0 ;;
    esac
    LIVE=$TARGET J_PHASE=restarted
    journal_save
}
agent_out_of_room() { [ "$MEETS" = switching ] || [ "$MEETS" = judged ]; }
await_health() {
    AH_NO_ROOM="" H_VERDICT=healthy
    if [ "${3:-}" = local ]; then
        LIVE=$J_FROM
    elif [ "$MEETS" = judged ]; then
        H_VERDICT=timeout AH_NO_ROOM=1
    elif [ "$MEETS" = silent ]; then
        H_VERDICT=timeout
    fi
}
# The updater's run HOURS later, version $2 asked for.
asked() {
    CLOCK=$((CLOCK + $1 * 3600)) TARGET=$2 MEETS=$3 REQ_RETRY=${4:-}
    [ "$MODE" != auto ] || request "$2" "$REQ_RETRY"
    reconcile
    handle_request
}
installer() {
    CLOCK=$((CLOCK + 3600)) MODE=install MEETS=${2:-ok} TARGET=$1 REQ_RETRY=""
    reconcile
    J_MODE=install J_TRIES="" STAGED_DIR=$1-aaaaaaaaaaaa
    run_switch
    MODE=auto
}
"""


def _play(tmp_path, *script):
    with open(os.path.join(_ROOT, "fivenines_updater.sh")) as f:
        whole = f.read()
    last = 'updater_main "$@"\n'
    assert whole.endswith("\n" + last)
    (tmp_path / "updater.sh").write_text(whole[: -len(last)])
    result = subprocess.run(
        ["sh", "-c", HARNESS + "\n".join(script), "sh", str(tmp_path)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    return result.stdout.splitlines(), result.stderr


FOUR_FULL_DISKS = "for i in 1 2 3 4; do asked 12 1.2.0 $FULL; done"


@pytest.mark.parametrize("full", ["judged", "switching"])
def test_a_release_that_succeeded_is_accepted_again_whatever_its_count(tmp_path, full):
    """Its count could not be cleared, and an installer's journal replaced the
    one that said so."""
    out, err = _play(
        tmp_path,
        f"FULL={full}; {FOUR_FULL_DISKS}",
        "asked 12 1.2.0 loses; echo $LIVE; installer 1.1.0; echo $LIVE; REFUSED=",
        "field_of disk_tries 1.2.0 2",
        "asked 1 1.2.0 ok; echo $LIVE; cat $STATE_DIR/disk_tries",
    )
    assert out == ["1.2.0", "1.1.0", "5", "1.2.0"], err


@pytest.mark.parametrize("full", ["judged", "switching"])
def test_a_try_never_taken_back_costs_a_wait_not_the_version(tmp_path, full):
    """The record of the tries refused at one run, unreadable at the next."""
    out, err = _play(
        tmp_path,
        f"FULL={full}; {FOUR_FULL_DISKS}",
        "(asked 12 1.2.0 cut)",
        "MEETS=ok; REFUSED=disk_tries; reconcile; REFUSED=",
        "UNREAD=disk_tries; reconcile; UNREAD=",
        "field_of disk_tries 1.2.0 2",
        "asked 7 1.2.0 ok; echo $LIVE; cat $STATE_DIR/disk_tries",
    )
    assert out == ["5", "1.2.0"], err


@pytest.mark.parametrize("full", ["judged", "switching"])
def test_a_disk_that_always_fills_is_tried_less_and_less(tmp_path, full):
    """Asked for every two hours on the first day, then every day: tried again a
    day after the fifth try, then two, four, eight and 16 days, and 16 again."""
    out, err = _play(
        tmp_path,
        f"for run in $(seq 12); do asked 2 1.2.0 {full}; done; echo $TRIES",
        f"for day in $(seq 2 64); do was=$TRIES; asked 24 1.2.0 {full}",
        "[ $TRIES = $was ] || echo $day; done; echo $TRIES",
        "echo $LIVE $(kv $STATE_DIR/last result) $(kv $STATE_DIR/last reason)",
        "is_failed 1.2.0 || echo not held",
        # The operator asks: at once, and from the start of the count.
        f"asked 1 1.2.0 {full} r-2; echo $TRIES; field_of disk_tries 1.2.0 2",
        "asked 6 1.2.0 ok; echo $LIVE; cat $STATE_DIR/disk_tries",
    )
    assert out == [
        *("5", "2", "4", "8", "16", "32", "48", "64", "12"),
        *("1.0.0 failed disk_space", "not held"),
        *("13", "1", "1.2.0"),
    ], err
    log = (tmp_path / "log").read_text()
    assert "1.2.0 is set aside: 12 tries, the disk full each time" in log


@pytest.mark.parametrize("meets", ["failed download", "refused signature"])
def test_another_failure_after_the_disks_is_not_the_disk(tmp_path, meets):
    """Tried again a day later, the version meets something else: said as it
    is, and not a disk that has room again."""
    out, err = _play(
        tmp_path,
        "for i in 1 2 3 4 5; do asked 12 1.2.0 judged; done; last",
        f"asked 25 1.2.0 {meets.split()[1]}; last; asked 0 1.2.0 ok; last",
        "echo $TRIES; asked 6 1.2.0 ok; echo $LIVE",
    )
    assert out == [
        *("1.2.0 failed disk_space", f"1.2.0 {meets}", f"1.2.0 {meets}"),
        *("5", "1.2.0"),
    ], err


@pytest.mark.parametrize("since", [0, 4])
def test_a_wait_that_cannot_be_written_is_waited_for(tmp_path, since):
    """The record of the waits refused from the first full disk, or after the
    fourth, whose wait is still there and over."""
    out, err = _play(
        tmp_path,
        "for i in 1 2 3 4 5; do",
        f"[ $i -le {since} ] || REFUSED=backoff; asked 12 1.2.0 judged; done",
        "for i in 1 2 3 4; do asked 5 1.2.0 judged; done; echo $TRIES",
        "asked 5 1.2.0 judged; echo $TRIES; REFUSED=; asked 25 1.2.0 ok; echo $LIVE",
    )
    assert out == ["5", "6", "1.2.0"], err


def test_no_room_seen_before_the_switch_waits_like_a_download(tmp_path):
    """After the five tries too: nothing was switched, so six hours at most and
    not a day."""
    out, err = _play(
        tmp_path,
        "for i in 1 2 3 4 5; do asked 12 1.2.0 judged; done",
        "asked 25 1.2.0 noroom; last; echo $TRIES; asked 7 1.2.0 ok; echo $LIVE",
    )
    assert out == ["1.2.0 failed disk_space", "5", "1.2.0"], err


def test_a_service_stopped_during_the_download_stays_stopped(tmp_path):
    """Neither switched nor counted, what was staged removed, and installed by
    the first run after the service is started, without a wait."""
    out, err = _play(
        tmp_path,
        "asked 0 1.2.0 stopped; echo $LIVE $TRIES; last; cat $STATE_DIR/journal",
        "ls $RELEASES_DIR",
        "asked 1 1.2.0 ok; echo $LIVE; STOPPED=; asked 0 1.2.0 ok; echo $LIVE; last",
    )
    assert out == [
        *("1.0.0 0", "1.2.0 failed interrupted", "1.0.0"),
        *("1.2.0", "1.2.0 installed "),
    ], err


def test_a_service_still_stopping_at_the_end_of_the_wait_is_left_alone(tmp_path):
    """It runs when the version is asked for, and is stopping once the release
    is staged: nothing is switched nor started."""
    out, err = _play(
        tmp_path,
        r"""
        eval "$(sed -n '/^agent_stopped_by_hand() {/,/^}/p' "$D/updater.sh")"
        timeout() { shift; "$@"; }
        sleep() { echo "$1" >> "$D/slept"; }
        systemctl() {
            [ "$1" = show ] || echo "$*"
            is=active
            [ "$FETCHED" = 0 ] || is=deactivating
            printf 'Result=success\nRestart=always\nLoadState=loaded\nActiveState=%s\n' "$is"
        }
        restart_agent() { echo restarted; }
        """,
        "asked 0 1.2.0 ok; echo $? $LIVE $TRIES $FETCHED; last; ls $RELEASES_DIR",
        "[ $(awk '{ s += $1 } END { print s }' $D/slept) = $STOP_WAIT ] && echo waited",
        "grep -c 'was stopped meanwhile: 1.2.0 waits until it runs again' $D/log",
    )
    assert out == ["0 1.0.0 0 1", "1.2.0 failed interrupted", "waited", "1"], err


@pytest.mark.parametrize("mode", ["update-now", "install"])
def test_an_operator_s_own_update_is_installed_on_a_stopped_service(tmp_path, mode):
    """fivenines_update.sh stops the agent itself before it calls the updater."""
    asked = (
        "MODE=update-now asked 1 1.2.0 ok" if mode != "install" else "installer 1.2.0"
    )
    out, err = _play(tmp_path, f"STOPPED=1; {asked}; echo $LIVE")
    assert out == ["1.2.0"], err


@pytest.mark.parametrize("mode, live", [("auto", "1.0.0"), ("update-now", "1.2.0")])
def test_updates_turned_off_during_a_download(tmp_path, mode, live):
    """--disable takes no lock. The version root asked for is still installed."""
    out, err = _play(
        tmp_path,
        f"MODE={mode} asked 0 1.2.0 disabled; echo $LIVE $FETCHED; ls $RELEASES_DIR",
        "last",
    )
    staged = [] if mode == "auto" else ["1.2.0-aaaaaaaaaaaa"]
    result = "failed interrupted" if mode == "auto" else "installed "
    assert out == [f"{live} 1", *staged, f"1.2.0 {result}"], err


def test_an_installer_run_by_hand_is_not_held_back_for_room(tmp_path):
    """Its operator reads the outcome. The updates the updater downloads are,
    the one asked for with --update-now included."""
    out, err = _play(
        tmp_path,
        "asked 0 1.2.0 noroom; echo $LIVE; last",
        "MODE=update-now asked 0 1.2.0 noroom; echo $LIVE; last",
        "installer 1.2.0 noroom; echo $LIVE; last; disk_tries 1.2.0",
    )
    held = ["1.0.0", "1.2.0 failed disk_space"]
    assert out[:6] == [*held, *held, "1.2.0", "1.2.0 installed "], err
    assert "".join(out[6:]) in ("", "0"), err


@pytest.mark.parametrize("meets", ["withdrawn", "changed"])
def test_a_request_gone_during_the_download_changes_nothing(tmp_path, meets):
    """What was staged is removed; installed without a wait once it is asked
    for again."""
    out, err = _play(
        tmp_path,
        f"asked 0 1.2.0 {meets}; echo $LIVE $TRIES; last; cat $STATE_DIR/journal",
        "ls $RELEASES_DIR",
        "asked 0 1.2.0 ok; echo $LIVE; last",
    )
    assert out == [
        *("1.0.0 0", "1.2.0 failed interrupted"),
        *("1.2.0", "1.2.0 installed "),
    ], err


def test_a_try_is_counted_under_the_retry_read_last(tmp_path):
    """The same version asked for again while it downloads."""
    out, err = _play(tmp_path, "asked 0 1.2.0 renewed r-1; cat $STATE_DIR/disk_tries")
    assert out == ["1.2.0 1 r-2"], err


def test_a_run_ends_with_the_request_written_meanwhile(tmp_path):
    """Whether the first one was installed or not: the init system starts no
    run for a change made during one."""
    for name, meets, switches in (("a", "changed", "1"), ("b", "next", "2")):
        where = tmp_path / name
        where.mkdir()
        out, err = _play(
            where,
            f"MEETS={meets}; request 1.2.0; updater_main --once",
            "echo $? $LIVE $TRIES; last",
        )
        assert out == [f"0 1.3.0 {switches}", "1.3.0 installed "], err


def test_the_second_request_of_a_run_starts_clean(tmp_path):
    """Neither the first one's work directory nor what ended it is left."""
    out, err = _play(
        tmp_path,
        SERVICES + "SAYS='Read-only file system' TMPDIR=$D",
        r"""
        fetch_and_stage() {
            [ ! -d "$WORK" ] || echo "left: $WORK"
            WORK=$(make_work_dir) STAGED_DIR=$TARGET-aaaaaaaaaaaa
            mkdir -p "$RELEASES_DIR/$STAGED_DIR/agent/updater"
            echo B > "$RELEASES_DIR/$STAGED_DIR/agent/updater/agent.service"
            case $TARGET in
                1.2.0) request 1.3.0 ;;
                *) SAYS="No space left on device" ;;
            esac
        }
        request_stands() { :; }
        """,
        "MEETS=ok; request 1.2.0; updater_main --once; last",
        "cut -d' ' -f1 $STATE_DIR/backoff",
    )
    assert out == ["1.3.0 failed disk_space", "1.2.0", "1.3.0"], err


def test_a_failure_stays_the_result_of_the_run_that_asked_twice(tmp_path):
    """The agent put back by a rollback writes the same request again."""
    out, err = _play(
        tmp_path,
        "MEETS=signature; request 1.2.0",
        "write_status() { request 1.2.0; }",
        "updater_main --once; echo $? $LIVE $TRIES; last",
    )
    assert out == ["1 1.0.0 0", "1.2.0 refused signature"], err


# The hours left to wait, and how many failures in a row they stand for.
WAIT = "echo $((($(field_of backoff 1.2.0 2) - CLOCK) / 3600)) $(backoff_count 1.2.0)"

# The real switch to a release that brings another service definition, SAYS
# being why the directory of the live one refuses a file: "full" asks a real
# full disk, nothing accepts it.
SERVICES = r"""
LC_ALL=fr_FR.UTF-8
export LC_ALL
eval "$(sed -n '/^switch_to_target() {/,/^}/p' "$D/updater.sh")"
AGENT_UNIT=$D/units/agent.service RELEASE_UNIT=agent.service BINARY_NAME=agent
mkdir -p "$D/units"
echo "unit A" > "$AGENT_UNIT"
chown() { :; }
restorecon() { :; }
swap_launcher() { TRIES=$((TRIES + 1)) LIVE=$TARGET; }
restart_agent() { echo "started $LIVE"; }
fetch_and_stage() {
    FETCHED=$((FETCHED + 1)) STAGED_DIR=$TARGET-aaaaaaaaaaaa
    mkdir -p "$RELEASES_DIR/$STAGED_DIR/agent/updater"
    echo "unit B" > "$RELEASES_DIR/$STAGED_DIR/agent/updater/agent.service"
}
cp() {
    case "$2 $SAYS" in
        *"-back full") command cp "$1" /dev/full ;;
        *"-back "?*)
            # In the language of whoever runs the updater.
            [ "$LC_ALL" = C ] || SAYS="Plus de place"
            echo "cp: cannot create regular file '$2': $SAYS" >&2
            return 1
            ;;
        *) command cp "$@" ;;
    esac
}
"""
LOCKED = SERVICES + "SAYS='Read-only file system'\n"


@pytest.mark.parametrize(
    "says, reason",
    [
        ("Read-only file system", "interrupted"),
        ("Operation not permitted", "interrupted"),
        ("Permission denied", "interrupted"),
        ("Input/output error", "interrupted"),
        # No block left, and no inode left, read the same.
        ("full", "disk_space"),
        ("No space left on device", "disk_space"),
        ("Disk quota exceeded", "disk_space"),
        ("Quota exceeded", "disk_space"),
    ],
)
def test_a_services_directory_that_refuses_a_file_is_not_a_full_disk(
    tmp_path, says, reason
):
    """The agent is neither stopped nor started, nothing is counted against
    the version, and it is installed once the directory takes files."""
    out, err = _play(
        tmp_path,
        SERVICES,
        f"SAYS='{says}'; asked 0 1.2.0 ok; last; {WAIT}; echo $LIVE $TRIES",
        "disk_tries 1.2.0; echo; ls $RELEASES_DIR; cat $AGENT_UNIT",
        "SAYS=; asked 1 1.2.0 ok; last; cat $AGENT_UNIT",
    )
    assert out == [
        *(f"1.2.0 failed {reason}", "1 1", "1.0.0 0", "0", "unit A"),
        *("started 1.2.0", "1.2.0 installed ", "unit B"),
    ], err
    said = "No space left on device" if says == "full" else says
    assert f"could not write in {tmp_path}/units: " in (tmp_path / "log").read_text()
    assert said in (tmp_path / "log").read_text()


@pytest.mark.parametrize(
    "says, hours",
    [
        ("Read-only file system", [1, 2, 4, 8, 16, 24, 24, 24]),
        ("full", [1, 2, 4, 6, 6, 6, 6, 6]),
    ],
)
def test_a_locked_services_directory_is_one_download_a_day_at_most(
    tmp_path, says, hours
):
    out, err = _play(
        tmp_path,
        SERVICES + f"SAYS='{says}'",
        "asked 0 1.2.0 ok",
        "for h in " + " ".join(map(str, hours)) + "; do",
        f"{WAIT}; asked $((h - 1)) 1.2.0 ok; asked 1 1.2.0 ok; done; echo $FETCHED",
    )
    assert out == [f"{h} {n}" for n, h in enumerate(hours, 1)] + ["9"], err


# How a try fails, how many times it did before, the full disks counted then.
FAILS = [("download", 5, 0), ("switching", 1, 1), ("locked", 1, 0)]


def _fails(how):
    """The first line of a script whose tries fail by HOW."""
    setup, meets = (LOCKED, "ok") if how == "locked" else ("", how)
    return setup + f"try() {{ asked $1 1.2.0 {meets} $2; }}\n"


@pytest.mark.parametrize("how, before, full", FAILS)
def test_a_new_retry_does_not_wait(tmp_path, how, before, full):
    """Ten in an hour are one try, whose failure waits longer than the one
    before it; the same one never counts again, a reboot in between or not."""
    out, err = _play(
        tmp_path,
        _fails(how),
        f"for i in $(seq {before}); do try 24; done; try 0; echo $FETCHED",
        "until=$(backoff_until 1.2.0)",
        "for i in 1 2 3 4 5 6 7 8 9 10; do try 0 r-$i; done; echo $FETCHED",
        "[ $(backoff_until 1.2.0) -gt $until ] && echo longer",
        "backoff_count 1.2.0; disk_tries 1.2.0; echo",
        "try 1 r-1; echo $FETCHED; echo $CLOCK > $D/clock",
    )
    assert out == [
        *(str(before), str(before + 1), "longer", str(before + 1)),
        *(str(full and full + 1), str(before + 1)),
    ], err
    out, err = _play(
        tmp_path,
        _fails(how),
        "CLOCK=$(cat $D/clock); try 0 r-1; echo $FETCHED; try 0 r-10; echo $FETCHED",
    )
    assert out == ["0", "1"], err


def test_a_retry_whose_release_fails_is_not_tried_again_by_it(tmp_path):
    """Honoured during a wait, the release then held against: the same retry is
    refused, and a new one waits for the hour to pass."""
    out, err = _play(
        tmp_path,
        "asked 0 1.2.0 download; asked 0 1.2.0 silent r-1; last",
        "cat $STATE_DIR/failed; : > $D/log",
        "for try in '0 r-2' '1 r-1' '0 r-2'; do",
        "asked ${try% *} 1.2.0 ok ${try#* }; echo $? $LIVE $FETCHED; done; last",
        "grep -c 'refusing 1.2.0: failed_before' $D/log",
    )
    assert out == [
        *("1.2.0 rolled_back health_timeout", "1.2.0 r-1"),
        *("1 1.0.0 2", "1 1.0.0 2", "0 1.2.0 3", "1.2.0 installed ", "2"),
    ], err


def test_a_retry_is_for_the_version_asked_for_alone(tmp_path):
    out, err = _play(
        tmp_path,
        "asked 0 1.3.0 switching; asked 0 1.2.0 switching",
        "grep 1.3.0 $STATE_DIR/backoff",
        "asked 0 1.2.0 ok r-1; echo $LIVE",
        "grep 1.3.0 $STATE_DIR/backoff; asked 0 1.3.0 ok r-1; echo $LIVE",
    )
    assert out == ["1.3.0 1003600 1", "1.2.0", "1.3.0 1003600 1", "1.2.0"], err


@pytest.mark.parametrize("meets", ["withdrawn", "changed"])
def test_a_retry_installs_nothing_that_is_no_longer_asked_for(tmp_path, meets):
    out, err = _play(
        tmp_path,
        f"asked 0 1.2.0 switching; TRIES=0; asked 0 1.2.0 {meets} r-1",
        "echo $LIVE $TRIES $FETCHED; last",
    )
    assert out == ["1.0.0 0 2", "1.2.0 failed interrupted"], err


# 1.2.0 never reported once installed, and is refused from then on.
FAILED_HERE = (
    "asked 0 1.2.0 silent; asked 2 1.2.0 ok; echo $LIVE $TRIES; TRIES=0 FETCHED=0"
)


@pytest.mark.parametrize("meets", ["withdrawn", "changed"])
@pytest.mark.parametrize("then", ["", "r-1"])
def test_a_retry_withdrawn_before_its_switch_counts_no_more(tmp_path, meets, then):
    """The version failed here: asked for again, with the nonce of that retry or
    without one, it stays refused until another retry."""
    out, err = _play(
        tmp_path,
        f"{FAILED_HERE}; asked 2 1.2.0 {meets} r-1; last",
        f"asked 2 1.2.0 ok {then}; echo $LIVE $FETCHED; last",
        "asked 0 1.2.0 ok r-2; echo $LIVE",
    )
    assert out == [
        "1.0.0 1",
        "1.2.0 failed interrupted",
        "1.0.0 1",
        "1.2.0 refused failed_before",
        "1.2.0",
    ], err


@pytest.mark.parametrize(
    "gone", ["rm $AGENT_CONFIG_DIR/update_request", "request 1.0.0"]
)
def test_a_retry_withdrawn_during_its_wait_counts_no_more(tmp_path, gone):
    """Its download failed, then it was no longer asked for."""
    out, err = _play(
        tmp_path,
        f"{FAILED_HERE}; asked 2 1.2.0 download r-1; last; {gone}; updater_main --once",
        "asked 48 1.2.0 ok r-1; echo $LIVE $FETCHED; last",
        "asked 0 1.2.0 ok r-2; echo $LIVE",
    )
    assert out == [
        "1.0.0 1",
        "1.2.0 failed download",
        "1.0.0 1",
        "1.2.0 refused failed_before",
        "1.2.0",
    ], err


@pytest.mark.parametrize(
    "ends",
    [
        "asked 2 1.2.0 download r-1",
        "asked 2 1.2.0 signature r-1",
        "asked 2 1.2.0 stopped r-1; STOPPED=",
        "asked 2 1.2.0 disabled r-1; updater_enabled() { :; }",
        "(fetch_and_stage() { exit 0; }; asked 2 1.2.0 ok r-1)",
        "(asked 2 1.2.0 cut r-1)",
        "asked 2 1.2.0 switching r-1",
        "asked 2 1.2.0 unread r-1; CUT=",
        "asked 2 1.2.0 download r-1; CUT=1; updater_main --once; CUT=",
    ],
    ids=[
        *("download", "signature", "stopped", "off", "killed", "cut", "full_disk"),
        *("request_unread_before_its_switch", "request_unread_during_its_wait"),
    ],
)
def test_a_retry_still_asked_for_goes_on_until_its_switch(tmp_path, ends):
    """Something else than the release ended its try: no other retry is needed.
    The release then fails again: refused, that retry used up."""
    out, err = _play(
        tmp_path,
        f"{FAILED_HERE}; {ends}; TRIES=0",
        "asked 48 1.2.0 silent r-1; echo $TRIES; last",
        "asked 48 1.2.0 ok r-1; echo $LIVE $TRIES",
        "asked 0 1.2.0 ok r-2; echo $LIVE; cat $STATE_DIR/failed",
    )
    assert out == [
        "1.0.0 1",
        "1",
        "1.2.0 rolled_back health_timeout",
        "1.0.0 1",
        "1.2.0",
    ], err


def test_a_retry_pressed_again_after_a_failed_download_is_no_refusal(tmp_path):
    """Within the hour: the wait of the download goes on, as for any version."""
    out, err = _play(
        tmp_path,
        f"{FAILED_HERE}; asked 2 1.2.0 download r-1; asked 0 1.2.0 ok r-2; last",
        "echo $LIVE; asked 1 1.2.0 ok r-2; echo $LIVE",
    )
    assert out == ["1.0.0 1", "1.2.0 failed download", "1.0.0", "1.2.0"], err


def test_update_now_that_fails_brings_no_earlier_retry_back(tmp_path):
    """That retry had its try, and the request still carries its nonce."""
    out, err = _play(
        tmp_path,
        f"{FAILED_HERE}; asked 2 1.2.0 silent r-1",
        "MODE=update-now; asked 2 1.2.0 silent; MODE=auto; echo $TRIES",
        "asked 2 1.2.0 ok r-1; echo $LIVE; asked 0 1.2.0 ok r-2; echo $LIVE",
    )
    assert out == ["1.0.0 1", "2", "1.0.0", "1.2.0"], err


@pytest.mark.parametrize(
    "first",
    [
        "asked 0 1.2.0 download r-2",
        "asked 0 1.2.0 renewed",
        "asked 0 1.2.0 renewed r-1",
    ],
)
def test_a_retry_ends_no_wait_of_the_try_it_was_read_in(tmp_path, first):
    """Asked for with the version, or while it was downloaded: that try is the
    one it gets. A newer one does not wait."""
    out, err = _play(
        tmp_path,
        f"{first}; asked 0 1.2.0 ok r-2; echo $LIVE $FETCHED",
        "asked 0 1.2.0 ok r-3; echo $LIVE $FETCHED",
    )
    assert out == ["1.0.0 1", "1.2.0 2"], err


def test_a_retry_noted_during_a_download_keeps_the_hour_of_the_last_one(tmp_path):
    """One an hour, also when another was asked for during that try."""
    out, err = _play(
        tmp_path,
        "asked 0 1.2.0 judged; asked 0 1.2.0 renewed r-1; echo $FETCHED",
        "asked 0 1.2.0 ok r-3; echo $LIVE $FETCHED",
        "asked 1 1.2.0 ok r-3; echo $LIVE $FETCHED",
    )
    assert out == ["2", "1.0.0 2", "1.2.0 3"], err


@pytest.mark.parametrize("then, ends", [("ok", "1 1.2.0 2"), ("download", "1 1.0.0 2")])
def test_a_retry_asked_for_during_a_download_that_fails_gets_its_own_try(
    tmp_path, then, ends
):
    """One, by the same run, whose exit status stays the first failure's."""
    out, err = _play(
        tmp_path,
        f"MEETS=pressed NEXT={then}; request 1.2.0 r-1; updater_main --once",
        "echo $? $LIVE $FETCHED; updater_main --once; echo $FETCHED",
    )
    assert out == [ends, "2"], err


def test_a_version_set_aside_is_named_when_asked_for_after_another(tmp_path):
    """The last record is another version's by then."""
    out, err = _play(
        tmp_path,
        "for i in 1 2 3 4 5; do asked 12 1.2.0 judged; done",
        "asked 0 1.3.0 signature; last; asked 0 1.2.0 ok; echo $? $TRIES; last",
    )
    assert out == ["1.3.0 refused signature", "1 5", "1.2.0 failed disk_space"], err


def test_a_retry_that_cannot_be_noted_waits(tmp_path):
    """It would be honoured again at every run."""
    out, err = _play(
        tmp_path,
        "asked 0 1.2.0 switching; REFUSED=retry_seen; asked 0 1.2.0 ok r-1",
        "echo $LIVE; REFUSED=; asked 0 1.2.0 ok r-1; echo $LIVE",
    )
    assert out == ["1.0.0", "1.2.0"], err


def test_a_retry_already_seen_ends_no_setting_aside(tmp_path):
    out, err = _play(
        tmp_path,
        f"FULL='judged r-1'; {FOUR_FULL_DISKS}; asked 12 1.2.0 $FULL",
        "asked 2 1.2.0 ok r-1; echo $LIVE; asked 0 1.2.0 ok r-2; echo $LIVE",
    )
    assert out == ["1.0.0", "1.2.0"], err


def test_update_now_installs_a_version_set_aside_at_once(tmp_path):
    """While its wait lasts, and its count starts again from zero."""
    out, err = _play(
        tmp_path,
        f"FULL=judged; {FOUR_FULL_DISKS}; asked 12 1.2.0 judged; disk_tries 1.2.0; echo",
        "asked 0 1.2.0 ok; echo $LIVE",
        "MODE=update-now asked 0 1.2.0 judged; echo $TRIES; disk_tries 1.2.0; echo",
        "MODE=update-now asked 0 1.2.0 ok; echo $LIVE",
    )
    assert out == ["5", "1.0.0", "6", "1", "1.2.0"], err


def test_a_rollback_whose_journal_was_not_written_is_a_full_disk(tmp_path):
    """The run died once the previous version was back: the try stays counted."""
    _play(tmp_path, "await_health() { exit 0; }; asked 0 1.2.0 ok")
    out, err = _play(
        tmp_path,
        "grep phase $STATE_DIR/journal; MEETS=ok; reconcile; last; disk_tries 1.2.0",
    )
    assert out == ["phase=restarted", "1.2.0 failed disk_space", "1"], err


@pytest.mark.parametrize(
    "then", ["rm $AGENT_CONFIG_DIR/update_request", "request 1.3.0"]
)
def test_a_request_gone_while_the_service_restarts_changes_nothing(tmp_path, then):
    """The service is stopping once the release is staged, then runs again: its
    agent takes the request back meanwhile."""
    out, err = _play(
        tmp_path,
        r"""
        eval "$(sed -n '/^agent_stopped_by_hand() {/,/^}/p' "$D/updater.sh")"
        timeout() { shift; "$@"; }
        sleep() { : > "$D/slept"; """
        + then
        + r"""; }
        systemctl() {
            is=active
            [ "$FETCHED" = 0 ] || [ -e "$D/slept" ] || is=deactivating
            printf 'Result=success\nRestart=always\nLoadState=loaded\nActiveState=%s\n' "$is"
        }
        """,
        "asked 0 1.2.0 ok; echo $? $LIVE $TRIES $FETCHED; last; ls $RELEASES_DIR",
    )
    assert out == ["0 1.0.0 0 1", "1.2.0 failed interrupted"], err


def test_a_retry_whose_download_fails_does_not_end_the_next_wait(tmp_path):
    """Its first try comes once a version set aside has waited: the count and
    the new wait stay."""
    out, err = _play(
        tmp_path,
        f"FULL=judged; {FOUR_FULL_DISKS}; asked 12 1.2.0 judged",
        "asked 25 1.2.0 download r-1; echo $FETCHED; last; echo $(disk_tries 1.2.0)",
        "asked 0 1.2.0 download r-1; echo $FETCHED; echo $(disk_tries 1.2.0)",
        "asked 0 1.2.0 ok r-2; echo $LIVE",
    )
    assert out == ["6", "1.2.0 failed download", "5", "6", "5", "1.2.0"], err
