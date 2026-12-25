"""The oldest accepted version, once its record was set aside with others that
were not root's alone: what it said is no proof, and no reason to forget it.

The updater itself, whole but for its last line, on a state directory of its
own. Stubs stand for the clock, the installation, the releases and the switch;
a record the group may write stands for one that is not root's alone.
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
STATE_DIR=$D/state USER_MODE=0 MODE=auto REQ_RETRY="" WORK=""
umask 077
mkdir -p "$STATE_DIR"
LIVE=1.24.14 CLOCK=1000000 LATEST=1.26.0 STATES=1.25.0
now() { echo "$CLOCK"; }
log() { echo "log: $*"; }
print_error() { log "$*"; }
live_version() { echo "$LIVE"; }
live_target() { :; }
committed_dir_of() { [ "$1" = "$ON_DISK" ] && echo "$1-aaaaaaaaaaaa"; }
chgrp() { :; }
write_status() { :; }
agent_stopped_by_hand() { return 1; }
eval "$(sed -n '/^foreign_state() {/,/^}/p' "$D/updater.sh" | sed 's/! -user 0 -o//')"
latest_version_hint() { [ -n "$LATEST" ] && echo "$LATEST"; }
load_manifest() {
    echo "read $TARGET"
    if [ -z "$STATES" ]; then
        FAIL_RESULT=refused FAIL_REASON=signature
        return 1
    fi
    MANIFEST=$WORK/SHA256SUMS
    # none: a release from before MIN_VERSION.
    [ "$STATES" = none ] || echo "aa  MIN_VERSION" > "$MANIFEST"
    read_signed_min_version
}
sha256_from_sums() { grep "  $2$" "$1" 2> /dev/null; }
check_artifact() { echo "$STATES" > "$2"; }
fetch_and_stage() { STAGED_DIR=$TARGET-aaaaaaaaaaaa; }
run_switch() { echo "installed $TARGET"; LIVE=$TARGET; }
floor() { state_write min_version 600 "version=$1
"; }
# Not root's alone any more.
shared() { chmod 660 "$STATE_DIR/$1"; }
# A run HOURS later, version $2 asked for.
asked() {
    CLOCK=$((CLOCK + $1 * 3600)) TARGET=$2
    clean_state_dir
    raise_min_version 0.0.0
    handle_request
    [ "$TARGET" = "$2" ] || echo "TARGET is $TARGET"
}
last() { echo "$(kv "$STATE_DIR/last" version) $(kv "$STATE_DIR/last" result) $(kv "$STATE_DIR/last" reason)"; }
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
    assert result.stderr == ""
    return [x for x in result.stdout.splitlines() if not x.startswith("log: ")]


@pytest.mark.parametrize("mode", ["auto", "update-now"])
@pytest.mark.parametrize("on_disk", ["", "1.24.20", "1.24.10"])
@pytest.mark.parametrize("before", ["shared min_version", "older_updater"])
def test_a_floor_set_aside_is_read_again_before_a_version_below_it(
    tmp_path, before, on_disk, mode
):
    """New here or committed here and still on disk; set aside by this run or
    by an updater that did not read it again; asked for by the server or by
    root."""
    asked = on_disk or "1.24.20"
    assert _play(
        tmp_path,
        "older_updater() { mkdir $STATE_DIR/set-aside.Ab; "
        "mv $STATE_DIR/min_version $STATE_DIR/set-aside.Ab; }",
        f"MODE={mode} ON_DISK={on_disk}; floor 1.25.0",
        before,
        f"asked 0 {asked}; last; min_version; echo",
        f"asked 1 {asked}",
    ) == ["read 1.26.0", f"{asked} refused below_min_version", "1.25.0"]


def test_what_it_said_never_counts(tmp_path):
    """Another account may have written it: the signed value alone does."""
    assert _play(
        tmp_path,
        "floor 99.0.0; shared min_version; STATES=1.20.0",
        "asked 0 1.24.20; min_version; echo; asked 1 1.24.21",
    ) == ["read 1.26.0", "installed 1.24.20", "1.20.0", "installed 1.24.21"]


@pytest.mark.parametrize(
    "broken",
    [
        "LATEST=",
        "STATES=",
        # Signed, but from before MIN_VERSION: it says nothing.
        "STATES=none",
        # Older than the version that runs, the highest that ran, the last read.
        "LATEST=1.24.13",
        "LATEST=1.24.15 ON_DISK=1.24.20; raise_high_water 1.25.1",
        "LATEST=1.24.15; state_write min_version_tried 600 'version=1.25.0\n'",
    ],
)
def test_nothing_below_it_while_the_latest_release_cannot_be_read(tmp_path, broken):
    """Not served, not signed as it should be, older than one known here: said
    as a download that failed, and tried again after the backoff."""
    out = _play(
        tmp_path,
        "floor 1.25.0; shared min_version",
        f"{broken}; asked 0 1.24.20; last; echo again; asked 0 1.24.20",
        "LATEST=1.26.0 STATES=1.20.0; asked 1 1.24.20",
    )
    if broken.startswith("STATES="):
        assert out.pop(0) == "read 1.26.0"
    assert out == [
        "1.24.20 failed download",
        "again",
        "read 1.26.0",
        "installed 1.24.20",
    ]


@pytest.mark.parametrize(
    "states, then",
    [
        # From before MIN_VERSION: what was set aside stays, and asks again.
        ("none", ["1.24.20 failed download", "0.0.0", "1"]),
        # A higher one takes its place, and it asks nothing more.
        ("1.25.5", ["1.24.20 refused below_min_version", "1.25.5", "0"]),
    ],
)
def test_the_latest_release_answers_only_by_what_it_states(tmp_path, states, then):
    assert _play(
        tmp_path,
        f"floor 1.25.0; shared min_version; STATES={states}; asked 0 1.24.20; last",
        "min_version; echo; echo $(set_aside_floors | wc -l)",
    ) == ["read 1.26.0", *then]


def test_what_another_release_stated_answers_for_none(tmp_path):
    """A release read before in the same run stated a version; the latest one
    states none."""
    assert _play(
        tmp_path,
        "floor 1.25.0; shared min_version; STATES=1.20.0; asked 0 1.24.20",
        "LIVE=1.24.14; floor 1.25.0; shared min_version; STATES=none",
        "asked 0 1.24.20; last",
    ) == ["read 1.26.0", "installed 1.24.20", "read 1.26.0", "1.24.20 failed download"]


@pytest.mark.parametrize("asked", ["1.25.0", "1.26.0"])
def test_a_version_it_would_accept_asks_for_nothing(tmp_path, asked):
    assert _play(tmp_path, f"floor 1.25.0; shared min_version; asked 0 {asked}") == [
        f"installed {asked}"
    ]


@pytest.mark.parametrize(
    "record",
    [
        "ln -s /etc/passwd $R",
        "mkdir $R",
        "mkfifo $R",
        "echo version=1.2.03 > $R",
        "{ echo version=1.0.0; yes | head -c 100; } > $R",
        ": > $R",
    ],
)
def test_one_that_cannot_be_read_could_be_above_any_version(tmp_path, record):
    assert _play(
        tmp_path,
        f"mkdir $STATE_DIR/set-aside.Ab; R=$STATE_DIR/set-aside.Ab/min_version; {record}",
        "STATES=1.20.0; asked 0 1.24.20; asked 1 1.24.21",
    ) == ["read 1.26.0", "installed 1.24.20", "installed 1.24.21"]


def test_a_directory_set_aside_in_its_turn_keeps_its_floor(tmp_path):
    assert _play(
        tmp_path,
        "floor 1.25.0; shared min_version; asked 0 1.25.0",
        "chmod 770 $STATE_DIR/set-aside.*",
        "LIVE=1.24.14; asked 1 1.24.20; last",
    ) == ["installed 1.25.0", "read 1.26.0", "1.24.20 refused below_min_version"]


@pytest.mark.parametrize("where", ["", "/dir"])
def test_a_floor_is_answered_by_renaming_the_directory_root_made(tmp_path, where):
    """Nothing in it is renamed nor followed, whatever else was set aside
    with the floor."""
    (tmp_path / "other").mkdir()
    (tmp_path / "other" / "min_version").write_text("as it was")
    assert _play(
        tmp_path,
        f"S=$STATE_DIR/set-aside.Ab{where}; mkdir -p $S; O=$D/other",
        "echo version=1.25.0 > $S/min_version; ln -s $O $S/min_version.read",
        'L=$(printf \'x\\n%s\' "$O"); mkdir -p "$S/$L"; echo > "$S/$L/min_version"',
        "STATES=1.20.0; asked 0 1.24.20; ls $O; cat $O/min_version; echo",
        "ls $STATE_DIR | grep set-aside; asked 1 1.24.21",
    ) == [
        "read 1.26.0",
        "installed 1.24.20",
        "min_version",
        "as it was",
        "set-aside-read.Ab",
        "installed 1.24.21",
    ]


def test_a_floor_in_a_directory_set_aside_is_not_read(tmp_path):
    """Whatever it says, the latest release answers."""
    assert _play(
        tmp_path,
        "mkdir -p $STATE_DIR/set-aside.Ab/dir",
        "echo version=1.0.0 > $STATE_DIR/set-aside.Ab/dir/min_version",
        "STATES=1.20.0; asked 0 1.24.20; asked 1 1.24.21",
    ) == ["read 1.26.0", "installed 1.24.20", "installed 1.24.21"]


def test_the_daily_read_does_not_wait_nor_trust_what_it_read_before(tmp_path):
    due = "min_version_read_due && refresh_min_version; min_version; echo"
    assert _play(
        tmp_path,
        f"set_min_version_refresh on; set_min_version_refresh 1; {due}; {due}",
        "CLOCK=$((CLOCK + 7200)); shared min_version; clean_state_dir",
        f"raise_min_version 0.0.0; min_version; echo; {due}",
        f"CLOCK=$((CLOCK + 7200)); {due}",
    ) == ["read 1.26.0", "1.25.0", "1.25.0", "0.0.0", "read 1.26.0", "1.25.0", "1.25.0"]


def test_a_retry_installs_nothing_below_the_floor(tmp_path):
    """Whether it waits or not, and the retry is not spent."""
    assert _play(
        tmp_path,
        "floor 1.25.0; set_backoff 1.24.20 7200 1; REQ_RETRY=r-1",
        "asked 0 1.24.20; last; asked 3 1.24.20; last; [ ! -e $STATE_DIR/retry_seen ] && echo kept",
    ) == ["1.24.20 refused below_min_version"] * 2 + ["kept"]


@pytest.mark.skipif(
    hasattr(os, "geteuid") and os.geteuid() == 0, reason="root writes in any directory"
)
def test_a_record_that_cannot_be_set_aside_stops_the_run(tmp_path):
    assert _play(
        tmp_path,
        "floor 1.25.0; shared min_version",
        'mktemp() { d=$(command mktemp "$@"); chmod 500 "$d"; echo "$d"; }',
        "clean_state_dir || echo stopped; cat $STATE_DIR/min_version",
    ) == ["stopped", "version=1.25.0"]
