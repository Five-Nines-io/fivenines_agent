"""ci/test-updater.sh runs in two halves: together they are the whole script,
and what a section needs is never missing without a word."""

import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "ci/test-updater.sh"
TEXT = SCRIPT.read_text(encoding="utf-8")
WORKFLOW = (ROOT / ".github/workflows/build-release.yml").read_text(encoding="utf-8")
pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="runs a shell script")
# What both halves do before their first section.
SHARED = ["releases", "diagnostics (not counted)"]
TITLE = re.compile(r'(?m)^ *echo "=== (.*) ==="$')


def _titles(*half, script=SCRIPT):
    done = subprocess.run(
        ["sh", str(script), "titles", *half], capture_output=True, text=True, timeout=30
    )
    assert done.returncode == 0, done.stderr
    return done.stdout.splitlines()


def test_every_section_runs_in_exactly_one_half():
    whole = _titles()
    # No title in another spelling, which the script would not know.
    assert whole == TITLE.findall(TEXT)
    assert len(whole) == len(re.findall(r"(?m)^ *(?:echo|printf) .*===", TEXT))
    # The line that ends the last section: a second one would end another early.
    assert TEXT.count('\necho ""\n') == 1
    halves = [_titles(half) for half in "12"]
    assert all(half[:2] == SHARED for half in halves)
    first, second = (half[2:] for half in halves)
    assert first and second and not set(first) & set(second)
    assert sorted(first + second) == sorted(whole[2:])
    assert len(set(whole)) == len(whole)


def test_a_title_without_a_marker_goes_with_the_one_above(tmp_path):
    """So no edit of a half can part a section from what it needs: only a
    marker, which names a release, can start one."""
    markers = re.findall(r"(?m)^half .*$", TEXT)
    assert len(markers) == TEXT.count("\nhalf ")
    for marker in markers:
        assert re.fullmatch(r"half [12]( any| \d+\.\d+\.\d+)?", marker), marker
    # Each right above its title.
    assert len(re.findall(r'(?m)^half .*\necho "=== ', TEXT)) == len(markers)
    pairs = {
        "forced rollback: the API refuses every send": "health timeout: the new agent never reports",
        "kept unconfirmed": "a committed version still on disk",
        "an installer over a switch never judged": "an installer that dies before its switch",
    }
    for above, below in pairs.items():
        title = '\necho "=== %s ==="' % above
        moved, count = re.subn(
            r"\nhalf 1( \S+)?(?=%s)" % re.escape(title), r"\nhalf 2\1", TEXT
        )
        assert count == 1
        copy = tmp_path / "moved.sh"
        copy.write_text(moved, encoding="utf-8")
        second = _titles("2", script=copy)
        assert second[second.index(above) + 1] == below
        assert not {above, below} & set(_titles("1", script=copy))


def test_ci_runs_both_halves_on_every_image():
    job = WORKFLOW.split("\n  test-updater:\n")[1].split("\n  test-updater-user:\n")[0]
    images = (
        '        image: ["debian:12", "alpine:3.21", "rockylinux:9", "ubuntu:24.04"]\n'
    )
    assert images + "        half: [1, 2]\n" in job
    assert "exclude" not in job and "include" not in job
    assert "HALF: ${{ matrix.half }}\n" in job
    assert 'sh /src/ci/test-updater.sh /fake-agent "$HALF"\n' in job


def test_another_half_is_refused():
    done = subprocess.run(
        ["sh", str(SCRIPT), "titles", "3"], capture_output=True, text=True, timeout=30
    )
    assert done.returncode == 2 and done.stdout == "no such half: 3\n"


def _between(start, end):
    return start + TEXT.split(start, 1)[1].split(end, 1)[0]


# The script's own choice of a half, its markers and its verdict, around
# sections that only say what they leave running.
PLAY = (
    """
id() { echo 0; }
%s
SBX=$SANDBOX MIRROR=$SANDBOX/mirror BIN=agent
reset_sandbox() { rm -f "$SBX/live"; echo "new sandbox"; }
make_release() { echo "made $1"; mkdir -p "$MIRROR/r2/v$1"; : > "$MIRROR/r2/v$1/$BIN.tar.gz"; }
run_updater() {
    [ "$4" != "${BROKEN:-}" ] || return "${BROKEN_EXIT:-1}"
    echo "$4" > "$SBX/live"
    return "${EXIT:-0}"
}
live_version() { cat "$SBX/live" 2> /dev/null; }
running_version() { if [ -e "$SBX/stopped" ]; then echo none; else live_version; fi; }
%s
half 1
echo "=== one ==="
echo "${ONE:-1.0.0}" > "$SBX/live"
half 2 1.0.0
echo "=== two ==="
echo "=== two again ==="
pass "two on $(live_version)"
echo 2.0.0 > "$SBX/live"
half 1 2.0.0
echo "=== three ==="
pass "three on $(live_version)"
half 1 any
echo "=== four ==="
pass "four on $(live_version)"

"""
    % (
        _between("set -u\n", "# ------"),
        _between("live_is() {\n", "# ------"),
    )
    + 'echo ""\n'
    + TEXT.split('\necho ""\n', 1)[1]
)


@pytest.fixture
def play(tmp_path):
    def run(*half, text=PLAY, **values):
        script = tmp_path / "ci/play.sh"
        script.parent.mkdir()
        script.write_text(text, encoding="utf-8")
        sandbox = tmp_path / "sbx"
        sandbox.mkdir()
        done = subprocess.run(
            ["sh", str(script), "/fake-agent", *half],
            capture_output=True,
            text=True,
            timeout=30,
            env={
                "PATH": "/usr/bin:/bin",
                "TMPDIR": str(tmp_path),
                "SANDBOX": str(sandbox),
                **values,
            },
        )
        assert done.stderr == ""
        return done.returncode, done.stdout.splitlines()

    run.tree = tmp_path
    return run


def test_the_whole_script_installs_nothing_of_its_own(play):
    assert play() == (
        0,
        [
            "=== one ===",
            "=== two ===",
            "=== two again ===",
            "PASS: two on 1.0.0",
            "=== three ===",
            "PASS: three on 2.0.0",
            "=== four ===",
            "PASS: four on 2.0.0",
            "",
            "PASS=3 FAIL=0",
        ],
    )


def test_a_half_installs_what_the_other_half_would_have_left(play):
    assert play("1") == (
        0,
        [
            "=== one ===",
            "--- a new sandbox, with 2.0.0 running",
            "new sandbox",
            "made 2.0.0",
            "=== three ===",
            "PASS: three on 2.0.0",
            "=== four ===",
            "PASS: four on 2.0.0",
            "",
            "PASS=2 FAIL=0",
        ],
    )


def test_the_other_half_has_the_rest(play):
    assert play("2") == (
        0,
        [
            "--- a new sandbox, with 1.0.0 running",
            "new sandbox",
            "made 1.0.0",
            "=== two ===",
            "=== two again ===",
            "PASS: two on 1.0.0",
            "",
            "PASS=1 FAIL=0",
        ],
    )


def test_a_release_the_section_above_did_not_leave_stops_the_script(play):
    code, lines = play(ONE="1.0.1")
    assert code == 1
    assert lines == [
        "=== one ===",
        "FAIL: 'one' left 1.0.1 installed and 1.0.1 running, "
        "'two' needs 1.0.0: stopping here",
    ]


def test_so_does_it_in_a_half_that_ran_the_section_above(play):
    """Never repaired by an install, which would hide it."""
    text = PLAY.replace("half 1 2.0.0", "half 2 2.0.1")
    code, lines = play("2", text=text)
    assert code == 1
    assert lines[-1] == (
        "FAIL: 'two again' left 2.0.0 installed and 2.0.0 running, "
        "'three' needs 2.0.1: stopping here"
    )
    assert lines.count("new sandbox") == 1  # The one for 'two'.


def test_no_release_at_all_under_any_stops_the_script(play):
    text = PLAY.replace("half 1 any", ': > "$SBX/live"\nhalf 1 any')
    code, lines = play(text=text)
    assert code == 1 and lines[-1].startswith("FAIL: 'three' left ")
    assert not [line for line in lines if "four on" in line or "PASS=" in line]


def test_any_release_is_one_whose_agent_runs(play):
    text = PLAY.replace("half 1 any", ': > "$SBX/stopped"\nhalf 1 any')
    code, lines = play(text=text)
    assert code == 1
    assert lines[-1] == (
        "FAIL: 'three' left 2.0.0 installed and none running, "
        "'four' needs any: stopping here"
    )


@pytest.mark.parametrize(
    "broken",
    [
        {"BROKEN": "1.0.0"},
        # It says it installed the release, which is not there.
        {"BROKEN": "1.0.0", "BROKEN_EXIT": "0"},
        # The release is there, and the updater says it failed.
        {"EXIT": "1"},
    ],
)
def test_an_install_that_fails_stops_the_half(play, broken):
    code, lines = play("2", **broken)
    assert code == 1
    assert lines[-1] == "FAIL: 1.0.0 could not be installed for 'two': stopping here"


@pytest.mark.parametrize("half", [[], ["1"]])
def test_a_variable_named_src_does_not_change_what_is_tested(play, half):
    text = PLAY.replace('echo "=== one ==="\n', 'echo "=== one ==="\necho "$SRC"\n')
    assert play(*half, text=text, SRC="/elsewhere")[1][1] == str(play.tree)
