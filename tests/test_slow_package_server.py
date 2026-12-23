"""The two steps of build-release.yml that install packages on GitHub's own
machine, against a stand-in apt-get: a slow or dead server costs time, and
never the job as long as one server has the packages."""

import os
import subprocess
import sys
from itertools import groupby

import pytest

from tests.test_release_workflow import _job, _step, _step_script

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="runs a shell script")
STEPS = [
    ("shellcheck-scripts", "Install shellcheck"),
    ("test-selinux-vm", "Install QEMU and cloud-init tools"),
]
LIST = "/etc/apt/apt-mirrors.txt"
SERVERS = "http://first/ubuntu/\tpriority:1\nhttps://second/ubuntu/\tpriority:2\n"
STUBS = {
    "sudo": 'exec "$@"',
    # Only says that there is a limit: a slow server is cut at once.
    "timeout": 'while [ "$1" != apt-get ]; do shift; done; LIMIT=60 exec "$@"',
    # FIRST: what the first server does (ok, slow, dead). OTHERS: the others.
    "apt-get": """
servers=others
if [ ! -e "$SERVERS" ] || grep -q 'priority:1$' "$SERVERS"; then servers=all; fi
case " $* " in
    *" update "*) what=download index="$CALLS.index"; : > "$index.asked" ;;
    *" --download-only "*) what=download ;;
    *) what=install ;;
esac
echo "$what $servers ${LIMIT:-unlimited}" >> "$CALLS"
# A step that asks for the index uses the one it got, not the machine's old one.
if [ -z "${index:-}" ] && [ -e "$CALLS.index.asked" ]; then
    [ -e "$CALLS.index" ] || exit 100
fi
if [ "$what" = install ] && [ -e "$CALLS.downloaded" ]; then exit 0; fi
if [ "$servers" = all ]; then answer=$FIRST; else answer=$OTHERS; fi
case "$answer:${LIMIT:-}" in
    ok:* | slow:) ;;
    *) exit 100 ;;
esac
if [ "$what" = download ]; then : > "${index:-$CALLS.downloaded}"; fi
""",
}


@pytest.fixture(params=STEPS, ids=lambda step: step[0])
def install(request, tmp_path):
    script = _step_script(_step(_job(request.param[0]), request.param[1]))
    servers, calls, stubs = (tmp_path / n for n in ("servers", "calls", "stubs"))
    assert LIST in script
    stubs.mkdir()
    for name, body in STUBS.items():
        (stubs / name).write_text("#!/bin/sh\n%s\n" % body, encoding="utf-8")
        (stubs / name).chmod(0o755)

    def run(first, others, listed=True):
        if listed:
            servers.write_text(SERVERS, encoding="utf-8")
        done = subprocess.run(
            [
                "bash",
                "--noprofile",
                "--norc",
                "-e",
                "-c",
                script.replace(LIST, str(servers)),
            ],
            env={
                "PATH": "%s:%s" % (stubs, os.environ["PATH"]),
                "SERVERS": str(servers),
                "CALLS": str(calls),
                "FIRST": first,
                "OTHERS": others,
            },
            capture_output=True,
            text=True,
            timeout=30,
        )
        # The machine's list is as it was, whatever happened.
        assert not listed or servers.read_text(encoding="utf-8") == SERVERS
        assert not (tmp_path / "servers.all").exists()
        # An index and its packages, fetched in the same try, count once.
        steps = calls.read_text(encoding="utf-8").splitlines()
        run.said = [line for line in done.stdout.splitlines() if " try " in line]
        return done.returncode, [step for step, _ in groupby(steps)]

    return run


def test_a_good_first_server_is_the_only_one_asked(install):
    assert install("ok", "dead") == (0, ["download all 60", "install all unlimited"])
    assert install.said == []


@pytest.mark.parametrize("first", ["slow", "dead"])
def test_a_slow_first_server_is_left_for_the_others(install, first):
    code, steps = install(first, "ok")
    assert code == 0
    assert steps == ["download all 60", "download others 60", "install all unlimited"]
    assert len(install.said) == 1 and "first try" in install.said[0]


def test_a_slow_server_is_better_than_none(install):
    code, steps = install("slow", "dead")
    assert code == 0
    assert steps[:2] == ["download all 60", "download others 60"]
    # One more download on its own, or the install itself: every server again.
    assert steps[2:] in (
        ["install all unlimited"],
        ["download all unlimited", "install all unlimited"],
    )
    # The log tells the tries apart, so a slow step says how it went.
    assert len(install.said) == len(steps) - 2


def test_a_machine_without_the_list_still_installs(install):
    code, steps = install("slow", "dead", listed=False)
    assert code == 0 and steps[-1] == "install all unlimited"


def test_no_server_at_all_is_red(install):
    assert install("dead", "dead")[0] == 100
