"""The loop fivenines_updater.sh runs under OpenRC (--loop), without a host:
its own text, the clock, the request and the updater it starts stubbed. The
real one runs in ci/test-updater-real.sh, with no wait after a boot."""

import os
import re
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
with open(os.path.join(ROOT, "fivenines_updater.sh"), encoding="ascii") as _f:
    UPDATER = _f.read()

pytestmark = pytest.mark.skipif(shutil.which("sh") is None, reason="needs sh")


def _runs(up, changes_at=None):
    """The seconds after the loop's start at which it runs the updater, in
    the first ten minutes, on a host up for UP seconds then (None: its
    uptime cannot be read). A request stands on disk; it changes at
    CHANGES_AT."""
    body = UPDATER.split('            lp_seen="start"\n')[1].split("            ;;\n")[
        0
    ]
    just_booted = re.search(r"^just_booted\(\) \{\n.*?^\}\n", UPDATER, re.M | re.S)
    settings = re.findall(r"^LOOP_[A-Z_]+=\d+$", UPDATER, re.M)
    assert len(settings) == 3
    uptime = ":" if up is None else f"echo $(({up} + T))"
    changed = 10**6 if changes_at is None else changes_at
    script = "\n".join(
        [
            *settings,
            "T=0; ACTIVE_UPDATER=/updater",
            "now() { echo $((1000000 + T)); }",
            f"uptime_s() {{ {uptime}; }}",
            f"request_stat() {{ if [ $T -ge {changed} ]; then echo b; else echo a; fi; }}",
            "command() { return 1; }",
            'sh() { [ "$*" = "/updater --once" ] && echo $T; }',
            "sleep() { T=$((T + $1)); [ $T -lt 600 ] || exit 0; }",
            just_booted.group(0),
            'lp_seen="start"',
            body,
        ]
    )
    result = subprocess.run(
        ["sh", "-c", script], capture_output=True, text=True, timeout=30
    )
    assert result.returncode == 0, result.stderr
    return [int(line) for line in result.stdout.split()]


@pytest.mark.parametrize(
    "up, runs",
    [(0, [300]), (20, [300]), (290, [60]), (300, [0]), (90000, [0]), (None, [0])],
)
def test_the_first_run_waits_until_the_host_is_up_five_minutes(up, runs):
    assert _runs(up) == runs


def test_a_request_that_changes_after_the_boot_is_run_at_once():
    # And not a second time once the host is up five minutes.
    assert _runs(20, changes_at=100) == [120]


def test_a_request_that_changes_later_is_run_too():
    assert _runs(90000, changes_at=100) == [0, 120]
