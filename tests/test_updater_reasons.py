"""Every reason the Linux updater writes is named by the agent_update contract.

The server's rollout gate reads last.reason (which reasons count as release
failures), so a reason the updater writes must be in the vocabulary the
shared fixture documents (payload_contract.last).
"""

import json
import os
import re
import subprocess
import sys

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

with open(os.path.join(_ROOT, "fivenines_updater.sh")) as _f:
    UPDATER = _f.read()

with open(
    os.path.join(_ROOT, "tests", "fixtures", "agent_update_contract_payload.json")
) as _f:
    CONTRACT = json.load(_f)["payload_contract"]["last"]

# A case arm (`answer) J_REASON=api_error ;;`) ends with ;;, so an
# assignment may be followed by it.
_PATTERNS = [
    r'FAIL_REASON="?([a-z][a-z_]*)"?(?: ;;)?$',
    r'J_REASON="?([a-z][a-z_]*)"?(?: ;;)?$',
    r'refuse "\$TARGET" "\$hr_live" ([a-z][a-z_]*)$',
    r'last_record "\$J_TARGET" "\$J_FROM" failed ([a-z][a-z_]*)$',
]


def _updater_reasons():
    reasons = set()
    for line in UPDATER.splitlines():
        for pattern in _PATTERNS:
            match = re.search(pattern, line.strip())
            if match:
                reasons.add(match.group(1))
    return reasons


def test_the_updater_writes_the_reasons_the_server_gates_on():
    assert {
        "check_imports",
        "check_timeout",
        "migration_hook",
        "version_mismatch",
        "signature",
        "hash",
        "api_error",
        "crash_loop",
        "health_timeout",
        "interrupted",
        "disk_space",
    } <= _updater_reasons()


def test_a_check_out_of_time_never_enters_the_failed_set():
    # Value: protects=a check of the new binary cut at its limit staying the
    # host's; fails_when=check_timeout joins the reasons that mark a version
    # failed or that failure_recorded keeps as one, or its wait stops
    # doubling; seam=none (static); no_claim=timeout's exit statuses, which
    # ci/test-updater.sh proves on each image
    held = re.search(r"\n +([a-z_ |]+)\) mark_failed ", UPDATER).group(1).split(" | ")
    assert sorted(held) == ["check_imports", "migration_hook"]
    recorded = UPDATER.split("\nfailure_recorded() {", 1)[1].split("\n}\n", 1)[0]
    assert "check_timeout" not in recorded
    after = UPDATER.split('[ "$FAIL_REASON" = "check_timeout" ]', 1)[1]
    assert after.index('back_off_doubling "$TARGET" "$REFUSAL_BACKOFF"') < after.index(
        "set_backoff"
    )


@pytest.mark.skipif(sys.platform == "win32", reason="runs the shell's function")
@pytest.mark.parametrize(
    "status, began, now, timed_out",
    [
        (124, "1000", "1120", True),
        (143, "1000", "1121", True),
        (124, "1000", "1119", False),
        (143, "1000", "1000", False),
        (137, "1000", "1200", False),
        (1, "1000", "1200", False),
        (0, "1000", "1200", False),
        # No uptime to be read: the status alone tells.
        (124, "", "1120", True),
        (143, "1000", "", True),
        (124, "", "", True),
        (1, "", "", False),
    ],
)
def test_a_check_ran_out_of_time_only_once_its_limit_passed(
    status, began, now, timed_out
):
    # Value: protects=a check that exits with timeout's own status before the
    # limit staying a failed check; fails_when=the status alone decides, KILL
    # counts as the limit, or an uptime that cannot be read is an error;
    # seam=none (uptime_s is the script's own);
    # no_claim=what timeout answers, which ci/test-updater.sh proves
    body = UPDATER.split("\nran_out_of_time() {", 1)[1].split("\n}\n", 1)[0]
    limit = re.search(r"^SMOKE_TIMEOUT=(\d+)$", UPDATER, re.M).group(1)
    script = (
        f"SMOKE_TIMEOUT={limit}\nuptime_s() {{ printf '%s' '{now}'; }}\n"
        f"ran_out_of_time() {{{body}\n}}\nran_out_of_time {status} '{began}'\n"
    )
    answer = subprocess.run(["/bin/sh", "-c", script], capture_output=True)
    assert (answer.returncode, answer.stderr) == (0 if timed_out else 1, b"")
    # Asked right after each check: a slow cleanup in between would count.
    asked = '    st_code=$?\n    if ran_out_of_time "$st_code" "$st_began"; then\n'
    assert UPDATER.count(asked) == UPDATER.count('"$SMOKE_TIMEOUT" "$st_bin"') == 2


def test_every_reason_the_updater_writes_is_in_the_contract():
    named = set(re.findall(r"[a-z][a-z_]+", CONTRACT))
    assert _updater_reasons() - named == set()
