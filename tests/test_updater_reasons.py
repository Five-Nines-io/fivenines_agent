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
def test_only_the_binary_s_own_exit_status_is_held_against_it():
    # Value: protects=a check that ends by itself, whatever its status, never
    # reading as out of time, and one without an exit status never as a failed
    # one; fails_when=timeout's exit status or a clock decides, the binary can
    # say the word, or a cut leaves it running;
    # seam=none; no_claim=BusyBox, which ci/test-updater.sh proves
    ran = subprocess.run(
        [
            "/bin/sh",
            os.path.join(_ROOT, "ci", "test-updater-check.sh"),
            os.path.join(_ROOT, "fivenines_updater.sh"),
        ],
        capture_output=True,
        text=True,
        timeout=100,
    )
    assert ran.returncode == 0, ran.stdout + ran.stderr
    assert ran.stdout.count("PASS: ") == 12 and "FAIL" not in ran.stdout


def test_every_reason_the_updater_writes_is_in_the_contract():
    named = set(re.findall(r"[a-z][a-z_]+", CONTRACT))
    assert _updater_reasons() - named == set()
