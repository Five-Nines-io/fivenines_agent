"""Fails when Python tests that should run on Linux did not.

Usage: python3 ci/check-skipped-tests.py JUNIT_XML...

A skipped test leaves the suite green: 1,535 of them ran nowhere in CI while
it ran the suite on Windows only. So each skip on the Linux job must be one of
ALLOWED, for the reason written there, and at least MIN_PASSED tests must have
passed, which also catches tests that are no longer collected.
"""

import sys
from xml.etree import ElementTree

# Test file: how many of its tests may skip, and the start of their reason.
ALLOWED = {
    # A real server, which CI has not.
    "tests.test_mysql_integration": (5, ("set RUN_MYSQL_INTEGRATION", "set MYSQL_")),
    "tests.test_postgresql_integration": (3, ("set RUN_PG_INTEGRATION", "set PG_")),
    # Python 3.12 or later; the agent's builds and CI run 3.11.
    "tests.test_os_info": (12, ("tables added in 3.12",)),
    # Scenarios of another VPN: there is nothing to check in them.
    "tests.test_vpn_contract": (3, ("no wireguard half in this scenario",)),
    # Windows only: windows.yml runs them.
    "tests.test_state_file": (1, ("Windows ACLs",)),
    "tests.test_windows_services": (1, ("the Service Control Manager is",)),
    "tests.test_windows_update_files": (1, ("real NTFS rename",)),
}
# A little under what passed when this was written (8,797).
MIN_PASSED = 8600


def check(paths):
    """What is wrong with the results in `paths` together, a line each."""
    passed, skips = 0, {}
    cases = [c for path in paths for c in ElementTree.parse(path).iter("testcase")]
    for case in cases:
        skip = case.find("skipped")
        if skip is not None:
            skips.setdefault(case.get("classname") or "", []).append(
                (case.get("name"), skip.get("message") or "")
            )
        elif case.find("failure") is None and case.find("error") is None:
            passed += 1
    wrong = []
    for module, skipped in sorted(skips.items()):
        count, reasons = ALLOWED.get(module, (0, ()))
        unknown = [s for s in skipped if not s[1].startswith(reasons)]
        if not unknown and len(skipped) > count:
            unknown = skipped
        wrong += ["%s::%s did not run: %s" % (module, *s) for s in unknown]
    if wrong:
        wrong.append(
            "Give this job what those tests need. One that cannot run here goes in "
            "ALLOWED, in ci/check-skipped-tests.py, with its reason."
        )
    if passed < MIN_PASSED:
        wrong.append(
            "%d tests passed, at least %d must. If tests were removed on purpose, "
            "lower MIN_PASSED in ci/check-skipped-tests.py." % (passed, MIN_PASSED)
        )
    total = sum(map(len, skips.values()))
    print("%d tests passed, %d skipped, %d allowed to" % (passed, total, _allowed()))
    return wrong


def _allowed():
    return sum(count for count, _ in ALLOWED.values())


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: check-skipped-tests.py JUNIT_XML...")
    problems = check(sys.argv[1:])
    for problem in problems:
        print("::error::%s" % problem)
    sys.exit(1 if problems else 0)
