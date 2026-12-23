"""Fails when Python tests that should run on Linux did not.

Usage: python3 ci/check-skipped-tests.py JUNIT_XML...

A skipped test leaves the suite green: 1,535 of them ran nowhere in CI while
it ran the suite on Windows only. So each skip on the Linux job must be one of
ALLOWED, for the reason written there, and at least MIN_PASSED tests must have
passed, which also catches tests that are no longer collected. So do the numbers
in NEEDED, for modules too small for MIN_PASSED to notice.
"""

import sys
from collections import Counter
from xml.etree import ElementTree

# Each test that may skip, its parameters included, and its reason's start.
ALLOWED = {
    # Python 3.12 or later; the agent's builds and CI run 3.11.
    "tests.test_os_info": {
        "test_tables_match_this_pythons_platform_module[%s-%s]"
        % (version, client): "tables added in 3.12"
        for version in (
            "10.0.26100",
            "10.0.20348",
            "10.0.19045",
            "10.1.0",
            "6.3.9600",
            "5.2.3790",
        )
        for client in (True, False)
    },
    # Scenarios of another VPN: there is nothing to check in them.
    "tests.test_vpn_contract": {
        "test_no_secret_reaches_the_payload[%s]"
        % scenario: "no wireguard half in this scenario"
        for scenario in ("key_expiring", "needs_login", "no_expiry")
    },
    # Windows only: windows.yml runs them.
    "tests.test_icmp_windows": {
        "test_the_real_api_over_ipv6_and_without_a_reply": "the real IP Helper API",
    },
    "tests.test_state_file": {
        "test_a_replaced_token_keeps_its_protected_acl_on_windows": "Windows ACLs",
    },
    "tests.test_windows_services": {
        "test_real_service_control_manager": "the Service Control Manager is",
    },
    "tests.test_windows_update_files": {
        "test_replace_goes_through_a_reader_holding_the_old_file": "real NTFS rename",
    },
}
# A little under what passed when this was written (10,706). Every test added
# since hides the loss of another one: raise it from time to time.
MIN_PASSED = 10650
# The only tests that ask a real server, and how many of them must have passed.
NEEDED = {"tests.test_mysql_integration": 5, "tests.test_postgresql_integration": 3}


def check(paths):
    """What is wrong with the results in `paths` together, a line each."""
    passed, skipped, wrong = Counter(), 0, []
    for case in (c for p in paths for c in ElementTree.parse(p).iter("testcase")):
        module, test = case.get("classname") or "", case.get("name") or ""
        skip = case.find("skipped")
        if skip is not None:
            skipped += 1
            reason = ALLOWED.get(module, {}).get(test)
            message = skip.get("message") or ""
            if reason is None or not message.startswith(reason):
                wrong.append("%s::%s did not run: %s" % (module, test, message))
        elif case.find("failure") is None and case.find("error") is None:
            passed[module] += 1
    if wrong:
        wrong.append(
            "Give this job what those tests need. One that cannot run here goes in "
            "ALLOWED, in ci/check-skipped-tests.py, with its reason."
        )
    for module, least in NEEDED.items():
        if passed[module] < least:
            wrong.append(
                "%s: %d tests passed, at least %d must. If tests were removed on "
                "purpose, lower NEEDED in ci/check-skipped-tests.py."
                % (module, passed[module], least)
            )
    total = sum(passed.values())
    if total < MIN_PASSED:
        wrong.append(
            "%d tests passed, at least %d must. If tests were removed on purpose, "
            "lower MIN_PASSED in ci/check-skipped-tests.py." % (total, MIN_PASSED)
        )
    allowed = sum(map(len, ALLOWED.values()))
    print("%d tests passed, %d skipped, %d allowed to" % (total, skipped, allowed))
    return wrong


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: check-skipped-tests.py JUNIT_XML...")
    problems = check(sys.argv[1:])
    for problem in problems:
        print("::error::%s" % problem)
    sys.exit(1 if problems else 0)
