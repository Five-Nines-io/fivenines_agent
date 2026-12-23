"""Fails when Python tests that should run on Linux did not.

Usage: python3 ci/check-skipped-tests.py JUNIT_XML...

A skipped test leaves the suite green: 1,535 of them ran nowhere in CI while
it ran the suite on Windows only. So each skip on the Linux job must be one of
ALLOWED, for the reason written there, and at least MIN_PASSED tests must have
passed, which also catches tests that are no longer collected.
"""

import sys
from xml.etree import ElementTree

# Each test that may skip: how many times (its parameters), and its reason's start.
_NO_MYSQL, _NO_PG = "set RUN_MYSQL_INTEGRATION", "set RUN_PG_INTEGRATION"
ALLOWED = {
    # A real server, which CI has not.
    "tests.test_mysql_integration": {
        "test_real_server_over_tcp_is_reachable_with_metrics": (1, _NO_MYSQL),
        "test_real_server_twice_in_a_row": (1, _NO_MYSQL),
        "test_real_server_wrong_password_is_auth_failed": (1, _NO_MYSQL),
        "test_real_server_over_its_unix_socket": (1, "set MYSQL_SOCKET"),
        "test_real_server_non_ascii_password": (1, "set MYSQL_UTF8_USER"),
    },
    "tests.test_postgresql_integration": {
        "test_real_postgres_is_reachable_with_metrics": (1, _NO_PG),
        "test_real_postgres_unreachable_on_closed_port": (1, _NO_PG),
        "test_real_postgres_scram_without_password_is_auth_failed": (
            1,
            "set PG_PASSWORD",
        ),
    },
    # Python 3.12 or later; the agent's builds and CI run 3.11.
    "tests.test_os_info": {
        "test_tables_match_this_pythons_platform_module": (12, "tables added in 3.12"),
    },
    # Scenarios of another VPN: there is nothing to check in them.
    "tests.test_vpn_contract": {
        "test_no_secret_reaches_the_payload": (3, "no wireguard half in this scenario"),
    },
    # Windows only: windows.yml runs them.
    "tests.test_state_file": {
        "test_a_replaced_token_keeps_its_protected_acl_on_windows": (1, "Windows ACLs"),
    },
    "tests.test_windows_services": {
        "test_real_service_control_manager": (1, "the Service Control Manager is"),
    },
    "tests.test_windows_update_files": {
        "test_replace_goes_through_a_reader_holding_the_old_file": (
            1,
            "real NTFS rename",
        ),
    },
}
# A little under what passed when this was written (8,797), and by less than the
# 97 tests of the job's second process.
MIN_PASSED = 8750


def check(paths):
    """What is wrong with the results in `paths` together, a line each."""
    passed, skips = 0, {}
    cases = [c for path in paths for c in ElementTree.parse(path).iter("testcase")]
    for case in cases:
        skip = case.find("skipped")
        if skip is not None:
            name = case.get("name") or ""
            test = (case.get("classname") or "", name.partition("[")[0])
            skips.setdefault(test, []).append((name, skip.get("message") or ""))
        elif case.find("failure") is None and case.find("error") is None:
            passed += 1
    wrong = []
    for (module, test), skipped in sorted(skips.items()):
        count, reason = ALLOWED.get(module, {}).get(test, (0, ""))
        unknown = [s for s in skipped if not s[1].startswith(reason)]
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
    return sum(count for tests in ALLOWED.values() for count, _ in tests.values())


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: check-skipped-tests.py JUNIT_XML...")
    problems = check(sys.argv[1:])
    for problem in problems:
        print("::error::%s" % problem)
    sys.exit(1 if problems else 0)
