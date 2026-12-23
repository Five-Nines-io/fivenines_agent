"""ci/check-skipped-tests.py: a test that skips in CI for a reason nobody wrote
down, or that is no longer collected, turns the Linux job red."""

import re
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "ci/check-skipped-tests.py"
TEXT = SCRIPT.read_text(encoding="utf-8")
FLOOR = int(re.search(r"(?m)^MIN_PASSED = (\d+)$", TEXT).group(1))
WINDOWS = (
    "tests.test_state_file",
    "test_a_replaced_token_keeps_its_protected_acl_on_windows",
    "Windows ACLs",
)
NEEDED = {"tests.test_mysql_integration": 5, "tests.test_postgresql_integration": 3}
TABLES = "test_tables_match_this_pythons_platform_module[10.1.0-True]"


def _passes(total, needed):
    """`total` tests that passed, those of `needed` among them."""
    modules = [m for m, count in needed.items() for _ in range(count)]
    modules += ["tests.test_x"] * (total - len(modules))
    return ['<testcase classname="%s" name="t"/>' % module for module in modules]


def _run(tmp_path, *skips, passed=FLOOR, needed=NEEDED, extra=""):
    cases = _passes(passed, needed)
    cases += [
        '<testcase classname="%s" name="%s"><skipped type="pytest.skip" message="%s"/>'
        "</testcase>" % skip
        for skip in skips
    ]
    results = tmp_path / "results.xml"
    results.write_text(
        "<testsuites><testsuite>%s</testsuite></testsuites>" % "".join(cases + [extra])
    )
    done = subprocess.run(
        [sys.executable, str(SCRIPT), str(results)], capture_output=True, text=True
    )
    return done.returncode, done.stdout


def test_the_known_skips_pass(tmp_path):
    tables = [("tests.test_os_info", TABLES, "tables added in 3.12")]
    code, out = _run(tmp_path, WINDOWS, *tables)
    assert code == 0 and "::error" not in out
    assert re.search(r"(?m)^%d tests passed, 2 skipped, \d+ allowed to$" % FLOOR, out)


@pytest.mark.parametrize(
    "skips",
    [
        [("tests.test_release_workflow", "test_a", "runs the step's script")],
        [(*WINDOWS[:2], "POSIX modes")],  # another reason
        [(WINDOWS[0], "test_b", WINDOWS[2])],  # another test of the file
        # Another case of a known test.
        [("tests.test_os_info", TABLES.replace("True", "x"), "tables added in 3.12")],
        [("tests.test_apt_state", "test_c", "")],
        [("", "tests.test_d", "could not import")],  # a whole module
    ],
)
def test_any_other_skip_fails_and_is_named(tmp_path, skips):
    code, out = _run(tmp_path, *skips)
    assert code == 1
    assert "::error::%s::%s did not run: %s" % skips[0] in out
    assert "ALLOWED" in out


def test_too_few_tests_fail(tmp_path):
    failed = '<testcase classname="tests.test_x" name="f"><failure/></testcase>'
    code, out = _run(tmp_path, passed=FLOOR - 1, extra=failed)
    assert code == 1
    assert "%d tests passed, at least %d must" % (FLOOR - 1, FLOOR) in out
    assert "MIN_PASSED" in out


@pytest.mark.parametrize("module", NEEDED)
def test_a_test_with_a_real_server_that_is_gone_fails(tmp_path, module):
    """MIN_PASSED alone would not see one test less."""
    needed = {**NEEDED, module: NEEDED[module] - 1}
    code, out = _run(tmp_path, passed=FLOOR + 100, needed=needed)
    assert code == 1
    counts = (module, NEEDED[module] - 1, NEEDED[module])
    assert "::error::%s: %d tests passed, at least %d must" % counts in out
    assert "MIN_PASSED" not in out


def test_several_results_count_together(tmp_path):
    case = '<testcase classname="tests.test_x" name="t"/>'
    skip = '<testcase classname="%s" name="%s"><skipped message="%s"/></testcase>' % (
        WINDOWS
    )
    one, two = tmp_path / "1.xml", tmp_path / "2.xml"
    one.write_text("<testsuite>%s</testsuite>" % "".join(_passes(FLOOR - 1, NEEDED)))
    two.write_text("<testsuite>%s</testsuite>" % (case + skip))
    for files, code in (((one, two), 0), ((one,), 1)):
        done = subprocess.run([sys.executable, str(SCRIPT), *map(str, files)])
        assert done.returncode == code


def test_no_results_fail(tmp_path):
    done = subprocess.run(
        [sys.executable, str(SCRIPT), str(tmp_path / "none.xml")], capture_output=True
    )
    assert done.returncode != 0
