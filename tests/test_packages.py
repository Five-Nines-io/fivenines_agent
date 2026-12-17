"""Tests for fivenines_agent.packages module."""

import hashlib
import os
import shutil
import subprocess
from unittest.mock import MagicMock, mock_open, patch

import pytest

from fivenines_agent.debug import start_log_capture, stop_log_capture
from fivenines_agent.packages import (
    _DPKG_QUERYFORMAT,
    _DPKG_STATUS_ABSENT,
    _DPKG_STATUS_KNOWN,
    _get_packages_apk,
    _get_packages_dpkg,
    _get_packages_pacman,
    _get_packages_rpm,
    _get_packages_synopkg,
    _get_packages_windows_registry,
    get_distro,
    get_installed_packages,
    get_packages_hash,
    packages_available,
    source_identity,
)
from fivenines_agent.subprocess_utils import get_clean_env


@pytest.fixture(autouse=True)
def _default_to_linux_packages_path():
    """Existing tests exercise the Linux package-manager dispatch; force
    is_windows=False by default so they run identically on Windows CI.
    Windows-specific tests explicitly override via @patch decorator (decorator
    wins inside the test body)."""
    with patch("fivenines_agent.packages.is_windows", return_value=False):
        yield


# --- packages_available ---


@patch("fivenines_agent.packages.shutil.which")
def test_packages_available_dpkg(mock_which):
    mock_which.side_effect = lambda cmd: (
        "/usr/bin/dpkg-query" if cmd == "dpkg-query" else None
    )
    assert packages_available() is True


@patch("fivenines_agent.packages.shutil.which")
def test_packages_available_rpm(mock_which):
    mock_which.side_effect = lambda cmd: "/usr/bin/rpm" if cmd == "rpm" else None
    assert packages_available() is True


@patch("fivenines_agent.packages.shutil.which")
def test_packages_available_apk(mock_which):
    mock_which.side_effect = lambda cmd: "/sbin/apk" if cmd == "apk" else None
    assert packages_available() is True


@patch("fivenines_agent.packages.shutil.which")
def test_packages_available_pacman(mock_which):
    mock_which.side_effect = lambda cmd: (
        "/usr/bin/pacman" if cmd == "pacman" else None
    )
    assert packages_available() is True


@patch("fivenines_agent.packages.shutil.which")
def test_packages_available_synopkg(mock_which):
    mock_which.side_effect = lambda cmd: (
        "/usr/syno/bin/synopkg" if cmd == "synopkg" else None
    )
    assert packages_available() is True


@patch("fivenines_agent.packages.shutil.which", return_value=None)
def test_packages_available_none(mock_which):
    assert packages_available() is False


# --- get_distro ---


def test_get_distro_debian():
    content = 'PRETTY_NAME="Debian GNU/Linux 12"\nID=debian\nVERSION_ID="12"\n'
    with patch("builtins.open", mock_open(read_data=content)):
        assert get_distro() == "debian:12"


def test_get_distro_ubuntu():
    content = 'ID=ubuntu\nVERSION_ID="22.04"\n'
    with patch("builtins.open", mock_open(read_data=content)):
        assert get_distro() == "ubuntu:22.04"


def test_get_distro_quoted():
    content = 'ID="alpine"\nVERSION_ID="3.19"\n'
    with patch("builtins.open", mock_open(read_data=content)):
        assert get_distro() == "alpine:3.19"


def test_get_distro_no_version():
    content = 'ID="alpine"\n'
    with patch("builtins.open", mock_open(read_data=content)):
        assert get_distro() == "alpine"


def test_get_distro_file_not_found():
    with patch("builtins.open", side_effect=FileNotFoundError):
        assert get_distro() == "unknown"


def test_get_distro_no_id_line():
    content = "PRETTY_NAME=Foo\nVERSION=1\n"
    with patch("builtins.open", mock_open(read_data=content)):
        assert get_distro() == "unknown"


# --- _get_packages_dpkg ---


def _dpkg_result(returncode=0, stdout="", stderr=""):
    """dpkg-query's completed process. The reader takes its output as BYTES
    and decodes it itself (a .deb's Source is free text), so the mocked output
    is encoded here, UTF-8, unless a test passes bytes of its own."""

    def _bytes(value):
        return value if isinstance(value, bytes) else value.encode("utf-8")

    return MagicMock(
        returncode=returncode, stdout=_bytes(stdout), stderr=_bytes(stderr)
    )


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_success(mock_run, mock_env):
    mock_run.return_value = _dpkg_result(
        returncode=0,
        stdout="R\tinstalled\topenssl\t3.0.11-1\nR\tinstalled\tzlib\t1.2.13\n",
    )
    result = _get_packages_dpkg()
    assert result == [
        {"name": "openssl", "version": "3.0.11-1"},
        {"name": "zlib", "version": "1.2.13"},
    ]
    mock_run.assert_called_once()
    args = mock_run.call_args
    assert args[0][0] == [
        "dpkg-query",
        "-W",
        "-f",
        "R\t${db:Status-Status}\t${Package}\t${Version}\t${Source}\n",
    ]
    assert args[1]["timeout"] == 30


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_drops_removed_but_not_purged(mock_run, mock_env):
    """The bug this filter exists for. `apt remove` (not purge) leaves the dpkg
    stanza behind in the config-files state with a real version string, so it
    reaches /packages indistinguishable from an installed package and the
    backend attributes CVEs to software that is not on the machine."""
    mock_run.return_value = _dpkg_result(
        returncode=0,
        stdout=(
            "R\tinstalled\tlinux-image-6.8.0-51-generic\t6.8.0-51.52\n"
            "R\tconfig-files\tlinux-image-6.8.0-31-generic\t6.8.0-31.31\n"
            "R\tconfig-files\tnginx-common\t1.24.0-2ubuntu7\n"
        ),
    )
    assert _get_packages_dpkg() == [
        {"name": "linux-image-6.8.0-51-generic", "version": "6.8.0-51.52"}
    ]


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_keeps_both_versions_of_a_multiarch_pair(
    mock_run, mock_env
):
    """The other half of the multiarch rule, and the reason the dedup is keyed
    on (name, version) rather than on name alone. ${Package} renders without the
    arch qualifier, so libc6:amd64 and libc6:i386 arrive as two rows sharing a
    name; the arches can sit at DIFFERENT versions (they are held and upgraded
    independently), and both are real software on the disk. Collapsing on name
    would keep whichever came last and delete the finding for the other."""
    mock_run.return_value = _dpkg_result(
        returncode=0,
        stdout=(
            "R\tinstalled\tlibc6\t2.36-9+deb12u7\n"
            "R\tconfig-files\tlinux-image-6.8.0-31-generic\t6.8.0-31.31\n"
            "R\tinstalled\tlibc6\t2.36-9+deb12u3\n"
        ),
    )
    assert _get_packages_dpkg() == [
        {"name": "libc6", "version": "2.36-9+deb12u7"},
        {"name": "libc6", "version": "2.36-9+deb12u3"},
    ]


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_drops_a_versionless_line_on_status_first(
    mock_run, mock_env
):
    """A package dpkg only knows about has no files and, on the dpkg versions
    that list it at all, no version either. The status check has to come FIRST:
    the empty version is only a hard error for a state whose files are on disk,
    so checking it earlier would fail every read on a host carrying one."""
    mock_run.return_value = _dpkg_result(
        returncode=0,
        stdout="R\tnot-installed\ttelnet\t\nR\tinstalled\tbash\t5.2.21-2\n",
    )
    assert _get_packages_dpkg() == [{"name": "bash", "version": "5.2.21-2"}]


# The six states whose files ARE unpacked on disk, and which are therefore
# inventoried. Hoisted out of the parametrize below so the drift guard can
# assert the two lists account for the whole vocabulary: a ninth state added to
# _DPKG_STATUS_KNOWN without a decided disposition would otherwise land in
# whichever branch happens to catch it, with no test exercising the choice.
_DPKG_ON_DISK_STATUSES = [
    "installed",
    "half-installed",
    "unpacked",
    "half-configured",
    "triggers-awaited",
    "triggers-pending",
]


@pytest.mark.parametrize("status", _DPKG_ON_DISK_STATUSES)
@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_keeps_every_state_whose_files_are_on_disk(
    mock_run, mock_env, status
):
    """Not just 'installed'. These packages are really there and really
    scannable: triggers-pending happens on every unattended-upgrades run and
    persists while a `dpkg --configure -a` is outstanding, and half-configured
    and half-installed are dpkg's FAILURE states, which persist until a human
    intervenes. Dropping one would delete the findings for software that is on
    the disk, for as long as the host stays broken -- a false all-clear, which
    is the one direction this must never fail in."""
    mock_run.return_value = _dpkg_result(
        returncode=0, stdout=f"R\t{status}\topenssl\t3.0.11-1\n"
    )
    assert _get_packages_dpkg() == [{"name": "openssl", "version": "3.0.11-1"}]


@pytest.mark.parametrize("status", ["not-installed", "config-files"])
@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_drops_the_two_states_with_no_files(
    mock_run, mock_env, status
):
    """And only those two. They are dropped QUIETLY -- known states excluded on
    purpose, so unlike an unrecognized status they must not fail the read. The
    companion line proves it: it still comes back, which an aborted read would
    not."""
    mock_run.return_value = _dpkg_result(
        returncode=0,
        stdout=f"R\t{status}\topenssl\t3.0.11-1\nR\tinstalled\tbash\t5.2.21-2\n",
    )
    assert _get_packages_dpkg() == [{"name": "bash", "version": "5.2.21-2"}]


def test_dpkg_status_vocabulary_leaves_no_state_undecided():
    """Every state dpkg can report has a decided, TESTED disposition: the two
    with no files on disk are dropped, the other six are inventoried. The
    vocabulary is the whole safety argument for failing the read on an unknown
    word, so a state added to the frozenset without being added to one of the
    two lists above -- an untested disposition, and the wrong guess in one
    direction is a deleted finding -- fails here instead of in production."""
    assert set(_DPKG_ON_DISK_STATUSES) | _DPKG_STATUS_ABSENT == _DPKG_STATUS_KNOWN
    assert not set(_DPKG_ON_DISK_STATUSES) & _DPKG_STATUS_ABSENT


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_drops_known_non_installed_states_silently(
    mock_run, mock_env
):
    """The quiet in 'dropped quietly'. These states are expected on a healthy
    host -- the machine that motivated this fix carries eleven of them -- so
    logging one would put a 200-char error per removed package into EVERY
    tick's telemetry payload, forever. Only the unknown-status and malformed
    cases below are allowed to say anything."""
    mock_run.return_value = _dpkg_result(
        returncode=0,
        stdout=(
            "".join(
                f"R\tconfig-files\tlinux-image-6.8.0-{abi}-generic\t6.8.0-{abi}.{abi}\n"
                for abi in range(31, 42)
            )
            + "R\tinstalled\tbash\t5.2.21-2\n"
        ),
    )
    start_log_capture()
    try:
        assert _get_packages_dpkg() == [{"name": "bash", "version": "5.2.21-2"}]
        errors = stop_log_capture()
    finally:
        stop_log_capture()
    assert errors == []


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_asks_for_the_status_word_not_the_triplet(
    mock_run, mock_env
):
    """A held package renders Status 'hold ok installed', and only the third
    word is asked for -- so the WANT flag never reaches the filter and the
    package is kept. That property lives in the FORMAT STRING, not in the
    output: by the time dpkg has rendered 'installed', a held package is
    indistinguishable from any other, so asserting on a mocked line proves
    nothing. Assert the request instead."""
    mock_run.return_value = _dpkg_result(
        returncode=0, stdout="R\tinstalled\tcontainerd.io\t1.7.24-1\n"
    )
    assert _get_packages_dpkg() == [{"name": "containerd.io", "version": "1.7.24-1"}]
    queryformat = mock_run.call_args[0][0][3]
    assert "${db:Status-Status}" in queryformat
    assert "${Status}" not in queryformat


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_aborts_on_a_full_status_triplet(mock_run, mock_env):
    """And if the format ever regressed to ${Status}, EVERY line would carry
    the triplet -- outside dpkg's vocabulary, so the read fails loudly and the
    host goes quiet, rather than shipping a manufactured empty set."""
    mock_run.return_value = _dpkg_result(
        returncode=0, stdout="R\thold ok installed\tcontainerd.io\t1.7.24-1\n"
    )
    assert _get_packages_dpkg() == []


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_normalizes_whitespace_around_every_field(
    mock_run, mock_env
):
    """Each field is stripped before it is judged, and both halves of that
    matter. A padded STATUS has to still match the vocabulary, or a cosmetic
    change in how dpkg renders the field would fail every read on the fleet in
    one day; a padded VERSION has to be trimmed before it lands in the payload,
    since the server matches advisories on that string and the delta hash is
    computed from it."""
    mock_run.return_value = _dpkg_result(
        returncode=0, stdout="R\t  installed \t openssl \t 3.0.11-1 \n"
    )
    assert _get_packages_dpkg() == [{"name": "openssl", "version": "3.0.11-1"}]


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_pins_the_locale(mock_run, mock_env):
    """The parser matches dpkg's status words byte-for-byte, so the reader pins
    the locale itself rather than resting on get_clean_env()'s default (mocked
    to {} here, i.e. a helper that pins nothing)."""
    mock_run.return_value = _dpkg_result(returncode=0, stdout="")
    _get_packages_dpkg()
    assert mock_run.call_args[1]["env"]["LC_ALL"] == "C"


@pytest.mark.parametrize(
    "stdout",
    [
        # A dropped field: what a dpkg that did not know ${db:Status-Status}
        # would print if it dropped the field instead of failing.
        "R\topenssl\t3.0.11-1\n",
        # The status field rendered empty.
        "R\t\topenssl\t3.0.11-1\n",
        # An empty package name.
        "R\tinstalled\t\t3.0.11-1\n",
        # A status outside dpkg's closed vocabulary: keeping the line would put
        # a package of unknown provenance on the CVE surface, dropping it would
        # delete findings, so neither guess is made.
        "R\treinstreq\topenssl\t3.0.11-1\n",
        # A present status with no version.
        "R\tinstalled\topenssl\t\n",
    ],
)
@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_discards_whole_read_on_malformed_line(
    mock_run, mock_env, stdout
):
    """Same rule as the rpm reader: one unparseable line fails the whole read.
    /packages replaces the host's package set, so shipping the lines we did
    understand would auto-resolve the vulnerabilities of the ones we did not."""
    mock_run.return_value = _dpkg_result(returncode=0, stdout=stdout)
    assert _get_packages_dpkg() == []


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_row_with_all_fields_empty_is_not_silently_skipped(
    mock_run, mock_env
):
    """A row that carries its separators but rendered every field empty is a
    ROW, not a blank line, and it means dpkg answered nothing for a package it
    listed. The blank-line guard must not eat it: `not line.strip()` would,
    because strip() takes tabs, and the surviving lines would then ship as a
    short list -- the one failure /packages turns into deleted findings."""
    mock_run.return_value = _dpkg_result(
        returncode=0, stdout="R\tinstalled\tbash\t5.2.21-2\nR\t\t\t\n"
    )
    assert _get_packages_dpkg() == []


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_unrecognized_status_aborts_it_does_not_skip_the_line(
    mock_run, mock_env
):
    """An unrecognized status must fail the WHOLE read, and that has to be
    proven against the quiet drop -- a bare `== []` on a one-line read cannot
    tell 'aborted' from 'skipped', because both spell []. The good line comes
    AFTER the bad one here, so an implementation that skipped would return it,
    and the logged error is the second half of the distinction: a known drop
    says nothing, an unknown status says something. Skipping is the dangerous
    guess. dpkg is no longer answering the question we asked, and /packages
    would delete the findings for whatever we failed to account for."""
    mock_run.return_value = _dpkg_result(
        returncode=0,
        stdout="R\treinstreq\topenssl\t3.0.11-1\nR\tinstalled\tbash\t5.2.21-2\n",
    )
    start_log_capture()
    try:
        assert _get_packages_dpkg() == []
        errors = stop_log_capture()
    finally:
        stop_log_capture()
    assert len(errors) == 1


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_on_disk_row_without_a_version_aborts_the_read(
    mock_run, mock_env
):
    """Same discrimination for the other hard-error branch. dpkg does not print
    an empty version for a package whose files are on disk, so an 'installed'
    row without one means the output is not what we asked for -- and a package
    we cannot version is a package the server cannot match an advisory against.
    The companion row AFTER it proves the read stopped rather than skipping."""
    mock_run.return_value = _dpkg_result(
        returncode=0,
        stdout="R\tinstalled\topenssl\t\nR\tinstalled\tbash\t5.2.21-2\n",
    )
    start_log_capture()
    try:
        assert _get_packages_dpkg() == []
        errors = stop_log_capture()
    finally:
        stop_log_capture()
    assert len(errors) == 1


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_whitespace_only_version_aborts_the_read(mock_run, mock_env):
    """A version that is nothing but padding is an absent version: it strips to
    empty and fails the read like any other. It must never reach the payload as
    version '', which the server would compare against every advisory for that
    package name."""
    mock_run.return_value = _dpkg_result(
        returncode=0,
        stdout="R\tinstalled\topenssl\t   \nR\tinstalled\tbash\t5.2.21-2\n",
    )
    assert _get_packages_dpkg() == []


@pytest.mark.parametrize(
    "stdout, reason, other_reasons",
    [
        # Too few fields: the shape check in _parse_dpkg_line.
        (
            "R\topenssl\t3.0.11-1\n",
            "malformed line",
            ["unrecognized status", "on-disk package with no version"],
        ),
        # Right shape, empty status -- what a dpkg too old to know
        # ${db:Status-Status} prints, and the ONLY thing that prints it. It gets
        # its own spelling rather than being folded into either neighbour: the
        # three send an operator to three different places -- "this dpkg does
        # not support our format string", "dpkg grew a state", "this package
        # database is damaged" -- and it is the one cause with a known fix.
        (
            "R\t\topenssl\t3.0.11-1\n",
            "dpkg too old",
            [
                "unrecognized status",
                "malformed line",
                "on-disk package with no version",
            ],
        ),
        (
            "R\treinstreq\topenssl\t3.0.11-1\n",
            "unrecognized status",
            ["malformed line", "on-disk package with no version"],
        ),
        (
            "R\tinstalled\topenssl\t\n",
            "on-disk package with no version",
            ["malformed line", "unrecognized status"],
        ),
    ],
)
@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_names_the_rule_that_rejected_the_line(
    mock_run, mock_env, stdout, reason, other_reasons
):
    """Every abort says WHICH rule fired, and the four causes are not
    interchangeable. Two of them are perfectly well-SHAPED lines, so an
    operator reading a fleet-wide read failure out of the telemetry payload has
    only this word to tell "dpkg is not answering the question we asked" from
    "this host's package database is damaged" -- and the wrong word sends them
    to the wrong investigation. The tests above only count the messages, which
    cannot see a reason argument that is wrong, duplicated across call sites,
    or dropped from the format string entirely."""
    mock_run.return_value = _dpkg_result(returncode=0, stdout=stdout)
    start_log_capture()
    try:
        assert _get_packages_dpkg() == []
        errors = stop_log_capture()
    finally:
        stop_log_capture()
    assert len(errors) == 1
    assert reason in errors[0]
    for other in other_reasons:
        assert other not in errors[0]


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_discards_read_rather_than_shipping_a_prefix(
    mock_run, mock_env
):
    """The lines BEFORE the bad one are discarded too, not sent as a short
    list."""
    mock_run.return_value = _dpkg_result(
        returncode=0, stdout="R\tinstalled\tbash\t5.2.21-2\nR\topenssl\t3.0.11-1\n"
    )
    assert _get_packages_dpkg() == []


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_failure(mock_run, mock_env):
    mock_run.return_value = _dpkg_result(returncode=1, stderr="error")
    result = _get_packages_dpkg()
    assert result == []


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_bounds_the_stderr_it_logs(mock_run, mock_env):
    """This message rides the next tick's telemetry payload, so a dpkg database
    error printing one line per package must not inflate the metrics POST."""
    mock_run.return_value = _dpkg_result(returncode=1, stderr="boom\n" * 20_000)
    start_log_capture()
    try:
        assert _get_packages_dpkg() == []
        errors = stop_log_capture()
    finally:
        stop_log_capture()
    assert len(errors) == 1
    assert len(errors[0]) < 300


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_bounds_the_rejected_line_it_logs(mock_run, mock_env):
    """Same telemetry bound for the parse rejection, and !r-quoted so a crafted
    package name cannot smuggle control characters into the logs."""
    mock_run.return_value = _dpkg_result(returncode=0, stdout="x" * 100_000 + "\n")
    start_log_capture()
    try:
        assert _get_packages_dpkg() == []
        errors = stop_log_capture()
    finally:
        stop_log_capture()
    assert len(errors) == 1
    assert len(errors[0]) < 300


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_escapes_control_characters_in_the_rejected_line(
    mock_run, mock_env
):
    """The other half of what !r buys, which the length bound above cannot see:
    the rejected line is escaped, not interpolated raw. A package name is just
    a string in a database, and this one travels to an operator's terminal AND
    into the telemetry payload -- so a name carrying an xterm title-setting
    escape sequence must arrive as the characters \\x1b and \\x07, not as the
    control bytes themselves."""
    mock_run.return_value = _dpkg_result(
        returncode=0, stdout="\x1b]0;pwned\x07\t3.0.11-1\n"
    )
    start_log_capture()
    try:
        assert _get_packages_dpkg() == []
        errors = stop_log_capture()
    finally:
        stop_log_capture()
    assert len(errors) == 1
    assert "\x1b" not in errors[0]
    assert "\x07" not in errors[0]
    assert "\\x1b" in errors[0]


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_escapes_control_characters_in_the_stderr_it_logs(
    mock_run, mock_env
):
    """The failed-read message needs the same escaping as the rejected line,
    and it is the likelier carrier of the two: dpkg-query quotes package names
    and status-file content back in its OWN errors, so a name carrying an
    escape sequence reaches this log without ever passing the parser. The
    length bound next door cannot see this -- repr and a bare slice are both
    under the cap -- so dropping the !r would leave every existing assertion
    green while control bytes went to an operator's terminal and into the
    telemetry payload."""
    mock_run.return_value = _dpkg_result(
        returncode=1,
        stderr="dpkg-query: error: package '\x1b]0;pwned\x07' is not installed\n",
    )
    start_log_capture()
    try:
        assert _get_packages_dpkg() == []
        errors = stop_log_capture()
    finally:
        stop_log_capture()
    assert len(errors) == 1
    assert "\x1b" not in errors[0]
    assert "\x07" not in errors[0]
    assert "\\x1b" in errors[0]


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_empty_lines(mock_run, mock_env):
    mock_run.return_value = _dpkg_result(returncode=0, stdout="")
    result = _get_packages_dpkg()
    assert result == []


@pytest.mark.parametrize(
    "stdout",
    [
        # Between two records: both are well-formed, and the read still fails.
        "R\tinstalled\ta\t1\t\n\nR\tinstalled\tb\t2\t\n",
        # Before the first record.
        "\nR\tinstalled\tbash\t5.2.21-2\n",
        # After the last one: only the empty string the final newline leaves
        # is not a line.
        "R\tinstalled\tbash\t5.2.21-2\n\n",
        # After a record carrying the Source column, where a fold may follow.
        "R\tinstalled\tbash\t5.2.37-2+b10\tbash (5.2.37-2)\n\n",
    ],
)
@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_an_empty_line_fails_the_read(mock_run, mock_env, stdout):
    """dpkg cannot print an empty line (one ends a deb822 stanza), so the
    framing judges every line, an empty one included, rather than skip it."""
    mock_run.return_value = _dpkg_result(returncode=0, stdout=stdout)
    start_log_capture()
    try:
        assert _get_packages_dpkg() == []
        errors = stop_log_capture()
    finally:
        stop_log_capture()
    assert len(errors) == 1
    assert "malformed line" in errors[0]


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_trusts_a_read_that_warned_on_stderr(mock_run, mock_env):
    """The same call the rpm reader makes, and deliberately NOT the wireguard
    rule where any stderr means a partial dump. dpkg-query exits 0 with a
    complete list while warning about a status file it had to parse loosely,
    which is exactly the state an interrupted upgrade leaves behind -- and
    discarding those reads would blind the host until someone repaired the
    database by hand. The exit code and the parse are the gates, not stderr."""
    mock_run.return_value = _dpkg_result(
        returncode=0,
        stdout="R\tinstalled\tbash\t5.2.21-2\n",
        stderr="dpkg-query: warning: parsing file '/var/lib/dpkg/status' near line 4\n",
    )
    assert _get_packages_dpkg() == [{"name": "bash", "version": "5.2.21-2"}]


# --- _get_packages_rpm ---


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_rpm_success(mock_run, mock_env):
    mock_run.return_value = MagicMock(
        returncode=0,
        stdout="openssl\t1\t3.0.7-24.el9\nbash\t(none)\t5.2.15-3.el9\n",
    )
    result = _get_packages_rpm()
    assert result == [
        {"name": "openssl", "version": "1:3.0.7-24.el9"},
        {"name": "bash", "version": "5.2.15-3.el9"},
    ]
    mock_run.assert_called_once()
    args = mock_run.call_args
    assert args[0][0] == [
        "rpm",
        "-qa",
        "--queryformat",
        "%{NAME}\t%{EPOCH}\t%{VERSION}-%{RELEASE}\n",
    ]
    assert args[1]["timeout"] == 30


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_rpm_pins_the_locale(mock_run, mock_env):
    """The parser matches rpm's "(none)" byte-for-byte, so the locale is pinned
    at the call site even when get_clean_env() pins nothing (mocked to {}). A
    localized sentinel would fail every no-epoch line -- i.e. every package."""
    mock_run.return_value = MagicMock(returncode=0, stdout="bash\t(none)\t5.2.15-3.el9\n")
    _get_packages_rpm()
    assert mock_run.call_args[1]["env"]["LC_ALL"] == "C"


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_rpm_keeps_epoch(mock_run, mock_env):
    """An epoch-carrying package MUST ship its epoch: the RHEL advisory feeds
    quote fix versions as '2:8.2.2637-21.el9' and the server compares a missing
    epoch as 0, so dropping it pins the package below every fix forever."""
    mock_run.return_value = MagicMock(
        returncode=0,
        stdout="vim-enhanced\t2\t8.2.2637-21.el9\n",
    )
    assert _get_packages_rpm() == [
        {"name": "vim-enhanced", "version": "2:8.2.2637-21.el9"}
    ]


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_rpm_omits_zero_epoch(mock_run, mock_env):
    """'(none)' and an explicit '0' are the same version to RPM and to the
    server, so both send the short form -- one canonical spelling per package."""
    mock_run.return_value = MagicMock(
        returncode=0,
        stdout="zlib\t0\t1.2.11-40.el9\nglibc\t(none)\t2.34-125.el9\n",
    )
    assert _get_packages_rpm() == [
        {"name": "zlib", "version": "1.2.11-40.el9"},
        {"name": "glibc", "version": "2.34-125.el9"},
    ]


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_rpm_skips_gpg_pubkey(mock_run, mock_env):
    mock_run.return_value = MagicMock(
        returncode=0,
        stdout=(
            "gpg-pubkey\t(none)\t3228467c-613798eb\n"
            "gpg-pubkey\t(none)\tfd431d51-4ae0493b\n"
            "bash\t(none)\t5.2.15-3.el9\n"
        ),
    )
    assert _get_packages_rpm() == [{"name": "bash", "version": "5.2.15-3.el9"}]


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_rpm_collapses_multiarch_duplicates(mock_run, mock_env):
    """glibc.i686 + glibc.x86_64 at the same NEVR are one package once arch is
    dropped; a partially-updated pair keeps both rows."""
    mock_run.return_value = MagicMock(
        returncode=0,
        stdout=(
            "glibc\t(none)\t2.34-125.el9\n"
            "glibc\t(none)\t2.34-125.el9\n"
            "libstdc++\t(none)\t11.4.1-3.el9\n"
            "libstdc++\t(none)\t11.4.1-2.el9\n"
        ),
    )
    assert _get_packages_rpm() == [
        {"name": "glibc", "version": "2.34-125.el9"},
        {"name": "libstdc++", "version": "11.4.1-3.el9"},
        {"name": "libstdc++", "version": "11.4.1-2.el9"},
    ]


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_rpm_keeps_multiple_kernels(mock_run, mock_env):
    """An old kernel that is still installed is still a finding."""
    mock_run.return_value = MagicMock(
        returncode=0,
        stdout="kernel\t(none)\t5.14.0-284.el9\nkernel\t(none)\t5.14.0-362.el9\n",
    )
    assert _get_packages_rpm() == [
        {"name": "kernel", "version": "5.14.0-284.el9"},
        {"name": "kernel", "version": "5.14.0-362.el9"},
    ]


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_rpm_blank_lines_are_tolerated(mock_run, mock_env):
    mock_run.return_value = MagicMock(
        returncode=0,
        stdout="\nbash\t(none)\t5.2.15-3.el9\n\n",
    )
    assert _get_packages_rpm() == [{"name": "bash", "version": "5.2.15-3.el9"}]


@pytest.mark.parametrize(
    "stdout",
    [
        # A dropped field (a format change, or a truncated read).
        "bash\t5.2.15-3.el9\nopenssl\t1\t3.0.7-24.el9\n",
        # An extra field.
        "bash\t(none)\t5.2.15-3.el9\tx86_64\nopenssl\t1\t3.0.7-24.el9\n",
        # An epoch that is not a plain integer.
        "bash\tnot-an-epoch\t5.2.15-3.el9\n",
        # Non-ASCII digits (superscript two): str.isdigit() alone accepts these.
        # Spelled with chr() to keep this file ASCII-only, as the repo requires.
        "bash\t" + chr(0xB2) + "\t5.2.15-3.el9\n",
        # An empty name or version.
        "\t(none)\t5.2.15-3.el9\n",
        "bash\t(none)\t\n",
        # A broken header printing rpm's unset sentinel where a version belongs.
        "bash\t(none)\t(none)-(none)\n",
    ],
)
@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_rpm_discards_whole_read_on_malformed_line(
    mock_run, mock_env, stdout
):
    """One unparseable line fails the whole read. The server replaces a host's
    package set with whatever arrives, so shipping the lines we did understand
    would auto-resolve the vulnerabilities of the ones we did not."""
    mock_run.return_value = MagicMock(returncode=0, stdout=stdout)
    assert _get_packages_rpm() == []


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_rpm_failure(mock_run, mock_env):
    mock_run.return_value = MagicMock(returncode=1, stderr="error")
    result = _get_packages_rpm()
    assert result == []


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_rpm_bounds_the_stderr_it_logs(mock_run, mock_env):
    """rpm against a corrupt Berkeley DB prints one error line per package, and
    this message rides the telemetry payload like the parse rejection above."""
    mock_run.return_value = MagicMock(returncode=1, stderr="boom\n" * 20_000)
    start_log_capture()
    try:
        assert _get_packages_rpm() == []
        errors = stop_log_capture()
    finally:
        stop_log_capture()
    assert len(errors) == 1
    assert len(errors[0]) < 300


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_rpm_empty(mock_run, mock_env):
    mock_run.return_value = MagicMock(returncode=0, stdout="")
    assert _get_packages_rpm() == []


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_rpm_bounds_the_rejected_line_it_logs(mock_run, mock_env):
    """The rejection message is captured into _telemetry["packages_sync"]
    ["errors"] and shipped in the next tick's payload, so a corrupt rpmdb
    emitting a huge line must not inflate the metrics POST."""
    mock_run.return_value = MagicMock(returncode=0, stdout="x" * 100_000 + "\n")
    start_log_capture()
    try:
        assert _get_packages_rpm() == []
        errors = stop_log_capture()
    finally:
        stop_log_capture()
    assert len(errors) == 1
    # 200 chars of payload + repr quotes + the fixed prefix, nowhere near 100k.
    assert len(errors[0]) < 300


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_rpm_trusts_a_read_that_warned_on_stderr(mock_run, mock_env):
    """Deliberately NOT the wireguard rule (there, any stderr means a partial
    dump). rpm routinely warns on stderr while exiting 0 with a complete list
    -- 'found bdb Packages database while attempting sqlite backend' being the
    common one -- and discarding those reads would blind whole distro
    generations. Exit code and the parse are the gates, not stderr."""
    mock_run.return_value = MagicMock(
        returncode=0,
        stdout="bash\t(none)\t5.2.15-3.el9\n",
        stderr="warning: Found bdb Packages database while attempting sqlite backend\n",
    )
    assert _get_packages_rpm() == [{"name": "bash", "version": "5.2.15-3.el9"}]


# --- _get_packages_apk ---


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_apk_success(mock_run, mock_env):
    mock_run.return_value = MagicMock(
        returncode=0,
        stdout="musl-1.2.4-r2 x86_64 {musl} (MIT)\nbusybox-1.36.1-r5 x86_64 {busybox} (GPL-2.0)\n",
    )
    result = _get_packages_apk()
    assert result == [
        {"name": "musl", "version": "1.2.4-r2"},
        {"name": "busybox", "version": "1.36.1-r5"},
    ]


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_apk_failure(mock_run, mock_env):
    mock_run.return_value = MagicMock(returncode=1, stderr="error")
    result = _get_packages_apk()
    assert result == []


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_apk_two_segment(mock_run, mock_env):
    """Package with only one hyphen separator (name-version)."""
    mock_run.return_value = MagicMock(
        returncode=0,
        stdout="foo-1.0 x86_64 {foo} (MIT)\n",
    )
    result = _get_packages_apk()
    assert result == [{"name": "foo", "version": "1.0"}]


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_apk_empty_lines(mock_run, mock_env):
    mock_run.return_value = MagicMock(returncode=0, stdout="\n\n")
    result = _get_packages_apk()
    assert result == []


# --- _get_packages_pacman ---


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_pacman_success(mock_run, mock_env):
    mock_run.return_value = MagicMock(
        returncode=0,
        stdout="linux 6.7.4.arch1-1\nopenssl 3.2.1-1\nzlib 1.3.1-1\n",
    )
    result = _get_packages_pacman()
    assert result == [
        {"name": "linux", "version": "6.7.4.arch1-1"},
        {"name": "openssl", "version": "3.2.1-1"},
        {"name": "zlib", "version": "1.3.1-1"},
    ]
    mock_run.assert_called_once()
    args = mock_run.call_args
    assert args[0][0] == ["pacman", "-Q"]
    assert args[1]["timeout"] == 30


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_pacman_failure(mock_run, mock_env):
    mock_run.return_value = MagicMock(returncode=1, stderr="error")
    result = _get_packages_pacman()
    assert result == []


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_pacman_empty(mock_run, mock_env):
    mock_run.return_value = MagicMock(returncode=0, stdout="")
    result = _get_packages_pacman()
    assert result == []


# --- _get_packages_synopkg ---


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_synopkg_success(mock_run, mock_env):
    mock_run.return_value = MagicMock(
        returncode=0,
        stdout="ContainerManager 20.10.0-1001\nTextEditor 3.2.0-0001\n",
    )
    result = _get_packages_synopkg()
    assert result == [
        {"name": "ContainerManager", "version": "20.10.0-1001"},
        {"name": "TextEditor", "version": "3.2.0-0001"},
    ]
    mock_run.assert_called_once()
    args = mock_run.call_args
    assert args[0][0] == ["synopkg", "list"]
    assert args[1]["timeout"] == 30


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_synopkg_failure(mock_run, mock_env):
    mock_run.return_value = MagicMock(returncode=1, stderr="error")
    result = _get_packages_synopkg()
    assert result == []


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_synopkg_empty_lines(mock_run, mock_env):
    mock_run.return_value = MagicMock(returncode=0, stdout="\n\n")
    result = _get_packages_synopkg()
    assert result == []


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_synopkg_short_line(mock_run, mock_env):
    """Lines with fewer than 2 fields should be skipped."""
    mock_run.return_value = MagicMock(
        returncode=0,
        stdout="OnlyName\nContainerManager 20.10.0-1001\n",
    )
    result = _get_packages_synopkg()
    assert result == [{"name": "ContainerManager", "version": "20.10.0-1001"}]


# --- get_installed_packages ---


@patch("fivenines_agent.packages.shutil.which")
@patch("fivenines_agent.packages._get_packages_dpkg")
def test_get_installed_packages_dpkg(mock_dpkg, mock_which):
    mock_which.side_effect = lambda cmd: (
        "/usr/bin/dpkg-query" if cmd == "dpkg-query" else None
    )
    mock_dpkg.return_value = [
        {"name": "zlib", "version": "1.0"},
        {"name": "openssl", "version": "3.0"},
    ]
    result = get_installed_packages()
    assert result == [
        {"name": "openssl", "version": "3.0"},
        {"name": "zlib", "version": "1.0"},
    ]


@patch("fivenines_agent.packages.shutil.which")
@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_installed_packages_dpkg_end_to_end_excludes_removed_packages(
    mock_run, mock_env, mock_which
):
    """The whole Debian-family chain with only dpkg-query mocked: filter, then
    the sort, then the hash the delta sync is keyed on. It pins two things the
    reader's own tests cannot see.

    First, the payload: config-files rows are gone before the sort, so the list
    the server REPLACES the host's package set with contains only installed
    software. Second, the propagation. An agent upgraded onto a host that has
    been reporting removed packages for months finds last_package_hash still
    set to the old poisoned set's hash; the fix only reaches that host if the
    filtered set hashes DIFFERENTLY, since packages_sync skips the send when
    the two match. It does, because the hash is computed over name=version
    lines and there are fewer of them -- but that is the property the fix
    silently depends on, so it is asserted rather than assumed."""
    mock_which.side_effect = lambda cmd: (
        "/usr/bin/dpkg-query" if cmd == "dpkg-query" else None
    )
    # Unordered on purpose: nothing promises dpkg-query sorts its output.
    mock_run.return_value = _dpkg_result(
        returncode=0,
        stdout=(
            "R\tinstalled\topenssl\t3.0.13-0ubuntu3.4\n"
            "R\tconfig-files\tlinux-image-6.8.0-31-generic\t6.8.0-31.31\n"
            "R\tinstalled\tlinux-image-6.8.0-51-generic\t6.8.0-51.52\n"
            "R\tinstalled\tbash\t5.2.21-2ubuntu4\n"
            "R\tconfig-files\tlinux-image-6.8.0-45-generic\t6.8.0-45.45\n"
            "R\tinstalled\tlinux-image-6.8.0-49-generic\t6.8.0-49.49\n"
        ),
    )

    packages = get_installed_packages()

    assert packages == [
        {"name": "bash", "version": "5.2.21-2ubuntu4"},
        {"name": "linux-image-6.8.0-49-generic", "version": "6.8.0-49.49"},
        {"name": "linux-image-6.8.0-51-generic", "version": "6.8.0-51.52"},
        {"name": "openssl", "version": "3.0.13-0ubuntu3.4"},
    ]
    unfiltered = sorted(
        packages
        + [
            {"name": "linux-image-6.8.0-31-generic", "version": "6.8.0-31.31"},
            {"name": "linux-image-6.8.0-45-generic", "version": "6.8.0-45.45"},
        ],
        key=lambda p: (p["name"], p["version"]),
    )
    assert get_packages_hash(packages) != get_packages_hash(unfiltered)


@patch("fivenines_agent.packages.shutil.which")
@patch("fivenines_agent.packages._get_packages_rpm")
def test_get_installed_packages_rpm(mock_rpm, mock_which):
    mock_which.side_effect = lambda cmd: "/usr/bin/rpm" if cmd == "rpm" else None
    mock_rpm.return_value = [{"name": "bash", "version": "5.0"}]
    result = get_installed_packages()
    assert result == [{"name": "bash", "version": "5.0"}]


@patch("fivenines_agent.packages.shutil.which")
@patch("fivenines_agent.packages._get_packages_apk")
def test_get_installed_packages_apk(mock_apk, mock_which):
    mock_which.side_effect = lambda cmd: "/sbin/apk" if cmd == "apk" else None
    mock_apk.return_value = [{"name": "musl", "version": "1.2"}]
    result = get_installed_packages()
    assert result == [{"name": "musl", "version": "1.2"}]


@patch("fivenines_agent.packages.shutil.which")
@patch("fivenines_agent.packages._get_packages_pacman")
def test_get_installed_packages_pacman(mock_pacman, mock_which):
    mock_which.side_effect = lambda cmd: (
        "/usr/bin/pacman" if cmd == "pacman" else None
    )
    mock_pacman.return_value = [{"name": "linux", "version": "6.7"}]
    result = get_installed_packages()
    assert result == [{"name": "linux", "version": "6.7"}]


@patch("fivenines_agent.packages.shutil.which")
@patch("fivenines_agent.packages._get_packages_synopkg")
def test_get_installed_packages_synopkg(mock_synopkg, mock_which):
    mock_which.side_effect = lambda cmd: (
        "/usr/syno/bin/synopkg" if cmd == "synopkg" else None
    )
    mock_synopkg.return_value = [{"name": "ContainerManager", "version": "20.10.0-1001"}]
    result = get_installed_packages()
    assert result == [{"name": "ContainerManager", "version": "20.10.0-1001"}]


@patch("fivenines_agent.packages.shutil.which")
@patch("fivenines_agent.packages._get_packages_rpm")
def test_get_installed_packages_sorts_same_name_by_version(mock_rpm, mock_which):
    """rpm -qa does not order its output, so a repeated name (several kernels)
    must be ordered by version too or the delta hash flaps between ticks."""
    mock_which.side_effect = lambda cmd: "/usr/bin/rpm" if cmd == "rpm" else None
    mock_rpm.return_value = [
        {"name": "kernel", "version": "5.14.0-362.el9"},
        {"name": "bash", "version": "5.2.15-3.el9"},
        {"name": "kernel", "version": "5.14.0-284.el9"},
    ]
    assert get_installed_packages() == [
        {"name": "bash", "version": "5.2.15-3.el9"},
        {"name": "kernel", "version": "5.14.0-284.el9"},
        {"name": "kernel", "version": "5.14.0-362.el9"},
    ]


@patch("fivenines_agent.packages.shutil.which", return_value=None)
def test_get_installed_packages_none(mock_which):
    result = get_installed_packages()
    assert result == []


@patch("fivenines_agent.packages.shutil.which", return_value="/usr/bin/dpkg-query")
@patch(
    "fivenines_agent.packages._get_packages_dpkg",
    side_effect=subprocess.TimeoutExpired("cmd", 30),
)
def test_get_installed_packages_timeout(mock_dpkg, mock_which):
    result = get_installed_packages()
    assert result == []


@patch("fivenines_agent.packages.shutil.which", return_value="/usr/bin/dpkg-query")
@patch(
    "fivenines_agent.packages._get_packages_dpkg",
    side_effect=RuntimeError("boom"),
)
def test_get_installed_packages_exception(mock_dpkg, mock_which):
    result = get_installed_packages()
    assert result == []


# --- source identity (#3251) ---

_FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures", "dpkg_source_identity")
_DPKG_QUERY_OUT = os.path.join(_FIXTURES, "dpkg-query.out")

# What _get_packages_dpkg makes of tests/fixtures/dpkg_source_identity/status,
# whose dpkg-query output (dpkg-query.out) was recorded with Debian 13's own
# dpkg-query 1.22.22 (trixie's dpkg and libraries, run with --admindir, the
# debs checked against trixie's Packages SHA256) on 2026-12-17; Ubuntu 22.04's
# 1.21.23 prints the same bytes. The bash, bsdutils, libldb2, libssl3t64,
# libtalloc2 and openssl stanzas are trixie's and trixie-security's own amd64
# ones; the vendor-* stanzas are the Source lines a third-party .deb could carry.
_TRIXIE_PACKAGES = [
    # A binNMU of a same-name source: +b10 is the binary's alone.
    {
        "name": "bash",
        "version": "5.2.37-2+b10",
        "source_name": "bash",
        "source_version": "5.2.37-2",
    },
    # An epoch-1 binary of an epoch-0 source.
    {
        "name": "bsdutils",
        "version": "1:2.41.5-0+deb13u1",
        "source_name": "util-linux",
        "source_version": "2.41.5-0+deb13u1",
    },
    # The bug: samba's CVEs compared with 2:2.11.0, a libldb2 version.
    {
        "name": "libldb2",
        "version": "2:2.11.0+samba4.22.11+dfsg-0+deb13u3",
        "source_name": "samba",
        "source_version": "2:4.22.11+dfsg-0+deb13u3",
    },
    # `Source: openssl`, no version: the binary carries its source's.
    {"name": "libssl3t64", "version": "3.5.9-1~deb13u1"},
    # amd64 and i386 rows of one Multi-Arch: same package: one entry.
    {
        "name": "libtalloc2",
        "version": "2:2.6.0+samba4.22.11+dfsg-0+deb13u3",
        "source_name": "samba",
        "source_version": "2:4.22.11+dfsg-0+deb13u3",
    },
    # No Source line at all.
    {"name": "openssl", "version": "3.5.9-1~deb13u1"},
    # `vendor-agent (2.0_rc1)`: outside dpkg's version grammar.
    {"name": "vendor-agent", "version": "2.0-1"},
    # `vendor ()`: no version.
    {"name": "vendor-empty", "version": "1.0-1"},
    # `vendor (1:)`: dpkg would refuse it, the server's grammar keeps it (it
    # does not police the epoch), so it is sent: the agent mirrors what the
    # server keeps, never more nor less.
    {
        "name": "vendor-epoch",
        "version": "1.0-1",
        "source_name": "vendor",
        "source_version": "1:",
    },
    # A Source folded onto its next line: no pair.
    {"name": "vendor-folded", "version": "3.1-1"},
    # `vendor<TAB>(4.0-1)`: a tab is whitespace to the shape, as to the server.
    {
        "name": "vendor-tab",
        "version": "4.1-1",
        "source_name": "vendor",
        "source_version": "4.0-1",
    },
    # `vendor` then ` (3.0-1)` on a continuation line: no pair.
    {"name": "vendor-tools", "version": "3.1-1"},
]


def _recorded_dpkg_query_output():
    with open(_DPKG_QUERY_OUT, encoding="utf-8", newline="") as f:
        return f.read()


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_reads_the_source_of_debian_13_binaries(mock_run, mock_env):
    """The real dpkg-query output of a Debian 13 database: a pair for each
    binary versioned unlike its source (binNMU and epoch included), none for a
    binary carrying its source's version, and none -- never a failed read --
    for a Source line the agent cannot read: that package is still sent."""
    mock_run.return_value = _dpkg_result(
        returncode=0, stdout=_recorded_dpkg_query_output()
    )
    assert _get_packages_dpkg() == _TRIXIE_PACKAGES


_LIVE_DPKG_QUERY = shutil.which("dpkg-query")


def _admindir(tmp_path):
    admindir = tmp_path / "dpkg"
    (admindir / "updates").mkdir(parents=True)
    (admindir / "info").mkdir()
    (admindir / "available").write_text("")
    with open(os.path.join(_FIXTURES, "status"), encoding="utf-8") as f:
        (admindir / "status").write_text(f.read())
    return str(admindir)


@pytest.mark.skipif(_LIVE_DPKG_QUERY is None, reason="no dpkg-query on PATH")
def test_live_dpkg_query_prints_the_recorded_output(tmp_path):
    """The recording is what dpkg itself prints: re-asked of the dpkg-query on
    this machine (the CI runner's) for the same database, with the agent's own
    format string and environment."""
    result = subprocess.run(
        [
            _LIVE_DPKG_QUERY,
            "--admindir",
            _admindir(tmp_path),
            "-W",
            "-f",
            _DPKG_QUERYFORMAT,
        ],
        capture_output=True,
        text=True,
        timeout=30,
        env=get_clean_env(),
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == _recorded_dpkg_query_output()


@pytest.mark.skipif(_LIVE_DPKG_QUERY is None, reason="no dpkg-query on PATH")
def test_live_dpkg_query_aborts_on_its_own_source_fields(tmp_path):
    """Why the raw ${Source} is read and not dpkg's virtual ${source:Package} /
    ${source:Version}: one Source version dpkg cannot parse (vendor-agent's
    `2.0_rc1`) makes dpkg-query exit non-zero for the WHOLE listing, which
    would blind every host carrying such a third-party package."""
    result = subprocess.run(
        [
            _LIVE_DPKG_QUERY,
            "--admindir",
            _admindir(tmp_path),
            "-W",
            "-f",
            "${Package}\t${source:Package}\t${source:Version}\n",
        ],
        capture_output=True,
        text=True,
        timeout=30,
        env=get_clean_env(),
    )
    assert result.returncode != 0
    assert "bad syntax" in result.stderr


# A status stanza whose Version carries a byte outside dpkg's grammar (0xff),
# and dpkg-query's output for it with the agent's format, recorded with Debian
# 13's dpkg-query 1.22.22 on 2026-12-17 (Ubuntu 22.04's 1.21.23 prints the same
# bytes): dpkg only WARNS ("invalid character in version number"), prints the
# raw byte and exits 0.
_BAD_VERSION_STATUS = (
    b"Package: badver\nStatus: install ok installed\nMaintainer: m\n"
    b"Description: d\nArchitecture: amd64\nVersion: 1.0\xff-1\n\n"
    b"Package: good\nStatus: install ok installed\nMaintainer: m\n"
    b"Description: d\nArchitecture: amd64\nVersion: 1.0-1\n\n"
)
_BAD_VERSION_OUTPUT = (
    b"R\tinstalled\tbadver\t1.0\xff-1\t\nR\tinstalled\tgood\t1.0-1\t\n"
)


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_a_bad_byte_in_a_binary_version_fails_the_read(
    mock_run, mock_env
):
    """Only the Source column is decoded leniently. A binary version dpkg
    printed with a byte that is not UTF-8 would otherwise ship as `1.0\ufffd-1`,
    a version the package does not have. The read fails, as it did before
    #3251 when the whole output was decoded strictly, and the package is never
    skipped alone: missing from /packages, it would read as removed and its
    findings would resolve."""
    mock_run.return_value = _dpkg_result(returncode=0, stdout=_BAD_VERSION_OUTPUT)
    start_log_capture()
    try:
        assert _get_packages_dpkg() == []
        errors = stop_log_capture()
    finally:
        stop_log_capture()
    assert len(errors) == 1
    assert "undecodable byte in name or version" in errors[0]


@pytest.mark.skipif(_LIVE_DPKG_QUERY is None, reason="no dpkg-query on PATH")
def test_live_dpkg_query_prints_a_bad_version_byte_and_exits_0(tmp_path):
    """The recording above is what dpkg itself prints for that stanza: re-asked
    of this machine's dpkg-query, with the agent's format and environment."""
    admindir = tmp_path / "dpkg"
    (admindir / "updates").mkdir(parents=True)
    (admindir / "info").mkdir()
    (admindir / "available").write_text("")
    (admindir / "status").write_bytes(_BAD_VERSION_STATUS)
    result = subprocess.run(
        [_LIVE_DPKG_QUERY, "--admindir", str(admindir), "-W", "-f", _DPKG_QUERYFORMAT],
        capture_output=True,
        timeout=30,
        env=get_clean_env(),
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == _BAD_VERSION_OUTPUT


@pytest.mark.parametrize(
    "stdout",
    [b"R\tinstalled\tbad\xffname\t1.0-1\t\n", b"R\tinstalled\tok\t1.0\xff\n"],
)
@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_a_bad_byte_fails_the_read_in_either_field(
    mock_run, mock_env, stdout
):
    """The name too (dpkg itself refuses that one, exiting non-zero), and on a
    line without the Source column."""
    mock_run.return_value = _dpkg_result(
        returncode=0, stdout=stdout + b"R\tinstalled\tbash\t5.2.21-2\t\n"
    )
    assert _get_packages_dpkg() == []


@pytest.mark.parametrize(
    "stdout, reason",
    [
        # A record whose status rendered empty, after a record that carried the
        # Source column: without the record prefix, its leading tab made it
        # read as the rest of that Source, and the package vanished from a
        # list that still looked complete.
        (
            "R\tinstalled\tfoo\t1.0\t\nR\t\tbaz\t3\t\nR\tinstalled\tok\t2.0\t\n",
            "dpkg too old",
        ),
        # The same record without the prefix is no record of the agent's format.
        (
            "R\tinstalled\tfoo\t1.0\t\ninstalled\tbaz\t3\t\n",
            "malformed line",
        ),
        # A whitespace-led line after a record without the Source column is no
        # fold either: there is no Source for it to continue.
        ("R\tinstalled\tfoo\t1.0\n \tbaz\t3\n", "malformed line"),
    ],
)
@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_tells_a_record_from_a_fold_by_its_prefix(
    mock_run, mock_env, stdout, reason
):
    """Every record opens with "R\t" and a fold line with a space or a tab, so
    the read stays fail-closed by the parser's own structure, whatever dpkg
    prints."""
    mock_run.return_value = _dpkg_result(returncode=0, stdout=stdout)
    start_log_capture()
    try:
        assert _get_packages_dpkg() == []
        errors = stop_log_capture()
    finally:
        stop_log_capture()
    assert len(errors) == 1
    assert reason in errors[0]


@pytest.mark.parametrize(
    "stdout",
    [
        # Cut inside a record's Source: every field it kept is well-formed.
        "R\tinstalled\tbash\t5.2.37-2+b10\tbash (5.2.37-2)\n"
        "R\tinstalled\tlibldb2\t2:2.11.0+samba4.22.11+dfsg-0+deb13u3\tsamba (2:4.2",
        # Cut right after a whole record's last field.
        "R\tinstalled\tbash\t5.2.21-2\t",
    ],
)
@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_output_cut_short_fails_the_read(mock_run, mock_env, stdout):
    """Every record ends with a newline, so output that does not end with one
    lost its end, and the records before the cut never ship as a short list."""
    mock_run.return_value = _dpkg_result(returncode=0, stdout=stdout)
    start_log_capture()
    try:
        assert _get_packages_dpkg() == []
        errors = stop_log_capture()
    finally:
        stop_log_capture()
    assert len(errors) == 1
    assert "output not newline-terminated" in errors[0]


@pytest.mark.parametrize(
    "source, version, expected",
    [
        # Debian 13's samba split, its epoch-1 util-linux binary, a binNMU.
        (
            "samba (2:4.22.11+dfsg-0+deb13u3)",
            "2:2.11.0+samba4.22.11+dfsg-0+deb13u3",
            ("samba", "2:4.22.11+dfsg-0+deb13u3"),
        ),
        (
            "util-linux (2.41.5-0+deb13u1)",
            "1:2.41.5-0+deb13u1",
            ("util-linux", "2.41.5-0+deb13u1"),
        ),
        ("bash (5.2.37-2)", "5.2.37-2+b10", ("bash", "5.2.37-2")),
        # A binNMU of a security upload (`~`), a capital, a name starting with
        # a digit: all in the grammars the server keeps.
        ("foo (1.0-1~deb13u1)", "1.0-1~deb13u1+b1", ("foo", "1.0-1~deb13u1")),
        ("foo (1.0RC1-1)", "1.0RC1-1+b1", ("foo", "1.0RC1-1")),
        ("389-ds-base (3.1.2-1)", "3.1.2-1+b1", ("389-ds-base", "3.1.2-1")),
        # No version named: the binary carries its source's.
        ("openssl", "3.5.9-1~deb13u1", None),
        ("", "3.5.9-1~deb13u1", None),
        ("   ", "3.5.9-1~deb13u1", None),
        # The same version: nothing to say (the server would drop it).
        ("foo (2.0-1)", "2.0-1", None),
        # ... even when the binary's version is padded, which the server strips
        # (Ruby's strip set, NUL included) before comparing.
        ("foo (2.0-1)", " 2.0-1\t", None),
        ("foo (2.0-1)", "2.0-1\x00", None),
        ("foo (2.0-1)", "\x00 2.0-1 \x00", None),
        # The shape: padding around and between the parts is fine.
        ("  foo   (1.0)  ", "2.0", ("foo", "1.0")),
        ("foo\t(1.0)", "2.0", ("foo", "1.0")),
        # Anything else is no pair.
        ("foo (1.0", "2.0", None),
        ("foo (1.0) extra", "2.0", None),
        ("(1.0)", "2.0", None),
        ("foo ()", "2.0", None),
        ("foo ( 1.0 )", "2.0", None),
        ("foo (1.0 2)", "2.0", None),
        ("foo(1.0)", "2.0", None),
        ("foo\u00a0(1.0)", "2.0", None),
        # The server's version grammar: a digit first, then [A-Za-z0-9.+~:-].
        ("foo (a1.0)", "2.0", None),
        ("foo (1.0_rc1)", "2.0", None),
        ("foo (1.0\u00e9)", "2.0", None),
        ("foo (1:)", "2.0", ("foo", "1:")),
        # The server's name grammar: [A-Za-z0-9] first, then [A-Za-z0-9+._-]
        # (capitals and `_` are Alpine's widening, kept by the server).
        ("-foo (1.0)", "2.0", None),
        ("caf\u00e9 (1.0)", "2.0", None),
        ("foo/bar (1.0)", "2.0", None),
        ("Foo_bar+1.x (1.0)", "2.0", ("Foo_bar+1.x", "1.0")),
    ],
)
def test_source_identity(source, version, expected):
    pair = source_identity(source, version)
    if expected is None:
        assert pair == {}
    else:
        assert pair == {"source_name": expected[0], "source_version": expected[1]}


def test_source_identity_bounds_each_part_at_the_servers_200_characters():
    name = "a" * 200
    ver = "1" * 200
    assert source_identity(f"{name} ({ver})", "2.0") == {
        "source_name": name,
        "source_version": ver,
    }
    assert source_identity(f"{name}a ({ver})", "2.0") == {}
    assert source_identity(f"{name} ({ver}1)", "2.0") == {}


@pytest.mark.parametrize(
    "stdout, expected",
    [
        # The pre-#3251 line, without the Source column, is still read.
        ("R\tinstalled\tbash\t5.2.21-2\n", [{"name": "bash", "version": "5.2.21-2"}]),
        # An empty Source column: no pair.
        ("R\tinstalled\tbash\t5.2.21-2\t\n", [{"name": "bash", "version": "5.2.21-2"}]),
        # Everything after the third tab is the Source, tabs included.
        (
            "R\tinstalled\tbash\t5.2.21-2\tbash\t(5.2.21-1)\textra\n",
            [{"name": "bash", "version": "5.2.21-2"}],
        ),
        # A config-files package's folded Source is skipped with it.
        (
            "R\tconfig-files\ttelnet\t0.17\tinetutils\n (2:2.6-3)\n"
            "R\tinstalled\tbash\t5.2.21-2\n",
            [{"name": "bash", "version": "5.2.21-2"}],
        ),
        # The first row of a (name, version) is kept, pair included; a fold on
        # a later twin does not reach it.
        (
            "R\tinstalled\tlibfoo1\t2.0-1+b1\tfoo (2.0-1)\n"
            "R\tinstalled\tlibfoo1\t2.0-1+b1\tfoo\n (2.0-1)\n",
            [
                {
                    "name": "libfoo1",
                    "version": "2.0-1+b1",
                    "source_name": "foo",
                    "source_version": "2.0-1",
                }
            ],
        ),
        # A fold dpkg-query prints with a tab (measured): the same rule.
        (
            "R\tinstalled\ta\t1.0-1\tvendor\n\t(0.9)\nR\tinstalled\tok\t2.0\t\n",
            [{"name": "a", "version": "1.0-1"}, {"name": "ok", "version": "2.0"}],
        ),
        # After a line WITHOUT the Source column, a padded line is a package,
        # as it always was.
        (
            "R\tinstalled\tbash\t5.2.21-2\nR\t  installed \t openssl \t 3.0.11-1 \n",
            [
                {"name": "bash", "version": "5.2.21-2"},
                {"name": "openssl", "version": "3.0.11-1"},
            ],
        ),
    ],
)
@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_source_column(mock_run, mock_env, stdout, expected):
    mock_run.return_value = _dpkg_result(returncode=0, stdout=stdout)
    assert _get_packages_dpkg() == expected


@pytest.mark.parametrize(
    "source",
    [
        # Each printed raw by dpkg-query 1.22.22 (measured): line breaks other
        # than \n, which str.splitlines() and text mode would break on, and
        # bytes that are not UTF-8.
        b"ven\rdor (0.9)",
        b"ven\x0cdor (0.9)",
        b"ven\x0bdor (0.9)",
        b"ven\x1cdor (0.9)",
        b"ven\xc2\x85dor (0.9)",
        b"ven\xe2\x80\xa8dor (0.9)",
        b"ven\xe2\x80\xa9dor (0.9)",
        b"caf\xe9 (0.9)",
        b"foo (0.9\xff)",
    ],
)
@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_a_sources_bytes_never_cost_the_read(
    mock_run, mock_env, source
):
    """A Source is a .deb's free text: whatever bytes it holds cost that
    package its pair, never the read of every package on the host."""
    mock_run.return_value = _dpkg_result(
        stdout=b"R\tinstalled\tb\t1.0-1\t" + source + b"\nR\tinstalled\tok\t2.0\t\n"
    )
    assert _get_packages_dpkg() == [
        {"name": "b", "version": "1.0-1"},
        {"name": "ok", "version": "2.0"},
    ]


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_a_trailing_carriage_return_is_padding(mock_run, mock_env):
    """Read as bytes, a \r is part of the line, and around the Source it is
    whitespace like any other: stripped, as the server strips the image's."""
    mock_run.return_value = _dpkg_result(
        stdout=b"R\tinstalled\tlibfoo1\t2.0-1+b1\tfoo (2.0-1)\r\n"
    )
    assert _get_packages_dpkg() == [
        {
            "name": "libfoo1",
            "version": "2.0-1+b1",
            "source_name": "foo",
            "source_version": "2.0-1",
        }
    ]


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_a_folded_source_never_forges_a_package(mock_run, mock_env):
    """A Source is whatever a .deb's control file says. Folded, its next lines
    come out of dpkg-query starting with whitespace, and however they read --
    here exactly like a package row -- they are the rest of that Source."""
    mock_run.return_value = _dpkg_result(
        returncode=0,
        stdout="R\tinstalled\tevil\t1.0\tevil (0.9)\n installed\tfake\t9.9\t\n",
    )
    assert _get_packages_dpkg() == [{"name": "evil", "version": "1.0"}]


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_a_leading_continuation_is_still_a_malformed_line(
    mock_run, mock_env
):
    """Nothing to continue before the first row: the line is judged as a row,
    and a row it is not."""
    mock_run.return_value = _dpkg_result(
        returncode=0, stdout=" (1.0)\nR\tinstalled\tbash\t5.2.21-2\t\n"
    )
    assert _get_packages_dpkg() == []


# --- get_packages_hash ---


def test_get_packages_hash():
    packages = [
        {"name": "openssl", "version": "3.0.11-1"},
        {"name": "zlib", "version": "1.2.13"},
    ]
    expected = hashlib.sha256(b"openssl=3.0.11-1\nzlib=1.2.13\n").hexdigest()
    assert get_packages_hash(packages) == expected


def test_get_packages_hash_empty():
    assert get_packages_hash([]) == hashlib.sha256(b"").hexdigest()


def test_get_packages_hash_deterministic():
    packages = [{"name": "a", "version": "1"}, {"name": "b", "version": "2"}]
    assert get_packages_hash(packages) == get_packages_hash(packages)


# The two vectors fivenines_server pins for its SQL restatement of this hash
# (Osv::FamilyRescan.agent_packages_hash_sql, spec/services/osv/family_rescan_spec.rb
# "recomputes the agent's packages_hash exactly" and "... of an inventory
# carrying source identities"). The server proves a host's stored inventory
# current by recomputing the hash from it: change the formula here and every
# Debian host reads unproven there. Same inputs, same hex, in both repos.
_SERVER_VECTOR_WITHOUT_SOURCES = (
    [
        {"name": "libc6", "version": "2.36-9+deb12u4"},
        {"name": "tzdata", "version": "2024a-0+deb12u1"},
        {"name": "zlib1g", "version": "1:1.3.dfsg+really1.3.1-1+b1"},
        {"name": "caf\u00e9", "version": "1.0~r\u00e9c-1"},
    ],
    "d3f4e57139e3cd0e38202e2f0fbd0f7d574ad54184c47252cb8affed80cd4714",
)
_SERVER_VECTOR_WITH_SOURCES = (
    [
        {"name": "libc6", "version": "2.36-9+deb12u4"},
        {
            "name": "libldb2",
            "version": "2:2.11.0+samba4.22.11+dfsg-0+deb13u3",
            "source_name": "samba",
            "source_version": "2:4.22.11+dfsg-0+deb13u3",
        },
        {
            "name": "libbrotli1",
            "version": "1.0.9-2+b6",
            "source_name": "brotli",
            "source_version": "1.0.9-2",
        },
        {"name": "caf\u00e9", "version": "1.0~r\u00e9c-1"},
    ],
    "ab5f32c2b0daf867a96309bad348d13904f64a951e90112b646320ae5b840c5a",
)


@pytest.mark.parametrize(
    "packages, expected",
    [_SERVER_VECTOR_WITHOUT_SOURCES, _SERVER_VECTOR_WITH_SOURCES],
)
def test_get_packages_hash_matches_the_servers_vectors(packages, expected):
    assert get_packages_hash(packages) == expected


def test_get_packages_hash_line_of_a_package_carrying_its_source():
    """`name=version<TAB>source_name=source_version<NEWLINE>`, and only for a
    package carrying both fields."""
    packages = [
        {
            "name": "libldb2",
            "version": "2:2.11.0+samba4.22.11+dfsg-0+deb13u3",
            "source_name": "samba",
            "source_version": "2:4.22.11+dfsg-0+deb13u3",
        },
        {"name": "openssl", "version": "3.5.9-1~deb13u1"},
        {"name": "half", "version": "1.0", "source_name": "x"},
    ]
    expected = hashlib.sha256(
        b"libldb2=2:2.11.0+samba4.22.11+dfsg-0+deb13u3"
        b"\tsamba=2:4.22.11+dfsg-0+deb13u3\n"
        b"openssl=3.5.9-1~deb13u1\n"
        b"half=1.0\n"
    ).hexdigest()
    assert get_packages_hash(packages) == expected


def test_get_packages_hash_moves_when_a_source_pair_appears():
    """An inventory that starts carrying its pairs is another inventory: the
    host is pushed again once, not deduplicated against its old stamp."""
    stripped = [{"name": p["name"], "version": p["version"]} for p in _TRIXIE_PACKAGES]
    assert get_packages_hash(_TRIXIE_PACKAGES) != get_packages_hash(stripped)


# --- T9: Windows registry-based software inventory ---


@patch("fivenines_agent.packages.is_windows", return_value=True)
def test_packages_available_windows_returns_true(mock_iw):
    assert packages_available() is True


@patch("fivenines_agent.packages.is_windows", return_value=True)
def test_get_distro_windows_returns_release(mock_iw):
    with patch("platform.release", return_value="10"):
        assert get_distro() == "windows:10"


@patch("fivenines_agent.packages.is_windows", return_value=True)
def test_get_distro_windows_empty_release_returns_plain_windows(mock_iw):
    with patch("platform.release", return_value=""):
        assert get_distro() == "windows"


@patch("fivenines_agent.packages.is_windows", return_value=True)
def test_get_distro_windows_handles_release_exception(mock_iw):
    with patch("platform.release", side_effect=OSError("nope")):
        assert get_distro() == "windows"


def _make_fake_winreg(roots_to_entries):
    """Build a fake winreg module.

    *roots_to_entries* is a dict from subkey-path-substring to list of
    (subkey_name, {value_name: value}) tuples. None as the value list means
    'opening this root raises OSError'.
    """
    fake = MagicMock()
    fake.HKEY_LOCAL_MACHINE = "HKLM"

    def open_key(arg1, arg2):
        if arg1 == "HKLM":
            for key_sub, entries in roots_to_entries.items():
                if key_sub in arg2:
                    if entries is None:
                        raise OSError(f"cannot open {arg2}")
                    h = MagicMock(name=f"root:{arg2}")
                    h._entries = entries
                    return h
            # Default: opening unknown root path raises
            raise OSError(f"unknown path {arg2}")
        # Sub-key open: arg1 is a root, arg2 is a sub-key name
        if arg2 == "__BROKEN_SUB__":
            raise OSError("broken sub")
        for name, vals in arg1._entries:
            if name == arg2:
                sub = MagicMock(name=f"sub:{arg2}")
                sub._values = vals
                return sub
        raise OSError(f"sub missing: {arg2}")

    def enum_key(handle, index):
        if index >= len(handle._entries):
            raise OSError("no more entries")
        return handle._entries[index][0]

    def query_value(handle, value_name):
        if value_name not in handle._values:
            raise OSError(f"missing value {value_name}")
        return (handle._values[value_name], 1)

    fake.OpenKey.side_effect = open_key
    fake.EnumKey.side_effect = enum_key
    fake.QueryValueEx.side_effect = query_value
    fake.CloseKey = MagicMock()
    return fake


def test_get_packages_windows_registry_reads_both_views():
    """Both the 64-bit and 32-bit registry views contribute."""
    fake = _make_fake_winreg({
        "WOW6432Node": [("OldApp", {"DisplayName": "Legacy 32-bit App", "DisplayVersion": "1.0"})],
        "Microsoft\\Windows\\CurrentVersion\\Uninstall": [
            ("Firefox", {"DisplayName": "Mozilla Firefox", "DisplayVersion": "123.0"}),
            ("Chrome", {"DisplayName": "Google Chrome", "DisplayVersion": "120.0"}),
        ],
    })
    with patch.dict("sys.modules", {"winreg": fake}):
        packages = _get_packages_windows_registry()
    names = sorted(p["name"] for p in packages)
    assert names == ["Google Chrome", "Legacy 32-bit App", "Mozilla Firefox"]


def test_get_packages_windows_registry_skips_entries_without_displayname():
    fake = _make_fake_winreg({
        "WOW6432Node": [],
        "Microsoft\\Windows\\CurrentVersion\\Uninstall": [
            ("Real", {"DisplayName": "Real App", "DisplayVersion": "1.0"}),
            ("Update_KB123", {}),
        ],
    })
    with patch.dict("sys.modules", {"winreg": fake}):
        packages = _get_packages_windows_registry()
    assert [p["name"] for p in packages] == ["Real App"]


def test_get_packages_windows_registry_skips_entries_with_empty_displayname():
    """DisplayName present but empty string (some installer-leftover entries do this)."""
    fake = _make_fake_winreg({
        "WOW6432Node": [],
        "Microsoft\\Windows\\CurrentVersion\\Uninstall": [
            ("Real", {"DisplayName": "Real App", "DisplayVersion": "1.0"}),
            ("Empty", {"DisplayName": "", "DisplayVersion": "1.0"}),
        ],
    })
    with patch.dict("sys.modules", {"winreg": fake}):
        packages = _get_packages_windows_registry()
    assert [p["name"] for p in packages] == ["Real App"]


def test_get_packages_windows_registry_missing_displayversion_returns_empty_string():
    fake = _make_fake_winreg({
        "WOW6432Node": [],
        "Microsoft\\Windows\\CurrentVersion\\Uninstall": [
            ("NoVersion", {"DisplayName": "Versionless App"}),
        ],
    })
    with patch.dict("sys.modules", {"winreg": fake}):
        packages = _get_packages_windows_registry()
    assert packages == [{"name": "Versionless App", "version": ""}]


def test_get_packages_windows_registry_returns_empty_when_winreg_missing():
    import builtins
    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "winreg":
            raise ImportError("not on this OS")
        return real_import(name, *args, **kwargs)

    with patch.object(builtins, "__import__", fake_import):
        assert _get_packages_windows_registry() == []


def test_get_packages_windows_registry_one_root_unreachable():
    """If WOW6432Node fails to open, the 64-bit view still contributes."""
    fake = _make_fake_winreg({
        "WOW6432Node": None,  # raises on open
        "Microsoft\\Windows\\CurrentVersion\\Uninstall": [
            ("Firefox", {"DisplayName": "Mozilla Firefox", "DisplayVersion": "123.0"}),
        ],
    })
    with patch.dict("sys.modules", {"winreg": fake}):
        packages = _get_packages_windows_registry()
    assert packages == [{"name": "Mozilla Firefox", "version": "123.0"}]


def test_get_packages_windows_registry_unreadable_subkey_does_not_abort():
    fake = _make_fake_winreg({
        "WOW6432Node": [],
        "Microsoft\\Windows\\CurrentVersion\\Uninstall": [
            ("__BROKEN_SUB__", {}),  # OpenKey raises OSError
            ("Good", {"DisplayName": "Good Entry", "DisplayVersion": "2.0"}),
        ],
    })
    with patch.dict("sys.modules", {"winreg": fake}):
        packages = _get_packages_windows_registry()
    assert [p["name"] for p in packages] == ["Good Entry"]


@patch("fivenines_agent.packages.is_windows", return_value=True)
def test_get_installed_packages_windows_dispatches_to_registry(mock_iw):
    with patch(
        "fivenines_agent.packages._get_packages_windows_registry",
        return_value=[{"name": "B App", "version": "1"}, {"name": "A App", "version": "2"}],
    ):
        result = get_installed_packages()
    # Sorted by name.
    assert [p["name"] for p in result] == ["A App", "B App"]


@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_get_packages_dpkg_collapses_multiarch_duplicates(mock_run, mock_env):
    """${Package} renders the name without its architecture, so a multiarch
    install is listed once per arch under one name -- and the payload carries no
    arch to tell the rows apart, so they are one package. Same rule and same
    reason as the rpm reader, which has collapsed them since #123; leaving the
    two readers on opposite policies for the identical situation, on the same
    replace-semantics endpoint, is the part worth pinning."""
    mock_run.return_value = _dpkg_result(
        returncode=0,
        stdout=(
            "R\tinstalled\tlibc6\t2.36-9\n"
            "R\tinstalled\tzlib1g\t1:1.2.13\n"
            "R\tinstalled\tlibc6\t2.36-9\n"
            "R\tinstalled\tzlib1g\t1:1.2.13\n"
        ),
    )
    assert _get_packages_dpkg() == [
        {"name": "libc6", "version": "2.36-9"},
        {"name": "zlib1g", "version": "1:1.2.13"},
    ]
