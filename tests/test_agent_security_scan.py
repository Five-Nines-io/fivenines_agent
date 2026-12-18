"""Tests for packages_sync() standalone function."""

import hashlib
import os
from unittest.mock import MagicMock, mock_open, patch

from fivenines_agent.packages import get_packages_hash, packages_sync


PACKAGES_CONFIG = {"scan": True, "last_scan_at": None, "last_package_hash": None}

# A trimmed but shape-accurate `rpm -qa --queryformat` capture from a RHEL 9
# host: two epoch-carrying packages, a multiarch pair listed twice, two
# installed kernels, and the gpg-pubkey pseudo-packages rpm always lists.
# Deliberately unordered -- rpm -qa returns rpmdb order, not sorted output.
RHEL_RPM_QA_OUTPUT = (
    "gpg-pubkey\t(none)\t5a6340b3-6229229e\n"
    "glibc\t(none)\t2.34-100.el9_4.2\n"
    "vim-enhanced\t2\t8.2.2637-20.el9_1\n"
    "kernel\t(none)\t5.14.0-427.16.1.el9_4\n"
    "glibc\t(none)\t2.34-100.el9_4.2\n"
    "openssl\t1\t3.0.7-27.el9\n"
    "kernel\t(none)\t5.14.0-427.13.1.el9_4\n"
)


# --- packages_sync ---


@patch("fivenines_agent.packages.get_installed_packages")
@patch("fivenines_agent.packages.get_distro")
@patch("fivenines_agent.packages.get_packages_hash")
def test_no_packages_key(mock_hash, mock_distro, mock_pkgs):
    config = {"enabled": True}
    send_fn = MagicMock()

    packages_sync(config, send_fn)

    mock_distro.assert_not_called()
    mock_pkgs.assert_not_called()


@patch("fivenines_agent.packages.get_installed_packages")
@patch("fivenines_agent.packages.get_distro")
@patch("fivenines_agent.packages.get_packages_hash")
def test_packages_none(mock_hash, mock_distro, mock_pkgs):
    config = {"enabled": True, "packages": None}
    send_fn = MagicMock()

    packages_sync(config, send_fn)

    mock_distro.assert_not_called()


@patch("fivenines_agent.packages.get_installed_packages")
@patch("fivenines_agent.packages.get_distro")
@patch("fivenines_agent.packages.get_packages_hash")
def test_scan_false(mock_hash, mock_distro, mock_pkgs):
    config = {"enabled": True, "packages": {"scan": False}}
    send_fn = MagicMock()

    packages_sync(config, send_fn)

    mock_distro.assert_not_called()


@patch("fivenines_agent.packages.get_installed_packages")
@patch("fivenines_agent.packages.get_distro")
@patch("fivenines_agent.packages.get_packages_hash")
def test_no_packages_found(mock_hash, mock_distro, mock_pkgs):
    config = {"enabled": True, "packages": PACKAGES_CONFIG}
    send_fn = MagicMock()
    mock_distro.return_value = "debian:12"
    mock_pkgs.return_value = []

    packages_sync(config, send_fn)

    mock_distro.assert_called_once()
    mock_pkgs.assert_called_once()
    mock_hash.assert_not_called()
    send_fn.assert_not_called()


@patch("fivenines_agent.packages.get_installed_packages")
@patch("fivenines_agent.packages.get_distro")
@patch("fivenines_agent.packages.get_packages_hash")
def test_hash_matches_server(mock_hash, mock_distro, mock_pkgs):
    config = {
        "enabled": True,
        "packages": {"scan": True, "last_package_hash": "abc123"},
    }
    send_fn = MagicMock()
    mock_distro.return_value = "debian:12"
    mock_pkgs.return_value = [{"name": "openssl", "version": "3.0"}]
    mock_hash.return_value = "abc123"

    packages_sync(config, send_fn)

    send_fn.assert_not_called()


@patch("fivenines_agent.packages.dry_run", return_value=False)
@patch("fivenines_agent.packages.get_installed_packages")
@patch("fivenines_agent.packages.get_distro")
@patch("fivenines_agent.packages.get_packages_hash")
def test_sends_on_hash_change(mock_hash, mock_distro, mock_pkgs, mock_dry):
    config = {
        "enabled": True,
        "packages": {"scan": True, "last_package_hash": "old_hash"},
    }
    send_fn = MagicMock(return_value={"status": "queued"})
    mock_distro.return_value = "debian:12"
    mock_pkgs.return_value = [{"name": "openssl", "version": "3.0"}]
    mock_hash.return_value = "new_hash"

    packages_sync(config, send_fn)

    send_fn.assert_called_once_with(
        {
            "distro": "debian:12",
            "packages_hash": "new_hash",
            "packages": [{"name": "openssl", "version": "3.0"}],
        }
    )


@patch("fivenines_agent.packages.dry_run", return_value=False)
@patch("fivenines_agent.packages.get_installed_packages")
@patch("fivenines_agent.packages.get_distro")
@patch("fivenines_agent.packages.get_packages_hash")
def test_sends_when_server_hash_is_none(mock_hash, mock_distro, mock_pkgs, mock_dry):
    """First scan ever: server has no hash yet."""
    config = {"enabled": True, "packages": PACKAGES_CONFIG}
    send_fn = MagicMock(return_value={"status": "queued"})
    mock_distro.return_value = "ubuntu:22.04"
    mock_pkgs.return_value = [{"name": "bash", "version": "5.0"}]
    mock_hash.return_value = "hash1"

    packages_sync(config, send_fn)

    send_fn.assert_called_once()


@patch("fivenines_agent.packages.dry_run", return_value=False)
@patch("fivenines_agent.packages.get_installed_packages")
@patch("fivenines_agent.packages.get_distro")
@patch("fivenines_agent.packages.get_packages_hash")
def test_failure_logs_error(mock_hash, mock_distro, mock_pkgs, mock_dry):
    config = {"enabled": True, "packages": PACKAGES_CONFIG}
    send_fn = MagicMock(return_value=None)
    mock_distro.return_value = "debian:12"
    mock_pkgs.return_value = [{"name": "openssl", "version": "3.0"}]
    mock_hash.return_value = "new_hash"

    packages_sync(config, send_fn)

    send_fn.assert_called_once()


@patch("fivenines_agent.packages.dry_run", return_value=True)
@patch("fivenines_agent.packages.get_installed_packages")
@patch("fivenines_agent.packages.get_distro")
@patch("fivenines_agent.packages.get_packages_hash")
def test_dry_run_skips_send(mock_hash, mock_distro, mock_pkgs, mock_dry):
    config = {"enabled": True, "packages": PACKAGES_CONFIG}
    send_fn = MagicMock()
    mock_distro.return_value = "debian:12"
    mock_pkgs.return_value = [{"name": "openssl", "version": "3.0"}]
    mock_hash.return_value = "new_hash"

    packages_sync(config, send_fn)

    send_fn.assert_not_called()


# --- RHEL family, end to end (#123) ---


@patch("fivenines_agent.packages.dry_run", return_value=False)
@patch("fivenines_agent.packages.is_windows", return_value=False)
@patch("fivenines_agent.packages.shutil.which")
@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_rhel_host_posts_epoch_qualified_packages(
    mock_run, mock_env, mock_which, mock_is_windows, mock_dry
):
    """The exact body a RHEL 9 host POSTs to /packages. Only the two OS
    boundaries are mocked (rpm's stdout and /etc/os-release); everything
    between them is the real path, so this pins the server-facing envelope:
    'rhel:9.4' as-is (the server collapses 9.4 -> 9), epochs kept, no
    gpg-pubkey rows, multiarch collapsed, both kernels kept, sorted."""
    mock_which.side_effect = lambda cmd: "/usr/bin/rpm" if cmd == "rpm" else None
    mock_run.return_value = MagicMock(returncode=0, stdout=RHEL_RPM_QA_OUTPUT)
    os_release = 'NAME="Red Hat Enterprise Linux"\nID="rhel"\nVERSION_ID="9.4"\n'
    send_fn = MagicMock(return_value={"status": "ok", "changed": True})

    with patch("builtins.open", mock_open(read_data=os_release)):
        packages_sync({"enabled": True, "packages": PACKAGES_CONFIG}, send_fn)

    packages = [
        {"name": "glibc", "version": "2.34-100.el9_4.2"},
        {"name": "kernel", "version": "5.14.0-427.13.1.el9_4"},
        {"name": "kernel", "version": "5.14.0-427.16.1.el9_4"},
        {"name": "openssl", "version": "1:3.0.7-27.el9"},
        {"name": "vim-enhanced", "version": "2:8.2.2637-20.el9_1"},
    ]
    send_fn.assert_called_once_with(
        {
            "distro": "rhel:9.4",
            "packages_hash": get_packages_hash(packages),
            "packages": packages,
        }
    )


@patch("fivenines_agent.packages.dry_run", return_value=False)
@patch("fivenines_agent.packages.is_windows", return_value=False)
@patch("fivenines_agent.packages.shutil.which")
@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_rhel_host_sends_nothing_when_rpm_output_is_untrustworthy(
    mock_run, mock_env, mock_which, mock_is_windows, mock_dry
):
    """A read the parser cannot fully account for sends NOTHING. /packages
    replaces the host's package set and deletes the findings that no longer
    match it, so a partial list would auto-resolve live vulnerabilities."""
    mock_which.side_effect = lambda cmd: "/usr/bin/rpm" if cmd == "rpm" else None
    mock_run.return_value = MagicMock(
        returncode=0,
        stdout="glibc\t(none)\t2.34-100.el9_4.2\nopenssl\t3.0.7-27.el9\n",
    )
    os_release = 'ID="almalinux"\nVERSION_ID="9.3"\n'
    send_fn = MagicMock()

    with patch("builtins.open", mock_open(read_data=os_release)):
        packages_sync({"enabled": True, "packages": PACKAGES_CONFIG}, send_fn)

    send_fn.assert_not_called()


# The Debian-family half of the RHEL pair above. Shape-accurate
# `dpkg-query -W -f 'R\t${db:Status-Status}\t${Package}\t${Version}\n'` output
# (records without the Source column #3251 added, which the reader still reads) from
# an Ubuntu 24.04 host: two live kernel ABIs, a removed-but-not-purged third
# one, a config-files row from an `apt remove nginx-common`, and a package
# caught mid-apt-run in triggers-pending.
UBUNTU_DPKG_QUERY_OUTPUT = (
    "R\tinstalled\tbash\t5.2.21-2ubuntu4\n"
    "R\tconfig-files\tlinux-image-6.8.0-31-generic\t6.8.0-31.31\n"
    "R\tinstalled\tlinux-image-6.8.0-51-generic\t6.8.0-51.52\n"
    "R\tconfig-files\tnginx-common\t1.24.0-2ubuntu7\n"
    "R\ttriggers-pending\tman-db\t2.12.0-4build2\n"
    "R\tinstalled\tlinux-image-6.8.0-45-generic\t6.8.0-45.45\n"
    "R\tinstalled\topenssl\t3.0.13-0ubuntu3.4\n"
)


@patch("fivenines_agent.packages.dry_run", return_value=False)
@patch("fivenines_agent.packages.is_windows", return_value=False)
@patch("fivenines_agent.packages.shutil.which")
@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_debian_host_posts_only_packages_whose_files_are_on_disk(
    mock_run, mock_env, mock_which, mock_is_windows, mock_dry
):
    """The exact body an Ubuntu host POSTs to /packages. Only the two OS
    boundaries are mocked (dpkg-query's stdout and /etc/os-release); everything
    between them is the real path. The two config-files rows are gone -- they
    are the bug this filter exists for -- while man-db, caught in
    triggers-pending, is kept: its files are on disk and it is still
    scannable."""
    mock_which.side_effect = lambda cmd: (
        "/usr/bin/dpkg-query" if cmd == "dpkg-query" else None
    )
    mock_run.return_value = MagicMock(
        returncode=0, stdout=UBUNTU_DPKG_QUERY_OUTPUT.encode()
    )
    os_release = 'NAME="Ubuntu"\nID="ubuntu"\nVERSION_ID="24.04"\n'
    send_fn = MagicMock(return_value={"status": "ok", "changed": True})

    with patch("builtins.open", mock_open(read_data=os_release)):
        packages_sync({"enabled": True, "packages": PACKAGES_CONFIG}, send_fn)

    packages = [
        {"name": "bash", "version": "5.2.21-2ubuntu4"},
        {"name": "linux-image-6.8.0-45-generic", "version": "6.8.0-45.45"},
        {"name": "linux-image-6.8.0-51-generic", "version": "6.8.0-51.52"},
        {"name": "man-db", "version": "2.12.0-4build2"},
        {"name": "openssl", "version": "3.0.13-0ubuntu3.4"},
    ]
    send_fn.assert_called_once_with(
        {
            "distro": "ubuntu:24.04",
            "packages_hash": get_packages_hash(packages),
            "packages": packages,
        }
    )


_DEBIAN_13_DPKG_QUERY_OUTPUT = os.path.join(
    os.path.dirname(__file__), "fixtures", "dpkg_source_identity", "dpkg-query.out"
)


@patch("fivenines_agent.packages.dry_run", return_value=False)
@patch("fivenines_agent.packages.is_windows", return_value=False)
@patch("fivenines_agent.packages.shutil.which")
@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_debian_13_host_posts_the_source_of_binaries_versioned_unlike_it(
    mock_run, mock_env, mock_which, mock_is_windows, mock_dry
):
    """The exact /packages body of a Debian 13 host (#3251), from Debian 13's
    own dpkg-query output (tests/fixtures/dpkg_source_identity). libldb2 is
    2:2.11.0+samba4.22.11... built from samba 2:4.22.11..., and OSV's advisories
    name samba and its versions: the pair is what lets the server compare the
    right numbers. A package whose Source cannot be read is still sent, without
    one. The hash line of a package carrying a pair carries it too, as the
    server recomputes it."""
    mock_which.side_effect = lambda cmd: (
        "/usr/bin/dpkg-query" if cmd == "dpkg-query" else None
    )
    with open(_DEBIAN_13_DPKG_QUERY_OUTPUT, "rb") as f:
        mock_run.return_value = MagicMock(returncode=0, stdout=f.read())
    os_release = 'NAME="Debian GNU/Linux"\nID=debian\nVERSION_ID="13"\n'
    send_fn = MagicMock(return_value={"status": "ok", "changed": True})

    with patch("builtins.open", mock_open(read_data=os_release)):
        packages_sync({"enabled": True, "packages": PACKAGES_CONFIG}, send_fn)

    body = send_fn.call_args[0][0]
    assert body["distro"] == "debian:13"
    by_name = {p["name"]: p for p in body["packages"]}
    assert by_name["libldb2"] == {
        "name": "libldb2",
        "version": "2:2.11.0+samba4.22.11+dfsg-0+deb13u3",
        "source_name": "samba",
        "source_version": "2:4.22.11+dfsg-0+deb13u3",
    }
    assert by_name["openssl"] == {"name": "openssl", "version": "3.5.9-1~deb13u1"}
    assert by_name["vendor-agent"] == {"name": "vendor-agent", "version": "2.0-1"}
    assert [p["name"] for p in body["packages"]] == sorted(by_name)
    content = "".join(
        f"{p['name']}={p['version']}"
        + (f"\t{p['source_name']}={p['source_version']}" if "source_name" in p else "")
        + "\n"
        for p in body["packages"]
    )
    assert body["packages_hash"] == hashlib.sha256(content.encode()).hexdigest()


@patch("fivenines_agent.packages.dry_run", return_value=False)
@patch("fivenines_agent.packages.is_windows", return_value=False)
@patch("fivenines_agent.packages.shutil.which")
@patch("fivenines_agent.packages.get_clean_env", return_value={})
@patch("fivenines_agent.packages.subprocess.run")
def test_debian_host_sends_nothing_when_dpkg_output_is_untrustworthy(
    mock_run, mock_env, mock_which, mock_is_windows, mock_dry
):
    """Same rule as the RHEL twin, pinned at the seam for the family that
    motivated the filter. A read the parser cannot fully account for sends
    NOTHING: /packages replaces the host's package set and deletes the findings
    that no longer match it, so a partial list would auto-resolve live
    vulnerabilities."""
    mock_which.side_effect = lambda cmd: (
        "/usr/bin/dpkg-query" if cmd == "dpkg-query" else None
    )
    mock_run.return_value = MagicMock(
        returncode=0,
        stdout=b"R\tinstalled\tbash\t5.2.21-2\nR\treinstreq\topenssl\t3.0.13-0ubuntu3.4\n",
    )
    send_fn = MagicMock()

    with patch("builtins.open", mock_open(read_data='ID="ubuntu"\n')):
        packages_sync({"enabled": True, "packages": PACKAGES_CONFIG}, send_fn)

    send_fn.assert_not_called()


# --- package-read TTL throttle ---


@patch("fivenines_agent.packages.dry_run", return_value=False)
@patch("fivenines_agent.packages.get_installed_packages")
@patch("fivenines_agent.packages.get_distro")
def test_package_read_throttled_within_ttl(mock_distro, mock_pkgs, mock_dry):
    """Two ticks inside PACKAGES_REFRESH_INTERVAL share one package-DB read:
    the expensive spawn+parse+sort+hash used to run before the unchanged-hash
    short-circuit on EVERY tick."""
    mock_distro.return_value = "debian:12"
    mock_pkgs.return_value = [{"name": "openssl", "version": "3.0"}]
    send_fn = MagicMock(return_value={"status": "queued"})
    config = {"enabled": True, "packages": {"scan": True}}

    packages_sync(config, send_fn)
    packages_sync(config, send_fn)

    mock_pkgs.assert_called_once()


@patch("fivenines_agent.packages.dry_run", return_value=False)
@patch("fivenines_agent.packages.get_installed_packages")
@patch("fivenines_agent.packages.get_distro")
def test_package_read_failure_not_cached(mock_distro, mock_pkgs, mock_dry):
    """An empty/failed read must not be cached, or recovery would wait out the
    whole TTL."""
    mock_distro.return_value = "debian:12"
    mock_pkgs.side_effect = [[], [{"name": "openssl", "version": "3.0"}]]
    send_fn = MagicMock(return_value={"status": "queued"})
    config = {"enabled": True, "packages": {"scan": True}}

    packages_sync(config, send_fn)
    send_fn.assert_not_called()
    packages_sync(config, send_fn)  # retried immediately, not TTL-suppressed
    send_fn.assert_called_once()
