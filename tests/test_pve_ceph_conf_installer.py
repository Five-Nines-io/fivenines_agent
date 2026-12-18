"""The installers' copy of a Proxmox VE node's Ceph client settings.

write_pve_ceph_conf (fivenines_common.sh, in fivenines_setup.sh and
fivenines_update.sh) writes the config directory's pve_ceph.conf that
fivenines_agent/ceph.py passes with -c (fivenines_server#3011). Its checks are
ci/test-pve-ceph-conf.sh, run here too so they run wherever pytest does, not
only in the release workflow's shell job.
"""

import os
import shutil
import subprocess
import sys

import pytest

from fivenines_agent import ceph

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "ci", "test-pve-ceph-conf.sh")
PVE8 = os.path.join(ROOT, "tests", "fixtures", "pve_ceph", "pve8_ceph.conf")
PVE5 = os.path.join(ROOT, "tests", "fixtures", "pve_ceph", "pve5_ceph.conf")


def _read(path):
    with open(path) as f:
        return f.read()


def test_fixtures_carry_the_keyring_line_the_copy_leaves_out():
    # tests/fixtures/pve_ceph/pve8_ceph.conf and
    # tests/fixtures/pve_ceph/pve5_ceph.conf, the PVE formats the copy is
    # tested on: PVE 8 as pve-storage's
    # write_ceph_config writes it (tab-indented, keys sorted, [client]
    # keyring into /etc/pve/priv), PVE 5 with spaced keys and the keyring in
    # [global]. A fixture without that line would test nothing.
    pve8 = _read(PVE8)
    assert "[client]\n\tkeyring = /etc/pve/priv/$cluster.$name.keyring\n" in pve8
    assert "\tmon_host = " in pve8
    pve5 = _read(PVE5)
    assert pve5.startswith("[global]\n")
    assert "\t keyring = /etc/pve/priv/$cluster.$name.keyring\n" in pve5
    assert "\t mon addr = 10.10.10.11:6789\n" in pve5


def test_the_installer_writes_the_name_the_agent_reads():
    common = _read(os.path.join(ROOT, "fivenines_common.sh"))
    assert 'pcc_dest="${pcc_dir}/' + ceph.PVE_CONF_NAME + '"' in common


@pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("sh") is None,
    reason="POSIX shell test of the Linux installers",
)
def test_installer_copy_shell_checks():
    proc = subprocess.run(
        ["sh", SCRIPT],
        capture_output=True,
        text=True,
        timeout=120,
        stdin=subprocess.DEVNULL,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "FAIL=0" in proc.stdout
    assert " FAIL " not in proc.stdout
