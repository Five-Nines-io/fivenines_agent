"""The updater's own records, and the room its directories have for a switch.

clean_state_dir removes what a killed run left of a write (.<record>.XXXXXX)
by the list of its records alone, so one left out of it would leave its
orphans.
"""

import os
import re
import subprocess

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

with open(os.path.join(_ROOT, "fivenines_updater.sh")) as _f:
    UPDATER = _f.read()


def test_the_list_names_every_record_written():
    listed = re.search(r'^STATE_RECORDS="([a-z_ ]+)"$', UPDATER, re.M).group(1).split()
    # state_write "$1" is replace_line's own call, whose callers are read here.
    calls = re.findall(
        r"^[^#\n]*\b(?:state_write|replace_line) (\S+)", UPDATER, re.MULTILINE
    )
    written = {name for name in calls if name != '"$1"'}
    assert all(re.fullmatch(r"[a-z_]+", name) for name in written), written
    assert listed == sorted(written)


ROOM_DIRS = {
    "AGENT_CONFIG_DIR": "/etc/agent",
    "STATE_DIR": "/var/lib/updater",
    "INSTALL_DIR": "/opt/agent",
    "ACTIVE_DIR": "/usr/local/libexec/agent",
    "AGENT_UNIT": "/etc/systemd/system/agent.service",
}


def _function(name):
    return re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", UPDATER, re.M | re.S).group(0)


def _sh(script):
    return subprocess.run(
        ["sh", "-c", script], capture_output=True, text=True, timeout=30
    )


def _room_for_switch(full):
    """room_for_switch, with one directory on a full file system."""
    script = (
        "SWITCH_ROOM_KB=20480\nSWITCH_ROOM_INODES=100\n"
        + "".join(f"{name}={path}\n" for name, path in ROOM_DIRS.items())
        + 'log() { echo "$1"; }\n'
        + "valid_uint() { case $1 in '' | *[!0-9]*) return 1 ;; esac; }\n"
        + "stat() { echo '1000 1000'; }\n"
        + f'df() {{ a=999999; if [ "$2" = "{full}" ]; then a=0; fi; '
        + 'printf "h\\nfs 1 1 %s 1 /\\n" "$a"; }\n'
        + _function("room_for_switch")
        + "room_for_switch\n"
    )
    return _sh(script)


def test_a_switch_with_room_everywhere():
    result = _room_for_switch("nowhere")
    assert (result.returncode, result.stdout, result.stderr) == (0, "", "")


@pytest.mark.parametrize("name", ROOM_DIRS)
def test_no_switch_when_one_of_its_directories_is_full(name):
    path = ROOM_DIRS[name]
    if name == "AGENT_UNIT":
        path = os.path.dirname(path)
    result = _room_for_switch(path)
    assert result.returncode == 1
    assert f"not enough room in {path} " in result.stdout


def test_the_download_is_capped_by_the_room_left_after_the_manifest():
    """300 MB are free before the manifest is read, FREE KB after."""
    result = _sh(
        "\n".join(
            [
                "STATE_DIR=/state BINARY_NAME=agent TARGET=1.2.3 TXN_DEADLINE=9",
                "DOWNLOAD_ROOM_KB=307200 DOWNLOAD_SPARE_KB=51200 TARBALL_CAP=524288000",
                "FREE=999999",
                "make_work_dir() { echo /work; }; now() { echo 1; }; log() { :; }",
                "remove_leftover_trees() { :; }; room_for_switch() { :; }",
                'valid_uint() { [ -n "$1" ]; }',
                "load_manifest() { FREE=310000; }",
                'df() { echo header; echo "fs 1 1 $FREE 1 /"; }',
                'check_artifact() { echo "cap=$3"; return 1; }',
                _function("fetch_and_stage"),
                "fetch_and_stage",
            ]
        )
    )
    assert result.stdout == f"cap={(310000 - 51200) * 1024}\n", result.stderr


def test_a_switch_that_met_a_full_disk_makes_room_before_it_puts_its_count_back():
    refused = _function("run_switch").split('if [ "$rs_rc" -eq 2 ]; then\n')[1]
    refused = refused.split("        return 1\n")[0]
    assert refused.index("discard_staged") < refused.index("forget_switch")
