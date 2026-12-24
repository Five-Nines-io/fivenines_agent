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


def _room_for_switch(full):
    """room_for_switch, with one directory on a full file system."""
    body = re.search(r"^room_for_switch\(\) \{\n.*?^\}\n", UPDATER, re.M | re.S)
    script = (
        "SWITCH_ROOM_KB=20480\nSWITCH_ROOM_INODES=100\n"
        + "".join(f"{name}={path}\n" for name, path in ROOM_DIRS.items())
        + 'log() { echo "$1"; }\n'
        + "valid_uint() { case $1 in '' | *[!0-9]*) return 1 ;; esac; }\n"
        + "stat() { echo '1000 1000'; }\n"
        + f'df() {{ a=999999; if [ "$2" = "{full}" ]; then a=0; fi; '
        + 'printf "h\\nfs 1 1 %s 1 /\\n" "$a"; }\n'
        + body.group(0)
        + "room_for_switch\n"
    )
    return subprocess.run(
        ["sh", "-c", script], capture_output=True, text=True, timeout=30
    )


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
