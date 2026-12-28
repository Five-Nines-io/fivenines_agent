"""Which systems the shell is for: one list, that root's commands and the agent read."""

import os
import pathlib
import re
from types import SimpleNamespace

import pytest

from fivenines_agent.shell import systems

NAMED = {
    "Debian 12": 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nVERSION_ID="12"\n'
    "ID=debian\n",
    "Ubuntu 24.04": 'VERSION_ID="24.04"\nID=ubuntu\nID_LIKE=debian\n',
    "Ubuntu 26.04": 'VERSION_ID="26.04"\nID=ubuntu\nID_LIKE=debian\n',
}
OTHERS = {
    "debian 13": "ID=debian\nVERSION_ID='13'\n",
    "debian": "ID=debian\n",  # the next one, before it has a number
    "debian 120": 'ID=debian\nVERSION_ID="120"\n',
    "rocky 9.6": 'ID="rocky"\nID_LIKE="rhel centos fedora"\nVERSION_ID="9.6"\n',
    "almalinux 9.6": 'ID="almalinux"\nID_LIKE="rhel rocky"\nVERSION_ID="9.6"\n',
    "ubuntu 22.04": 'ID=ubuntu\nVERSION_ID="22.04"\n',
    "ubuntu 24.10": 'ID=ubuntu\nVERSION_ID="24.10"\n',
    "ubuntu 26.10": 'ID=ubuntu\nVERSION_ID="26.10"\n',
    "a system without a name": 'NAME="\u00e9"\n',
}


@pytest.fixture
def asks(tmp_path, monkeypatch):
    cgroup = tmp_path / "cgroup.controllers"
    cgroup.touch()
    kernel = SimpleNamespace(machine="x86_64", release="6.1.0-42-amd64")
    monkeypatch.setattr(os, "uname", lambda: kernel, raising=False)

    def asks(text):
        (tmp_path / "os-release").write_text(text, encoding="utf-8")
        paths = (str(tmp_path / "none"), str(tmp_path / "os-release"))
        return systems.unsupported(paths, str(cgroup))

    asks.cgroup, asks.kernel = cgroup, kernel
    return asks


def test_the_systems_of_the_list(asks):
    assert [called for _, _, called in systems.SYSTEMS] == list(NAMED)
    for asks.kernel.machine in ("x86_64", "aarch64"):
        for text in NAMED.values():
            assert asks(text) is None
    asks.kernel.machine = "riscv64"
    for text in NAMED.values():
        assert asks(text) == (
            "the shell is for x86_64 and aarch64 processors, and this one is riscv64"
        )
    asks.cgroup.unlink()
    for text in NAMED.values():
        assert "needs cgroup version 2" in asks(text)


@pytest.mark.parametrize("here", OTHERS)
def test_every_other_system_is_told_what_it_is(asks, here):
    assert asks(OTHERS[here]) == (
        "the shell is for Debian 12, Ubuntu 24.04 and Ubuntu 26.04, "
        f"and this is {here}"
    )


@pytest.mark.parametrize(
    "release, here",
    [
        ("6.8.12-18-pve", "Proxmox VE"),
        ("6.12.47+rpt-rpi-2712", "Raspberry Pi OS"),
        ("6.1.0-rpi7-rpi-v8", "Raspberry Pi OS"),
        ("6.8.12-pvetest", None),
        ("6.8.0-1040-raspi", None),  # Ubuntu's own, for the same computers
    ],
)
def test_one_that_calls_itself_debian_12(asks, release, here):
    asks.kernel.release = release
    said = asks(NAMED["Debian 12"])
    assert said == (
        here
        and "the shell is for Debian 12, Ubuntu 24.04 and Ubuntu 26.04, "
        f"and this is {here}"
    )


def test_a_system_that_says_nothing(asks, tmp_path):
    said = systems.unsupported((str(tmp_path / "none"),), str(asks.cgroup))
    assert said and said.endswith("this is a system without a name")


def test_only_what_opens_the_shell_asks():
    """`off`, `remove`, the cleaner and the end of a session never do: a machine that
    was upgraded has to be able to close what it opened."""
    here = pathlib.Path(systems.__file__).parent
    for word, wanted in (
        ("check_installation(", {"units", "commands", "people"}),
        ("unsupported(", {"systems", "units", "commands", "report"}),
    ):
        found = {p.stem for p in here.glob("*.py") if word in p.read_text("ascii")}
        assert found == wanted


def test_every_one_is_played():
    """GitHub has nothing for the first of these: it is played by hand."""
    root = pathlib.Path(__file__).parents[1]
    job = (root / ".github/workflows/build-release.yml").read_text(encoding="utf-8")
    job = job.split("\n  test-remote-shell-real:\n")[1].split("\n    steps:\n")[0]
    rows = re.findall(
        r"- \{runner: (\S+?)(-arm)?, processor: (\w+)(?:, machine: (\S+))?\}", job
    )
    assert len(rows) == job.count("- {")
    for runner, arm, processor, _ in rows:
        assert processor == ("arm64" if arm else "amd64") and "latest" not in runner
    played = {(machine or runner, arm) for runner, arm, _, machine in rows}
    assert played | {("debian-12", "-arm")} == {
        (f"{name}-{number}", arm)
        for name, number, _ in systems.SYSTEMS
        for arm in ("", "-arm")
    }
    assert len(systems.PROCESSORS) == 2
