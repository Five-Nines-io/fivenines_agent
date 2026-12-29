"""Which systems the shell is for: one list, that root's commands and the agent read."""

import os
import pathlib
import re
from types import SimpleNamespace

import pytest

from fivenines_agent.shell import systems

DEBIAN = 'PRETTY_NAME="Debian GNU/Linux"\nVERSION_ID="%s"\nID=debian\n'
NAMED = {
    "Debian 12": DEBIAN % 12,
    "Debian 13": DEBIAN % 13,
    "Ubuntu 22.04": 'VERSION_ID="22.04"\nID=ubuntu\nID_LIKE=debian\n',
    "Ubuntu 24.04": 'VERSION_ID="24.04"\nID=ubuntu\nID_LIKE=debian\n',
    "Ubuntu 26.04": 'VERSION_ID="26.04"\nID=ubuntu\nID_LIKE=debian\n',
}
# Proxmox VE keeps the os-release of the Debian it is made of.
PROXMOX = {"Proxmox VE 8": DEBIAN % 12, "Proxmox VE 9": DEBIAN % 13}
NOT_VE = "a Proxmox system that is not Proxmox VE"
FOR = (
    "the shell is for Debian 12, Debian 13, Ubuntu 22.04, Ubuntu 24.04, "
    "Ubuntu 26.04, Proxmox VE 8 and Proxmox VE 9, and this is "
)
FOR_ARM = (
    "the shell is for Debian 12, Debian 13, Ubuntu 22.04, Ubuntu 24.04 "
    "and Ubuntu 26.04, and this is "
)
OTHERS = {
    "debian 11": "ID=debian\nVERSION_ID='11'\n",
    "debian 14": 'ID=debian\nVERSION_ID="14"\n',
    "debian": "ID=debian\n",  # the next one, before it has a number
    "debian 120": 'ID=debian\nVERSION_ID="120"\n',
    "rocky 9.6": 'ID="rocky"\nID_LIKE="rhel centos fedora"\nVERSION_ID="9.6"\n',
    "almalinux 9.6": 'ID="almalinux"\nID_LIKE="rhel rocky"\nVERSION_ID="9.6"\n',
    "ubuntu 20.04": 'ID=ubuntu\nVERSION_ID="20.04"\n',
    "ubuntu 22.10": 'ID=ubuntu\nVERSION_ID="22.10"\n',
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
        return systems.unsupported(paths, str(cgroup), str(asks.pveversion))

    asks.cgroup, asks.kernel = cgroup, kernel
    asks.pveversion = tmp_path / "pveversion"  # not there: most have none
    return asks


def test_the_systems_of_the_list(asks):
    assert [called for *_, called in systems.SYSTEMS] == [*NAMED, *PROXMOX]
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
    assert asks(OTHERS[here]) == FOR + here
    asks.kernel.machine = "aarch64"  # no Proxmox VE is to be had there
    assert asks(OTHERS[here]) == FOR_ARM + here


@pytest.mark.parametrize("number", PROXMOX)
def test_proxmox_ve_is_told_by_its_kernel(asks, number):
    asks.pveversion.touch()
    assert asks(PROXMOX[number]) is None  # started on Debian's own
    for asks.kernel.release in ("6.8.12-18-pve", "6.17.4-1-pve"):
        assert asks(PROXMOX[number]) is None
    asks.cgroup.unlink()
    assert "needs cgroup version 2" in asks(PROXMOX[number])


@pytest.mark.parametrize("number", PROXMOX)
def test_proxmox_ve_is_for_x86_64_alone(asks, number):
    """Somebody's port to another processor: nobody opened a session on one."""
    asks.pveversion.touch()
    asks.kernel.release, asks.kernel.machine = "6.17.4-1-pve", "aarch64"
    said = "the shell is for x86_64 processors, and this one is aarch64"
    assert asks(PROXMOX[number]) == said


@pytest.mark.parametrize("text", [DEBIAN % 11, DEBIAN % 14, "", *NAMED.values()])
def test_a_proxmox_ve_of_another_number_is_refused_by_its_name(asks, text):
    asks.pveversion.touch()
    asks.kernel.release = "7.0.2-3-pve"
    said = asks(text)
    assert said == (None if text in PROXMOX.values() else FOR + "Proxmox VE")


@pytest.mark.parametrize("text", [DEBIAN % 11, *PROXMOX.values()])
def test_a_proxmox_system_that_is_not_proxmox_ve(asks, text):
    """Backup Server and Mail Gateway: the same Debian, the same kernel."""
    asks.kernel.release = "6.17.4-1-pve"
    assert asks(text) == FOR + NOT_VE
    asks.kernel.machine = "aarch64"
    assert asks(text) == FOR_ARM + NOT_VE


@pytest.mark.parametrize("number", ["12", "13"])
@pytest.mark.parametrize(
    "release, here",
    [
        ("6.12.47+rpt-rpi-2712", "Raspberry Pi OS"),
        ("6.1.0-rpi7-rpi-v8", "Raspberry Pi OS"),
        ("6.8.12-pvetest", None),
        ("6.8.0-1040-raspi", None),  # Ubuntu's own, for the same computers
    ],
)
def test_one_that_calls_itself_debian(asks, number, release, here):
    asks.kernel.release = release
    assert asks(DEBIAN % number) == (here and FOR + here)


def test_a_system_that_says_nothing(asks, tmp_path):
    none = str(tmp_path / "none")
    said = systems.unsupported((none,), str(asks.cgroup), none)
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
    """GitHub has nothing for Debian on aarch64, and Proxmox VE takes an hour to make:
    these are played by hand. Proxmox makes it for x86_64 alone."""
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
    assert played | {("debian-12", "-arm"), ("debian-13", "-arm")} == {
        (f"{name}-{number}", arm)
        for name, number, other, _ in systems.SYSTEMS
        for arm in ("", "-arm")
        if not other
    }
    assert len(systems.PROCESSORS) == 2
