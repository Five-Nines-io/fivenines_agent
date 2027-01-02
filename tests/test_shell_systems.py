"""Which system this is, and what anybody can see that forbids the shell there."""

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
LATER = {
    "Rocky Linux 9": 'ID="rocky"\nID_LIKE="rhel centos fedora"\nVERSION_ID="9.9"\n',
    "AlmaLinux 9": 'ID="almalinux"\nVERSION_ID="9.9"\n',
    "Oracle Linux 9": 'ID="ol"\nVERSION_ID="9.8"\n',
    "CentOS Stream 9": 'ID="centos"\nVERSION_ID="9"\n',
    "Debian 11": DEBIAN % 11,
    "Rocky Linux 10": 'ID="rocky"\nID_LIKE="rhel centos fedora"\nVERSION_ID="10.3"\n',
    "Amazon Linux 2023": 'ID="amzn"\nID_LIKE="fedora"\nVERSION_ID="2023"\n',
    "Fedora 45": "ID=fedora\nVERSION_ID=45\n",
}
# These come with version 1 of the groups of processes.
OLDER = {
    "Rocky Linux 8": 'ID="rocky"\nID_LIKE="rhel centos fedora"\nVERSION_ID="8.10"\n',
    "Ubuntu 20.04": 'ID=ubuntu\nVERSION_ID="20.04"\n',
}
PROXMOX = {"Proxmox VE 8": DEBIAN % 12, "Proxmox VE 9": DEBIAN % 13}
OTHERS = {
    "arch": "ID=arch\n",
    "opensuse-tumbleweed 20261224": (
        'ID="opensuse-tumbleweed"\nVERSION_ID="20261224"\n'
    ),
    "debian 10": "ID=debian\nVERSION_ID='10'\n",
    "debian 14": 'ID=debian\nVERSION_ID="14"\n',
    "debian": "ID=debian\n",  # the next one, before it has a number
    "debian 120": 'ID=debian\nVERSION_ID="120"\n',
    "rocky 11.0": 'ID="rocky"\nID_LIKE="rhel centos fedora"\nVERSION_ID="11.0"\n',
    "rhel 9.6": 'ID="rhel"\nID_LIKE="fedora"\nVERSION_ID="9.6"\n',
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
        """Why not, when anybody can see it, else which one it is."""
        (tmp_path / "os-release").write_text(text, encoding="utf-8")
        paths = (str(tmp_path / "none"), str(tmp_path / "os-release"))
        pveversion = str(asks.pveversion)
        groups = (str(cgroup), str(asks.old))
        why = systems.unsupported(paths, groups, pveversion)
        return why or systems.which(paths, groups, pveversion)

    asks.cgroup, asks.kernel = cgroup, kernel
    asks.old = tmp_path / "pids"  # nor the groups of version 1
    asks.pveversion = tmp_path / "pveversion"  # not there: most have none
    return asks


def test_the_first_systems(asks):
    """People opened sessions there before a machine was asked anything."""
    assert [called for *_, called in systems.SYSTEMS] == [*NAMED, *PROXMOX]
    for asks.kernel.machine in ("x86_64", "aarch64"):
        for called, text in NAMED.items():
            here = asks(text)
            assert here.called == called and here.first and here.played
    asks.kernel.machine = "riscv64"
    for text in NAMED.values():
        assert asks(text) == (
            "the shell is for x86_64 and aarch64 processors, and this one is riscv64"
        )
    asks.cgroup.unlink()
    for text in NAMED.values():
        assert "nothing limits how many" in asks(text)


@pytest.mark.parametrize("here", OTHERS)
def test_every_other_system_is_asked(asks, here):
    for asks.kernel.machine in ("x86_64", "aarch64"):
        found = asks(OTHERS[here])
        assert found.called == here and not found.first and not found.played


def test_what_root_says_yes_to(asks):
    """A small update asks nothing again, and another system does. One whose number is
    a date has a newer one every day."""
    for text, kind in (
        ('ID="rocky"\nVERSION_ID="9.6"\n', "rocky 9"),
        ('ID="rocky"\nVERSION_ID="9.7"\n', "rocky 9"),
        ('ID="rocky"\nVERSION_ID="10.1"\n', "rocky 10"),
        (OTHERS["opensuse-tumbleweed 20261224"], "opensuse-tumbleweed"),
        ("ID=arch\n", "arch"),
        ("", "none"),
    ):
        assert asks(text).kind == kind


def test_the_systems_that_we_play_since(asks):
    """Root is not asked there, the machine still is. On another processor than the one
    we played them with, root is."""
    assert [called for *_, called in systems.PLAYED] == [*LATER]
    for asks.kernel.machine in ("x86_64", "aarch64"):
        for called, text in LATER.items():
            here, x86 = asks(text), asks.kernel.machine == "x86_64"
            assert here.played == x86 and (here.called == called) == x86
            assert not here.first
    assert systems.ours().startswith("Debian 12, Debian 13, Ubuntu 22.04, ")
    *most, last = *LATER, *OLDER
    assert systems.ours().endswith(f", {', '.join(most)} and {last}")


@pytest.mark.parametrize("number", PROXMOX)
def test_proxmox_ve_is_told_by_its_kernel(asks, number):
    asks.pveversion.touch()
    assert asks(PROXMOX[number]).first  # started on Debian's own
    for asks.kernel.release in ("6.8.12-18-pve", "6.17.4-1-pve"):
        assert asks(PROXMOX[number]).called == number and asks(PROXMOX[number]).first
    asks.kernel.machine = "aarch64"  # somebody's port
    here = asks(PROXMOX[number])
    assert here.called == "Proxmox VE" and not here.played
    asks.cgroup.unlink()
    assert "nothing limits how many" in asks(PROXMOX[number])


@pytest.mark.parametrize("text", [DEBIAN % 11, DEBIAN % 14, "", *NAMED.values()])
def test_a_proxmox_ve_of_another_number(asks, text):
    asks.pveversion.touch()
    asks.kernel.release = "7.0.2-3-pve"
    here = asks(text)
    assert here.first == (text in PROXMOX.values())
    assert here.first or here.called == "Proxmox VE" and "Proxmox VE" in here.kind


@pytest.mark.parametrize("text", [DEBIAN % 11, *PROXMOX.values()])
def test_a_proxmox_system_that_is_not_proxmox_ve(asks, text):
    """Backup Server and Mail Gateway: the same Debian, the same kernel."""
    asks.kernel.release = "6.17.4-1-pve"
    refused = "the shell is not for a Proxmox system that is not Proxmox VE"
    assert asks(text) == refused


@pytest.mark.parametrize("number", ["12", "13"])
@pytest.mark.parametrize(
    "release, other",
    [
        ("6.12.47+rpt-rpi-2712", "Raspberry Pi OS"),
        ("6.1.0-rpi7-rpi-v8", "Raspberry Pi OS"),
        ("6.8.12-pvetest", None),
        ("6.8.0-1040-raspi", None),  # Ubuntu's own, for the same computers
    ],
)
def test_one_that_calls_itself_debian(asks, number, release, other):
    asks.kernel.release = release
    here = asks(DEBIAN % number)
    assert here.first == (other is None)
    assert here.called == (other or f"Debian {number}")
    assert here.kind == f"{other or 'debian'} {number}"


def test_the_old_groups_of_processes(asks):
    """One that was played with a version is asked nothing of root with that one alone,
    and none of the first is one of them here."""
    assert [called for *_, called in systems.OLD_GROUPS] == [*OLDER]
    for called, text in OLDER.items():
        here = asks(text)
        assert here.called == called and not here.played and not here.first
    asks.cgroup.unlink()
    asks.old.mkdir()
    for asks.kernel.machine in ("x86_64", "aarch64"):
        for called, text in OLDER.items():
            here, x86 = asks(text), asks.kernel.machine == "x86_64"
            assert here.played == x86 and (here.called == called) == x86
            assert not here.first
    asks.kernel.machine = "x86_64"
    for called, text in {**NAMED, **LATER}.items():
        here = asks(text)
        assert here.called == called and not here.played and not here.first


def test_where_the_groups_of_processes_are():
    """What the kernel and systemd call them: one that is wrong here refuses every
    machine, or none."""
    assert systems.CGROUPS == (
        "/sys/fs/cgroup/cgroup.controllers",
        "/sys/fs/cgroup/pids",
    )


def test_a_system_that_says_nothing(asks, tmp_path):
    none = str(tmp_path / "none")
    assert (
        systems.which((none,), (none, none), none).called == "a system without a name"
    )


def test_only_what_opens_the_shell_asks():
    """`off`, `remove`, the cleaner and the end of a session never do: a machine that
    was upgraded has to be able to close what it opened."""
    here = pathlib.Path(systems.__file__).parent
    for word, wanted in (
        ("check_installation(", {"units", "commands", "people"}),
        (r"(?<!def _)unsupported\(", {"systems", "units", "report", "proof"}),
        ("why_not(machine)", {"units", "proof"}),
        ("why_closed(", {"proof", "report", "opening"}),
        ("settle(", {"root", "commands", "people"}),
    ):
        found = {
            p.stem
            for p in here.glob("*.py")
            if re.search(
                word if "\\" in word else re.escape(word), p.read_text("ascii")
            )
        }
        assert found == wanted, word


def test_every_one_is_played():
    """GitHub has nothing for Debian on aarch64, and Proxmox VE takes an hour to make:
    these are played by hand. Proxmox makes it for x86_64 alone."""
    root = pathlib.Path(__file__).parents[1]
    whole = (root / ".github/workflows/build-release.yml").read_text(encoding="utf-8")
    job = whole.split("\n  test-remote-shell-real:\n")[1].split("\n    steps:\n")[0]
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
    # Since: Rocky Linux 9 by the part `shell` of the SELinux job, those made from the
    # same sources by hand, and so Debian 11, Rocky
    # Linux 10, Amazon Linux 2023, Fedora 45, Rocky Linux 8 and Ubuntu 20.04.
    assert "part: [policy, updater-system, updater-user, shell]" in whole
    assert {(name, number) for name, number, *_ in systems.PLAYED} == {
        ("rocky", "9"),
        ("debian", "11"),
        ("rocky", "10"),
        ("amzn", "2023"),
        ("fedora", "45"),
        *((name, "9") for name in ("almalinux", "ol", "centos")),
    }
    assert len(systems.PROCESSORS) == 2
