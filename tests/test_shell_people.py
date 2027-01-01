"""`shell allow` and `shell remove`, with stand-ins for what changes accounts. The
real ones are in ci/remote_shell_real.py."""

import functools
import io
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

if sys.platform != "linux":
    pytest.skip("the remote shell is for Linux", allow_module_level=True)

import grp
import pwd

from fivenines_agent.shell import (
    accounts,
    commands,
    people,
    processes,
    root,
    settings,
    units,
)
from fivenines_agent.shell.files import Unusable
from fivenines_agent.shell.forms import fingerprint, write_key_line
from fivenines_agent.shell.machine import SUDO
from fivenines_agent.shell.places import Places
from tests import remote_shell_reference as reference
from tests.shell_machine import FakeMachine
from tests.shell_root import Systemd, content, types

TOOL = """#!/bin/sh
cd "$(dirname "$0")"
name=$(basename "$0")
echo "$name $*" >> said
[ -e "fails-$name" ] && { echo "no $name"; exit 1; }
[ ! -e "prints-$name" ] || cat "prints-$name"
"""
USERADD = """
[ "$1" = -D ] && { echo GROUP=100; echo "HOME=$(cd .. && pwd)/home"; exit; }
for user; do :; done
mkdir -p "../home/$user" && : > "../home/$user/.profile" && : > "made-$user"
"""
USERDEL = """
rm -f "made-$1"; : > "gone-$1"
"""
STOPPED = """import os, pathlib, signal, sys
here = pathlib.Path(__file__).parent
if sys.argv[1] == "-D":
    print(f"HOME={here.parent}/home")
    sys.exit()
for pid in (os.getpid(), os.getppid()):  # as a terminal does
    os.kill(pid, signal.SIGINT)
(here.parent / "home" / sys.argv[-1]).mkdir()
(here / f"made-{sys.argv[-1]}").touch()
with (here / "said").open("a") as f:
    print("useradd", *sys.argv[1:], file=f)
"""
SEB, ADA = (
    reference.point(key) for key in (reference.PASSKEY, reference.OTHER_PASSKEY)
)
NEW = reference.point(reference.fixed_key("a new passkey"))
# The fixtures have stand-ins.
RUNS_US, AS_ACCOUNT = accounts.runs_us, accounts.as_account
FREE_NUMBER = accounts.free_number
OLD = '"p256:'  # what somebody copies with a quote too many


def shown(point):
    return "SHA256:" + fingerprint(point)


class Accounts(dict):
    """`useradd` leaves a file, and the account is there."""

    def __init__(self, tools, **more):
        super().__init__(more)
        self.tools, self.gives = tools, os.getuid()

    def __getitem__(self, name):
        if (self.tools / f"made-{name}").exists():
            return self.gives
        if (self.tools / f"gone-{name}").exists():
            raise KeyError(name)
        return super().__getitem__(name)

    def __iter__(self):  # those that were there first
        return (one for one in self.keys() if not self._went(one))

    def _went(self, name):
        return any((self.tools / f"{how}-{name}").exists() for how in ("gone", "made"))


@pytest.fixture
def fake(tmp_path):
    return FakeMachine(tmp_path)


@pytest.fixture
def systemd(fake, monkeypatch):
    one = Systemd(fake, monkeypatch)
    for name in ("usermod", "visudo", "sudo", "loginctl", "groupdel"):
        one.tool(name, TOOL)
    one.tool("useradd", TOOL + USERADD)
    one.tool("userdel", TOOL + USERDEL)
    # Nobody but root can be another account.
    monkeypatch.setattr(accounts, "as_account", lambda _: units.Who(None, None, None))
    one.tool("restorecon", "#!/bin/sh\n")
    fake.accounts = Accounts(
        one.here, **{"root": 0, "fivenines": 990, "shell-seb": 1500, "shell-ada": 1501}
    )
    for name in ("home", "etc/sudoers.d"):
        os.mkdir(fake.path(name), 0o755)
    # Nobody but root can give a directory away: as `allow` has it before it is filled.
    for name in ("home/shell-seb", "home/shell-ada"):
        os.mkdir(fake.path(name), 0o700)
        fake.write(f"{name}/{accounts.UNFINISHED}", "")
    fake.write("etc/sudoers.d/fivenines-shell-ada", "a rule", 0o440)
    # Not the machine's own: GitHub's holds 800 MB, which `cp` may not end in time.
    os.mkdir(fake.path("skeleton"))
    for name in (".bashrc", ".profile"):
        fake.write(f"skeleton/{name}", "a start-up file")
    monkeypatch.setattr(accounts, "SKELETON", fake.path("skeleton"))
    # A home here is of who runs the tests, whom no account can have.
    monkeypatch.setattr(accounts, "free_number", lambda machine: os.getuid())
    fake.write("run/mounts", "36 35 98:0 / / rw - ext4 /dev/vda1 rw\n")
    return one


@pytest.fixture
def running(monkeypatch):
    """The processes of the account. NEVER the real ones: they would be killed."""
    there = set()
    monkeypatch.setattr(accounts, "end_those", lambda *_: not there)
    monkeypatch.setattr(accounts, "one_of", lambda _: min(there, default=None))
    monkeypatch.setattr(accounts, "runs_us", lambda account: False)
    return there


@pytest.fixture
def shell(fake, systemd, running, capsys, monkeypatch):
    before = signal.getsignal(signal.SIGHUP)
    yield types(fake, capsys, monkeypatch)
    signal.signal(signal.SIGHUP, before)


@pytest.fixture
def mine(fake, systemd):
    """The accounts belong to who runs the tests: a home is somebody's."""
    for name in ("home/shell-seb", "home/shell-ada"):
        os.unlink(fake.path(f"{name}/{accounts.UNFINISHED}"))
    object.__setattr__(fake.machine, "users", lambda: [])  # one number for both
    fake.accounts.update({name: os.getuid() for name in ("shell-seb", "shell-ada")})
    rows = f"shell-seb {os.getuid()}\nshell-ada {os.getuid()} sudo\n"
    fake.write("etc/shell/accounts", rows, 0o600)


def keys(fake):
    return content(fake, "etc/shell/authorized_keys").splitlines()


def made(fake):
    """The lines of `accounts`, without the number that each has."""
    rows = content(fake, "etc/shell/accounts").splitlines()
    assert all(re.match("[a-z-]+ [0-9]+( sudo)?$", row) for row in rows)
    return [re.sub(" [0-9]+", "", row) for row in rows]


# --- allow ----------------------------------------------------------------------------


def test_a_new_person(fake, systemd, shell):
    line = write_key_line(NEW, "eve")
    status, said = shell("allow", line, answers=["y"])
    assert status == 0, said
    assert f"Key:      {shown(NEW)}\n" in said and "Person:   eve\n" in said
    assert "Account:  shell-eve, a new one\nSudo:     no\n" in said
    assert "eve can enter" in said and "Code:" in said
    assert keys(fake)[-1] == line and made(fake)[-1] == "shell-eve"
    assert systemd.listens and not os.path.exists(fake.path("etc/shell/off"))
    [one] = [text for text in systemd.said if text.startswith("useradd --cr")]
    assert one.startswith(f"useradd --create-home --uid {os.getuid()} --user-group -K")
    for limit in ("UID_MIN", "UID_MAX", "GID_MIN", "GID_MAX"):
        assert f" -K{limit}=6" in one
    assert " --expiredate 2 " in one and one.endswith(" shell-eve")
    assert "--expiredate  " not in str(systemd.said)  # ssh never opens it
    assert os.stat(fake.path("home/shell-eve")).st_mode & 0o777 == 0o700
    assert not os.path.exists(fake.path("etc/sudoers.d/fivenines-shell-eve"))


def test_with_sudo(fake, systemd, shell):
    status, said = shell("allow", write_key_line(NEW, "eve"), "--sudo", "--yes")
    assert status == 0, said
    assert "Sudo:     yes: this person can do anything here, as root" in said
    assert made(fake)[-1] == "shell-eve sudo" and "/etc/sudoers must" not in said
    path = fake.path("etc/sudoers.d/fivenines-shell-eve")
    assert "\nshell-eve ALL=(ALL:ALL) NOPASSWD: ALL\n" in open(path).read()
    assert os.stat(path).st_mode & 0o777 == 0o440
    trial = f"visudo -cf {fake.path('etc/sudoers.d/.fivenines-shell-eve.trial')}"
    assert trial in systemd.said
    assert sorted(os.listdir(fake.path("etc/sudoers.d"))) == [
        "fivenines-shell-ada",
        "fivenines-shell-eve",
    ]


@pytest.mark.parametrize("name", ["eve", "seb", "ada"])
def test_a_rule_that_sudo_does_not_follow(fake, systemd, shell, mine, name):
    """It is asked as the account. The rule goes, and no key is written."""
    systemd.fails("sudo")
    status, said = shell("allow", write_key_line(NEW, name), "--sudo", "--yes")
    assert status == 1 and f"sudo refuses shell-{name} with its rule" in said, said
    assert "no sudo (/etc/sudoers must have the line `#includedir" in said
    kept = ["fivenines-shell-ada"] if name != "ada" else []
    assert os.listdir(fake.path("etc/sudoers.d")) == kept and len(keys(fake)) == 2
    assert ("without a key" in said) == (name == "eve")
    assert "sudo" not in "".join(made(fake)).replace("shell-ada sudo", "")
    assert systemd.said[-1] == f"usermod --expiredate 2 shell-{name}"


WARNS = """for file; do :; done
if grep -q pam_acct_mgmt -- "$file"; then echo "$file:2: unknown setting: 'pam_acct_mgmt'"
exit STATUS; fi
"""


@pytest.mark.parametrize("status_of", ["1", "0"])
def test_a_sudo_that_does_not_know_our_word(fake, systemd, shell, status_of):
    """It refuses the word, or only warns. The account can be opened by ssh then."""
    systemd.tool("visudo", TOOL + WARNS.replace("STATUS", status_of))
    line = write_key_line(NEW, "eve")
    status, said = shell("allow", line, "--sudo", answers=["n"])
    assert status == 1 and "so ssh can open this one too: with a key" in said
    assert "useradd --create" not in str(systemd.said)
    status, said = shell("allow", line, "--sudo", "--yes")
    assert status == 0 and "so ssh can open this one too" in said, said
    assert "does not close that, `" in said and "shell remove eve` does\n" in said
    rule = content(fake, "etc/sudoers.d/fivenines-shell-eve")
    assert "Defaults" not in rule and "\nshell-eve ALL=(ALL:ALL) NOPASSWD" in rule
    assert "usermod --expiredate  shell-eve" in systemd.said
    dates = "shell-seb:!::::::2:\nshell-ada:!::::::2:\nshell-eve:!:::::::\n"
    fake.write("etc/shadow", dates)
    said = shell("list")[1]
    assert "shell-eve can be opened by ssh too: `allow` let it, for its sudo" in said
    assert "fivenines_agent shell remove eve` does\n" in said and "usermod" not in said
    # Without sudo it is closed again, and what came in goes.
    [place] = sessions(fake, systemd, (NEW, "shell-eve"))
    status, said = shell("allow", line, "--no-sudo", "--yes")
    assert status == 0 and "can be opened by ssh today. This closes that" in said
    assert "Sessions ended: 1" in said
    assert systemd.said[-1] != "usermod --expiredate  shell-eve"
    assert "usermod --expiredate 2 shell-eve" in systemd.said


def test_an_account_that_ssh_can_open(fake, systemd, shell, monkeypatch):
    """Root changed its date."""
    fake.write("etc/shadow", "shell-seb:!::::::2:\nshell-ada:!:::::::\n")
    os.unlink(fake.path("etc/sudoers.d/fivenines-shell-ada"))
    fake.write("etc/sudoers.d/fivenines-shell-ada", "# !pam_acct_mgmt", 0o440)
    said = shell("list")[1]
    assert "shell-ada can be opened by ssh too: its date was changed" in said
    assert f"      {SUDO}usermod --expiredate 2 shell-ada\n" in said
    assert "shell-seb can be opened" not in said
    # It would end what types it.
    monkeypatch.setattr(accounts, "runs_us", lambda account: True)
    line = write_key_line(ADA, "ada")
    status, said = shell("allow", line, "--no-sudo", "--yes")
    assert status == 1 and "refused: this is typed in a login of shell-ada" in said


@pytest.mark.parametrize(
    "date, day", [("30000", "2052-02-20"), ("9" * 12, "the day 9")]
)
def test_an_end_that_root_wrote(fake, systemd, shell, date, day):
    """Until then ssh opens it, which root does not think."""
    fake.write("etc/shadow", f"shell-seb:!::::::{date}:\nshell-ada:!::::::2:\n")
    said = shell("list")[1]
    assert f"  shell-seb ends on {day}" in said and "until then ssh can open" in said
    assert "fivenines_agent shell remove seb\n" in said
    assert f"      {SUDO}usermod --expiredate 2 shell-seb\n" in said
    line = write_key_line(SEB, "seb")
    said = shell("allow", line, "--no-sudo", answers=["n"])[1]
    assert f"Date:     shell-seb ends on {day}" in said and "This takes that\n" in said
    assert "shell remove seb`\n" in said
    said = shell("allow", write_key_line(ADA, "ada"), "--sudo", answers=["n"])[1]
    assert "Date:" not in said


@pytest.mark.parametrize("date, ends", [("", True), ("2", False)])
def test_what_root_runs_when_sudo_is_taken_away(fake, systemd, shell, date, ends):
    """Where ssh opened the account, all ends now."""
    fake.write("etc/shadow", DATES.format(date))
    line = write_key_line(ADA, "ada")
    said = shell("allow", line, "--no-sudo", answers=["n"])[1]
    assert ("started as root by hand after a login (ssh). A" in said) == ends
    assert ("virtual machine or a service that it started goes" in said) == ends
    assert ("keeps what already runs as root" in said) != ends


@pytest.mark.parametrize("date", ["", "2"])
def test_one_key_of_two_where_ssh_is_open(fake, systemd, shell, date):
    fake.write("etc/shadow", DATES.format(date))
    rows = [write_key_line(key, "ada") for key in (ADA, NEW)]
    fake.write("etc/shell/authorized_keys", "\n".join(rows) + "\n")
    status, said = shell("remove", shown(NEW), "--yes")
    assert status == 0 and "What was left in shell-ada with that key stays" in said
    assert ("ssh is an open door of shell-ada" in said) == (not date)


def test_a_machine_that_gives_our_numbers(fake, systemd, shell, monkeypatch):
    monkeypatch.setattr(accounts, "free_number", FREE_NUMBER)
    text = "# UID_MAX 1\nUID_MIN\nUID_MAX\t60000\nGID_MAX 4294967294\n"
    fake.write("etc/login.defs", text)
    status, said = shell("allow", write_key_line(NEW, "eve"), answers=[])
    assert status == 1 and "login.defs has GID_MAX 4294967294: `useradd` would" in said
    assert "useradd --create" not in str(systemd.said)


def test_a_group_without_its_account(fake, systemd, shell, monkeypatch):
    monkeypatch.setattr(accounts.grp, "getgrnam", {"shell-eve": 1}.__getitem__)
    status, said = shell("allow", write_key_line(NEW, "eve"), answers=[])
    assert status == 1 and "without its account: `groupdel shell-eve`" in said


def test_as_whom_sudo_is_asked():
    me = pwd.getpwuid(os.getuid())
    who = AS_ACCOUNT(me)
    assert who[:2] == (me.pw_uid, me.pw_gid) and me.pw_gid in who.groups


def test_a_command_with_a_terminal(monkeypatch):
    nobody = units.Who(None, None, None)
    look = "import os, sys; os.close(os.open('/dev/tty', os.O_RDWR)); print('it has')"
    assert units.run_with_terminal(sys.executable, "-c", look, who=nobody) == (
        *(0, "it has"),
    )
    monkeypatch.setitem(units.ENVIRONMENT, "PATH", "/nowhere")
    status, said = units.run_with_terminal("sudo", who=nobody)
    assert status == 127 and said.startswith("sudo: ")


def test_a_rule_that_sudo_refuses(fake, systemd, shell, monkeypatch):
    monkeypatch.setattr(accounts, "can_have_sudo", lambda machine: True)
    systemd.fails("visudo")
    status, said = shell("allow", write_key_line(NEW, "eve"), "--sudo", "--yes")
    assert status == 1 and "no visudo" in said
    assert os.listdir(fake.path("etc/sudoers.d")) == ["fivenines-shell-ada"]
    assert len(keys(fake)) == 2  # nobody enters


def test_no_sudo_on_this_machine(fake, systemd, shell):
    systemd.fails("visudo")
    status, said = shell("allow", write_key_line(NEW, "eve"), "--sudo", "--yes")
    assert status == 1 and "sudo is not installed here: install it, or" in said
    assert "useradd --create" not in str(systemd.said)


def test_a_sudo_that_does_not_answer_in_time(fake, systemd, shell, monkeypatch):
    """A Raspberry Pi whose card is busy: sudo is there, whatever that took."""
    systemd.tool("visudo", "#!/bin/sh\nexec sleep 5\n")
    monkeypatch.setattr(accounts, "run", functools.partial(units.run, limit=0.2))
    status, said = shell("allow", write_key_line(NEW, "eve"), "--sudo", "--yes")
    assert status == 1 and "visudo did not answer in 0 seconds: type the same" in said
    assert "not installed" not in said and len(keys(fake)) == 2
    assert "useradd --create" not in str(systemd.said)


def test_a_rule_that_sudo_is_too_slow_for(fake, systemd, shell, monkeypatch):
    """Taken back as one that it refuses, and root is not sent to look for a mistake."""
    systemd.tool("sudo", "#!/bin/sh\nexec sleep 5\n")
    monkeypatch.setattr(units, "RUN_LIMIT", 0.5)
    status, said = shell("allow", write_key_line(NEW, "eve"), "--sudo", "--yes")
    assert status == 1 and "setsid did not answer" not in said
    assert "sudo did not answer in 0 seconds, and the rule of shell-eve is" in said
    assert "includedir" not in said and len(keys(fake)) == 2
    assert os.listdir(fake.path("etc/sudoers.d")) == ["fivenines-shell-ada"]


def test_the_number_of_a_new_account(fake, systemd, monkeypatch):
    """No process has it, in a container either, no account and no group has it, no
    range has it, and `allow` never gave it."""
    first = accounts.NUMBERS[0]
    monkeypatch.setattr(accounts, "NUMBERS", accounts.NUMBERS[:7])
    monkeypatch.setattr(accounts, "numbers_in_use", lambda: {1000, first})
    names = {first + 1: "somebody"}
    groups = {first + 2: "some group"}
    monkeypatch.setattr(accounts.pwd, "getpwuid", names.__getitem__)
    monkeypatch.setattr(accounts.grp, "getgrgid", groups.__getitem__)
    fake.write("etc/subuid", f"somebody:{first + 5}:1\n")
    os.mkdir(fake.path(f"home/shell-bob.{first + 6}"))
    fake.write("etc/shell/accounts", f"shell-seb {first + 3}\n", 0o600)
    assert {FREE_NUMBER(fake.machine) for _ in range(9)} == {first + 4}
    fake.write("etc/shell/accounts", "shell-seb 1500\nshell-ada\n", 0o600)
    found = {FREE_NUMBER(fake.machine) for _ in range(99)}
    assert found == {first + 3, first + 4}
    names[first + 3], names[first + 4] = "somebody else", "and another one"
    with pytest.raises(Unusable, match="no number is left .*: 60706 to 60712 are"):
        FREE_NUMBER(fake.machine)


def test_a_number_is_never_given_twice(fake, systemd, monkeypatch):
    """Root deletes an account, and its name comes back: the number that it had, and the
    files that have it, are nobody's."""
    monkeypatch.setattr(accounts, "numbers_in_use", set)
    given = []
    monkeypatch.setattr(accounts, "NUMBERS", accounts.NUMBERS[:5])
    for user in ("shell-eve", "shell-eve", "shell-bob", "shell-eve", "shell-kim"):
        given.append(FREE_NUMBER(fake.machine))
        accounts.write_accounts(fake.machine, user, given[-1], False)
    assert sorted(given) == list(accounts.NUMBERS)
    rows = content(fake, "etc/shell/accounts").splitlines()
    assert rows[2:4] == [f"shell-eve {given[0]}", f"shell-eve {given[1]}"]


def test_an_installer_at_work(fake, systemd, shell, monkeypatch):
    """Before the questions, and again after them. `remove` and `off` go on: the
    uninstaller has the lock while it runs `off`."""
    monkeypatch.setattr(root, "INSTALLER_LIMIT", 0.3)
    path = fake.machine.setup_lock
    line = write_key_line(NEW, "eve")
    os.unlink(fake.path("etc/shell/machine_key"))  # so that `on` asks too
    questions = {"on": ["on", "--name", "web-2"], "allow": ["allow", line]}

    def comes():
        os.symlink(str(os.getpid()), path)
        return "y"

    for words in questions.values():
        if words[0] == "allow":
            fake.write("etc/shell/authorized_keys", "")
        status, said = shell(*words, answers=[comes])
        assert status == 1 and "an uninstaller is at work (process" in said, said
        status, said = shell(*words, answers=[])
        assert status == 1 and "is at work (process" in said and "y/N" not in said
        os.unlink(path)
    assert "useradd --create" not in str(systemd.said) and not systemd.listens
    assert not os.path.exists(fake.path("etc/shell/machine_key"))
    comes()
    assert shell("list")[0] == 3 and shell("off")[0] == 0
    assert shell("remove", "seb", "--yes")[0] == 0


@pytest.mark.parametrize("word", ["allow", "on"])
@pytest.mark.parametrize("ends", ["as it was", "in another release", "uninstalled"])
def test_an_installer_that_ends(fake, systemd, shell, monkeypatch, ends, word):
    """Typed right after an update, both wait for the updater's first run. Not with
    our own lock: an uninstaller runs `off`, which needs it."""
    path = fake.machine.setup_lock
    os.symlink(str(os.getpid()), path)
    real = time.sleep

    def pauses(seconds):
        if not os.path.islink(path):
            return real(seconds)  # of the steps that come after
        with root.alone(fake.machine):
            pass
        os.unlink(path)
        if ends != "as it was":
            os.unlink(fake.machine.program)
        if ends == "in another release":
            fake.write(os.path.relpath(fake.machine.program, fake.top), "", 0o755)

    monkeypatch.setattr(time, "sleep", pauses)
    given = [write_key_line(NEW, "eve"), "--yes"] if word == "allow" else []
    status, said = shell(word, *given)
    assert said.count("waiting for its end, 30 seconds at most.") == 1
    assert status == (0 if ends == "as it was" else 1), said
    assert ("updated meanwhile: type the command again" in said) == bool(status)


def test_a_release_put_in_place_as_the_wait_begins(fake, systemd, shell, monkeypatch):
    """The one that is live before the first look is the one that this command is of."""
    os.symlink(str(os.getpid()), fake.machine.setup_lock)

    def looks(machine):
        monkeypatch.setattr(root, "check_installer", real)
        os.unlink(machine.program)
        fake.write(os.path.relpath(machine.program, fake.top), "", 0o755)
        os.unlink(machine.setup_lock)
        raise root.Refusal("an update is at work")

    real = root.check_installer
    monkeypatch.setattr(root, "check_installer", looks)
    status, said = shell("on")
    assert status == 1 and "updated meanwhile: type the command again" in said
    assert not systemd.listens


@pytest.mark.parametrize("holds", ["4194305", "somebody", "\u0663", "a directory"])
def test_a_lock_that_no_installer_holds(fake, systemd, shell, holds):
    path = fake.machine.setup_lock
    if holds == "a directory":
        os.mkdir(path)
    else:
        os.symlink(holds, path)
    assert shell("allow", write_key_line(NEW, "eve"), "--yes")[0] == 0


def test_homes_on_another_volume(fake, systemd, shell):
    """/home is a link of root. The person can have a home, and it can be deleted."""
    os.mkdir(fake.path("srv"), 0o755)
    os.rename(fake.path("home"), fake.path("srv/home"))
    os.symlink("srv/home", fake.path("home"))
    line = write_key_line(NEW, "eve")
    status, said = shell("allow", line, "--yes")
    assert status == 0, said
    assert os.stat(fake.path("srv/home/shell-eve")).st_mode & 0o777 == 0o700
    assert shell("remove", "eve", "--purge", "--yes")[0] == 0
    assert "shell-eve" not in os.listdir(fake.path("srv/home"))
    assert os.path.islink(fake.path("home"))


def test_homes_where_others_can_write(fake, systemd, shell):
    """It is said before anything is made."""
    os.chmod(fake.path("home"), 0o777)
    status, said = shell("allow", write_key_line(NEW, "eve"), answers=[])
    assert status == 1 and "home can be changed by others than root: give" in said
    assert "useradd --create" not in str(systemd.said) and len(made(fake)) == 2


def test_the_numbers_that_processes_have(monkeypatch):
    seen = processes.numbers_in_use()
    assert {os.getuid(), os.getgid(), *os.getgroups()} <= seen
    monkeypatch.setattr(processes, "_numbers", lambda: {os.getpid(), 4_194_305})
    ours = {os.getuid(), os.getgid(), *os.getgroups()}
    assert processes.numbers_in_use() == ours  # and one that ended


def test_a_policy_that_does_not_know_the_domain(fake, systemd, shell, monkeypatch):
    """As `on`: "eve can enter" would not be true."""

    def unknown(machine):
        raise Unusable("the policy does not know the domain")

    monkeypatch.setattr(units, "check_domain", unknown)
    for words in (("allow", write_key_line(NEW, "eve"), "--yes"), ("on",)):
        status, said = shell(*words)
        assert status == 1 and "error: the policy does not know the domain" in said
    assert len(keys(fake)) == 2 and "useradd" not in str(systemd.said)


@pytest.mark.parametrize("how", ["ctrl-c", "a full disk", "killed"])
def test_allow_that_is_stopped_goes_on(fake, systemd, shell, monkeypatch, how):
    """The account is there, and it is known as ours."""
    line = write_key_line(NEW, "eve")
    if how == "ctrl-c":  # the tool gets it too, and must end its work
        systemd.tool("useradd", f"#!{sys.executable}\n{STOPPED}")
        status, said = shell("allow", line, "--yes")
        assert status == 1 and "stopped before its end: type the same" in said
        systemd.tool("useradd", TOOL + USERADD)
    else:
        why = {"a full disk": Unusable("the disk is full"), "killed": SystemExit(9)}
        with monkeypatch.context() as patch:
            patch.setattr(accounts, "close_home", lambda *_: raises(why[how]))
            if how == "killed":
                with pytest.raises(SystemExit):
                    shell("allow", line, "--yes")
            else:
                assert "the disk is full" in shell("allow", line, "--yes")[1]
    assert (systemd.here / "made-shell-eve").exists() and len(keys(fake)) == 2
    assert made(fake)[-1] == "shell-eve"
    assert signal.pthread_sigmask(signal.SIG_BLOCK, ()) == set()
    assert signal.getsignal(signal.SIGHUP) == signal.SIG_IGN  # after the yes
    # It had no key: it is closed, and another one is made.
    status, said = shell("allow", line, "--yes")
    assert status == 0 and "eve can enter" in said, said
    assert "The one that is there has no key, and is closed first" in said
    done = [one.split()[0] for one in systemd.said if "shell-eve" in one]
    assert done.count("useradd") == 2 and done.count("userdel") == 1
    assert systemd.said.index("userdel shell-eve") > 1
    assert f"shell-eve.{os.getuid()}/shell-eve, for root alone" in said


def test_an_account_without_a_key_that_does_not_close(fake, systemd, shell, running):
    """Nobody comes in with what it holds, by another key either."""
    fake.write("etc/shell/authorized_keys", "")
    running.add(1)
    line = write_key_line(NEW, "seb")
    status, said = shell("allow", line, "--yes")
    assert status == 1 and "is not closed: process 1 of shell-seb does not end" in said
    assert "then type the same command again" in said and keys(fake) == []
    assert "useradd --create" not in str(systemd.said)
    running.clear()
    status, said = shell("allow", line, "--sudo", "--yes")
    assert status == 0 and "what is already in this account" not in said, said
    assert "home/shell-seb.1500/shell-seb, for root alone" in said
    assert os.listdir(fake.path("home/shell-seb")) == [".profile"]
    assert made(fake) == ["shell-seb", "shell-ada sudo", "shell-seb sudo"]


def raises(error):
    raise error


def test_an_account_that_gets_another_number(fake, systemd, shell, monkeypatch):
    monkeypatch.setattr(accounts, "free_number", lambda machine: 53_170)
    status, said = shell("allow", write_key_line(NEW, "eve"), "--yes")
    assert status == 1 and "is not there after `useradd`" in said


@pytest.mark.parametrize("written", [True, False])
def test_the_name_of_the_model(fake, systemd, shell, written):
    """On a copy, `config` is the one of the machine it was copied from."""
    if written:
        fake.write("etc/shell/config", fake.config(name="db-7"))
    fake.write("etc/machine-id", "5a" * 16 + "\n")
    for name in ("shell-seb", "shell-ada"):
        del fake.accounts[name]
    line = write_key_line(NEW, "eve")
    status, said = shell("allow", line, "--yes")
    assert status == 0 and ("db-7 is written in" in said) == written, said
    assert ("shell on --name NAME`" in said) == written
    assert "is written in" not in shell("allow", line, "--yes")[1]  # its own by now


def test_the_name_that_root_gave_a_new_machine(fake, systemd, shell):
    fake.write("etc/shell/config", fake.config(name="db-7"))
    for name in ("authorized_keys", "accounts", "machine_key"):
        os.unlink(fake.path(f"etc/shell/{name}"))
    status, said = shell("allow", write_key_line(NEW, "eve"), "--yes")
    assert status == 0 and "is written in" not in said


def test_what_is_no_key(fake, systemd, shell):
    for text in ("", "p256:AAAA seb", OLD + "x", write_key_line(NEW, "eve") + "\nx y"):
        status, said = shell("allow", text, "--yes")
        assert status == 1 and "this is no key" in said
    assert len(keys(fake)) == 2


def test_nothing_without_an_answer(fake, systemd, shell):
    line = write_key_line(NEW, "eve")
    for more in ({}, {"answers": ["n"]}, {"answers": [""]}):
        status, said = shell("allow", line, **more)
        assert status == 1 and "refused" in said
    assert len(keys(fake)) == 2 and len(made(fake)) == 2
    assert not systemd.listens


def test_the_first_key_of_a_machine(fake, systemd, shell):
    for name in ("authorized_keys", "accounts", "machine_key"):
        os.unlink(fake.path(f"etc/shell/{name}"))
    status, said = shell("allow", write_key_line(NEW, "eve"), "--yes")
    assert status == 0, said
    assert keys(fake) == [write_key_line(NEW, "eve")] and made(fake) == ["shell-eve"]
    assert not settings.read_identity(fake.machine)[1]  # it is of this machine


@pytest.mark.parametrize("copied", [True, False])
def test_a_new_key_when_others_are_there(fake, systemd, shell, copied):
    """Those of the model. When one can enter, `on` shows them all and asks."""
    if copied:
        fake.write("etc/machine-id", "5a" * 16 + "\n")
    else:
        os.unlink(fake.path("etc/shell/machine_key"))
    line = write_key_line(NEW, "eve")
    status, said = shell("allow", line, "--yes")
    assert status == 1 and "needs a new key" in said and "shell on` first" in said
    # When none can, `on` refuses, and this is the way.
    for name in ("shell-seb", "shell-ada"):
        del fake.accounts[name]
    assert shell("on", "--yes", "--name", "web-2")[0] == 1
    status, said = shell("allow", line, answers=["y"])
    assert status == 0 and said.count("cannot enter: ") == 2, said
    assert said.index("gets a new key") < said.index("may it enter?")
    assert settings.read_identity(fake.machine)[1] is None and systemd.listens
    assert "This machine gets" not in shell("allow", line, "--yes")[1]


def test_allow_while_off_comes(fake, systemd, shell, monkeypatch):
    monkeypatch.setattr(commands, "BUSY_LIMIT", 0.1)

    def meanwhile():
        assert commands.off(fake.machine, None) == 1
        return "y"

    status, said = shell("allow", write_key_line(NEW, "eve"), answers=[meanwhile])
    assert status == 1 and "the shell was turned off meanwhile" in said
    assert len(keys(fake)) == 2 and not systemd.listens
    assert "useradd --create" not in str(systemd.said)


def uninstalled(fake, kept):
    for name in os.listdir(fake.path("etc/shell")):
        if not (kept and name == "accounts"):
            os.unlink(fake.path(f"etc/shell/{name}"))
    if not kept:
        os.rmdir(fake.path("etc/shell"))


def released(fake, name):
    """Another file at the end of the link, as an update leaves it."""
    fake.write(f"opt/{name}", "a program", 0o755)
    os.unlink(fake.path("opt/fivenines_agent"))
    os.symlink(name, fake.path("opt/fivenines_agent"))


def gone(fake):
    """All that the uninstaller takes away."""
    uninstalled(fake, False)
    os.unlink(fake.path("opt/fivenines_agent"))
    shutil.rmtree(fake.path("opt/release"))


def replaced(fake):
    gone(fake)
    fake.write("opt/fivenines_agent", "the program", 0o755)


@pytest.mark.parametrize("there", [True, False])
@pytest.mark.parametrize(
    "comes", [gone, replaced, lambda fake: released(fake, "another")]
)
def test_the_agent_goes_while_a_question_stands(fake, systemd, shell, comes, there):
    """The yes was for the agent of then: no account and no key without one."""
    if not there:  # then the first thing would be the key of the machine
        os.unlink(fake.path("etc/shell/machine_key"))
        os.unlink(fake.path("etc/shell/authorized_keys"))
    before = {}

    def meanwhile():
        comes(fake)
        before.update({root: names for root, _, names in os.walk(fake.top)})
        return "y"

    status, said = shell("allow", write_key_line(NEW, "eve"), answers=[meanwhile])
    assert status == 1 and "refused: the agent was uninstalled or updated" in said, said
    assert before == {root: names for root, _, names in os.walk(fake.top)}
    assert "useradd --create" not in str(systemd.said) and not systemd.listens


COMES = {  # while `allow` makes the account
    "off": (lambda fake: commands.off(fake.machine, None), "was turned off meanwhile"),
    "at work": (
        lambda fake: os.symlink(str(os.getpid()), fake.machine.setup_lock),
        "an uninstaller is at work (process",
    ),
    "ended": (lambda fake: uninstalled(fake, True), "was uninstalled meanwhile"),
    "all gone": (lambda fake: uninstalled(fake, False), "was uninstalled meanwhile"),
}


@pytest.mark.parametrize("during", ["close_home", "give_sudo"])
@pytest.mark.parametrize("what", COMES)
def test_allow_looks_again(fake, systemd, shell, monkeypatch, what, during):
    """Before the rule of sudo, and before the key: each can come long after the yes."""
    monkeypatch.setattr(commands, "BUSY_LIMIT", 0.1)
    comes, said_so = COMES[what]
    real = getattr(accounts, during)
    # Of an account that root deleted: this one never had it.
    fake.write("etc/sudoers.d/fivenines-shell-eve", "a rule", 0o440)

    def meanwhile(*given):
        real(*given)
        rule = os.path.exists(fake.path("etc/sudoers.d/fivenines-shell-eve"))
        assert rule == (during == "give_sudo")
        comes(fake)

    monkeypatch.setattr(accounts, during, meanwhile)
    line = write_key_line(NEW, "eve")
    status, said = shell("allow", line, "--sudo", "--yes")
    assert status == 1 and said_so in said and "refused" not in said, said
    assert "The account shell-eve is there, without a key. Type the same" in said
    assert "`shell remove eve`" in said.replace(root.LINK, "shell")
    assert "`userdel -r shell-eve`" in said and not systemd.listens
    assert os.listdir(fake.path("etc/sudoers.d")) == ["fivenines-shell-ada"]
    if "uninstalled" in said_so:
        assert not os.path.exists(fake.path("etc/shell/authorized_keys"))
        return
    assert len(keys(fake)) == 2
    monkeypatch.setattr(accounts, during, real)
    if what == "at work":
        os.unlink(fake.machine.setup_lock)
    assert shell("allow", line, "--sudo", "--yes")[0] == 0 and len(keys(fake)) == 3
    assert systemd.listens == (what != "off")


@pytest.mark.parametrize("name", ["seb", "ada"])
def test_off_comes_for_one_who_has_a_key(fake, systemd, shell, mine, monkeypatch, name):
    """What this command gave goes; what was there before it stays."""
    monkeypatch.setattr(commands, "BUSY_LIMIT", 0.1)
    real = accounts.give_sudo

    def meanwhile(*given):
        real(*given)
        commands.off(fake.machine, None)

    monkeypatch.setattr(accounts, "give_sudo", meanwhile)
    status, said = shell("allow", write_key_line(NEW, name), "--sudo", "--yes")
    assert status == 1 and f"The keys of {name} are as they were: type" in said, said
    assert "without a key" not in said and "userdel" not in said
    assert len(keys(fake)) == 2
    assert os.listdir(fake.path("etc/sudoers.d")) == ["fivenines-shell-ada"]


def test_off_stays_off(fake, systemd, shell):
    fake.write("etc/shell/off", "")
    status, said = shell("allow", write_key_line(NEW, "eve"), "--yes")
    assert status == 0 and "The shell is off" in said
    assert not systemd.listens and len(keys(fake)) == 3


def test_a_second_key_and_the_same_one_again(fake, systemd, shell, mine):
    status, said = shell("allow", write_key_line(NEW, "seb"), "--yes")
    assert status == 0, said
    assert f"seb has another key, for the same account: {shown(SEB)}" in said
    assert "what is already in this account" not in said
    assert "Account:  shell-seb\n" in said and "useradd" not in str(systemd.said)
    assert len(keys(fake)) == 3
    assert shell("allow", write_key_line(NEW, "seb"), "--yes")[0] == 0
    assert len(keys(fake)) == 3 and made(fake) == ["shell-seb", "shell-ada sudo"]


def test_a_key_that_is_somebody_elses(fake, systemd, shell):
    status, said = shell("allow", write_key_line(SEB, "ada"), "--yes")
    assert status == 1 and "as the key of seb" in said
    fake.write("etc/shell/authorized_keys", f"{write_key_line(SEB, 'seb')}\n" * 2)
    status, said = shell("allow", write_key_line(SEB, "seb"), "--yes")
    assert status == 1 and "2 times: take the others away" in said


def test_the_most_keys(fake, systemd, shell, monkeypatch):
    monkeypatch.setattr("fivenines_agent.shell.people.KEYS_MAX", 2)
    status, said = shell("allow", write_key_line(NEW, "eve"), "--yes")
    assert status == 1 and "2 keys are the most" in said


def test_sudo_is_said_again(fake, systemd, shell, mine):
    line = write_key_line(ADA, "ada")
    status, said = shell("allow", line, "--yes")
    assert status == 1 and "say --sudo or --no-sudo" in said
    status, said = shell("allow", line, answers=["yes"])
    assert status == 0 and "has it today, this takes it away" in said
    assert made(fake) == ["shell-seb", "shell-ada"]
    assert os.listdir(fake.path("etc/sudoers.d")) == []
    assert shell("allow", line, "--sudo", "--yes")[0] == 0
    assert made(fake) == ["shell-seb", "shell-ada sudo"]
    assert shell("allow", line, "--no-sudo", "--yes")[0] == 0
    assert made(fake) == ["shell-seb", "shell-ada"]
    assert shell("allow", line, "--sudo", "--no-sudo")[0] == 2


def test_an_account_that_was_closed(fake, systemd, shell, mine):
    fake.write("etc/shadow", "shell-seb:!:19000:0:99999:7::1:\n")
    status, said = shell("allow", write_key_line(SEB, "seb"), "--yes")
    assert status == 0 and "which was closed: this opens it again" in said


def test_an_account_that_allow_did_not_make(fake, systemd, shell):
    fake.accounts["shell-eve"] = 1700
    status, said = shell("allow", write_key_line(NEW, "eve"), "--yes")
    assert status == 1 and "it is not touched" in said
    assert "`userdel -r shell-eve`" in said


@pytest.mark.parametrize("number", [0, 990])
def test_an_account_with_the_number_of_another(fake, systemd, shell, number):
    fake.accounts["shell-seb"] = number
    status, said = shell("allow", write_key_line(SEB, "seb"), "--yes")
    assert status == 1 and f"the number of another account: {number}" in said
    # The key goes, and the account of somebody else stays as it is.
    status, said = shell("remove", "seb", "--yes")
    assert status == 0 and "Account:" not in said and len(keys(fake)) == 1
    assert "usermod" not in str(systemd.said)
    fake.write("etc/shell/accounts", f"shell-seb {number}\n", 0o600)
    fake.write("etc/shell/authorized_keys", write_key_line(SEB, "seb") + "\n")
    # Ours, and root gave its number to somebody else since: the rights go all the same.
    fake.write("etc/sudoers.d/fivenines-shell-seb", "ALL")
    for _ in range(2):  # typed again, it says the same until that is changed
        status, said = shell("remove", "seb", "--yes")
        assert status == 1 and said.count(f"the number of another account: {number}")
        assert "`userdel`" in said.split("Account:")[1].splitlines()[0]
        assert typed(said) == ["remove", "seb"]
        assert keys(fake) == []
        assert os.listdir(fake.path("etc/sudoers.d")) == ["fivenines-shell-ada"]
        assert "usermod" not in str(systemd.said) and "userdel" not in systemd.said


def test_an_agent_that_is_as_good_as_root(fake, systemd, shell):
    fake.groups = {"docker", "fivenines", "disk"}
    said = shell("allow", write_key_line(NEW, "eve"), "--yes")[1]
    assert "group disk, which is as good as root" in said and "group docker" in said


def test_a_home_that_was_deleted(fake, systemd, shell, mine):
    os.rmdir(fake.path("home/shell-seb"))
    status, said = shell("allow", write_key_line(SEB, "seb"), "--yes")
    assert status == 0, said
    there = os.stat(fake.path("home/shell-seb"))
    assert there.st_mode & 0o777 == 0o700 and there.st_uid == os.getuid()


@pytest.mark.parametrize("step", ["cp", "restorecon", "chown", "fchown"])
def test_an_allow_that_was_stopped_while_it_made_the_home_again(
    fake, systemd, mine, monkeypatch, step
):
    """The home is root's until it is whole, and the same command goes on with it."""
    home = fake.path("home/shell-seb")
    account = accounts.find(fake.machine, "shell-seb")
    os.rmdir(home)
    given = []

    def stops_at(command, *rest, real):
        # The home itself is given at the very end, and not by its name.
        assert command != "chown" or home not in rest
        if command == step:
            raise KeyboardInterrupt
        return real(command, *rest)

    with monkeypatch.context() as patch:
        for name in ("run", "must"):
            now = functools.partial(stops_at, real=getattr(accounts, name))
            patch.setattr(accounts, name, now)
        patch.setattr(os, "fchown", lambda *_: stops_at("fchown", real=given.append))
        with pytest.raises(KeyboardInterrupt):
            accounts.close_home(fake.machine, account)
    monkeypatch.setattr(os, "fchown", lambda *to: given.append(to[1:]))
    accounts.close_home(fake.machine, account)
    assert given == [(account.pw_uid, account.pw_gid)]
    assert sorted(os.listdir(home)) == [".bashrc", ".profile"]


def test_a_home_on_btrfs_is_given_whole(fake, systemd, mine, monkeypatch):
    """There, who has a directory open reads what was in it when it was opened."""
    home = fake.path("home/shell-seb")
    os.rmdir(home)
    must, listdir, old, given = accounts.must, os.listdir, set(), []

    def does(command, *rest):
        if command == "cp":
            fds = listdir("/proc/self/fd")  # the one that reads them is closed by now
            old.update(int(fd) for fd in fds if os.path.isdir(f"/proc/self/fd/{fd}"))
        if command == "chown":
            given.extend(rest[3:])
        return must(command, *rest)

    monkeypatch.setattr(accounts, "must", does)
    monkeypatch.setattr(os, "listdir", lambda at=".": [] if at in old else listdir(at))
    monkeypatch.setattr(os, "fchown", lambda *_: None)
    accounts.close_home(fake.machine, accounts.find(fake.machine, "shell-seb"))
    names = {os.path.basename(path) for path in given}
    assert names == {".bashrc", ".profile", accounts.UNFINISHED}
    assert sorted(listdir(home)) == [".bashrc", ".profile"]


def test_what_root_put_there_is_not_given_away(fake, systemd, mine, monkeypatch):
    """Nor written over, where it has a name of the skeleton."""
    skeleton = fake.path("skel")
    os.mkdir(skeleton)
    fake.write("skel/.profile", "the skeleton's")
    os.utime(f"{skeleton}/.profile", (1, 1))
    monkeypatch.setattr(accounts, "SKELETON", skeleton)
    account = accounts.find(fake.machine, "shell-seb")
    fake.write("home/shell-seb/.profile", "brought back")
    os.chmod(fake.path("home/shell-seb"), 0o700)
    there = os.open(fake.path("home/shell-seb"), os.O_RDONLY)
    for owner in (os.getuid(), os.getuid() + 1):  # the account's own is never filled
        said = accounts._is_unfinished(SimpleNamespace(root=owner), there)
        assert not said  # nothing says that `allow` made it
        with open(fake.path(f"home/shell-seb/{accounts.UNFINISHED}"), "w"):
            said = accounts._is_unfinished(SimpleNamespace(root=owner), there)
        assert said == (owner == os.getuid())
        os.unlink(fake.path(f"home/shell-seb/{accounts.UNFINISHED}"))
    os.close(there)
    accounts.close_home(fake.machine, account)
    assert content(fake, "home/shell-seb/.profile") == "brought back"
    fake.write("home/shell-seb/backup", "")
    monkeypatch.setattr(accounts, "_fill", lambda *_: raises(AssertionError()))
    accounts.close_home(fake.machine, account)
    os.unlink(fake.path("home/shell-seb/backup"))
    os.chmod(fake.path("home/shell-seb"), 0o750)
    accounts.close_home(fake.machine, account)


@pytest.mark.parametrize("words", [["--yes"], ["--purge", "--yes"]])
def test_a_home_of_roots_that_looks_like_a_new_one(fake, systemd, shell, words):
    """Root's, for root alone, with start-up files: made by hand, or by `useradd` for
    another account. Neither given to the person nor deleted with them."""
    home = pathlib.Path(fake.path("home/shell-seb"))
    os.unlink(home / accounts.UNFINISHED)
    fake.write("home/shell-seb/.profile", "written by hand")
    status, said = shell("allow", write_key_line(SEB, "seb"), "--yes")
    assert status == 1 and "is not shell-seb's: look at what is there" in said
    status, said = shell("remove", "seb", *words)
    assert status == 0, said
    assert f"{home} stays as it is: it does not belong to shell-seb." in said
    assert (home / ".profile").read_text() == "written by hand"


def test_a_machine_without_a_skeleton(fake, systemd, mine, monkeypatch):
    real = os.path.isdir
    monkeypatch.setattr(os.path, "isdir", lambda p: p != accounts.SKELETON and real(p))
    os.rmdir(fake.path("home/shell-seb"))
    accounts.close_home(fake.machine, accounts.find(fake.machine, "shell-seb"))
    assert os.listdir(fake.path("home/shell-seb")) == []


def test_a_home_that_is_not_theirs(fake, systemd, shell):
    os.chmod(fake.path("home/shell-seb"), 0o755)
    status, said = shell("allow", write_key_line(SEB, "seb"), "--yes")
    assert status == 1 and "is not shell-seb's" in said  # it is 1500, not us
    shutil.rmtree(fake.path("home/shell-seb"))
    os.symlink("shell-ada", fake.path("home/shell-seb"))
    status, said = shell("allow", write_key_line(SEB, "seb"), "--yes")
    assert status == 1 and "home/shell-seb: Not a directory" in said
    os.unlink(fake.path("home/shell-seb"))
    os.rename(fake.path("home"), fake.path("house"))
    status, said = shell("allow", write_key_line(SEB, "seb"), "--yes")
    assert status == 1 and "home: No such file or directory" in said
    nowhere = fake.machine.user("shell-seb")
    nowhere = pwd.struct_passwd([*nowhere[:5], "/", nowhere[6]])
    with pytest.raises(Unusable, match="shell-seb has no home"):
        accounts.close_home(fake.machine, nowhere)


def test_useradd_that_fails(fake, systemd, shell):
    line = write_key_line(NEW, "eve")
    systemd.fails("useradd")
    status, said = shell("allow", line, "--yes")
    assert status == 1 and "no useradd" in said and len(keys(fake)) == 2
    systemd.tool("useradd", '#!/bin/sh\necho HOME="${0%/*}/../home"\n')
    os.unlink(systemd.here / "fails-useradd")
    status, said = shell("allow", line, "--yes")
    assert status == 1 and "is not there after `useradd`" in said
    systemd.tool("useradd", TOOL + USERADD)
    assert shell("allow", line, "--yes")[0] == 0  # the same command goes on
    assert made(fake).count("shell-eve") == 1


def test_the_key_is_written_last(fake, systemd, shell):
    systemd.fails("usermod")
    status, said = shell("allow", write_key_line(NEW, "eve"), "--yes")
    assert status == 1 and "no usermod" in said
    assert len(keys(fake)) == 2 and made(fake)[-1] == "shell-eve"
    assert not systemd.listens


# --- remove ---------------------------------------------------------------------------


def sessions(fake, systemd, *people):
    """Open ones, each with its place and its unit."""
    every, taken = Places(fake.machine.run, fake.top, os.getuid()), []
    for number, (point, user) in enumerate(people, 7001):
        place = every.take(9, number, fingerprint(point))
        if user:
            place.add(user=user)
        name = f"{number}-0-0"
        systemd.runs(name, "SIGTERM")
        systemd.show(f"fivenines-shell@{name}.service", MainPID=str(number))
        taken.append(place)
    real = units.instances

    def instances():
        """The program of one that ended has no place any more."""
        there = real()
        for number, place in enumerate(taken, 7001):
            if place and f"fivenines-shell@{number}-0-0.service" not in there:
                place.leave()
                taken[number - 7001] = None
        return there

    systemd.patch.setattr(units, "instances", instances)
    return taken


def test_a_session_without_a_unit(fake, systemd, shell, monkeypatch):
    """It is not passed over: what is not known to have ended is said."""
    monkeypatch.setattr("fivenines_agent.shell.people.PLACE_LIMIT", 0.2)
    real = units.instances
    [place] = sessions(fake, systemd, (SEB, "shell-seb"))
    monkeypatch.setattr(units, "instances", real)
    systemd.show("fivenines-shell@7001-0-0.service", MainPID="0")
    status, said = shell("remove", "seb", "--yes")
    assert status == 1 and "a session of theirs has no unit: `ps -fp 7001`" in said
    assert "userdel" not in str(systemd.said) and typed(said) == ["remove", "seb"]
    place.leave()
    assert shell("remove", "seb", "--yes")[0] == 0


def still(systemd):
    return sorted(name[16:20] for name in os.listdir(systemd.here / "runs"))


def test_a_person_goes(fake, systemd, shell):
    # The second is being opened, and the last came in with a key that is gone.
    sessions(
        *(fake, systemd, (SEB, "shell-seb"), (SEB, None), (ADA, "shell-ada")),
        (NEW, "shell-seb"),
    )
    status, said = shell("remove", "seb", answers=["y"])
    assert status == 0, said
    assert f"Key:      {shown(SEB)}\n" in said and "Sessions ended: 3" in said
    assert "Account:  shell-seb is deleted, with all that runs under it" in said
    assert still(systemd) == ["7003"] and said.endswith("Done.\n")
    assert keys(fake) == [write_key_line(ADA, "ada")]
    # Its number was given: it stays there.
    assert made(fake) == ["shell-seb", "shell-ada sudo"]
    assert "usermod --expiredate 1 --lock shell-seb" in systemd.said
    assert "loginctl terminate-user shell-seb" in systemd.said
    aside = "home/shell-seb.1500"
    assert os.listdir(fake.path(aside)) == ["shell-seb"] and "had sudo" not in said
    assert os.stat(fake.path(aside)).st_mode & 0o777 == 0o700
    assert f"Its home is now {fake.path(aside)}/shell-seb, for root alone" in said
    assert "never start-up files, ~/.ssh nor programs" in said
    order = [one for one in systemd.said if one.startswith("user")]
    assert order == ["usermod --expiredate 1 --lock shell-seb", "userdel shell-seb"]
    assert not os.path.exists(fake.path("home/shell-seb"))


@pytest.mark.parametrize("purge", [[], ["--purge"]])
def test_a_remove_that_stops_at_the_end(fake, systemd, shell, purge):
    """The home was moved, and the account is still there."""
    systemd.fails("userdel")
    status, said = shell("remove", "seb", "--yes")
    assert status == 1 and "no userdel" in said and "home is now" in said
    assert "shell-seb is there, and no key is for it" in shell("list")[1]
    os.unlink(systemd.here / "fails-userdel")
    status, said = shell("remove", "seb", *purge, "--yes")
    assert status == 0 and ("home is now" in said) == (not purge), said
    there = os.path.exists(fake.path("home/shell-seb.1500/shell-seb"))
    assert there == (not purge)
    assert "shell-seb" not in shell("list")[1]
    systemd.tool("userdel", TOOL)
    status, said = shell("remove", "ada", "--yes")
    assert status == 1 and "shell-ada is still there after `userdel`" in said


def test_a_home_that_cannot_be_moved(fake, systemd, shell, monkeypatch):
    def busy(*_, **__):
        raise OSError(16, "Device or resource busy")

    with monkeypatch.context() as patch:
        patch.setattr(accounts.os, "rename", busy)
        patch.setattr("fivenines_agent.shell.people.write", lambda *_: None)
        patch.setattr(accounts, "write_accounts", lambda *_: None)
        status, said = shell("remove", "seb", "--yes")
    assert status == 1 and "home/shell-seb: Device or resource busy" in said
    assert "userdel" not in str(systemd.said)
    assert "usermod --expiredate 1 --lock shell-seb" in systemd.said
    assert shell(*typed(said), "--yes")[0] == 0


DATES = "shell-seb:!::::::{0}:\nshell-ada:!::::::{0}:\n"
USERMOD = """if [ "$1" = --expiredate ]; then
sed -i "s/^\\($3:!:::::\\):[0-9]*:/\\1:$2:/" SHADOW
fi
"""


def dates(fake):
    """On which each account expires."""
    return [line.split(":")[7] for line in content(fake, "etc/shadow").splitlines()]


@pytest.fixture
def shadow(fake, systemd):
    """`usermod` writes the date there."""
    path = fake.path("etc/shadow")
    systemd.tool("usermod", TOOL + USERMOD.replace("SHADOW", path))


def allow_that_fails(shell, monkeypatch, name, how, step, error):
    """After this step."""
    real = getattr(accounts, step)

    def fails(*given):
        real(*given)
        raise error

    with monkeypatch.context() as patch:
        patch.setattr(accounts, step, fails)
        line = write_key_line({"seb": SEB, "ada": ADA, "eve": NEW}[name], name)
        return shell("allow", line, how, "--yes")


STOPS = [Unusable("the disk is full"), KeyboardInterrupt()]


@pytest.mark.parametrize("error", STOPS)
@pytest.mark.parametrize(
    "case",
    [
        # Root closed it: it stays closed.
        ("seb", "--no-sudo", "expire", "0", "0"),
        ("seb", "--no-sudo", "take_sudo", "1", "1"),
        ("seb", "--sudo", "take_logins", "0", "0"),
        ("seb", "--sudo", "give_sudo", "1", "1"),
        ("ada", "--sudo", "take_logins", "1", "1"),
        ("ada", "--sudo", "give_sudo", "0", "0"),
        ("ada", "--no-sudo", "take_sudo", "1", "1"),
        # `allow` had opened it, for its sudo.
        ("ada", "--sudo", "give_sudo", "", ""),
        ("ada", "--no-sudo", "expire", "", ""),
        ("ada", "--no-sudo", "take_sudo", "", "2"),
        # Without sudo, never open to ssh.
        ("seb", "--sudo", "give_sudo", "2", "2"),
        ("seb", "--no-sudo", "close_home", "30000", "2"),
    ],
)
def test_the_date_after_an_allow_that_fails(
    fake, systemd, shadow, shell, mine, monkeypatch, case, error
):
    name, how, step, before, after = case
    systemd.tool("visudo", TOOL + WARNS.replace("STATUS", "1"))
    fake.write("etc/shadow", DATES.format(before))
    status, said = allow_that_fails(shell, monkeypatch, name, how, step, error)
    why = str(error) or "stopped before its end"
    assert status == 1 and f"error: {why}. The keys of {name} are as they" in said
    at = ["seb", "ada"].index(name)
    assert dates(fake)[at] == after and dates(fake)[1 - at] == before
    ruled = name == "ada" and (how, step) != ("--no-sudo", "take_sudo")
    assert os.path.exists(fake.path(f"etc/sudoers.d/fivenines-shell-{name}")) == ruled
    assert made(fake)[at] == f"shell-{name}{' sudo' * ruled}"


@pytest.mark.parametrize("error", STOPS)
def test_the_date_of_a_new_one(fake, systemd, shadow, shell, monkeypatch, error):
    systemd.tool("visudo", TOOL + WARNS.replace("STATUS", "1"))
    fake.write("etc/shadow", "shell-eve:!:::::::\n")
    said = allow_that_fails(shell, monkeypatch, "eve", "--sudo", "give_sudo", error)[1]
    assert "The account shell-eve is there, without a key" in said
    assert dates(fake) == ["2"] and len(keys(fake)) == 2


@pytest.mark.parametrize("how", ["enable", "a Ctrl-C"])
def test_a_key_that_is_there_though_nothing_listens(
    fake, systemd, shell, monkeypatch, how
):
    """The same command again would be refused: the key is there."""

    def stops(*_):
        raise KeyboardInterrupt

    line = write_key_line(NEW, "eve")
    with monkeypatch.context() as patch:
        if how == "enable":
            systemd.fails("enable")
        else:
            patch.setattr(people, "turn_on", stops)
        status, said = shell("allow", line, "--no-sudo", "--yes")
    assert status == 1 and "eve can enter" not in said and len(keys(fake)) == 3
    assert "The key of eve is there all the same" in said
    assert "stopped before its end" in said if how != "enable" else "enable" in said
    assert "shell on` finishes this, " in said and "remove eve` takes it" in said
    (systemd.here / "fails-enable").unlink(missing_ok=True)
    assert shell("on", "--yes")[0] == 0 and systemd.listens


def test_a_date_that_is_not_put_back(fake, systemd, shell, monkeypatch):
    fake.write("etc/shadow", DATES.format("1"))
    systemd.fails("usermod")
    line = write_key_line(SEB, "seb")
    said = shell("allow", line, "--no-sudo", "--yes")[1]
    assert "The date of shell-seb may have changed (chage -l shell-seb): `us" in said
    assert "The keys of seb are as they were" in said


def test_an_account_without_its_line(fake, systemd, shell, mine, monkeypatch):
    """Of `shadow`: nothing opened it, and it is not opened now."""
    fake.write("etc/shadow", "")
    allow_that_fails(shell, monkeypatch, "seb", "--no-sudo", "expire", STOPS[0])
    assert systemd.said[-1] == "usermod --expiredate 1 shell-seb"


def test_a_ctrl_c_while_the_key_is_written(fake, systemd, shell, monkeypatch):
    """The key is there: nothing is taken back, and the command is typed again."""
    write_lines = people._write_lines

    def stopped(*given):
        signal.raise_signal(signal.SIGINT)
        write_lines(*given)

    monkeypatch.setattr(people, "_write_lines", stopped)
    status, said = shell("allow", write_key_line(NEW, "eve"), "--sudo", "--yes")
    assert status == 1 and "stopped before its end: type the same command" in said
    assert len(keys(fake)) == 3 and made(fake)[-1] == "shell-eve sudo"
    assert systemd.said[-1] != "usermod --expiredate 2 shell-eve"


def test_a_group_of_another_number(fake, systemd, shell, monkeypatch):
    group = types_of_group("shell-seb", 1700, [])
    monkeypatch.setattr(accounts.grp, "getgrnam", {"shell-seb": group}.__getitem__)
    status, said = shell("remove", "seb", "--yes")
    assert status == 0 and "groupdel shell-seb" not in systemd.said
    assert "The group shell-seb stays, its number, 1700, is not the one that" in said


@pytest.mark.parametrize("members", [[], ["nobody", "bob"]])
def test_a_group_that_stays(fake, systemd, shell, monkeypatch, members):
    """Where `userdel` leaves it, or somebody else is in it."""
    group = types_of_group("shell-seb", 1500, members)
    monkeypatch.setattr(accounts.grp, "getgrnam", {"shell-seb": group}.__getitem__)
    status, said = shell("remove", "seb", "--yes")
    assert status == 0
    assert ("groupdel shell-seb" in systemd.said) == (not members)
    assert ("group shell-seb stays, others are in it: nobody, bob." in said) == bool(
        members
    )


def types_of_group(name, number, members):
    return accounts.grp.struct_group((name, "x", number, members))


def test_a_person_goes_from_a_session(fake, systemd, shell, monkeypatch):
    """It would end with its own, and the account would stay open."""
    sessions(fake, systemd, (SEB, "shell-seb"), (ADA, "shell-ada"))
    typed_in = ["fivenines-shell@7001-0-0.service"]
    monkeypatch.setattr(units, "ours", lambda machine: typed_in[0])
    for whom in ("seb", shown(SEB)):
        status, said = shell("remove", whom, "--yes")
        assert status == 1 and "refused: this is typed in a session that it" in said
        assert "Take this away" not in said
    # One whose place says nothing can be that one.
    typed_in[0] = "fivenines-shell@7003-0-0.service"
    systemd.show(typed_in[0], MainPID="7003")
    assert "refused: this is typed" in shell("remove", "seb", "--yes")[1]

    def unknown(machine):
        raise OSError("nobody knows")

    with monkeypatch.context() as patch:
        patch.setattr(units, "ours", unknown)
        assert "refused: this is typed" in shell("remove", "seb", "--yes")[1]
    assert still(systemd) == ["7001", "7002"] and len(keys(fake)) == 2
    # The session of somebody else is no reason.
    typed_in[0] = "fivenines-shell@7002-0-0.service"
    status, said = shell("remove", "seb", "--yes")
    assert status == 0 and "Sessions ended: 1" in said, said
    assert still(systemd) == ["7002"]
    assert signal.getsignal(signal.SIGHUP) == signal.SIG_IGN  # a login that closes


def test_one_with_sudo_goes_and_nobody_is_left(fake, systemd, shell):
    shell("on")
    fake.people(ada=reference.OTHER_PASSKEY)
    status, said = shell("remove", "ada", "--purge", "--yes")
    assert status == 0, said
    home = fake.path("home/shell-ada")
    assert f"Its home, {home}, is deleted\n" in said
    assert "belongs to shell-ada: any other one stays as it is" in said
    assert "what this person changed" in said
    assert made(fake) == ["shell-seb", "shell-ada"] and keys(fake) == []
    assert os.listdir(fake.path("etc/sudoers.d")) == []
    assert os.listdir(fake.path("home")) == ["shell-seb"]
    assert "the shell does not listen" in said and not systemd.listens
    status, said = shell("remove", "ada", "--purge", "--yes")
    assert status == 1 and "nobody is called ada here" in said


def test_one_key_of_two(fake, systemd, shell):
    lines = [write_key_line(p, n) for p, n in ((SEB, "seb"), (NEW, "seb"))]
    text = "# whose\n" + "\n".join(lines) + "\n"
    fake.write("etc/shell/authorized_keys", text)
    sessions(fake, systemd, (SEB, "shell-seb"), (NEW, "shell-seb"))
    status, said = shell("remove", shown(NEW), "--purge", "--yes")
    assert status == 1 and "--purge goes with the last key" in said
    status, said = shell("remove", shown(NEW), "--yes")
    assert status == 0 and "stays: this person has another key" in said
    assert "shell-seb with that key stays too. If that key was lost" in said
    way = f"    {root.LINK} "
    ways = [one.strip() for one in said.splitlines() if one.startswith(way)]
    assert ways == [f"{root.LINK} remove seb", f"{root.LINK} allow '{lines[0]}'"]
    assert said.endswith("Done.\n")
    assert keys(fake) == ["# whose", lines[0]] and still(systemd) == ["7001"]
    assert "usermod" not in str(systemd.said)
    status, said = shell("remove", fingerprint(SEB), "--yes")
    assert status == 0 and "shell-seb is deleted" in said
    assert keys(fake) == ["# whose"]


def test_who_is_not_there(fake, systemd, shell):
    for whom, answer in (
        ("eve", "nobody is called eve here"),
        ("SHA256:abc", "neither a name nor a fingerprint"),
        ("SHA256:-!", "neither a name nor a fingerprint"),
        (shown(NEW), "no key here has this fingerprint"),
    ):
        status, said = shell("remove", whom, "--yes")
        assert status == 1 and answer in said
    lines = "".join(write_key_line(SEB, name) + "\n" for name in ("seb", "ada"))
    fake.write("etc/shell/authorized_keys", lines)
    status, said = shell("remove", shown(SEB), "--yes")
    assert status == 1 and "the key of ada and seb: remove by name" in said


@pytest.mark.parametrize("row", ["shell-seb 1499 sudo", "shell-seb", "shell-seb x"])
def test_another_account_of_the_same_name(fake, systemd, shell, row):
    """Root deleted the one that `allow` made, and made this one."""
    fake.write("etc/shell/accounts", f"{row}\nshell-ada 1501 sudo\n", 0o600)
    fake.write("etc/sudoers.d/fivenines-shell-seb", "a rule", 0o440)
    status, said = shell("allow", write_key_line(NEW, "seb"), "--yes")
    assert status == 1 and "`allow` did not make: it is not touched" in said
    why = settings.why_not(fake.machine, "shell-seb")
    assert why == "shell-seb is another account than the one that `shell allow` made"
    status, said = shell("remove", "seb", "--yes")
    assert status == 0 and "Account:" not in said
    assert "usermod" not in str(systemd.said) and len(keys(fake)) == 1
    # Our rule would give root to the other one.
    assert os.listdir(fake.path("etc/sudoers.d")) == ["fivenines-shell-ada"]


def becomes_another(fake, name="shell-seb", number=1777):
    """Somebody types `userdel`, then `useradd` with the same name."""
    fake.accounts[name] = number


@pytest.mark.parametrize("words", [("remove", "seb"), ("allow", SEB, "seb")])
@pytest.mark.parametrize("number", [1777, None])
def test_another_account_during_the_question(
    fake, systemd, shell, monkeypatch, words, number
):
    if words[0] == "allow":
        words = ("allow", write_key_line(words[1], words[2]))
    before = keys(fake)

    def answers(_question):
        if number:
            becomes_another(fake, number=number)
        else:
            (systemd.here / "gone-shell-seb").touch()
        return "y"

    monkeypatch.setattr(root, "ask", answers)
    status, said = shell(*words)
    assert status == 1 and "shell-seb changed while the question stood" in said, said
    assert keys(fake) == before and "Done." not in said
    assert not re.search("usermod|userdel|useradd|loginctl", str(systemd.said))


def test_a_new_name_that_somebody_takes_during_the_question(
    fake, systemd, shell, monkeypatch
):
    def answers(_question):
        becomes_another(fake, "shell-eve")
        return "y"

    monkeypatch.setattr(root, "ask", answers)
    status, said = shell("allow", write_key_line(NEW, "eve"))
    assert status == 1 and "shell-eve changed while the question stood" in said, said
    assert "--create-home" not in str(systemd.said)


@pytest.mark.parametrize("when", ["lock", "end_jobs", "end_processes"])
def test_another_account_while_the_old_one_is_closed(
    fake, systemd, shell, monkeypatch, when
):
    """What goes by the name is asked again each time: an end can take minutes."""
    for name in ("spool", "spool/cron"):
        os.mkdir(fake.path(name))
    fake.write("spool/cron/shell-seb", "")
    real = getattr(accounts, when)

    def meanwhile(machine, account):
        becomes_another(fake)
        os.close(os.open(fake.path("spool/cron/shell-seb"), os.O_CREAT, 0o600))
        return real(machine, account)

    monkeypatch.setattr(accounts, when, meanwhile)
    status, said = shell("remove", "seb", "--yes")
    assert status == 1 and "shell-seb is not the account that it was" in said, said
    assert "userdel" not in str(systemd.said)
    assert ("--lock shell-seb" in str(systemd.said)) == (when != "lock")
    assert os.path.exists(fake.path("spool/cron/shell-seb"))
    assert os.path.exists(fake.path("home/shell-seb"))


def test_another_account_right_before_the_last_step(fake, systemd):
    account = fake.machine.user("shell-seb")
    becomes_another(fake)
    with pytest.raises(Unusable, match="is not the account that it was"):
        accounts.delete_account(fake.machine, account)
    assert "userdel" not in str(systemd.said)


def test_its_mailbox_stays_and_is_named(fake, systemd, shell):
    for name in ("spool", "spool/mail"):
        os.mkdir(fake.path(name))
    box = fake.path("spool/mail/shell-seb")
    fake.write("spool/mail/shell-seb", "")
    status, said = shell("remove", "seb", "--yes")
    assert status == 0 and f"Its mailbox, {box}, stays" in said, said
    assert os.path.exists(box)
    assert "Its mailbox" not in shell("remove", "ada", "--yes")[1]


def test_the_account_was_deleted(fake, systemd, shell):
    """A new one of that name does not get what the old one had."""
    del fake.accounts["shell-ada"]
    status, said = shell("allow", write_key_line(ADA, "ada"), "--no-sudo", "--yes")
    assert status == 0 and "Account:  shell-ada, a new one" in said
    rows = content(fake, "etc/shell/accounts").splitlines()
    news = f"shell-ada {os.getuid()}"
    assert rows == ["shell-seb 1500", "shell-ada 1501 sudo", news]
    assert os.listdir(fake.path("etc/sudoers.d")) == []


def test_a_key_that_root_wrote_by_hand(fake, systemd, shell):
    """No account of ours goes with it: the key goes, and nothing else."""
    fake.write("etc/shell/accounts", "", 0o600)
    status, said = shell("remove", "seb", "--yes")
    assert status == 0 and "Account:" not in said
    assert "usermod" not in str(systemd.said) and len(keys(fake)) == 1


def test_a_step_that_fails_does_not_stop_the_others(fake, systemd, shell, running):
    running.add(1)
    systemd.fails("usermod")
    status, said = shell("remove", "ada", "--purge", "--yes")
    assert status == 1 and "no usermod" in said
    assert "process 1 of shell-ada does not end: `ps -fp 1`" in said
    assert said.endswith("then type: " + root.LINK + " remove ada --purge\n")
    assert keys(fake) == [write_key_line(SEB, "seb")]
    assert os.listdir(fake.path("etc/sudoers.d")) == []
    assert os.path.isdir(fake.path("home/shell-ada"))  # somebody could change it


def test_a_session_that_does_not_end(fake, systemd, shell, monkeypatch):
    monkeypatch.setattr(units.end_sessions, "__defaults__", (0.1, 0.05, None, None))
    monkeypatch.setattr(units, "KILL_LIMIT", 0.1)
    sessions(fake, systemd, (SEB, "shell-seb"))
    systemd.runs("7001-0-0", "nothing")
    status, said = shell("remove", "seb", "--yes")
    assert status == 1 and "fivenines-shell@7001-0-0.service does not end" in said
    assert "usermod --expiredate 1 --lock shell-seb" in systemd.said


@pytest.fixture
def one_stays(fake, systemd, monkeypatch):
    """A session of each of the two keys of seb: the first does not end."""
    monkeypatch.setattr(units.end_sessions, "__defaults__", (0.1, 0.05, None, None))
    monkeypatch.setattr(units, "KILL_LIMIT", 0.1)
    lines = [write_key_line(p, n) for p, n in ((SEB, "seb"), (NEW, "seb"))]
    fake.write("etc/shell/authorized_keys", "\n".join(lines) + "\n")
    taken = sessions(fake, systemd, (SEB, "shell-seb"), (NEW, "shell-seb"))
    systemd.runs("7001-0-0", "nothing")
    return taken


def lets_it_end(systemd):
    limits = 20.0, 0.05, None, None  # a machine that has much to do
    systemd.patch.setattr(units.end_sessions, "__defaults__", limits)
    systemd.runs("7001-0-0", "SIGTERM")


def typed(said):
    """The command that it says to type."""
    return said.rsplit(root.LINK, 1)[1].split()


def test_one_key_whose_session_does_not_end(fake, systemd, shell, one_stays):
    """The key is gone, and the same command still finds what it opened."""
    for _ in range(2):
        status, said = shell("remove", shown(SEB), "--yes")
        assert status == 1 and "7001-0-0.service does not end" in said, said
        assert typed(said) == ["remove", shown(SEB)]
        assert "stays: this person has another key" in said
        assert keys(fake) == [write_key_line(NEW, "seb")]
    lets_it_end(systemd)
    assert shell(*typed(said), "--yes")[0] == 0
    assert still(systemd) == ["7002"] and "usermod" not in str(systemd.said)
    status, said = shell("remove", shown(SEB), "--yes")
    assert status == 1 and "no key here has this fingerprint" in said


def test_the_last_key_by_its_fingerprint(fake, systemd, shell, one_stays):
    shell("remove", shown(NEW), "--yes")
    systemd.fails("usermod")
    status, said = shell("remove", shown(SEB), "--yes")
    assert status == 1 and typed(said) == ["remove", "seb"]
    status, listed = shell("list")
    assert "shell-seb is there, and no key is for it" in listed
    assert "shell remove seb\n" in listed
    # The place says whose it was, too.
    assert "Person:   seb\nAccount:" in shell("remove", shown(SEB), "--yes")[1]
    os.unlink(systemd.here / "fails-usermod")
    lets_it_end(systemd)
    status, said = shell(*typed(said), "--yes")
    assert status == 0 and "shell-seb is deleted" in said, said


def test_a_key_that_is_gone_while_its_session_opens(fake, systemd, shell, one_stays):
    """Its place does not say for whom."""
    sessions(fake, systemd, (ADA, None), (NEW, "shell-seb"))
    fake.write("etc/shell/authorized_keys", write_key_line(NEW, "seb") + "\n")
    status, said = shell("remove", shown(ADA), "--yes")
    assert "Person:   not known yet" in said and "Account:" not in said
    assert keys(fake) == [write_key_line(NEW, "seb")]
    # Another session with the same key says it.
    sessions(fake, systemd, (ADA, None), (ADA, "shell-ada"))
    assert "Person:   ada\n" in shell("remove", shown(ADA), "--yes")[1]


def test_a_session_that_opens_with_a_key_that_nobody_has(fake, systemd, shell):
    """The name was typed again: the key is gone, and the place says no person."""
    fake.write("etc/shell/authorized_keys", write_key_line(ADA, "ada") + "\n")
    sessions(fake, systemd, (SEB, None), (ADA, None), (ADA, "shell-ada"))
    status, said = shell("remove", "seb", "--yes")
    assert status == 0 and "Sessions ended: 1" in said, said
    assert still(systemd) == ["7002", "7003"]


def test_a_remove_on_a_machine_that_was_upgraded(fake, systemd, shell):
    """The shell is not for it any more, and what is there can be taken away."""
    fake.write("etc/os-release", 'ID=debian\nVERSION_ID="14"\n')
    status, said = shell("remove", "ada", "--yes")
    assert status == 0 and "Done." in said, said


def test_a_remove_that_is_stopped(fake, systemd, shell, monkeypatch):
    def stopped(*_):
        raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr(units, "instances", stopped)
        status, said = shell("remove", shown(SEB), "--purge", "--yes")
    assert status == 1 and "This was stopped before its end" in said
    assert typed(said) == ["remove", "seb", "--purge"]
    assert shell(*typed(said), "--yes")[0] == 0
    with monkeypatch.context() as patch:
        patch.setattr("fivenines_agent.shell.people.write", stopped_disk)
        status, said = shell("remove", "ada", "--yes")
    assert status == 1 and "the disk is full" in said
    assert typed(said) == ["remove", "ada"] and "usermod" not in systemd.said[-1]


def stopped_disk(*_):
    raise Unusable("the disk is full")


def test_a_rule_that_does_not_go(fake, systemd, shell, monkeypatch):
    """`accounts` says sudo as long as the rule is there."""

    def refused(*_):
        raise OSError(30, "Read-only file system")

    with monkeypatch.context() as patch:
        patch.setattr(accounts, "take_rule", refused)
        status, said = shell("remove", "ada", "--yes")
    assert status == 1 and "Read-only file system" in said
    assert made(fake) == ["shell-seb", "shell-ada sudo"]
    fake.write("etc/shadow", "shell-seb:!::::::\nshell-ada:!:19000:0:99999:7::1:\n")
    assert "shell-ada is there and has its rule of sudo, and no" in shell("list")[1]
    assert shell(*typed(said), "--yes")[0] == 0
    assert made(fake) == ["shell-seb", "shell-ada"]
    assert "shell-ada" not in shell("list")[1]


def test_what_is_left_of_one_that_nobody_knows(fake, systemd, shell):
    """No key, and no line in `accounts`: the first `remove` failed after them."""
    fake.write("etc/shell/accounts", "", 0o600)
    systemd.tool("useradd", "#!/bin/sh\n")
    rule = fake.path("etc/sudoers.d/fivenines-shell-eve")
    fake.write("etc/sudoers.d/fivenines-shell-eve", "a rule", 0o440)
    assert shell("remove", "eve", "--yes")[0] == 0 and not os.path.exists(rule)
    assert "nobody is called eve" in shell("remove", "eve", "--yes")[1]
    [place] = sessions(fake, systemd, (NEW, "shell-eve"))
    status, said = shell("remove", "eve", "--yes")
    assert status == 0 and "Sessions ended: 1" in said
    fake.write("etc/shell/authorized_keys", "")
    (systemd.here / "listens").touch()
    status, said = shell("remove", "eve", "--yes")
    assert status == 0 and "the shell does not listen" in said
    assert "nobody is called eve" in shell("remove", "eve", "--yes")[1]


def test_a_machine_that_was_never_on(fake, systemd, shell):
    os.rename(fake.machine.run, fake.path("before"))
    object.__setattr__(fake.machine, "mounts", fake.path("before/mounts"))
    assert "nobody is called eve here" in shell("remove", "eve", "--yes")[1]
    status, said = shell("remove", "seb", "--yes")
    assert status == 0 and "Sessions ended" not in said


def test_what_starts_by_itself(fake, systemd):
    account = fake.machine.user("shell-seb")
    for name in ("spool", "spool/cron", "spool/at", "spool/at/a_directory"):
        os.mkdir(fake.path(name))
    for name in ("cron/shell-seb", "cron/shell-ada", "at/a00001"):
        fake.write(f"spool/{name}", "work")
    systemd.fails("loginctl")
    accounts.end_jobs(fake.machine, account)  # the job is not 1500's
    assert os.listdir(fake.path("spool/cron")) == ["shell-ada"]
    assert len(os.listdir(fake.path("spool/at"))) == 2
    assert "loginctl terminate-user shell-seb" not in systemd.said
    fake.accounts["shell-seb"] = os.getuid()
    accounts.end_jobs(fake.machine, fake.machine.user("shell-seb"))
    assert os.listdir(fake.path("spool/at")) == ["a_directory"]


@pytest.fixture
def processes_of(monkeypatch):
    """Real ones of the test, with made-up numbers: the audit's, and their own."""
    said, there = {}, []

    def begin(login, *numbers):
        child = subprocess.Popen(["sleep", "60"])
        there.append(child)
        said[child.pid] = login, list(numbers)
        return child

    nobody = None, []  # NEVER what a real one says: it would be killed
    monkeypatch.setattr(accounts, "login_of", lambda pid: said.get(pid, nobody)[0])
    monkeypatch.setattr(accounts, "accounts_of", lambda pid: said.get(pid, nobody)[1])
    yield begin
    for child in there:
        child.kill()
        child.wait()


def ended(*children):
    """Which of them were killed."""
    time.sleep(0.05)
    return [child.poll() == -signal.SIGKILL for child in children]


def test_the_processes_of_the_account_end(fake, systemd, processes_of):
    seb = fake.machine.user("shell-seb")
    own, moved, other = (
        processes_of(None, 1500),
        processes_of(1500, 0),  # as root, or with a number of a range
        processes_of(1501, 165_536),
    )
    accounts.end_processes(fake.machine, seb)
    assert ended(own, moved, other) == [True, True, False]


@pytest.mark.parametrize("whose", ["shell-seb", "1500"])
def test_the_numbers_of_a_range_end(fake, systemd, processes_of, whose):
    rows = f"debian:100000:65536\n{whose}:165536:65536\nshell-seb:x:1\nno row\n"
    fake.write("etc/subuid", rows)
    first, last, before, after, of_another = (
        processes_of(None, 165_536),
        processes_of(None, 231_071),
        processes_of(None, 165_535),
        processes_of(None, 231_072),
        processes_of(1501, 165_537),  # the audit says whose it is
    )
    accounts.end_processes(fake.machine, fake.machine.user("shell-seb"))
    seen = ended(first, last, before, after, of_another)
    assert seen == [True, True, False, False, False]


def test_what_root_has_put_in_another_unit(fake, systemd, processes_of, monkeypatch):
    """A virtual machine that this person started once: the audit still names them."""
    fake.write("etc/subuid", "shell-seb:165536:65536\n")
    numbers = (0, 1500, 165_537, 0)
    kept, own, of_a_range, as_root = (processes_of(1500, one) for one in numbers)
    away = {kept.pid, own.pid, of_a_range.pid}
    monkeypatch.setattr(accounts, "ends_with_logins", lambda pid: pid not in away)
    accounts.end_processes(fake.machine, fake.machine.user("shell-seb"))
    assert ended(kept, own, of_a_range, as_root) == [False, True, True, True]


@pytest.mark.parametrize(
    "place, ends",
    [
        ("/system.slice/cron.service", True),
        ("/system.slice/crond.service", True),
        ("/system.slice/atd.service", True),
        ("/system.slice/ssh.service", True),
        ("/system.slice/system-sshd.slice/sshd@3-1:22-2:5.service", True),
        ("/system.slice/system-ssh.slice/ssh@3-1:22-2:5.service", True),
        ("/user.slice/user-1500.slice/session-3.scope", True),
        ("/system.slice/cronos.service", False),
        ("/lxc/100/system.slice/cron.service", False),
        ("/system.slice/run-r1.service", False),
        ("/qemu.slice/100.scope", False),
    ],
)
def test_the_unit_of_a_login(monkeypatch, place, ends):
    """cron, `at` and ssh keep what they start where PAM does not move it."""
    monkeypatch.setattr(
        processes, "_place_of", lambda pid: b"/x" if pid == "self" else place.encode()
    )
    assert processes.ends_with_logins(5) == ends


@pytest.mark.parametrize("how", ["a range", "an account"])
def test_a_number_that_is_somebody_elses_too(
    fake, systemd, processes_of, monkeypatch, how
):
    rows = "shell-seb:165536:65536\n" + "debian:200000:9\n" * (how == "a range")
    fake.write("etc/subuid", rows)
    if how == "an account":
        names = {200_001: "somebody"}
        monkeypatch.setattr(accounts.pwd, "getpwuid", names.__getitem__)
    ours, both = processes_of(None, 165_536), processes_of(None, 200_001)
    seb = fake.machine.user("shell-seb")
    with pytest.raises(Unusable, match=f"process {both.pid} can be shell-seb's or"):
        accounts.end_processes(fake.machine, seb)
    assert ended(ours, both) == [True, False]
    both.kill()
    both.wait()
    accounts.end_processes(fake.machine, seb)


def test_a_file_of_ranges_that_cannot_be_read(fake, systemd, processes_of):
    os.mkdir(fake.path("etc/subuid"))
    own = processes_of(None, 1500)
    with pytest.raises(Unusable, match="subuid is not a plain file"):
        accounts.end_processes(fake.machine, fake.machine.user("shell-seb"))
    assert ended(own) == [True]


def test_a_process_that_does_not_end(fake, systemd, processes_of, monkeypatch):
    monkeypatch.setattr(accounts, "end_those", lambda *_: False)
    seb = fake.machine.user("shell-seb")
    as_root = processes_of(1500, 0)  # which `ps -u` would not show
    with pytest.raises(Unusable, match=f"process {as_root.pid} of shell-seb does not"):
        accounts.end_processes(fake.machine, seb)
    as_root.kill()
    os.waitid(os.P_PID, as_root.pid, os.WEXITED | os.WNOWAIT)  # dead, not taken away
    with pytest.raises(Unusable, match="cannot be told whether all that shell-seb"):
        accounts.end_processes(fake.machine, seb)


@pytest.mark.parametrize("how", ["ssh, then sudo", "su, then sudo", "unknown", "not"])
def test_a_login_of_the_account(fake, systemd, shell, monkeypatch, how):
    """`remove` would end what runs it, and stop there."""
    line = {1: (None, 0), 50: (None, 0), 60: (None, 0)}  # who, and as whom
    if how == "ssh, then sudo":
        line = {1: (None, 0), 50: (1501, 1501), 60: (1501, 0)}
    elif how == "su, then sudo":
        line[50] = (0, 1501)

    def above():
        if how == "unknown":
            raise OSError("what started this command cannot be read")
        return list(line)

    monkeypatch.setattr(accounts, "above", above)
    monkeypatch.setattr(accounts, "login_of", lambda pid: line[pid][0])
    monkeypatch.setattr(accounts, "accounts_of", lambda pid: [line[pid][1]] * 4)
    monkeypatch.setattr(accounts, "runs_us", RUNS_US)
    status, said = shell("remove", "ada", "--yes")
    if how == "not":
        assert status == 0 and "as root by hand after a login" in said, said
        return
    assert status == 1 and "refused: this is typed in a login of shell-ada" in said
    assert len(keys(fake)) == 2 and "usermod" not in str(systemd.said)
    # Somebody else's account can go from there.
    if how != "unknown":
        assert shell("remove", "seb", "--yes")[0] == 0


@pytest.mark.parametrize("times", [1, 2, 9])
def test_a_crontab_that_comes_back(fake, systemd, shell, monkeypatch, times):
    """What the account runs writes it again until it is ended, and cron can have
    started that again meanwhile."""
    os.makedirs(fake.path("spool/cron"))
    looks = []

    def end_those(*_):
        looks.append(1)
        if len(looks) <= times:
            fake.write("spool/cron/shell-seb", "work")
        return True

    monkeypatch.setattr(accounts, "end_those", end_those)
    status, said = shell("remove", "seb", "--yes")
    if times < 9:
        assert status == 0 and os.listdir(fake.path("spool/cron")) == [], said
        assert len(looks) == times + 1  # nothing of it runs any more either
    else:
        assert status == 1 and "the crontab of shell-seb, or a job" in said


def test_whom_the_audit_names(monkeypatch):
    try:
        with open("/proc/self/loginuid") as f:
            number = int(f.read())
    except FileNotFoundError:
        number = processes.NO_AUDIT
    here = None if number == processes.NO_AUDIT else number
    assert processes.login_of(os.getpid()) == here
    assert processes.login_of(4_194_305) is None
    monkeypatch.setattr(
        processes, "open", lambda path: io.StringIO("53170"), raising=False
    )
    assert processes.login_of(1) == 53_170
    monkeypatch.setattr(
        processes, "open", lambda path: io.StringIO("4294967295"), raising=False
    )
    assert processes.login_of(1) is None


def test_no_range_for_a_new_account(fake, systemd, shell, mine):
    """`useradd` gave some. Those that root gives later stay."""
    fake.write("etc/subuid", "shell-seb:7:3\nshell-eve:165536:65536\nshell-eve:9:0\n")
    fake.write("etc/subgid", "shell-eve:300000:10\n")
    line = write_key_line(NEW, "eve")
    systemd.tool("usermod", TOOL + 'case "$*" in *subgid*) exit 1; esac\n')
    status, said = shell("allow", line, "--yes")
    assert status == 1 and "--del-subgids" in said and len(keys(fake)) == 2
    systemd.tool("usermod", TOOL)
    assert shell("allow", line, "--yes")[0] == 0
    taken = [one for one in systemd.said if "--del-sub" in one]
    assert (
        taken
        == [
            "usermod --del-subuids 165536-231071 shell-eve",
            "usermod --del-subgids 300000-300009 shell-eve",
        ]
        * 2  # the second time for another account
    )
    assert shell("allow", write_key_line(NEW, "eve"), "--yes")[0] == 0
    assert shell("allow", write_key_line(SEB, "seb"), "--yes")[0] == 0
    assert len([one for one in systemd.said if "--del-sub" in one]) == 4


def test_a_home_where_something_is_mounted(fake, systemd, mine):
    account = fake.machine.user("shell-seb")
    inside = os.path.realpath(fake.path("home/shell-seb/usb"))
    fake.write("run/mounts", f"40 36 8:1 / {inside} rw - ext4 /dev/sdb1 rw\n")
    with pytest.raises(Unusable, match="usb is mounted there"):
        accounts.delete_home(fake.machine, account)
    # What is mounted elsewhere can have any name.
    names = f"40 36 8:1 / {inside[:-4]}x rw - ext4 /dev/sdb1 rw\n".encode()
    names += f"41 36 8:1 /a\x0b{inside} /mnt/c rw - ext4 x rw\n".encode()
    names += b"41 36 0:50 / /mnt/a\rb\r\xff\x0b\x85 rw - fuse x rw\n"
    pathlib.Path(fake.path("run/mounts")).write_bytes(names)
    accounts.delete_home(fake.machine, account)
    accounts.delete_home(fake.machine, account)  # there is none any more
    assert os.listdir(fake.path("home")) == ["shell-ada"]


@pytest.mark.parametrize("homes", ["our homes", "a\tb", "a\nb", "a\\b", "a\\040b"])
def test_a_mount_where_the_homes_have_a_blank(fake, systemd, shell, mine, homes):
    """`/home` can be a link of root to such a path, and the kernel writes it so."""
    os.rename(fake.path("home"), fake.path(homes))
    os.symlink(homes, fake.path("home"))
    (letter := pathlib.Path(fake.path("home/shell-seb/a_letter"))).write_text("a")
    real = os.path.realpath(fake.path("home/shell-seb"))
    escaped = {"\\": r"\134", " ": r"\040", "\t": r"\011", "\n": r"\012"}
    for name, blank in escaped.items():
        real = real.replace(name, blank)
    fake.write("run/mounts", f"40 36 8:1 / {real}/usb rw - ext4 /dev/sdb1 rw\n")
    status, said = shell("remove", "seb", "--purge", "--yes")
    assert status == 1 and "shell-seb/usb is mounted there: `umount` it" in said
    assert letter.exists()
    fake.write("run/mounts", f"40 36 8:1 / {real}\\040usb rw - ext4 /dev/sdb1 rw\n")
    assert shell("remove", "seb", "--purge", "--yes")[0] == 0
    assert not letter.exists()


@pytest.mark.parametrize("what", ["no table", "a line cut short", "a link"])
def test_mounts_that_cannot_be_read_for_sure(fake, systemd, mine, monkeypatch, what):
    account, table = fake.machine.user("shell-seb"), fake.path("run/mounts")
    look = f"look at {table}"
    if what == "no table":
        os.unlink(table)
    elif what == "a line cut short":
        fake.write("run/mounts", "36 35 98:0 / / rw - ext4 /dev/vda1 rw\n40 36 8:1\n")
    else:
        look, real = f"look at {fake.path('home')}", os.path.realpath

        def refused(path, strict=False):
            if strict:
                raise PermissionError(13, "Permission denied", path)
            return real(path)

        monkeypatch.setattr(accounts.os.path, "realpath", refused)
    with pytest.raises(Unusable, match="cannot be told") as error:
        accounts.delete_home(fake.machine, account)
    assert look in str(error.value) and os.path.isdir(fake.path("home/shell-seb"))


@pytest.mark.parametrize("answers", [True, False])
@pytest.mark.parametrize("does", [accounts.put_home_aside, accounts.delete_home])
def test_what_a_person_mounted_over_their_home(
    fake, systemd, mine, monkeypatch, does, answers
):
    """The kernel can refuse to say to root what it is, and nobody can move it."""
    account, home = fake.machine.user("shell-seb"), fake.path("home/shell-seb")
    real = os.lstat

    def refused(path, **more):
        if path == home and not answers:
            raise PermissionError(13, "Permission denied")
        return real(path, **more)

    monkeypatch.setattr(accounts.os, "lstat", refused)
    where = os.path.realpath(home)
    fake.write("run/mounts", f"40 36 0:50 / {where} rw - fuse.x x rw\n")
    with pytest.raises(Unusable, match="shell-seb is mounted there: `umount` it"):
        does(fake.machine, account)
    fake.write("run/mounts", "36 35 98:0 / / rw - ext4 /dev/vda1 rw\n")
    if answers:
        assert "stays" not in (does(fake.machine, account) or "")
    else:  # for another reason
        with pytest.raises(Unusable, match="shell-seb: Permission denied"):
            does(fake.machine, account)


def test_what_is_mounted_inside_goes_aside_with_the_home(fake, systemd, mine):
    account = fake.machine.user("shell-seb")
    inside = os.path.realpath(fake.path("home/shell-seb/usb"))
    fake.write("run/mounts", f"40 36 0:50 / {inside} rw - fuse.x x rw\n")
    assert "Its home is now " in accounts.put_home_aside(fake.machine, account)


@pytest.mark.parametrize("words", [["--yes"], ["--purge", "--yes"]])
@pytest.mark.parametrize("is_what", ["a directory", "a link", "a file"])
def test_a_home_that_was_there_before(
    fake, systemd, shell, monkeypatch, words, is_what
):
    """Of another number, as a backup is: `allow` refuses it, and what it tells root to
    type then moves and deletes nothing. The uninstaller types the first of the two."""
    home = pathlib.Path(fake.path("home/shell-eve"))
    kept = home
    if is_what == "a file":
        home.write_text("a letter")
    else:
        if is_what == "a link":
            kept = pathlib.Path(fake.path("backup"))
            home.symlink_to("../backup")
        kept.mkdir(0o755)
        kept = kept / "a_letter"
        kept.write_text("a letter")
    rest = '&& : > "made-$user"\n'
    systemd.tool("useradd", TOOL + USERADD.split("mkdir -p")[0] + "true " + rest)
    fake.accounts.gives = 4242
    monkeypatch.setattr(accounts, "free_number", lambda machine: 4242)
    stays = f"{home} stays as it is: it does not belong to shell-eve."
    for again in False, True:
        status, said = shell("allow", write_key_line(NEW, "eve"), "--yes")
        assert status == 1 and (stays in said) == again, said
        assert "Type the same command again, or `" in said and "remove eve`" in said
    os.unlink(systemd.here / "said")
    status, said = shell("remove", "eve", *words)
    assert status == 0 and stays in said and said.endswith("Done.\n"), said
    assert "userdel shell-eve" in systemd.said and "home is now" not in said
    assert kept.read_text() == "a letter" and os.path.lexists(home)
    assert not os.path.exists(f"{home}.4242")


@pytest.mark.parametrize("words", [["--yes"], ["--purge", "--yes"]])
@pytest.mark.parametrize(
    "where", ["srv/www", "srv/fresh", "srv/none/www", "srv/www/index/www", "/", ""]
)
def test_a_home_that_root_pointed_elsewhere(fake, systemd, shell, words, where):
    """`usermod -d`. An empty one of root's, or with start-up files alone, looks like a
    home that `allow` had not filled, but `allow` makes none of that name."""
    for name, mode in (("srv", 0o777), ("srv/www", 0o755), ("srv/fresh", 0o700)):
        os.mkdir(fake.path(name))
        os.chmod(fake.path(name), mode)
    fake.write("srv/www/index", "a site")
    home = fake.path(where) if where.startswith("srv") else where
    row = fake.machine.user("shell-seb")
    row = pwd.struct_passwd([*row[:5], home, row[6]])
    real = fake.machine.user
    object.__setattr__(
        fake.machine,
        "user",
        lambda name: row if real(name)[2] == row[2] else real(name),
    )
    status, said = shell("remove", "seb", *words)
    assert status == 0 and "userdel shell-seb" in systemd.said, said
    stays = f"{home or '/'} stays as it is: it does not belong to shell-seb.\n"
    assert (stays in said) == (where not in ("srv/none/www", "srv/www/index/www"))
    assert f"Its home, {home}, is " in said and "home is now" not in said
    assert content(fake, "srv/www/index") == "a site"
    assert sorted(os.listdir(fake.path("srv"))) == ["fresh", "www"]
    assert "shell-seb" in os.listdir(fake.path("home"))


def test_a_home_put_aside_that_is_not_ours(fake, systemd, mine):
    """`--purge` takes what `remove` put aside, and nothing else of that name."""
    account = fake.machine.user("shell-seb")
    aside = accounts._aside(account)
    os.mkdir(aside, 0o755)
    said = accounts.delete_home(fake.machine, account)
    assert said == f"{aside} stays as it is: it does not belong to shell-seb."
    os.chmod(aside, 0o700)
    assert accounts.delete_home(fake.machine, account) is None
    assert os.listdir(fake.path("home")) == ["shell-ada"]


def test_what_root_put_beside_a_home_put_aside(fake, systemd, mine):
    account = fake.machine.user("shell-seb")
    aside = pathlib.Path(accounts._aside(account))
    accounts.put_home_aside(fake.machine, account)
    (aside / "shell-seb/a_letter").write_text("theirs")
    (aside / "another_backup").write_text("root's")
    said = accounts.delete_home(fake.machine, account)
    assert said == f"{aside} stays: what else is in it was not put there by the shell."
    assert os.listdir(aside) == ["another_backup"]
    os.unlink(aside / "another_backup")
    os.symlink(fake.path("home/shell-ada"), aside / "shell-seb")
    said = accounts.delete_home(fake.machine, account)
    assert said == f"{aside}/shell-seb stays as it is: it does not belong to shell-seb."
    os.unlink(aside / "shell-seb")
    assert accounts.delete_home(fake.machine, account) is None
    assert os.listdir(fake.path("home")) == ["shell-ada"]


def test_a_home_that_is_very_deep(fake, systemd, mine, shell):
    """Nobody but its person says how deep it is."""
    at = os.open(fake.path("home/shell-seb"), os.O_RDONLY)
    for _ in range(3_000):
        os.mkdir("d", dir_fd=at)
        below = os.open("d", os.O_RDONLY, dir_fd=at)
        os.close(at)
        at = below
    os.close(at)
    status, said = shell("remove", "seb", "--purge", "--yes")
    assert status == 0, said[-300:]
    assert os.listdir(fake.path("home")) == ["shell-ada"]


def test_an_error_that_nobody_thought_of(fake, systemd, shell, monkeypatch):
    shell("on")
    fake.people(seb=reference.PASSKEY)

    def fails(*_):
        raise RecursionError

    monkeypatch.setattr(accounts, "delete_home", fails)
    status, said = shell("remove", "seb", "--purge", "--yes")
    assert status == 1 and "RecursionError\nIt is not finished" in said
    assert not systemd.listens


def test_one_command_at_a_time(fake, systemd, shell):
    with root.alone(fake.machine):
        for words in (("allow", write_key_line(NEW, "eve")), ("remove", "seb")):
            status, said = shell(*words, "--yes")
            assert status == 1 and "another `shell` command" in said


def test_the_groups_of_an_account():
    me = pwd.getpwuid(os.getuid())
    names = settings.Machine().groups(me)
    assert grp.getgrgid(me.pw_gid).gr_name in names
