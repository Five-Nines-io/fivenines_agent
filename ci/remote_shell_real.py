"""The remote shell on a real machine: the real units under systemd, the real
program as root, and an account with sudo.

    sudo PYTHON -m ci.remote_shell_real [--again] [TEST ...]

at the root of the repository.

Only on a throwaway machine (a CI runner, a VM): it makes accounts, writes
/etc/fivenines_shell and a rule of sudo, and installs the units. The agent is
there already, /opt/fivenines/fivenines_agent and its account `fivenines`.

This program plays the agent, as its account, with the relay, the page and the
server that stores of the tests behind it. PYTHON needs `cryptography`.
"""

import os
import pathlib
import pwd
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
import traceback
import uuid

from fivenines_agent.shell import local
from fivenines_agent.shell.forms import write_key_line
from fivenines_agent.shell.machine import Machine
from fivenines_agent.shell.settings import write_identity
from tests import remote_shell_reference as reference
from tests.shell_agent import Agent, wait_for
from tests.shell_machine import RECORDING_KEY, connected, start

ROOT = pathlib.Path(__file__).resolve().parent.parent
LAUNCHER = "/opt/fivenines/fivenines_agent"
SETTINGS = pathlib.Path("/etc/fivenines_shell")
RUN = pathlib.Path("/run/fivenines-shell")
UNITS = (
    "fivenines-shell.socket",
    "fivenines-shell@.service",
    "fivenines-shell-reap@.service",
)
ACCOUNT = "shell-seb"
SUDO = pathlib.Path("/etc/sudoers.d/shell-seb")
WAY_BACK = RUN / "sessions" / f"{reference.SESSION}.sock"

failed = []


def check(what, right, seen=""):
    print(f"{'PASS' if right else 'FAIL'}: {what}", flush=True)
    if not right:
        failed.append(what)
        print(f"    seen: {seen!r}", flush=True)


def said(*command):
    done = subprocess.run(command, capture_output=True, text=True)
    return (done.stdout + done.stderr).strip()


def show(name, unit):
    return said("systemctl", "show", "-p", name, unit).partition("=")[2]


# --- the machine ------------------------------------------------------------------


def write(path, text, mode=0o644):
    path.write_text(text)
    path.chmod(mode)


def install():
    """What `shell allow` does."""
    if not said("getent", "passwd", ACCOUNT):
        subprocess.run(["useradd", "-m", "-s", "/bin/bash", ACCOUNT], check=True)
    write(SUDO, f"{ACCOUNT} ALL=(ALL) NOPASSWD: ALL\n", 0o440)
    SETTINGS.mkdir(mode=0o755, exist_ok=True)
    write(
        SETTINGS / "config",
        f"rp_id {reference.RP_ID}\norigin {reference.ORIGIN}\n"
        f"recording_key {RECORDING_KEY}\nname web-1\nmax_sessions 2\n",
    )
    write(SETTINGS / "accounts", f"{ACCOUNT} sudo\n", 0o600)
    allow(reference.PASSKEY)
    key = write_identity(reference.IDENTITY, Machine().marks())
    write(SETTINGS / "machine_key", key.decode(), 0o600)
    for unit in UNITS:
        shutil.copyfile(ROOT / "systemd" / unit, f"/etc/systemd/system/{unit}")
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", "--now", UNITS[0]], check=True)


def allow(key):
    line = write_key_line(reference.point(key), "seb")
    write(SETTINGS / "authorized_keys", line + "\n")


# --- the agent ----------------------------------------------------------------------


def connect(path=RUN / "shell.sock", account="fivenines"):
    """As this account: the kernel says who is there."""
    who = pwd.getpwnam(account)
    came = socket.socket(socket.AF_UNIX)
    groups = os.getgroups()
    os.setgroups([])
    os.setegid(who.pw_gid)
    os.seteuid(who.pw_uid)
    try:
        came.connect(str(path))
    finally:
        os.seteuid(0)
        os.setegid(0)
        os.setgroups(groups)
    return came


def session(**more):
    return Agent(connect()).open({"sudo": True}, **more)


def runs(agent, command):
    """What a command prints in the person's shell."""
    agent.page.shown = b""
    agent.type("typed", b"echo '<''<'; " + command.encode() + b"; echo '>''>'\n")
    agent.until(lambda: b">>\r\n" in agent.page.shown)
    shown = agent.page.shown.split(b"<<\r\n", 1)[1].split(b">>\r\n")[0]
    return shown.decode("utf-8", "replace").replace("\r\n", "\n").strip()


def instances():
    """The units of the sessions, those that ended or failed too."""
    listed = said(
        "systemctl",
        "list-units",
        "--all",
        "--plain",
        "--no-legend",
        "fivenines-shell@*",
    )
    return [line.split()[0] for line in listed.splitlines() if line.strip()]


def in_time(right, limit=60):
    """What the cleaner does is done a moment after the unit of a session is gone."""
    try:
        wait_for(right, limit)
    except TimeoutError:
        return False
    return True


def place_is_free(what):
    place = RUN / "places/1"
    right = in_time(lambda: place.read_text() == "")
    check(f"{what}: its place is free", right, place.read_text())


def leaves_nothing(what):
    try:
        wait_for(lambda: not instances(), 15)
    except TimeoutError:
        pass
    check(f"{what}: no unit is left", not instances(), instances())
    mine = said("pgrep", "-u", ACCOUNT)
    check(f"{what}: no process of the account is left", not mine, mine)
    right = in_time(lambda: not list(WAY_BACK.parent.iterdir()))
    check(f"{what}: no way back is left", right)


# --- the tests --------------------------------------------------------------------------


def the_socket():
    print("=== the socket", flush=True)
    seen = said("stat", "-c", "%a %U %G", str(RUN / "shell.sock"), str(RUN))
    check(
        "who may connect",
        seen.split("\n") == ["660 root fivenines", "755 root root"],
        seen,
    )
    for account in ("nobody", ACCOUNT):
        try:
            connect(account=account).close()
            check(f"{account} is kept out", False)
        except PermissionError:
            check(f"{account} is kept out", True)


def a_whole_session():
    print("=== a session, from the request to the exit", flush=True)
    agent = session(size=(100, 30))
    unit = instances()[0]
    main = show("MainPID", unit)
    check("the terminal's size", runs(agent, "stty size") == "30 100")
    number = pwd.getpwnam(ACCOUNT).pw_uid
    seen = runs(agent, "id -un; whoami; cat /proc/self/loginuid; echo; umask; pwd")
    check(
        "whose shell it is",
        seen == f"{ACCOUNT}\n{ACCOUNT}\n{number}\n0022\n/home/{ACCOUNT}",
        seen,
    )
    seen = runs(agent, "stat -c '%U %a' $(tty)")
    check("the terminal is its own", seen == f"{ACCOUNT} 600", seen)
    seen = runs(agent, "sudo -n id -u; sudo -n cat /proc/self/loginuid")
    check(
        "sudo works, and the audit still names the account",
        seen == f"0\n{number}",
        seen,
    )
    seen = runs(
        agent, "env | grep -E '^(LD_|OPENSSL|PYTHON|_PYI|_MEI|INVOCATION|JOURNAL)'"
    )
    check("nothing of the program is in its environment", seen == "", seen)
    seen = runs(
        agent, "command grep -E 'NoNewPrivs|Seccomp:|SigIgn|SigBlk' /proc/$$/status"
    )
    check(
        "nothing is taken from it",
        re.findall(r":\s*(\w+)", seen)[-2:] == ["0", "0"],
        seen,
    )
    here = os.readlink("/proc/1/ns/net")
    seen = runs(agent, "readlink /proc/self/ns/net")
    check("the shell has the machine's network", seen == here, seen)
    seen = os.readlink(f"/proc/{main}/ns/net")
    check("the program does not", seen != here, seen)
    # Some systems move what sudo starts to a unit of its own: `a_program_that_is_killed`.
    seen = runs(agent, "cat /proc/$$/cgroup")
    check("the shell stays in the unit", unit in seen, seen)
    seen = said("systemctl", "stop", unit)
    check(
        "it cannot be stopped by hand",
        "refused" in seen and show("MainPID", unit) == main,
        seen,
    )
    agent.type("typed", b"exit\n")
    agent.end()
    check("the page is told why it ended", agent.page.closed == 1, agent.page.closed)
    check("the recording is whole", agent.store.verdict()[0] == "whole")
    leaves_nothing("after an exit")
    log = said("journalctl", "_UID=0", "-u", unit, "--no-pager", "-o", "cat")
    check(
        "the log says how it ended",
        "ended: exit" in log and "the recording's hash: " in log,
        log,
    )
    check("nothing was imported late", "late import" not in log, log)


STAYS = (
    "trap '' HUP TERM; (setsid sleep 1000 &); (setsid sudo -n sleep 1000 &);"
    " (sudo -n nohup setsid sleep 1000 > /dev/null 2>&1 &)"
)
# Processes that have numbers of their own, with a first one of theirs.
NAMESPACE = "unshare --user --map-root-user --pid --fork"


def starts_what_stays(agent):
    runs(agent, STAYS)
    seen = runs(agent, f"{NAMESPACE} true && echo allowed")
    if seen != "allowed":
        print(f"SKIP: this machine refuses {NAMESPACE}: {seen}", flush=True)
        return
    runs(agent, f"({NAMESPACE} sleep 1000 > /dev/null 2>&1 &)")
    ours = os.readlink("/proc/self/ns/pid")

    def others():
        every = said("pgrep", "-fx", "sleep 1000").split()
        return {_namespace(pid) for pid in every} - {ours, None}

    wait_for(others)


def _namespace(pid):
    try:
        return os.readlink(f"/proc/{pid}/ns/pid")
    except OSError:
        return None


def a_close():
    print("=== the person closes, with programs that want to stay", flush=True)
    agent = session()
    starts_what_stays(agent)
    before = said("pgrep", "-cx", "sleep")
    agent.type("close")
    agent.end()
    check("the page is told", agent.page.closed == 2, agent.page.closed)
    after = said("pgrep", "-fa", "sleep 1000")
    check(f"root's own programs ended too ({before} there were)", not after, after)
    leaves_nothing("after a close")


def the_agent_starts_again():
    print("=== the agent starts again", flush=True)
    agent = session()
    first = runs(agent, "echo $$")
    agent.here.close()
    for account in ("nobody", ACCOUNT):
        try:
            connect(WAY_BACK, account).close()
            check(f"{account} has no way back", False)
        except PermissionError:
            check(f"{account} has no way back", True)
    agent.here = connect(WAY_BACK)
    agent.here.settimeout(20)
    agent.reader = local.Reader()
    agent.up.clear()
    check("it is the same shell", runs(agent, "echo $$") == first)
    agent.type("typed", b"exit\n")
    agent.end()
    check("the recording is whole", agent.store.verdict()[0] == "whole")
    leaves_nothing("after a way back")


def the_ends_from_root():
    print("=== a TERM, and what root's files say then", flush=True)
    off = SETTINGS / "off"
    for what, reason, before, after in (
        ("the machine stops", 11, lambda: None, lambda: None),
        ("`off`", 7, off.touch, off.unlink),
        (
            "the key is gone",
            8,
            lambda: allow(reference.OTHER_PASSKEY),
            lambda: allow(reference.PASSKEY),
        ),
    ):
        agent = session()
        starts_what_stays(agent)
        before()
        os.kill(int(show("MainPID", instances()[0])), signal.SIGTERM)
        agent.end()
        after()
        check(f"{what}: {reason}", agent.page.closed == reason, agent.page.closed)
        check(f"{what}: the recording is whole", agent.store.verdict()[0] == "whole")
        leaves_nothing(what)


def a_program_that_is_killed():
    print("=== the program itself is killed", flush=True)
    agent = session()
    starts_what_stays(agent)
    unit = instances()[0]
    # In a login of root's: only the audit's number tells it.
    runs(agent, "(sudo -n -i setsid sleep 1001 > /dev/null 2>&1 &)")
    wait_for(lambda: _sleeps(1001))
    says_where_logins_are(1001)
    os.kill(int(show("MainPID", unit)), signal.SIGKILL)
    agent.end()
    wait_for(lambda: not instances(), 30)
    check("no way back is left of it", in_time(lambda: not WAY_BACK.exists()))
    place_is_free("after a kill")
    after = said("pgrep", "-fa", "sleep 100[01]")
    check(
        "systemd ends the rest", not after and not said("pgrep", "-u", ACCOUNT), after
    )
    agent = session()
    check("the same session can open again", runs(agent, "echo again") == "again")
    agent.type("close")
    agent.end()
    leaves_nothing("after a kill")


def _sleeps(number):
    return said("pgrep", "-fx", f"sleep {number}")


def _in_time(number):
    try:
        wait_for(lambda: _sleeps(number))
    except TimeoutError:
        return False
    return True


def _place_of(number):
    return pathlib.Path(f"/proc/{_sleeps(number)}/cgroup").read_text()


def says_where_logins_are(number):
    place = _place_of(number)
    if re.search(r"/user\.slice/user-0\.slice/session-[^/]+\.scope$", place, re.M):
        print("    `sudo -i` has a unit of its own", flush=True)
    else:
        print(f"    NO pam_systemd here, `sudo -i` stays: {place}", flush=True)


# As Proxmox starts a virtual machine: the one that asks systemd for a scope waits until
# it is in it, then starts the machine and ends.
START_MACHINE = """#!/bin/sh
busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 \\
    org.freedesktop.systemd1.Manager StartTransientUnit 'ssa(sv)a(sa(sv))' \\
    fivenines-test-$1.scope fail 4 PIDs au 1 $$ Slice s qemu.slice \\
    KillMode s process SendSIGKILL b false 0 > /dev/null || exit 1
until grep -q "qemu.slice/fivenines-test-$1.scope" /proc/$$/cgroup; do sleep 0.1; done
setsid sleep $1 > /dev/null 2>&1 < /dev/null &
"""
WITHOUT_A_UNIT = """#!/bin/sh
setsid sleep $1 > /dev/null 2>&1 < /dev/null &
"""
MACHINES, CONTROLS = ("2001", "2002"), ("3001", "3002")
# A container that another user starts without root, in a unit of their own manager.
BOB, CONTAINER = "fivenines-bob", "2003"
AS_BOB = f"sudo -n -i -u {BOB} systemd-run --user --scope"


def _has_managers():
    """Before 238 the manager of a user cannot take a process of another unit."""
    return int(said("systemctl", "--version").split()[1].split(".")[0]) >= 238


def starts_machines(agent):
    """One with `sudo`, one in the login of root that `sudo -i` opens, the same without a
    unit of their own, and a container of another user."""
    for name, text in ("machine", START_MACHINE), ("control", WITHOUT_A_UNIT):
        write(pathlib.Path(f"/var/tmp/start_{name}"), text, 0o755)
    for name, numbers in ("machine", MACHINES), ("control", CONTROLS):
        for sudo, number in zip(("sudo -n", "sudo -n -i"), numbers):
            runs(agent, f"{sudo} /var/tmp/start_{name} {number}")
            wait_for(lambda: _sleeps(number))
    for number in MACHINES:
        assert "/qemu.slice/" in _place_of(number), _place_of(number)
    says_where_logins_are(CONTROLS[1])
    if not _has_managers():
        print("SKIP: a container of another user: systemd is too old", flush=True)
        return
    if not said("getent", "passwd", BOB):
        subprocess.run(["useradd", "-m", "-s", "/bin/bash", BOB], check=True)
        # Their manager stays when their login ends, as such containers need.
        subprocess.run(["loginctl", "enable-linger", BOB], check=True)
        manager = f"user@{pwd.getpwnam(BOB).pw_uid}.service"
        wait_for(lambda: show("ActiveState", manager) == "active", 60)
    seen = runs(agent, f"{AS_BOB} /var/tmp/start_control {CONTAINER} 2>&1")
    check("a container of another user has started", _in_time(CONTAINER), seen)
    place = _place_of(CONTAINER)
    assert "/user@" in place, place


def machines_go_on(what):
    try:
        for number in (*MACHINES, CONTAINER)[: 3 if _has_managers() else 2]:
            pid = _sleeps(number)
            state = pid and said("ps", "-o", "stat=", "-p", pid)
            whose = "container of a user" if number == CONTAINER else "virtual machine"
            check(f"{what}: a {whose} goes on", state[:1] == "S", state)
        left = [number for number in CONTROLS if _sleeps(number)]
        check(f"{what}: what has no unit of its own ended", not left, left)
    finally:
        for number in MACHINES:
            said("systemctl", "kill", "-s", "KILL", f"fivenines-test-{number}.scope")
        said("pkill", "-KILL", "-fx", f"sleep {CONTAINER}")


def a_cleaner_that_cannot_start():
    print("=== the unit of the cleaner is not there", flush=True)
    unit = pathlib.Path("/etc/systemd/system") / UNITS[2]
    text = unit.read_text()
    unit.unlink()
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    try:
        for _ in range(2):  # both places
            agent = Agent(connect())
            agent.send(agent.request({"sudo": True}, uuid.uuid4().bytes))
            agent.type("resize", struct.pack(">HH", 80, 24))
            agent.until(lambda: agent.page.shown[-2:] == b"$ ")
            main = show("MainPID", instances()[0])
            os.kill(int(main), signal.SIGKILL)
            agent.end()
            wait_for(lambda: not instances(), 30)
        word = _word_of_a_hello()
        check("no place, and it says so", word == "not_cleaned", word)
    finally:
        write(unit, text)
        subprocess.run(["systemctl", "daemon-reload"], check=True)
    began = time.monotonic()
    words = [_word_of_a_hello()]
    while words[-1] == "cleaning" and time.monotonic() < began + 60:
        time.sleep(1)
        words.append(_word_of_a_hello())
    check("with it, an opening has the places back", words[-1] is None, words)
    wait_for(lambda: not instances(), 30)


def _word_of_a_hello():
    """What comes in place of a hello, None when that one comes."""
    late = Agent(connect())
    late.here.settimeout(100)
    late.send(start(uuid.uuid4().bytes), connected())
    try:
        return late.answer()
    finally:
        late.here.close()


def a_virtual_machine():
    print("=== a virtual machine that was started in the session", flush=True)
    off = SETTINGS / "off"
    for what in "a close", "`off`", "a kill of the program":
        agent = session()
        main = int(show("MainPID", instances()[0]))
        starts_machines(agent)
        try:
            if what == "a close":
                agent.type("close")
            elif what == "`off`":
                off.touch()
                os.kill(main, signal.SIGTERM)
            else:
                os.kill(main, signal.SIGKILL)
            agent.end()
        finally:
            off.unlink(missing_ok=True)
        leaves_nothing(f"after {what}")
        machines_go_on(f"after {what}")
        place_is_free(f"after {what}")


BESIDE, IN_UNITS = "5001", ("5002", "5003", "5004")


def _by_ssh(command):
    key = "/run/fivenines-shell-test.key"
    if not os.path.exists(key):
        made = ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key]
        subprocess.run(made, check=True)
        there = pathlib.Path(f"~{ACCOUNT}/.ssh").expanduser()
        there.mkdir(mode=0o700, exist_ok=True)
        shutil.copyfile(key + ".pub", there / "authorized_keys")
        for path in (there, there / "authorized_keys"):
            shutil.chown(path, ACCOUNT, ACCOUNT)
        said("systemctl", "start", "ssh.service")
    options = (
        "BatchMode=yes",
        "StrictHostKeyChecking=no",
        "UserKnownHostsFile=/dev/null",
    )
    more = [part for option in options for part in ("-o", option)]
    return said("ssh", "-q", "-i", key, *more, f"{ACCOUNT}@127.0.0.1", command)


def units_of_the_account():
    """An account that ssh opens as well, and whose manager stays: what the session put
    in its units ends with the session, and a tmux of a login beside it does not."""
    print("=== what the session put in the units of its own account", flush=True)
    if not _has_managers():
        print("SKIP: systemd is too old", flush=True)
        return
    _needs_tmux()
    manager = f"user@{pwd.getpwnam(ACCOUNT).pw_uid}.service"
    subprocess.run(["loginctl", "enable-linger", ACCOUNT], check=True)
    try:
        wait_for(lambda: show("ActiveState", manager) == "active", 60)
        seen = _by_ssh(f"tmux -L beside new -d 'exec sleep {BESIDE}'")
        check("a login by ssh has a tmux", _in_time(BESIDE), seen)
        beside = _sleeps(BESIDE)
        for what in "a close", "a kill of the program":
            agent = session()
            main = int(show("MainPID", instances()[0]))
            runs(agent, "export XDG_RUNTIME_DIR=/run/user/$(id -u)")
            first, second, scope = IN_UNITS
            windows = f"new -d 'exec sleep {first}' \\; neww 'exec sleep {second}'"
            seen = runs(agent, f"tmux -L ours {windows}")
            seen += runs(
                agent, f"(systemd-run --user --scope sh -c 'exec sleep {scope}' 2>&1 &)"
            )
            there = [number for number in IN_UNITS if _in_time(number)]
            check("it has started all three", len(there) == 3, (there, seen))
            for number in IN_UNITS:
                print(f"    {_place_of(number).splitlines()[-1]}", flush=True)
            check("one is in a unit of the manager", manager in _place_of(scope))
            if what == "a close":
                agent.type("close")
            else:
                os.kill(main, signal.SIGKILL)
            agent.end()
            wait_for(lambda: not instances(), 30)
            place_is_free(f"after {what}")
            left = [number for number in IN_UNITS if _sleeps(number)]
            check(f"after {what}: nothing of the session is left", not left, left)
            state = said("ps", "-o", "stat=", "-p", beside)
            check(f"after {what}: the login beside it goes on", state[:1] == "S", state)
    finally:
        said("loginctl", "disable-linger", ACCOUNT)
        said("systemctl", "stop", manager)
        for number in (BESIDE, *IN_UNITS):
            said("pkill", "-KILL", "-fx", f"sleep {number}")
    wait_for(lambda: not said("pgrep", "-u", ACCOUNT), 30)


def a_login_below_another_unit():
    """What root has put elsewhere keeps what it starts, a login of its own too."""
    print("=== a login that a program of another unit makes", flush=True)
    script = "/var/tmp/start_login"
    text = '#!/bin/sh\nsu - nobody -s /bin/sh -c "sleep 4001"\necho "it ended: $?"\n'
    write(pathlib.Path(script), text, 0o755)
    agent = session()
    unit = "fivenines-test-4001"
    away = f"systemd-run --scope --unit={unit} setsid {script}"
    runs(agent, f"(sudo -n {away} > /dev/null 2>&1 &)")
    try:
        wait_for(lambda: _sleeps(4001), 60)
        print(f"    it is in {_place_of(4001).splitlines()[-1]}", flush=True)
        agent.type("close")
        agent.end()
        leaves_nothing("after a close")
        check("the login goes on", _sleeps(4001))
        above = said("pgrep", "-fx", f"/bin/sh {script}")
        check("and who made it", above)
    finally:
        said("systemctl", "kill", "-s", "KILL", f"{unit}.scope")
        said("pkill", "-KILL", "-fx", "sleep 4001")


def a_machine_that_stops_later():
    """The session is over, and its recording is still on its way."""
    print("=== a virtual machine stops after the end", flush=True)
    write(pathlib.Path("/var/tmp/start_machine"), START_MACHINE, 0o755)
    number = MACHINES[0]
    agent = session()
    main = show("MainPID", instances()[0])
    runs(agent, f"sudo -n /var/tmp/start_machine {number}")
    wait_for(lambda: _sleeps(number))
    agent.stores = False
    agent.type("close")
    agent.until(lambda: agent.page.closed == 2)
    wait_for(lambda: (RUN / "places/1").read_text() == "", 30)
    machine = _sleeps(number)
    above = said("ps", "-o", "ppid=", "-p", machine)
    check("it is below the program", above == main, (above, main))
    said("systemctl", "kill", "-s", "KILL", f"fivenines-test-{number}.scope")
    try:
        wait_for(lambda: not said("ps", "-o", "stat=", "-p", machine))
    except TimeoutError:
        pass
    left = said("ps", "-o", "stat=", "-p", machine)
    check("nothing is left of its number", not left, left)
    check("the program is still there", show("MainPID", instances()[0]) == main)
    agent.stores = True
    agent.send(agent.store.stored())
    agent.lose(local.RECORDING, 1000)
    agent.end()
    leaves_nothing("after the recording left")


PACKAGE = "fivenines-shell-test"
SLOW = """#!/bin/sh
# It stops what it started, and waits until it is gone.
daemon=$(setsid sleep 1000 > /dev/null 2>&1 & echo $!)
touch /run/fivenines-shell-test.begun
sleep 8
kill $daemon
while kill -0 $daemon 2> /dev/null; do sleep 0.1; done
[ ! -e /var/tmp/says_much ] || seq 300000
echo the slow one is done
"""
SAYS_MUCH = pathlib.Path("/var/tmp/says_much")
# 40,000 rows of the kernel's table: every other byte of some files.
MANY_LOCKS = """
import fcntl, tempfile, time
files = [tempfile.TemporaryFile() for _ in range(40)]
for f in files:
    for at in range(1999, 0, -2):
        fcntl.lockf(f, fcntl.LOCK_EX, 1, at)
print("locked", flush=True)
time.sleep(1000)
"""
WITH_SUDO = "sudo -n {install}"
# This one gives what a script prints to the terminal as it comes. apt goes through a
# terminal of its own and loses the end when its reader is slow.
BY_ITSELF = "sudo -n dpkg -i {file}"
IN_ANOTHER_UNIT = {
    "systemd-run": "sudo -n systemd-run --scope --quiet dpkg -i {file}",
    "tmux": "sudo -n -i tmux new '{install}'",
}


def a_package():
    print("=== the person closes while apt installs a package", flush=True)
    # Through a pipe: the one that reads what apt says must stay as well.
    apt_goes_on(" 2>&1 | tee /var/tmp/said")


def a_package_under_a_terminal_of_sudo():
    print("=== the same, when sudo gives apt a terminal of its own", flush=True)
    rule = SUDO.read_text()
    write(SUDO, f"Defaults:{ACCOUNT} use_pty\n{rule}", 0o440)
    try:
        apt_goes_on("")
    finally:
        write(SUDO, rule, 0o440)


def a_package_that_says_much():
    """The table of the locks is long, so each look for them takes long."""
    print("=== the same, and it prints a lot while each look is slow", flush=True)
    others = subprocess.Popen(
        [sys.executable, "-c", MANY_LOCKS], stdout=subprocess.PIPE, text=True
    )
    try:
        check("the locks are there", others.stdout.readline() == "locked\n")
        SAYS_MUCH.touch()
        began = time.monotonic()
        apt_goes_on(" 2>&1 | tee /var/tmp/said", BY_ITSELF)
        took = time.monotonic() - began
        print(f"    it took {took:.0f} s", flush=True)
        # One look for each 32 KiB of these 2 MB takes minutes.
        check("it did not wait for our looks", took < 90, took)
    finally:
        SAYS_MUCH.unlink(missing_ok=True)
        others.kill()
        others.wait()


def _needs_tmux():
    if not shutil.which("tmux"):
        needs = ("tmux", "dbus-user-session")
        subprocess.run(["apt-get", "install", "-y", "-qq", *needs], check=True)


def a_package_in_another_unit():
    """A tmux of today gives each of its windows a unit, where root's own manager can
    be asked for one."""
    _needs_tmux()
    for what, how in IN_ANOTHER_UNIT.items():
        print(f"=== the same, with {what}", flush=True)
        apt_goes_on("", how)


def a_package_on_btrfs():
    """`stat` and the kernel's table have two numbers for such a disk. And there is a
    mount whose name is no text."""
    print("=== the same, on btrfs", flush=True)
    if not shutil.which("mkfs.btrfs"):
        subprocess.run(["apt-get", "install", "-y", "-qq", "btrfs-progs"], check=True)
    image, disk, odd = "/var/tmp/disk", "/var/tmp/btrfs", b"/var/tmp/\xff"
    dpkg = pathlib.Path("/var/lib/dpkg")
    for path in (disk, odd):
        os.makedirs(path, exist_ok=True)
    try:
        for command in (
            ["truncate", "-s", "1G", image],
            ["mkfs.btrfs", "-q", "-f", image],
            ["mount", "-o", "loop", image, disk],
            ["btrfs", "subvolume", "create", f"{disk}/dpkg"],
            ["cp", "-a", f"{dpkg}/.", f"{disk}/dpkg"],
            ["mount", "--bind", f"{disk}/dpkg", str(dpkg)],
            ["mount", "-t", "tmpfs", "tmpfs", odd],
        ):
            subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
        known = said("findmnt", "-no", "MAJ:MIN", str(dpkg)).split()[-1]
        found = (dpkg / "lock-frontend").stat().st_dev
        two = f"{os.major(found)}:{os.minor(found)}", known
        check("it has two numbers", two[0] != two[1], two)
        apt_goes_on(" 2>&1 | tee /var/tmp/said")
    finally:
        for path in (odd, str(dpkg), disk):
            subprocess.run(["umount", "-l", path])
        os.unlink(image)


def _of_the_postinst():
    [pid] = said("pgrep", "-fx", "sleep 8").split()
    return pathlib.Path(f"/proc/{pid}/cgroup").read_text().splitlines()[-1]


def _is_away(where, how):
    if how != IN_ANOTHER_UNIT["tmux"]:
        return "/run-" in where
    if "libsystemd" in said("ldd", shutil.which("tmux")):
        return "/tmux-spawn-" in where
    print("    SKIP: the tmux of this system makes no units", flush=True)
    return True


def apt_goes_on(pipe, how=WITH_SUDO):
    tree = pathlib.Path("/root/fivenines-shell-test")
    shutil.rmtree(tree, ignore_errors=True)
    (tree / "DEBIAN").mkdir(parents=True)
    tree.chmod(0o755)
    write(
        tree / "DEBIAN/control",
        f"Package: {PACKAGE}\nVersion: 1\nArchitecture: all\n"
        "Maintainer: test <test@example.org>\nDescription: a slow one\n",
    )
    write(tree / "DEBIAN/postinst", SLOW, 0o755)
    said("dpkg-deb", "-b", str(tree), f"/var/tmp/{PACKAGE}.deb")
    begun = pathlib.Path("/run/fivenines-shell-test.begun")
    begun.unlink(missing_ok=True)
    agent = session()
    unit, terminal = instances()[0], runs(agent, "tty")
    # The machine may be at its own updates.
    file = f"/var/tmp/{PACKAGE}.deb"
    install = f"apt-get -o DPkg::Lock::Timeout=60 install -y {file}"
    line = how.format(install=install, file=file) + pipe
    agent.type("typed", line.encode() + b"\n")
    try:
        wait_for(begun.exists, 90)
        agent.here.settimeout(120)  # nothing is said while apt works
        if how in IN_ANOTHER_UNIT.values():
            where = _of_the_postinst()
            print(f"    it is in {where}", flush=True)
            check("which is a unit of its own", _is_away(where, how), where)
        elif not pipe:
            # It dies with the sudo that holds its other side.
            its = "/dev/" + said("ps", "-o", "tty=", "-C", "apt-get").split()[0]
            check("apt has a terminal of sudo", its.startswith("/dev/pts/"), its)
            check("which is not the shell's", its != terminal, (its, terminal))
        agent.type("close")
        agent.end()
        check("the page is told", agent.page.closed == 2, agent.page.closed)
        verdict, text = agent.store.verdict()[:2]
        done = verdict == "whole" and b"the slow one is done" in text
        if how != IN_ANOTHER_UNIT["tmux"]:  # which shows what it wants
            check("the recording has what was said after the close", done, text[-500:])
        leaves_nothing("after a package")
        status = said("dpkg-query", "-W", "-f", "${Status}", PACKAGE)
        check("it is installed whole", status == "install ok installed", status)
        log = said("journalctl", "-u", unit, "--no-pager", "-o", "cat")
        check("the log says who was waited for", "it may finish" in log, log)
    finally:
        said("dpkg", "--purge", "--force-all", PACKAGE)


# argv: "read" or "number", the file of a lock, and a program that is setuid.
NOBODY_S_LOCK = """
import fcntl, os, sys
how, path, *program = sys.argv[1:]
if how == "read":
    f = open(path)
    fcntl.flock(f, fcntl.LOCK_EX)
else:
    wanted, mine, number = os.stat(path).st_ino, "/dev/shm/mine", 0
    while number < wanted:
        os.close(os.open(mine, os.O_CREAT | os.O_WRONLY))
        number = os.stat(mine).st_ino
        if number < wanted:
            os.unlink(mine)
    if number > wanted:
        sys.exit("it is past that number")
    f = open(mine, "w")
    fcntl.lockf(f, fcntl.LOCK_EX)
os.set_inheritable(f.fileno(), True)
print("it is locked", flush=True)
os.execvp(program[0], program)
"""


def a_lock_of_no_package_manager():
    """Of a person without sudo, handed to a program that acts as root and waits."""
    print("=== a lock of somebody without sudo", flush=True)
    path = next(p for p in Machine().package_locks if os.path.exists(p))
    readable = os.stat(path).st_mode & 0o004
    script = pathlib.Path("/var/tmp/nobody_s_lock.py")
    write(script, NOBODY_S_LOCK)
    programs = ["su"]
    if "sudo-rs" not in said("sudo", "--version"):  # it asks nobody without a rule
        programs.append("sudo -k id")
    rule = SUDO.read_text()
    SUDO.unlink()
    try:
        for how in ("read", "number") if readable else ("number",):
            for program in programs:
                # A new one counts its files from the first number.
                said("mount", "-t", "tmpfs", "tmpfs", "/dev/shm")
                try:
                    _is_not_waited_for(f"{how} {path} {program}", program.split()[0])
                finally:
                    said("umount", "-l", "/dev/shm")
    finally:
        write(SUDO, rule, 0o440)


def _is_not_waited_for(what, name):
    print(f"--- {what}", flush=True)
    agent = session()
    unit = instances()[0]
    python = shutil.which("python3") or sys.executable
    before = set(said("pgrep", "-x", name).split())  # this can run by `sudo` itself
    agent.type("typed", f"{python} /var/tmp/nobody_s_lock.py {what}\n".encode())
    wait_for(lambda: set(said("pgrep", "-x", name).split()) - before, 300)
    [pid] = set(said("pgrep", "-x", name).split()) - before
    accounts = said("grep", "Uid", f"/proc/{pid}/status")
    rows = [r for r in said("cat", "/proc/locks").split("\n") if f" {pid} " in r]
    print(f"    {accounts}; {rows}", flush=True)
    check("it acts as root, and has its lock", rows and "\t0" in accounts, rows)
    time.sleep(3)  # it asks for a password
    agent.here.settimeout(15)
    agent.type("close")
    try:
        agent.end()
        check("the end takes seconds", True)
    except TimeoutError:
        check("the end takes seconds", False)
        said("systemctl", "kill", "-s", "TERM", unit)
        agent.end()
    leaves_nothing("after it")
    log = said("journalctl", "-u", unit, "--no-pager", "-o", "cat")
    check("nobody was waited for", "it may finish" not in log, log)


def a_burst():
    print("=== a burst of connections", flush=True)
    for _ in range(60):
        connect().close()
    wait_for(lambda: not instances(), 180)
    most = int(show("MaxConnections", UNITS[0]))
    came = [connect() for _ in range(most + 5)]
    # At once: a program that nobody talks to hangs up as well, but later.
    wait_for(lambda: sum(map(is_closed, came)) >= 5)
    dropped = sum(map(is_closed, came))
    check("past the socket's limit they are dropped", dropped == 5, dropped)
    for one in came:
        one.close()
    wait_for(lambda: not instances(), 180)
    state = show("ActiveState", UNITS[0])
    check("the socket still listens", state == "active", state)


def is_closed(connection):
    try:
        return connection.recv(1, socket.MSG_DONTWAIT | socket.MSG_PEEK) == b""
    except BlockingIOError:
        return False


def more_than_the_places():
    print("=== six requests at once, for two places", flush=True)
    agents = [Agent(connect()) for _ in range(6)]
    for agent in agents:
        agent.here.settimeout(100)  # they all start at once
    requests = [a.request({"sudo": True}, uuid.uuid4().bytes) for a in agents]
    for agent, request in zip(agents, requests):
        agent.send(request)
    words = [agent.answer() for agent in agents]
    check(
        "two are accepted, the others are told `busy`",
        sorted(map(str, words)) == ["None"] * 2 + ["busy"] * 4,
        words,
    )
    late = Agent(connect())
    late.here.settimeout(100)
    late.send(start(uuid.uuid4().bytes), connected())
    word = late.answer()
    check("one that comes later is told so in place of the hello", word == "busy", word)
    for agent, word in zip(agents, words):
        if word is None:
            size = struct.pack(">HH", 80, 24)
            agent.type("resize", size)
            agent.until(lambda: agent.page.shown[-2:] == b"$ ")
            check("an accepted one has its shell", runs(agent, "echo here") == "here")
            agent.type("close")
    for agent in [*agents, late]:
        agent.end()
    check("nobody hangs", True)
    leaves_nothing("after a burst")


def main():
    if os.geteuid() != 0 or not os.access(LAUNCHER, os.X_OK):
        sys.exit(f"this runs as root, with {LAUNCHER} there")
    wanted = [name for name in sys.argv[1:] if name != "--again"]
    if SETTINGS.exists() and "--again" not in sys.argv:
        sys.exit(f"{SETTINGS} is there already: only on a throwaway machine")
    print(said("systemctl", "--version").split("\n")[0], flush=True)
    wait_for(lambda: not instances(), 60)  # those of the run before
    install()
    tests = (
        the_socket,
        a_whole_session,
        a_close,
        the_agent_starts_again,
        the_ends_from_root,
        a_program_that_is_killed,
        a_cleaner_that_cannot_start,
        a_virtual_machine,
        a_package,
        a_package_that_says_much,
        a_package_under_a_terminal_of_sudo,
        a_package_in_another_unit,
        a_package_on_btrfs,
        a_lock_of_no_package_manager,
        a_login_below_another_unit,
        units_of_the_account,
        a_machine_that_stops_later,
        a_burst,
        more_than_the_places,
    )
    unknown = set(wanted) - {test.__name__ for test in tests}
    if unknown:
        sys.exit(f"no such test: {', '.join(sorted(unknown))}")
    ran = [test for test in tests if test.__name__ in wanted or not wanted]
    for test in ran:
        try:
            test()
        except Exception as error:
            traceback.print_exc()
            check(f"{test.__name__} ran to its end", False, repr(error))
    if failed:
        print(said("journalctl", "-u", "fivenines-shell*", "--no-pager", "-n", "80"))
    print(f"{len(ran)} tests, {len(failed)} checks failed")
    sys.exit(bool(failed))


if __name__ == "__main__":
    main()
