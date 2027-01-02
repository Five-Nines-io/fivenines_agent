"""The remote shell on a real machine: the real units under systemd, the real
program as root, and an account with sudo.

    sudo PYTHON -m ci.remote_shell_real [--again] [TEST ...]

at the root of the repository.

Only on a throwaway machine (a CI runner, a VM): it makes accounts, writes
/etc/fivenines_shell and a rule of sudo, installs the units and packages (apt, or
dnf), starts ssh with a key of its own, and mounts over /var/lib/dpkg and /dev/shm.
The agent is there already, /opt/fivenines/fivenines_agent and its account `fivenines`.

This program plays the agent, as its account, with the relay, the page and the
server that stores of the tests behind it. PYTHON needs `cryptography`.
"""

import contextlib
import fcntl
import json
import os
import pathlib
import pty
import pwd
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import traceback
import uuid

from fivenines_agent.shell import local, proof
from fivenines_agent.shell.accounts import NUMBERS, UNFINISHED
from fivenines_agent.shell.forms import fingerprint, write_key_line
from fivenines_agent.shell.machine import Machine
from fivenines_agent.shell.settings import write_identity
from fivenines_agent.shell.systems import which
from tests import remote_shell_reference as reference
from tests.shell_agent import Agent, wait_for
from tests.shell_machine import RECORDING_KEY, connected, start
from tests.shell_page import outputs

ROOT = pathlib.Path(__file__).resolve().parent.parent
LAUNCHER = "/opt/fivenines/fivenines_agent"
SETTINGS = pathlib.Path("/etc/fivenines_shell")
KEY = pathlib.Path("/run/fivenines-shell-test.key")  # with which ssh lets us in
RUN = pathlib.Path("/run/fivenines-shell")
SYSTEMD = pathlib.Path("/etc/systemd/system")
UNITS = (
    "fivenines-shell.socket",
    "fivenines-shell@.service",
    "fivenines-shell-reap@.service",
)
# What an update does with the units, in fivenines_updater.sh.
REFRESH = (
    "log compute_sha256 same_content place_file copy_file root_only_path "
    "root_only_chain release_is_roots refresh_shell_units"
).split()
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


def journal(*words):
    """What the machine's log has of it. Its last lines can still be on their way when a
    unit is over, so all that was said before is waited for."""
    said("journalctl", "--sync")
    return said("journalctl", *words, "--no-pager", "-o", "cat")


def show(name, unit):
    return said("systemctl", "show", "-p", name, unit).partition("=")[2]


# --- the machine ------------------------------------------------------------------


def write(path, text, mode=0o644):
    path.write_text(text)
    path.chmod(mode)


def what_is_left():
    """Of a run, or of a test, that did not end as it should: what comes after it would
    be refused, or count what is not its own."""
    # Every number that these tests give a sleep.
    sleeps = said("pgrep", "-fa", r"^(/[^ ]*/)?sleep [1-5]00[0-4]$")
    return [one for one in (*instances(), *sleeps.split("\n")) if one]


def starts_clean():
    """Or stops there, with what is to be taken away first."""
    in_time(lambda: not what_is_left())  # the end of the run before
    left = what_is_left()
    left += [f"the account {ACCOUNT}"] * bool(said("getent", "passwd", ACCOUNT))
    left += [str(KEY)] * KEY.exists()
    if left:
        sys.exit("NOT PLAYED, this is left of a run before: " + "; ".join(left))


def ends_clean():
    """So that the next one can start. What a test left stays, to be looked at."""
    in_time(lambda: not what_is_left())
    left = what_is_left()
    check("the run leaves nothing", not left, left)
    if not left:
        _forget()
        there = said("getent", "passwd", ACCOUNT)
        check("its account is gone", not there, there)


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
    write(
        SETTINGS / "accounts", f"{ACCOUNT} {pwd.getpwnam(ACCOUNT).pw_uid} sudo\n", 0o600
    )
    write(SETTINGS / "system", which().kind + "\n")
    allow(reference.PASSKEY)
    key = write_identity(reference.IDENTITY, Machine().marks())
    write(SETTINGS / "machine_key", key.decode(), 0o600)
    for unit in UNITS:
        shutil.copyfile(ROOT / "systemd" / unit, SYSTEMD / unit)
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", "--now", UNITS[0]], check=True)


def allow(key):
    line = write_key_line(reference.point(key), "seb")
    write(SETTINGS / "authorized_keys", line + "\n")


# --- the agent ----------------------------------------------------------------------


@contextlib.contextmanager
def acts_as(account):
    who = pwd.getpwnam(account)
    groups = os.getgroups()
    os.setgroups([])
    os.setegid(who.pw_gid)
    os.seteuid(who.pw_uid)
    try:
        yield
    finally:
        os.seteuid(0)
        os.setegid(0)
        os.setgroups(groups)


def connect(path=RUN / "shell.sock", account="fivenines"):
    """As this account: the kernel says who is there."""
    came = socket.socket(socket.AF_UNIX)
    with acts_as(account):
        came.connect(str(path))
    return came


def session(**more):
    return Agent(connect()).open({"sudo": True}, **more)


def comes_in(key=reference.PASSKEY, sudo=False):
    agent = Agent(connect())
    agent.passkey = key
    return agent.open({"sudo": sudo})


# What systemd writes on the terminal around each sudo, and terminals do not show: its
# pam_systemd does on Fedora 45 (systemd 262).
CONTEXT = re.compile(rb"\x1b\]3008;[^\x07\x1b]*(?:\x07|\x1b\\)")


def runs(agent, command):
    """What a command prints in the person's shell."""
    agent.page.shown = b""
    agent.type("typed", b"echo '<''<'; " + command.encode() + b"; echo '>''>'\n")
    agent.until(lambda: b">>\r\n" in agent.page.shown)
    shown = agent.page.shown.split(b"<<\r\n", 1)[1].split(b">>\r\n")[0]
    shown = CONTEXT.sub(b"", shown)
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
    rows = [line.split() for line in listed.splitlines() if line.strip()]
    return [r[0] for r in rows if r[2:4] != ["inactive", "dead"] or began(r[0])]


def began(unit):
    """The systemd of CentOS 7 and of Rocky 8 makes the next one of a socket before
    anybody comes, and lists it: it never left "inactive", has no process nor group."""
    asked = ("InactiveExitTimestampMonotonic", "MainPID", "ControlGroup")
    return any(show(name, unit) not in ("", "0") for name in asked)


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


def leaves_nothing(what, who=ACCOUNT):
    try:
        wait_for(lambda: not instances(), 15)
    except TimeoutError:
        pass
    check(f"{what}: no unit is left", not instances(), instances())
    mine = said("pgrep", "-u", str(who))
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
        # The profile of CentOS 7 lets the group write.
        seen.replace("\n0002\n", "\n0022\n")
        == f"{ACCOUNT}\n{ACCOUNT}\n{number}\n0022\n/home/{ACCOUNT}",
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
    if os.path.exists("/sys/fs/selinux/enforce"):
        seen = runs(agent, "id -Z; sudo -n id -Z").split()
        domain = "system_u:system_r:unconfined_service_t:s0"
        check("no domain restrains it, nor sudo", seen == [domain] * 2, seen)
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
    log = journal("_UID=0", "-u", unit)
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


def stays_are_there(theirs, roots):
    """Before the end: or else "nothing is left" could mean that none was seen."""

    def seen():
        found = _sleeps(1000, "-u", ACCOUNT), _sleeps(1000, "-u", "0")
        return [len(pids.split()) for pids in found] == [theirs, roots]

    there = in_time(seen)
    check("what wants to stay is there", there, said("pgrep", "-fa", "sleep 1000"))


def starts_what_stays(agent):
    runs(agent, STAYS)
    stays_are_there(1, 2)
    seen = runs(agent, f"{NAMESPACE} true && echo allowed")
    if seen != "allowed":
        print(f"SKIP: this machine refuses {NAMESPACE}: {seen}", flush=True)
        return
    runs(agent, f"({NAMESPACE} sleep 1000 > /dev/null 2>&1 &)")
    ours = os.readlink("/proc/self/ns/pid")

    def others():
        every = _sleeps(1000).split()
        return {_namespace(pid) for pid in every} - {ours, None}

    wait_for(others)


def _namespace(pid):
    try:
        return os.readlink(f"/proc/{pid}/ns/pid")
    except OSError:
        return None


def root_has_none(what):
    """One that was started with sudo is not the account's."""
    after = said("pgrep", "-fa", "sleep 1000")
    check(f"{what}: root's own programs ended too", not after, after)


def a_close():
    print("=== the person closes, with programs that want to stay", flush=True)
    agent = session()
    starts_what_stays(agent)
    before = said("pgrep", "-cx", "sleep")
    agent.type("close")
    agent.end()
    check("the page is told", agent.page.closed == 2, agent.page.closed)
    root_has_none(f"after a close ({before} there were)")
    leaves_nothing("after a close")


CLEANS = """trap '' TERM
trap 'echo heard >>$1.heard; sleep ${2:-1}; echo >$1.done; exit' HUP
echo >$1.on
while :; do sleep 0.1; done
"""


def a_program_that_cleans():
    """Hung up as under ssh: in front, or left in the background by an `exit`. Under
    sudo it can have a terminal of its own. With nothing to wait for, no time is lost.
    """
    print("=== a program that cleans when the shell closes", flush=True)
    top = pathlib.Path("/run/fivenines-shell-cleans")
    top.mkdir(mode=0o777, exist_ok=True)
    top.chmod(0o777)
    write(top / "cleans.sh", CLEANS)
    at_least = 5.0
    for end in ("close", "exit"):
        agent = session()
        runs(agent, "true")
        began = time.monotonic()
        agent.type(*(("close",) if end == "close" else ("typed", b"exit\n")))
        agent.end()
        took = time.monotonic() - began
        check(f"{end}, nothing running: over at once", took < 1.5, took)
        print(f"    {end}, nothing running: over in {took * 1000:.0f} ms", flush=True)
        at_least = min(at_least, took)
    for name, above, behind, end, most in (
        ("in front", "", "", "close", 3),
        ("in front, with sudo", "sudo -n ", "", "close", 3),
        ("in the background", "", " &", "exit", 3),
        ("in the background, with sudo", "sudo -n ", " &", "exit", 3),
        # No terminal tells it: we do, after 2 seconds or at once.
        ("in a session of its own", "sudo -n setsid -w ", " &", "close", 4.9),
        ("in a session of its own, after an exit", "setsid -w ", " &", "exit", 3),
    ):
        mark = top / re.sub(r"\W+", "-", name)
        agent = session()
        line = f"{above}sh {top}/cleans.sh {mark}{behind}\n"
        agent.type("typed", line.encode())
        on = in_time(mark.with_suffix(".on").exists, 20)
        began = time.monotonic()
        agent.type(*(("close",) if end == "close" else ("typed", b"exit\n")))
        agent.end()
        took = time.monotonic() - began
        check(f"{name}: it had the time", on and mark.with_suffix(".done").exists())
        heard = mark.with_suffix(".heard")
        times = heard.read_text().count("heard") if heard.exists() else 0
        # Told twice (the terminal, us, or a sudo that hands it on), it cleans twice: one
        # second more, and never the 5 that it is left.
        # Beside what any end takes on this machine: one cut at 5 would take longer.
        limit = min(most + max(times - 1, 0), 4.9) + at_least
        check(f"{name}: and no more than it took", took < limit, (took, limit))
        print(f"    {name}: told {times} times, over in {took:.2f} s", flush=True)
        leaves_nothing(name)
    mark, agent = top / "killed", session()
    agent.type("typed", f"sudo -n sh {top}/cleans.sh {mark} 60 &\n".encode())
    wait_for(mark.with_suffix(".on").exists, 20)
    unit = instances()[0]
    agent.type("typed", b"exit\n")
    wait_for(mark.with_suffix(".heard").exists, 20)
    began = time.monotonic()
    os.kill(int(show("MainPID", unit)), signal.SIGKILL)
    agent.end()
    place_is_free("killed while a program cleans")
    took = time.monotonic() - began
    check("and the cleaner waited for nobody", took < 30, took)
    check("which had no more time", not mark.with_suffix(".done").exists())
    leaves_nothing("killed while a program cleans")
    shutil.rmtree(top)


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


def the_agent_holds_no_lock_of_ours():
    print("=== the agent's account lists the sessions, and stops none", flush=True)
    lock = RUN / "sessions.lock"
    if not lock.exists():  # the first session makes both
        first = session()
        first.type("typed", b"exit\n")
        first.end()
        leaves_nothing("before")
    seen = said("stat", "-c", "%a %U %G", str(lock), str(WAY_BACK.parent))
    check(
        "who may open what",
        seen.split("\n") == ["600 root root", "750 root fivenines"],
        seen,
    )
    with acts_as("fivenines"):
        try:
            os.close(os.open(lock, os.O_RDONLY))
            check("the lock is kept from it", False)
        except PermissionError:
            check("the lock is kept from it", True)
        held = os.open(WAY_BACK.parent, os.O_RDONLY)
        fcntl.flock(held, fcntl.LOCK_EX)
    agent = session()
    shown = runs(agent, "id -un")
    check("a session opens meanwhile", shown == ACCOUNT, shown)
    agent.type("typed", b"exit\n")
    agent.end()
    leaves_nothing("while it is held")
    os.close(held)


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
        root_has_none(what)
        leaves_nothing(what)


AGENT_UNIT = pathlib.Path("/etc/systemd/system/fivenines-agent.service")


def shell(*words, meanwhile=lambda: None, env=None):
    with subprocess.Popen(
        [LAUNCHER, "shell", *words],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=env,
    ) as command:
        meanwhile()
        text = command.stdout.read()
    return command.returncode, text


# Every file and directory that it can open under those it is given, locked.
HOLDS = """
import fcntl, os, sys, time
held = []
for top in sys.argv[1:]:
    for at, _, names in os.walk(top):
        for path in [at, *(os.path.join(at, name) for name in names)]:
            try:
                fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                continue
            held.append((path, fd))
print(len(held), flush=True)
time.sleep(1000)
"""


@contextlib.contextmanager
def all_is_held(*accounts):
    """By accounts that have no right to stop root's commands."""
    holders = []
    try:
        for name in accounts:
            who = pwd.getpwnam(name)
            one = subprocess.Popen(
                [sys.executable, "-c", HOLDS, str(SETTINGS), str(RUN)],
                stdout=subprocess.PIPE,
                text=True,
                user=who.pw_uid,
                group=who.pw_gid,
                extra_groups=[],
            )
            holders.append(one)
            many = int(one.stdout.readline())
            print(f"    {name} holds {many}", flush=True)
        yield
    finally:
        for one in holders:
            one.kill()
            one.wait()
            one.stdout.close()


def is_refused():
    try:
        connect().close()
    except (FileNotFoundError, ConnectionRefusedError):
        return True
    return False


@contextlib.contextmanager
def broken(path):
    before = path.read_bytes()
    path.write_bytes(b"\0 what is this?\n")
    try:
        yield
    finally:
        path.write_bytes(before)


@contextlib.contextmanager
def a_release():
    """The agent's unit, and those of the shell where a release will have them."""
    write(AGENT_UNIT, "[Service]\nUser=fivenines\nExecStart=/bin/sleep infinity\n")
    release = pathlib.Path(os.path.realpath(LAUNCHER)).parent / "shell"
    shutil.rmtree(release, ignore_errors=True)
    release.mkdir(mode=0o755)
    for unit in UNITS:
        shutil.copyfile(ROOT / "systemd" / unit, release / unit)
        (release / unit).chmod(0o644)
    said("systemctl", "daemon-reload")
    try:
        yield release
    finally:
        shutil.rmtree(release)
        AGENT_UNIT.unlink()
        (SETTINGS / "off").unlink(missing_ok=True)
        install()


def the_commands():
    print("=== what root types", flush=True)
    status, text = shell("on")
    check(
        "only our kind of installation",
        status == 1 and "this kind of installation is not supported" in text,
        text,
    )
    with a_release() as release:
        _the_commands(release)


def _the_commands(release):
    agent = session()
    unit = instances()[0]
    alone = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}  # as the uninstaller has it
    with all_is_held("nobody", "fivenines"):
        status, text = shell("on")
        check("nobody else can forbid `on`", status == 0, text)
        status, text = shell("list")
        check("nor `list`", status == 0 and "sessions: 1" in text, text)
        status, text = shell("off", meanwhile=agent.end, env=alone)
    check("`off` ends the session", status == 0 and "ended: 1." in text, text)
    check("the page is told", agent.page.closed == 7, agent.page.closed)
    check("the recording is whole", agent.store.verdict()[0] == "whole")
    told = journal("-b", "-u", unit)
    check("and nothing had to be killed", "SIGKILL" not in told, told)
    leaves_nothing("after `off`")
    check("nobody can ask any more", is_refused())
    enabled = said("systemctl", "is-enabled", UNITS[0])
    check("nor after a reboot", enabled == "disabled", enabled)
    status, text = shell("list")
    check("`list` says it", status == 3 and "root turned it off" in text, text)
    with broken(SETTINGS / "config"):
        status, text = shell("off", env=alone)
    check("`off` again, with a file of root that is wrong", status == 0, text)

    _off_while_on_asks()
    status, text = shell("on", "--name", "web-1")
    check("`on`", status == 0 and "The shell is on." in text, text)
    enabled = said("systemctl", "is-enabled", UNITS[0])
    check("a reboot keeps it", enabled == "enabled", enabled)
    agent = session()
    status, text = shell("list")
    check("`list` shows who is there", status == 0 and "sessions: 1" in text, text)
    check("and the log to read", "journalctl _UID=0" in text, text)
    asks = Agent(connect())
    asks.send(bytes([local.STATUS]))
    answer = asks._message()
    said_ = json.loads(answer[1:])
    check("the agent is told", answer[0] == local.REPORT and said_["state"] == "ready")
    asks.end()

    # A new release: its socket is opened again, and the session goes on.
    with (release / UNITS[0]).open("a") as unit:
        unit.write("# another release\n")
    status, text = shell("list")
    check("`list` says that a unit is old", "is not the one of this rel" in text, text)
    status, text = shell("on")
    check("`on` after an update", status == 0, text)
    check("the session is still there", runs(agent, "echo here") == "here")
    _on_after_one_that_was_stopped(release / UNITS[0])
    check("nor does that end it", runs(agent, "echo here") == "here")
    other = session(session=uuid.uuid4().bytes)
    check("another one opens", runs(other, "echo here") == "here")
    for one in (agent, other):
        one.type("close")
        one.end()
    leaves_nothing("after the commands")
    _off_typed_in_a_session()


def _on_after_one_that_was_stopped(ours):
    """It had written the socket's file, and systemd had not read it."""
    text = ours.read_text()
    for mode in ("0600", "0660"):
        new = text.replace("SocketMode=0660", f"SocketMode={mode}")
        for path in (ours, SYSTEMD / ours.name):
            write(path, new)
        status, said_ = shell("on")
        check("`on` after one that was stopped", status == 0, said_)
        seen = said("stat", "-c", "%a", str(RUN / "shell.sock"))
        check("the socket is the file's", seen == mode[1:], seen)


def _off_while_on_asks():
    """On a terminal, for a machine that has no key."""
    path = SETTINGS / "machine_key"
    before = path.read_text()
    path.unlink()
    ours, theirs = pty.openpty()
    on = subprocess.Popen(
        [LAUNCHER, "shell", "on", "--name", "web-1"],
        stdin=theirs,
        stdout=theirs,
        stderr=theirs,
    )
    os.close(theirs)
    text = b""
    while b"[y/N]" not in text:
        text += os.read(ours, 4096)
    status, answer = shell("off")
    check("`off` while `on` asks", status == 1 and "turn it on again" in answer, answer)
    os.write(ours, b"y\n")
    with contextlib.suppress(OSError):  # it ended
        while more := os.read(ours, 4096):
            text += more
    os.close(ours)
    check("the `yes` comes too late", on.wait() == 1 and b"meanwhile" in text, text)
    check("nobody can ask", is_refused() and (SETTINGS / "off").exists())
    check("and no key was made", not path.exists())
    write(path, before, 0o600)


def _off_typed_in_a_session():
    """In the one that systemd names first: it must not be the first to end."""
    one = session()
    unit = instances()[0]
    other = session(session=uuid.uuid4().bytes)
    if instances()[0] != unit:
        one, other = other, one
    one.type("typed", f"sudo -n {LAUNCHER} shell off\n".encode())
    for agent in (other, one):
        agent.end()
        check("`off` typed in a session ends it", agent.page.closed == 7)
    text = one.page.shown.decode("utf-8", "replace")
    check(
        "and says so before", "This session is the last one, and ends now" in text, text
    )
    check("nobody can ask any more", is_refused())
    leaves_nothing("after an `off` typed in a session")


@contextlib.contextmanager
def under_another_name():
    with tempfile.NamedTemporaryFile("w", suffix="-os-release") as other:
        other.write('ID=other\nVERSION_ID="1.2"\n')
        other.flush()
        shutil.copymode("/etc/os-release", other.name)
        subprocess.run(["mount", "--bind", other.name, "/etc/os-release"], check=True)
        try:
            yield
        finally:
            subprocess.run(["umount", "/etc/os-release"], check=True)


def a_system_that_we_do_not_know():
    """This machine under another name: it is tried, then root has to say yes."""
    print("=== a system that we do not know", flush=True)
    more = SYSTEMD / f"{UNITS[1]}.d"
    with a_release(), under_another_name():
        (SETTINGS / "system").unlink()
        agent = Agent(connect())
        agent.send(start(uuid.uuid4().bytes), connected())
        check("no session without root's yes", agent.answer() == "error")
        agent.here.close()
        shell("off")
        status, text = shell("on")
        right = status == 1 and "nobody can answer here" in text
        check("nor an `on` that nobody can answer", right and is_refused(), text)
        more.mkdir()
        write(more / "test.conf", "[Service]\nExecStopPost=\n")
        try:
            status, text = shell("on", "--yes")
            right = status == 1 and proof.NO_CLEANER in text
            check("one whose cleaner does not come is refused", right, text)
            check("and nobody can ask", is_refused())
        finally:
            shutil.rmtree(more)
            said("systemctl", "daemon-reload")
        began_at = time.monotonic()
        status, text = shell("on", "--yes")
        print(f"    tried in {time.monotonic() - began_at:.1f} s", flush=True)
        # Proxmox VE is told by its kernel, whatever os-release says.
        pve = os.uname().release.endswith("-pve")
        called = "Proxmox VE" if pve else "other 1.2"
        right = status == 0 and f"{called}, passed every check" in text
        check("one that can is let in", right, text)
        for when in ("then", "after a boot"):  # which takes what was proved away
            agent = session()
            check(f"a session opens {when}", runs(agent, "echo here") == "here")
            agent.type("close")
            agent.end()
            leaves_nothing(f"a session {when}")
            (RUN / "proved").unlink()


def a_person_comes_and_goes():
    print("=== a person comes and goes", flush=True)
    with a_release():
        _forget()
        try:
            _a_person_comes_and_goes()
        finally:
            _forget()


# The end of fivenines_setup.sh, from its own file, once the agent runs. It has the lock
# of the installers still, under which `allow` refuses.
INSTALLER_ENDS = r"""
eval "$(sed -n '/^RED=/p;/^NC=/p;/^print_error() {$/,/^}$/p;/^cleanup_on_exit() {$/,/^}$/p;
/^allow_shell_key() {$/,/^}$/p' "$1")"
WORK_DIR=""
SETUP_LOCK=/run/fivenines_setup.lock
AGENT_DIR=$2 SHELL_KEY=$3 SHELL_SUDO=$4
ln -s "$$" "$SETUP_LOCK" && allow_shell_key
"""


def _installer_ends(line, sudo, answer):
    """With `--shell-key`, on a terminal."""
    ours, theirs = pty.openpty()
    release = os.path.dirname(os.path.realpath(LAUNCHER))
    words = (str(ROOT / "fivenines_setup.sh"), release, line, sudo)
    end = subprocess.Popen(
        ["sh", "-c", INSTALLER_ENDS, "sh", *words],
        stdin=theirs,
        stdout=theirs,
        stderr=theirs,
    )
    os.close(theirs)
    os.write(ours, answer)  # the terminal keeps it until somebody asks
    text = b""
    with contextlib.suppress(OSError):  # it ended
        while more := os.read(ours, 4096):
            text += more
    os.close(ours)
    return end.wait(), text.decode("utf-8", "replace").replace("\r", "")


def the_installer_lets_a_key_in():
    print("=== the installer, with --shell-key", flush=True)
    line = write_key_line(reference.point(reference.PASSKEY), "seb")
    typed = f"\n  sudo {LAUNCHER} shell allow '{line}'"
    with a_release() as release:
        _forget()
        try:
            status, text = _installer_ends(line, "1", b"n\n")
            check("a no leaves 1", status == 1 and "nothing was changed" in text, text)
            check("and what to type later", f"{typed} --sudo\n" in text, text)
            check("nobody has an account", not said("getent", "passwd", ACCOUNT))
            status, text = _installer_ends(line, "1", b"y\n")
            check(
                "a yes lets the key in", status == 0 and "seb can enter" in text, text
            )
            check("and leaves nothing to type", typed not in text, text)
            agent = session()
            check("it opens a session", runs(agent, "echo here") == "here")
            agent.type("close")
            agent.end()
            (release / UNITS[0]).unlink()
            status, text = _installer_ends(line, "0", b"y\n")
            check(
                "a release without the shell is not asked",
                status == 1 and "has no remote shell" in text and "[y/N]" not in text,
                text,
            )
        finally:
            _forget()


def _forget():
    """As before anybody came, but for the machine's key, which the page knows."""
    said("systemctl", "disable", "--now", UNITS[0])
    said("userdel", "-r", ACCOUNT)
    for home in HOME.parent.glob(f"{ACCOUNT}.*"):
        shutil.rmtree(home)
    for path in (SUDO, RULE, SETTINGS / "accounts", SETTINGS / "authorized_keys"):
        path.unlink(missing_ok=True)
    for path in (KEY, KEY.with_suffix(".key.pub")):  # the account knew it
        path.unlink(missing_ok=True)


RULE = pathlib.Path(f"/etc/sudoers.d/fivenines-{ACCOUNT}")
HOME = pathlib.Path("/home") / ACCOUNT


@contextlib.contextmanager
def others_run(*numbers):
    """As the processes of a container do, whose numbers nobody here knows."""
    there = [
        subprocess.Popen(["sleep", "1000"], user=one, group=one, extra_groups=[])
        for one in numbers
    ]
    try:
        yield there
    finally:
        for one in there:
            one.kill()
            one.wait()


# A process with a number that a range gives to its account: argv[1].
OF_A_RANGE = """
import ctypes, os, subprocess, sys
first, account = int(sys.argv[1]), os.getuid()
ready, go = os.pipe(), os.pipe()
child = os.fork()
if child == 0:
    if ctypes.CDLL(None, use_errno=True).unshare(0x10000000):
        os._exit(1)
    os.write(ready[1], b"1")
    os.read(go[0], 1)
    os.setresuid(1, 1, 1)
    os.execvp("sleep", ["sleep", "1002"])
os.close(ready[1])
os.read(ready[0], 1)
rows = [0, account, 1, 1, first, 65536]
subprocess.run(["newuidmap", str(child), *map(str, rows)], check=True)
os.write(go[1], b"1")
os.waitpid(child, 0)
"""
RANGES = pathlib.Path("/etc/subuid")
NAMESPACES = pathlib.Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
MOST_NAMESPACES = pathlib.Path("/proc/sys/user/max_user_namespaces")


def _have_newuidmap():
    # Ubuntu lets only programs that it knows have accounts of their own.
    with contextlib.suppress(FileNotFoundError):
        NAMESPACES.write_text("0")
    if MOST_NAMESPACES.read_text().strip() == "0":  # CentOS 7 lets none
        MOST_NAMESPACES.write_text("1000")
    if not shutil.which("newuidmap"):  # Debian has it in a package of its own
        subprocess.run(["apt-get", "install", "-y", "-qq", "uidmap"], check=True)


def _with_numbers(*numbers):
    """The processes of `OF_A_RANGE` that have one of these."""
    found = []
    for pid in _sleeps(1002).split():
        with contextlib.suppress(OSError):  # it ended meanwhile
            if os.stat(f"/proc/{pid}").st_uid in numbers:
                found.append(int(pid))
    return found


def _takes_numbers_of_ranges(agent):
    """Two ranges, as root can give: the audit names the account for the process of the
    first, whose line is gone after, and nobody for the other."""
    _have_newuidmap()
    path = pathlib.Path("/tmp/of_a_range.py")
    write(path, OF_A_RANGE)
    before = RANGES.read_text() if RANGES.exists() else ""
    write(RANGES, before + f"{ACCOUNT}:300000:65536\n{ACCOUNT}:400000:65536\n")
    who = pwd.getpwnam(ACCOUNT)
    as_it = f"setpriv --reuid={who.pw_uid} --regid={who.pw_gid} --groups={who.pw_gid}"
    for first, how in (
        (300_000, f"-i setsid {as_it}"),
        (400_000, f"setsid systemd-run --uid={ACCOUNT}"),
    ):
        run = f"sudo -n {how} {sys.executable} {path} {first}"
        runs(agent, f"({run} > /dev/null 2>&1 &)")
        wait_for(lambda first=first: _with_numbers(first), 30)
    logins = [
        pathlib.Path(f"/proc/{pid}/loginuid").read_text()
        for pid in _with_numbers(300_000, 400_000)
    ]
    ours = str(who.pw_uid)
    check("whom the audit names", sorted(logins) == ["4294967295", ours], logins)
    write(RANGES, before + f"{ACCOUNT}:400000:65536\n")


def _writes_its_crontab(agent):
    """Again and again, until it is ended."""
    if not shutil.which("crontab"):
        return
    loop = "while :; do echo '* * * * * sleep 1000' | crontab -; done"
    write(pathlib.Path("/tmp/again.sh"), loop, 0o644)
    runs(agent, f"sudo -n systemd-run --uid={ACCOUNT} sh /tmp/again.sh 2> /dev/null")


def _from_its_own_login():
    """What the audit says of a login by ssh, which `sudo` does not change."""
    number = pwd.getpwnam(ACCOUNT).pw_uid
    typed = f"echo {number} > /proc/self/loginuid && {LAUNCHER} shell remove seb --yes"
    return said("sh", "-c", f"({typed}) 2>&1")


def _a_person_comes_and_goes():
    # What images take, and what would be the first one of ours.
    # The last one is next to a range that a person has, and in none.
    with others_run(1001, NUMBERS[0], 465_536) as others:
        _comes_and_goes()
        left = [one.poll() is None for one in others]
        check("no process of another one was ended", all(left), left)


def _number_of(name):
    try:
        return pwd.getpwnam(name).pw_uid
    except KeyError:
        return None


def _root_makes_bob(when):
    """`useradd` takes the number after the highest: never one of ours."""
    said("useradd", "bob")
    number = _number_of("bob")
    check(f"no number of ours for bob, {when}", 1000 <= number < NUMBERS[0], number)
    said("userdel", "-f", "-r", "bob")


def _comes_and_goes():
    line = write_key_line(reference.point(reference.PASSKEY), "seb")
    _root_makes_bob("before")
    with all_is_held("nobody", "fivenines"):
        status, text = shell("allow", line, "--sudo", "--yes")
    check("`allow`", status == 0 and "seb can enter" in text, text)
    check("sudo reads its rule", "/etc/sudoers must have" not in text, text)
    seen = said("stat", "-c", "%U %a", str(HOME), str(RULE))
    who = pwd.getpwnam(ACCOUNT)
    check("a number of ours", who.pw_uid in NUMBERS[1:], who.pw_uid)
    _root_makes_bob("beside one of ours")
    check("and its group's", who.pw_gid == who.pw_uid, who.pw_gid)
    for path in (RANGES, pathlib.Path("/etc/subgid")):
        there = path.read_text() if path.exists() else ""
        check(f"no range in {path}", f"{ACCOUNT}:" not in there, there)
    check("whose home and rule", seen == f"{ACCOUNT} 700\nroot 440", seen)
    agent = session()
    seen = runs(agent, "id -un; sudo -n id -un; echo kept > a_file; pwd")
    check("the person is in", seen == f"{ACCOUNT}\nroot\n{HOME}", seen)

    # All that can start again by itself, or stay, out of the session's unit.
    crontabs = _crontabs()
    write(crontabs / ACCOUNT, "* * * * * sleep 1000\n", 0o600)
    runs(agent, f"sudo -n loginctl enable-linger {ACCOUNT}")
    away = f"systemd-run --uid={ACCOUNT} sleep 1000"
    runs(agent, f"sudo -n {away} > /dev/null 2>&1")
    wait_for(lambda: said("pgrep", "-u", ACCOUNT, "-x", "sleep"))
    _takes_numbers_of_ranges(agent)
    seen = runs(agent, f"sudo -n {LAUNCHER} shell remove seb --yes")
    check("not from a session that it ends", "typed in a session that it" in seen, seen)
    seen = _from_its_own_login()
    check("nor from a login of the account", "typed in a login of" in seen, seen)
    _writes_its_crontab(agent)
    agent.here.settimeout(60)  # `remove` waits 20 s for the session, then kills it
    with all_is_held("nobody", "fivenines"):
        status, text = shell("remove", "seb", "--yes", meanwhile=agent.end)
    check("`remove`", status == 0 and "Sessions ended: 1" in text, text)
    check("the page is told", agent.page.closed == 8, agent.page.closed)
    check("the recording is whole", agent.store.verdict()[0] == "whole")
    leaves_nothing("after `remove`", who=who.pw_uid)
    seen = _with_numbers(300_000, 400_000)
    check("nor one with a number of a range", not seen, seen)
    check("nobody can ask any more", is_refused())
    check("no rule of sudo is left", not RULE.exists())
    check("no crontab is left", not (crontabs / ACCOUNT).exists())
    linger = pathlib.Path("/var/lib/systemd/linger") / ACCOUNT
    check("nothing starts with the machine", not linger.exists())
    _is_put_aside(who.pw_uid, text)
    _root_makes_bob("after")

    status, text = shell("list")
    check("nobody is named as there", "This closes it" not in text, text)

    status, text = shell("allow", line, "--no-sudo", "--yes")
    check("`allow` again", status == 0 and "a new one" in text, text)
    again = _number_of(ACCOUNT)
    check("with another number", again in NUMBERS and again != who.pw_uid, again)
    agent = comes_in()
    said("cp", str(SETTINGS / "authorized_keys"), "/root/keys.before")
    write(SETTINGS / "authorized_keys", "")
    status, text = shell("list")
    told = "shell-seb is there, and no key is for it" in text
    check("an account without its key is named", told, text)
    shutil.move("/root/keys.before", SETTINGS / "authorized_keys")
    seen = runs(agent, "ls; sudo -n id -un 2> /dev/null || echo no sudo")
    check("no file of before, and no sudo", seen == "no sudo", seen)
    deep = "import os\nfor _ in range(1200): os.mkdir('d'); os.chdir('d')"
    write(pathlib.Path("/tmp/deep.py"), deep)
    seen = runs(agent, f"{sys.executable} /tmp/deep.py && echo made")
    check("a home that is very deep", seen == "made", seen)
    key = "SHA256:" + fingerprint(reference.point(reference.PASSKEY))
    status, text = shell("remove", key, "--purge", "--yes", meanwhile=agent.end)
    check("`remove --purge`", status == 0, text)
    leaves_nothing("after `remove --purge`", who=again)
    left = sorted(path.name for path in HOME.parent.glob(f"{ACCOUNT}*"))
    check("that home is gone", left == [f"{ACCOUNT}.{who.pw_uid}"], left)
    rows = (SETTINGS / "accounts").read_text()
    kept = f"{ACCOUNT} {who.pw_uid}\n" in rows and f"{ACCOUNT} {again}\n" in rows
    check("the two numbers stay given", kept, rows)


def _is_put_aside(number, text):
    aside = HOME.parent / f"{ACCOUNT}.{number}"
    seen = said("stat", "-c", "%U %a", str(aside))
    there = (aside / ACCOUNT).is_dir() and not HOME.exists()
    check("the home is put aside, for root", seen == "root 700" and there, seen)
    check("where it is said", f"{aside}/{ACCOUNT}" in text, text)
    seen = said("getent", "passwd", ACCOUNT) + said("getent", "group", ACCOUNT)
    check("no account and no group are left", not seen, seen)


# --- a key that was lost ---------------------------------------------------------------

# What who held it can have left, for the day when it is taken away.
LEAVES = """
mkdir -p ~/.ssh; cat /tmp/way/key.pub > ~/.ssh/authorized_keys; chmod 700 ~/.ssh
chmod 600 ~/.ssh/authorized_keys
echo 'id -u >> /tmp/way/came_back' >> ~/.profile
echo 'id -u >> /tmp/way/came_back' >> ~/.bashrc
printf '#!/bin/sh\\nid -u >> /tmp/way/came_back\\n' > ~/a_program
cp /usr/bin/id /var/tmp/as_seb; chmod 6755 ~/a_program /var/tmp/as_seb
"""
WAY = pathlib.Path("/tmp/way")
SSHD = """Port PORT
ListenAddress 127.0.0.1
HostKey /tmp/way/host
PidFile /tmp/way/PORT.pid
UsePAM PAM
PubkeyAuthentication yes
PasswordAuthentication no
Subsystem sftp internal-sftp
"""


@contextlib.contextmanager
def _ssh():
    """Two servers, one that asks PAM and one that does not, and a key. Where SELinux
    enforces, run this from a login of root: a server that a service starts may not
    give anybody a shell."""
    shutil.rmtree(WAY, ignore_errors=True)
    WAY.mkdir()
    WAY.chmod(0o777)
    for name in ("key", "host"):
        said("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(WAY / name))
    pathlib.Path("/run/sshd").mkdir(exist_ok=True, mode=0o755)
    server, there = shutil.which("sshd", path="/usr/sbin:/sbin"), {}
    try:
        for port, pam in (2301, "yes"), (2302, "no"):
            text = SSHD.replace("PORT", str(port)).replace("PAM\n", f"{pam}\n")
            settings = WAY / f"{port}.conf"
            write(settings, text)
            # OpenSSH 9.8 shuts out for a while an address that was refused, and these
            # tests are refused on purpose: what comes next would be refused as well.
            if "persourcepenalties" in said(server, "-T", "-f", str(settings)).lower():
                write(settings, text + "PerSourcePenalties no\n")
            command = [server, "-D", "-f", str(settings)]
            there[port] = subprocess.Popen(command)
            wait_for(lambda port=port: _listens(port), 30)
        yield tuple(there)
    finally:
        for one in there.values():
            one.terminate()
            one.wait()


def _listens(port):
    with contextlib.suppress(OSError):
        socket.create_connection(("127.0.0.1", port), 1).close()
        return True


def _answers(port):
    """It says that it is an ssh server. One that shuts this address out does not, and
    then nobody enters whatever the account is."""
    with contextlib.suppress(OSError):
        with socket.create_connection(("127.0.0.1", port), 5) as one:
            return one.recv(4) == b"SSH-"


def _enters(port, name):
    """Which of a command, sftp and a tunnel this account can have by ssh."""
    options = f"-i {WAY}/key -o BatchMode=yes -o StrictHostKeyChecking=no"
    options += " -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
    batch = WAY / "batch"
    write(batch, "pwd\n")
    found = []
    command = f"ssh {options} -p {port} {name}@127.0.0.1 echo in"
    if "in" in said("sh", "-c", command).split():
        found.append("a command")
    if "/" in said("sh", "-c", f"sftp {options} -P {port} -b {batch} {name}@127.0.0.1"):
        if not said(
            "sh",
            "-c",
            f"sftp {options} -P {port} -b {batch} "
            f"{name}@127.0.0.1 > /dev/null 2>&1 || echo no",
        ):
            found.append("sftp")
    tunnel = f"timeout 6 ssh {options} -p {port} -N -L 2399:127.0.0.1:{port} "
    done = subprocess.run(
        ["sh", "-c", f"{tunnel} {name}@127.0.0.1"], capture_output=True
    )
    if done.returncode == 124:  # it was still there
        found.append("a tunnel")
    return found


def _nobody_enters(ports, when):
    for port, pam in zip(ports, ("with PAM", "without PAM")):
        seen = _enters(port, ACCOUNT) if _answers(port) else "no server answers"
        check(f"ssh does not open the account, {pam}, {when}", not seen, seen)
        check("and its server still answers", _answers(port))


def _somebody_enters(ports):
    """An account of the machine, or the checks above say nothing."""
    said("useradd", "-m", "-s", "/bin/sh", "bob")
    subprocess.run(["chpasswd"], input="bob:4 words of bob\n", text=True, check=True)
    ssh = pathlib.Path("/home/bob/.ssh")
    ssh.mkdir(mode=0o700)
    # Its mode is said, whatever the machine gives to a new file: sshd refuses one
    # that the group may write (GitHub's Ubuntu gives that, with an umask of 022).
    write(ssh / "authorized_keys", (WAY / "key.pub").read_text(), 0o600)
    said("chown", "-R", "bob", str(ssh))
    for port in ports:
        seen = _enters(port, "bob")
        check(f"ssh opens another account ({port})", len(seen) == 3, seen)
    said("userdel", "-f", "-r", "bob")


def a_key_that_was_lost():
    """`remove`, then `allow` of the same person with another passkey: who held the first
    one has no way back."""
    print("=== a key that was lost", flush=True)
    pathlib.Path("/var/tmp/as_seb").unlink(missing_ok=True)  # of a run that was cut
    with a_release(), _ssh() as ports:
        _somebody_enters(ports)
        try:
            for sudo in (False, True):
                _forget()
                _is_lost(ports, sudo)
        finally:
            _forget()


def _is_lost(ports, sudo):
    how = "--sudo" if sudo else "--no-sudo"
    print(f"--- {how}", flush=True)
    lost, new = (
        write_key_line(reference.point(one), "seb")
        for one in (reference.PASSKEY, reference.OTHER_PASSKEY)
    )
    status, text = shell("allow", lost, how, "--yes")
    check("`allow`", status == 0, text)
    open_to_ssh = "so ssh can open this one too" in text
    before, agent = _number_of(ACCOUNT), comes_in(sudo=sudo)
    write(WAY / "leaves.sh", LEAVES)
    (WAY / "came_back").unlink(missing_ok=True)
    runs(agent, "sh /tmp/way/leaves.sh")
    write(_crontabs() / ACCOUNT, f"* * * * * {HOME}/a_program\n", 0o600)
    if open_to_ssh:
        print("    the sudo of this machine does not know our word", flush=True)
        for port in ports[:1]:  # without PAM, sshd refuses a locked password
            seen = _enters(port, ACCOUNT)
            check("ssh opens the account, as it was said", len(seen) == 3, seen)
        inside = subprocess.Popen(
            [
                "ssh",
                "-i",
                f"{WAY}/key",
                "-o",
                "BatchMode=yes",
                "-N",
                "-p",
                str(ports[0]),
            ]
            + ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
            + [f"{ACCOUNT}@127.0.0.1"],
            stderr=subprocess.DEVNULL,
        )
        wait_for(lambda: said("pgrep", "-u", ACCOUNT, "sshd"), 20)
        status, text = shell("allow", lost, "--no-sudo", "--yes", meanwhile=agent.end)
        check("`--no-sudo` says it", "can be opened by ssh today" in text, text)
        try:
            check("and the ssh session ended", inside.wait(20) != 0)
        except subprocess.TimeoutExpired:
            inside.kill()
            check("and the ssh session ended", False)
        _nobody_enters(ports, "without sudo again")
        status, text = shell("allow", lost, how, "--yes")
        agent = comes_in(sudo=sudo)
    else:
        _nobody_enters(ports, "while allowed")
        status, text = shell("off", meanwhile=agent.end)
        _nobody_enters(ports, "after `off`")
        status, text = shell("on", "--yes")
        agent = comes_in(sudo=sudo)
    seen = runs(agent, "sudo -n id -un 2> /dev/null || echo no")
    check("sudo is as it was said", seen == ("root" if sudo else "no"), seen)
    status, text = shell("remove", "seb", "--yes", meanwhile=agent.end)
    check("`remove`", status == 0, text)
    _is_put_aside(before, text)

    (WAY / "came_back").unlink(missing_ok=True)
    status, text = shell("allow", new, how, "--yes")
    check("`allow` with another key", status == 0, text)
    number, agent = _number_of(ACCOUNT), comes_in(reference.OTHER_PASSKEY, sudo)
    seen = runs(agent, "id -u; ls -A ~")
    check("another account", seen.split()[0] == str(number) != str(before), seen)
    check(
        "with nothing of the first one", not re.search(r"\.ssh|a_program", seen), seen
    )
    _nobody_enters(ports, "with what was left")
    copy = os.stat("/var/tmp/as_seb")
    check("a program of before acts as nobody", copy.st_uid == before != number, copy)
    check("no crontab came back", not (_crontabs() / ACCOUNT).exists())
    came = (WAY / "came_back").exists()
    check("nothing of before ran", not came, came and (WAY / "came_back").read_text())
    os.unlink("/var/tmp/as_seb")
    status, text = shell("remove", "seb", "--purge", "--yes", meanwhile=agent.end)
    check("`remove` of the second one", status == 0, text)


def _crontabs():
    where = pathlib.Path("/var/spool/cron")
    where = where / "crontabs" if (where / "crontabs").is_dir() else where
    where.mkdir(exist_ok=True)
    return where


def an_allow_that_is_stopped():
    print("=== `allow` is killed once the account is there", flush=True)
    line = write_key_line(reference.point(reference.PASSKEY), "seb")
    with a_release():
        _forget()
        try:
            with subprocess.Popen(
                [LAUNCHER, "shell", "allow", line, "--sudo", "--yes"],
                stdout=subprocess.DEVNULL,
            ) as command:
                while _number_of(ACCOUNT) is None and command.poll() is None:
                    pass
                command.kill()
            first, keys = _number_of(ACCOUNT), SETTINGS / "authorized_keys"
            check("it stopped before the key", first and not keys.exists(), first)
            wait_for(lambda: not said("pgrep", "useradd"), 20)
            status, text = shell("list")
            check("`list` names it", "shell-seb is there" in text, text)
            status, text = shell("allow", line, "--sudo", "--yes")
            check("the same command goes on", status == 0, text)
            check("it is another account", _number_of(ACCOUNT) not in (None, first))
            shutil.rmtree(HOME)
            HOME.mkdir(mode=0o700)  # as one that was stopped there leaves it
            (HOME / UNFINISHED).touch(mode=0o600)
            status, text = shell("allow", line, "--sudo", "--yes")
            check("a home that was not whole is filled", status == 0, text)
            skeleton = {path.name for path in pathlib.Path("/etc/skel").iterdir()}
            check("with all of it", {p.name for p in HOME.iterdir()} == skeleton)
            whose = {path.lstat().st_uid for path in (HOME, *HOME.rglob("*"))}
            check("it is the person's", whose == {pwd.getpwnam(ACCOUNT).pw_uid}, whose)
            agent = comes_in(sudo=True)
            seen = runs(agent, "sudo -n id -un")
            check("the person is in, with sudo", seen == "root", seen)
            agent.type("close")
            agent.end()
            leaves_nothing("after it")
        finally:
            _forget()


def the_virtual_machine_of_a_person():
    """`remove` comes long after: the audit still names the account for it."""
    print("=== a virtual machine, and `off` and `remove`", flush=True)
    line = write_key_line(reference.point(reference.PASSKEY), "seb")
    with a_release():
        _forget()
        try:
            status, text = shell("allow", line, "--sudo", "--yes")
            check("`allow`", status == 0, text)
            agent = comes_in(sudo=True)
            starts_machines(agent)
            status, text = shell("off", meanwhile=agent.end)
            check("`off` says 0", status == 0, text)
            machines_go_on("after `off`", end=False)
            shell("on", "--yes")
            agent = comes_in(sudo=True)
            starts_machines(agent)  # the others, those that are there go on
            status, text = shell("remove", "seb", "--yes", meanwhile=agent.end)
            check("`remove`", status == 0, text)
            check("it says so", "or a service that it started goes on" in text, text)
        finally:
            machines_go_on("after `remove`")
            _forget()


def a_manager_of_the_person():
    """Without sudo nobody leaves a program with systemd: the manager of a closed account
    does not start, even when logind was told to keep one."""
    print("=== a manager of the person's own", flush=True)
    if show("LoadState", "user@0.service") == "not-found":
        print("    SKIP: this system gives nobody a manager", flush=True)
        return
    line = write_key_line(reference.point(reference.PASSKEY), "seb")
    with a_release():
        _forget()
        try:
            shell("allow", line, "--no-sudo", "--yes")
            number = pwd.getpwnam(ACCOUNT).pw_uid
            manager = f"user@{number}.service"
            kept = pathlib.Path(f"/var/lib/systemd/linger/{ACCOUNT}")
            agent = comes_in()
            # Our shell is no login of logind's: they know where to look.
            here = f"XDG_RUNTIME_DIR=/run/user/{number}"
            where = f"{here} DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{number}/bus"
            tries = (
                f"{where} timeout 10 systemd-run --user --scope setsid sleep 1003",
                f"{where} timeout 10 systemd-run --user sleep 1003",
            )
            for name in "", f" {ACCOUNT}":
                seen = runs(
                    agent, f"loginctl --no-ask-password enable-linger{name} 2>&1"
                )
                print(f"    loginctl enable-linger{name}: {seen}", flush=True)
            if not kept.exists():  # logind did not let them: root does
                said("loginctl", "enable-linger", ACCOUNT)
            check("logind was told to keep a manager", kept.exists())
            wait_for(lambda: show("Result", manager) != "success", 30)
            for one in tries:
                seen = runs(agent, f"{one} 2>&1")
                check("it starts nothing", not _sleeps(1003), seen)
                print(f"    {seen}", flush=True)
            state = show("ActiveState", manager)
            check("no manager runs", state in ("inactive", "failed"), state)
            log = journal("-u", manager, "-n", "9")
            print(f"    {log}", flush=True)
            # The same with an account that is open: it is the date that refuses.
            said("chage", "-E", "-1", ACCOUNT)
            said("systemctl", "reset-failed", manager)
            said("systemctl", "start", manager)
            state = show("ActiveState", manager)
            if state == "active":
                seen = runs(agent, f"({tries[1]}) 2>&1")
                try:
                    wait_for(lambda: _sleeps(1003))
                except TimeoutError:
                    pass
            check("with no date it does", state == "active" and _sleeps(1003), seen)
            agent.type("close")
            agent.end()
            status, text = shell("remove", "seb", "--yes")
            check("`remove`", status == 0, text)
            check("which ends that too", not _sleeps(1003), _sleeps(1003))
            mine = said("pgrep", "-u", str(number))
            check("and the manager", not mine, mine)
        finally:
            said("loginctl", "disable-linger", ACCOUNT)
            _forget()


def _day():
    """On which the account expires."""
    [row] = [
        row
        for row in pathlib.Path("/etc/shadow").read_text().splitlines()
        if row.startswith(f"{ACCOUNT}:")
    ]
    return row.split(":")[7]


def a_home_that_is_not_the_persons():
    """There before `allow`, or where root pointed the account since: nothing of what
    is in it is this person's, so no command of ours moves or deletes it."""
    print("=== a home that is not the person's", flush=True)
    line = write_key_line(reference.point(reference.PASSKEY), "seb")
    site = pathlib.Path("/srv/fivenines-shell-test")
    nobody = pwd.getpwnam("nobody").pw_uid
    with a_release():
        _forget()
        shutil.rmtree(site, ignore_errors=True)
        try:
            for home in (HOME, site):
                home.mkdir(mode=0o755)
                (home / "a_file").write_text("of another one\n")
                os.chown(home, nobody, nobody)
            for again in "", ", again":
                status, text = shell("allow", line, "--no-sudo", "--yes")
                told = status == 1 and f"{HOME} is not {ACCOUNT}'s" in text
                check(f"`allow` refuses it{again}", told, text)
                _is_as_it_was(HOME, f"after `allow`{again}")
            for words in ([], ["--purge"]):
                how = " ".join(["`remove", *words]) + "`"
                if _number_of(ACCOUNT) is None:
                    shell("allow", line, "--no-sudo", "--yes")
                _goes_without_its_home(HOME, how, words)
            shutil.rmtree(HOME)
            for words in ([], ["--purge"]):
                how = " ".join(["`remove", *words]) + "` after `usermod -d`"
                status, text = shell("allow", line, "--no-sudo", "--yes")
                check("`allow`", status == 0, text)
                said("usermod", "-d", str(site), ACCOUNT)
                _goes_without_its_home(site, how, words)
                check(f"{how}: its first home is not touched", HOME.is_dir())
                shutil.rmtree(HOME)
        finally:
            shutil.rmtree(site, ignore_errors=True)
            shutil.rmtree(HOME, ignore_errors=True)
            _forget()


def _is_as_it_was(home, when):
    seen = home.is_dir() and (home / "a_file").exists()
    check(f"{home} is as it was {when}", seen, said("ls", "-la", str(home.parent)))
    aside = list(home.parent.glob(f"{home.name}.*"))
    check(f"nothing is put aside {when}", not aside, aside)


def _goes_without_its_home(home, how, words):
    status, text = shell("remove", "seb", *words, "--yes")
    check(f"{how} goes to its end", status == 0, text)
    check(f"{how} names it", f"{home} stays as it is" in text, text)
    check(f"{how}: the account is gone", _number_of(ACCOUNT) is None)
    _is_as_it_was(home, f"after {how}")


def an_allow_that_fails():
    print("=== `allow` fails for an account that root had closed", flush=True)
    line = write_key_line(reference.point(reference.PASSKEY), "seb")
    keys = SETTINGS / "authorized_keys"
    with a_release():
        _forget()
        try:
            shell("allow", line, "--no-sudo", "--yes")
            for day in "0", "1":
                said("chage", "-E", day, ACCOUNT)
                said("chattr", "+i", str(keys))
                try:
                    status, text = shell("allow", line, "--sudo", "--yes")
                finally:
                    said("chattr", "-i", str(keys))
                told = "The keys of seb are as they were" in text
                check("it fails, and says so", status == 1 and told, text)
                check(f"closed on the day {day} as before", _day() == day, _day())
                check("without a rule of sudo", not RULE.exists())
                status, text = shell("list")
                check("`list` says it is closed", "has expired" in text, text)
            status, text = shell("allow", line, "--no-sudo", "--yes")
            check("and `allow` opens it again", status == 0 and _day() == "2", text)
        finally:
            _forget()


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
        "nothing of it is left", not after and not said("pgrep", "-u", ACCOUNT), after
    )
    agent = session()
    check("the same session can open again", runs(agent, "echo again") == "again")
    agent.type("close")
    agent.end()
    leaves_nothing("after a kill")


def _sleeps(number, *whose):
    """With whatever path the system finds it by: /bin, /usr/bin, /usr/sbin."""
    return said("pgrep", *whose, "-fx", f"(/[^ ]*/)?sleep {number}")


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
# Where sudo opens no login (Debian 11), nothing else says where that manager is.
ITS_MANAGER = f"XDG_RUNTIME_DIR=/run/user/$(id -u {BOB})"
AS_BOB = f"sudo -n -i -u {BOB} env {ITS_MANAGER} systemd-run --user --scope"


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
            if not _sleeps(number):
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


def machines_go_on(what, end=True):
    try:
        for number in (*MACHINES, CONTAINER)[: 3 if _has_managers() else 2]:
            pid = _sleeps(number)
            state = pid and said("ps", "-o", "stat=", "-p", pid)
            whose = "container of a user" if number == CONTAINER else "virtual machine"
            check(f"{what}: a {whose} goes on", state[:1] == "S", state)
        left = [number for number in CONTROLS if _sleeps(number)]
        check(f"{what}: what has no unit of its own ended", not left, left)
    finally:
        for number in MACHINES * end:
            said("systemctl", "kill", "-s", "KILL", f"fivenines-test-{number}.scope")
        said("pkill", "-KILL", "-fx", f"sleep {CONTAINER}")


def a_cleaner_that_cannot_start():
    print("=== the unit of the cleaner is not there", flush=True)
    unit = pathlib.Path("/etc/systemd/system") / UNITS[2]
    text = unit.read_text()
    agents = []
    for _ in range(2):  # both places, before the machine is another one
        agent = Agent(connect())
        agent.send(agent.request({"sudo": True}, uuid.uuid4().bytes))
        agent.type("resize", struct.pack(">HH", 80, 24))
        agent.until(lambda: agent.page.shown[-2:] == b"$ ")
        agents.append(agent)
    unit.unlink()
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    try:
        for one in instances():
            os.kill(int(show("MainPID", one)), signal.SIGKILL)
        for agent in agents:
            agent.end()
        wait_for(lambda: not instances(), 30)
        since = f"@{int(time.time())}"
        word = _word_of_a_hello()
        if proof.here(Machine()).first:
            check("no place, and it says so", word == "not_cleaned", word)
        else:  # the machine is tried again first, and it has no cleaner any more
            log = journal("--since", since, "-u", "fivenines-shell@*")
            check("no session, and it says so", word == "error", word)
            check("and root is told why", proof.NO_CLEANER in log, log)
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


def the_second_way_to_the_cleaner():
    print("=== the unit's last command does not start it", flush=True)
    more = SYSTEMD / f"{UNITS[1]}.d"
    agent = session()  # a machine that is so from the start opens none
    starts_what_stays(agent)
    unit = instances()[0]
    more.mkdir()
    write(more / "test.conf", "[Service]\nExecStopPost=\n")
    try:
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        command = show("ExecStopPost", unit)
        check("the session's unit has no last command", command == "", command)
        os.kill(int(show("MainPID", unit)), signal.SIGKILL)
        agent.end()
        place_is_free("after a kill")  # no opening asked for it
        leaves_nothing("after a kill")
    finally:
        shutil.rmtree(more)
        subprocess.run(["systemctl", "daemon-reload"], check=True)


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
    key = str(KEY)
    if not KEY.exists():
        made = ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key]
        subprocess.run(made, check=True)
        there = pathlib.Path(f"~{ACCOUNT}/.ssh").expanduser()
        there.mkdir(mode=0o700, exist_ok=True)
        write(there / "authorized_keys", pathlib.Path(key + ".pub").read_text(), 0o600)
        for path in (there, there / "authorized_keys"):
            shutil.chown(path, ACCOUNT, ACCOUNT)
        # Debian's name for it, and everybody else's.
        names = "ssh.service", "sshd.service"
        loaded = [name for name in names if show("LoadState", name) == "loaded"]
        said("systemctl", "start", *loaded[:1])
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


def a_sudo_that_waits():
    """What root has put elsewhere goes on though its sudo still waits for it: sudo hands
    a hang-up on, and with a terminal of its own it ends the command of a sudo that is
    gone. At a close, and when the program is killed and the cleaner ends the rest."""
    rule = SUDO.read_text()
    unit = "fivenines-test-4002"
    waits = f"sudo -n systemd-run --scope --unit={unit} sleep 4002"
    try:
        for how in ("!use_pty", "use_pty") * 2:  # it can be a race
            write(SUDO, f"Defaults:{ACCOUNT} {how}\n{rule}", 0o440)
            for end in ("a close", "a kill"):
                print(f"=== a sudo that waits, with {how}, after {end}", flush=True)
                agent = session()
                runs(agent, f"({waits} > /dev/null 2>&1 &)")
                wait_for(lambda: _sleeps(4002), 60)
                check("its sudo waits", said("pgrep", "-fx", waits))
                if end == "a close":
                    agent.type("close")
                else:
                    os.kill(int(show("MainPID", instances()[0])), signal.SIGKILL)
                agent.end()
                place_is_free(f"after {end}")
                leaves_nothing(f"after {end}")
                left = said("pgrep", "-fx", waits)
                check("the sudo ended", not left, left)
                check("the command goes on", _sleeps(4002))
                said("systemctl", "kill", "-s", "KILL", f"{unit}.scope")
                scope = f"{unit}.scope"
                wait_for(lambda: show("ActiveState", scope) != "active", 30)
                said("systemctl", "reset-failed", scope)
    finally:
        write(SUDO, rule, 0o440)
        said("pkill", "-KILL", "-fx", "sleep 4002")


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
SLOW = """# It stops what it started, and waits until it is gone.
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
BY_ITSELF = "sudo -n {alone}"
FREEZES = {"Ctrl-S": b"\x13", "Ctrl-Z": b"\x1a"}
IN_ANOTHER_UNIT = {
    "systemd-run": "sudo -n systemd-run --scope --quiet {alone}",
    "tmux": "sudo -n -i tmux new '{install}'",
}
SPEC = f"""Name: {PACKAGE}
Version: 1
Release: 1
Summary: a slow one
License: MIT
BuildArch: noarch
%description
a slow one
%post
{SLOW}%files
"""


def a_package():
    print("=== the person closes while a package is installed", flush=True)
    # Through a pipe: the one that reads what is said must stay as well.
    installation_goes_on(" 2>&1 | tee /var/tmp/said")


def a_package_under_a_terminal_of_sudo():
    print("=== the same, when sudo gives it a terminal of its own", flush=True)
    rule = SUDO.read_text()
    write(SUDO, f"Defaults:{ACCOUNT} use_pty\n{rule}", 0o440)
    try:
        installation_goes_on("")
    finally:
        write(SUDO, rule, 0o440)


def a_frozen_package():
    """The person typed Ctrl-S or Ctrl-Z, saw nothing more, and closed the page."""
    rule = SUDO.read_text()
    try:
        for how in ("!use_pty", "use_pty"):  # some systems have the second already
            write(SUDO, f"Defaults:{ACCOUNT} {how}\n{rule}", 0o440)
            for key in FREEZES:
                print(f"=== the same, after {key}, with {how}", flush=True)
                installation_goes_on("", key=key)
    finally:
        write(SUDO, rule, 0o440)


def a_frozen_package_that_says_much():
    """More than the terminal that sudo gave it holds: sudo must go on reading it."""
    print("=== after Ctrl-Z, with use_pty, and it prints a lot", flush=True)
    rule = SUDO.read_text()
    write(SUDO, f"Defaults:{ACCOUNT} use_pty\n{rule}", 0o440)
    SAYS_MUCH.touch()
    try:
        installation_goes_on("", BY_ITSELF, "Ctrl-Z")
    finally:
        SAYS_MUCH.unlink()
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
        installation_goes_on(" 2>&1 | tee /var/tmp/said", BY_ITSELF)
        took = time.monotonic() - began
        print(f"    it took {took:.0f} s", flush=True)
        # One look for each 32 KiB of these 2 MB takes minutes.
        check("it did not wait for our looks", took < 90, took)
    finally:
        SAYS_MUCH.unlink(missing_ok=True)
        others.kill()
        others.wait()


def a_package_outlives_the_program():
    """Nobody is there to wait for it but the cleaner. And nobody records what it says."""
    print("=== the program is killed while a package is installed", flush=True)
    # The terminal hangs up with the program, as when ssh is cut: apt gives dpkg one of its
    # own, but nothing keeps rpm's scripts from it (`a_package_that_is_cut`).
    installation_goes_on("", killed=True, first="trap '' HUP\n")


def a_package_that_is_cut():
    """The limit of the test before, where rpm installs: the package is there and whole,
    its script is not at its end, and nothing stays locked."""
    print("=== the same, when its script hears that the terminal is gone", flush=True)
    if shutil.which("dpkg"):
        print("    SKIP: this one is for a machine without dpkg", flush=True)
        return
    install, _, begun = a_slow_package()
    agent = session()
    agent.type("typed", WITH_SUDO.format(install=install).encode() + b"\n")
    try:
        wait_for(begun.exists, 90)
        os.kill(int(show("MainPID", instances()[0])), signal.SIGKILL)
        killed = time.monotonic()
        agent.end()
        name = install.split()[0]
        over = in_time(lambda: not said("pgrep", "-x", name))
        took = time.monotonic() - killed
        print(f"    {name} is over {took:.1f} s after the kill", flush=True)
        check("nothing of the installation is left", over)
        place_is_free("after it")
        leaves_nothing("after it")
        root_has_none("after it")
        status = said("rpm", "-q", PACKAGE)
        check("it is installed", status == f"{PACKAGE}-1-1.noarch", status)
        wrong = said("rpm", "-V", PACKAGE)
        check("and whole", wrong == "", wrong)
        path = next(p for p in Machine().package_locks if os.path.exists(p))
        with open(path, "r+") as lock:
            try:
                fcntl.lockf(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                check("the lock is free", True)
            except OSError as error:
                check("the lock is free", False, repr(error))
    finally:
        said("rpm", "-e", "--noscripts", PACKAGE)


def a_package_in_a_tmux_outlives_the_program():
    """In a unit of root's own manager, where nobody ends it. The cleaner ends the tmux
    that holds its terminal, so it waits for it too."""
    _needs_tmux()
    print("=== the program is killed while a tmux installs a package", flush=True)
    installation_goes_on("", IN_ANOTHER_UNIT["tmux"], killed=True)


def _needs_tmux():
    if not shutil.which("tmux"):
        needs = ["apt-get", "install", "-y", "-qq", "tmux", "dbus-user-session"]
        if not shutil.which("dpkg"):
            needs = ["dnf", "install", "-y", "-q", "tmux"]
        subprocess.run(needs, check=True)


def a_package_in_another_unit():
    """A tmux of today gives each of its windows a unit, where root's own manager can
    be asked for one."""
    _needs_tmux()
    for what, how in IN_ANOTHER_UNIT.items():
        print(f"=== the same, with {what}", flush=True)
        installation_goes_on("", how)


def a_package_on_btrfs():
    """`stat` and the kernel's table have two numbers for such a disk. And there is a
    mount whose name is no text."""
    print("=== the same, on btrfs", flush=True)
    if not shutil.which("dpkg"):
        print("    SKIP: this one is for a machine with dpkg", flush=True)
        return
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
        installation_goes_on(" 2>&1 | tee /var/tmp/said")
    finally:
        for path in (odd, str(dpkg), disk):
            subprocess.run(["umount", "-l", path])
        os.unlink(image)


def _of_the_postinst():
    [pid] = said("pgrep", "-fx", "sleep 8").split()
    return pathlib.Path(f"/proc/{pid}/cgroup").read_text().splitlines()[-1]


def is_away(where, how):
    kind = "/run-"
    if how == IN_ANOTHER_UNIT["tmux"]:
        kind = "/tmux-spawn-"
        if "libsystemd" not in said("ldd", shutil.which("tmux")):
            print("    SKIP: the tmux of this system makes no units", flush=True)
            return
    check("which is a unit of its own", kind in where, where)


def a_package_that_is_stopped_again():
    """What a sudo can do with a Ctrl-Z that it reads once it is awake."""
    print("=== after Ctrl-Z, and it is stopped again after the close", flush=True)
    installation_goes_on("", key="Ctrl-Z", again=True)


def _is_stopped(name):
    return said("ps", "-o", "stat=", "-C", name).startswith("T")


def a_deb(tree):
    (tree / "DEBIAN").mkdir()
    write(
        tree / "DEBIAN/control",
        f"Package: {PACKAGE}\nVersion: 1\nArchitecture: all\n"
        "Maintainer: test <test@example.org>\nDescription: a slow one\n",
    )
    write(tree / "DEBIAN/postinst", "#!/bin/sh\n" + SLOW, 0o755)
    built = f"/var/tmp/{PACKAGE}.deb"
    print(said("dpkg-deb", "-b", str(tree), built))
    # The machine may be at its own updates.
    return f"apt-get -o DPkg::Lock::Timeout=60 install -y {built}", f"dpkg -i {built}"


def an_rpm(tree, first=""):
    """It needs `rpmbuild`. `first`: the first line of its script."""
    write(tree / "a.spec", SPEC.replace("%post\n", f"%post\n{first}"))
    where = ("--define", f"_rpmdir {tree}", "--define", f"_topdir {tree}/build")
    print(said("rpmbuild", "-bb", "--quiet", *where, str(tree / "a.spec")))
    built = f"/var/tmp/{PACKAGE}.rpm"
    shutil.copyfile(tree / f"noarch/{PACKAGE}-1-1.noarch.rpm", built)
    # rpm 6 takes no package without a signature, unless it is told to.
    install = f"dnf install -y --disablerepo=* {built}"
    return install, f"rpm -i --nosignature {built}"


def a_slow_package(first=""):
    """What installs it, and the file that its script makes once it runs."""
    tree = pathlib.Path("/root/fivenines-shell-test")
    shutil.rmtree(tree, ignore_errors=True)
    tree.mkdir(mode=0o755)
    built = a_deb(tree) if shutil.which("dpkg") else an_rpm(tree, first)
    begun = pathlib.Path("/run/fivenines-shell-test.begun")
    begun.unlink(missing_ok=True)
    return *built, begun


def is_dnf5():
    return os.path.basename(os.path.realpath(shutil.which("dnf") or "")) == "dnf5"


def installation_goes_on(
    pipe, how=WITH_SUDO, key="", killed=False, again=False, first=""
):
    debian = shutil.which("dpkg") is not None
    install, alone, begun = a_slow_package(first)
    agent = session()
    unit, terminal = instances()[0], runs(agent, "tty")
    who_waits = UNITS[2].replace("@", "@*") if killed else unit
    since = f"@{int(time.time())}"  # never after what we look for
    line = how.format(install=install, alone=alone) + pipe
    name = (install if "{install}" in how else alone).split()[0]
    agent.type("typed", line.encode() + b"\n")
    try:
        wait_for(begun.exists, 90)
        agent.here.settimeout(120)  # nothing is said while it works
        if how in IN_ANOTHER_UNIT.values():
            where = _of_the_postinst()
            print(f"    it is in {where}", flush=True)
            is_away(where, how)
        elif key:
            agent.type("typed", FREEZES[key])
            if key == "Ctrl-Z":
                wait_for(lambda: _is_stopped(name))
            if not again:
                time.sleep(12)  # the script of the package is at its end meanwhile
            check("it cannot finish", said("pgrep", "-x", name), name)
        elif not pipe and not killed:
            # It dies with the sudo that holds its other side.
            its = "/dev/" + said("ps", "-o", "tty=", "-C", name).split()[0]
            check(f"{name} has a terminal of sudo", its.startswith("/dev/pts/"), its)
            check("which is not the shell's", its != terminal, (its, terminal))
        if killed:
            os.kill(int(show("MainPID", unit)), signal.SIGKILL)
            agent.end()
            place_is_free("after a package")
        else:
            agent.type("close")
            if again:
                wait_for(lambda: not _is_stopped(name))
                os.kill(int(said("pgrep", "-nx", name)), signal.SIGSTOP)
            agent.end()
            check("the page is told", agent.page.closed == 2, agent.page.closed)
            verdict, text = agent.store.verdict()[:2]
            shown = outputs(text) if verdict == "whole" else ""
            done = verdict == "whole" and "the slow one is done" in shown
            if how != IN_ANOTHER_UNIT["tmux"]:  # which shows what it wants
                what = "the recording has what was said after the close"
                check(what, done, (verdict, shown[-500:]))
        leaves_nothing("after a package")
        if debian:
            status = said("dpkg-query", "-W", "-f", "${Status}", PACKAGE)
            check("it is installed whole", status == "install ok installed", status)
        else:
            status = said("rpm", "-q", PACKAGE)
            check("it is installed", status == f"{PACKAGE}-1-1.noarch", status)
            if "{alone}" not in how and not killed:
                status = said("dnf", "history", "info", "last", "--disablerepo=*")
                # The second one is dnf5's.
                words = r"^(Return-Code\s*: Success|Status\s*: Ok)$"
                whole = re.search(words, status, re.M)
                check("dnf says that it went to its end", whole, status)
        if killed and how == WITH_SUDO and is_dnf5():
            # A script that ignores the hang-up does not help: dnf5 itself ends of it,
            # before the cleaner looks. Its history alone says so.
            print("    dnf5 dies with its terminal, as under ssh", flush=True)
            left = said("pgrep", "-x", name) + said("pgrep", "-fx", "sleep 8")
            check("nothing of the installation is left", not left, left)
            status = said("dnf", "history", "info", "last", "--disablerepo=*")
            cut = re.search(r"^Status\s*: Started$", status, re.M)
            check("dnf5 says that it did not go to its end", cut, status)
            return
        log = journal(*f"--since {since} -u {who_waits}".split())
        check("the log says who was waited for", "it may finish" in log, log)
    finally:
        if debian:
            said("dpkg", "--purge", "--force-all", PACKAGE)
        else:
            said("rpm", "-e", PACKAGE)


# argv: "read" or "number", the file of a lock, and a program that is setuid.
NOBODY_S_LOCK = """
import fcntl, os, sys
how, path, *program = sys.argv[1:]
if how == "read":
    f = open(path)
    fcntl.flock(f, fcntl.LOCK_EX)
else:
    wanted, made, number = os.stat(path).st_ino, 0, 0
    while number < wanted:
        mine, made, before = f"/dev/shm/mine{made}", made + 1, number
        os.close(os.open(mine, os.O_CREAT | os.O_WRONLY))
        number = os.stat(mine).st_ino
        if before < number < wanted:  # some kernels give it again: that one is kept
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
        for program in programs * bool(readable):
            _is_not_waited_for(f"read {path} {program}", program.split()[0], path)
        with _a_number_within_reach(path):
            for program in programs:
                # A new one counts its files from the first number.
                said("mount", "-t", "tmpfs", "tmpfs", "/dev/shm")
                try:
                    if _is_past(path):
                        print("    SKIP: that number is given already", flush=True)
                        continue
                    what = f"number {path} {program}"
                    _is_not_waited_for(what, program.split()[0], path)
                finally:
                    said("umount", "-l", "/dev/shm")
    finally:
        write(SUDO, rule, 0o440)


@contextlib.contextmanager
def _a_number_within_reach(path):
    """XFS has numbers of tens of millions, and as many files are to be made: hours on a
    processor that qemu plays. The lock is then a file of a small disk, put over it."""
    real = os.stat(path)
    if real.st_ino < 1_000_000:
        print(f"    with the lock itself, number {real.st_ino}", flush=True)
        yield
        return
    there = pathlib.Path(tempfile.mkdtemp(prefix="fivenines-lock.", dir="/var/tmp"))
    image, disk, mounted = there / "image", there / "disk", []
    disk.mkdir()
    image.touch()
    os.truncate(image, 16 << 20)
    try:
        subprocess.run(["mkfs.ext4", "-q", image], check=True)
        subprocess.run(["mount", "-o", "loop", image, disk], check=True)
        mounted.append(disk)
        shutil.copy2(path, disk / "lock")
        subprocess.run(["mount", "--bind", disk / "lock", path], check=True)
        mounted.append(path)
        its = os.stat(path)
        where = f"{os.major(its.st_dev)}:{os.minor(its.st_dev)}"
        print(f"    with a small disk over the lock, number {real.st_ino}:", flush=True)
        print(f"    a file that is number {its.st_ino} of the disk {where}", flush=True)
        yield
    finally:
        # The disk takes its loop device away with it.
        for one in reversed(mounted):
            if subprocess.run(["umount", one]).returncode:
                said("umount", "-l", one)
        loops = said("losetup", "-j", image)
        check("no disk is left over the lock", not loops, loops)
        now = os.stat(path)
        check("the real lock is there again", os.path.samestat(now, real), (now, real))
        if not os.path.ismount(disk):
            shutil.rmtree(there)


def _is_past(path):
    """An old kernel counts the files of all its tmpfs together."""
    with tempfile.NamedTemporaryFile(dir="/dev/shm") as one:
        return os.stat(one.name).st_ino > os.stat(path).st_ino


def _is_not_waited_for(what, name, path):
    print(f"--- {what}", flush=True)
    agent = session()
    unit = instances()[0]
    its = os.stat(f"/proc/{show('MainPID', unit)}/root{path}")
    check("the program sees that lock", os.path.samestat(its, os.stat(path)), its)
    python = shutil.which("python3") or sys.executable
    before = set(said("pgrep", "-x", name).split())  # this can run by `sudo` itself
    agent.type("typed", f"{python} /var/tmp/nobody_s_lock.py {what}\n".encode())
    new = []

    def asks():
        """Alone: PAM starts a program of its own, which has this name for a moment."""
        new[:] = set(said("pgrep", "-x", name).split()) - before
        return len(new) == 1

    wait_for(asks, 300)
    [pid] = new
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
    log = journal("-u", unit)
    check("nobody was waited for", "it may finish" not in log, log)


def a_burst():
    print("=== a burst of connections", flush=True)
    # A program takes seconds to start on a processor that qemu plays itself.
    limit = 600 if said("systemd-detect-virt", "--vm") == "qemu" else 180
    for _ in range(60):
        connect().close()
    wait_for(lambda: not instances(), limit, every=1)  # each look asks systemd
    most = int(show("MaxConnections", UNITS[0]))
    came = [connect() for _ in range(most + 5)]
    # At once: a program that nobody talks to hangs up as well, but later.
    wait_for(lambda: sum(map(is_closed, came)) >= 5)
    dropped = sum(map(is_closed, came))
    check("past the socket's limit they are dropped", dropped == 5, dropped)
    for one in came:
        one.close()
    wait_for(lambda: not instances(), limit, every=1)  # each look asks systemd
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


# --- an update ------------------------------------------------------------------------


def units_in(directory):
    return {unit: (directory / unit).read_text() for unit in UNITS}


def on_the_machine():
    return units_in(SYSTEMD)


def put(units):
    """As `shell on` of the release they come from."""
    for unit, text in units.items():
        write(SYSTEMD / unit, text)
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    # It is started more often here than systemd lets a unit be: five times in 10 s.
    said("systemctl", "reset-failed", UNITS[0])
    subprocess.run(["systemctl", "restart", UNITS[0]], check=True)


def refresh(units):
    """As an update to the release that brings these units, by the updater's own
    function. What it says."""
    text = (ROOT / "fivenines_updater.sh").read_text()
    functions = [
        re.search(rf"^{name}\(\) {{\n.*?^}}\n", text, re.MULTILINE | re.DOTALL).group()
        for name in REFRESH
    ]
    # Where only root writes, or the units of the release would be refused.
    with tempfile.TemporaryDirectory(dir=pathlib.Path(LAUNCHER).parent) as releases:
        shell = pathlib.Path(releases) / "release/agent/shell"
        # Their modes are said, whatever the machine gives to a new directory.
        for directory in shell.parents[1], shell.parent, shell:
            directory.mkdir()
            directory.chmod(0o755)
        write(shell.parent / "agent", "")
        for unit, content in units.items():
            write(shell / unit, content)
        return said(
            "env",
            "INIT=systemd",
            "USER_MODE=0",
            f"RELEASES_DIR={releases}",
            "BINARY_NAME=agent",
            f"SYSTEMD_DIR={SYSTEMD}",
            "sh",
            "-c",
            "".join(functions) + "refresh_shell_units release",
        )


def close(agent):
    agent.type("close")
    agent.end()
    check("the page is told", agent.page.closed == 2, agent.page.closed)
    check("the recording is whole", agent.store.verdict()[0] == "whole")


def kill(agent):
    os.kill(int(show("MainPID", instances()[0])), signal.SIGKILL)
    agent.end()


def goes_on(agent, update, end=close):
    """An open session, across an update and to its end."""
    first = runs(agent, "echo $$")
    update()
    seen = runs(agent, "echo $$; sudo -n id -u")
    check("the open session goes on, sudo as well", seen == f"{first}\n0", seen)
    starts_what_stays(agent)
    end(agent)
    wait_for(lambda: not instances(), 30)
    after = said("pgrep", "-fa", "sleep 1000")
    check("no program of the session is left", not after, after)
    leaves_nothing("after an update")


def opens():
    agent = session()
    check("a new session opens", runs(agent, "echo new") == "new")
    close(agent)
    leaves_nothing("after a new session")


def an_update_of_the_units():
    print("=== an update brings new units, with a session open", flush=True)
    ours = units_in(ROOT / "systemd")
    older = {unit: f"{text}# older\n" for unit, text in ours.items()}
    # Seen only once the socket starts again.
    older[UNITS[0]] = older[UNITS[0]].replace("SocketMode=0660", "SocketMode=0666")

    def update():
        words = refresh(ours)
        check("both are the release's", on_the_machine() == ours and not words, words)
        mode = said("stat", "-c", "%a", str(RUN / "shell.sock"))
        check("the socket has its new mode", mode == "660", mode)

    put(older)
    goes_on(session(), update)
    opens()
    put({**older, UNITS[0]: ours[UNITS[0]]})
    since = show("ActiveEnterTimestampMonotonic", UNITS[0])
    words = refresh(ours)
    check("a new service alone", on_the_machine() == ours and not words, words)
    same = show("ActiveEnterTimestampMonotonic", UNITS[0])
    check("does not start the socket again", since == same != "0", (since, same))
    put(older)
    for unit, text in ours.items():
        write(SYSTEMD / unit, text)
    refresh(ours)
    mode = said("stat", "-c", "%a", str(RUN / "shell.sock"))
    check("a run killed before the reload is finished by the next", mode == "660", mode)
    put(older)
    said("systemctl", "disable", "--now", UNITS[0])
    words = refresh(ours)
    check("the same with the shell off", on_the_machine() == ours and not words, words)
    state = f"{show('ActiveState', UNITS[0])} {show('UnitFileState', UNITS[0])}"
    check("a socket that is off stays off", state == "inactive disabled", state)
    said("systemctl", "enable", "--now", UNITS[0])
    opens()


def main():
    if os.geteuid() != 0 or not os.access(LAUNCHER, os.X_OK):
        sys.exit(f"this runs as root, with {LAUNCHER} there")
    wanted = [name for name in sys.argv[1:] if name != "--again"]
    if SETTINGS.exists() and "--again" not in sys.argv:
        sys.exit(f"{SETTINGS} is there already: only on a throwaway machine")
    print(said("systemctl", "--version").split("\n")[0], flush=True)
    starts_clean()
    install()
    tests = (
        the_socket,
        a_whole_session,
        a_close,
        a_program_that_cleans,
        the_agent_starts_again,
        the_agent_holds_no_lock_of_ours,
        the_ends_from_root,
        the_commands,
        a_system_that_we_do_not_know,
        the_installer_lets_a_key_in,
        a_person_comes_and_goes,
        a_key_that_was_lost,
        an_allow_that_is_stopped,
        an_allow_that_fails,
        a_manager_of_the_person,
        the_virtual_machine_of_a_person,
        a_home_that_is_not_the_persons,
        a_program_that_is_killed,
        a_cleaner_that_cannot_start,
        the_second_way_to_the_cleaner,
        a_virtual_machine,
        a_package,
        a_package_outlives_the_program,
        a_package_that_is_cut,
        a_package_that_says_much,
        a_package_under_a_terminal_of_sudo,
        a_frozen_package,
        a_frozen_package_that_says_much,
        a_package_that_is_stopped_again,
        a_package_in_another_unit,
        a_package_in_a_tmux_outlives_the_program,
        a_package_on_btrfs,
        a_lock_of_no_package_manager,
        a_login_below_another_unit,
        a_sudo_that_waits,
        units_of_the_account,
        a_machine_that_stops_later,
        a_burst,
        more_than_the_places,
        an_update_of_the_units,
    )
    unknown = set(wanted) - {test.__name__ for test in tests}
    if unknown:
        sys.exit(f"no such test: {', '.join(sorted(unknown))}")
    ran = [test for test in tests if test.__name__ in wanted or not wanted]
    for test in ran:
        if not in_time(lambda: not what_is_left()):
            check(f"{test.__name__} was NOT PLAYED", False, what_is_left())
            continue
        try:
            test()
        except Exception as error:
            traceback.print_exc()
            check(f"{test.__name__} ran to its end", False, repr(error))
    if failed:
        print(said("journalctl", "-u", "fivenines-shell*", "--no-pager", "-n", "80"))
    ends_clean()
    print(f"{len(ran)} tests, {len(failed)} checks failed")
    sys.exit(bool(failed))


if __name__ == "__main__":
    main()
