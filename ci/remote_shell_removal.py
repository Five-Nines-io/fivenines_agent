"""What takes the remote shell's files away, under a session that is open: the
release deleted, as an update or a rollback does, then the uninstaller.

    sudo PYTHON -m ci.remote_shell_removal

at the root of the repository, after ci.remote_shell_real and like it: only on a
throwaway machine, which has neither agent nor shell at the end.
"""

import contextlib
import os
import pathlib
import pwd
import shutil
import signal
import subprocess
import sys
import tempfile
import threading

from ci import remote_shell_real as real
from ci.remote_shell_real import check, instances, runs, said, session
from tests.shell_agent import wait_for

ACCOUNT = real.ACCOUNT
HOME = pathlib.Path("/home") / ACCOUNT
LAUNCHER = pathlib.Path(real.LAUNCHER)
RELEASE = LAUNCHER.parent / "releases/9.9.9-0123456789ab"
AT = pathlib.Path("/var/spool/at/a00001")
CRONTAB = pathlib.Path("/var/spool/cron/crontabs") / ACCOUNT
if not CRONTAB.parent.is_dir():  # Debian's place, then everybody else's
    CRONTAB = CRONTAB.parent.parent / ACCOUNT
SUDO = pathlib.Path(f"/etc/sudoers.d/fivenines-{ACCOUNT}")
# In a process group and a session of its own, as root.
STAYS = "(setsid sudo -n sleep 1000 > /dev/null 2>&1 &)"


def link(target):
    """As the updater swaps it."""
    new = LAUNCHER.with_name("fivenines_agent.new")
    new.symlink_to(target)
    os.replace(new, LAUNCHER)


def in_a_release_that_goes():
    """A session of another release, which is then taken back and at once deleted: a
    rollback waits for the previous one to report only after that."""
    live = pathlib.Path(os.readlink(LAUNCHER))
    tree = LAUNCHER.parent / live.parent
    shutil.copytree(tree, RELEASE / tree.name, symlinks=True)
    link(RELEASE / tree.name / live.name)
    try:
        agent = session()
        main = real.show("MainPID", instances()[0])
        ran = os.readlink(f"/proc/{main}/exe")
        check("it is a session of that release", ran.startswith(str(RELEASE)), ran)
    finally:
        link(live)
        shutil.rmtree(RELEASE)
    return agent, instances()[0]


def the_release_is_deleted(what, end, reason):
    print(f"=== the release is deleted under a session: {what}", flush=True)
    agent, unit = in_a_release_that_goes()
    seen = runs(agent, "sleep 10; seq 1 20000 | tail -1; sudo -n id -u")
    check("the shell goes on", seen == "20000\n0", seen)
    runs(agent, STAYS)
    real.stays_are_there(0, 1)
    end(agent, unit)
    agent.end()
    check("the page is told", agent.page.closed == reason, agent.page.closed)
    check("the recording is whole", agent.store.verdict()[0] == "whole")
    real.leaves_nothing("without its release")
    left = said("pgrep", "-fa", "sleep 1000")
    check("no program of the session is left", not left, left)
    log = real.journal("_UID=0", "-u", unit)
    check("nothing was imported late", "late import" not in log, log)
    agent = session()
    check("the next session is the live release's", runs(agent, "echo a") == "a")
    agent.type("close")
    agent.end()
    real.leaves_nothing("after the next session")


def close(agent, _):
    agent.type("close")


def leave(agent, _):
    agent.type("typed", b"exit\n")


def stop(_, unit):
    os.kill(int(real.show("MainPID", unit)), signal.SIGTERM)


# --- the uninstaller -----------------------------------------------------------------


def uninstaller():
    """It deletes itself: a copy, for each run."""
    here = pathlib.Path(tempfile.mkdtemp(prefix="uninstall."))
    here.chmod(0o755)
    shutil.copy(real.ROOT / "fivenines_uninstall.sh", here)
    return here


def start_uninstall():
    return subprocess.Popen(
        ["sh", "./fivenines_uninstall.sh"],
        cwd=uninstaller(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def as_allow_leaves_it():
    """The list with the number of the account, the name of its rule of sudo,
    and what the person made: a crontab, a job of at, a file at home."""
    who = pwd.getpwnam(ACCOUNT)
    rule = real.SUDO.read_text()
    real.SUDO.unlink()
    real.write(SUDO, rule, 0o440)
    real.write(real.SETTINGS / "accounts", f"{ACCOUNT} {who.pw_uid} sudo\n", 0o600)
    for path in (AT, CRONTAB, HOME / "mine"):
        path.parent.mkdir(parents=True, exist_ok=True)
        real.write(path, "# mine\n", 0o600)
        os.chown(path, who.pw_uid, who.pw_gid)


def from_inside(agent):
    here = uninstaller()
    command = f"cd {here} && sh ./fivenines_uninstall.sh; echo $?"
    seen = runs(agent, f"sudo -n sh -c '{command}'")
    right = "Nothing was removed." in seen and seen.endswith("\n1")
    check("it refuses in a session", right, seen)
    check("and has touched nothing", (real.SETTINGS / "machine_key").exists())


MACHINE, LOGIN = "2001", "3001"


def beside_the_session():
    """What a person started as root once and the kernel's audit still names after
    their account: one in a unit of its own, as Proxmox starts a virtual machine,
    one in the unit of a login of root's."""
    uid = pwd.getpwnam(ACCOUNT).pw_uid
    for seconds, unit in (
        (MACHINE, "--slice=qemu.slice --unit=fivenines-test-100 -p KillMode=process"),
        (LOGIN, "--slice=user-0.slice --unit=session-fivenines100"),
    ):
        script = (
            f"echo {uid} > /proc/self/loginuid && "
            f"exec systemd-run --scope --quiet {unit} sleep {seconds}"
        )
        subprocess.Popen(
            ["sh", "-c", script], stdin=subprocess.DEVNULL, start_new_session=True
        )
    places = {MACHINE: "/qemu.slice/fivenines-test-100.scope"}
    places[LOGIN] = "/user.slice/user-0.slice/session-fivenines100.scope"
    there = set()
    for seconds, place in places.items():
        with contextlib.suppress(TimeoutError):  # said below, and the rest is played
            wait_for(lambda: real._sleeps(seconds), 60)
        pid = real._sleeps(seconds)
        if not pid:
            check(f"{place} is there", False, "it did not start")
            continue
        there.add(seconds)
        proc = pathlib.Path("/proc") / pid
        check(f"{place} is there", place in (proc / "cgroup").read_text())
        audit = (proc / "loginuid").read_text()
        check("and the audit names the account", audit == str(uid), audit)
    return there


def runs_still(seconds):
    pid = real._sleeps(seconds)
    return bool(pid) and said("ps", "-o", "stat=", "-p", pid)[:1] == "S"


def cleaners():
    return said(
        *"systemctl list-units --plain --no-legend".split(),
        "--state=activating,active,deactivating",
        "fivenines-shell-reap@*",
    )


class Held:
    """A session was killed while root wrote for it on a frozen disk: nothing can end
    that program, so the cleaner stays at work until somebody stops it."""

    image, disk = "/var/tmp/held.img", "/var/tmp/held"

    def __enter__(self):
        os.makedirs(self.disk, exist_ok=True)
        for command in (
            ["truncate", "-s", "32M", self.image],
            ["mkfs.ext4", "-q", "-F", self.image],
            ["mount", "-o", "loop", self.image, self.disk],
        ):
            subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
        agent = session()
        self.freeze("-f")
        writes = f"dd if=/dev/zero of={self.disk}/x count=1"
        runs(agent, f"(setsid sudo -n {writes} > /dev/null 2>&1 &)")
        wait_for(self.is_held)
        # systemd keeps the accepted connection while the kernel holds a program of the
        # unit, for two times TimeoutStopSec: 41 s measured.
        agent.here.settimeout(90)
        os.kill(int(real.show("MainPID", instances()[0])), signal.SIGKILL)
        agent.end()
        # The unit stays listed, failed, for as long as that program is in it: seen too.
        wait_for(cleaners, 30)
        self.thaw = threading.Thread(target=self.once_it_is_stopped, daemon=True)
        return self

    def is_held(self):
        states = said("ps", "-o", "stat=", "-C", "dd").split()
        return any(state[0] == "D" for state in states)

    def freeze(self, how):
        subprocess.run(["fsfreeze", how, self.disk], check=True)

    def once_it_is_stopped(self):
        wait_for(lambda: not cleaners(), 280)
        self.freeze("-u")

    def __exit__(self, *_):
        subprocess.run(["fsfreeze", "-u", self.disk], stderr=subprocess.DEVNULL)
        subprocess.run(["umount", "-l", self.disk])
        os.unlink(self.image)
        os.rmdir(self.disk)


def the_uninstall():
    print("=== the uninstaller, with a session open", flush=True)
    as_allow_leaves_it()
    agent = session()
    from_inside(agent)
    text = uninstall(agent)
    first = text.find(f"The accounts it made are removed: {ACCOUNT}.")
    off = text.find("Turning the remote shell off")
    check("it says what becomes of the account, first", 0 < first < off, text)
    check("the program did it all", "this script" not in text, text)
    check("the account is gone", not said("getent", "passwd", ACCOUNT))
    kept = pathlib.Path(f"{HOME}.{listed()}")
    mode = oct(kept.stat().st_mode)[-3:] if kept.is_dir() else ""
    check("its home is put aside for root alone", mode == "700", mode)
    mine = kept / ACCOUNT / "mine"
    check("as it was", mine.is_file() and mine.read_text() == "# mine\n")
    check("and the end says where", f"To delete it: rm -r '{kept}'" in text, text)
    shutil.rmtree(kept, ignore_errors=True)


def install_again(tree):
    shutil.copytree(tree, LAUNCHER.parent, symlinks=True)
    if not said("getent", "passwd", "fivenines"):
        subprocess.run(["useradd", "-r", "-U", "-M", "fivenines"], check=True)
    real.install()


def nobody_gets_in():
    """With a key of the person's own, by ssh: where it asks PAM, and where it does not."""
    with real._ssh() as ports:
        real._somebody_enters(ports)
        ssh, who = HOME / ".ssh", pwd.getpwnam(ACCOUNT)
        ssh.mkdir(mode=0o700, exist_ok=True)
        real.write(ssh / "authorized_keys", (real.WAY / "key.pub").read_text(), 0o600)
        for path in (ssh, ssh / "authorized_keys"):
            os.chown(path, who.pw_uid, who.pw_gid)
        real._nobody_enters(ports, "after the uninstall")
    # On Rocky, PAM lets root through before it looks at the account.
    if "uid = 0" not in pathlib.Path("/etc/pam.d/su").read_text():
        seen = said("su", "-", ACCOUNT, "-c", "echo in")
        check("nobody gets in", "in" not in seen.split("\n"), seen)


def the_uninstall_by_hand(tree):
    print("=== the uninstaller, when the program cannot end it all", flush=True)
    install_again(tree)
    with Held() as held:
        as_allow_leaves_it()
        agent = session()
        check("a cleaner is at work", cleaners() and held.is_held())
        held.thaw.start()
        text = uninstall(agent)
        waited = text.find("Waiting for what a session left to end")
        gone = text.find("fivenines-shell-reap@.service...")
        check("it waits for the cleaner", 0 < waited < gone, text)
        left = said("pgrep", "-x", "dd") + cleaners()
        check("what the cleaner did not end is ended", not left, left)
    number = pwd.getpwnam(ACCOUNT).pw_uid
    check("the list has its number", listed() == str(number), listed())
    shadow = said("getent", "shadow", ACCOUNT).split(":")
    check("the account is locked", shadow[1].startswith("!"), shadow[1][:1])
    check("and expired", shadow[7] == "1", shadow[7])
    nobody_gets_in()
    check("its home is as it was", (HOME / "mine").read_text() == "# mine\n")
    check(
        "the end says it stays",
        f"To delete it, with its home: userdel -r {ACCOUNT}" in text,
    )


def listed():
    """The number of the one line of the list, which has no sudo any more."""
    text = (real.SETTINGS / "accounts").read_text()
    name, _, number = text.strip("\n").partition(" ")
    return number if name == ACCOUNT else text


def uninstall(agent):
    """With a session open, and beside it what must end and what must go on."""
    runs(agent, STAYS)
    runs(agent, "(setsid sleep 1000 > /dev/null 2>&1 &)")
    real.stays_are_there(1, 1)
    there = beside_the_session()
    run = start_uninstall()
    agent.end()
    check("the page is told `off`", agent.page.closed == 7, agent.page.closed)
    check("the recording is whole", agent.store.verdict()[0] == "whole")
    text = run.communicate(timeout=300)[0]
    print(text, flush=True)
    check("it ends well", run.returncode == 0, run.returncode)
    left = said("pgrep", "-fa", "sleep 1000")
    check("no program is left", not left, left)
    if MACHINE in there:
        check("a virtual machine goes on", runs_still(MACHINE))
    if LOGIN in there:
        check("what was in a login of root's ended", not runs_still(LOGIN))
    said("systemctl", "kill", "-s", "KILL", "fivenines-test-100.scope")
    check("no unit is left", not instances(), instances())
    units = said("systemctl", "list-unit-files", "--no-legend", "fivenines*")
    check("systemd knows none of ours", not units, units)
    there = [str(p) for p in (real.RUN, SUDO, AT, CRONTAB, LAUNCHER) if p.exists()]
    check("what it removes is gone", not there, there)
    kept = sorted(path.name for path in real.SETTINGS.iterdir())
    check("of the settings the list stays", kept == ["accounts"], kept)
    return text


def the_uninstall_again():
    print("=== the uninstaller, once the account is deleted", flush=True)
    number = pwd.getpwnam(ACCOUNT).pw_uid
    told = said("userdel", "-r", ACCOUNT).splitlines()
    # Where `useradd` makes a mailbox, the one of the account before it is still there,
    # with a number that is not this one's.
    other = [x for x in told if "/mail/" not in x and "mail spool" not in x]
    gone = not said("getent", "passwd", ACCOUNT) and not HOME.exists()
    check("what the uninstaller says to type deletes it", gone and not other, told)
    run = start_uninstall()
    text = run.communicate(timeout=300)[0]
    check("it ends well", run.returncode == 0, text)
    check("it takes no shell off", "taken off" not in text, text)
    check("the number stays given", listed() == str(number), listed())
    check("and why is said at the end", "It can be deleted by hand" in text, text)
    shutil.rmtree(real.SETTINGS)
    run = start_uninstall()
    text = run.communicate(timeout=300)[0]
    check("then it says nothing of a shell", "shell" not in text.lower(), text)


def the_uninstall_with_a_group_that_stays(tree):
    """`remove` answers 1 there, with the account already deleted."""
    print("=== the uninstaller, when a removal fails at its end", flush=True)
    install_again(tree)
    as_allow_leaves_it()
    kept = pathlib.Path(f"{HOME}.{pwd.getpwnam(ACCOUNT).pw_uid}")
    subprocess.run(["useradd", "-M", "-g", ACCOUNT, "late"], check=True)
    text = start_uninstall().communicate(timeout=300)[0]
    print(text, flush=True)
    check("the account is gone", not said("getent", "passwd", ACCOUNT))
    check("the reason is said, once", text.count("`groupdel") == 1, text)
    check("and never that it was not removed", "this script" not in text, text)
    said("userdel", "late")
    said("groupdel", ACCOUNT)
    shutil.rmtree(kept, ignore_errors=True)


def main():
    if os.geteuid() != 0 or not os.access(LAUNCHER, os.X_OK):
        sys.exit(f"this runs as root, with {LAUNCHER} there")
    real.starts_clean()
    real.install()
    tree = tempfile.mkdtemp(prefix="agent.", dir="/root") + "/tree"
    shutil.copytree(LAUNCHER.parent, tree, symlinks=True)
    try:
        the_release_is_deleted("the person closes", close, 2)
        the_release_is_deleted("the shell exits", leave, 1)
        the_release_is_deleted("the machine stops", stop, 11)
        the_uninstall()
        the_uninstall_by_hand(tree)
        the_uninstall_again()
        the_uninstall_with_a_group_that_stays(tree)
    except Exception as error:
        check("all of it ran", False, repr(error))
    if real.failed:
        print(said("journalctl", "-u", "fivenines-shell*", "--no-pager", "-n", "80"))
    shutil.rmtree(tree, ignore_errors=True)
    real.ends_clean()
    print(f"{len(real.failed)} checks failed")
    sys.exit(bool(real.failed))


if __name__ == "__main__":
    main()
