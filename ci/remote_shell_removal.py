"""What takes the remote shell's files away, under a session that is open: the
release deleted, as an update or a rollback does, then the uninstaller.

    sudo PYTHON -m ci.remote_shell_removal

at the root of the repository, after ci.remote_shell_real and like it: only on a
throwaway machine, which has neither agent nor shell at the end.
"""

import os
import pathlib
import pwd
import shutil
import signal
import subprocess
import sys
import tempfile

from ci import remote_shell_real as real
from ci.remote_shell_real import check, instances, runs, said, session
from tests.shell_agent import wait_for

ACCOUNT = real.ACCOUNT
HOME = pathlib.Path("/home") / ACCOUNT
LAUNCHER = pathlib.Path(real.LAUNCHER)
RELEASE = LAUNCHER.parent / "releases/9.9.9-0123456789ab"
AT = pathlib.Path("/var/spool/at/a00001")
CRONTAB = pathlib.Path("/var/spool/cron/crontabs") / ACCOUNT
SUDO = pathlib.Path(f"/etc/sudoers.d/fivenines-{ACCOUNT}")
# In a process group and a session of its own, as root.
STAYS = "(setsid sudo -n sleep 1000 > /dev/null 2>&1 &)"


def link(target):
    """As the updater swaps it."""
    new = LAUNCHER.with_name("fivenines_agent.new")
    new.symlink_to(target)
    os.replace(new, LAUNCHER)


def in_a_release_that_goes():
    """A session of another release, which is then taken back and deleted."""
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
    end(agent, unit)
    agent.end()
    check("the page is told", agent.page.closed == reason, agent.page.closed)
    check("the recording is whole", agent.store.verdict()[0] == "whole")
    real.leaves_nothing("without its release")
    left = said("pgrep", "-fa", "sleep 1000")
    check("no program of the session is left", not left, left)
    log = said("journalctl", "_UID=0", "-u", unit, "--no-pager", "-o", "cat")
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


def the_uninstall():
    print("=== the uninstaller, with a session open", flush=True)
    as_allow_leaves_it()
    agent = session()
    from_inside(agent)
    runs(agent, STAYS)
    runs(agent, "(setsid sleep 1000 > /dev/null 2>&1 &)")
    run = start_uninstall()
    agent.end()
    check("the page is told `off`", agent.page.closed == 7, agent.page.closed)
    check("the recording is whole", agent.store.verdict()[0] == "whole")
    text = run.communicate(timeout=300)[0]
    print(text, flush=True)
    check("it ends well", run.returncode == 0, run.returncode)
    said_first = text.find(f"userdel -r {ACCOUNT}")
    check(
        "it says what becomes of the account, first",
        0 < said_first < text.find("Turning the remote shell off"),
    )
    left = said("pgrep", "-fa", "sleep 1000") + said("pgrep", "-u", ACCOUNT)
    check("no program is left", not left, left)
    check("no unit is left", not instances(), instances())
    units = said("systemctl", "list-unit-files", "--no-legend", "fivenines*")
    check("systemd knows none of ours", not units, units)
    there = [str(p) for p in (real.RUN, SUDO, AT, CRONTAB, LAUNCHER) if p.exists()]
    check("what it removes is gone", not there, there)
    kept = sorted(path.name for path in real.SETTINGS.iterdir())
    check("of the settings the list stays", kept == ["accounts"], kept)
    number = pwd.getpwnam(ACCOUNT).pw_uid
    listed = (real.SETTINGS / "accounts").read_text()
    check("without sudo", listed == f"{ACCOUNT} {number}\n", listed)
    shadow = said("getent", "shadow", ACCOUNT).split(":")
    check("the account is locked", shadow[1].startswith("!"), shadow[1][:1])
    check("and expired", shadow[7] == "1", shadow[7])
    seen = said("su", "-", ACCOUNT, "-c", "echo in")
    check("nobody gets in", "in" not in seen.split("\n"), seen)
    check("its home is as it was", (HOME / "mine").read_text() == "# mine\n")


def the_uninstall_again():
    print("=== the uninstaller, once the account is deleted", flush=True)
    subprocess.run(["userdel", "-r", ACCOUNT], check=True, stderr=subprocess.DEVNULL)
    run = start_uninstall()
    text = run.communicate(timeout=300)[0]
    check("it ends well", run.returncode == 0, text)
    check("the list is gone as well", not real.SETTINGS.exists())
    run = start_uninstall()
    text = run.communicate(timeout=300)[0]
    check("then it says nothing of a shell", "shell" not in text.lower(), text)


def main():
    if os.geteuid() != 0 or not os.access(LAUNCHER, os.X_OK):
        sys.exit(f"this runs as root, with {LAUNCHER} there")
    wait_for(lambda: not instances(), 60)
    real.install()
    try:
        the_release_is_deleted("the person closes", close, 2)
        the_release_is_deleted("the shell exits", leave, 1)
        the_release_is_deleted("the machine stops", stop, 11)
        the_uninstall()
        the_uninstall_again()
    except Exception as error:
        check("all of it ran", False, repr(error))
    if real.failed:
        print(said("journalctl", "-u", "fivenines-shell*", "--no-pager", "-n", "80"))
    print(f"{len(real.failed)} checks failed")
    sys.exit(bool(real.failed))


if __name__ == "__main__":
    main()
