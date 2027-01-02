"""A machine in a directory of the test, for the root side of the shell."""

import json
import os
import pwd
import time

from fivenines_agent.shell import local
from fivenines_agent.shell.forms import write_key_line
from fivenines_agent.shell.machine import Machine
from fivenines_agent.shell.settings import write_identity
from tests import remote_shell_reference as reference

RECORDING_KEY = write_key_line(reference.point(reference.RECIPIENT), "x").split()[0]
MARKS = {"machine_id": "3f" * 16, "product_uuid": "4c4c4544-0042-3510-8052-b4c04f"}
DAY = 86_400
SESSION_RAW = bytes.fromhex(reference.SESSION.replace("-", ""))


# What apt does when the terminal of its person closes: it goes on.
WORKS = """
import fcntl, os, signal, sys, time
signal.signal(signal.SIGHUP, signal.SIG_IGN)
held = open(sys.argv[1], sys.argv[2])
getattr(fcntl, sys.argv[3])(held, fcntl.LOCK_EX if sys.argv[2] != "r" or
    sys.argv[3] == "flock" else fcntl.LOCK_SH)
daemon = 0
if os.path.exists(sys.argv[1] + ".daemon"):
    daemon = int(os.popen("setsid sleep 60 > /dev/null 2>&1 & echo $!").read())
print(f"pid={os.getpid()}=", flush=True)
until = time.monotonic() + 60  # a test that failed never says it
while not os.path.exists(sys.argv[1] + ".go") and time.monotonic() < until:
    if os.path.exists(sys.argv[1] + ".say"):
        print("said while" + " it works", flush=True)
        os.unlink(sys.argv[1] + ".say")
    time.sleep(0.01)
while os.path.exists(sys.argv[1] + ".after"):
    held.close()  # and it works on, without the lock
    time.sleep(0.01)
if os.path.exists(sys.argv[1] + ".more"):
    print("more" * 50_000, flush=True)  # over what a terminal keeps
if daemon:  # as the script of a package that stops what it started
    os.kill(daemon, signal.SIGTERM)
    while os.path.exists(f"/proc/{daemon}"):
        time.sleep(0.01)
print("all is set" + " up", flush=True)
open(sys.argv[1] + ".done", "w").close()
"""


class EndlessTable:
    """The kernel's table of locks when it is very long: as slow to read, and its
    end never comes."""

    def __init__(self, *_, **__):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def read(self, _):
        time.sleep(0.001)
        return b"1: POSIX  ADVISORY  WRITE 4194305 fe:01:7 0 EOF\n" * 80


def endless(monkeypatch, module):
    def opens(path, *how, **more):
        there = EndlessTable if path == "/proc/locks" else open
        return there(path, *how, **more)

    monkeypatch.setattr(module, "open", opens, raising=False)


class FakeMachine:
    """Root is the user who runs the tests, and so is the agent."""

    def __init__(self, top):
        self.top = str(top)
        self.accounts = {"fivenines": os.getuid(), "shell-seb": 1500, "shell-ada": 1501}
        self.groups = {"fivenines", "systemd-journal"}
        self.day = 20_000
        os.chmod(self.top, 0o755)
        for name in ("etc", "etc/shell", "run", "sys"):
            os.mkdir(self.path(name))
            os.chmod(self.path(name), 0o755)
        self.machine = Machine(
            top=self.top,
            root=os.getuid(),
            settings=self.path("etc/shell"),
            run=self.path("run"),
            machine_id=self.path("etc/machine-id"),
            product_uuid=self.path("sys/product_uuid"),
            shadow=self.path("etc/shadow"),
            subuid=self.path("etc/subuid"),
            subgid=self.path("etc/subgid"),
            login_defs=(self.path("etc/login.defs"),),
            languages=(self.path("etc/locale.conf"), self.path("etc/default/locale")),
            setup_lock=self.path("run/setup.lock"),
            package_locks=(self.path("etc/lock-frontend"),),
            other_packages=(self.path("etc/other-packages"),),
            program=self.path("opt/fivenines_agent"),
            units=self.path("etc/units"),
            booted=self.path("run/systemd"),
            os_release=(self.path("etc/none"), self.path("etc/os-release")),
            cgroups=(self.path("sys/cgroup"), self.path("sys/pids")),
            pveversion=self.path("etc/pveversion"),
            systemd=self.path("sys/init"),
            selinux=self.path("sys/selinux"),
            sudoers=self.path("etc/sudoers.d"),
            crontabs=(self.path("spool/none"), self.path("spool/cron")),
            at_jobs=(self.path("spool/none"), self.path("spool/at")),
            mail=self.path("spool/mail"),
            mounts=self.path("run/mounts"),
            users=lambda: [self._user(name) for name in self.accounts],
            groups=lambda account: self.groups,
            user=self._user,
            host_name=lambda: "Web-1.",
            date=lambda: self.day * DAY + 1.0,
        )
        self.write("etc/os-release", 'ID=debian\nVERSION_ID="12"\n')
        self.write("sys/cgroup", "cpu memory pids\n")
        self.write("sys/init", "systemd")
        self.write("etc/machine-id", MARKS["machine_id"] + "\n")
        self.write("sys/product_uuid", MARKS["product_uuid"].upper() + "\n")
        rows = [
            f"{name}:!:19000:0:99999:7::2:\n" for name in ("shell-seb", "shell-ada")
        ]
        self.write("etc/shadow", "root:!:19000::::::\n" + "".join(rows))
        self.write("etc/shell/config", self.config())
        self.write("etc/shell/accounts", "shell-seb 1500\nshell-ada 1501 sudo\n", 0o600)
        self.people(seb=reference.PASSKEY, ada=reference.OTHER_PASSKEY)
        key = write_identity(reference.IDENTITY, MARKS)
        self.write("etc/shell/machine_key", key, 0o600)

    def path(self, name):
        return os.path.join(self.top, name)

    def write(self, name, content, mode=0o644):
        data = content.encode() if isinstance(content, str) else content
        with open(self.path(name), "wb") as f:
            f.write(data)
        os.chmod(self.path(name), mode)

    def locks_of_the_kernel(self, *pids):
        """Its own table, whole, in a file: read until it names each of them. One
        reading can leave out a lock that is held, on a computer that is busy."""
        until, said = time.monotonic() + 20, b""
        while not all(b" %d " % pid in said for pid in pids):
            assert time.monotonic() < until, said
            with open("/proc/locks", "rb") as f:
                said = f.read()
        self.write("etc/locks", said)
        return self.path("etc/locks")

    def reads_locks_of_the_kernel(self, *pids):
        """For a test that counts on one reading of the program."""
        locks = self.locks_of_the_kernel(*pids)
        object.__setattr__(self.machine, "locks", locks)

    def config(self, **more):
        said = {
            "rp_id": reference.RP_ID,
            "origin": reference.ORIGIN,
            "recording_key": RECORDING_KEY,
            **more,
        }
        return "".join(f"{k} {v}\n" for k, v in said.items() if v is not None)

    def people(self, **keys):
        lines = [write_key_line(reference.point(k), name) for name, k in keys.items()]
        self.write("etc/shell/authorized_keys", "\n".join(lines) + "\n")

    def _user(self, name):
        number = self.accounts[name]  # KeyError, as pwd.getpwnam
        group = os.getgid() if number == os.getuid() else number
        home = self.path(f"home/{name}")
        return pwd.struct_passwd((name, "x", number, group, "", home, "/bin/sh"))


def start(session=SESSION_RAW):
    return bytes([local.START]) + session


def connected(which=local.MACHINE):
    return bytes([local.CONNECTED, which])


def request_for(hello, values=None, **changes):
    """The request that a page makes for this hello, by the reference."""
    text = hello[65:]
    said = json.loads(text)
    answer = {
        "session": said["session"],
        "hello": reference.b64u(reference.sha(text)),
        "nonce": said["nonce"],
        "once_key": said["once_key"],
        "name": said["name"],
        "max_minutes": said["max_minutes"],
        **(values or {}),
    }
    return reference.build_request(answer, **changes)
