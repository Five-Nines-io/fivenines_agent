"""What root's commands need of a machine: a systemd of the test, and who types."""

import os
import pathlib
import sys

from fivenines_agent.shell import commands, report, units

ROOT = pathlib.Path(__file__).resolve().parent.parent

# Its state is in files: the unit `x` runs while there is `runs/x`, whose text is
# the signal that ends it.
SYSTEMCTL = """#!/bin/sh
cd "$(dirname "$0")"
echo "$*" >> said
[ -e "fails-$1" ] && { echo "no $1"; exit 1; }
last() { shift $(($# - 1)); echo "$1"; }
unit=$(last "$@")
case $1 in
show)
    cat "show-$unit"
    case $unit in
    *.socket) [ -e listens ] && echo ActiveState=active || echo ActiveState=inactive ;;
    esac ;;
is-active) [ -e listens ] ;;
enable|disable) ;;
start|restart) : > listens ;;
stop) rm listens ;;
list-units)
    for one in runs/*; do
        [ -e "$one" ] || continue
        echo "  $(basename "$one") loaded active running one session"
    done
    echo "* fivenines-shell@9-9-9.service loaded failed failed one session" ;;
kill)
    if echo "$*" | grep -q "=$(cat "runs/$unit")"; then rm "runs/$unit"; fi ;;
esac
"""


class Systemd:
    def __init__(self, fake, monkeypatch):
        self.patch = monkeypatch
        for each in (units, report):  # of the machine that runs the tests
            monkeypatch.setattr(each, "gives_a_number", lambda: True)
        self.fake, self.here = fake, pathlib.Path(fake.path("bin"))
        self.sessions = units.sessions  # the real one, for its own test
        monkeypatch.setattr(units, "sessions", self._have_a_place)
        self.questions = set()
        (self.here / "runs").mkdir(parents=True)
        self.tool("systemctl", SYSTEMCTL)
        self.tool("systemd-detect-virt", "#!/bin/sh\necho none\nexit 1\n")
        self.agent("loaded", "fivenines")
        self.show("fivenines-shell.socket", LoadState="loaded")
        for name in ("opt/release/shell", "etc/units", "run/systemd"):
            os.makedirs(fake.path(name), mode=0o755)
        fake.write("opt/release/fivenines_agent", "the program", 0o755)
        os.symlink("release/fivenines_agent", fake.path("opt/fivenines_agent"))
        for name in units.UNITS:
            text = (ROOT / "systemd" / name).read_text()
            fake.write(f"opt/release/shell/{name}", text)
        path = f"{self.here}:/usr/bin:/bin"
        monkeypatch.setitem(units.ENVIRONMENT, "PATH", path)

    def tool(self, name, text):
        (self.here / name).write_text(text)
        (self.here / name).chmod(0o755)

    def show(self, unit, **said):
        text = "".join(f"{k}={v}\n" for k, v in said.items())
        (self.here / f"show-{unit}").write_text(text)

    def agent(self, state, user, group=""):
        self.show("fivenines-agent.service", LoadState=state, User=user, Group=group)

    def runs(self, name, ends_with, asks=False):
        """A session, or the agent that `asks` how things are: it has no place."""
        unit = f"fivenines-shell@{name}.service"
        (self.here / "runs" / unit).write_text(ends_with)
        if asks:
            self.questions.add(unit)

    def _have_a_place(self, machine):
        there = {one.name for one in (self.here / "runs").iterdir()}
        return there - self.questions

    def fails(self, word):
        (self.here / f"fails-{word}").touch()

    @property
    def said(self):
        path = self.here / "said"
        return path.read_text().splitlines() if path.exists() else []

    @property
    def listens(self):
        return (self.here / "listens").exists()


class Terminal:
    def __init__(self, answers):
        self.answers = answers

    def isatty(self):
        return self.answers is not None

    def readline(self):
        answer = self.answers.pop(0)
        return (answer() if callable(answer) else answer) + "\n"


def ctrl_c():
    raise KeyboardInterrupt


def types(fake, capsys, monkeypatch):
    """`shell("on", ...)`: its exit status, and all that it said."""
    monkeypatch.setattr(os, "chdir", lambda to: None)
    monkeypatch.setattr(os, "umask", lambda mask: 0)

    def shell(*words, answers=None):
        monkeypatch.setattr(sys, "stdin", Terminal(answers))
        status = commands.main(words, fake.machine)
        seen = capsys.readouterr()
        return status, seen.out + seen.err

    return shell


def content(fake, name):
    return pathlib.Path(fake.path(name)).read_text()
