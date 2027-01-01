"""What fivenines_agent/shell may import: it runs as root, beside the agent."""

import ast
import os
import subprocess
import sys

import pytest

import fivenines_agent.shell as shell

HERE = os.path.dirname(shell.__file__)
MODULES = sorted(
    name[:-3] for name in os.listdir(HERE) if name.endswith(".py") and name[0] != "_"
)
# What root types: a session never loads them.
COMMANDS = {"accounts", "commands", "people", "root", "units"}
if sys.platform != "linux":  # the protocol alone loads there
    MODULES = [
        name
        for name in MODULES
        if name
        not in (
            "accounts",
            "births",
            "cleaner",
            "commands",
            "kernel",
            "machine",
            "opening",
            "packages",
            "people",
            "places",
            "processes",
            "program",
            "proof",
            "report",
            "root",
            "running",
            "units",
        )
        + ("settings", "terminal", "wayback")
    ]


def test_it_loads_nothing_of_the_agent():
    """In a fresh interpreter: no module of the agent but its own, no .env, and
    nothing that is installed but cryptography."""
    script = (
        "import importlib, sys\n"
        f"for name in {[n for n in MODULES if n not in COMMANDS]!r}:\n"
        "    importlib.import_module('fivenines_agent.shell.' + name)\n"
        "print(' '.join(sys.modules))\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, check=True
    )
    loaded = done.stdout.split()
    ours = {name for name in loaded if name.startswith("fivenines_agent.")}
    assert ours == {"fivenines_agent.shell"} | {
        "fivenines_agent.shell." + name for name in MODULES if name not in COMMANDS
    }
    for name in ("requests", "psutil", "dotenv", "certifi", "docker", "subprocess"):
        assert name not in loaded


@pytest.mark.skipif(sys.platform != "linux", reason="for Linux")
def test_the_program_loads_every_module():
    """So `--check-imports`, which loads the program, checks all of them in the
    binaries, and a session has them all before it refuses any import."""
    for start, wanted in (("program", set(MODULES) - COMMANDS), ("commands", COMMANDS)):
        script = f"import sys, fivenines_agent.shell.{start}\n"
        done = subprocess.run(
            [sys.executable, "-c", script + "print(' '.join(sys.modules))"],
            capture_output=True,
            text=True,
            check=True,
        )
        loaded = set(done.stdout.split())
        assert {"fivenines_agent.shell." + name for name in wanted} <= loaded


def test_nothing_is_imported_late():
    """A session outlives an update that deletes the release it runs from."""
    for name in MODULES:
        with open(os.path.join(HERE, name + ".py"), encoding="ascii") as f:
            tree = ast.parse(f.read())
        top = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
        every = [
            n for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))
        ]
        assert top == every, name
