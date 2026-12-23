"""What fivenines_agent/shell may import: it runs as root, beside the agent."""

import ast
import os
import subprocess
import sys

import fivenines_agent.shell as shell

HERE = os.path.dirname(shell.__file__)
MODULES = sorted(
    name[:-3] for name in os.listdir(HERE) if name.endswith(".py") and name[0] != "_"
)


def test_it_loads_nothing_of_the_agent():
    """In a fresh interpreter: no module of the agent but its own, no .env, and
    nothing that is installed but cryptography."""
    script = (
        "import importlib, sys\n"
        f"for name in {MODULES!r}:\n"
        "    importlib.import_module('fivenines_agent.shell.' + name)\n"
        "print(' '.join(sys.modules))\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, check=True
    )
    loaded = done.stdout.split()
    ours = {name for name in loaded if name.startswith("fivenines_agent.")}
    assert ours == {"fivenines_agent.shell"} | {
        "fivenines_agent.shell." + name for name in MODULES
    }
    for name in ("requests", "psutil", "dotenv", "certifi", "docker"):
        assert name not in loaded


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
