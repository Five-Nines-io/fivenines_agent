"""Makes what the image of the Kubernetes agent holds, in its build stage
(Dockerfile, beside this file).

    prepare.py requirements poetry.lock     prints the pins, for pip
    prepare.py app pyproject.toml APP       finishes APP, which holds the
                                            packages and the agent's sources
    prepare.py python /usr/local OUT        copies to OUT what the agent needs
                                            of the Python it runs with
"""

import compileall
import py_compile
import shutil
import sys
import tomllib
from pathlib import Path

# What the agent asks for; the rest is what requests brings.
DIRECT = ("certifi", "python-dotenv", "requests", "urllib3")

# Of the standard library: installers, tools, and what needs a window.
UNUSED = {
    "distutils",
    "ensurepip",
    "idlelib",
    "lib2to3",
    "pydoc_data",
    "site-packages",
    "test",
    "tkinter",
    "turtledemo",
}
# Extension modules whose library the base image does not have. The agent
# loads none, and none could load.
NO_LIBRARY = {
    "_bz2",
    "_crypt",
    "_ctypes",
    "_curses",
    "_curses_panel",
    "_dbm",
    "_gdbm",
    "_lzma",
    "_sqlite3",
    "_tkinter",
    "_uuid",
    "readline",
}


def _named(name):
    return name.lower().replace("_", "-")


def packages(lock):
    """{name: its entry in poetry.lock}, for the packages of the image."""
    known = {_named(each["name"]): each for each in lock["package"]}
    found, left = {}, list(DIRECT)
    while left:
        name = _named(left.pop())
        if name not in found:
            found[name] = known[name]
            left += known[name].get("dependencies", {})
    return dict(sorted(found.items()))


def requirements(lock):
    """The same pins and hashes as the agent's other builds."""
    lines = []
    for name, entry in packages(lock).items():
        hashes = "".join(f" --hash={file['hash']}" for file in entry["files"])
        lines.append(f"{name}=={entry['version']}{hashes}\n")
    return "".join(lines)


def compiled(directory):
    """Bytecode beside each module: the agent's filesystem is read-only, so it
    would compile everything again at each start, and so would the probe."""
    if not compileall.compile_dir(
        directory,
        quiet=1,
        force=True,
        # Never compared with the source's date, which a copy may change.
        invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH,
    ):
        sys.exit(f"{directory} does not compile")


def app(pyproject, directory):
    """Give the agent its version, which importlib.metadata looks up, and
    leave out the commands that came with the packages."""
    project = pyproject["tool"]["poetry"]
    metadata = directory / f"{project['name']}-{project['version']}.dist-info"
    metadata.mkdir()
    (metadata / "METADATA").write_text(
        "Metadata-Version: 2.1\n"
        f"Name: {project['name']}\nVersion: {project['version']}\n",
        encoding="utf-8",
    )
    shutil.rmtree(directory / "bin", ignore_errors=True)
    compiled(directory)


def _left_out(top):
    def ignore(directory, names):
        if Path(directory) == top:
            return {n for n in names if n in UNUSED or n.startswith("config-")}
        if Path(directory) == top / "lib-dynload":
            return {n for n in names if n.split(".")[0] in NO_LIBRARY}
        return set()

    return ignore


def python(prefix, out):
    """The interpreter, its library and its standard library."""
    top = prefix / "lib/python3.11"
    compiled(top)
    shutil.copytree(top, out / "lib/python3.11", ignore=_left_out(top))
    (out / "bin").mkdir()
    shutil.copy2(prefix / "bin/python3.11", out / "bin")
    shutil.copy2(prefix / "lib/libpython3.11.so.1.0", out / "lib")


def main(what, *paths):
    if what == "requirements":
        print(requirements(tomllib.loads(Path(paths[0]).read_text())), end="")
    elif what == "app":
        app(tomllib.loads(Path(paths[0]).read_text()), Path(paths[1]))
    else:
        python(Path(paths[0]), Path(paths[1]))


if __name__ == "__main__":
    main(*sys.argv[1:])
