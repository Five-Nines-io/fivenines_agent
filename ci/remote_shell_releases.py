"""The remote shell between two releases, in both directions: a release that
carries it, and this build.

    PYTHON -m ci.remote_shell_releases list
    sudo PYTHON -m ci.remote_shell_releases DIRECTORY

at the root of the repository, with its tags. The first names the releases to
play, one a line. The second plays those that were published, on a throwaway
machine, after ci.remote_shell_real and like it: DIRECTORY holds a directory for
each of them, named like its tag, with its agent's tarball.

An update leaves a machine with the units of one release and the program of
another in three ways: the session that was open, a rollback (the units stay),
a unit that is masked or could not be written. Until a second release carries the
shell there is nothing to play: ci.remote_shell_real has the first.
"""

import os
import pathlib
import subprocess
import sys

from ci import remote_shell_real as real
from ci.remote_shell_real import check, goes_on, said, session
from ci.remote_shell_removal import LAUNCHER, link

ROOT = real.ROOT
SERVICE = f"systemd/{real.UNITS[1]}"


def git(root, *command):
    # As root too, in a checkout that is not root's.
    command = ["git", "-c", "safe.directory=*", "-C", str(root), *command]
    return subprocess.run(command, capture_output=True, text=True)


def number(version):
    return tuple(map(int, version.split(".")))


def releases(root=ROOT):
    """The tags of the releases that carry the shell and that an update can still
    come from or go back to (MIN_VERSION), the newest first. Without the tag of this
    very build: its release is made after these tests."""
    tags = git(root, "tag", "--list", "v[0-9]*.[0-9]*.[0-9]*").stdout.split()
    if not tags:
        sys.exit("no tag of a release here: a checkout with its tags is needed")
    this = git(root, "tag", "--points-at", "HEAD").stdout.split()
    lowest = number((root / "MIN_VERSION").read_text().strip())
    wanted = [
        tag
        for tag in tags
        if tag not in this
        and tag[1:].replace(".", "").isdigit()
        and number(tag[1:]) >= lowest
        and git(root, "cat-file", "-e", f"{tag}:{SERVICE}").returncode == 0
    ]
    return sorted(wanted, key=lambda tag: number(tag[1:]), reverse=True)


def unpack(tag, tarball):
    """The release beside the live one. Where its program is, for the launcher."""
    tree = LAUNCHER.parent / "releases" / tag
    tree.mkdir(parents=True)
    subprocess.run(["tar", "-xzof", str(tarball), "-C", str(tree)], check=True)
    name = next(tree.iterdir()).name
    return tree / name / name


def between(tag, theirs):
    ours = pathlib.Path(os.readlink(LAUNCHER))
    our_units = real.units_in(ROOT / "systemd")
    their_units = real.units_in(theirs.parent / "shell")

    def update():
        link(ours)
        said_ = real.refresh(our_units)
        check("the units are this build's", real.on_the_machine() == our_units, said_)

    for what, end in (("its person closes", real.close), ("it is killed", real.kill)):
        print(f"=== {tag}: a session open across the update, {what}", flush=True)
        link(theirs)
        real.put(their_units)
        goes_on(session(), update, end)
        real.opens()
    print(f"=== {tag}: a rollback, its program under our units", flush=True)
    link(theirs)
    real.opens()
    print(f"=== {tag}: our program under its units", flush=True)
    link(ours)
    real.put(their_units)
    real.opens()
    real.put(our_units)


def main():
    if sys.argv[1:] == ["list"]:
        print("\n".join(releases()))
        return
    if os.geteuid() != 0 or len(sys.argv) != 2:
        sys.exit("this runs as root, with the directory of the releases")
    tags = [tag for tag in releases() if pathlib.Path(sys.argv[1], tag).is_dir()]
    if not tags:
        print("No release carries the remote shell yet.")
        return
    real.starts_clean()
    real.install()
    for tag in tags:
        try:
            (tarball,) = pathlib.Path(sys.argv[1], tag).glob("*.tar.gz")
            between(tag, unpack(tag, tarball))
        except Exception as error:
            check(f"{tag}: all of it ran", False, repr(error))
    if real.failed:
        print(said("journalctl", "-u", "fivenines-shell*", "--no-pager", "-n", "80"))
    real.ends_clean()
    print(f"{len(tags)} releases, {len(real.failed)} checks failed")
    sys.exit(bool(real.failed))


if __name__ == "__main__":
    main()
