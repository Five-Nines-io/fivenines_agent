"""Reading the files of root, and only what root alone can have written.

The caller says where the tree starts and whose files are root's, never the
environment. Every directory from there down is opened without following a link,
so nobody can change the path between a check and its use.
"""

import errno
import os
import stat
from collections.abc import Iterator

FILE_MAX = 65_536
GONE = (errno.ENOENT, errno.ENOTDIR)


class Unusable(Exception):
    """A file that cannot be used; the text tells root what to change."""


def _check(fd: int, path: str, owner: int, private: bool = False) -> os.stat_result:
    found = os.fstat(fd)
    if found.st_uid != owner:
        raise Unusable(f"{path} does not belong to root (chown root {path})")
    if found.st_mode & 0o022:
        raise Unusable(f"{path} can be written by others (chmod go-w {path})")
    if private and found.st_mode & 0o077:
        raise Unusable(f"{path} can be read by others (chmod 600 {path})")
    return found


def open_directory(path: str, top: str = "/", owner: int = 0) -> int | None:
    """A descriptor of `path`, None when it is not there. `path` and each
    directory above it, up to `top`, belong to root, who alone writes there."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    at = top
    fd = os.open(top, flags)
    try:
        _check(fd, at, owner)
        for name in os.path.relpath(path, top).split("/"):
            at = os.path.join(at, name)
            below = os.open(name, flags, dir_fd=fd)
            os.close(fd)
            fd = below
            _check(fd, at, owner)
    except Unusable:
        os.close(fd)
        raise
    except OSError as error:
        os.close(fd)
        if error.errno == errno.ENOENT:
            return None
        raise Unusable(
            f"{at} is not a directory, or a link ({error.strerror})"
        ) from None
    return fd


def _read(fd: int, most: int) -> bytes:
    data = b""
    while len(data) <= most and (more := os.read(fd, most + 1 - len(data))):
        data += more
    return data


def read_file(
    path: str,
    top: str = "/",
    owner: int = 0,
    private: bool = False,
    most: int = FILE_MAX,
) -> bytes | None:
    """The content of a file that only root can have written, None when it is not
    there. `private`: nobody else may read it either."""
    parent = open_directory(os.path.dirname(path), top, owner)
    if parent is None:
        return None
    try:
        # O_NONBLOCK: a pipe put there never holds us.
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        fd = os.open(os.path.basename(path), flags, dir_fd=parent)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise Unusable(f"{path} cannot be opened ({error.strerror})") from None
    finally:
        os.close(parent)
    try:
        if not stat.S_ISREG(_check(fd, path, owner, private).st_mode):
            raise Unusable(f"{path} is not a plain file")
        data = _read(fd, most)
    except OSError as error:
        raise Unusable(f"{path} cannot be read ({error.strerror})") from None
    finally:
        os.close(fd)
    if len(data) > most:
        raise Unusable(f"{path} is over {most} bytes")
    return data


def read_mark(path: str) -> str | None:
    """The one line of a file of the system that tells this machine from another
    (/etc/machine-id, the DMI's product_uuid), None when it has none."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as error:
        if error.errno in GONE:
            return None
        raise Unusable(f"{path} cannot be opened ({error.strerror})") from None
    try:
        text = _read(fd, 255).decode("ascii", "replace").strip().lower()
    except OSError as error:
        raise Unusable(f"{path} cannot be read ({error.strerror})") from None
    finally:
        os.close(fd)
    # systemd writes "uninitialized" there until the first boot has ended.
    return text if text and text != "uninitialized" else None


def lines(path: str, data: bytes) -> Iterator[tuple[str, str]]:
    """A name, a blank and a value, one a line: the form of every file here but
    `authorized_keys`. The value can be empty."""
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise Unusable(f"{path} holds something else than plain ASCII") from None
    for line in text.split("\n"):
        words = line.split(None, 1)
        if words and words[0][0] != "#":
            yield words[0], words[1].strip() if len(words) == 2 else ""
