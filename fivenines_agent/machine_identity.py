"""Digests of this machine's own ids, sent beside machine_id.

They let the server recognise this machine when another source describes it
too (the node record of a container orchestrator, for example). The raw ids
never leave the machine, nor reach a log: machine-id(5) calls /etc/machine-id
confidential and asks for an application-specific hash of it instead.

    machine_digest  /etc/machine-id, or /var/lib/dbus/machine-id only when
                    the first does not exist
    boot_digest     /proc/sys/kernel/random/boot_id

Each is the SHA-256 of a prefix followed by the id as 32 lower-case hex
digits. Another implementation computes the same digests, so the recipe is a
contract: a new one takes new prefixes AND new key names, never the same key
with another meaning.

A value that cannot be had leaves its key out, never null nor the hash of
nothing. machine_id (machine_id.py) is unrelated: neither is derived from,
nor compared with, the other.
"""

import hashlib
import re

from fivenines_agent.agent_update import _read_bounded
from fivenines_agent.debug import log
from fivenines_agent.env import os_family

# Any failure of the first but its absence (unreadable, empty, invalid) gives
# no value: the second could then name another machine.
MACHINE_ID_PATHS = ("/etc/machine-id", "/var/lib/dbus/machine-id")
BOOT_ID_PATHS = ("/proc/sys/kernel/random/boot_id",)

MACHINE_PREFIX = b"fivenines:machine-id:v1:"
BOOT_PREFIX = b"fivenines:boot-id:v1:"

# An id is 32 to 36 characters and a newline.
MAX_BYTES = 4096

_ID_RE = re.compile(rb"[0-9a-f]{32}")
_ZEROS = b"0" * 32


def digest_of(raw, prefix):
    """The digest of an id (bytes, as its source wrote it), or None when it is
    not a valid one. The Kubernetes agent has its ids from its cluster."""
    value = raw.strip().lower().replace(b"-", b"")
    if _ID_RE.fullmatch(value) is None or value == _ZEROS:
        return None
    return hashlib.sha256(prefix + value).hexdigest()


def _digest(paths, prefix):
    """(digest, None), or (None, why there is none). `why` never quotes what
    a file holds."""
    for path in paths:
        try:
            raw = _read_bounded(path, MAX_BYTES, nofollow=False)
        except FileNotFoundError:
            continue
        except OSError as e:
            return None, f"{path}: {e.strerror or type(e).__name__}"
        except ValueError as e:
            # _read_bounded's own words: not a regular file, or too long.
            return None, f"{path}: {e}"
        digest = digest_of(raw, prefix)
        if digest is None:
            return None, f"{path}: does not hold a valid id"
        return digest, None
    return None, f"{' and '.join(paths)}: no such file"


def get_machine_identity():
    """{"machine_digest": ..., "boot_digest": ...} with the ones this machine
    has, or None when it has neither or is not running Linux.

    Never raises, and logs at most one line.
    """
    try:
        if os_family() != "linux":
            return None
        identity = {}
        missing = []
        for key, paths, prefix in (
            ("machine_digest", MACHINE_ID_PATHS, MACHINE_PREFIX),
            ("boot_digest", BOOT_ID_PATHS, BOOT_PREFIX),
        ):
            digest, why = _digest(paths, prefix)
            if digest is None:
                missing.append(f"no {key} ({why})")
            else:
                identity[key] = digest
        if missing:
            log(f"machine_identity: {', '.join(missing)}", "info")
        return identity or None
    except Exception as e:
        # The type alone: a message could quote what was read.
        log(f"machine_identity: not sent ({type(e).__name__})", "error")
        return None
