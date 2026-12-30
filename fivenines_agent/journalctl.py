"""Runs a journalctl whose lines are read as they come, for no longer than a
deadline, and that is killed as soon as its reader leaves it. For log_signals
and for the incident capture."""

import os
import select
import subprocess
import time

from fivenines_agent.subprocess_utils import get_clean_env

KILL_WAIT = 1
LINE_MAX_BYTES = 1_000_000  # as journalctl writes it; a longer one is not read
PIECE_BYTES = 65536


class Unread(Exception):
    """The journal cannot be read. Its text quotes nothing of an entry."""


class OutOfTime(Exception):
    pass


class Journalctl:
    """One at a time: none is started beside one that the kernel holds."""

    def __init__(self):
        self._stuck = None  # killed, and not ended

    def lines(self, args, deadline):
        """The lines that it writes, until *deadline* (time.monotonic())."""
        if self._stuck is not None and self._stuck.poll() is None:
            raise Unread("an earlier journalctl does not end")
        self._stuck = None
        command = ["journalctl", "--no-pager", "-q", "-o", "json", *args]
        try:
            child = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=get_clean_env(),
            )
        except OSError as e:
            raise Unread(f"journalctl: {type(e).__name__}") from e
        try:
            yield from _split(child.stdout, deadline)
            code = child.wait(max(0, deadline - time.monotonic()) + KILL_WAIT)
            if code:
                raise Unread(f"journalctl ended with {code}")
        except subprocess.TimeoutExpired as e:
            raise OutOfTime from e
        finally:
            child.stdout.close()
            if child.poll() is None:
                child.kill()
                try:
                    child.wait(KILL_WAIT)
                except subprocess.TimeoutExpired:
                    self._stuck = child


def _split(pipe, deadline):
    ready = select.poll()
    ready.register(pipe, select.POLLIN)
    parts, size = [], 0
    while True:
        left = deadline - time.monotonic()
        if left <= 0 or not ready.poll(left * 1000):
            raise OutOfTime
        piece = os.read(pipe.fileno(), PIECE_BYTES)
        if not piece:
            return
        first, *others = piece.split(b"\n")
        size += len(first)
        parts = [*parts, first] if size <= LINE_MAX_BYTES else []
        if others:
            for line in (b"".join(parts), *others[:-1]):
                yield line
                # Its reader takes time too.
                if time.monotonic() > deadline:
                    raise OutOfTime
            parts, size = [others[-1]], len(others[-1])
