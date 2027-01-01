"""Stands for journalctl in the tests of what reads it."""

import json


class FakeJournalctl:
    """Gives these lines, or entries, the last one first, as with -r. *error*
    is raised after them."""

    def __init__(self, lines=(), error=None):
        self._lines, self._error = list(lines), error
        self.args, self.given, self.time = [], 0, None
        self.is_left = False  # its reader closed it, or read it to its end

    def lines(self, args, deadline):
        self.args, self.time = args, deadline
        assert "-r" in args and "-n" not in args
        try:
            for line in reversed(self._lines):
                self.given += 1
                text = line if isinstance(line, str) else json.dumps(line)
                yield text.encode()
            if self._error:
                raise self._error
        finally:
            self.is_left = True
