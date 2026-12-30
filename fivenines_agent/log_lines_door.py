"""Sends a batch of log_lines.py: one try, one answer. When to try again is
its caller's business.

To the address that its caller gives, on a connection of its own, made as the
synchronizer makes its own (the same resolver and authorities), and on a thread
of its own, so an answer that trickles in is left after WHOLE_WAIT. A redirect
is an answer like another, and is not followed.
"""

import http.client
import json
from typing import NamedTuple, Optional

from fivenines_agent.bounded import WorkerTimeout, call_bounded

PATH = "/logs/v1/lines"
ANSWER_WAIT = 10
# Resolving, connecting and a slow uplink included: each piece of the body has
# ANSWER_WAIT for itself.
WHOLE_WAIT = 90
PIECE_BYTES = 32768
ANSWER_MAX_BYTES = 65536


class Answer(NamedTuple):
    status: Optional[int]  # None: no answer
    body: dict
    retry_after: Optional[int]


NO_ANSWER = Answer(None, {}, None)


def _pieces(data):
    for at in range(0, len(data), PIECE_BYTES):
        yield data[at : at + PIECE_BYTES]  # noqa: E203


def _seconds(value):
    value = (value or "").strip()
    return int(value[:9]) if value.isascii() and value.isdigit() else None


class Door:
    def __init__(self, connect):
        """*connect* gives a new connection to an address, or None."""
        self._connect = connect
        self._address = None  # the one that the kept connection is to
        # The connection kept from one send to the next. A new list once a
        # send was left: that one may still put its connection in the old one.
        self._kept = []
        self._left = None  # the thread of that send

    def post(self, data, token, address):
        """The Answer of *address* to *data*, gzip already. While a send that
        was left is still under way, no other begins, to another address
        neither."""
        if self._left is not None and self._left.is_alive():
            return NO_ANSWER
        if address != self._address:
            for conn in self._kept:
                conn.close()
            self._kept, self._address = [], address
        kept = self._kept
        try:
            return call_bounded(
                lambda: self._post(kept, data, token, address),
                WHOLE_WAIT,
                "log-lines-send",
            )
        except WorkerTimeout as e:
            self._kept, self._left = [], e.worker
            return NO_ANSWER

    def _post(self, kept, data, token, address):
        while True:
            conn = kept.pop() if kept else None
            reused = conn is not None
            try:
                conn = conn or self._connect(address)
                if conn is None:
                    return NO_ANSWER
                return self._ask(conn, kept, data, token)
            except (OSError, http.client.HTTPException) as e:
                if conn is not None:
                    conn.close()
                # A connection that the server closed meanwhile: once more on a
                # new one. One that timed out has had its time.
                if not reused or isinstance(e, TimeoutError):
                    return NO_ANSWER

    @staticmethod
    def _ask(conn, kept, data, token):
        conn.timeout = ANSWER_WAIT
        if conn.sock is not None:
            conn.sock.settimeout(ANSWER_WAIT)
        headers = {
            "Authorization": f'Token token="{token}"',
            "Content-Type": "application/json",
            "Content-Encoding": "gzip",
            "Content-Length": str(len(data)),
        }
        conn.request("POST", PATH, _pieces(data), headers)
        response = conn.getresponse()
        retry_after = _seconds(response.headers.get("Retry-After"))
        body = response.read(ANSWER_MAX_BYTES + 1)
        if response.isclosed():
            kept.append(conn)
        else:
            conn.close()
        try:
            said = json.loads(body)
        except (ValueError, RecursionError):
            said = None
        return Answer(
            response.status, said if isinstance(said, dict) else {}, retry_after
        )
