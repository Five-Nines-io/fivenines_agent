"""What a ping answers, whatever sent it (icmp.py, icmp_windows.py)."""

from typing import NamedTuple

# How many requests a ping sends: a constant of the contract.
PACKETS = 3
# Seconds between two requests: GAP at most, and only REPLY_GAP once the last
# one was answered, so a target that answers is not waited on.
GAP = 1.0
REPLY_GAP = 0.1


class PingUnavailable(Exception):
    """This account cannot send a ping. The message says why, in words the
    dashboard shows (the capability's reason)."""


class PingResult(NamedTuple):
    """`sent` requests left, `rtts` holds the round trip in ms of each reply
    the target itself gave in time, `unreachable` is true when the network or
    the host said the target cannot be reached."""

    sent: int
    rtts: list
    unreachable: bool
