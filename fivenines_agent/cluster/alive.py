"""The liveness probe of the Kubernetes agent's pod:
python -m fivenines_agent.cluster.alive

The loop touches a file (Loop._touch); this command fails once that file is
too old, or as far in the future, which only a clock that was set back explains:
the next touch puts both right. It runs in the pod for as long as the pod
lives, so it imports nothing of the agent: loading the loop takes ten times as
long.
"""

import os
import sys
import time


# The longest the loop goes without touching its file: a turn in which every
# call takes all of its time (119 seconds), then a wait. A test works it out
# from the loop's own numbers, and fails when they move.
LIMIT = 149


def why_not(path, now):
    """Why the agent is not alive, None when it is."""
    try:
        age = now - os.stat(path).st_mtime
    except OSError as e:
        return f"{path} cannot be read ({type(e).__name__})"
    if age < -LIMIT:
        return f"{path} was last touched {-age:.0f} seconds from now: the clock moved"
    if age > LIMIT:
        return f"{path} was last touched {age:.0f} seconds ago, {LIMIT} at most"
    return None


def main():
    # As settings.py reads it.
    path = os.environ.get("LIVENESS_FILE") or "/run/fivenines/alive"
    reason = why_not(path, time.time())
    if reason:
        print(reason, file=sys.stderr)
    return 1 if reason else 0


if __name__ == "__main__":
    sys.exit(main())
