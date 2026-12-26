"""The entry point of the Kubernetes agent: python -m fivenines_agent.cluster."""

import os
import signal
import sys
import threading

if __name__ == "__main__":
    # Before the imports, which take seconds on a slow machine: process 1 of a
    # container ignores a SIGTERM that nobody listens to.
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))

from fivenines_agent.cli import VERSION
from fivenines_agent.cluster.loop import Loop, failure
from fivenines_agent.cluster.reading import Reader
from fivenines_agent.cluster.settings import from_env
from fivenines_agent.debug import log
from fivenines_agent.shutdown import exit_now

SIGNALS = (signal.SIGTERM, signal.SIGINT)


def _stop(_signum, _frame):
    """End at once, whatever a worker is blocked on.

    Nothing is worth a wait: the next push says the state of then, and a
    secret whose write is cut is asked for again. Nothing is logged: this
    interrupts the main thread anywhere, a write to stdout included."""
    os._exit(0)


def _stop_on_a_signal():
    signal.sigwait(SIGNALS)
    os._exit(0)


def main():
    """Run until a signal; return 1 when the pod is not set up for it."""
    for name in SIGNALS:
        signal.signal(name, _stop)
    if hasattr(signal, "sigwait"):  # not on Windows
        # A handler runs on the main thread alone: a signal that comes right
        # before one of its waits begins is only seen at the end of that wait,
        # later than Kubernetes waits for. Every thread started from here on
        # blocks them too.
        signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)
        threading.Thread(target=_stop_on_a_signal, daemon=True).start()
    # A container's stdout is a pipe, which Python writes in blocks.
    sys.stdout.reconfigure(line_buffering=True)
    try:
        settings = from_env()
    except ValueError as e:
        log(f"The Kubernetes agent cannot start: {e}", "critical")
        return 1
    log(f"Kubernetes agent {VERSION} on node {settings.node}, for {settings.url}")
    try:
        reader = Reader.of(settings)
        Loop(
            settings,
            reader.read,
            left_behind=lambda: reader.left_behind,
            no_thread=lambda: reader.no_thread,
        ).run()
    except Exception as e:
        log(failure("The Kubernetes agent stopped", e), "error")
    return 1


if __name__ == "__main__":
    # Not sys.exit(): a worker left behind must not hold the end.
    exit_now(main())
