"""The entry point of the Kubernetes agent: python -m fivenines_agent.cluster."""

import os
import signal
import sys

from fivenines_agent.cli import VERSION
from fivenines_agent.cluster.loop import Loop, failure
from fivenines_agent.cluster.settings import from_env
from fivenines_agent.debug import log


def _stop(_signum, _frame):
    """End at once, whatever a worker is blocked on.

    Nothing is worth a wait: the next push says the state of then, and a
    secret whose write is cut is asked for again. Nothing is logged: this
    interrupts the main thread anywhere, a write to stdout included."""
    os._exit(0)


def main(read, environ=os.environ):
    """Run until a signal; return 1 when the pod is not set up for it.

    `read` is what reads the cluster: see Loop."""
    # First: as process 1 of its container, Python ignores SIGTERM until then.
    for name in (signal.SIGTERM, signal.SIGINT):
        signal.signal(name, _stop)
    # A container's stdout is a pipe, which Python writes in blocks.
    sys.stdout.reconfigure(line_buffering=True)
    try:
        settings = from_env(environ)
    except ValueError as e:
        log(f"The Kubernetes agent cannot start: {e}", "error")
        return 1
    log(f"Kubernetes agent {VERSION} on node {settings.node}, for {settings.url}")
    if settings.url.startswith("http://"):
        log("API_URL is not HTTPS: the cluster's secret travels in clear", "warn")
    try:
        Loop(settings, read).run()
    except Exception as e:
        log(failure("The Kubernetes agent stopped", e), "error")
    return 1
