"""Bounded read of a streamed requests response body.

One implementation of the fetch posture the HTTP collectors share (the
inference_metrics/haproxy lineage): the caller issues ``requests.get(...,
stream=True, allow_redirects=False)`` and reads the body through
``read_capped_body``, which enforces BOTH resource bounds a server-pushed URL
needs:

- a BYTE cap, checked while streaming (never buffer-then-check), so a
  misdirected or hostile endpoint cannot grow the long-lived daemon's RSS
  without bound;
- a WALL-CLOCK deadline, because ``requests``' scalar ``timeout`` is a
  per-socket-operation inactivity timeout: an endpoint trickling one byte
  every few seconds never trips it, and at that rate a byte cap alone takes
  hours to fire -- on the watchdog-bounded collection loop that is a
  fleet-restart DoS, not a slow read.

``get_capped_body`` makes the request too, for the local status pages.
``iter_capped_body`` is the same read for a caller that parses the body as it
comes (``exposition.iter_samples``) instead of holding it.

Raises ``BodyOverBudget`` (a ValueError; ``BodyTooLarge`` for the byte cap) when
either bound is hit; callers map that onto their module's existing failure
contract. ``read_capped_body`` closes the response on every path; the caller of
``iter_capped_body`` closes it itself.
"""

import sys
import time

# Matches the chunk size the pre-existing readers use (_RECV_CHUNK_BYTES in
# inference_metrics.py / haproxy.py).
_RECV_CHUNK_BYTES = 64 * 1024


class BodyOverBudget(ValueError):
    """The response body exceeded the byte cap or the read deadline."""


class BodyTooLarge(BodyOverBudget):
    """The response body exceeded the byte cap."""


def iter_capped_body(response, max_bytes, timeout_s):
    """Yield *response*'s body in chunks under *max_bytes* and *timeout_s*.

    The deadline bounds the read: the time the caller spends on a chunk before
    asking for the next one is not counted, so a slow machine parsing a large
    page does not read as a slow endpoint.

    Raises BodyOverBudget when either bound is exceeded, never yielding a byte
    past the cap; any other read error propagates for the caller's transport
    handling. The caller closes the response: a generator nobody started, or
    one left half-way, would not.
    """
    # Not imported here: a node_exporter page, read here too, needs nothing of
    # requests. Without the class (not loaded, or being loaded by another
    # thread), the response is none of its own.
    a_response = getattr(sys.modules.get("requests"), "Response", None)
    if a_response is not None and isinstance(response, a_response):
        # iter_content waits for a whole chunk, or for the end of the body,
        # however slowly it comes: read1 gives what has arrived. A gzip body
        # still gives nothing before its first text (some 50 bytes in).
        raw = response.raw
        raw.stream = lambda amt, decode_content: iter(
            lambda: raw.read1(amt, decode_content) or b"", b""
        )
    deadline = time.monotonic() + timeout_s
    size = 0
    for chunk in response.iter_content(chunk_size=_RECV_CHUNK_BYTES):
        now = time.monotonic()
        if now > deadline:
            raise BodyOverBudget(f"response body read exceeded {timeout_s}s deadline")
        if not chunk:
            continue
        size += len(chunk)
        if size > max_bytes:
            raise BodyTooLarge(f"response body exceeded {max_bytes} bytes")
        yield chunk
        deadline += time.monotonic() - now


def read_capped_body(response, max_bytes, timeout_s):
    """Stream *response*'s body under *max_bytes* and *timeout_s*; bytes out.

    Returns the raw body bytes. Raises BodyOverBudget when either bound is
    exceeded; any other read error propagates for the caller's transport
    handling. Closes the response on every path.
    """
    body = bytearray()
    try:
        for chunk in iter_capped_body(response, max_bytes, timeout_s):
            body += chunk
    finally:
        response.close()
    return bytes(body)


def get_capped_body(url, max_bytes, timeout_s):
    """GET *url*: (response, body bytes), or (response, None) when the status
    is not 200, whose body is not read. The response is closed.

    For a status page read without a session (nginx, Apache, Caddy). Redirects
    are followed, as these pages always were: requests reads a redirect's own
    body itself, outside both bounds.
    """
    import requests

    response = requests.get(url, timeout=timeout_s, stream=True)
    if response.status_code != 200:
        response.close()
        return response, None
    return response, read_capped_body(response, max_bytes, timeout_s)
