"""The two calls to the Fivenines server, and what each answer orders
(docs/kubernetes-contract.md, 1.1 and 1.2).

Nothing here logs. What a caller may log is made of sentences written here, a
status, the name of an exception's class and checked JSON pointers: never the
text of an exception nor of an answer, which can quote a credential.
"""

import json
import re
import time
import zlib
from typing import NamedTuple

import requests
from requests.adapters import HTTPAdapter
from requests.utils import get_environ_proxies

from fivenines_agent.cluster.fit import pieces
from fivenines_agent.server_address import certificate_hint

MINUTE = 60
# Until a person decides something in Fivenines, and then looks at the page.
PERSON = 5 * MINUTE
HOUR = 60 * MINUTE
DAY = 24 * HOUR

MAX_BODY_BYTES = 8 * 1024 * 1024
MAX_ANSWER_BYTES = 64 * 1024
CONNECT_TIMEOUT = 5  # always less than what a caller gives the request
# As the host agent: past 6, gzip costs far more time than it saves bytes.
GZIP_LEVEL = 6
_GZIP = 31  # zlib's word for a gzip header and trailer around it

# What answer.v1.json lets a secret be: also what a header can carry.
SECRET = re.compile(r"[A-Za-z0-9._-]{32,255}")
_POINTER = re.compile(r"(/[a-z0-9_]{1,40}){0,8}")


_UNKNOWN_AUTHORITY = (
    ". The server's certificate is signed by an authority this image does not "
    "know: give the certificate of that authority with API_CA_FILE"
)


class NoAnswer(Exception):
    """No HTTP answer at all. The text is safe to log."""


class Answer(NamedTuple):
    http_status: int
    body: dict  # {} when it is not a JSON object
    retry_after: int  # seconds, 0 when there is none


class Order(NamedTuple):
    """What an answer has the loop do."""

    wait: int  # seconds from the start of this turn to the next call
    text: str  # for the log
    level: str = "error"
    secret: str | None = None  # to keep
    push: bool = False  # what was read can be pushed at once
    copy: bool = False  # the next call enrolls as a copy
    retry_after: int = 0  # seconds from now, when that is later
    refused: bool = False  # what was sent is refused: another one goes at once


class _Checked(HTTPAdapter):
    """Checks certificates against `tls`, those of a proxy included."""

    def __init__(self, tls):
        self._tls = tls
        super().__init__()

    def init_poolmanager(self, *args, **options):
        super().init_poolmanager(*args, ssl_context=self._tls, **options)

    def proxy_manager_for(self, proxy, **options):
        return super().proxy_manager_for(
            proxy, ssl_context=self._tls, proxy_ssl_context=self._tls, **options
        )


def send(
    method,
    url,
    credential,
    data,
    headers,
    timeout,
    max_bytes,
    tls=None,
    arrived=None,
    **options,
):
    """(status, headers, body) of one request; NoAnswer when there is none.

    trust_env is off because with it requests replaces our Authorization with
    what a .netrc says. A redirect is an answer like another: following it
    would take the credential elsewhere. `timeout` holds for the whole request,
    but for the resolution of the name, a second address, and a body that stops
    in the middle: `arrived(status, headers)` is called before the body is
    read, for a caller that no longer waits."""
    deadline = time.monotonic() + timeout
    try:
        with requests.Session() as session:
            session.trust_env = False
            # requests reads a redirect's body whole to prepare the request it
            # does not send, past both limits below: it is shown none.
            session.get_redirect_target = lambda _response: None
            if tls is not None:
                session.mount("https://", _Checked(tls))
            response = session.request(
                method,
                url,
                data=data,
                headers={
                    **headers,
                    "Accept-Encoding": "identity",
                    "Authorization": f"Bearer {credential}",
                },
                timeout=(CONNECT_TIMEOUT, timeout - CONNECT_TIMEOUT),
                allow_redirects=False,
                stream=True,
                **options,
            )
            with response:
                if arrived is not None:
                    arrived(response.status_code, response.headers)
                body = _read(response.raw, max_bytes, deadline)
            return response.status_code, response.headers, body
    except Exception as e:
        errors = list(_causes(e))
        why = ", ".join(type(error).__name__ for error in errors)
        # `tls` is our server's: the cluster's API has an authority of its own.
        # The hint itself is for a machine one can change, which a pod is not.
        if tls is not None and any(map(certificate_hint, errors)):
            why += _UNKNOWN_AUTHORITY
        raise NoAnswer(why) from None


def _read(raw, max_bytes, deadline):
    """The body, or b"" when it does not come whole: the status orders
    something without it. Not http_body's reader: that one looks at its
    deadline every 64 KB, which an answer sent byte by byte reaches hours
    later, and no other call starts meanwhile."""
    body = b""
    try:
        while chunk := raw.read1(max_bytes + 1):
            body += chunk
            if len(body) > max_bytes or time.monotonic() > deadline:
                return b""
    except Exception:
        return b""
    return body


def _causes(error):
    """An exception and what caused it, for their classes, never their text."""
    while isinstance(error, Exception):
        yield error
        cause = error.args[0] if error.args else None
        # urllib3's MaxRetryError holds the cause and says nothing itself.
        reason = getattr(cause, "reason", None)
        error = reason if isinstance(reason, Exception) else cause


def post(url, call, credential, body, timeout, tls=None, arrived=None):
    """The Answer to `call` ("enroll" or "collect"); NoAnswer without one.
    `arrived` gets it without its body, as soon as the status is known.

    Whoever reads the cluster cuts what it read to fit the limit, long before
    this. The check here is a last guard, not that rule: a body past the limit
    is not sent, since the answer is known."""
    size, packed = 0, []
    packer = zlib.compressobj(GZIP_LEVEL, zlib.DEFLATED, _GZIP)
    for piece in pieces(body):
        size += len(piece)
        if size > MAX_BODY_BYTES:
            return Answer(413, {}, 0)
        packed.append(packer.compress(piece))
    packed.append(packer.flush())
    url = f"{url}/kubernetes/v1/{call}"
    status, headers, raw = send(
        "POST",
        url,
        credential,
        b"".join(packed),
        {"Content-Type": "application/json", "Content-Encoding": "gzip"},
        timeout,
        MAX_ANSWER_BYTES,
        tls=tls,
        arrived=arrived and (lambda *known: arrived(_answer(*known, b""))),
        # Plain http is for this machine: a proxy would take the credential
        # off it, in clear.
        proxies=get_environ_proxies(url) if url.startswith("https:") else {},
    )
    return _answer(status, headers, raw)


def _answer(status, headers, raw):
    try:
        answer = json.loads(raw)
    except (ValueError, RecursionError):
        answer = None
    return Answer(
        status,
        answer if isinstance(answer, dict) else {},
        _seconds(headers.get("Retry-After")),
    )


def _seconds(value):
    """Retry-After, an hour at most, 0 for anything but whole seconds."""
    found = re.fullmatch(r"0*([0-9]+)", (value or "").strip(), re.ASCII)
    if not found:
        return 0
    return HOUR if len(found[1]) > 4 else min(int(found[1]), HOUR)


def _interval(body):
    config = body.get("config")
    seconds = config.get("interval_seconds") if isinstance(config, dict) else None
    usable = type(seconds) is int and 30 <= seconds <= HOUR
    return seconds if usable else MINUTE


def _secret(body):
    secret = body.get("secret")
    return secret if isinstance(secret, str) and SECRET.fullmatch(secret) else None


def _fields(body, credential):
    """The pointers of a 422, for the log; one that is not a pointer of the
    contract's kind, or holds the credential, is left out."""
    fields = body.get("fields")
    known = [
        field or "(the whole body)"
        for field in (fields if isinstance(fields, list) else [])[:5]
        if isinstance(field, str)
        and _POINTER.fullmatch(field)
        and credential not in field
    ]
    return ", ".join(known) or "no field named"


_AGAIN = f"asking again every {PERSON // MINUTE} minutes"
_VERIFYING = Order(
    MINUTE,
    "Another agent reports for this cluster, or did a moment ago: the server "
    "is checking which one goes on; asking again each minute",
    "info",
)
_PENDING = Order(
    PERSON,
    "This cluster looks like a copy of another one: somebody has to accept it "
    f"in Fivenines; {_AGAIN}",
    "warn",
)
# What reads the same in both calls.
_REFUSALS = {
    400: Order(MINUTE, "The server could not read what the agent sent (bad_json)"),
    402: Order(
        PERSON,
        f"The Fivenines subscription is not active; {_AGAIN}",
    ),
    403: Order(
        PERSON,
        f"This cluster is disabled in Fivenines; {_AGAIN}",
    ),
    410: Order(
        DAY,
        "This cluster is ignored in Fivenines; asking again once a day, or as "
        "soon as the agent is given another secret",
        "warn",
        refused=True,
    ),
    413: Order(MINUTE, "What the agent read is past the 8 MB the server takes"),
}


# The answers of the contract's 1.1 to a push whose secret the server knows.
_KNOWN = (
    (200, "stored"),
    (200, "already_stored"),
    (200, "superseded"),
    (202, "pending"),
    (202, "verifying"),
    (402, "subscription_inactive"),
    (403, "disabled"),
    (403, "no_room"),
    (409, "copy"),
    (410, "ignored"),
)


def knows_secret(answer):
    """What an Answer to a push says of its secret: True, the server knows it;
    False, it refuses it; None, nothing. By its status and its word together:
    whatever stands before the server can give either."""
    word = answer.body.get("status" if answer.http_status < 400 else "error")
    said = (answer.http_status, word)
    return True if said in _KNOWN else False if said == (401, "unauthorized") else None


def order(call, answer, credential):
    """The Order of an Answer to `call`, made with `credential`."""
    status, body = answer.http_status, answer.body
    judge = _enroll_order if call == "enroll" else _collect_order
    known = judge(status, body) or _REFUSALS.get(status)
    if known:
        return known
    if status == 422:
        return Order(
            MINUTE,
            "The server refused what the agent sent (invalid): "
            + _fields(body, credential),
        )
    return Order(
        MINUTE,
        f"The server answered HTTP {status} to {call}; trying again",
        retry_after=answer.retry_after,
    )


def _enroll_order(status, body):
    secret = _secret(body)
    if status == 202 and body.get("status") == "verifying":
        return _VERIFYING
    if status in (200, 202) and secret is None:
        # As good as lost: the server knows the cluster by its nodes, and
        # gives it another secret once this one stays silent for 3 minutes.
        return Order(MINUTE, "The server's answer to enroll holds no secret")
    if status == 200:
        return Order(_interval(body), "Enrolled", "info", secret, push=True)
    if status == 202:
        return _PENDING._replace(secret=secret)
    if status == 401:
        return Order(
            HOUR,
            "The enrollment key is refused: unknown or revoked. Put a valid one "
            "in its Secret; asking again each hour, or as soon as another key "
            "is there",
            refused=True,
        )
    return None


def _collect_order(status, body):
    word = body.get("status")
    if status == 200 and word == "superseded":
        return Order(
            _interval(body),
            "A newer agent reports for this cluster: what this one sends is "
            "left aside",
            "warn",
        )
    if status == 200:
        return Order(_interval(body), "The server stores what the agent reads", "info")
    if status == 202:
        return _VERIFYING if word == "verifying" else _PENDING
    if status == 401:
        return Order(
            HOUR,
            "The server no longer knows this cluster: it was deleted or its "
            "secret revoked in Fivenines. The agent stopped reporting and will "
            "not enroll again by itself; asking again each hour, or as soon as "
            "another secret is there. Installing again, even with a new enrollment "
            "key, changes nothing while the agent's Secret holds the refused one. "
            'If Fivenines still lists this cluster, choose "New key" in its '
            "settings. If it does not, remove the agent and its Secret "
            '"fivenines-agent", then install it again.',
            refused=True,
        )
    if status == 403 and body.get("error") == "no_room":
        return Order(
            PERSON,
            f"The Fivenines plan has no room left for this cluster; {_AGAIN}",
        )
    if status == 409:
        return Order(
            MINUTE,
            "This cluster is a copy of another one that still reports: enrolling "
            "it as a copy",
            "warn",
            copy=True,
        )
    return None
