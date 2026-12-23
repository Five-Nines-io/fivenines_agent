"""The calls to the cluster's API server: GET, and nothing else.

- The service account's token is read from its file at each call: Kubernetes
  replaces it every hour.
- The certificate is always checked against the cluster's own CA. No setting
  turns that off, and no proxy, netrc or CA of the environment is used.
- A redirect is an error, never followed: it could take the token elsewhere.
- One budget covers a whole read. Each call runs on a worker abandoned when
  the budget ends, since a name that does not resolve or an answer that
  trickles in escapes the timeouts of requests.
- Nothing of an answer that is not a list is ever logged or kept, nor the text
  of an exception: they can quote what was asked. A failure is a word of the
  contract (3.2) and its cause: a status or an exception's type.
"""

import ipaddress
import json
import os
import re
import ssl
import time
import traceback

import requests
import urllib3

from fivenines_agent.bounded import WorkerTimeout, call_bounded
from fivenines_agent.cli import VERSION
from fivenines_agent.http_body import BodyOverBudget, read_capped_body

SERVICE_ACCOUNT = "/var/run/secrets/kubernetes.io/serviceaccount"

# How many objects a page holds. Never with a resourceVersion: "0" makes the
# API server ignore the limit and answer everything at once.
PAGE_LIMIT = 250

USER_AGENT = f"fivenines-kubernetes-agent/{VERSION}"

JSON = "application/json"
METADATA_ONLY = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"

# One answer, inflated: 250 objects are 1 to 4 MB in an ordinary cluster. Many
# tiny values weigh some 16 times their text once parsed, and the pod that runs
# this has 256 MB: a heavier page is asked for again with fewer objects.
BODY_MAX = 4 * 1024 * 1024
TOKEN_MAX = 64 * 1024

CONNECT_TIMEOUT = 5
READ_TIMEOUT = 15

_TOKEN_RE = re.compile(rb"[A-Za-z0-9._~+/=-]+")
ERROR_OF_STATUS = {
    401: "forbidden",
    403: "forbidden",
    404: "not_found",
    408: "timeout",
    410: "expired",
    429: "throttled",
    504: "timeout",
}


class ReadError(Exception):
    """A read that failed. `error` is a word of the contract; `cause`, for the
    log, never holds anything the cluster sent."""

    def __init__(self, error, cause):
        super().__init__(f"{error} ({cause})")
        self.error = error
        self.cause = cause


def defect(exception):
    """The ReadError of a defect of ours: its type and its line. Never its text,
    which can quote what the cluster sent."""
    last = traceback.extract_tb(exception.__traceback__)[-1]
    where = f"{os.path.basename(last.filename)}:{last.lineno}"
    return ReadError("bad_json", f"{type(exception).__name__} at {where}")


class _TooLarge(ReadError):
    def __init__(self):
        super().__init__("bad_json", "too large")


def _error_of(exception):
    """The contract's word for one of requests' exceptions."""
    if isinstance(exception, requests.exceptions.SSLError):
        return "tls_error"
    # A read that times out in the body comes as a ConnectionError.
    if isinstance(exception, requests.exceptions.Timeout) or any(
        isinstance(arg, urllib3.exceptions.ReadTimeoutError) for arg in exception.args
    ):
        return "timeout"
    if isinstance(exception, requests.exceptions.ContentDecodingError):
        return "bad_json"
    return "unreachable"


class ApiServer:
    """Where the API server is, and what to say to it and how to check it."""

    def __init__(self, url, token_file, ca_file):
        if not url.startswith("https://"):
            raise ValueError("the API server is read over https only")
        self.url = url.rstrip("/")
        self.token_file = token_file
        self.ca_file = ca_file

    @classmethod
    def in_cluster(cls, environ=os.environ):
        """The API server of the cluster this pod runs in, None elsewhere: the
        one of settings.py, from the same variables."""
        host = environ.get("KUBERNETES_SERVICE_HOST")
        if not host:
            return None
        port = environ.get("KUBERNETES_SERVICE_PORT") or "443"
        directory = environ.get("SERVICE_ACCOUNT_DIR") or SERVICE_ACCOUNT
        try:
            if ipaddress.ip_address(host).version == 6:
                host = f"[{host}]"
        except ValueError:
            pass  # a name
        return cls(
            f"https://{host}:{port}", f"{directory}/token", f"{directory}/ca.crt"
        )

    def token(self):
        try:
            with open(self.token_file, "rb") as f:
                raw = f.read(TOKEN_MAX + 1).strip()
        except OSError as e:
            raise ReadError("forbidden", f"token file: {type(e).__name__}") from None
        if len(raw) > TOKEN_MAX or not _TOKEN_RE.fullmatch(raw):
            raise ReadError("forbidden", "token file: not a token")
        return raw.decode("ascii")


class _Session(requests.Session):
    """Without redirects: requests reads the whole body of one, without a
    limit, even when told not to follow it."""

    def get_redirect_target(self, resp):
        return None


class ApiClient:
    """The calls of one read of the cluster, all of them over by `deadline`,
    on time.monotonic()."""

    def __init__(self, server, deadline):
        self._server = server
        self._deadline = deadline
        self._session = _Session()
        self._session.trust_env = False
        self._session.verify = server.ca_file
        self._session.headers["User-Agent"] = USER_AGENT
        self._first_error = None
        self._answered = False
        self._refused = False
        # False once anything at all answered, a 500 included.
        self.silent = True
        # The call the budget cut, when it still runs.
        self.abandoned = None
        # The end of the API server's certificate, in seconds since 1970.
        self.certificate_end = None

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        if self.abandoned is None:
            self._session.close()

    def left(self):
        """What is left of the budget, in seconds."""
        return self._deadline - time.monotonic()

    @property
    def state(self):
        """cluster.api: {status, error}."""
        if self._answered:
            return {"status": "ok", "error": None}
        if self._refused:
            return {"status": "refused", "error": "forbidden"}
        return {"status": "unreachable", "error": self._first_error or "deadline"}

    def get(self, path, params=None, accept=JSON):
        """The JSON object at `path`. ReadError when there is none."""
        left = self.left()
        # A wait can end a little before its time: the clock alone would let
        # another call begin behind the one that is stuck.
        if left <= 0 or self.abandoned is not None:
            raise ReadError("deadline", "not asked")
        found = None
        try:
            found, error = call_bounded(
                lambda: self._answer(path, params, accept, left), left, "kubernetes-api"
            )
        except WorkerTimeout as e:
            self.abandoned = e.worker
            error = ReadError("deadline", "cut")
        except RuntimeError:
            # The pod may not start another thread.
            error = ReadError("unreachable", "no thread")
        if error is None:
            return found
        if error.error == "forbidden" and not self._answered:
            self._refused = True
        self._first_error = self._first_error or error.error
        try:
            raise error
        finally:
            # Its traceback holds this frame.
            del error

    def objects(self, path, params=None, accept=JSON, whole=False):
        """The objects of the list at `path`, one by one. A page is asked for
        once the one before it is used up and forgotten. `whole` asks for the
        list in one page, where a limit would be ignored."""
        params = {**(params or {}), **({} if whole else {"limit": PAGE_LIMIT})}
        while True:
            try:
                page = self.get(path, params, accept)
            except _TooLarge:
                if whole or params["limit"] == 1:
                    raise
                # The same place in the list, fewer objects.
                params["limit"] //= 2
                continue
            if not whole:
                params["limit"] = min(PAGE_LIMIT, params["limit"] * 5 // 4 + 1)
            # Go writes an empty list as null.
            items = page.get("items") if "items" in page else False
            items = [] if items is None else items
            if not isinstance(items, list) or not all(
                isinstance(item, dict) for item in items
            ):
                raise ReadError("bad_json", "not a list")
            about = page.get("metadata")
            following = about.get("continue") if isinstance(about, dict) else False
            if not isinstance(following, (str, type(None))):
                # Not to be taken for the end of the list.
                raise ReadError("bad_json", "not a list")
            del page
            items.reverse()
            while items:
                if self.left() <= 0:
                    raise ReadError("deadline", "cut")
                yield items.pop()
            if not following:
                return
            params["continue"] = following

    def _answer(self, *asked):
        """(the object, None), or (None, a ReadError). Returned, not raised:
        call_bounded() would keep what it raises, and the frames that hold the
        answer with it, until the next garbage collection. So would the
        exception that the error comes from."""
        try:
            return self._get(*asked), None
        except ReadError as e:
            e.__context__ = None
            return None, e

    def _get(self, path, params, accept, left):
        headers = {"Authorization": f"Bearer {self._server.token()}", "Accept": accept}
        try:
            response = self._session.get(
                self._server.url + path,
                params=params,
                headers=headers,
                timeout=(min(CONNECT_TIMEOUT, left), min(READ_TIMEOUT, left)),
                allow_redirects=False,
                stream=True,
            )
            self._note(response)
            status = response.status_code
            if status != 200:
                response.close()
                raise ReadError(
                    ERROR_OF_STATUS.get(status, "http_error"), f"HTTP {status}"
                )
            body = json.loads(read_capped_body(response, BODY_MAX, self.left()))
        except BodyOverBudget:
            if self.left() <= 0:
                raise ReadError("deadline", "cut") from None
            raise _TooLarge() from None
        except requests.exceptions.RequestException as e:
            raise ReadError(_error_of(e), type(e).__name__) from None
        except (ValueError, RecursionError) as e:
            raise ReadError("bad_json", type(e).__name__) from None
        except OSError as e:
            # requests' own check: the CA's file is not there.
            raise ReadError("tls_error", type(e).__name__) from None
        if not isinstance(body, dict):
            raise ReadError("bad_json", "not an object")
        return body

    def _note(self, response):
        """What an answer says of the API server itself."""
        self.silent = False
        if response.status_code < 500 and response.status_code != 401:
            self._answered = True
        sock = getattr(getattr(response.raw, "connection", None), "sock", None)
        if self.certificate_end is None and isinstance(sock, ssl.SSLSocket):
            end = (sock.getpeercert() or {}).get("notAfter")
            if end:
                self.certificate_end = int(ssl.cert_time_to_seconds(end))
