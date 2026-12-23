"""Plays the Fivenines server for the Kubernetes agent (tests, local runs).

docs/kubernetes-contract.md is the contract; this module validates each request
against its schemas (kubernetes/schemas/) and answers with its own examples, so
the document, the schemas and the stub cannot drift. It needs jsonschema, a
test dependency, and never ships: nothing under fivenines_agent/ imports it.

In a test:

    with KubernetesStub(key="example-key") as stub:
        stub.answer("collect", "503_unavailable", times=2)
        ...  # run the agent against stub.url
        assert stub.refused == []

By itself: python -m tests.kubernetes_stub --port 8089 --key example-key

Left alone it enrolls whoever holds the key, stores each push, and holds a copy
until accept(). A cluster that enrolls again, or a copy of the same original,
gets a new secret and its former one a 401. What the real server decides from
time and from the nodes (verifying, a 409) is only given on demand, with
answer(). Section 9 of the document says where it differs from the server.
"""

import argparse
import copy
import json
import secrets
import socket
import threading
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from jsonschema import Draft202012Validator

SCHEMAS = Path(__file__).resolve().parent.parent / "kubernetes" / "schemas"
EXAMPLES = SCHEMAS / "examples"

MAX_BODY_BYTES = 8 * 1024 * 1024
MAX_FIELDS = 5
MAX_ENROLLED_NODES = 500
CALLS = {"/kubernetes/v1/enroll": "enroll", "/kubernetes/v1/collect": "collect"}
SCHEMA_OF = {"enroll": "enroll", "collect": "push"}
SECTIONS = (
    "nodes",
    "deployments",
    "statefulsets",
    "daemonsets",
    "cronjobs",
    "jobs",
    "pods",
    "volumes",
    "warnings",
)
# The answer that closes the connection without a word.
NETWORK_ERROR = "network_error"
# The server does what it does, and its answer never comes.
ANSWER_LOST = "answer_lost"


def load(path):
    """A JSON file of kubernetes/schemas/, by its path from there."""
    return json.loads((SCHEMAS / path).read_text(encoding="utf-8"))


VALIDATORS = {
    name: Draft202012Validator(load(f"{name}.v1.json"))
    for name in ("enroll", "push", "answer")
}

# Each answer by the name of its example: {calls, http_status, headers, body}.
ANSWERS = {
    path.stem: load(path.relative_to(SCHEMAS))
    for path in sorted((EXAMPLES / "answers").glob("*.json"))
}


def answer_name(call, name):
    """The example `name` stands for in `call`, "403_no_room" being enough for
    "collect_403_no_room"; ValueError when that call never gets it."""
    for known in (name, f"{call}_{name}"):
        if known in (NETWORK_ERROR, ANSWER_LOST):
            return known
        if call in ANSWERS.get(known, {}).get("calls", ()):
            return known
    raise ValueError(f"{call} never gets {name}")


def pointer(path):
    """A JSON pointer from the keys and indexes of `path`."""
    return "".join(
        "/" + str(part).replace("~", "~0").replace("/", "~1") for part in path
    )


def _has_problem(row):
    """Of a pod or a job."""
    return row["problem"] is not None if "problem" in row else row["state"] == "failed"


def _count_errors(body):
    """What a push says of its own row counts, which no schema can check."""
    for name in SECTIONS:
        section = body.get(name)
        if not section or section["status"] == "error":
            continue
        whole = section["status"] == "ok"
        cut = section["total"] - len(section["items"])
        if (whole and cut != 0) or (not whole and cut <= 0):
            yield f"/{name}/total", "total"
        if section.get("problems_complete") is False:
            # The rows without a problem are cut first.
            if whole or not all(_has_problem(row) for row in section["items"]):
                yield f"/{name}/problems_complete", "problems_complete"


def _enroll_count_errors(body):
    listed, total = len(body["nodes"]), body["nodes_total"]
    if total != listed and (listed < MAX_ENROLLED_NODES or total < listed):
        yield "/nodes_total", "total"


def errors_in(name, body):
    """[(JSON pointer, keyword)] of what `body` breaks in <name>.v1.json, [] for
    a good one. The pointer of an unknown field is that of the object holding
    it. A body the schema accepts is also held to its own row counts."""
    errors = [
        (pointer(error.absolute_path), error.validator)
        for error in VALIDATORS[name].iter_errors(body)
    ]
    if not errors and name == "push":
        errors = list(_count_errors(body))
    if not errors and name == "enroll":
        errors = list(_enroll_count_errors(body))
    return errors


class _Refused(Exception):
    """A body refused before any schema reads it: the name of its answer, and
    one word for why."""

    def __init__(self, answer, why):
        super().__init__(answer, why)
        self.answer = answer
        self.why = why


def _inflate(raw):
    """gzip, never more than one byte past the limit."""
    reader = zlib.decompressobj(wbits=31)
    try:
        body = reader.decompress(raw, MAX_BODY_BYTES + 1)
    except zlib.error:
        raise _Refused("400_bad_json", "gzip") from None
    if len(body) <= MAX_BODY_BYTES and (not reader.eof or reader.unused_data):
        raise _Refused("400_bad_json", "gzip")
    return body


def _no_constant(name):
    raise ValueError(f"{name} is not JSON")


def parse(raw, encoding=None):
    """The JSON of a request's body; _Refused says why there is none."""
    if len(raw) > MAX_BODY_BYTES:
        raise _Refused("413_too_large", "size")
    if encoding == "gzip":
        raw = _inflate(raw)
        if len(raw) > MAX_BODY_BYTES:
            raise _Refused("413_too_large", "size")
    elif encoding not in (None, "", "identity"):
        raise _Refused("400_bad_json", "encoding")
    try:
        body = json.loads(raw.decode("utf-8"), parse_constant=_no_constant)
        # An escaped half of a surrogate pair parses here, and not in Ruby.
        json.dumps(body, ensure_ascii=False).encode("utf-8")
    except (ValueError, RecursionError):
        raise _Refused("400_bad_json", "json") from None
    return body


class _Server(ThreadingHTTPServer):
    """Closed, it has no request left on a thread: what a test reads after its
    `with` no longer changes."""

    daemon_threads = False
    closing = False

    def __init__(self, *args):
        self._open = set()
        self._open_lock = threading.Lock()
        super().__init__(*args)

    def process_request(self, request, client_address):
        with self._open_lock:
            self._open.add(request)
        super().process_request(request, client_address)

    def shutdown_request(self, request):
        with self._open_lock:
            self._open.discard(request)
        super().shutdown_request(request)

    def server_close(self):
        self.closing = True
        with self._open_lock:
            for request in self._open:
                try:
                    # Ends a read, of a client that keeps its connection too.
                    request.shutdown(socket.SHUT_RD)
                except OSError:
                    pass  # The client left first.
        super().server_close()  # Waits for the threads.


class KubernetesStub:
    """The server, on a thread of its own. A context manager.

    url       where it listens
    requests  each request that got to an answer, in order: {call, body
              (None when it could not be read), http_status (None for a
              network error), answer (the example's name, or "custom")}
    refused   {call, answer, errors} of every body refused, errors being what
              errors_in() gives, or [("", why)] when no schema read it, why
              being content_type, content_length, size, encoding, gzip or
              json: a test of the agent ends with this empty
    """

    def __init__(self, key="example-key", host="127.0.0.1", port=0):
        self.key = key
        self.requests = []
        self.refused = []
        # secret -> {uid, copy_of, pending, run_id, seq, former_runs}
        self._clusters = {}
        # call -> [[answer, how many times are left (None: for good)]]
        self._forced = {"enroll": [], "collect": []}
        self._lock = threading.Lock()
        self._server = _Server((host, port), _Handler)
        self._server.stub = self
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)

    @property
    def url(self):
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *_exc):
        self._server.shutdown()
        self._thread.join()
        self.close()

    def serve_forever(self):
        self._server.serve_forever(poll_interval=0.05)

    def close(self):
        self._server.server_close()

    def answer(self, call, answer, times=None):
        """Give `answer` to the next `times` requests of `call` (None: to all
        of them, until clear()), after what was asked before. A refused body or
        credential still gets its own answer.

        `answer` is the name of an example ("403_disabled"), NETWORK_ERROR for
        a request that never arrived, ANSWER_LOST for one the server took, or
        {"http_status", "headers", "body"} for what the contract does not list;
        a body that is a str is sent as it is."""
        if isinstance(answer, str):
            answer = answer_name(call, answer)
        with self._lock:
            self._forced[call].append([answer, times])

    def clear(self):
        """Forget what answer() asked for."""
        with self._lock:
            for forced in self._forced.values():
                forced.clear()

    def add_cluster(self, secret, pending=False, uid=None):
        """Know a cluster that enrolled before the test; with its uid, an
        enroll finds it again."""
        with self._lock:
            self._clusters[secret] = self._cluster(uid, None, pending)

    def accept(self):
        """A person accepts every copy that waits."""
        with self._lock:
            for cluster in self._clusters.values():
                cluster["pending"] = False

    def secrets(self):
        """Those that work, the oldest first."""
        with self._lock:
            return list(self._clusters)

    def revoke(self):
        """A person revokes every cluster, and the key."""
        with self._lock:
            self._clusters.clear()
            self.key = None

    @staticmethod
    def _cluster(uid, copy_of, pending):
        return {
            "uid": uid,
            "copy_of": copy_of,
            "pending": pending,
            "run_id": None,
            "seq": 0,
            "former_runs": set(),
        }

    def _known(self, credential, body):
        """(secret, cluster) this enroll already has, or (None, None). Two
        copies of one original are the same here: the server tells them apart
        by their nodes."""
        original = self._clusters.get(credential) if "reason" in body else None
        for secret, cluster in self._clusters.items():
            if cluster["copy_of"] is not original:
                continue
            if original is not None or cluster["uid"] == body["cluster"]["uid"]:
                return secret, cluster
        return None, None

    def _new_secret(self, credential, body, pending):
        """The same cluster under a new secret, or a new one."""
        former, cluster = self._known(credential, body)
        if cluster is None:
            original = self._clusters.get(credential) if "reason" in body else None
            cluster = self._cluster(body["cluster"]["uid"], original, pending)
        else:
            del self._clusters[former]
            cluster["pending"] = pending
        secret = secrets.token_urlsafe(32)
        self._clusters[secret] = cluster
        return secret

    def _next_forced(self, call):
        forced = self._forced[call]
        if not forced:
            return None
        answer, times = forced[0]
        if times is not None:
            if times <= 1:
                forced.pop(0)
            else:
                forced[0][1] = times - 1
        return answer

    def _judge(self, call, credential, raw, encoding, why):
        """(answer, body, what is wrong with it)"""
        try:
            if why:
                raise _Refused("400_bad_json", why)
            body = parse(raw, encoding)
        except _Refused as refusal:
            return refusal.answer, None, [("", refusal.why)]
        errors = errors_in(SCHEMA_OF[call], body)
        if errors:
            return "422_invalid", body, errors
        return self._decide(call, credential, body), body, []

    def _decide(self, call, credential, body):
        """The answer to a good body."""
        cluster = self._clusters.get(credential)
        is_copy = call == "enroll" and "reason" in body
        if call == "enroll" and not is_copy:
            known = self.key is not None and credential == self.key
        else:
            known = cluster is not None
        if not known:
            return "401_unauthorized"
        forced = self._next_forced(call)
        if forced is not None:
            if forced == "collect_200_stored":
                self._store(cluster, body["agent"])
            return forced
        return self._ordinary(call, credential, body)

    def _ordinary(self, call, credential, body):
        """The answer nobody asked for beforehand."""
        cluster = self._clusters.get(credential)
        is_copy = call == "enroll" and "reason" in body
        if call == "enroll":
            if is_copy:
                _secret, row = self._known(credential, body)
                if row is None or row["pending"]:
                    return "enroll_202_pending"
            return "enroll_200_enrolled"
        if cluster["pending"]:
            return "collect_202_pending"
        return self._store(cluster, body["agent"])

    @staticmethod
    def _store(cluster, agent):
        run_id, seq = agent["run_id"], agent["seq"]
        if run_id in cluster["former_runs"]:
            return "collect_200_superseded"
        if run_id != cluster["run_id"]:
            cluster["former_runs"].add(cluster["run_id"])
            cluster["run_id"] = run_id
        elif seq <= cluster["seq"]:
            return "collect_200_already_stored"
        cluster["seq"] = seq
        return "collect_200_stored"

    def _fill(self, name, credential, request, errors):
        """The example `name`, with what this request makes of it."""
        given = copy.deepcopy(ANSWERS[name])
        body = given["body"]
        if "secret" in body:
            body["secret"] = self._new_secret(
                credential, request, pending=body["status"] == "pending"
            )
        if errors and "fields" in body:
            fields = list(dict.fromkeys(at[:255] for at, _keyword in errors))
            body["fields"] = fields[:MAX_FIELDS]
            body["message"] = "The body does not follow the contract."
        return given

    def handle(self, call, credential, raw, encoding, why=None):
        """(the answer's name, {http_status, headers, body}, where or why the
        body was refused, never what it held) for one request; the second is
        None for a network error. `why` is what is wrong with the request
        around its body."""
        with self._lock:
            answer, body, errors = self._judge(call, credential, raw, encoding, why)
            if errors:
                self.refused.append({"call": call, "answer": answer, "errors": errors})
            if isinstance(answer, dict):
                name, given = "custom", {"headers": {}, "body": "", **answer}
            elif answer == NETWORK_ERROR:
                name, given = answer, None
            elif answer == ANSWER_LOST:
                kept = self._ordinary(call, credential, body)
                self._fill(kept, credential, body, errors)
                name, given = answer, None
            else:
                name, given = answer, self._fill(answer, credential, body, errors)
            self.requests.append(
                {
                    "call": call,
                    "body": body,
                    "http_status": given["http_status"] if given else None,
                    "answer": name,
                }
            )
            return name, given, [at or keyword for at, keyword in errors[:MAX_FIELDS]]


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # A client that stops halfway through its body.
    timeout = 30

    def _read(self):
        """(the body as sent, never more than one byte past the limit kept;
        what is wrong around it, or None)"""
        why = None
        if self.headers.get_content_type() != "application/json":
            why = "content_type"
        try:
            left = int(self.headers["Content-Length"])
        except (TypeError, ValueError):
            left = -1
        if left < 0:
            # Nothing says where the body ends, nor the next request starts.
            self.close_connection = True
            return b"", why or "content_length"
        kept = b""
        while left:
            try:
                chunk = self.rfile.read(min(left, 1 << 20))
            except TimeoutError:
                chunk = b""
            if not chunk:
                self.close_connection = True
                return kept, why or "content_length"
            left -= len(chunk)
            # The rest is read all the same: a client that is still writing
            # would otherwise see a reset and never the 413.
            kept += chunk[: MAX_BODY_BYTES + 1 - len(kept)]
        return kept, why

    def do_POST(self):
        call = CALLS.get(self.path)
        raw, why = self._read()
        if why and self.server.closing:
            return  # Cut by the test's end, not by its client.
        if call is None:
            self._send(404, {}, "")
            return
        scheme, _, credential = self.headers.get("Authorization", "").partition(" ")
        name, given, refused = self.server.stub.handle(
            call,
            credential.strip() if scheme.lower() == "bearer" else "",
            raw,
            self.headers.get("Content-Encoding"),
            why,
        )
        print(f"{call}: {name} {' '.join(refused)}".rstrip(), flush=True)
        if given is None:
            self.close_connection = True
            return
        self._send(given["http_status"], given["headers"], given["body"])

    def _send(self, http_status, headers, body):
        data = body if isinstance(body, str) else json.dumps(body)
        self.send_response(http_status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Type", "application/json")
        payload = data.encode("utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_args):
        """Nothing: do_POST prints the call and its answer."""


def _asked(text):
    call, _, answer = text.partition("=")
    try:
        if call not in SCHEMA_OF:
            raise ValueError(call)
        return call, answer_name(call, answer)
    except ValueError:
        names = ", ".join([*ANSWERS, NETWORK_ERROR, ANSWER_LOST])
        raise argparse.ArgumentTypeError(
            f"CALL=ANSWER, ANSWER one of {names}"
        ) from None


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="python -m tests.kubernetes_stub",
        description="Plays the Fivenines server for the Kubernetes agent.",
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8089)
    parser.add_argument("--key", default="example-key", help="the enrollment key")
    parser.add_argument(
        "--answer",
        type=_asked,
        action="append",
        default=[],
        metavar="CALL=ANSWER",
        help="always give this answer to enroll or collect, once for each",
    )
    args = parser.parse_args(argv)
    if len(dict(args.answer)) < len(args.answer):
        parser.error("--answer: one for enroll and one for collect at most")
    stub = KubernetesStub(key=args.key, host=args.host, port=args.port)
    for call, answer in args.answer:
        stub.answer(call, answer)
    print(f"Listening on {stub.url}", flush=True)
    try:
        stub.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stub.close()


if __name__ == "__main__":
    main()
