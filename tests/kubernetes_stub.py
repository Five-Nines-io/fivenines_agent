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
until accept(). What the real server decides from time and from the nodes
(verifying, a 409) is only given on demand, with answer().
"""

import argparse
import copy
import json
import secrets
import threading
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from jsonschema import Draft202012Validator

SCHEMAS = Path(__file__).resolve().parent.parent / "kubernetes" / "schemas"
EXAMPLES = SCHEMAS / "examples"

MAX_BODY_BYTES = 8 * 1024 * 1024
MAX_FIELDS = 5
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
        if known == NETWORK_ERROR or call in ANSWERS.get(known, {}).get("calls", ()):
            return known
    raise ValueError(f"{call} never gets {name}")


def pointer(path):
    """A JSON pointer from the keys and indexes of `path`."""
    return "".join(
        "/" + str(part).replace("~", "~0").replace("/", "~1") for part in path
    )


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
        if whole and section.get("problems_complete") is False:
            yield f"/{name}/problems_complete", "problems_complete"


def errors_in(name, body):
    """[(JSON pointer, keyword)] of what `body` breaks in <name>.v1.json, [] for
    a good one. The pointer of an unknown field is that of the object holding
    it. A push the schema accepts is also held to its own row counts."""
    errors = [
        (pointer(error.absolute_path), error.validator)
        for error in VALIDATORS[name].iter_errors(body)
    ]
    if not errors and name == "push":
        errors = list(_count_errors(body))
    return errors


class _Refused(Exception):
    """A body refused before any schema reads it: the name of its answer."""


def _inflate(raw):
    """gzip, never more than one byte past the limit."""
    reader = zlib.decompressobj(wbits=31)
    try:
        body = reader.decompress(raw, MAX_BODY_BYTES + 1)
    except zlib.error:
        raise _Refused("400_bad_json") from None
    if len(body) <= MAX_BODY_BYTES and not reader.eof:
        raise _Refused("400_bad_json")
    return body


def _no_constant(name):
    raise ValueError(f"{name} is not JSON")


def parse(raw, encoding=None):
    """The JSON of a request's body; _Refused says why there is none."""
    if len(raw) > MAX_BODY_BYTES:
        raise _Refused("413_too_large")
    if encoding == "gzip":
        raw = _inflate(raw)
        if len(raw) > MAX_BODY_BYTES:
            raise _Refused("413_too_large")
    elif encoding not in (None, "", "identity"):
        raise _Refused("400_bad_json")
    try:
        body = json.loads(raw.decode("utf-8"), parse_constant=_no_constant)
        # An escaped half of a surrogate pair parses here, and not in Ruby.
        json.dumps(body, ensure_ascii=False).encode("utf-8")
    except (ValueError, RecursionError):
        raise _Refused("400_bad_json") from None
    return body


class KubernetesStub:
    """The server, on a thread of its own. A context manager.

    url       where it listens
    requests  each request that got to an answer, in order: {call, body
              (None when it could not be read), http_status (None for a
              network error), answer (the example's name, or "custom")}
    refused   {call, answer, errors} of every body refused, errors being what
              errors_in() gives: a test of the agent ends with this empty
    """

    def __init__(self, key="example-key", host="127.0.0.1", port=0):
        self.key = key
        self.requests = []
        self.refused = []
        # secret -> {pending, run_id, seq, former_runs}
        self._clusters = {}
        # call -> [[answer, how many times are left (None: for good)]]
        self._forced = {"enroll": [], "collect": []}
        self._lock = threading.Lock()
        self._server = ThreadingHTTPServer((host, port), _Handler)
        self._server.daemon_threads = True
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
        self._server.server_close()
        self._thread.join()

    def serve_forever(self):
        self._server.serve_forever(poll_interval=0.05)

    def answer(self, call, answer, times=None):
        """Give `answer` to the next `times` requests of `call` (None: to all
        of them, until clear()), after what was asked before. A refused body or
        credential still gets its own answer.

        `answer` is the name of an example ("403_disabled"), NETWORK_ERROR, or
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

    def add_cluster(self, secret, pending=False):
        """Know a cluster that enrolled before the test."""
        with self._lock:
            self._add(secret, pending)

    def accept(self):
        """A person accepts every copy that waits."""
        with self._lock:
            for cluster in self._clusters.values():
                cluster["pending"] = False

    def revoke(self):
        """A person revokes every cluster, and the key."""
        with self._lock:
            self._clusters.clear()
            self.key = None

    def _add(self, secret, pending):
        self._clusters[secret] = {
            "pending": pending,
            "run_id": None,
            "seq": 0,
            "former_runs": set(),
        }

    def _new_secret(self, pending):
        secret = secrets.token_urlsafe(32)
        self._add(secret, pending)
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

    def _judge(self, call, credential, raw, encoding):
        """(answer, body, what errors_in() says of it)"""
        try:
            body = parse(raw, encoding)
        except _Refused as refusal:
            return str(refusal), None, []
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
            return forced
        if call == "enroll":
            return "enroll_202_pending" if is_copy else "enroll_200_enrolled"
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

    def _fill(self, name, errors):
        """The example `name`, with what this request makes of it."""
        given = copy.deepcopy(ANSWERS[name])
        body = given["body"]
        if "secret" in body:
            body["secret"] = self._new_secret(pending=body["status"] == "pending")
        if errors:
            fields = list(dict.fromkeys(at[:255] for at, _keyword in errors))
            body["fields"] = fields[:MAX_FIELDS]
            body["message"] = "The body does not follow the contract."
        return given

    def handle(self, call, credential, raw, encoding):
        """(the answer's name, {http_status, headers, body}) for one request;
        the second is None for a network error."""
        with self._lock:
            answer, body, errors = self._judge(call, credential, raw, encoding)
            if errors or body is None:
                self.refused.append({"call": call, "answer": answer, "errors": errors})
            if isinstance(answer, dict):
                name, given = "custom", {"headers": {}, "body": "", **answer}
            elif answer == NETWORK_ERROR:
                name, given = answer, None
            else:
                name, given = answer, self._fill(answer, errors)
            self.requests.append(
                {
                    "call": call,
                    "body": body,
                    "http_status": given["http_status"] if given else None,
                    "answer": name,
                }
            )
            return name, given


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # A client that stops halfway through its body.
    timeout = 30

    def _read(self):
        """The body as sent, never more than one byte past the limit kept."""
        try:
            left = max(int(self.headers.get("Content-Length", "0")), 0)
        except ValueError:
            left = 0
        kept = b""
        while left:
            chunk = self.rfile.read(min(left, 1 << 20))
            if not chunk:
                break
            left -= len(chunk)
            # The rest is read all the same: a client that is still writing
            # would otherwise see a reset and never the 413.
            kept += chunk[: MAX_BODY_BYTES + 1 - len(kept)]
        return kept

    def do_POST(self):
        call = CALLS.get(self.path)
        raw = self._read()
        if call is None:
            self._send(404, {}, "")
            return
        scheme, _, credential = self.headers.get("Authorization", "").partition(" ")
        name, given = self.server.stub.handle(
            call,
            credential.strip() if scheme.lower() == "bearer" else "",
            raw,
            self.headers.get("Content-Encoding"),
        )
        # Where a body was refused, never what it held.
        fields = given["body"]["fields"] if name == "422_invalid" else ""
        print(f"{call}: {name} {fields}".rstrip(), flush=True)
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
        names = ", ".join([*ANSWERS, NETWORK_ERROR])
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
        help="always give this answer to enroll or collect",
    )
    args = parser.parse_args(argv)
    stub = KubernetesStub(key=args.key, host=args.host, port=args.port)
    for call, answer in args.answer:
        stub.answer(call, answer)
    print(f"Listening on {stub.url}", flush=True)
    try:
        stub.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
