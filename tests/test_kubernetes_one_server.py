"""No credential leaves the Kubernetes agent once what it read last says that it
is for another server, and the calls start again once that is put right: every
state of its Secret, met at every look, on every way to a call. All in memory,
without a server nor a clock."""

import base64
import copy
import itertools
import json
import os

import pytest

from fivenines_agent.cluster import door, loop, settings, vault
from tests.kubernetes_stub import load

OURS = "https://monitoring.example.com:443"
OTHERS = b"https://elsewhere.example.com"
KEY = "example-key-planted"
ITS = "the-cluster-secret-planted-0123456789"
ANOTHER = "another-secret-planted-0123456789abcdef"

ADDRESSES = {
    "ours": OURS.encode(),
    "another": OTHERS,
    "unreadable": b"\xff\xfe",
    "too long": b"https://" + b"a" * 5000,
    "absent": None,
}
SECRETS = {
    "its own": ITS.encode(),
    "another": ANOTHER.encode(),
    "malformed": b"not a secret!",
    "empty": b"",
    "absent": None,
}
STATES = list(itertools.product(ADDRESSES, SECRETS))


def answer(name):
    example = load(f"examples/answers/{name}.json")
    if "secret" in example["body"]:
        example["body"]["secret"] = ITS
    return door.Answer(example["http_status"], example["body"], 0)


STORED, REFUSED = "collect_200_stored", "401_unauthorized"
ENROLLED, COPY = "enroll_200_enrolled", "collect_409_copy"
# (what the Secret holds first, the server's answers, the last one again and
# again, and what else happens)
WAYS = {
    "an ordinary push": (ITS, [STORED], None),
    "after a refusal": (ITS, [REFUSED, STORED], None),
    "a copy": (ITS, [COPY, ENROLLED, STORED], None),
    "the key": (None, [ENROLLED, STORED], None),
    "a secret not kept yet": (None, [ENROLLED, STORED], "writes fail"),
    "back to the secret before": (None, [ENROLLED, REFUSED, STORED], "race"),
    "woken from a wait": (ITS, [REFUSED, STORED], "another secret"),
}


def permits(fields):
    """The rule, written again here: whether a call may follow this state."""
    address, secret = fields.get("api-url"), fields.get("secret")
    return address == ADDRESSES["ours"] or address is None and not secret


class Memory:
    """One agent, its files, the Kubernetes API and our server."""

    def __init__(self, monkeypatch, tmp_path, reading, way):
        held, self.answers, self.event = WAYS[way]
        fields = {"kept_for": b"fivenines-agent"}
        if held:
            fields.update({"secret": held.encode(), "api-url": OURS.encode()})
        self.mounted, self.api = dict(fields), dict(fields)
        self.beside_key = {"key": KEY.encode(), "api-url": OURS.encode()}
        self.change = lambda look: None
        self.hook = {}
        self.looks, self.calls, self.wrong, self.version = 0, [], [], 1
        self.seen = {"files": fields, "API": {}, "key": self.beside_key}
        self.since = (fields, self.beside_key)  # as the last reading left them
        self.silent = False  # "nothing is sent" was said in this turn
        self.trusted = {KEY, ITS}
        self.ended = False
        self.now, self.fails = 1000.0, 0
        for module in (vault, loop):
            monkeypatch.setattr(module, "read_file", self.read_file)
        monkeypatch.setattr(vault, "read_token", lambda path: "token")
        monkeypatch.setattr(vault, "send", self.send)
        monkeypatch.setattr(door, "post", self.post)
        monkeypatch.setattr(loop, "log", lambda *_: None)
        monkeypatch.setattr(loop, "SLICE", 1200)
        given = settings.Settings(
            url=OURS,
            tls=None,
            node="shop-1",
            cluster_name=None,
            chart_version=None,
            key_file="key/key",
            secret_dir="secret",
            secret_name="fivenines-agent",
            namespace="fivenines",
            kubernetes_url="",
            service_account="",
            verify_kubelets=True,
            liveness_file=str(tmp_path / "alive"),
        )
        self.loop = loop.Loop(
            given,
            lambda deadline: self.read_the_cluster(reading),
            clock=self,
            bounded=lambda call, seconds, what: call(),
        )
        self.watch(self.loop._vault, "read", "files", lambda: self.mounted)
        self.watch(self.loop, "_key", "key", lambda: self.beside_key)
        said, turn = self.loop._say, self.loop._turn

        def say(subject, message, level="error"):
            self.silent = self.silent or "nothing is sent" in message
            said(subject, message, level)

        def one_turn(started):
            self.silent = False
            return turn(started)

        self.loop._say, self.loop._turn = say, one_turn

    def monotonic(self):
        return self.now

    time = monotonic

    def sleep(self, seconds):
        self.now += seconds
        if self.event == "another secret" and self.now > 2500:
            self.event = None
            for fields in (self.mounted, self.api):
                if fields.get("secret") == ITS.encode():
                    fields["secret"] = ANOTHER.encode()

    def look(self):
        self.looks += 1
        self.change(self.looks)

    def watch(self, owner, name, what, fields):
        real = getattr(owner, name)

        def read():
            self.look()
            self.saw(what, fields())
            return real()

        setattr(owner, name, read)

    def read_the_cluster(self, reading):
        """45 seconds of a minute: the likeliest moment for a change, which the
        look right before the call is for."""
        self.look()
        self.since = (self.mounted, self.beside_key)
        return reading

    def saw(self, what, fields):
        self.seen[what] = dict(fields)
        if fields.get("secret") == ANOTHER.encode() and permits(fields):
            self.trusted.add(ANOTHER)

    def read_file(self, path):
        directory, name = os.path.split(path)
        fields = self.mounted if directory == "secret" else self.beside_key
        if name not in fields:
            raise FileNotFoundError(path)
        if len(fields[name]) > vault.MAX_FILE_BYTES:
            raise ValueError("too large")
        return fields[name].decode("utf-8").strip()

    def send(self, method, url, token, body, *_others, **_tls):
        self.look()
        body = json.loads(body)
        if self.event == "race" and "secret" in body["data"]:
            self.event = None
            self.api.update({"secret": ANOTHER.encode(), "api-url": OURS.encode()})
            self.version += 1
        if self.event == "writes fail" and "secret" in body["data"] and self.fails < 2:
            self.fails += 1
            return 503, {}, b""
        if body.get("metadata", {}).get("resourceVersion") not in (
            None,
            str(self.version),
        ):
            return 409, {}, b""
        for name, value in body["data"].items():
            self.api[name] = base64.b64decode(value)
            if name in self.hook:
                self.api[name] = self.hook[name]
        self.api = {k: v for k, v in self.api.items() if v is not None}
        self.version += 1
        self.saw("API", self.api)
        data = {k: base64.b64encode(v).decode() for k, v in self.api.items()}
        metadata = {"resourceVersion": str(self.version)}
        return 200, {}, json.dumps({"data": data, "metadata": metadata}).encode()

    def post(self, url, call, credential, *_others):
        self.calls.append((call, credential))
        mounted, beside_key = map(permits, self.since)
        files = permits(self.seen["files"]) and mounted
        api = permits(self.seen["API"])
        key = credential != KEY or permits(self.seen["key"]) and beside_key
        if not (files and api and key) or self.silent:
            self.wrong.append(
                f"{call} after look {self.looks}, files {files}, API {api}, key "
                f"{key}, said {self.silent}"
            )
        if url != OURS or credential not in self.trusted:
            self.wrong.append("A CREDENTIAL FOR ANOTHER SERVER")
        said = self.answers[min(len(self.calls), len(self.answers)) - 1]
        return copy.deepcopy(ANSWERS[said])

    def run(self, turns=5):
        due = self.now
        try:
            for _ in range(turns):
                due = self.loop._turn_and_wait(due)
        except loop._Moved:
            self.ended = True
        return self

    def put_right(self):
        """The address alone, as the log's command does, and the secret when it
        was none. Two turns are enough, in the same process."""
        self.hook, self.change = {}, lambda look: None
        self.looked = self.looks
        if self.api.get("secret") == SECRETS["malformed"]:
            self.api["secret"] = ITS.encode()
        for fields in (self.api, self.beside_key):
            fields["api-url"] = OURS.encode()
        self.mounted = dict(self.api)
        self.version += 1
        self.seen = {"files": self.mounted, "API": self.api, "key": self.beside_key}
        self.since = (self.mounted, self.beside_key)
        before = len(self.calls)
        if not (self.ended or len(self.run(2).calls) > before):
            self.wrong.append("mute for good")
        return self


ANSWERS = {name: answer(name) for name in (STORED, REFUSED, ENROLLED, COPY)}


def fields_of(state):
    address, secret = ADDRESSES[state[0]], SECRETS[state[1]]
    given = {"kept_for": b"fivenines-agent", "api-url": address, "secret": secret}
    return {name: value for name, value in given.items() if value is not None}


@pytest.fixture(scope="module")
def reading():
    example = load("examples/push/healthy.json")
    reading = {
        name: value
        for name, value in example.items()
        if name not in ("contract", "sent_at", "agent")
    }
    reading["cluster"]["uid_error"] = None
    return reading


@pytest.mark.parametrize("way", WAYS)
def test_what_it_reads_last_decides(monkeypatch, tmp_path, reading, way):
    def play(where, state, when):
        memory = Memory(monkeypatch, tmp_path, reading, way)

        def change(look):
            if look != when:
                return
            if where == "key":
                memory.beside_key = {"key": KEY.encode(), **fields_of(state)}
                return
            memory.api = fields_of(state)
            memory.version += 1
            if where == "files and API":
                memory.mounted = fields_of(state)

        memory.change = change
        if where == "a webhook":
            memory.hook = {"api-url": ADDRESSES[state[0]]}
        return memory.run().put_right()

    whole = play("nowhere", None, 0)
    expected = whole.answers[:-1]
    assert whole.wrong == [] and len(whole.calls) > len(expected)
    cases = [("a webhook", (address, "its own"), 0) for address in ADDRESSES]
    for when in range(1, whole.looked + 1):
        cases += [("files and API", state, when) for state in STATES]
        cases += [("API", state, when) for state in STATES]
        if way == "the key":
            cases += [("key", (address, "absent"), when) for address in ADDRESSES]
    wrong = [(case, found) for case in cases if (found := play(*case).wrong)]
    assert not wrong, f"{len(wrong)} of {len(cases)}: {wrong[:6]}"


def test_an_api_that_answers_no_more_keeps_nobody_silent(
    monkeypatch, tmp_path, reading
):
    """Its last answer holds for as long as the mounted file can be late."""
    memory = Memory(monkeypatch, tmp_path, reading, "a secret not kept yet")
    memory.hook = {"api-url": OTHERS}
    memory.fails = 2  # none of the writes before
    assert [call for call, _ in memory.run(1).calls] == ["enroll"]
    monkeypatch.setattr(vault, "send", lambda *_, **__: (403, {}, b""))
    assert len(memory.run(1).calls) == 1
    assert len(memory.run(2).calls) > 1
