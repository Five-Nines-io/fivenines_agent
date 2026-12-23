"""The Kubernetes contract: docs/kubernetes-contract.md, kubernetes/schemas/ and
the stub that plays the server (tests/kubernetes_stub.py).

This repository owns the files and the server keeps byte-identical copies: both
sides check blobs.txt, so a change is made here first.
"""

import copy
import gzip
import hashlib
import http.client
import json
import re
import socket
import subprocess
import sys
import threading
import time
import tomllib
import urllib.parse
from contextlib import closing
from pathlib import Path

import pytest

from tests import kubernetes_stub
from tests.kubernetes_stub import (
    ANSWER_LOST,
    ANSWERS,
    EXAMPLES,
    MAX_BODY_BYTES,
    NETWORK_ERROR,
    SCHEMAS,
    SECTIONS,
    VALIDATORS,
    KubernetesStub,
    errors_in,
    load,
)

ROOT = Path(__file__).resolve().parent.parent
DOCUMENT = (ROOT / "docs" / "kubernetes-contract.md").read_text(encoding="utf-8")
PUSH = load("push.v1.json")
ENROLL = load("enroll.v1.json")
ANSWER = load("answer.v1.json")
BROKEN = load("examples/broken.json")
PUSHES = {path.stem: path for path in sorted((EXAMPLES / "push").glob("*.json"))}
ROWS = dict(
    zip(
        SECTIONS,
        (
            "node",
            "deployment",
            "statefulset",
            "daemonset",
            "cronjob",
            "job",
            "pod",
            "volume",
            "warning",
        ),
        strict=True,
    )
)
CAPS = {
    "nodes": 500,
    "deployments": 3000,
    "statefulsets": 3000,
    "daemonsets": 3000,
    "cronjobs": 1000,
    "jobs": 1000,
    "pods": 10000,
    "volumes": 3000,
    "warnings": 200,
}
# The answer's example -> its definition; any other is a `refused`.
DEFINITION_OF = {
    "enroll_200_enrolled": "enrolled",
    "enroll_202_pending": "enroll_pending",
    "202_verifying": "waiting",
    "collect_202_pending": "waiting",
    "collect_200_stored": "stored",
    "collect_200_already_stored": "stored",
    "collect_200_superseded": "stored",
    "422_invalid": "invalid",
}


def push(name="healthy"):
    return json.loads(PUSHES[name].read_text(encoding="utf-8"))


def blob_sha(path):
    """What `git hash-object` says, whatever line endings the checkout made."""
    data = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha1(
        b"blob %d\0" % len(data) + data, usedforsecurity=False
    ).hexdigest()


# The files


def test_the_shas_hold():
    files = [
        path
        for path in sorted(SCHEMAS.rglob("*"))
        if path.is_file() and path.name != "blobs.txt"
    ]
    now = "".join(
        f"{blob_sha(path)}  {path.relative_to(SCHEMAS).as_posix()}\n" for path in files
    )
    kept = (SCHEMAS / "blobs.txt").read_text(encoding="utf-8")
    assert now == kept, "a file changed: the server's copy changes with it"


def test_a_blob_sha_is_gits(tmp_path):
    # `printf 'hello\n' | git hash-object --stdin`
    (tmp_path / "a").write_bytes(b"hello\r\n")
    assert blob_sha(tmp_path / "a") == "ce013625030ba8dba906f756967f9e9ca394464a"


@pytest.mark.parametrize("name", ["push", "enroll", "answer"])
def test_the_schema_is_valid_and_names_itself(name):
    schema = load(f"{name}.v1.json")
    VALIDATORS[name].check_schema(schema)
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["$id"] == f"https://fivenines.io/schemas/kubernetes/{name}.v1.json"


def walk(node, path=()):
    """Every schema object of a schema, with where it is."""
    if isinstance(node, dict):
        yield path, node
        for key, value in node.items():
            yield from walk(value, (*path, key))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from walk(value, (*path, index))


@pytest.mark.parametrize(
    "schema", [PUSH, ENROLL, ANSWER], ids=["push", "enroll", "answer"]
)
def test_the_schema_uses_nothing_two_validators_read_differently(schema):
    for path, node in walk(schema):
        if path and path[-1] == "properties":
            continue
        assert not {
            "format",
            "unevaluatedProperties",
            "unevaluatedItems",
            "$dynamicRef",
            "contentEncoding",
        } & set(node), path
        assert not str(node.get("$ref", "#")).partition("#")[0], path
        pattern = node.get("pattern")
        if isinstance(pattern, str) and pattern.endswith("$"):
            # Python's $ lets a final line break through, Ruby's does not.
            assert "maxLength" in node, path
        if node.get("type") in ("object", ["object", "null"]):
            assert node["additionalProperties"] is False, path


def test_a_definition_two_schemas_share_is_the_same():
    shared = set(PUSH["$defs"]) & set(ENROLL["$defs"])
    # What each call says of the agent, the cluster and a node is its own.
    shared -= {"envelope", "agent", "cluster", "node"}
    assert shared == {
        "string",
        "string_or_null",
        "ip_or_null",
        "uuid",
        "digest",
        "time",
    }
    for name in shared:
        assert PUSH["$defs"][name] == ENROLL["$defs"][name], name
    for name, field in ENROLL["$defs"]["node"]["properties"].items():
        assert field == PUSH["$defs"]["node"]["properties"][name], name


def test_the_three_layers_name_the_same_sections():
    envelope = PUSH["$defs"]["envelope"]["properties"]
    assert set(PUSH["properties"]) == set(SECTIONS)
    assert set(envelope) - {"contract", "sent_at", "agent", "cluster"} == set(SECTIONS)
    for section, row in ROWS.items():
        root = PUSH["properties"][section]
        assert envelope[section] is True
        assert root["$ref"] == f"#/$defs/{section}_section"
        assert root["properties"]["items"]["items"] == {"$ref": f"#/$defs/{row}"}
        frame = PUSH["$defs"][f"{section}_section"]
        assert frame["properties"]["items"] == {"maxItems": CAPS[section]}


def test_each_row_requires_its_keys_but_the_digests():
    for row in ROWS.values():
        schema = PUSH["$defs"][row]
        missing = set(schema["properties"]) - set(schema["required"])
        assert missing == (
            {"machine_digest", "boot_digest"} if row == "node" else set()
        )


def test_the_three_workloads_differ_by_what_only_a_deployment_can_say():
    deployment, statefulset, daemonset = (
        copy.deepcopy(PUSH["$defs"][name])
        for name in ("deployment", "statefulset", "daemonset")
    )
    assert statefulset == daemonset
    del statefulset["description"]
    deployment["properties"]["rollout"]["enum"].remove("stuck")
    deployment["properties"]["paused"] = {"const": False}
    assert deployment == statefulset


# The examples


@pytest.mark.parametrize("name", PUSHES)
def test_a_push_example_is_good(name):
    assert errors_in("push", push(name)) == []


@pytest.mark.parametrize("name", ["with_key", "copy"])
def test_an_enroll_example_is_good(name):
    body = load(f"examples/enroll/{name}.json")
    assert errors_in("enroll", body) == []
    assert body.get("reason") == ("copy" if name == "copy" else None)
    assert body["agent"]["node"] == body["nodes"][0]["name"]


def test_an_enroll_is_held_to_its_own_count():
    body = load("examples/enroll/with_key.json")
    for total in (2, 4):
        body["nodes_total"] = total
        assert errors_in("enroll", body) == [("/nodes_total", "total")]
    # Only a list cut at 500 can say less than its total.
    body["nodes"] = [body["nodes"][0]] * 500
    for total, good in ((499, False), (500, True), (501, True)):
        body["nodes_total"] = total
        assert (errors_in("enroll", body) == []) is good


@pytest.mark.parametrize("name", ANSWERS)
def test_an_answer_example_is_good(name):
    example = ANSWERS[name]
    body = example["body"]
    assert errors_in("answer", body) == []
    definition = DEFINITION_OF.get(name, "refused")
    alone = VALIDATORS["answer"].evolve(
        schema={"$ref": f"#/$defs/{definition}", "$defs": ANSWER["$defs"]}
    )
    assert list(alone.iter_errors(body)) == []
    word = body["error"] if body["status"] == "error" else body["status"]
    calls = [f"{call}_" for call in example["calls"]]
    prefix = "" if len(calls) == 2 else calls[0]
    assert name == f"{prefix}{example['http_status']}_{word}"


def test_every_answer_of_the_schema_has_an_example():
    words = {name.split("_", 2 if name[0].isalpha() else 1)[-1] for name in ANSWERS}
    definitions = ANSWER["$defs"]
    assert words == {
        "enrolled",
        "invalid",
        *definitions["stored"]["properties"]["status"]["enum"],
        *definitions["waiting"]["properties"]["status"]["enum"],
        *definitions["refused"]["properties"]["error"]["enum"],
    }


def at(body, pointer):
    """(what holds it, its key or index) for a JSON pointer."""
    *parents, last = pointer.split("/")[1:]
    for part in parents:
        body = body[int(part) if isinstance(body, list) else part]
    return body, last


def broken(case):
    body = load("examples/" + case["base"])
    holder, key = at(body, case["at"])
    if case.get("remove"):
        del holder[key]
    else:
        assert key not in holder or holder[key] != case["value"]
        holder[key] = case["value"]
    return case["base"].partition("/")[0], body


@pytest.mark.parametrize("case", BROKEN, ids=lambda case: case["name"])
def test_a_broken_example_is_refused_for_the_reason_it_names(case):
    name, body = broken(case)
    assert errors_in(name, body) == [(case["refused_at"], case["keyword"])]


def test_a_planted_value_has_no_field():
    """An environment variable, an argument, an annotation, a label and a
    termination message: each one planted in a broken example, none anywhere in
    the good ones."""
    planted = {
        case["name"]
        for case in BROKEN
        if "planted-value" in json.dumps(case["value"] if "value" in case else "")
    }
    for word in (
        "environment variable",
        "argument",
        "annotation",
        "label",
        "termination message",
    ):
        assert any(word in name for name in planted), word
    for path in EXAMPLES.rglob("*.json"):
        if path.name != "broken.json":
            assert "planted-value" not in path.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "message,good",
    [
        ('secret "storefront-settings" not found', True),
        ('configmaps "storefront" not found', True),
        ("couldn't find key URL in ConfigMap web/storefront", True),
        ("couldn't find key URL in Secret web/storefront", True),
        ("container has runAsNonRoot and image will run as root", True),
        ("container's runAsUser breaks non-root policy (pod: x)", True),
        ("error SubPath `/planted` must not be an absolute path", False),
        ('Error: secret "storefront-settings" not found', False),
        ("couldn't find key URL in planted", False),
        (None, True),
    ],
)
def test_a_config_problem_says_one_of_the_kubelets_known_texts(message, good):
    body = push("problem_config")
    body["pods"]["items"][0]["problem"]["message"] = message
    expected = [] if good else [("/pods/items/0/problem/message", "pattern")]
    assert errors_in("push", body) == expected


def test_the_document_lists_the_reasons_of_an_image_problem():
    problem = PUSH["$defs"]["pod_problem_or_null"]
    reasons = [
        reason
        for _path, node in walk(problem["if"])
        for reason in node.get("reason", {}).get("enum", ())
    ]
    row = re.search(r"^\| `image` \|(.*)\|.*\|$", DOCUMENT, re.M)
    assert row
    assert re.findall(r"`(\w+)`", row.group(1)) == reasons


def test_every_problem_code_has_its_example():
    codes = PUSH["$defs"]["pod_problem_or_null"]["properties"]["code"]["enum"]
    for code in codes:
        first = push(f"problem_{code}")["pods"]["items"][0]
        assert first["problem"]["code"] == code


@pytest.mark.parametrize("name", PUSHES)
def test_an_example_lists_problems_first_and_its_own_node(name):
    body = push(name)
    pods = body.get("pods", {}).get("items") or []
    has_problem = [pod["problem"] is not None for pod in pods]
    assert has_problem == sorted(has_problem, reverse=True)
    jobs = body.get("jobs", {}).get("items") or []
    has_failed = [job["state"] == "failed" for job in jobs]
    assert has_failed == sorted(has_failed, reverse=True)
    nodes = body["nodes"]["items"]
    if nodes is not None:
        assert nodes[0]["name"] == body["agent"]["node"]


def test_an_example_has_a_failed_job_before_another():
    states = [job["state"] for job in push("k3s_one_node")["jobs"]["items"]]
    assert states == ["failed", "complete"]


def test_the_examples_use_documentation_addresses_only():
    for path in EXAMPLES.rglob("*.json"):
        for address in re.findall(
            r'"internal_ip": "([^"]*)"', path.read_text(encoding="utf-8")
        ):
            assert address.startswith(("192.0.2.", "198.51.100.", "203.0.113.")), path


def test_the_five_cases_of_a_section():
    assert "pods" not in push("absent")
    refused = push("refused_kind")["pods"]
    assert (refused["status"], refused["items"]) == ("error", None)
    empty = push("empty")["pods"]
    assert (empty["status"], empty["items"]) == ("ok", [])
    assert push()["pods"]["items"]
    cut = push("truncated")["pods"]
    assert cut["status"] == "truncated" and cut["total"] > len(cut["items"])


@pytest.mark.parametrize("section", SECTIONS)
def test_one_row_past_the_cap_is_refused(section):
    frame = VALIDATORS["push"].evolve(
        schema={"$ref": f"#/$defs/{section}_section", "$defs": PUSH["$defs"]}
    )
    body = push("empty")[section]
    for rows, good in ((CAPS[section], True), (CAPS[section] + 1, False)):
        body.update(items=[None] * rows, total=rows)
        assert frame.is_valid(body) is good


def test_a_push_is_held_to_its_own_counts():
    body = push()
    body["pods"]["total"] += 1
    body["jobs"]["problems_complete"] = False
    assert errors_in("push", body) == [
        ("/jobs/problems_complete", "problems_complete"),
        ("/pods/total", "total"),
    ]
    body = push("truncated")
    body["pods"]["total"] = len(body["pods"]["items"])
    assert errors_in("push", body) == [("/pods/total", "total")]


@pytest.mark.parametrize("section", ["pods", "jobs"])
def test_a_problem_is_cut_after_every_row_without_one(section):
    body = push("truncated")
    rows = {"pods": push("problem_oom"), "jobs": push("k3s_one_node")}[section]
    body[section].update(problems_complete=False, items=rows[section]["items"][:1])
    assert errors_in("push", body) == []
    body[section]["items"] = rows[section]["items"][:2]
    assert errors_in("push", body) == [
        (f"/{section}/problems_complete", "problems_complete")
    ]


@pytest.mark.parametrize("which", ["machine", "boot"])
def test_the_digests_are_the_documents(which):
    row = re.search(
        rf"\| `{which}_digest` \| `([^`]+)` \| `([^`]+)` \| `([^`]+)` \|", DOCUMENT
    )
    assert row
    prefix, raw, digest = row.groups()
    value = raw.strip().lower().replace("-", "")
    assert hashlib.sha256((prefix + value).encode("ascii")).hexdigest() == digest
    assert push()["nodes"]["items"][0][f"{which}_digest"] == digest


# The document


def test_the_document_names_every_field_and_every_word():
    words = set()
    for schema in (PUSH, ENROLL, ANSWER):
        for _path, node in walk(schema):
            words.update(node.get("properties", {}))
            if isinstance(node.get("enum"), list):
                words.update(word for word in node["enum"] if word)
    unnamed = {
        word for word in words if not re.search(rf"\b{re.escape(word)}\b", DOCUMENT)
    }
    assert unnamed == set()


def test_the_document_and_the_schemas_give_the_same_answers():
    rows = re.findall(r"^\| (\d{3}) \| `(\w+)`[^|]*\| (\w+) \|", DOCUMENT, re.M)
    expected = set()
    for example in ANSWERS.values():
        body = example["body"]
        word = body["error"] if body["status"] == "error" else body["status"]
        calls = example["calls"]
        call = "both" if len(calls) == 2 else calls[0]
        expected.add((str(example["http_status"]), word, call))
    assert set(rows) == expected
    assert len(rows) == len(expected)


def test_nothing_of_the_contract_ships():
    """Not in the package, and not in the binaries: PyInstaller bundles what
    the agent imports and what a build script names."""
    sources = [*(ROOT / "fivenines_agent").rglob("*.py"), *ROOT.glob("py2exe*")]
    assert len(sources) > 4
    for path in sources:
        text = path.read_text(encoding="utf-8")
        for word in ("jsonschema", "kubernetes_stub", "kubernetes/schemas"):
            assert word not in text, (path, word)
    poetry = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))[
        "tool"
    ]["poetry"]
    # Poetry packages fivenines_agent/ alone unless one of these says more.
    assert not {"packages", "include"} & set(poetry)
    assert "jsonschema" not in poetry["dependencies"]
    groups = {
        name
        for name, group in poetry["group"].items()
        if "jsonschema" in group["dependencies"]
    }
    assert groups == {"test"}


# The stub


@pytest.fixture
def stub():
    with KubernetesStub(key="example-key") as running:
        yield running


def send(stub, call, body, credential, headers=None, raw=None):
    """(HTTP status, headers, JSON body) of one POST."""
    address = urllib.parse.urlsplit(stub.url)
    data = json.dumps(body).encode() if raw is None else raw
    with closing(
        http.client.HTTPConnection(address.hostname, address.port, timeout=30)
    ) as connection:
        connection.request(
            "POST",
            f"/kubernetes/v1/{call}",
            data,
            {
                "Authorization": f"Bearer {credential}",
                "Content-Type": "application/json",
                **(headers or {}),
            },
        )
        answer = connection.getresponse()
        text = answer.read()
        return answer.status, answer.headers, json.loads(text) if text else None


def enroll(stub, name="with_key", credential="example-key"):
    status, _headers, answer = send(
        stub, "enroll", load(f"examples/enroll/{name}.json"), credential
    )
    assert errors_in("answer", answer) == []
    return status, answer["secret"]


def test_a_cluster_enrolls_then_pushes(stub):
    status, secret = enroll(stub)
    assert status == 200
    body = push()
    status, _headers, answer = send(stub, "collect", body, secret)
    assert (status, answer) == (200, ANSWERS["collect_200_stored"]["body"])
    # The same push again, then a later one.
    assert send(stub, "collect", body, secret)[2]["status"] == "already_stored"
    body["agent"]["seq"] += 1
    assert send(stub, "collect", body, secret)[2]["status"] == "stored"
    assert [request["answer"] for request in stub.requests] == [
        "enroll_200_enrolled",
        "collect_200_stored",
        "collect_200_already_stored",
        "collect_200_stored",
    ]
    assert stub.requests[-1]["body"] == body
    assert stub.refused == []


def test_a_run_replaced_by_a_newer_one_is_superseded(stub):
    stub.add_cluster("s" * 43)
    old, new = push(), push()
    new["agent"].update(run_id="0b9c3c57-0c1e-4c55-9b0a-8f7f1c1a2b3c", seq=1)
    answers = [
        send(stub, "collect", body, "s" * 43)[2]["status"] for body in (old, new, old)
    ]
    assert answers == ["stored", "stored", "superseded"]


def test_a_copy_waits_with_a_secret_of_its_own(stub):
    _status, secret = enroll(stub)
    status, own = enroll(stub, "copy", secret)
    assert status == 202 and own != secret
    assert send(stub, "collect", push(), own)[0] == 202
    assert send(stub, "collect", push(), secret)[0] == 200
    stub.accept()
    assert send(stub, "collect", push(), own)[0] == 200


def test_a_waiting_copy_can_be_revoked(stub):
    _status, secret = enroll(stub)
    _status, own = enroll(stub, "copy", secret)
    stub.revoke()
    assert send(stub, "collect", push(), own)[0] == 401


def test_a_cluster_that_enrolls_again_gets_a_new_secret(stub):
    _status, former = enroll(stub)
    body = push()
    assert send(stub, "collect", body, former)[2]["status"] == "stored"
    status, secret = enroll(stub)
    assert status == 200 and secret != former
    assert send(stub, "collect", body, former)[0] == 401
    # It is the same cluster: it knows what the former secret pushed.
    assert send(stub, "collect", body, secret)[2]["status"] == "already_stored"


def test_a_cluster_known_before_the_test_can_enroll_again(stub):
    uid = load("examples/enroll/with_key.json")["cluster"]["uid"]
    stub.add_cluster("s" * 43, uid=uid)
    stub.add_cluster("t" * 43)
    _status, secret = enroll(stub)
    codes = [
        send(stub, "collect", push(), credential)[0]
        for credential in ("s" * 43, "t" * 43, secret)
    ]
    assert codes == [401, 200, 200]


def test_a_copy_that_asks_again_gets_its_own_row_back(stub):
    _status, original = enroll(stub)
    _status, former = enroll(stub, "copy", original)
    status, own = enroll(stub, "copy", original)
    assert status == 202 and len({original, former, own}) == 3
    assert send(stub, "collect", push(), former)[0] == 401
    assert send(stub, "collect", push(), own)[0] == 202
    assert send(stub, "collect", push(), original)[0] == 200
    # Accepted, it asks again and has nothing left to wait for.
    stub.accept()
    status, own = enroll(stub, "copy", original)
    assert status == 200
    assert send(stub, "collect", push(), own)[0] == 200


def test_a_push_stored_on_demand_is_stored(stub):
    stub.add_cluster("s" * 43)
    stub.answer("collect", "200_stored", times=1)
    words = [send(stub, "collect", push(), "s" * 43)[2]["status"] for _ in range(2)]
    assert words == ["stored", "already_stored"]


def test_an_unknown_credential_is_refused(stub):
    _status, secret = enroll(stub)
    with_key = load("examples/enroll/with_key.json")
    copied = load("examples/enroll/copy.json")
    assert send(stub, "collect", push(), "example-key")[0] == 401
    assert send(stub, "enroll", with_key, secret)[0] == 401
    assert send(stub, "enroll", copied, "example-key")[0] == 401
    basic = {"Authorization": f"Basic {secret}"}
    assert send(stub, "collect", push(), "", basic)[0] == 401
    stub.revoke()
    assert send(stub, "collect", push(), secret)[0] == 401
    assert send(stub, "enroll", with_key, "example-key")[0] == 401


@pytest.mark.parametrize(
    "call,name", [(call, name) for name in ANSWERS for call in ANSWERS[name]["calls"]]
)
def test_every_answer_on_demand(stub, call, name):
    stub.add_cluster("s" * 43)
    stub.answer(call, name, times=1)
    credential = "example-key" if call == "enroll" else "s" * 43
    body = load("examples/enroll/with_key.json") if call == "enroll" else push()
    status, headers, answer = send(stub, call, body, credential)
    expected = copy.deepcopy(ANSWERS[name])
    if "secret" in expected["body"]:
        assert answer["secret"] != expected["body"]["secret"]
        # The new secret is one the stub knows, waiting or not.
        after = send(stub, "collect", push(), answer["secret"])[2]["status"]
        assert after == ("pending" if status == 202 else "stored")
        expected["body"]["secret"] = answer["secret"]
    assert (status, answer) == (expected["http_status"], expected["body"])
    assert headers["Retry-After"] == expected["headers"].get("Retry-After")
    assert send(stub, call, body, credential)[0] == 200


def test_answers_on_demand_come_in_order_then_stop(stub):
    stub.add_cluster("s" * 43)
    stub.answer("collect", "503_unavailable", times=2)
    stub.answer("collect", {"http_status": 502, "body": "<html>"}, times=1)
    stub.answer("collect", "409_copy")
    address = urllib.parse.urlsplit(stub.url)
    seen = []
    for _ in range(5):
        connection = http.client.HTTPConnection(address.hostname, address.port)
        with closing(connection):
            connection.request(
                "POST",
                "/kubernetes/v1/collect",
                json.dumps(push()),
                {
                    "Authorization": f"Bearer {'s' * 43}",
                    "Content-Type": "application/json",
                },
            )
            seen.append(connection.getresponse().status)
    assert seen == [503, 503, 502, 409, 409]
    stub.clear()
    assert send(stub, "collect", push(), "s" * 43)[0] == 200


def test_a_network_error_on_demand(stub):
    stub.add_cluster("s" * 43)
    stub.answer("collect", NETWORK_ERROR, times=1)
    with pytest.raises(ConnectionError):
        send(stub, "collect", push(), "s" * 43)
    assert stub.requests[-1]["http_status"] is None
    assert send(stub, "collect", push(), "s" * 43)[0] == 200


def test_an_answer_lost_on_demand(stub):
    """The server did its part: that secret works, until another is given."""
    stub.answer("enroll", ANSWER_LOST, times=1)
    with pytest.raises(ConnectionError):
        enroll(stub)
    (lost,) = stub.secrets()
    assert send(stub, "collect", push(), lost)[0] == 200
    _status, given = enroll(stub)
    assert stub.secrets() == [given] != [lost]
    stub.answer("collect", ANSWER_LOST, times=1)
    with pytest.raises(ConnectionError):
        send(stub, "collect", push(), given)
    assert send(stub, "collect", push(), given)[2]["status"] == "already_stored"


def test_an_answer_the_call_never_gets_is_refused(stub):
    with pytest.raises(ValueError, match="enroll never gets"):
        stub.answer("enroll", "409_copy")


def test_a_refused_push_names_the_fields_and_never_a_value(stub, capsys):
    stub.add_cluster("s" * 43)
    stub.answer("collect", "503_unavailable")
    body = push()
    body["pods"]["items"][0]["env"] = "planted-value-7f3a"
    body["agent"]["seq"] = "planted-value-7f3a"
    status, _headers, answer = send(stub, "collect", body, "s" * 43)
    assert status == 422
    assert errors_in("answer", answer) == []
    assert sorted(answer["fields"]) == ["/agent/seq", "/pods/items/0"]
    assert "planted" not in json.dumps(answer) + capsys.readouterr().out
    assert stub.refused == [
        {
            "call": "collect",
            "answer": "422_invalid",
            "errors": [
                ("/agent/seq", "type"),
                ("/pods/items/0", "additionalProperties"),
            ],
        }
    ]


def test_a_refused_push_names_five_fields_at_most(stub):
    stub.add_cluster("s" * 43)
    body = push()
    for name in SECTIONS:
        body[name]["next"] = 1
    answer = send(stub, "collect", body, "s" * 43)[2]
    assert errors_in("answer", answer) == []
    assert len(answer["fields"]) == 5


def padded(size):
    """A good push of `size` bytes: blanks are JSON too."""
    data = json.dumps(push()).encode()
    return data + b" " * (size - len(data))


@pytest.mark.parametrize("encoding", ["identity", "gzip"])
def test_a_body_of_8_mb_and_one_byte_more(stub, encoding):
    stub.add_cluster("s" * 43)
    pack = gzip.compress if encoding == "gzip" else bytes
    headers = {"Content-Encoding": encoding}
    for size, expected in ((MAX_BODY_BYTES, 200), (MAX_BODY_BYTES + 1, 413)):
        raw = pack(padded(size))
        status = send(stub, "collect", None, "s" * 43, headers, raw)[0]
        assert status == expected
    assert stub.refused[0]["answer"] == "413_too_large"


@pytest.mark.parametrize(
    "raw,encoding",
    [
        (b"", None),
        (b"{", None),
        (b'{"contract": NaN}', None),
        (b'{"contract": "\xff"}', None),
        (rb'{"contract": "\ud800"}', None),
        (b"[" * 100000, None),
        (b"{}", "gzip"),
        (gzip.compress(b"{}")[:-9], "gzip"),
        (gzip.compress(b"{}") * 2, "gzip"),
        (b"{}", "br"),
    ],
    ids=[
        "empty",
        "cut",
        "NaN",
        "not UTF-8",
        "half a surrogate pair",
        "too deep",
        "not gzip",
        "cut gzip",
        "two gzip members",
        "another encoding",
    ],
)
def test_a_body_that_is_not_json(stub, raw, encoding):
    headers = {"Content-Encoding": encoding} if encoding else {}
    assert send(stub, "enroll", None, "example-key", headers, raw)[0] == 400
    why = {None: "json", "gzip": "gzip", "br": "encoding"}[encoding]
    assert stub.refused == [
        {"call": "enroll", "answer": "400_bad_json", "errors": [("", why)]}
    ]


@pytest.mark.parametrize("kind", ["text/plain", "application/x-ndjson"])
def test_another_content_type_is_refused(stub, kind):
    stub.add_cluster("s" * 43)
    headers = {"Content-Type": kind}
    assert send(stub, "collect", push(), "s" * 43, headers)[0] == 400
    assert stub.refused[0]["errors"] == [("", "content_type")]
    headers = {"Content-Type": "application/json; charset=utf-8"}
    assert send(stub, "collect", push(), "s" * 43, headers)[0] == 200


def connect(stub):
    address = urllib.parse.urlsplit(stub.url)
    return socket.create_connection((address.hostname, address.port), timeout=30)


HEAD = (
    b"POST /kubernetes/v1/enroll HTTP/1.1\r\nHost: stub\r\n"
    b"Authorization: Bearer example-key\r\nContent-Type: application/json\r\n"
)


@pytest.mark.parametrize("length", [b"99", b"-1", b"two", None])
def test_a_body_that_is_not_of_its_length_is_refused(stub, length):
    line = b"" if length is None else b"Content-Length: " + length + b"\r\n"
    with connect(stub) as client:
        client.sendall(HEAD + line + b"\r\n{}")
        client.shutdown(socket.SHUT_WR)
        assert client.recv(4096).startswith(b"HTTP/1.1 400 ")
    assert stub.refused[0]["errors"] == [("", "content_length")]


@pytest.mark.parametrize(
    "sent",
    [
        HEAD + b"Content-Length: 99\r\n\r\n{",
        HEAD.replace(b"/json", b"/xml") + b"Content-Length: 99\r\n\r\n{",
        HEAD,
    ],
    ids=["its body", "its body of another type", "its headers"],
)
def test_a_stub_that_ended_no_longer_changes(sent, monkeypatch):
    """Neither a client that keeps its connection nor one halfway through its
    request holds the end, and what they do after is not in the test's lists."""
    if sys.platform == "win32":
        # A read there waits for its whole time, 30 s: closing does not wake it.
        # Still long enough for the clients below to have sent.
        monkeypatch.setattr(kubernetes_stub._Handler, "timeout", 5)
    data = json.dumps(load("examples/enroll/with_key.json")).encode()
    length = b"Content-Length: %d\r\n\r\n" % len(data)
    before = set(threading.enumerate())
    with KubernetesStub() as stub:
        with connect(stub) as kept, connect(stub) as halfway:
            kept.sendall(HEAD + length + data)
            assert kept.recv(65536).startswith(b"HTTP/1.1 200 ")
            halfway.sendall(sent)
            # Else it may end without having taken this one.
            limit = time.monotonic() + 10
            while len(stub._server._open) < 2 and time.monotonic() < limit:
                time.sleep(0.01)
            assert len(stub._server._open) == 2
            stub.__exit__()
            assert set(threading.enumerate()) <= before
    assert [request["answer"] for request in stub.requests] == ["enroll_200_enrolled"]
    assert stub.refused == []


def test_another_path_is_not_found(stub):
    assert send(stub, "other", {}, "example-key")[0] == 404
    assert stub.requests == []


def test_the_stub_runs_by_itself():
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "tests.kubernetes_stub",
            "--port=0",
            "--key=another-key",
            "--answer=collect=403_no_room",
        ],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        text=True,
    )
    # A stub that says nothing must not hold the suite.
    watchdog = threading.Timer(60, process.kill)
    watchdog.start()
    try:

        class Running:
            url = process.stdout.readline().split()[-1]

        _status, secret = enroll(Running, credential="another-key")
        assert send(Running, "collect", push(), secret)[0] == 403
        lines = [process.stdout.readline().strip() for _ in range(2)]
        assert lines == ["enroll: enroll_200_enrolled", "collect: collect_403_no_room"]
    finally:
        watchdog.cancel()
        process.kill()
        process.communicate()


def test_two_answers_for_one_call_are_refused(capsys):
    # Each is given for good: the second would never come.
    with pytest.raises(SystemExit):
        kubernetes_stub.main(["--answer=collect=409_copy"] * 2)
    assert "at most" in capsys.readouterr().err


@pytest.mark.parametrize("asked", ["collect", "collect=nothing", "push=400_bad_json"])
def test_an_answer_that_does_not_exist_is_refused(asked, capsys):
    with pytest.raises(SystemExit):
        kubernetes_stub.main([f"--answer={asked}"])
    assert "ANSWER one of 202_verifying" in capsys.readouterr().err
