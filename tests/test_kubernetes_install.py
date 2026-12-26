"""What tests/kubernetes_install.py takes for a push, and for a cluster whose
nodes are all measured. It runs on real clusters itself."""

import types

from tests import kubernetes_install


def _world(monkeypatch, *later):
    """A server that receives these pushes, one each time somebody waits."""
    stub = types.SimpleNamespace(requests=[])
    later = iter(later)
    monkeypatch.setattr(
        kubernetes_install.time, "sleep", lambda _: stub.requests.append(next(later))
    )
    return types.SimpleNamespace(stub=stub)


def _pushed(answer, **body):
    return {"call": "collect", "answer": answer, "body": body}


def test_a_push_that_the_server_did_not_store_is_no_push(monkeypatch):
    world = _world(
        monkeypatch,
        _pushed("401_unauthorized", seq=1),
        _pushed("collect_202_pending", seq=2),
        _pushed("collect_200_stored", seq=3),
    )
    assert kubernetes_install.World.push(world) == {"seq": 3}


def test_figures_are_those_of_each_node_of_the_cluster():
    def body(*names, **usage):
        usage = {"source": "kubelet", "memory_bytes": 1, **usage}
        return {"nodes": {"items": [{"name": name, "usage": usage} for name in names]}}

    measured = kubernetes_install.measured("kubelet", {"one", "two"})
    assert measured(body("one", "two"))
    for wrong in (body(), body("one"), body("one", "two", "three")):
        assert not measured(wrong)
    assert not measured(body("one", "two", source="metrics_api"))
    assert not measured(body("one", "two", memory_bytes=None))


def _deployed(monkeypatch, *looks):
    """What the cluster answers, one look after the other: whether the Deployment
    is up to date, its pods as (uid, waiting for, removed), the events as (uid,
    reason, message)."""
    looks = iter(looks)
    now = {}

    def get(kind, name=None):
        if kind == "deployment":
            now["current"], now["pods"], now["events"] = next(looks)
            seen = 2 if now["current"] else 1  # its figures are of that one
            return {
                "metadata": {"generation": 2},
                "status": {"observedGeneration": seen, "updatedReplicas": 1},
            }
        if kind == "events":
            return [
                {"involvedObject": {"uid": uid}, "reason": reason, "message": message}
                for uid, reason, message in now["events"]
            ]
        return [
            {
                "metadata": {
                    "name": f"fivenines-agent-{uid}",
                    "labels": {"app.kubernetes.io/name": "fivenines-agent"},
                    "uid": uid,
                    **({"deletionTimestamp": "now"} if removed else {}),
                },
                "status": {
                    "containerStatuses": [
                        {"state": {"waiting": {"reason": why}} if why else {}}
                    ]
                },
            }
            for uid, why, removed in now["pods"]
        ]

    monkeypatch.setattr(kubernetes_install, "get", get)
    monkeypatch.setattr(kubernetes_install.time, "sleep", lambda seconds: None)
    return looks


OLD_EVENT = ("old", "FailedMount", 'secret "fivenines-key" not found')
NEW_EVENT = ("new", "FailedMount", 'secret "fivenines-key" not found')
CREATING = "ContainerCreating"


def test_the_pod_is_the_one_that_replaces_the_one_before(monkeypatch):
    looks = _deployed(
        monkeypatch,
        (False, [("old", None, False)], []),
        (True, [("old", None, True)], []),
        (True, [("old", None, True), ("new", CREATING, False)], []),
        (True, [], []),
        (True, [("new", None, False)], []),
    )
    assert kubernetes_install.the_pod()["metadata"]["uid"] == "new"
    assert next(looks, None) is None


def test_a_pod_waits_when_kubernetes_says_it_of_that_pod(monkeypatch):
    """Not of the one before, whose events stay an hour."""
    waits = [("new", CREATING, False)]
    looks = _deployed(
        monkeypatch,
        (True, waits, [OLD_EVENT]),
        (True, waits, [OLD_EVENT, ("new", "Pulled", "fivenines-key")]),
        (True, waits, [OLD_EVENT, ("new", "FailedMount", "timed out")]),
        (True, [("new", None, False)], [NEW_EVENT]),
        (True, waits, [OLD_EVENT, NEW_EVENT]),
    )
    kubernetes_install.the_pod_waits("fivenines-key")
    assert next(looks, None) is None
