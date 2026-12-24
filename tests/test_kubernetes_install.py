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
