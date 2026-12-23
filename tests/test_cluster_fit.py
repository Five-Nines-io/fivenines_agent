"""What is cut from a reading that weighs too much."""

import copy
import json

import pytest

from fivenines_agent.cluster import fit


def section(rows, **more):
    return {"status": "ok", "total": len(rows), **more, "items": rows}


@pytest.fixture
def reading():
    def named(name, **more):
        return {"name": name, "pad": "x" * 100, **more}

    workload = {"desired": 2, "available": 2, "rollout": "complete"}
    problem = {"code": "oom"}
    return {
        "cluster": {},
        "nodes": section([named("node")]),
        "deployments": section(
            [
                named("short", **workload | {"available": 1}),
                named("stuck", **workload | {"rollout": "stuck"}),
                named("fine", **workload),
            ]
        ),
        "statefulsets": {"status": "error", "total": None, "items": None},
        "daemonsets": section([named("unknown", **workload | {"available": None})]),
        "cronjobs": section(
            [
                named("never", last_run=None),
                named("failed", last_run={"state": "failed"}),
            ]
        ),
        "jobs": section(
            [named("failed", state="failed"), named("ran", state="complete")],
            problems_complete=True,
        ),
        "pods": section(
            [named("bad", problem=problem)]
            + [named(f"ok-{n}", problem=None) for n in range(3)],
            problems_complete=True,
        ),
        "volumes": section(
            [named("bound", phase="Bound"), named("lost", phase="Lost")]
        ),
        "warnings": section([named("warning")]),
    }


def names(found):
    return {
        name: [row["name"] for row in part["items"] or ()]
        for name, part in found.items()
        if name != "cluster"
    }


def cut(reading, by):
    limit = len(json.dumps(reading)) - by
    fit.fit(reading, limit)
    assert len(json.dumps(reading)) <= limit
    return reading


def test_what_fits_is_left_as_it_is(reading):
    before = copy.deepcopy(reading)
    assert cut(reading, 0) == before


def test_the_last_healthy_pods_go_first(reading):
    found = cut(reading, 200)
    assert names(found)["pods"] == ["bad", "ok-0"]
    assert (found["pods"]["status"], found["pods"]["total"]) == ("truncated", 4)
    assert found["pods"]["problems_complete"] is True
    assert found["deployments"]["status"] == "ok"


def test_every_healthy_row_goes_before_one_with_a_problem(reading):
    healthy = {"ok-0", "ok-1", "ok-2", "ran", "never", "bound", "fine"}
    weight = sum(
        len(json.dumps(row))
        for name, part in reading.items()
        for row in part.get("items") or ()
        if row["name"] in healthy
    )
    found = cut(reading, weight - 60)
    assert names(found) == {
        "nodes": ["node"],
        "deployments": ["short", "stuck"],
        "statefulsets": [],
        "daemonsets": ["unknown"],
        "cronjobs": ["failed"],
        "jobs": ["failed"],
        "pods": ["bad"],
        "volumes": ["lost"],
        "warnings": ["warning"],
    }
    assert found["pods"]["problems_complete"] is True


def test_then_the_others_and_never_a_node(reading):
    found = copy.deepcopy(reading)
    fit.fit(found, 0)
    left = names(found)
    assert left.pop("nodes") == ["node"]
    assert not any(left.values())
    assert found["pods"]["problems_complete"] is False
    assert found["nodes"]["status"] == "ok"
    assert found["statefulsets"] == reading["statefulsets"]
