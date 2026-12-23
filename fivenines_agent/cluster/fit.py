"""Cuts a reading to what one push may weigh (contract, 3.1)."""

import json

# Past 8 MB the server refuses the push. The rest is for what goes around the
# sections: contract, sent_at, agent.
BODY_MAX = 8 * 1024 * 1024 - 64 * 1024

# Never the nodes: the server counts them.
_CUT_ORDER = (
    "pods",
    "jobs",
    "cronjobs",
    "volumes",
    "warnings",
    "deployments",
    "statefulsets",
    "daemonsets",
)


def is_problem(name, row):
    """What jobs and pods list first."""
    if name == "jobs":
        return row["state"] == "failed"
    return row["problem"] is not None


def _is_healthy(name, row):
    """What is cut first."""
    if name in ("jobs", "pods"):
        return not is_problem(name, row)
    if name == "cronjobs":
        return (row["last_run"] or {}).get("state") != "failed"
    if name == "volumes":
        return row["phase"] == "Bound"
    if name == "warnings":
        return False
    return (row["available"] or 0) >= (row["desired"] or 0) and (
        row["rollout"] != "stuck"
    )


def _weight(value):
    # json's own separators and ASCII: any other way to write it is shorter.
    return len(json.dumps(value))


def fit(reading, limit=BODY_MAX):
    """Cut rows from `reading` until it weighs `limit` bytes at most: the
    healthy ones first, in every section but the nodes, then the others."""
    excess = _weight(reading) - limit
    if excess <= 0:
        return
    for healthy in (True, False):
        for name in _CUT_ORDER:
            section = reading[name]
            kept = []
            left = len(section["items"] or ())
            for row in reversed(section["items"] or ()):
                if excess > 0 and _is_healthy(name, row) is healthy:
                    left -= 1
                    excess -= _weight(row) + (len(", ") if left else 0)
                    if section["status"] == "ok":
                        section["status"] = "truncated"
                        excess += len("truncated") - len("ok")
                    if section.get("problems_complete") and not healthy:
                        section["problems_complete"] = False
                        excess += len("false") - len("true")
                else:
                    kept.append(row)
            if section["items"]:
                section["items"] = kept[::-1]
