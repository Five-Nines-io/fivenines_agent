"""Windows Update's COM objects, answering from recorded searches (WIN.3).

The fixtures under fixtures/windows_update_helper/ were recorded as SYSTEM on
GitHub's Windows Server runners through the helper's own late-bound calls:
every property of every update a search returned, as pythoncom gave it (a
plain value, a Decimal or a datetime spelled out, a list's repr), or the
com_error a call raised. These classes serve them back with the interface
the helper calls (get, call, put, items), so its conversions replay on Linux
as they ran on the runner.
"""

import ast
import copy
import json
import pathlib
from datetime import datetime
from decimal import Decimal


FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "windows_update_helper"


def load(name):
    return json.loads((FIXTURES / f"{name}.json").read_text(encoding="ascii"))


class FakeComError(Exception):
    """pywintypes.com_error's shape: (hresult, text, excepinfo, argerror)."""


def com_error(hresult, scode):
    return FakeComError(
        hresult, "Exception occurred.", (0, None, None, None, 0, scode), None
    )


def value(recorded):
    """A recorded property's value, or the error it raised."""
    if "com_error" in recorded:
        args = recorded["com_error"]
        raise FakeComError(*(ast.literal_eval(a) for a in args))
    if "error" in recorded:
        raise RuntimeError(recorded["error"])
    raw = recorded["value"]
    if isinstance(raw, dict) and raw.get("type") == "Decimal":
        return Decimal(ast.literal_eval(raw["repr"][len("Decimal(") : -1]))
    if isinstance(raw, dict) and raw.get("type") == "datetime":
        return datetime.fromisoformat(raw["date"])
    if isinstance(raw, dict) and raw.get("type") == "list":
        return ast.literal_eval(raw["repr"])
    return raw


class Object:
    """An IDispatch object over a {property: value} map."""

    def __init__(self, properties):
        self.properties = properties

    def get(self, name):
        answer = self.properties[name]
        if isinstance(answer, BaseException):
            raise answer
        return answer


class Collection:
    def __init__(self, items):
        self._items = list(items)

    def get(self, name):
        assert name == "Count"
        return len(self._items)

    def items(self, limit=None):
        return self._items if limit is None else self._items[:limit]


def _property(record, name):
    try:
        return value(record[name])
    except Exception as error:
        return error


class RecordedUpdate:
    """One IUpdate as the probe recorded it."""

    def __init__(self, record):
        self.record = record

    def get(self, name):
        record = self.record
        if name == "Identity":
            return Object(
                {
                    "UpdateID": _property(record, "Identity.UpdateID"),
                    "RevisionNumber": _property(record, "Identity.RevisionNumber"),
                }
            )
        if name == "InstallationBehavior":
            return Object(
                {
                    "RebootBehavior": _property(
                        record, "InstallationBehavior.RebootBehavior"
                    )
                }
            )
        if name == "Categories":
            categories = value(record["Categories"])
            return Collection(
                Object({name: c[name] for name in ("CategoryID", "Name", "Type")})
                for c in categories
            )
        if name == "KBArticleIDs":
            return Collection(value(record["KBArticleIDs"]))
        return value(record[name])


class Searcher:
    def __init__(self, com, online):
        self.com = com
        self.online = online
        self.run = None
        self.puts = {}

    def put(self, name, value_):
        self.puts[name] = value_

    def call(self, name, criteria):
        assert name == "Search"
        self.com.searches.append((criteria, self.online))
        run = self.com.next_run(criteria, self.online)
        self.run = run
        if callable(run):
            return run()
        if "com_error" in run:
            raise com_error(
                run["com_error"]["hresult"], run["com_error"]["excepinfo_scode"]
            )
        # The recordings hold no ResultCode: a recorded search that came
        # back reads Succeeded (2) unless its run names one (a known limit).
        return Object(
            {
                "Updates": Collection(RecordedUpdate(r) for r in run["updates"]),
                "ResultCode": run.get("result_code", 2),
            }
        )

    def get(self, name):
        recorded = (self.run or {}).get("searcher_after", {}).get(name)
        if recorded is None:
            raise FakeComError(-2147352570, "Unknown name.", None, None)
        return value(recorded)


class RecordedCom:
    """The helper's Com over recorded runs: {(criteria, online): [run, ...]},
    each search taking the next run of its key (the last one repeats)."""

    com_error = FakeComError

    def __init__(self, runs):
        self.runs = {key: list(answers) for key, answers in runs.items()}
        self.searches = []
        self.initialized = 0
        self.uninitialized = 0

    def next_run(self, criteria, online):
        answers = self.runs[(criteria, online)]
        run = answers.pop(0) if len(answers) > 1 else answers[0]
        return copy.deepcopy(run) if isinstance(run, dict) else run

    def searcher(self, online):
        return Searcher(self, online)

    def initialize(self):
        self.initialized += 1

    def uninitialize(self):
        self.uninitialized += 1


PENDING = "IsInstalled=0 and IsHidden=0"
HIDDEN = "IsInstalled=0 and IsHidden=1"


def recorded_com(fixture, pending, hidden, online="online"):
    """A RecordedCom from one fixture's named runs (each a name or a list
    of names, served in order)."""

    def runs(names):
        names = names if isinstance(names, list) else [names]
        return [fixture[name] for name in names]

    return RecordedCom(
        {
            (PENDING, False): runs(pending),
            (HIDDEN, False): runs(hidden),
            (PENDING, True): runs(online),
        }
    )
