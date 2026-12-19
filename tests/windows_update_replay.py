"""A windows_update backend that answers from recorded inputs.

The contract fixture's scenarios were recorded on GitHub's Windows Server
runners by a recorder wrapping the reader's own WindowsBackend: every answer
it gave (a registry key, a COM read, the Operational log's records, the
installed KBs) or the error it raised. This backend serves them back, so the
reader's logic replays on Linux exactly as it ran on the runner.
"""

import copy
import time


class ReplayError(Exception):
    """An answer the recorder saw raise."""


class ReplayBackend:
    def __init__(self, inputs):
        self.inputs = copy.deepcopy(inputs)
        self.calls = []

    def _answer(self, value):
        if isinstance(value, dict) and "error" in value:
            raise ReplayError(value.get("message") or value["error"])
        if isinstance(value, dict) and "stall" in value:
            time.sleep(value["stall"])
            return value.get("then", [])
        return copy.deepcopy(value)

    def _get(self, name):
        self.calls.append(name)
        return self._answer(self.inputs[name])

    def now(self):
        return self.inputs["now"]

    def product_type(self):
        return self._get("product_type")

    def key(self, path, names):
        self.calls.append(("key", path))
        recorded = self.inputs["keys"].get(path, {"exists": False})
        answer = self._answer(recorded)
        if answer["exists"]:
            answer["values"] = {
                name: value for name, value in answer["values"].items() if name in names
            }
        return answer

    def multi_sz_count(self, path, name):
        self.calls.append(("multi_sz", path, name))
        return self._answer(self.inputs["multi_sz"].get(f"{path}|{name}"))

    def computer_rename_pending(self):
        return self._get("computer_rename_pending")

    def au_results(self):
        return self._get("au_results")

    def system_info_reboot(self):
        return self._get("system_info_reboot")

    def wuauserv_start(self):
        return self._get("wuauserv_start")

    def operational(self, limit):
        self.calls.append("operational")
        answer = self._answer(self.inputs["operational"])
        records = answer["records"]
        return {
            "records": records[:limit],
            "truncated": answer["truncated"] or len(records) > limit,
        }

    def qfe(self):
        return self._get("qfe")
