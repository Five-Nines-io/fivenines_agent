"""The Windows Update helper: `--windows-update-snapshot` (WIN.3,
fivenines_server#3247, design docs/designs/package-updates-windows.md).

Run hourly as SYSTEM by the scheduled task `\\Fivenines\\fivenines-agent-
update-helper`, only on a host whose administrator opted in (UPDATEHELPER=1).
It asks Windows Update, from its local data store, which updates are pending
and which are hidden (the search an unprivileged account cannot make), once a
day asks Microsoft's or the WSUS's service itself (the online check; the two
lists are read again after one that succeeded), and
writes what it found to `%ProgramData%\\fivenines_update_helper\\snapshot.json`,
which the agent's account reads (`windows_update`'s `helper`, `pending` and
`check` sections). It installs, downloads and hides nothing.

What a SYSTEM process loads stays out of other accounts' reach (eng review E2,
WIN.3 rulings R6):
- It imports the standard library, `pythoncom`, `pywintypes`, `win32evtlog`
  and the two `windows_update_*` modules only: nothing of the agent that reads
  the config directory, the token, an environment-driven path or the logs.
- It never imports `win32com`: COM is late-bound through `pythoncom`'s
  IDispatch alone. pythoncom itself imports `win32com.client` the first time
  it converts a Python value to a VARIANT, only to read its `VARIANT` class
  (pywin32's oleargs.cpp, MaybeExtractPyVariant), which would load gencache
  and gen_py, and with it the package `win32com`, whose import alone sets up
  gen_py; each call with arguments runs with a stand-in for both
  (`variant_lookup_stand_in`), whose class pythoncom keeps as its answer.
- Its first call restricts DLL loading to the system directories and the
  application's own (SetDefaultDllDirectories), never PATH.
- It logs to the Application event log only (source
  `fivenines-agent-update-helper`), never a file or the console.
- It writes nothing but its directory's two files, through handles (see
  windows_update_files), and refuses a directory it cannot trust.

One watchdog bounds the whole run (R5): the cached searches at 120 s, the
online check at 10 minutes, every other step at 60 s. Past one, the run
writes what that phase's timeout means (a cached search's `timeout`, a check's
error with HRESULT_FROM_WIN32(ERROR_TIMEOUT)), logs the phase and ends the
process (os._exit: a COM call cannot be interrupted). A run killed at any point
leaves at most `snapshot.json.tmp`, never a partial snapshot, and the next run
deletes it first. The task's 30-minute limit and IgnoreNew bound the rest.
"""

import json
import os
import re
import secrets
import sys
import threading
import time
import types
from contextlib import contextmanager

from fivenines_agent import windows_update_common as common
from fivenines_agent.windows_update_files import (
    Api,
    HelperDirectory,
    Missing,
    Refused,
    TooLarge,
)


EVENT_SOURCE = "fivenines-agent-update-helper"
CLIENT_ID = "fivenines-agent-update-helper"

CRITERIA_PENDING = "IsInstalled=0 and IsHidden=0"
CRITERIA_HIDDEN = "IsInstalled=0 and IsHidden=1"

CACHED_TIMEOUT = 120
ONLINE_TIMEOUT = 600
STEP_TIMEOUT = 60
WATCH_POLL = 1.0

# The online check runs at the first run at or after the host's daily offset
# that comes more than this long after the previous check; at once when the
# snapshot holds none (a fresh 2022 host's cached search fails until a first
# online scan, 0x80248014).
CHECK_MIN_GAP = 12 * 3600
DAY = 86400

# HRESULT_FROM_WIN32(ERROR_TIMEOUT): the online check that outlived its bound.
TIMEOUT_HRESULT = "0x800705B4"
# pywin32 raises DISP_E_EXCEPTION for an error the COM server reported; the
# server's own HRESULT is the excepinfo's scode.
DISP_E_EXCEPTION = 0x80020009
ZERO_GUID = "00000000-0000-0000-0000-000000000000"

DISPATCH_METHOD = 1
DISPATCH_PROPERTYGET = 2
DISPATCH_PROPERTYPUT = 4

LOAD_LIBRARY_SEARCH_DEFAULT_DIRS = 0x1000

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_TIMEOUT = 3

EVENT_OK = 1
EVENT_DIRECTORY = 2
EVENT_SEARCH_FAILED = 3
EVENT_TIMEOUT = 4
EVENT_FAILED = 5

# win32evtlog's event types.
EVENTLOG_ERROR_TYPE = 1
EVENTLOG_WARNING_TYPE = 2
EVENTLOG_INFORMATION_TYPE = 4

UPDATE_TYPES = {1: "software", 2: "driver"}
REBOOT_BEHAVIORS = {
    0: "never_reboots",
    1: "always_requires_reboot",
    2: "can_request_reboot",
}
# The id tells a category: Microsoft documents the name as localized.
CATEGORY_PROPERTIES = ("CategoryID", "Name", "Type")
# The reader takes KB and 1 to 10 digits (windows_update_common._KB).
_KB = re.compile(r"(?:KB)?([0-9]{1,10})", re.IGNORECASE)


# --- Late-bound COM, pythoncom only -------------------------------------------------

# The module pythoncom imports for its VARIANT class, and the package that
# import loads first: PyImport_ImportModule("a.b") imports "a" when it is not
# loaded, even with "a.b" already there.
VARIANT_MODULE = "win32com.client"
VARIANT_PACKAGE = "win32com"


class _NoVariant:
    """No value is an instance: pythoncom converts every value as itself."""


_VARIANT_STAND_INS = {
    VARIANT_PACKAGE: types.ModuleType(VARIANT_PACKAGE),
    VARIANT_MODULE: types.ModuleType(VARIANT_MODULE),
}
_VARIANT_STAND_INS[VARIANT_MODULE].VARIANT = _NoVariant  # type: ignore[attr-defined]  # diff-guard-ok: an empty stand-in module, whose attributes mypy cannot know


@contextmanager
def variant_lookup_stand_in(modules=None):
    """For the length of one COM call with arguments, `win32com` and
    `win32com.client` are stand-ins, the second with a VARIANT class nothing
    is an instance of. pythoncom keeps the class it found (a static, read
    once), so no later call imports the real module. A module already there
    under either name (ours, nested, or a real one) is left as it is."""
    modules = sys.modules if modules is None else modules
    added = [name for name in _VARIANT_STAND_INS if name not in modules]
    for name in added:
        modules[name] = _VARIANT_STAND_INS[name]
    try:
        yield
    finally:
        for name in added:
            if modules.get(name) is _VARIANT_STAND_INS[name]:
                del modules[name]


class Late:
    """An IDispatch object called by name, as win32com.client.dynamic would,
    without importing win32com."""

    def __init__(self, disp):
        self._disp = disp

    def _id(self, name):
        return self._disp.GetIDsOfNames(name)

    def _invoke(self, dispid, flags, result, *args):
        if not args:
            return self._disp.Invoke(dispid, 0, flags, result)
        with variant_lookup_stand_in():
            return self._disp.Invoke(dispid, 0, flags, result, *args)

    def get(self, name, *args):
        return wrap(self._invoke(self._id(name), DISPATCH_PROPERTYGET, True, *args))

    def call(self, name, *args):
        return wrap(self._invoke(self._id(name), DISPATCH_METHOD, True, *args))

    def put(self, name, value):
        self._invoke(self._id(name), DISPATCH_PROPERTYPUT, False, value)

    def items(self, limit=None):
        """The first `limit` items (all when None) of a COM collection."""
        count = self.get("Count")
        if limit is not None:
            count = min(count, limit)
        return [
            wrap(self._invoke(0, DISPATCH_PROPERTYGET | DISPATCH_METHOD, True, index))
            for index in range(count)
        ]


def wrap(value):
    return Late(value) if type(value).__name__ == "PyIDispatch" else value


class Com:
    """Windows Update's COM objects. Each search makes its own session."""

    def __init__(self, pythoncom, pywintypes):
        self.pythoncom = pythoncom
        self.pywintypes = pywintypes
        self.com_error = pywintypes.com_error

    def initialize(self):
        self.pythoncom.CoInitializeEx(self.pythoncom.COINIT_MULTITHREADED)

    def uninitialize(self):
        self.pythoncom.CoUninitialize()

    def searcher(self, online):
        pythoncom = self.pythoncom
        session = Late(
            pythoncom.CoCreateInstance(
                self.pywintypes.IID("Microsoft.Update.Session"),
                None,
                pythoncom.CLSCTX_INPROC_SERVER | pythoncom.CLSCTX_LOCAL_SERVER,
                pythoncom.IID_IDispatch,
            )
        )
        session.put("ClientApplicationID", CLIENT_ID)
        searcher = session.call("CreateUpdateSearcher")
        searcher.put("Online", online)
        return searcher


def hresult_of(error):
    """The HRESULT a pywintypes.com_error carries: the server's scode when
    pywin32 reports DISP_E_EXCEPTION, else its own."""
    args = getattr(error, "args", ())
    code = args[0] if args else None
    if not isinstance(code, int) or isinstance(code, bool):
        return None
    if code & 0xFFFFFFFF == DISP_E_EXCEPTION and len(args) > 2:
        excepinfo = args[2]
        if isinstance(excepinfo, tuple) and len(excepinfo) > 5:
            scode = excepinfo[5]
            if isinstance(scode, int) and not isinstance(scode, bool) and scode:
                return common._hresult(scode)
    return common._hresult(code)


# --- One update -----------------------------------------------------------------------


def _read(fn):
    """A field Windows may fail to give: None when it raises."""
    try:
        return fn()
    except Exception:
        return None


def _bool(value):
    return value if isinstance(value, bool) else None


def _epoch(value):
    stamp = getattr(value, "timestamp", None)
    if stamp is None:
        return None
    try:
        seconds = float(stamp())
    except (TypeError, ValueError, OverflowError, OSError):
        return None
    return seconds if seconds == seconds and abs(seconds) < 1e12 else None


def _size(value):
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError, ArithmeticError):
        return None
    return number if 0 <= number < 2**63 else None


def update_record(update):
    """The snapshot's row for one IUpdate, or None when its identity cannot
    be read (the caller marks its list truncated)."""
    identity = _read(lambda: update.get("Identity"))
    update_id = _read(lambda: common._guid(identity.get("UpdateID")))
    revision = _read(lambda: identity.get("RevisionNumber"))
    if update_id is None or not (
        isinstance(revision, int)
        and not isinstance(revision, bool)
        and 0 <= revision < 2**31
    ):
        return None
    cut = False
    raw_kbs = _read(lambda: update.get("KBArticleIDs").items(common.MAX_KBS + 1))
    kbs = []
    if raw_kbs is None:
        cut = True
        raw_kbs = []
    for raw in raw_kbs:
        match = _KB.fullmatch(raw.strip()) if isinstance(raw, str) else None
        if not match:
            cut = True
        elif len(kbs) < common.MAX_KBS:
            kb = "KB" + match.group(1)
            if kb not in kbs:
                kbs.append(kb)
        else:
            cut = True
    raw_categories = _read(
        lambda: [
            tuple(_read(lambda c=c, p=p: c.get(p)) for p in CATEGORY_PROPERTIES)
            for c in update.get("Categories").items(common.MAX_CATEGORIES + 1)
        ]
    )
    if raw_categories is None:
        cut = True
        raw_categories = []
    if len(raw_categories) > common.MAX_CATEGORIES:
        cut = True
        raw_categories = raw_categories[: common.MAX_CATEGORIES]
    categories = [
        {
            "id": common._guid(category_id),
            "name": common.clean_text(name, common.SHORT_MAX),
            "type": common.clean_text(kind, common.SHORT_MAX),
        }
        for category_id, name, kind in raw_categories
    ]
    return {
        "update_id": update_id,
        "revision": revision,
        "kb": kbs,
        "title": common.clean_text(
            _read(lambda: update.get("Title")), common.TITLE_MAX
        ),
        "categories": categories,
        "cut": cut,
        "msrc_severity": common.clean_text(
            _read(lambda: update.get("MsrcSeverity")), common.SHORT_MAX
        ),
        "type": UPDATE_TYPES.get(_read(lambda: update.get("Type"))),
        "reboot_behavior": REBOOT_BEHAVIORS.get(
            _read(lambda: update.get("InstallationBehavior").get("RebootBehavior"))
        ),
        "downloaded": _bool(_read(lambda: update.get("IsDownloaded"))),
        "mandatory": _bool(_read(lambda: update.get("IsMandatory"))),
        "browse_only": _bool(_read(lambda: update.get("BrowseOnly"))),
        "auto_select": _bool(_read(lambda: update.get("AutoSelectOnWebSites"))),
        "deadline": _epoch(_read(lambda: update.get("Deadline"))),
        "max_download_bytes": _size(_read(lambda: update.get("MaxDownloadSize"))),
    }


def _rows(updates, cap):
    """(rows, truncated) of a search's updates, at most `cap`."""
    rows = []
    truncated = len(updates) > cap
    for update in updates[:cap]:
        row = update_record(update)
        if row is None:
            truncated = True
        else:
            rows.append(row)
    return rows, truncated


# --- The searches ---------------------------------------------------------------------

# ISearchResult.ResultCode (OperationResultCode). A search can come back
# without a COM error and still not be whole: SucceededWithErrors keeps
# what it found, as not all of it; anything but Succeeded or that (Failed,
# Aborted, a code that cannot be read) is the search's failure.
RESULT_SUCCEEDED = 2
RESULT_SUCCEEDED_WITH_ERRORS = 3
# The HRESULT a search that failed without a COM error is named by (E_FAIL).
RESULT_FAILED_HRESULT = "0x80004005"


def cached_search(com, monotonic=time.monotonic):
    """The two searches of Windows Update's local data store: pending, then
    hidden. A COM failure is the search's error with its HRESULT, and so is
    a search whose ResultCode is a failure (E_FAIL); one that succeeded
    with errors marks both lists truncated."""
    started = monotonic()
    partial = False
    try:
        lists = []
        for criteria, cap in (
            (CRITERIA_PENDING, common.MAX_UPDATES),
            (CRITERIA_HIDDEN, common.MAX_HIDDEN),
        ):
            result = com.searcher(False).call("Search", criteria)
            code = _read(lambda: result.get("ResultCode"))
            if code not in (RESULT_SUCCEEDED, RESULT_SUCCEEDED_WITH_ERRORS):
                return {
                    "outcome": "error",
                    "reason": "search_failed",
                    "hresult": RESULT_FAILED_HRESULT,
                    "duration_s": round(monotonic() - started, 3),
                }
            partial = partial or code == RESULT_SUCCEEDED_WITH_ERRORS
            lists.append(_rows(result.get("Updates").items(cap + 1), cap))
    except com.com_error as error:
        return {
            "outcome": "error",
            "reason": "search_failed",
            "hresult": hresult_of(error),
            "duration_s": round(monotonic() - started, 3),
        }
    (updates, updates_cut), (hidden, hidden_cut) = lists
    return {
        "outcome": "ok",
        "duration_s": round(monotonic() - started, 3),
        "updates": updates,
        "hidden": hidden,
        "truncated": {
            "updates": updates_cut or partial,
            "hidden": hidden_cut or partial,
        },
    }


def timed_out_search(duration_s):
    return {
        "outcome": "error",
        "reason": "timeout",
        "hresult": None,
        "duration_s": round(duration_s, 3),
    }


def _check(source_key, now, duration_s, outcome, hresult, found, service_id, selection):
    return {
        "run_id": secrets.token_hex(16),
        "checked_at": now,
        "outcome": outcome,
        "hresult": hresult,
        "found": found,
        "duration_s": round(duration_s, 3),
        "service_id": service_id,
        "server_selection": selection,
        "source_key": source_key,
    }


def online_check(com, source_key, now=time.time, monotonic=time.monotonic):
    """The daily online search (Windows' default server selection, so the
    service Windows itself uses): what it found, or its HRESULT (E_FAIL for
    a search whose ResultCode is anything but Succeeded: a count of a
    search not whole is no count)."""
    started = monotonic()
    searcher = None
    outcome, hresult, found = "ok", None, None
    try:
        searcher = com.searcher(True)
        result = searcher.call("Search", CRITERIA_PENDING)
        if _read(lambda: result.get("ResultCode")) != RESULT_SUCCEEDED:
            outcome, hresult = "error", RESULT_FAILED_HRESULT
        else:
            found = result.get("Updates").get("Count")
            if not (
                isinstance(found, int) and not isinstance(found, bool) and found >= 0
            ):
                found = 0
    except com.com_error as error:
        outcome, hresult, found = "error", hresult_of(error) or "0x80004005", None
    service_id = selection = None
    if searcher is not None:
        service_id = _read(lambda: common._guid(searcher.get("ServiceID")))
        if service_id == ZERO_GUID:
            service_id = None
        selection = _read(lambda: searcher.get("ServerSelection"))
        if not (
            isinstance(selection, int)
            and not isinstance(selection, bool)
            and 0 <= selection <= 3
        ):
            selection = None
    return _check(
        source_key,
        now(),
        monotonic() - started,
        outcome,
        hresult,
        found,
        service_id,
        selection,
    )


def timed_out_check(source_key, now, duration_s):
    return _check(
        source_key, now, duration_s, "error", TIMEOUT_HRESULT, None, None, None
    )


def check_due(check, offset, now):
    """Whether this run makes the online check: when there is none, when it
    is dated ahead of the clock, and otherwise once the host's daily offset
    (seconds after UTC midnight) is reached more than CHECK_MIN_GAP after
    it."""
    if check is None:
        return True
    checked_at = check["checked_at"]
    if checked_at > now + common.FUTURE_TOLERANCE:
        return True
    earliest = checked_at + CHECK_MIN_GAP
    due = earliest - earliest % DAY + offset
    if due < earliest:
        due += DAY
    return now >= due


# --- The snapshot -----------------------------------------------------------------------


def snapshot(source_key, search, check, now):
    return {
        "format": common.SNAPSHOT_FORMAT,
        "run_id": secrets.token_hex(16),
        "written_at": now,
        "source_key": source_key,
        "search": search,
        "check": check,
    }


def _encode(value):
    return json.dumps(
        value, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def encode_snapshot(value, max_bytes=common.SNAPSHOT_MAX_BYTES):
    """The snapshot's bytes within `max_bytes`: past it, hidden updates are
    cut from the end first, then pending ones, each cut flagged."""
    data = _encode(value)
    if len(data) <= max_bytes:
        return data
    search = value["search"]
    for name in ("hidden", "updates"):
        rows = search[name]
        sizes = [len(_encode(row)) + 1 for row in rows]
        excess = len(data) - max_bytes
        while rows and excess > 0:
            excess -= sizes.pop()
            rows.pop()
            search["truncated"][name] = True
        data = _encode(value)
        if len(data) <= max_bytes:
            return data
    raise ValueError("snapshot over its bound with no update left")


def read_previous(directory):
    """The check of the snapshot this directory holds, schema-checked; None
    when there is none or it cannot be used (then the check runs now)."""
    try:
        previous = json.loads(
            directory.read(common.SNAPSHOT_NAME, common.SNAPSHOT_MAX_BYTES)
        )
        common.check_snapshot(previous)
    except (Missing, Refused, TooLarge, OSError, ValueError, RecursionError):
        return None
    return previous["check"]


def read_offset(directory, draw=lambda: secrets.randbelow(DAY)):
    """The host's daily check offset, drawn once into schedule.json (redrawn
    when it cannot be read). A write that fails keeps the drawn one for this
    run."""
    try:
        schedule = json.loads(
            directory.read(common.SCHEDULE_NAME, common.SCHEDULE_MAX_BYTES)
        )
    except (Missing, Refused, TooLarge, OSError, ValueError, RecursionError):
        schedule = None
    if (
        isinstance(schedule, dict)
        and tuple(schedule) == ("format", "offset_s")
        and schedule["format"] == 1
        and common._is_int(schedule["offset_s"])
        and 0 <= schedule["offset_s"] < DAY
    ):
        return schedule["offset_s"]
    offset = draw()
    try:
        directory.replace(
            common.SCHEDULE_NAME,
            common.SCHEDULE_TEMP_NAME,
            _encode({"format": 1, "offset_s": offset}),
        )
    except OSError:
        pass
    return offset


def read_source(winreg):
    """The source key, from the WindowsUpdate policies (the server's rule)."""

    def value(path, name):
        try:
            handle = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                path,
                0,
                winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
            )
        except OSError:
            return None
        try:
            raw, kind = winreg.QueryValueEx(handle, name)
        except OSError:
            return None
        finally:
            winreg.CloseKey(handle)
        if kind in (
            winreg.REG_DWORD,
            winreg.REG_QWORD,
            winreg.REG_SZ,
            winreg.REG_EXPAND_SZ,
        ):
            return raw
        return None

    return common.source_key(
        value(common.POLICY, "WUServer"), value(common.POLICY_AU, "UseWUServer")
    )


# --- The run -----------------------------------------------------------------------------


class EventLog:
    """The Application event log, source EVENT_SOURCE (registered by the
    installer). Writing never fails the run."""

    def __init__(self, win32evtlog=None):
        self.win32evtlog = win32evtlog

    def write(self, kind, event_id, message):
        try:
            evtlog = self.win32evtlog
            if evtlog is None:
                import win32evtlog as evtlog
            handle = evtlog.RegisterEventSource(None, EVENT_SOURCE)
            try:
                evtlog.ReportEvent(handle, kind, 0, event_id, None, [message], None)
            finally:
                evtlog.DeregisterEventSource(handle)
        except Exception:
            pass  # nosec B110  # the event log is the helper's only output; a run never fails on it

    def info(self, event_id, message):
        self.write(EVENTLOG_INFORMATION_TYPE, event_id, message)

    def warning(self, event_id, message):
        self.write(EVENTLOG_WARNING_TYPE, event_id, message)

    def error(self, event_id, message):
        self.write(EVENTLOG_ERROR_TYPE, event_id, message)


class Watchdog:
    """One deadline at a time over the run's phases. Past it, the phase's
    `on_timeout` runs (it writes what the timeout means), the phase is named
    in the event log and the process ends with EXIT_TIMEOUT."""

    def __init__(
        self, events, exit_now=os._exit, clock=time.monotonic, poll=WATCH_POLL
    ):
        self.events = events
        self.exit_now = exit_now
        self.clock = clock
        self.poll = poll
        self.lock = threading.Lock()
        self.stopped = threading.Event()
        self.name = None
        self.deadline = None
        self.on_timeout = None
        self.thread = None

    def start(self):
        self.thread = threading.Thread(
            target=self._watch, name="update-helper-watchdog", daemon=True
        )
        self.thread.start()

    def phase(self, name, budget, on_timeout=None):
        with self.lock:
            self.name = name
            self.deadline = self.clock() + budget
            self.on_timeout = on_timeout

    def stop(self):
        self.stopped.set()

    def _watch(self):
        while not self.stopped.wait(self.poll):
            with self.lock:
                if self.deadline is None or self.clock() < self.deadline:
                    continue
                try:
                    if self.on_timeout is not None:
                        self.on_timeout()
                except Exception as error:
                    self.events.error(
                        EVENT_FAILED,
                        f"writing the {self.name} timeout failed: {type(error).__name__}",
                    )
                self.events.error(EVENT_TIMEOUT, f"timed out in phase {self.name}")
                self.exit_now(EXIT_TIMEOUT)
                return


def run(
    com, directory, source, events, watchdog, now=time.time, monotonic=time.monotonic
):
    """One snapshot run over an open, trusted `directory`. Returns the exit
    code."""
    watchdog.phase("read", STEP_TIMEOUT)
    check = read_previous(directory)
    offset = read_offset(directory)
    due = check_due(check, offset, now())
    state = {"check": check}

    def write(search):
        directory.replace(
            common.SNAPSHOT_NAME,
            common.SNAPSHOT_TEMP_NAME,
            encode_snapshot(snapshot(source, search, state["check"], now())),
        )

    def cached():
        started = monotonic()
        watchdog.phase(
            "cached search",
            CACHED_TIMEOUT,
            lambda: write(timed_out_search(monotonic() - started)),
        )
        search = cached_search(com, monotonic)
        watchdog.phase("write", STEP_TIMEOUT)
        write(search)
        return search

    search = cached()
    if due:
        started = monotonic()

        def checked_late():
            state["check"] = timed_out_check(source, now(), monotonic() - started)
            write(search)

        watchdog.phase("online check", ONLINE_TIMEOUT, checked_late)
        state["check"] = online_check(com, source, now, monotonic)
        checked = state["check"]["outcome"] == "ok"
        if not checked:
            watchdog.phase("write", STEP_TIMEOUT)
            write(search)
        if checked or search["outcome"] == "error":
            # The check has just updated the data store (it fills an empty
            # one: 0x80248014 before it on a fresh Server 2022), so the lists
            # are read again, never written beside a check that succeeded
            # after them: an update that check found would read as not
            # offered until the next run.
            search = cached()
    if search["outcome"] == "error":
        events.warning(
            EVENT_SEARCH_FAILED,
            f"the cached search failed: {search['hresult'] or search['reason']}",
        )
    else:
        events.info(
            EVENT_OK,
            "snapshot written: {} pending, {} hidden{}; win32com: {}".format(
                len(search["updates"]),
                len(search["hidden"]),
                ", online check {}".format(state["check"]["outcome"]) if due else "",
                win32com_loaded() or "none",
            ),
        )
    return EXIT_OK


def win32com_loaded(modules=None):
    """The win32com modules this process has loaded, comma-separated ("" for
    none): the helper never imports it, and its event says so, which the
    Windows E2E reads on the built executable (a PyInstaller runtime hook
    a later hooks package adds would load it before the helper runs)."""
    names = sys.modules if modules is None else modules
    return ",".join(
        sorted(n for n in names if n == "win32com" or n.startswith("win32com."))
    )


def harden_dll_search(kernel32=None):
    """Load DLLs from the system directories and the application's own only,
    never PATH (whose entries other accounts may write). False when Windows
    refused."""
    try:
        if kernel32 is None:
            import ctypes

            kernel32 = getattr(ctypes, "WinDLL")("kernel32", use_last_error=True)
        return bool(kernel32.SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS))
    except Exception:
        return False


def main():
    """The entry of `--windows-update-snapshot`."""
    if sys.platform != "win32":
        sys.stderr.write("--windows-update-snapshot runs on Windows only\n")
        return EXIT_FAILED
    hardened = harden_dll_search()
    events = EventLog()
    if not hardened:
        events.warning(EVENT_FAILED, "SetDefaultDllDirectories failed")
    watchdog = Watchdog(events)
    watchdog.start()
    watchdog.phase("start", STEP_TIMEOUT)
    try:
        import winreg

        import pythoncom
        import pywintypes

        com = Com(pythoncom, pywintypes)
        source = read_source(winreg)
        watchdog.phase("directory", STEP_TIMEOUT)
        directory = HelperDirectory(Api(), write=True)
        try:
            directory.open()
        except Missing:
            events.error(EVENT_DIRECTORY, f"{common.HELPER_DIR_NAME} does not exist")
            return EXIT_FAILED
        except Refused as refusal:
            events.error(
                EVENT_DIRECTORY, f"{common.HELPER_DIR_NAME} refused: {refusal.reason}"
            )
            return EXIT_FAILED
        try:
            com.initialize()
            try:
                return run(com, directory, source, events, watchdog)
            finally:
                com.uninitialize()
        finally:
            directory.close()
    except Exception as error:
        events.error(
            EVENT_FAILED, f"failed: {type(error).__name__}: {ascii(str(error))[:200]}"
        )
        return EXIT_FAILED
    finally:
        watchdog.stop()
