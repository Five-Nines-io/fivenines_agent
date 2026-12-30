"""What the Windows Update reader and its SYSTEM helper share (WIN.3,
fivenines_server#3247).

The standard library only: the helper (`windows_update_helper`, run as
SYSTEM by a scheduled task) imports this module and nothing of the agent
that reads the config directory, the token, an environment-driven path or the
logs (eng review E2 of the server's docs/designs/package-updates-windows.md).

Here: the WSUS identity and the update source's key (the server's rule), the
HRESULT and GUID spellings, the helper directory's names and bounds, the
snapshot's schema and its validator, and the trust verdict both tiers apply
to the helper's directory and its file (E1, S-A1).
"""

import hashlib
import re
from urllib.parse import urlsplit


# --- The update source -------------------------------------------------------------

_GUID = re.compile(r"^\{?([0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})\}?$")
_HOST = re.compile(r"^[a-z0-9._-]{1,253}$")
_IPV6 = re.compile(r"^[0-9a-f:.]{2,45}$")
_DEFAULT_PORTS = {"http": 80, "https": 443}

# The source key of Microsoft's own service, and of a WSUS whose WUServer
# does not parse (the server's MICROSOFT_KEY and UNPARSED_WSUS_KEY).
MICROSOFT_KEY = "microsoft"
UNPARSED_WSUS_KEY = "wsus"


# 100 ns intervals between 1601-01-01 and 1970-01-01 (a FILETIME's epoch).
FILETIME_EPOCH = 116444736000000000


def _guid(value):
    match = _GUID.match(value.strip()) if isinstance(value, str) else None
    return match.group(1).lower() if match else None


def _hresult(value):
    """An HRESULT as 0x followed by 8 uppercase hex digits; None if not one."""
    if isinstance(value, bool):
        return None
    if isinstance(value, str):
        text = value.strip()
        try:
            value = int(text, 16) if text.lower().startswith("0x") else int(text)
        except ValueError:
            return None
    if not isinstance(value, int) or not -(2**31) <= value < 2**32:
        return None
    return f"0x{value & 0xFFFFFFFF:08X}"


def wu_server(raw):
    """The WSUS a `WUServer` policy names: {label: host:port, key: sha256 of
    the lowercased scheme://host:port}, or None when it is not an http(s) URL
    with a plain host. Never its path, query or userinfo."""
    if not isinstance(raw, str):
        return None
    try:
        split = urlsplit(raw.strip())
        port = split.port
    except ValueError:
        return None
    scheme = split.scheme.lower()
    host = (split.hostname or "").lower()
    if scheme not in _DEFAULT_PORTS:
        return None
    if ":" in host:
        if not _IPV6.match(host):
            return None
        host = f"[{host}]"
    elif not _HOST.match(host):
        return None
    label = f"{host}:{port or _DEFAULT_PORTS[scheme]}"
    digest = hashlib.sha256(f"{scheme}://{label}".encode("ascii")).hexdigest()
    return {"label": label, "key": digest}


def _int(value):
    """A DWORD policy value; a decimal string is read too (an administrator's
    REG_SZ), anything else is null."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and re.fullmatch(r"\d{1,10}", value.strip()):
        return int(value.strip())
    return None


POLICY = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"
POLICY_AU = POLICY + r"\AU"


def source_key(wu_server_raw, use_wu_server_raw):
    """The key of the source Windows searches, as the server keys its row
    (state_fields.rb): a WSUS when UseWUServer is 1 and WUServer is set
    (wu_server_set: not blank), its wu_server key or `wsus` when that does
    not parse; else `microsoft`. Both raw, as the registry holds them."""
    if _int(use_wu_server_raw) != 1:
        return MICROSOFT_KEY
    if not isinstance(wu_server_raw, str) or not wu_server_raw.strip():
        return MICROSOFT_KEY
    parsed = wu_server(wu_server_raw)
    return parsed["key"] if parsed else UNPARSED_WSUS_KEY


_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]+")


def clean_text(value, max_len):
    """A string the helper keeps: control characters collapsed to a space,
    stripped, cut to `max_len` characters; None when nothing is left or it
    is not a string. The reader scrubs it again (scrub_str)."""
    if not isinstance(value, str):
        return None
    text = _CONTROL.sub(" ", value).strip()[:max_len].strip()
    return text or None


# --- The helper's directory -----------------------------------------------------------

HELPER_DIR_NAME = "fivenines_update_helper"
SNAPSHOT_NAME = "snapshot.json"
# The one temporary name (one run at a time: the task's IgnoreNew): a run
# killed before its rename leaves it, the next run deletes it first.
SNAPSHOT_TEMP_NAME = "snapshot.json.tmp"
SCHEDULE_NAME = "schedule.json"
SCHEDULE_TEMP_NAME = "schedule.json.tmp"
# The 8 MB bound on the file (the design's), the read's bound too.
SNAPSHOT_MAX_BYTES = 8 * 1024 * 1024
SCHEDULE_MAX_BYTES = 4096

# A snapshot this old is stale (its sections are sent null, a gap); one
# written this far AHEAD of the reader's clock has no age it can trust.
STALE_AFTER = 3 * 3600
FUTURE_TOLERANCE = 300

MAX_UPDATES = 1000
MAX_HIDDEN = 500
MAX_KBS = 16
MAX_CATEGORIES = 8
TITLE_MAX = 256
SHORT_MAX = 64
KB_MAX = 16

SNAPSHOT_FORMAT = 1

# The SIDs that may own and write the helper's directory and its files.
TRUSTED_SIDS = ("S-1-5-18", "S-1-5-32-544")  # SYSTEM, Administrators

# Any right that writes, deletes, renames or re-permissions: FILE_WRITE_DATA,
# FILE_APPEND_DATA, FILE_WRITE_EA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES,
# DELETE, WRITE_DAC, WRITE_OWNER, GENERIC_ALL, GENERIC_WRITE, MAXIMUM_ALLOWED.
WRITE_MASK = 0x520D0156

FILE_ATTRIBUTE_DIRECTORY = 0x10
FILE_ATTRIBUTE_REPARSE_POINT = 0x400

ACCESS_ALLOWED_ACE_TYPE = 0
ACCESS_DENIED_ACE_TYPE = 1


def trust_refusal(attributes, owner, aces, directory, links=1):
    """None when a handle's object may be trusted, else the reason: not a
    reparse point, of the expected kind, one name (a file), owned by SYSTEM
    or Administrators, and no allow ACE (inherit-only ones included) giving
    any write right to anyone else. `aces` is [(type, mask, sid)], None for
    a null DACL (everyone, everything). An allow ACE of any other type (an
    object or callback ACE) is not read: refused."""
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT:
        return "reparse_point"
    if bool(attributes & FILE_ATTRIBUTE_DIRECTORY) != directory:
        return "not_a_directory" if directory else "not_a_file"
    if not directory and links != 1:
        return "hard_link"
    if owner not in TRUSTED_SIDS:
        return "owner"
    if aces is None:
        return "null_dacl"
    for kind, mask, sid in aces:
        if kind == ACCESS_DENIED_ACE_TYPE:
            continue
        if kind != ACCESS_ALLOWED_ACE_TYPE:
            return "unknown_ace"
        if sid not in TRUSTED_SIDS and mask & WRITE_MASK:
            return "write_grant"
    return None


# --- The snapshot -----------------------------------------------------------------

# Matched whole (fullmatch): a "$" would also take a trailing newline.
_HEX32 = re.compile(r"[0-9a-f]{32}")
_SOURCE_KEY = re.compile(r"microsoft|wsus|[0-9a-f]{64}")
_HRESULT = re.compile(r"0x[0-9A-F]{8}")
# A KB as the helper writes it (KB_MAX bounds the string too).
_KB = re.compile(r"KB[0-9]{1,10}")
UPDATE_TYPES = ("software", "driver")
REBOOT_BEHAVIORS = ("never_reboots", "always_requires_reboot", "can_request_reboot")
SEARCH_REASONS = ("search_failed", "timeout")
UPDATE_KEYS = (
    "update_id",
    "revision",
    "kb",
    "title",
    "categories",
    "cut",
    "msrc_severity",
    "type",
    "reboot_behavior",
    "downloaded",
    "mandatory",
    "browse_only",
    "auto_select",
    "deadline",
    "max_download_bytes",
)
CATEGORY_KEYS = ("id", "name", "type")
CHECK_KEYS = (
    "run_id",
    "checked_at",
    "outcome",
    "hresult",
    "found",
    "duration_s",
    "service_id",
    "server_selection",
    "source_key",
)


class Malformed(ValueError):
    """A snapshot (or one of its blocks) outside the schema."""


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value):
    return (
        (_is_int(value) or isinstance(value, float))
        and value == value
        and abs(value) < 1e12
    )


def _expect(condition, what):
    if not condition:
        raise Malformed(what)


def _string(value, max_len, nullable=True):
    if value is None:
        return nullable
    return isinstance(value, str) and 0 < len(value) <= max_len


def check_update(update):
    _expect(isinstance(update, dict) and tuple(update) == UPDATE_KEYS, "update keys")
    _expect(
        isinstance(update["update_id"], str)
        and _guid(update["update_id"]) == update["update_id"],
        "update_id",
    )
    _expect(_is_int(update["revision"]) and 0 <= update["revision"] < 2**31, "revision")
    kbs = update["kb"]
    _expect(isinstance(kbs, list) and len(kbs) <= MAX_KBS, "kb")
    _expect(
        all(_string(kb, KB_MAX, False) and _KB.fullmatch(kb) for kb in kbs),
        "kb entry",
    )
    _expect(_string(update["title"], TITLE_MAX), "title")
    categories = update["categories"]
    _expect(
        isinstance(categories, list) and len(categories) <= MAX_CATEGORIES, "categories"
    )
    for category in categories:
        _expect(
            isinstance(category, dict) and tuple(category) == CATEGORY_KEYS,
            "category",
        )
        _expect(
            category["id"] is None or _guid(category["id"]) == category["id"],
            "category id",
        )
        _expect(_string(category["name"], SHORT_MAX), "category name")
        _expect(_string(category["type"], SHORT_MAX), "category type")
    for flag in ("cut", "downloaded", "mandatory", "browse_only", "auto_select"):
        _expect(update[flag] is None or isinstance(update[flag], bool), flag)
    _expect(isinstance(update["cut"], bool), "cut")
    _expect(_string(update["msrc_severity"], SHORT_MAX), "msrc_severity")
    _expect(update["type"] is None or update["type"] in UPDATE_TYPES, "type")
    _expect(
        update["reboot_behavior"] is None
        or update["reboot_behavior"] in REBOOT_BEHAVIORS,
        "reboot_behavior",
    )
    _expect(update["deadline"] is None or _is_number(update["deadline"]), "deadline")
    size = update["max_download_bytes"]
    _expect(size is None or (_is_int(size) and 0 <= size < 2**63), "max_download_bytes")


def check_check(check):
    """The daily online check's block."""
    _expect(isinstance(check, dict) and tuple(check) == CHECK_KEYS, "check keys")
    _expect(
        isinstance(check["run_id"], str) and _HEX32.fullmatch(check["run_id"]),
        "check run_id",
    )
    _expect(_is_number(check["checked_at"]), "checked_at")
    _expect(check["outcome"] in ("ok", "error"), "outcome")
    hresult = check["hresult"]
    if check["outcome"] == "error":
        # A failed online search names its HRESULT, never null (S-A3).
        _expect(
            isinstance(hresult, str) and _HRESULT.fullmatch(hresult), "check hresult"
        )
        _expect(check["found"] is None, "check found")
    else:
        _expect(hresult is None, "check hresult")
        _expect(_is_int(check["found"]) and check["found"] >= 0, "check found")
    _expect(_is_number(check["duration_s"]) and check["duration_s"] >= 0, "duration_s")
    service = check["service_id"]
    _expect(service is None or _guid(service) == service, "service_id")
    selection = check["server_selection"]
    _expect(
        selection is None or (_is_int(selection) and 0 <= selection <= 3),
        "server_selection",
    )
    _expect(
        isinstance(check["source_key"], str)
        and _SOURCE_KEY.fullmatch(check["source_key"]),
        "check source_key",
    )


def check_search(search):
    _expect(isinstance(search, dict), "search")
    if search.get("outcome") == "error":
        _expect(
            tuple(search) == ("outcome", "reason", "hresult", "duration_s"),
            "search keys",
        )
        _expect(search["reason"] in SEARCH_REASONS, "search reason")
        hresult = search["hresult"]
        _expect(
            hresult is None
            or (isinstance(hresult, str) and _HRESULT.fullmatch(hresult)),
            "search hresult",
        )
        _expect(
            _is_number(search["duration_s"]) and search["duration_s"] >= 0, "duration_s"
        )
        return
    _expect(
        tuple(search) == ("outcome", "duration_s", "updates", "hidden", "truncated"),
        "search keys",
    )
    _expect(search["outcome"] == "ok", "search outcome")
    _expect(
        _is_number(search["duration_s"]) and search["duration_s"] >= 0, "duration_s"
    )
    for name, cap in (("updates", MAX_UPDATES), ("hidden", MAX_HIDDEN)):
        _expect(isinstance(search[name], list) and len(search[name]) <= cap, name)
        for update in search[name]:
            check_update(update)
    truncated = search["truncated"]
    _expect(
        isinstance(truncated, dict) and tuple(truncated) == ("updates", "hidden"),
        "truncated",
    )
    _expect(
        all(isinstance(flag, bool) for flag in truncated.values()), "truncated flags"
    )


def check_snapshot(snapshot):
    """Raise Malformed unless `snapshot` is the helper's format exactly."""
    _expect(
        isinstance(snapshot, dict)
        and tuple(snapshot)
        == ("format", "run_id", "written_at", "source_key", "search", "check"),
        "snapshot keys",
    )
    _expect(snapshot["format"] == SNAPSHOT_FORMAT, "format")
    _expect(
        isinstance(snapshot["run_id"], str) and _HEX32.fullmatch(snapshot["run_id"]),
        "run_id",
    )
    _expect(_is_number(snapshot["written_at"]), "written_at")
    _expect(
        isinstance(snapshot["source_key"], str)
        and _SOURCE_KEY.fullmatch(snapshot["source_key"]),
        "source_key",
    )
    check_search(snapshot["search"])
    if snapshot["check"] is not None:
        check_check(snapshot["check"])
