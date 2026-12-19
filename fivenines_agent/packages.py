"""Package collection for fivenines agent security scanning."""

import hashlib
import json
import re
import shutil
import subprocess

from fivenines_agent.cache import TTLCache
from fivenines_agent.debug import debug, log
from fivenines_agent.env import dry_run, is_windows
from fivenines_agent.subprocess_utils import get_clean_env

# How often the full package database is re-read (seconds). packages_sync runs
# every tick, but the expensive part -- spawning dpkg-query/rpm and parsing +
# sorting + hashing ~2000 entries -- was paid BEFORE the unchanged-hash
# short-circuit, i.e. ~1440 full reads/day for roughly one real change. The
# TTL bounds change-detection latency at 15 minutes (fine for CVE inventory,
# which the server processes on a slower cadence anyway) at 1/15th the cost.
# Only successful reads are cached, so a transient failure retries next tick.
PACKAGES_REFRESH_INTERVAL = 900

_packages_cache = TTLCache()

# The server's "scan packages now" directive: config["packages"]["refresh"], an
# opaque token present while a scan request is pending for this host. A token
# the agent has not completed yet makes it re-read the packages at once (past
# the TTL above) and POST them with the token, even when the hash is the one
# the server holds; once a POST carrying it got a 200 the token is completed
# and the agent goes back to the cache + hash compare. Kept in memory only: a
# restart answers a still-pending token once more, which the server ignores.
REFRESH_TOKEN_MAX_CHARS = 64
# "completed": the token the last successful POST carried. "read_for": the
# token whose fresh read is the one in _packages_cache, so the retry of a
# failed POST reuses that read (it postdates the request) instead of reading
# the package database again on every tick until the server's request expires.
_refresh = {"completed": None, "read_for": None}


def packages_available():
    """Check if a supported package source is available.

    On Windows the Uninstall registry is always reachable in principle (the
    permissions probe verifies actual read access at startup), so we treat
    the source as available here.
    """
    if is_windows():
        return True
    for cmd in ("dpkg-query", "rpm", "apk", "pacman", "synopkg"):
        if shutil.which(cmd):
            return True
    return False


def parse_os_release(lines):
    """Parse an os-release ID + VERSION_ID into a short distro identifier.

    Returns 'id:version_id' (e.g. 'debian:13'), just 'id' when VERSION_ID is
    absent, or 'unknown' when there is no ID. Same lowercase / strip-quotes
    rules the host path has always used. Shared with the Docker image inventory
    path (docker_image_inventory.py), which extracts /etc/os-release from an
    image via the archive API -- one parser, one set of rules, so the host and
    image distro strings can never diverge. *lines* is any iterable of raw
    os-release lines (an open file, or a list from a decoded blob)."""
    fields = {}
    for line in lines:
        if line.startswith("ID="):
            fields["id"] = line.strip().split("=", 1)[1].strip('"').lower()
        elif line.startswith("VERSION_ID="):
            fields["version_id"] = line.strip().split("=", 1)[1].strip('"').lower()
    distro_id = fields.get("id")
    if not distro_id:
        return "unknown"
    version_id = fields.get("version_id")
    if version_id:
        return f"{distro_id}:{version_id}"
    return distro_id


def get_distro():
    """Return a short OS identifier suitable for the packages payload.

    Linux/Synology: reads /etc/os-release and returns 'id:version_id'
    (e.g. 'debian:13'). Windows: returns 'windows:<release>' using
    platform.release() (e.g. 'windows:10', 'windows:2022server').
    """
    if is_windows():
        try:
            import platform
            release = platform.release() or ""
            release = release.lower().strip()
            return f"windows:{release}" if release else "windows"
        except Exception as e:
            log(f"Error reading Windows release: {e}", "error")
            return "windows"
    try:
        with open("/etc/os-release", "r") as f:
            return parse_os_release(f)
    except Exception as e:
        log(f"Error reading /etc/os-release: {e}", "error")
    return "unknown"


# How much of a rejected line (or a stderr blob) the error log quotes. Long
# enough to diagnose a format change, short enough that a damaged package
# database cannot inflate the telemetry payload the message rides in. Shared by
# the dpkg and rpm readers, which both fail a read by logging what broke it.
_LOG_LINE_CHARS = 200

# dpkg's COMPLETE package-status vocabulary: the third word of the Status
# field, and exactly what ${db:Status-Status} renders. Spellings are dpkg's own,
# verified against statusinfos[] in lib/dpkg/pkg-namevalue.c. The set is closed
# -- dpkg has not added a state in two decades -- and it is enumerated in full
# rather than implied, so a status the agent has never seen fails the read
# LOUDLY instead of being guessed at in whichever direction happens to be wrong.
_DPKG_STATUS_KNOWN = frozenset(
    {
        "not-installed",
        "config-files",
        "half-installed",
        "unpacked",
        "half-configured",
        "triggers-awaited",
        "triggers-pending",
        "installed",
    }
)

# The two states in which dpkg GUARANTEES none of the package's program files
# are on the machine: never installed, and removed-but-not-purged, where dpkg
# keeps the stanza (name AND version) forever while the software itself is gone.
# Those are dropped. Every other state is inventoried.
#
# Not because the other six guarantee the opposite -- half-installed does not.
# It is dpkg's state for "indeterminate", reached both by a failed unpack and
# midway through a REMOVAL (installed -> half-configured -> half-installed, and
# only then are the files deleted), so an interrupted `apt remove` can park a
# package there with nothing left on disk. It is inventoried anyway, because
# the two directions of error are not equal here: over-reporting a package
# costs a false finding an operator can dismiss, under-reporting one deletes a
# real finding for software that is still there.
#
# That asymmetry is the whole argument. Filtering harder -- keeping only
# `installed` -- would also drop the trigger and half-done states, whose files
# ARE unpacked and executable: `triggers-pending` occurs on every
# unattended-upgrades run and persists while a `dpkg --configure -a` is
# outstanding, and `half-configured` is dpkg's postinst-failed state, which
# persists until a human intervenes. /packages replaces the host's set and
# deletes what no longer matches, so dropping those is a false all-clear -- the
# one direction this inventory must never fail in (see _get_packages_rpm), and
# the one the issue behind this filter (#138) rules out in as many words:
# "false positives, never false negatives".
#
# Dropping a KNOWN state is deliberate, so unlike an unknown status it must not
# fail the read.
_DPKG_STATUS_ABSENT = frozenset({"not-installed", "config-files"})

# ${db:Status-Status} is the field dpkg exposes for this (since dpkg 1.17.11,
# 2014 -- Debian 8 and Ubuntu 16.04 already carry it, and the oldest
# Debian-family image the release matrix tests, Ubuntu 20.04, ships 1.19.7).
# A dpkg too old to know the field does not fail loudly: its format printer
# misses in fieldinfos[], then virtinfos[], then the arbitrary-field table, and
# substitutes nothing at all -- so the line arrives with an EMPTY status rather
# than an error. _parse_dpkg_line rejects that and the read fails, which is why
# the empty-status case below is a hard error and not a skip.
#
# ${Source} is the package's RAW Source field (#3251, see source_identity), last
# on the line so a tab inside it cannot shift the other fields. Empty when the
# package has none, which is what a package built from a source of its own name
# and version carries. A plain control field, so every dpkg-query prints it.
# Deliberately NOT dpkg's virtual ${source:Package} / ${source:Version} fields,
# although every dpkg this reader accepts has them (dpkg 1.16.2, 2012, per its
# changelog, before the 1.17.11 the status column needs; Ubuntu 20.04, the
# oldest Debian-family release the matrix tests, ships 1.19.7): measured on
# dpkg 1.21.23 and on Debian 13's 1.22.22, ONE stanza whose Source names a
# version dpkg cannot parse (`Source: foo (1:)`, `foo ()`, `foo (1.0_x)`) makes
# dpkg-query print "version ... has bad syntax" and exit 2 for the WHOLE
# listing, where this format lists every package and leaves that one without a
# source.
#
# Each record opens with the literal _DPKG_RECORD field, so the reader tells a
# record from the rest of a folded Source by structure alone: a record line
# starts with "R\t", a fold line with a space or a tab, and anything else is a
# broken read. Without it, a record whose status rendered empty would start
# with a tab and read as a fold, and the package would vanish from a list that
# still looked complete.
_DPKG_RECORD = "R"
_DPKG_RECORD_PREFIX = _DPKG_RECORD + "\t"
_DPKG_QUERYFORMAT = (
    _DPKG_RECORD_PREFIX + "${db:Status-Status}\t${Package}\t${Version}\t${Source}\n"
)

# A binary versioned unlike its source (#3251): Debian 13's libldb2 is
# 2:2.11.0+samba4.22.11+dfsg-0+deb13u3, built from samba 2:4.22.11+dfsg-0+deb13u3,
# and OSV's Debian and Ubuntu advisories name the SOURCE and its versions. dpkg
# records that as `Source: samba (2:4.22.11+dfsg-0+deb13u3)`, a version in
# parentheses exactly when the binary's differs (a binNMU's `+bN` included);
# `Source: name` alone, or no Source at all, means the binary carries its
# source's version. The shape is the server's own status-file parser's
# (Tools::PackageDb::Dpkg, /\A(\S+)\s+\((\S+)\)\z/), ASCII classes as Ruby's.
_DPKG_SOURCE_FIELD = re.compile(r"(\S+)\s+\((\S+)\)", re.ASCII)
# What the server keeps (Osv::BinaryMaps::Writer.clean_name / clean_version,
# applied by Osv::PackageSource.fields): dpkg's package-name and version
# grammars, 1 to 200 characters each. A pair the server would drop must not be
# sent: the stored payload would lose it, the hash the server recomputes from it
# (Osv::FamilyRescan.agent_packages_hash_sql) would never equal this agent's,
# and the host would read as unproven and be re-pushed every cycle.
_SOURCE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9+._\-]*")
_SOURCE_VERSION = re.compile(r"[0-9][A-Za-z0-9.+~:\-]*")
_SOURCE_FIELD_MAX = 200
# Ruby's String#strip set (NUL and ASCII whitespace), which the server applies
# to the binary's version before comparing the source's with it.
_RUBY_STRIP = "\x00\t\n\v\f\r "


def _stripped(value):
    """*value* stripped of Python's whitespace and of Ruby's strip set, until
    neither removes anything: never less than the server's `strip`, so a pair
    the server would find equal to the binary's version is never sent."""
    while True:
        bare = value.strip().strip(_RUBY_STRIP)
        if bare == value:
            return value
        value = bare


def source_identity(source_field, version):
    """{"source_name", "source_version"} for a package dpkg says was built from
    a source at ANOTHER version than its own, or {} (#3251).

    *source_field* is the raw Source field (`samba (2:4.22.11+dfsg-0+deb13u3)`,
    `openssl`, or empty), *version* the binary's version as sent. Both fields or
    neither, and only when the source's version differs from the binary's
    (exact strings: a binNMU `1.0-1+b1` built from `1.0-1` is such a pair).
    Anything else is no pair, never an error: a Source without a version, a
    malformed one, or one outside the grammar the server keeps. Shared by the
    host reader and the Docker image reader, so the two cannot drift.

    No pair is not neutral: from an agent that sends any pair, the server reads
    a package without one as built from its own version (dpkg's word), so an
    unreadable Source costs that ONE package the comparison every package had
    before #3251, never the read.
    """
    match = _DPKG_SOURCE_FIELD.fullmatch(source_field.strip())
    if match is None:
        return {}
    name, source_version = match.group(1), match.group(2)
    if len(name) > _SOURCE_FIELD_MAX or len(source_version) > _SOURCE_FIELD_MAX:
        return {}
    if not _SOURCE_NAME.fullmatch(name):
        return {}
    if not _SOURCE_VERSION.fullmatch(source_version):
        return {}
    if source_version in (version, _stripped(version)):
        return {}
    return {"source_name": name, "source_version": source_version}


# Stands in for a status field that rendered empty, so the rejection can name
# the cause. Deliberately not a member of _DPKG_STATUS_KNOWN: it still fails the
# read, it just fails it legibly.
_DPKG_STATUS_MISSING = "<empty>"


def _parse_dpkg_line(line):
    """STATUS<TAB>NAME<TAB>VERSION<TAB>SOURCE -> (status, name, version, source).

    *line* is a record without its _DPKG_RECORD_PREFIX, which the caller
    checks and removes. SOURCE is the raw Source field (_DPKG_QUERYFORMAT), returned as printed and
    judged by source_identity alone: everything after the third tab, tabs
    included, so a Source carrying a tab costs its own pair, never the read.
    The pre-#3251 line without it (STATUS<TAB>NAME<TAB>VERSION) is still read,
    with None for its source.

    Returns None when the line is not that shape; the caller then discards the
    WHOLE read, so this has no lenient path -- see _get_packages_dpkg. An empty
    VERSION is accepted here and judged by the caller instead: dpkg prints no
    version for a package it only knows about, and only the status says
    whether that is legal.
    """
    fields = line.split("\t", 3)
    if len(fields) < 3:
        return None
    source = fields[3] if len(fields) == 4 else None
    status, name, version = (field.strip() for field in fields[:3])
    if not name:
        return None
    if not status:
        # Distinguished from the other rejections because it has ONE likely
        # cause and an actionable name: a dpkg older than 1.17.11 does not know
        # ${db:Status-Status} and substitutes nothing for it, so every line on
        # that host arrives shaped correctly with an empty first field. Telling
        # that operator "malformed line" would send them hunting a corrupt
        # database instead of an unsupported dpkg.
        return _DPKG_STATUS_MISSING, name, version, source
    return status, name, version, source


def _log_rejected_dpkg_line(reason, line):
    """Report a line that fails the read, naming the rule that rejected it.

    *reason* matters for diagnosis: two of the three rejections below are
    perfectly well-SHAPED lines (an unrecognized status, an on-disk package
    with no version), and an operator staring at a fleet-wide read failure
    should not have to guess which rule fired.

    Bounded and !r-quoted for the same reason as the rpm reader: this message is
    captured by debug.start_log_capture into _telemetry["packages_sync"]
    ["errors"] and SHIPPED in the next tick's payload, so an unbounded line from
    a damaged dpkg database would bloat the metrics POST, and a crafted package
    name could smuggle control characters into the logs.
    """
    log(
        f"dpkg-query line rejected ({reason}), discarding read: "
        f"{line[:_LOG_LINE_CHARS]!r}",
        "error",
    )


def _get_packages_dpkg():
    """Get installed packages via dpkg-query, filtered on install status.

    `dpkg-query -W` reports every package the dpkg database knows about, not
    only the installed ones. A package removed with `apt remove` rather than
    `apt purge` stays in the `config-files` state with its name and a real
    version string intact, forever, and nothing downstream can tell it apart
    from an installed package -- so the backend scans it and attributes CVEs to
    software that is not on the machine. It shows up worst on kernels, which a
    Debian-family upgrade installs alongside rather than replacing: on one
    observed Ubuntu 24.04 host, 11 removed kernel ABIs produced roughly 90k
    findings, about 94% of everything reported for that host. The operator
    cannot clear them -- `apt autoremove --purge` correctly reports nothing to
    remove, because nothing is left to remove.

    So ask dpkg for the status and drop the two states whose files are gone.
    The image path applies the SAME rule when it parses /var/lib/dpkg/status
    directly (docker_image_inventory._parse_dpkg_status), and imports
    _DPKG_STATUS_ABSENT from here rather than restating it -- the two had
    drifted onto different rules once already, which is how held packages ended
    up dropped from image inventories.

    Like the rpm reader, an unparseable line fails the WHOLE read (returns [])
    instead of being skipped. /packages replaces the host's package set and the
    server deletes the findings that no longer match, so a silently short list
    resolves live vulnerabilities, while an empty return is read by
    packages_sync as "no data" and skips the send -- stale, but never a
    manufactured all-clear.
    """
    # LC_ALL=C for the same reason as the rpm reader: this parser matches dpkg's
    # status words byte-for-byte. Those words are bare C literals in
    # statusinfos[] with no gettext wrapper, and get_clean_env() already pins
    # LC_ALL=C for every child (#172), so this is belt-and-braces rather than
    # load-bearing -- but it is one line, it keeps this reader's locale from
    # resting on a shared helper's default, and the failure it forecloses would
    # fire fleet-wide on a single day. It also keeps the stderr quoted below
    # readable.
    env = get_clean_env()
    env["LC_ALL"] = "C"
    result = subprocess.run(
        ["dpkg-query", "-W", "-f", _DPKG_QUERYFORMAT],
        capture_output=True,
        timeout=30,
        env=env,
    )
    # Bytes, decoded here: the Source column is a .deb's free text, printed as
    # stored (measured on 1.22.22: a Source carrying \r, \f, U+0085, U+2028 or
    # a latin-1 byte comes out raw). Decoded strictly, one non-UTF-8 byte would
    # raise and lose the read; read in text mode, \r would become a newline;
    # and str.splitlines() also breaks on \f, \v, \x1c-\x1e, U+0085, U+2028
    # and U+2029. Each would have cost the whole read for one package's
    # Source, so lines end at \n alone and an undecodable byte becomes U+FFFD,
    # which no source name or version admits (that package keeps no pair).
    # The binary's own name and version get no such leniency: a U+FFFD there
    # fails the read, as the strict decode did before #3251 (see the loop).
    stdout = result.stdout.decode("utf-8", errors="replace")
    if result.returncode != 0:
        # !r for the same reason as the rejected-line message: dpkg-query quotes
        # content from /var/lib/dpkg/status in its own errors, so a newline or
        # an escape sequence in a package field would otherwise reach an
        # operator's terminal verbatim and forge extra lines in the telemetry
        # buffer this rides in. Truncation bounds the size, repr bounds content.
        stderr = result.stderr.decode("utf-8", errors="replace")
        log(f"dpkg-query failed: {stderr[:_LOG_LINE_CHARS]!r}", "error")
        return []
    # Every record ends with a newline, so output that does not is cut short,
    # and its last record (or its Source) with it.
    if stdout and not stdout.endswith("\n"):
        _log_rejected_dpkg_line("output not newline-terminated", stdout[-200:])
        return []
    packages = {}
    # deb822 folds a field over lines that start with a space or a tab, and
    # dpkg-query prints a folded Source as it is stored, newlines included
    # (measured on 1.22.22: `Source:` with its value on the next line prints an
    # empty first line). So after a record that carried the Source column, a
    # line starting with whitespace is the rest of that Source: it is skipped,
    # and the package it belongs to keeps no pair. Never read as a package of
    # its own: every record starts with _DPKG_RECORD_PREFIX, which no fold line
    # can, and a line that is neither fails the read.
    folding = False
    folded_key = None
    # The output is empty or ends with a newline (checked above), so the last
    # element of the split is always the empty string after it, and it alone
    # is dropped: empty output still reads as no package at all. Any other
    # empty line fails the read. dpkg cannot print one (an empty line ends a
    # deb822 stanza, so no field and no fold holds one), and skipping it would
    # leave a line the record framing never judged.
    for line in stdout.split("\n")[:-1]:
        if not line:
            _log_rejected_dpkg_line("malformed line", line)
            return []
        if folding and line[0] in " \t":
            if folded_key is not None:
                entry = packages[folded_key]
                entry.pop("source_name", None)
                entry.pop("source_version", None)
                folded_key = None
            continue
        if not line.startswith(_DPKG_RECORD_PREFIX):
            _log_rejected_dpkg_line("malformed line", line)
            return []
        parsed = _parse_dpkg_line(line.removeprefix(_DPKG_RECORD_PREFIX))
        if parsed is None:
            _log_rejected_dpkg_line("malformed line", line)
            return []
        status, name, version, source = parsed
        folding = source is not None
        folded_key = None
        # Only the Source column is decoded leniently. dpkg-query prints a
        # Version holding a byte outside its grammar with a warning and exit 0
        # (measured on 1.22.22), and its U+FFFD would ship as a version the
        # package does not have. The read fails instead, as it did before
        # #3251 when the whole output was decoded strictly: never this one
        # package skipped, which would read as removed and resolve its findings.
        if "\ufffd" in name or "\ufffd" in version:
            _log_rejected_dpkg_line("undecodable byte in name or version", line)
            return []
        # A status outside dpkg's closed vocabulary means dpkg is not answering
        # the question we asked. Keeping the line would put a package of unknown
        # provenance on the CVE surface and dropping it would delete findings,
        # so neither guess is made and the read fails like any other drift.
        if status not in _DPKG_STATUS_KNOWN:
            _log_rejected_dpkg_line(
                "dpkg too old for ${db:Status-Status}"
                if status == _DPKG_STATUS_MISSING
                else "unrecognized status",
                line,
            )
            return []
        if status in _DPKG_STATUS_ABSENT:
            continue
        # Only reached for a package whose files are on disk. dpkg prints no
        # version for one it merely knows about, and those are already gone.
        if not version:
            _log_rejected_dpkg_line("on-disk package with no version", line)
            return []
        # Keyed, not appended: ${Package} renders the name WITHOUT its
        # architecture, so a multiarch install (libc6:amd64 + libc6:i386) is
        # listed twice under one name, and the payload carries no arch to tell
        # the two rows apart -- they are one package. Same rule, same reason as
        # _get_packages_rpm. Genuinely different versions of one name (several
        # kernels) keep their own rows: an old vulnerable kernel still installed
        # is still a finding. The FIRST row of a (name, version) is kept, source
        # pair included: one version of one package is one upload of one
        # source, so the rows agree, and dpkg lists them in a fixed order.
        key = (name, version)
        if key not in packages:
            packages[key] = {
                "name": name,
                "version": version,
                **source_identity(source or "", version),
            }
            folded_key = key
    return list(packages.values())


# rpm's own spelling for a tag the package does not declare. RPM semantics --
# and the server's version comparison, which splits on /\A(\d+):/ and defaults a
# missing epoch to 0 -- make "(none)" and "0" the same thing as no epoch at all,
# so both are sent as the short form. One canonical spelling per package also
# keeps the delta hash still when a rebuild starts declaring an explicit Epoch: 0.
_RPM_EPOCH_NONE = "(none)"

# Epoch is asked for as its OWN tab-separated field instead of being folded in
# with rpm's conditional query syntax (%|EPOCH?{%{EPOCH}:}:{}|): that syntax is
# not worth depending on across the rpm 4.11 (CentOS 7) -> 4.20 range this
# binary ships to, while normalizing "(none)" here is one branch with a test.
_RPM_QUERYFORMAT = "%{NAME}\t%{EPOCH}\t%{VERSION}-%{RELEASE}\n"

# rpm -qa lists the trusted GPG keys as pseudo-packages whose "version" is a
# keyid-timestamp pair ("gpg-pubkey (none) 3228467c-613798eb"). They are keys,
# not software, no advisory feed carries them, and the /packages inventory is a
# CVE-scanning surface -- so they are dropped rather than shipped as noise.
_RPM_PSEUDO_PACKAGES = frozenset({"gpg-pubkey"})


def _parse_rpm_line(line):
    """NAME<TAB>EPOCH<TAB>VERSION-RELEASE -> (name, '[epoch:]version-release').

    Returns None when the line is not exactly that shape. The caller then
    discards the WHOLE read, so this deliberately has no lenient path: see
    _get_packages_rpm for why a skipped line is worse than a missing scan.
    """
    fields = line.split("\t")
    if len(fields) != 3:
        return None
    name, epoch, version = (field.strip() for field in fields)
    if not name or not version:
        return None
    # VERSION and RELEASE are mandatory on an installed package and cannot
    # contain parentheses, so "(none)" here is a broken header, not a version.
    if _RPM_EPOCH_NONE in version:
        return None
    if epoch in (_RPM_EPOCH_NONE, "0"):
        return name, version
    # isdigit() alone accepts superscripts and non-ASCII digits; an epoch that
    # is not a plain integer means the output is not what we asked for.
    if not (epoch.isascii() and epoch.isdigit()):
        return None
    return name, f"{epoch}:{version}"


def _get_packages_rpm():
    """Get installed packages via rpm, as canonical '[epoch:]version-release'.

    The epoch is not cosmetic. The advisory feeds for the RHEL family carry
    epoch-prefixed fix versions ("2:8.2.2637-21.el9") and the server compares a
    missing epoch as 0, so an epoch-carrying package sent WITHOUT its epoch
    sorts below every fix version forever: fully patched vim/nginx/postgresql
    hosts would report as vulnerable and never clear.

    An unparseable line fails the whole read (returns []) instead of being
    skipped. The server replaces a host's package set with whatever arrives and
    deletes the findings that no longer match, so a silently short list resolves
    live vulnerabilities; an empty return is read by packages_sync as "no data"
    and skips the send, which costs a scan but never a false all-clear.

    The cost of that choice, stated plainly: ONE broken header freezes this
    host's inventory at its last good state until the read parses again. That
    is deliberate -- stale-but-honest beats a manufactured all-clear -- but it
    is only safe while someone can SEE the host went quiet. The server stores
    last_packages_received_at; surfacing it is tracked in TODOS.md.
    """
    # LC_ALL=C: the parser matches rpm's "(none)" sentinel byte-for-byte.
    # get_clean_env() already pins LC_ALL=C for every child (#172); pinned again
    # here so this reader does not rest on a shared helper's default, since a
    # translated sentinel would fail EVERY no-epoch line, i.e. every package.
    env = get_clean_env()
    env["LC_ALL"] = "C"
    result = subprocess.run(
        ["rpm", "-qa", "--queryformat", _RPM_QUERYFORMAT],
        capture_output=True,
        text=True,
        timeout=30,
        env=env,
    )
    if result.returncode != 0:
        # Bounded for the same reason as the unparseable-line message below:
        # rpm against a corrupt Berkeley DB can print one error line PER
        # package, and this string rides the next tick's telemetry payload.
        # !r for the same reason as its dpkg twin: truncation bounds the size,
        # repr bounds the CONTENT, and rpm quotes package names back in its
        # own error text.
        log(f"rpm failed: {result.stderr[:_LOG_LINE_CHARS]!r}", "error")
        return []
    packages = {}
    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        parsed = _parse_rpm_line(line)
        if parsed is None:
            # Truncated, and !r-quoted: this message is captured by
            # debug.start_log_capture into _telemetry["packages_sync"]["errors"]
            # and SHIPPED in the next tick's payload, so an unbounded line from
            # a corrupt rpmdb would bloat the metrics POST, and a crafted
            # package name could smuggle control characters into the logs.
            log(
                "rpm returned an unparseable line, discarding read: "
                f"{line[:_LOG_LINE_CHARS]!r}",
                "error",
            )
            return []
        name, version = parsed
        if name in _RPM_PSEUDO_PACKAGES:
            continue
        # The same NEVR twice is a multiarch install (glibc.i686 + glibc.x86_64)
        # and the payload carries no arch, so the two rows are one package.
        # Genuinely different versions of one name (several kernels) keep their
        # own rows -- an old vulnerable kernel still installed is still a finding.
        packages[(name, version)] = {"name": name, "version": version}
    return list(packages.values())


def _get_packages_apk():
    """Get installed packages via apk."""
    result = subprocess.run(
        ["apk", "list", "--installed"],
        capture_output=True,
        text=True,
        timeout=30,
        env=get_clean_env(),
    )
    if result.returncode != 0:
        log(f"apk list failed: {result.stderr}", "error")
        return []
    packages = []
    for line in result.stdout.strip().split("\n"):
        if not line:
            continue
        # Format: name-version-release arch {origin} (license)
        # e.g. "musl-1.2.4-r2 x86_64 {musl} (MIT)"
        parts = line.split(" ", 1)
        pkg_str = parts[0]
        # Split name from version: last two hyphens separate version-release
        # e.g. "musl-1.2.4-r2" -> name="musl", version="1.2.4-r2"
        segments = pkg_str.rsplit("-", 2)
        if len(segments) == 3:
            name = segments[0]
            version = segments[1] + "-" + segments[2]
            packages.append({"name": name, "version": version})
        elif len(segments) == 2:
            packages.append({"name": segments[0], "version": segments[1]})
    return packages


def _get_packages_pacman():
    """Get installed packages via pacman."""
    result = subprocess.run(
        ["pacman", "-Q"],
        capture_output=True,
        text=True,
        timeout=30,
        env=get_clean_env(),
    )
    if result.returncode != 0:
        log(f"pacman failed: {result.stderr}", "error")
        return []
    packages = []
    for line in result.stdout.strip().split("\n"):
        if " " in line:
            name, version = line.split(" ", 1)
            packages.append({"name": name, "version": version})
    return packages


def _get_packages_synopkg():
    """Get installed packages via Synology synopkg."""
    result = subprocess.run(
        ["synopkg", "list"],
        capture_output=True,
        text=True,
        timeout=30,
        env=get_clean_env(),
    )
    if result.returncode != 0:
        log(f"synopkg list failed: {result.stderr}", "error")
        return []
    packages = []
    for line in result.stdout.strip().split("\n"):
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2:
            packages.append({"name": parts[0], "version": parts[1]})
    return packages


def _get_packages_windows_registry():
    """Read installed programs from the Windows Uninstall registry keys.

    Reads both the 64-bit view (HKLM\\SOFTWARE\\...) and the 32-bit redirect
    view (HKLM\\SOFTWARE\\WOW6432Node\\...) so 32-bit apps on 64-bit Windows
    are not missed. Entries with no DisplayName (typically system updates and
    hidden components) are skipped.
    """
    try:
        import winreg  # type: ignore[import-not-found]
    except ImportError:
        return []

    packages = []
    uninstall_paths = (
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    )
    for subkey_path in uninstall_paths:
        try:
            root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey_path)  # type: ignore[attr-defined]
        except OSError:
            continue
        try:
            i = 0
            while True:
                try:
                    sub_name = winreg.EnumKey(root, i)  # type: ignore[attr-defined]
                except OSError:
                    break
                i += 1
                try:
                    sub = winreg.OpenKey(root, sub_name)  # type: ignore[attr-defined]
                except OSError:
                    continue
                try:
                    try:
                        name = winreg.QueryValueEx(sub, "DisplayName")[0]  # type: ignore[attr-defined]
                    except OSError:
                        continue
                    if not name:
                        continue
                    try:
                        version = winreg.QueryValueEx(sub, "DisplayVersion")[0]  # type: ignore[attr-defined]
                    except OSError:
                        version = ""
                    packages.append({"name": str(name), "version": str(version or "")})
                finally:
                    winreg.CloseKey(sub)  # type: ignore[attr-defined]
        finally:
            winreg.CloseKey(root)  # type: ignore[attr-defined]
    return packages


@debug("get_installed_packages")
def get_installed_packages():
    """Detect the package source and return a sorted list of installed packages."""
    try:
        if is_windows():
            packages = _get_packages_windows_registry()
        elif shutil.which("dpkg-query"):
            packages = _get_packages_dpkg()
        elif shutil.which("rpm"):
            packages = _get_packages_rpm()
        elif shutil.which("apk"):
            packages = _get_packages_apk()
        elif shutil.which("pacman"):
            packages = _get_packages_pacman()
        elif shutil.which("synopkg"):
            packages = _get_packages_synopkg()
        else:
            log("No supported package manager found", "debug")
            return []
        # Sort on (name, version), not name alone: rpm -qa does not order its
        # output, so a name that appears more than once (several kernels) would
        # otherwise keep rpm's order and flap the delta hash after a dnf
        # transaction reorders the db, re-sending an unchanged package set.
        return sorted(packages, key=lambda p: (p["name"], p["version"]))
    except subprocess.TimeoutExpired:
        log("Package collection timed out", "error")
        return []
    except Exception as e:
        log(f"Error collecting packages: {e}", "error")
        return []


def _hash_line(package):
    """One package's line: `name=version`, then `\tsource_name=source_version`
    when the package carries its source identity (#3251), then a newline."""
    line = f"{package['name']}={package['version']}"
    if "source_name" in package and "source_version" in package:
        line += f"\t{package['source_name']}={package['source_version']}"
    return line + "\n"


def get_packages_hash(packages):
    """Compute SHA256 hash of package list for delta optimization.

    The server recomputes it from the payload it stored
    (Osv::FamilyRescan.agent_packages_hash_sql) to prove a host's inventory
    current, so the formula is a contract: sha256 (lowercase hex) of the UTF-8
    lines in the payload's order. A package without a source pair hashes as it
    did before #3251, so an older agent's inventory and this one's agree
    wherever no binary is versioned unlike its source.
    """
    content = "".join(_hash_line(p) for p in packages)
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def _packages_with_hash():
    """(packages, hash) for the current package set; ([], None) on a failed or
    empty read. The tuple is what the TTL cache stores, so the hash is computed
    once per refresh instead of once per tick."""
    packages = get_installed_packages()
    if not packages:
        return [], None
    return packages, get_packages_hash(packages)


def _refresh_token(packages_config):
    """The server's pending refresh token, or None.

    Only the contract's shape is read: a non-empty ASCII str of at most
    REFRESH_TOKEN_MAX_CHARS characters. Anything else (None, a number, a list,
    "", an over-long or non-ASCII string) is no request, never an exception,
    and is never echoed back to the server."""
    token = packages_config.get("refresh")
    if token is None:
        return None
    if (
        not isinstance(token, str)
        or not token
        or len(token) > REFRESH_TOKEN_MAX_CHARS
        or not token.isascii()
    ):
        log("Packages synchronization: refresh token ignored (malformed)", "debug")
        return None
    return token


def packages_sync(config, send_packages_fn):
    """Sync installed packages if backend requests it via packages.scan."""
    packages_config = config.get("packages")
    if not isinstance(packages_config, dict):
        return
    if not packages_config.get("scan"):
        return

    token = _refresh_token(packages_config)
    if token is not None and token == _refresh["completed"]:
        token = None
    # A pending token whose fresh read is not the cached one: read now.
    force = token is not None and token != _refresh["read_for"]
    if force:
        log("Packages synchronization: the server asked for a fresh read", "info")

    distro = get_distro()
    packages, packages_hash = _packages_cache.get_or_compute(
        "packages",
        PACKAGES_REFRESH_INTERVAL,
        _packages_with_hash,
        # Never cache a failed/empty read: an empty list would suppress
        # re-reads for the whole TTL and delay recovery after a transient
        # package-manager error.
        store_if=lambda value: value[1] is not None,
        force=force,
    )
    if not packages:
        log("Packages synchronization: no packages found", "debug")
        return
    if force:
        _refresh["read_for"] = token
    if token is None and packages_hash == packages_config.get("last_package_hash"):
        log("Packages synchronization: packages unchanged, skipping", "debug")
        return

    packages_data = {
        "distro": distro,
        "packages_hash": packages_hash,
        "packages": packages,
    }
    if token is not None:
        packages_data["refresh"] = token

    if dry_run():
        log(
            f"Packages synchronization (dry-run): {json.dumps(packages_data, indent=2)}",
            "debug",
        )
        return

    response = send_packages_fn(packages_data)
    if response is not None:
        log("Packages synchronization sent successfully", "info")
        if token is not None:
            _refresh["completed"] = token
    else:
        log("Packages synchronization failed, will retry", "error")
