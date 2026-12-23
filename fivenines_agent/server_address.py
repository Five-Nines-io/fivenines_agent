"""The Fivenines server this agent talks to, and the authorities it trusts.

Two settings of the agent's environment (or `.env`), both for a customer who
runs Fivenines on their own machine:

- API_URL: `host`, `host:port` or `https://host[:port][/]`, where host is a
  name or an IP address (IPv6 in brackets before a port). Plain http is for
  this machine only (localhost, a loopback address): every request carries the
  host's token.
- API_CA_FILE: the absolute path of a file with the customer's own
  certificate authority, PEM (one or more) or DER.

A value that cannot be used is a SettingError, whose message says what to
write. __main__.start() checks both before the agent sends anything: a bad
address never falls back to fivenines.io, which would hand it the customer's
token, and a bad file never falls back to a connection checked by less than
what was asked for. The same goes for a line of `.env` that names one of them
and that python-dotenv skipped (`API_URL: mon.corp`).

Without API_URL the agent talks to fivenines.io, found through DNS and
checked against the bundled certifi list alone: API_CA_FILE is then ignored,
with a warning, and none of the rest runs.
"""

import codecs
import getpass
import io
import ipaddress
import os
import re
import socket
import ssl
import stat
import threading
import time
import unicodedata
from typing import NamedTuple

from dotenv import load_dotenv
from dotenv.main import DotEnv
from dotenv.parser import parse_stream

from fivenines_agent.bounded import WorkerTimeout, call_bounded
from fivenines_agent.debug import log
from fivenines_agent.env import api_url, is_windows
from fivenines_agent.scrub import log_safe


class SettingError(ValueError):
    """API_URL or API_CA_FILE cannot be used; the message is the operator's."""


class ServerAddress(NamedTuple):
    """Where API_URL points. *host* is bare: an IPv6 address has no brackets."""

    host: str
    port: int
    tls: bool

    def __str__(self):
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{'https' if self.tls else 'http'}://{host}:{self.port}"


EXPECTED = "expected host, host:port or https://host:port"

# A DNS name, or one of /etc/hosts: labels of letters, digits, `-` and `_`
# (no DNS host name has one, but Windows and /etc/hosts do).
_LABEL = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?")
_NAME_CATEGORIES = ("Lu", "Ll", "Lt", "Lm", "Lo", "Mn", "Mc", "Nd")
_PORT = re.compile(r"[0-9]{1,5}")
_SCHEME = re.compile(r"(?i)([a-z][a-z0-9+.-]*)://")
# A last label that makes the system resolver read an address (inet_aton).
_NUMBER = re.compile(r"[0-9]+|0[xX][0-9a-fA-F]*")
# The longest API_URL read; a DNS name has at most 253 characters.
MAX_ADDRESS_CHARS = 300
# A refused API_URL that is only scheme, host and port: the one kind shown.
_SHOWN = re.compile(
    rf"(?i:https?://)?{_LABEL.pattern}(?:\.{_LABEL.pattern})*(?::[0-9]{{1,5}})?/?"
)
MAX_SHOWN_CHARS = 253


def _ip(host):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _refuse(value, why):
    # This line goes to the log. Anything beside a scheme, a host and a port (a
    # path, a query, a user name, a word for a port) can be a secret: the value
    # is then left out whole.
    plain = len(value) <= MAX_SHOWN_CHARS and _SHOWN.fullmatch(value)
    shown = f" '{log_safe(value)}'" if plain else ""
    raise SettingError(f"API_URL{shown} {why}; {EXPECTED}")


def _split_port(value, rest):
    """(host, port text or None) of *rest*, API_URL without scheme or slash."""
    if rest.startswith("["):
        host, bracket, after = rest[1:].partition("]")
        parsed = _ip(host)
        if not bracket or parsed is None or parsed.version != 6:
            _refuse(value, "has brackets around something else than an IPv6 address")
        if after and not after.startswith(":"):
            _refuse(value, "is not an address")
        return host, after[1:] if after else None
    if rest.count(":") > 1:
        # An IPv6 address alone; one with a port needs its brackets.
        if _ip(rest) is None:
            _refuse(value, "is not an address (an IPv6 address goes in brackets)")
        return rest, None
    host, colon, port = rest.partition(":")
    return host, port if colon else None


def _check_name(value, host):
    """*host*, a name, as DNS spells it (an international one in ASCII)."""
    host = host.removesuffix(".")
    if not host.isascii():
        # Letters (with their marks) and digits: not the curly quotes of a
        # value pasted from a document.
        if not all(
            char.isascii() or unicodedata.category(char) in _NAME_CATEGORIES
            for char in host
        ):
            _refuse(value, "has a host name that cannot be read")
        try:
            host = host.lower()
            encoded = host.encode("idna")
            # This codec (IDNA 2003) turns a few letters into others: the
            # German sharp s into `ss`, which can be somebody else's name.
            if encoded.decode("idna") != host:
                _refuse(value, "needs its host name in its xn-- form")
            host = encoded.decode("ascii")
        except UnicodeError:
            _refuse(value, "has a host name that cannot be read")
    labels = host.split(".")
    if len(host) > 253 or not all(_LABEL.fullmatch(label) for label in labels):
        _refuse(value, "has a host name that cannot be read")
    # The system resolver reads 10.1, 010.0.0.5 or 2130706433 as an address
    # (inet_aton), and 10.0.0.256 is a typo: no name ends with a number.
    if _NUMBER.fullmatch(labels[-1]):
        _refuse(value, "is not a valid IP address")
    return host


def parse_address(value):
    """The ServerAddress an API_URL names; SettingError when it names none."""
    value = value.strip()
    if not value:
        raise SettingError(f"API_URL is empty; {EXPECTED}")
    if len(value) > MAX_ADDRESS_CHARS:
        _refuse(value, "is too long")
    scheme = None
    match = _SCHEME.match(value)
    rest = value
    if match:
        scheme, rest = match.group(1).lower(), _SCHEME.sub("", value, count=1)
        if scheme not in ("http", "https"):
            _refuse(value, "is not an https address")
    if "@" in rest:
        _refuse(value, "must not hold a user name or a password")
    rest = rest.removesuffix("/")
    if any(char in rest for char in "/?#\\"):
        _refuse(value, "must not hold a path")
    host, port_text = _split_port(value, rest)
    address = _ip(host)
    if address is None:
        host = _check_name(value, host)
        loopback = host.lower() == "localhost"
    elif "%" in host:
        _refuse(value, "must not hold a network interface")
    else:
        loopback = address.is_loopback
    if scheme == "http" and not loopback:
        _refuse(value, "asks for plain http, allowed for this machine only")
    # Without a scheme only the name `localhost` means plain http, as before.
    tls = scheme == "https" or (scheme is None and host.lower() != "localhost")
    port = 443 if tls else 80
    if port_text is not None:
        if not _PORT.fullmatch(port_text) or not 1 <= int(port_text) <= 65535:
            _refuse(value, "has a port that is not between 1 and 65535")
        port = int(port_text)
    return ServerAddress(host, port, tls)


def custom_server():
    """True when API_URL is set, even empty: this is not fivenines.io's agent."""
    return "API_URL" in os.environ


# --- The authorities ----------------------------------------------------------

# Where the systems keep their list, the one their own tools read: Debian,
# Ubuntu, Alpine, Arch, UNRAID; RHEL, CentOS, Amazon; openSUSE; a RHEL family
# that no longer ships the second; Alpine without the ca-certificates package.
# The bundled OpenSSL looks where the build machine keeps its own, so the
# paths are named here.
SYSTEM_CA_FILES = (
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
)
# The stores CPython reads for its own default context.
WINDOWS_STORES = ("ROOT", "CA")

# A larger API_CA_FILE is not one (the whole public list is 300 KB).
CA_FILE_MAX_BYTES = 4 * 1024 * 1024

_PEM_BLOCK = re.compile(
    rb"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----"
)
# The first or last line of something else in the file (a key, a CRL).
_PEM_OTHER = re.compile(rb"-----(BEGIN|END) (?!.*CERTIFICATE)[A-Z0-9 ]+-----")

# X509_V_ERR_*: a self-signed certificate (alone, in the chain), an issuer
# that is not known (18 to 21).
_UNKNOWN_AUTHORITY = (18, 19, 20, 21)


def ca_file():
    """API_CA_FILE, or None when it is unset or empty."""
    return os.environ.get("API_CA_FILE", "").strip() or None


def _read_ca_file(path):
    """The bytes of *path*, a regular file (open() on a FIFO never returns)."""
    if not os.path.isabs(path):
        raise SettingError(f"API_CA_FILE '{log_safe(path)}' is not an absolute path")
    try:
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(path, flags), "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                raise SettingError(f"API_CA_FILE '{log_safe(path)}' is not a file")
            data = f.read(CA_FILE_MAX_BYTES + 1)
    except OSError as e:
        raise SettingError(
            f"API_CA_FILE '{log_safe(path)}' cannot be read: "
            f"{log_safe(e.strerror or type(e).__name__)}"
        ) from None
    if len(data) > CA_FILE_MAX_BYTES:
        raise SettingError(f"API_CA_FILE '{log_safe(path)}' is too large")
    return data


def _damaged(rest):
    """True when *rest*, a certificate file without its whole certificates,
    still has a line that begins or ends one, or a piece of such a line."""
    if b"-----BEGIN CERTIFICATE-----" in rest or b"-----END CERTIFICATE-----" in rest:
        return True
    # Behind the byte order mark Windows PowerShell 5.1 writes, too.
    lines = [line.strip() for line in rest.removeprefix(codecs.BOM_UTF8).splitlines()]
    return any(
        line.startswith(b"-----")
        and line.strip(b"-")
        and not _PEM_OTHER.fullmatch(line)
        for line in lines
    )


def add_ca_file(context, path):
    """Trust the certificates of *path* too. SettingError unless every one of
    them could be loaded: a file cut short is refused, not half used."""
    data = _read_ca_file(path)
    blocks = _PEM_BLOCK.findall(data)
    rest = _PEM_BLOCK.sub(b"", data)
    # A NUL beside PEM is a certificate in another encoding: DER, or the UTF-16
    # Windows PowerShell 5.1 appends.
    if _damaged(rest) or (blocks and b"\0" in rest):
        raise SettingError(
            f"API_CA_FILE '{log_safe(path)}' has a certificate that is cut or damaged"
        )
    try:
        if blocks:
            for block in blocks:
                context.load_verify_locations(cadata=block.decode("ascii"))
        else:
            context.load_verify_locations(cadata=data)
    except (ssl.SSLError, ValueError):
        raise SettingError(
            f"API_CA_FILE '{log_safe(path)}' is not a certificate file (PEM or DER)"
        ) from None


def _add_windows_stores(context):
    """The machine's certificate stores, one certificate at a time: CPython's
    load_default_certs() loads each store whole, where one bad entry costs
    all of them."""
    for store in WINDOWS_STORES:
        # diff-guard-ok: typeshed declares enum_certificates for Windows alone
        entries = ssl.enum_certificates(store)  # type: ignore[attr-defined]
        for certificate, encoding, trust in entries:
            if encoding != "x509_asn":
                continue
            if trust is True or ssl.Purpose.SERVER_AUTH.oid in trust:
                try:
                    context.load_verify_locations(cadata=certificate)
                except ssl.SSLError:
                    log(f"Skipping a certificate of the {store} store", "debug")


def add_system_store(context):
    """Trust the system's list too. What cannot be read is left out, with a
    line: the server is still checked, by a shorter list."""
    try:
        if is_windows():
            _add_windows_stores(context)
            return
        for path in SYSTEM_CA_FILES:
            if os.path.isfile(path):
                context.load_verify_locations(cafile=path)
                return
    except (OSError, ValueError) as e:
        log(f"The system's certificate list cannot be read: {log_safe(e)}", "error")


def add_authorities(context):
    """Add to *context*, which trusts the bundled list, the system's list and
    API_CA_FILE, when API_URL names another server. Only ever adds a trusted
    certificate: how the server is checked never changes."""
    if not custom_server():
        return
    add_system_store(context)
    path = ca_file()
    if path is not None:
        add_ca_file(context, path)


def certificate_hint(error):
    """What to add to the log line of *error* when the server's certificate
    comes from an authority this agent does not know, else an empty string.
    For a customer's own server: fivenines.io's is not theirs to add."""
    if (
        custom_server()
        and isinstance(error, ssl.SSLCertVerificationError)
        and error.verify_code in _UNKNOWN_AUTHORITY
    ):
        return (
            " (add your certificate authority to this system's list, or name "
            "its file in API_CA_FILE, then restart the agent)"
        )
    return ""


# --- Its address --------------------------------------------------------------

# How long one lookup by the system resolver may take, and all of a name's
# lookups: DNS gets what the system's left of the 10 s it takes at most alone
# (5 s a family), so a send's ladder keeps its bound.
SYSTEM_LOOKUP_TIMEOUT = 5.0
RESOLUTION_BUDGET = 10.0

# The lookups abandoned at their deadline: no other starts while one runs, so
# there are never more of them than threads that connected at the same time.
_lookup_lock = threading.Lock()
_stalled_lookups: list = []


def system_lookup(host):
    """{family: address}, the first address of each family the system resolver
    gives *host*; empty when it gives none, or none in time.

    It reads /etc/hosts, which dnspython does not, and comes first for that
    reason: on a closed network with no DNS server, asking DNS first would
    cost its whole timeout at every connection. getaddrinfo() has no timeout,
    hence the worker. The caller asks DNS when nothing comes back: glibc
    before 2.26 (CentOS 7) never reads resolv.conf again, so an agent started
    before the network would otherwise never find a name.
    """
    with _lookup_lock:
        _stalled_lookups[:] = [w for w in _stalled_lookups if w.is_alive()]
        if _stalled_lookups:
            return {}
    addresses: dict = {}
    try:
        answers = call_bounded(
            lambda: socket.getaddrinfo(host, None, type=socket.SOCK_STREAM),
            SYSTEM_LOOKUP_TIMEOUT,
            name="server-lookup",
        )
    except WorkerTimeout as e:
        with _lookup_lock:
            _stalled_lookups.append(e.worker)
        log(f"The system resolver gave no answer for {host} in time", "debug")
        return {}
    except (OSError, RuntimeError, UnicodeError) as e:
        # RuntimeError: no thread could start.
        log(f"The system resolver does not know {host}: {e}", "debug")
        return {}
    for family, _, _, _, sockaddr in answers:
        addresses.setdefault(family, sockaddr[0])
    return addresses


def known_addresses(server):
    """({family: address} or None, seconds DNS may take per family): where
    *server* is, None when DNS must say (always without API_URL)."""
    address = _ip(server.host)
    if address is not None:
        family = socket.AF_INET if address.version == 4 else socket.AF_INET6
        return {family: server.host}, None
    if not custom_server():
        return None, None
    started = time.monotonic()
    addresses = system_lookup(server.host)
    left = RESOLUTION_BUDGET - (time.monotonic() - started)
    return addresses or None, left / 2


# --- At start -----------------------------------------------------------------

_SETTINGS = ("API_URL", "API_CA_FILE")
# The operator's veto on reading other servers (node_exporters.py). `.env` is
# searched for it as it is for the two settings: python-dotenv would lose it.
NODE_EXPORTER_SWITCH = "NODE_EXPORTER_TARGETS"
_BOM = "\ufeff"


def _lines_naming(names, mark=""):
    """One of *names* at the start of a line, whatever python-dotenv made of the
    line: it can be hidden by an open quote of the key before it, or be in quotes
    whole. Not a longer name in quotes (`'API_URL:old'=x`), which is another one."""
    return re.compile(
        rf"""^[^\S\n]*(?P<mark>{mark})(?:(?<=\ufeff)[^\S\n]*)?(?:export[^\S\n]+)?
        (?!(?P<quote>['"])(?!(?:{names})(?P=quote))
           (?:(?!(?P=quote))[^\n])*(?P=quote)[^\S\n]*=)
        ['"]?(?P<name>{names})['"]?(?=[\s=:]|\Z)(?P<assigned>[^\S\n]*[=:])?""",
        re.MULTILINE | re.IGNORECASE | re.VERBOSE,
    )


_ENV_LINE = _lines_naming("|".join(_SETTINGS))
_SWITCH_LINE = _lines_naming(NODE_EXPORTER_SWITCH, f"{_BOM}*")
# The values of PYTHON_DOTENV_DISABLED for which python-dotenv reads no file.
_DISABLED = ("1", "true", "t", "yes", "y")

# Set by load_env_file() for check_settings(): the settings `.env` names
# without a value the agent can read.
_unread: list = []


def _setting(name):
    """The setting an environment variable *name* is, or None (Windows reads
    these names in any case)."""
    name = name.upper() if is_windows() else name
    return name if name in _SETTINGS else None


def _switch(name):
    """*name* as it is written when it is the switch, a byte order mark in front
    of it or not, else None."""
    bare = name.lstrip(_BOM)
    bare = bare.upper() if is_windows() else bare
    return name if bare == NODE_EXPORTER_SWITCH else None


def is_yes(value):
    """Whether the switch leaves the reads on: an empty value or a plain yes.
    Somebody who wrote another word there wanted them off."""
    return value.strip().lower() in ("", "1", "true", "on", "yes")


def _stop_without_env(path):
    """End the process: a `.env` this account may not read can name the
    server the agent reports to, and going on would send the token to
    fivenines.io."""
    try:
        account = getpass.getuser()
    except Exception:
        # Python 3.13 raises OSError, earlier ones what they met.
        account = "unknown"
    log(
        f"The agent cannot read {path}: the account it runs as, "
        f"{log_safe(account)}, has no right to. It stops, because that file can "
        "name the server it reports to. Give this account the right to read it.",
        "critical",
    )
    raise SystemExit(1)


def _read_env_file(path):
    """The text of `.env` as load_dotenv() reads it, or None. Ends the process
    when the account may not read it."""
    try:
        if not os.path.isfile(path):
            try:
                if not stat.S_ISFIFO(os.stat(path).st_mode):
                    return None
            except PermissionError:
                raise
            except OSError:
                if os.path.islink(path):
                    log(
                        f"The agent's .env links to a file it cannot see: {path}",
                        "error",
                    )
                return None
        with open(path, encoding="utf-8") as f:
            return f.read()
    except PermissionError:
        _stop_without_env(path)


def _named(text, lines, known):
    """{name: True when the last statement of *text* that names it gives it a
    value}, for each name *known* takes, as it returns it."""
    named = {}
    for statement in parse_stream(io.StringIO(text)):
        for line in lines.finditer(statement.original.string):
            # Inside the value of another key, text can start with the name:
            # only an assignment is one there.
            if statement.value is not None and not line["assigned"]:
                continue
            if known(line["mark"] + line["name"]):
                named[known(line["mark"] + line["name"])] = False
        if known(statement.key or ""):
            named[known(statement.key)] = statement.value is not None
    return named


def _switch_in(text):
    """What *text* gives the switch, None when it does not name it. The last
    value of each spelling counts (a mark is in the middle of two files put end
    to end, and Windows reads a name in any case); one that is not a yes, or a
    line without a value the agent can read, is a veto over the others."""
    named = _named(text, _SWITCH_LINE, _switch)
    if not named:
        return None
    values = DotEnv(None, stream=io.StringIO(text), override=False).dict()
    said = [values[name] if read else "unreadable" for name, read in named.items()]
    return next((value for value in said if not is_yes(value)), said[-1])


def load_env_file(path):
    """load_dotenv(path), from one read of the file, for every variable but
    API_URL and API_CA_FILE when it starts with the byte order mark Windows
    PowerShell 5.1 writes: python-dotenv takes the mark for a part of the first
    name, which hides an API_URL there. For fivenines.io's own agents nothing
    changes, that first name included, but for NODE_EXPORTER_TARGETS, which
    _switch_in() reads.

    A line that names one of the two and gives no value is kept for
    check_settings(): the agent would report to fivenines.io with the
    customer's token."""
    if os.environ.get("PYTHON_DOTENV_DISABLED", "").casefold() in _DISABLED:
        return
    text = _read_env_file(path)
    if text is None:
        return
    given = {name for name in _SETTINGS if name in os.environ}
    bare = text.removeprefix(_BOM)
    named = _named(bare, _ENV_LINE, _setting)
    switch = None if NODE_EXPORTER_SWITCH in os.environ else _switch_in(bare)
    # Resolved before anything is loaded, as load_dotenv() does: a `${NAME}`
    # is the environment's first, then the file's.
    values = {}
    if named and bare != text:
        values = DotEnv(None, stream=io.StringIO(bare), override=False).dict()
    load_dotenv(stream=io.StringIO(text))
    for name, value in values.items():
        setting = _setting(name)
        if setting and setting not in given and value is not None:
            os.environ[setting] = value
    if switch is not None:
        os.environ[NODE_EXPORTER_SWITCH] = switch
    _unread[:] = [
        name for name in _SETTINGS if named.get(name) is False and name not in given
    ]


def check_settings():
    """Raise SettingError when API_URL or API_CA_FILE cannot be used; say
    where the agent reports when API_URL is set."""
    if "API_URL" in _unread or (_unread and custom_server()):
        # What the line holds is not shown: it can be a password.
        raise SettingError(
            f"The agent's .env names {_unread[0]} without a value the agent "
            f"can read; write {_unread[0]}=value"
        )
    path = ca_file()
    if not custom_server():
        if path is not None:
            log(
                "API_CA_FILE is ignored: it goes with API_URL, which is not set", "warn"
            )
        return
    server = parse_address(api_url())
    log(f"Reporting to {server} (API_URL)", "info")
    if path is not None:
        add_ca_file(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT), path)
