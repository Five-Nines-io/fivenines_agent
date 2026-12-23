"""The free texts that may leave the cluster (contract, 3.4, 4.4 and 4.6).

problem.message and warnings.message, each for a closed list of reasons, and
the images: Kubernetes takes any text as one. They lose what a URL carries
beside its address, and long tokens, before they are cut.
"""

import re
from urllib.parse import quote, unquote

from fivenines_agent.cluster.values import STRING_MAX, clean
from fivenines_agent.logs import redact

MESSAGE_MAX = 300

# What is read of a text before any pattern runs on it. An image has no other
# limit than its object's own.
_READ_MAX = 2000
# How many user names, passwords and parts of them are looked for in the rest of
# a text. An error has a few; each one more is looked for at every place.
_NAMES_MAX = 60
# And in characters: Python keeps the last 512 patterns it made.
_NAMES_LENGTH_MAX = 1000

_REDACTED = "[REDACTED]"
# What quotes a volume's mountOptions, which can hold a password:
# "Mounting command:", "Mounting arguments:" and "Unmounting arguments:", up to
# the last "Output:", since the arguments could hold one; and "options:(...)" of
# a disk that could not be formatted.
_MOUNT_RE = re.compile(r"(?:Unm|[Mm])ounting\s+(?:command|arguments):")
_OUTPUT = "Output:"
_OPTIONS_RE = re.compile(r"\boptions:\(.*?(?:(?=\serrcode:\()|\Z)", re.DOTALL)
# What repeats a part of an address once more, without the rest of it.
_REPEATED_RE = re.compile(
    r"(?:(repository name \().*(\) must be )"
    r"|(invalid (?:port|URL escape|character) \\*\").*?(\\*\"))",
    re.DOTALL,
)
# A whole word that holds a label. Each word is looked at once, from its start:
# from each label in it, a long one would cost the square of its length.
_LABELLED = (
    r"(?<![\w.-])(?=[\w.-]*?(?:pass|pwd|secret|token|credential|authorization"
    r"|(?:api|access|private|client)[_.-]?key))[\w.-]*+"
)
# Between two words of a command, quoted or not.
_NEXT = r"""(?:\\*["'],?\s*|\s+)"""
# What comes before a password: "password=", "password: " before a quote,
# "--password ", the setting of an iSCSI session ("...password -v "), and a key
# of a JSON text whose value is quoted too, those of a registry's credentials
# included: 'secret "x-token": not found' names a secret and holds none.
_ASSIGNED_RE = re.compile(
    rf"({_LABELLED}\s*(?:=\s*|:\s+|:(?=\\*[\"']))"
    rf"|(?=-){_LABELLED}{_NEXT}"
    rf"""|{_LABELLED}{_NEXT}(?:\\*["'])?(?:-v|--value)(?:=|{_NEXT})"""
    rf"|(?:{_LABELLED}|\"(?:auth|identitytoken|registrytoken))"
    r"\\*\"\s*:\s*(?=\\*\"))"
    # What can come before a credential. It goes too: it can be the password.
    r"(?:(?:bearer|basic|digest|negotiate|ntlm)\s+)*",
    re.IGNORECASE,
)
# Not an apostrophe.
_OPENING_RE = re.compile(r"""\\*"|(?<!\w)\\*'""")
_MARK_RE = re.compile(r"""\\*["']""")
# A JSON text or a list, as Go prints them too: "{", "[", "&{", "map[".
_STRUCTURE_RE = re.compile(r"&?\w*[{\[]")
_UNTIL_BLANK_RE = re.compile(r"\S*")
# The quote that ends a value does not end it when this follows: a key has its
# value there. Nor when this comes before it: it opens the value of that label,
# or the value of that flag is the next word ("--password", "value").
_GOES_ON_RE = re.compile(r"\s*:\s*\\*\"|\w")
_LABEL_LAST_RE = re.compile(
    rf"{_LABELLED}(?:\s*[=:]\s*|\s+(?:-v\s+)?)\Z|(?=-){_LABELLED}\Z", re.IGNORECASE
)
# Go's %q, or what is left of one in a text cut short.
_QUOTED_RE = re.compile(r'"((?:[^"\\]|\\.)*)("|\\?\Z)')
_WORD_RE = re.compile(r"[^\s\"]+")
# Half a character: JSON can spell one, and no address can be written with it.
_HALF_RE = re.compile("[\ud800-\udfff]")
_SCHEME_RE = re.compile(r"[^\w:]*[\w+.-]*")
_AUTHORITY_RE = re.compile(r"(\[[0-9A-Fa-f:.]+\]|[^:\[\]]*)(:[0-9]*)?")
_CLOSING = ":,;.)'`>"
# Not the "@" of an image named by its digest.
_USER_AT = re.compile(r"@(?!sha(?:256|512):[0-9a-f]{64,128}(?![0-9A-Za-z]))")

# An ordinary image: its digest is no token.
_IMAGE_RE = re.compile(
    r"[A-Za-z0-9._-]+(:[0-9]+)?(/[A-Za-z0-9._-]+)*(:[A-Za-z0-9._-]+)?"
    r"(@sha(256|512):[0-9a-f]{64,128})?"
)
# A commit's id, as a tag: it reads as a token, and says which version runs.
_COMMIT_RE = re.compile(r"(?<![0-9A-Za-z])[0-9a-f]{40}([0-9a-f]{24})?(?![0-9A-Za-z])")

# What the kubelet says of a container it cannot configure, when it names an
# object and not what the container holds: another of its texts quotes the path
# it made from an environment variable.
_CONFIG_RE = re.compile(
    r"(secret|configmap)s? \"[^\"]*\" not found"
    r"|couldn't find key [^ ]+ in (Secret|ConfigMap) "
    r"|container has runAsNonRoot and "
    r"|container's runAsUser breaks non-root policy "
)

# The tokens that say what they are, by what services put before them. Long
# enough each that no name of an image reads as one.
_TOKEN_RE = re.compile(
    r"(?<![0-9A-Za-z])(?:"
    # GitHub; what follows a dot is a part of the longest ones.
    r"gh[oprsu]_[0-9A-Za-z_]{30,}[\w.-]*|github_pat_[0-9A-Za-z_]{30,}"
    # GitLab; "glagent-kubernetes-controller-RC1" names an image.
    r"|gl(?:pat|oas|dt|rtr?|cbt|ptt|ft|imt|soat|ffct)-[\w.-]{20,}"
    r"|glagent-(?![\w-]{10}[0-9a-f]{40})[\w-]{50}(?![\w-])"
    r"|dckr_[op]at_[\w-]{20,}"  # Docker Hub
    r"|xox[a-z]-(?=[0-9])(?:[0-9A-Za-z]{1,19}-){1,4}[0-9A-Za-z]{20,}[\w.-]*"  # Slack
    # Slack too; "xapp-controller" names an image, and "xapp-2026-12-23" a
    # version, with a commit's id behind it or not.
    r"|xapp-[0-9]-[0-9A-Z]+-[0-9]+-[0-9A-Za-z]{20,}"
    r"|npm_[0-9A-Za-z]{30,}|pypi-AgE[\w-]{30,}"
    r"|[rs]k_(?:live|test)_[0-9A-Za-z]{16,}|whsec_[0-9A-Za-z+/=]{20,}"  # Stripe
    r"|sk-(?:ant|proj|svcacct|admin|or)-[\w-]{30,}|hf_[0-9A-Za-z]{30,}"  # Models
    r"|hv[bsr]\.[\w-]{20,}"  # Vault
    r"|do[opr]_v1_[0-9a-f]{40,}"  # DigitalOcean
    r"|shp(?:at|ca|pa|ss)_[0-9A-Fa-f]{32,}"  # Shopify
    r"|gl(?:sa|c)_[\w+/=]{32,}"  # Grafana
    r"|AIza[\w-]{35}|ya29\.[\w-]{20,}"  # Google
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}"  # AWS
    r"|SG\.[\w-]{16,}\.[\w-]{16,}"  # SendGrid
    r")"
)

PULL_FAILED = "Failed to pull image "
_WARNING_REASONS = frozenset(
    {
        "FailedScheduling",
        "ErrImageNeverPull",
        "InspectFailed",
        "FailedMount",
        "FailedAttachVolume",
        "FailedMapVolume",
        "FailedBinding",
        "ProvisioningFailed",
    }
)


def _user_end(text):
    """Where the last "@" of `text` that is not a digest's ends; 0 when there
    is none."""
    return max((at.end() for at in _USER_AT.finditer(text)), default=0)


def _unnamed(text):
    """An address without a scheme, and without its user, password, query and
    fragment."""
    end = _user_end(text)
    if re.search(r"[?#]", text[:end]):
        # A query with an "@", or a password with a "?".
        return _REDACTED
    left = f"{_REDACTED}@{text[end:]}" if end else text
    return re.split(r"[?#]", left, maxsplit=1)[0]


def _bare(address):
    """`address` without what it carries beside it: user, password, query,
    fragment. Where they cannot be told from the rest, all of it goes."""
    scheme, separator, rest = address.partition("://")
    if not separator or re.search(r"[?#]", scheme):
        return _unnamed(address)
    if _user_end(address) and not _SCHEME_RE.fullmatch(scheme):
        # "://" can stand in a password.
        return _REDACTED
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    tail = rest.removeprefix(authority)
    authority = authority.rpartition("@")[2]
    known = _AUTHORITY_RE.fullmatch(authority.rstrip(_CLOSING))
    if _user_end(tail) or not known:
        return f"{scheme}://{_REDACTED}"
    return f"{scheme}://{authority}{re.split(r'[?#]', tail, maxsplit=1)[0]}"


def _quoted(match):
    """What stands between quotes. A password or a query can hold a blank or a
    quote: it then ends at its "@", or with the quoted text."""
    split = re.search(r"[\s\"]", match[1])
    return f'"{_unnamed(match[1]) if split else match[1]}{match[2]}'


def _open_quote(text, end, begin=0, opened=None):
    """The match of the quote that is open at `end`, its backslashes included;
    None when none is. `opened` is the one that was open at `begin`."""
    for found in _MARK_RE.finditer(text, begin, end):
        if opened is None:
            opened = _OPENING_RE.match(text, found.start())
        elif found[0] == opened[0]:
            opened = None
    return opened


def _closing(mark, text, start):
    """Where the next `mark` stands and where it ends, or the end of `text`.
    Behind one more backslash it is another one, inside the value."""
    found = re.compile(rf"(?<!\\){re.escape(mark)}").search(text, start)
    return found.span() if found else (len(text), len(text))


def _without_assigned(text):
    """`text` without what follows _ASSIGNED_RE, "," included: it
    can be part of it. A quoted one goes whole, and one inside a longer quoted
    text goes with the rest of that text. All that is left goes when nothing
    tells the quote that opens a value from the one that ends another text, and
    when a structure begins there."""
    kept, at, after = [], 0, 0
    seen, around = 0, None
    while label := _ASSIGNED_RE.search(text, after):
        start = label.end()
        if label.start() >= at:
            kept += [text[at : label.end(1)], _REDACTED]
        # From the last label on, not from the start of the text each time.
        around, seen = _open_quote(text, start, seen, around), start
        own = _OPENING_RE.match(text, start)
        if _STRUCTURE_RE.match(text, start):
            break
        if not own and not around:
            # Another label can stand in it, and its value go past the blank.
            at, after = max(at, _UNTIL_BLANK_RE.match(text, start).end()), start
            continue
        if own and around and own[0] == around[0]:
            break
        begin = own.end() if own and not around else start
        last, end = _closing((around or own)[0], text, begin)
        if _GOES_ON_RE.match(text, end) or _LABEL_LAST_RE.search(text, begin, last):
            break
        after = last if around else end
        # Never back into a value that is gone.
        at = max(at, after)
    else:
        return "".join(kept) + text[at:]
    return "".join(kept)


def _redact(text):
    """Without tokens: those that say what they are, then those that look like
    one."""
    return redact(_TOKEN_RE.sub(_REDACTED, text))


def _alone(part):
    """A pattern for `part`, but not inside a longer word. What an address
    writes as "%2F" can be "%2f" elsewhere."""
    before = r"(?<!\w)" if re.match(r"\w", part) else ""
    after = r"(?!\w)" if re.search(r"\w\Z", part) else ""
    written = re.sub("%[0-9A-Fa-f]{2}", r"(?i:\g<0>)", re.escape(part))
    return f"{before}{written}{after}"


def _any(parts, after=""):
    """A pattern for any of `parts`, or None; the longest first, since one can
    be a part of another."""
    parts = [part for part in sorted(parts, key=len, reverse=True) if len(part) > 2]
    return re.compile(f"(?:{'|'.join(map(_alone, parts))}){after}") if parts else None


def _names(text):
    """Two patterns for the user names and the passwords in `text`, or None when
    it has too many: an error can repeat one elsewhere, as it was before it went
    into an address, or after.
    The first is for a whole one, which can read as an address too; the second
    also for its parts, since the error can take one for a port or a host."""
    whole, found = set(), set()
    words = {quoted[1] for quoted in _QUOTED_RE.finditer(text)}
    for address in words.union(_WORD_RE.findall(text)):
        if "@" not in address:
            continue
        named = address[: max(_user_end(address) - 1, 0)]
        named = named.partition("://")[2] or named
        user, _colon, password = named.partition(":")
        for written in {named, user, password}:
            plain = unquote(written)
            # Go keeps some characters as they are in an address.
            forms = {written, plain, quote(plain, ""), quote(plain, "$&+,;=")}
            found |= forms
            if written != user or not password:
                whole |= forms
            found.update(re.split(r"[^\w.%+~-]+", written))
            found.update(re.split(r"[^\w.%+~-]+", plain))
        if len(found) > _NAMES_MAX or sum(map(len, found)) > _NAMES_LENGTH_MAX:
            return None
    found.discard("REDACTED")
    # Before an "@", it stands in its own address: _bare knows what to keep.
    return _any(whole, "(?!@)"), _any(found)


def message(value):
    """`value` ready to leave, or None."""
    if not isinstance(value, str):
        return None
    value = _HALF_RE.sub("\ufffd", value)
    value = _OPTIONS_RE.sub(f"options:({_REDACTED})", _without_mount(value))
    if len(value) > _READ_MAX:
        # Without its last word, nor what a quote opens before the cut: half a
        # token no longer looks like one.
        value = value[:_READ_MAX]
        value = value[: len(value) - len(re.split(r"\s", value)[-1])]
        opened = _open_quote(value, len(value))
        value = value[: opened.start()] if opened else value
    value = _REPEATED_RE.sub(_without_repeated, value)
    # Before anything else goes: a password can hold "token=", up to its "@".
    named = _names(value)
    value = _without_assigned(value)
    if named is None:
        return _REDACTED
    whole, names = named
    if whole:
        value = whole.sub(_without_name, value)
    value = _QUOTED_RE.sub(_quoted, value)
    value = _WORD_RE.sub(lambda word: _bare(word[0]), value)
    if names:
        value = names.sub(_REDACTED, value)
    return clean(_redact(value), MESSAGE_MAX)


def _without_name(match):
    """What begins a query stays: without it, what follows would read as a part
    of the address."""
    return _REDACTED + "".join(re.findall(r"[?#]", match[0]))


def _without_repeated(match):
    before, after = match[1] or match[3], match[2] or match[4]
    return f"{before}{_REDACTED}{after}"


def _without_mount(value):
    command = _MOUNT_RE.search(value)
    if command is None:
        return value
    end = value.rfind(_OUTPUT, command.end())
    output = value[end:] if end >= 0 else ""
    # Another command after it, cut before its own output.
    return value[: command.start()] + _MOUNT_RE.split(output, maxsplit=1)[0]


def config_message(value):
    """The text of a container that cannot be configured, when it starts in
    one of the known ways."""
    known = isinstance(value, str) and _CONFIG_RE.match(value)
    text = message(value) if known else None
    # Once cleaned, it must still start so.
    return text if text and _CONFIG_RE.match(text) else None


def image_name(value):
    if not isinstance(value, str):
        return None
    if len(value) > _READ_MAX:
        return _REDACTED
    known = len(value) <= STRING_MAX and _IMAGE_RE.fullmatch(value)
    if known and not _TOKEN_RE.search(value):
        # Piece by piece: a long path is no token.
        *path, last = value.partition("@")[0].split("/")
        name, colon, tag = last.partition(":")
        pieces = " ".join([*path, name + colon + _COMMIT_RE.sub("", tag)])
        if redact(pieces) == pieces:
            return value
    # One address, whatever it holds.
    bare = re.split(r"[?#]", _bare(value), maxsplit=1)[0]
    return clean(message(bare), STRING_MAX)


def has_text(reason, value):
    """Whether an event's text may leave: only for the reasons whose text
    cannot quote a container's command line."""
    if not isinstance(value, str):
        return False
    pulled = reason == "Failed" and value.startswith(PULL_FAILED)
    return pulled or reason in _WARNING_REASONS


def warning_message(reason, value):
    text = message(value) if has_text(reason, value) else None
    # Once cleaned, a pull that failed must still say so.
    return text if has_text(reason, text) else None
