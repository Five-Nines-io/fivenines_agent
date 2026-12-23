"""The free texts that may leave the cluster (contract, 3.4, 4.4 and 4.6).

problem.message and warnings.message, each for a closed list of reasons, and
the images: Kubernetes takes any text as one. They lose what a URL carries
beside its address, and long tokens, before they are cut.
"""

import re

from fivenines_agent.cluster.values import STRING_MAX, clean
from fivenines_agent.logs import redact

MESSAGE_MAX = 300

# What is read of a text before any pattern runs on it.
_READ_MAX = 2000

_REDACTED = "[REDACTED]"
# A failed mount quotes its command, whose mountOptions can hold a password:
# "Mounting command:", "Mounting arguments:" and "Unmounting arguments:", up to
# the last "Output:", since the arguments could hold one.
_MOUNT_RE = re.compile(r"(?:Unm|[Mm])ounting\s+(?:command|arguments):")
_OUTPUT = "Output:"
_ASSIGNED_RE = re.compile(
    r"(?:pass|pwd|secret|token|credential|api[_-]?key)\w*\s*=\s*", re.IGNORECASE
)
_OPENING_RE = re.compile(r"""\\*["']""")
# Go's %q, or what is left of one in a text cut short.
_QUOTED_RE = re.compile(r'"((?:[^"\\]|\\.)*)("|\\?\Z)')
# An address that goes on, before any blank, with a query or a fragment.
_WITH_QUERY_RE = re.compile(r"([^\s?#]*/[^\s?#]*)[?#]")
_WORD_RE = re.compile(r"[^\s\"]+")
_AUTHORITY_RE = re.compile(r"(\[[0-9A-Fa-f:.]+\]|[^:\[\]]*)(:[0-9]*)?[:,;.)'`>]*")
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
    query = _WITH_QUERY_RE.match(left)
    return query[1] if query else left


def _bare(address):
    """`address` without what it carries beside it: user, password, query,
    fragment. Where they cannot be told from the rest, all of it goes."""
    scheme, separator, rest = address.partition("://")
    if not separator or re.search(r"[?#]", scheme):
        return _unnamed(address)
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    tail = rest.removeprefix(authority)
    authority = authority.rpartition("@")[2]
    if _user_end(scheme + tail) or not _AUTHORITY_RE.fullmatch(authority):
        return f"{scheme.rpartition('@')[2]}://{_REDACTED}"
    return f"{scheme}://{authority}{re.split(r'[?#]', tail, maxsplit=1)[0]}"


def _quoted(match):
    """What stands between quotes. A password or a query can hold a blank or a
    quote: it then ends at its "@", or with the quoted text."""
    split = re.search(r"[\s\"]", match[1])
    return f'"{_unnamed(match[1]) if split else match[1]}{match[2]}'


def _without_assigned(text):
    """`text` without what follows "password=" or the like, "," included: it
    can be part of it. A quoted one goes whole, and one inside a longer quoted
    text goes with the rest of that text."""
    kept, at = [], 0
    while label := _ASSIGNED_RE.search(text, at):
        start = label.end()
        kept += [text[at:start], _REDACTED]
        opening = _OPENING_RE.match(text, start)
        if opening:
            # Not a quote behind one more backslash: that one is in the value.
            closing = re.compile(rf"(?<!\\){re.escape(opening[0])}")
            end = closing.search(text, opening.end())
            at = end.end() if end else len(text)
        elif text.count('"', 0, start) % 2:
            end = text.find('"', start)
            at = end if end >= 0 else len(text)
        else:
            at = start + len(re.match(r"\S*", text[start:])[0])
    return "".join(kept) + text[at:]


def message(value):
    """`value` ready to leave, or None."""
    if not isinstance(value, str):
        return None
    value = _without_mount(value)
    if len(value) > _READ_MAX:
        # Without its last word: half a token no longer looks like one.
        value = re.sub(r"\S+\Z", "", value[:_READ_MAX])
    value = _QUOTED_RE.sub(_quoted, _without_assigned(value))
    value = _WORD_RE.sub(lambda word: _bare(word[0]), value)
    return clean(redact(value), MESSAGE_MAX)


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
    if len(value) <= STRING_MAX and _IMAGE_RE.fullmatch(value):
        # Piece by piece: a long path is no token.
        pieces = _COMMIT_RE.sub("", value.partition("@")[0]).replace("/", " ")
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
