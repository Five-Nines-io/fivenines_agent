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
_MOUNT_RE = re.compile(r"(?:Unm|[Mm])ounting (?:command|arguments):")
_OUTPUT = "Output:"
# What follows "password=" or the like, "," included: it can be part of it.
_ASSIGNED_RE = re.compile(
    r"((?:pass|pwd|secret|token|credential|api[_-]?key)\w*\s*=\s*)"
    r"(?:\"[^\"]*\"?|'[^']*'?|[^\s\"']\S*)",
    re.IGNORECASE,
)
_WORD_RE = re.compile(r"[^\s\"'`<>]+")
_AUTHORITY_RE = re.compile(r"(\[[0-9A-Fa-f:.]+\]|[^:\[\]]*)(:[0-9]*)?[:,;.)]?")
# An image named by its digest: the one "@" that is not a user's.
_DIGEST_AT = re.compile(r"@(?=sha(?:256|512):)")

# An ordinary image: nothing in it can be a secret, and its digest is no token.
_IMAGE_RE = re.compile(
    r"[A-Za-z0-9._-]+(:[0-9]+)?(/[A-Za-z0-9._-]+)*(:[A-Za-z0-9._-]+)?"
    r"(@sha(256|512):[0-9a-f]{64,128})?"
)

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


def _bare(match):
    """A word without what a URL carries beside its address: user, password,
    query, fragment. Where they cannot be told from the rest, all of it goes."""
    word = match[0]
    has_user = "@" in _DIGEST_AT.sub("", word)
    scheme, separator, rest = word.partition("://")
    if not separator:
        return f"{_REDACTED}@{word.rpartition('@')[2]}" if has_user else word
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    tail = rest.removeprefix(authority)
    authority = authority.rpartition("@")[2]
    if "@" in _DIGEST_AT.sub("", scheme + tail) or not _AUTHORITY_RE.fullmatch(
        authority
    ):
        return f"{scheme.rpartition('@')[2]}://{_REDACTED}"
    return f"{scheme}://{authority}{re.split(r'[?#]', tail, maxsplit=1)[0]}"


def message(value):
    """`value` ready to leave, or None."""
    if not isinstance(value, str):
        return None
    value = _without_mount(value)
    if len(value) > _READ_MAX:
        # Without its last word: half a token no longer looks like one.
        value = re.sub(r"\S+\Z", "", value[:_READ_MAX])
    value = _ASSIGNED_RE.sub(rf"\1{_REDACTED}", value)
    return clean(redact(_WORD_RE.sub(_bare, value)), MESSAGE_MAX)


def _without_mount(value):
    command = _MOUNT_RE.search(value)
    if command is None:
        return value
    end = value.rfind(_OUTPUT, command.end())
    return value[: command.start()] + (value[end:] if end >= 0 else "")


def config_message(value):
    """The text of a container that cannot be configured, when it starts in
    one of the known ways."""
    known = isinstance(value, str) and _CONFIG_RE.match(value)
    text = message(value) if known else None
    # Once cleaned, it must still start so.
    return text if text and _CONFIG_RE.match(text) else None


def image_name(value):
    if isinstance(value, str) and len(value) <= STRING_MAX:
        if _IMAGE_RE.fullmatch(value):
            return value
    return clean(message(value), STRING_MAX)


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
