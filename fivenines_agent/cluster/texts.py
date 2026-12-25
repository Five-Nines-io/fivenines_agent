"""The free texts that may leave the cluster (contract, 3.4, 4.4 and 4.6).

problem.message and warnings.message, each for a closed list of reasons, and
the images: Kubernetes takes any text as one.

Nothing here looks for the end of a secret: programs write one in more ways than
can be listed. What announces a secret stays, and all that follows it goes.
"""

import re

from fivenines_agent.cluster.values import STRING_MAX, clean
from fivenines_agent.logs import redact

MESSAGE_MAX = 300

# What is read of a text before any pattern runs on it. An image has no other
# limit than its object's own.
_READ_MAX = 2000
_REDACTED = "[REDACTED]"
# What quotes a volume's mountOptions, which can hold a password:
# "Mounting command:", "Mounting arguments:" and "Unmounting arguments:", up to
# the last "Output:", since the arguments could hold one; "args: [...]" of a Ceph
# volume, the same way; and "options:(...)" of a disk that could not be
# formatted.
_MOUNT_RE = re.compile(r"(?:Unm|[Mm])ounting\s+(?:command|arguments):")
_OUTPUT = "Output:"
_ARGS_RE = re.compile(
    r"\bargs: \[(?:.*(?=\] stderr:|\], rbd error output:)|.*)", re.DOTALL
)
_OPTIONS_RE = re.compile(r"\boptions:\(.*?(?:(?=\serrcode:\()|\Z)", re.DOTALL)
_LABEL = (
    r"(?:pass|pwd|secret|token|credential|authorization"
    r"|(?:api|access|account|private|client)[_.-]?key)"
)
# A whole word that holds a label. Each word is looked at once, from its start:
# from each label in it, a long one would cost the square of its length.
_LABELLED = rf"(?<![\w.-])(?=[\w.-]*?{_LABEL})[\w.-]*+"
# Between two words of a command, quoted or not.
_NEXT = r"""(?:\\*["'],?\s*|\s+)"""
# What programs write behind "token: " and the like when no secret follows it.
# A closed list, each one met in a public report: "failed to fetch oauth token:
# unexpected status: 401 Unauthorized", "NoCredentialProviders: no valid
# providers in chain".
_KNOWN_PHRASES = (
    r"unexpected\ status\b"
    r"|(?:Get|Head|Post)\ \\*\"?https?://"
    r"|serviceaccounts\ \\*\""
    r"|invalid\ username/password:\ unauthorized:\ "
    r"|(?<=invalid\ username/password:\ )unauthorized:\ "
    r"|invalid\ status\ code\ from\ registry\b"
    r"|no\ valid\ providers\ in\ chain\b"
    r"|Failed\ to\ refresh\ the\ Token\ for\ request\ to\ "
    r"|Failure\ responding\ to\ request:\ "
)
# Where such a phrase begins; the "bearer" before "token: invalid status
# code" is a part of it.
_PHRASE_START_RE = re.compile(
    rf"(?<=:\s)(?={_KNOWN_PHRASES})|(?<=bearer\s)(?=token:\s+invalid\ status\ code\b)",
    re.IGNORECASE,
)
# How a PEM block starts, whatever its kind: a key, a certificate, a message.
# Looked for apart from the labels: a word that holds one can hold both.
_PEM_RE = re.compile("-----BEGIN", re.IGNORECASE)
# What announces a secret: "password=", "password: ", "password :" and
# "--password ", with a word stuck before the dashes or not; the setting of an
# iSCSI session ("...password -v "); and a key of a JSON text whose value is
# quoted too, those of a registry's credentials included: 'secret "x-token": not
# found' names a secret and holds none. And the port, the escape or the character
# an address was refused for, which can be a part of its password.
_ASSIGNED_RE = re.compile(
    rf"{_LABELLED}\s*(?:=|:\s++(?!{_KNOWN_PHRASES})|:(?=\\*[\"'])|(?<=\s):(?=\S))"
    rf"|(?<![\w.-])(?=-|[\w.]*--){_LABELLED}{_NEXT}"
    rf"""|{_LABELLED}{_NEXT}(?:\\*["'])?(?:-v|--value)(?:=|{_NEXT})"""
    rf"|(?:{_LABELLED}|\"(?:auth|identitytoken|registrytoken))"
    r"\\*\"\s*:\s*(?=\\*\")"
    r"|invalid (?:port|URL escape|character) (?=\\*\")",
    re.IGNORECASE,
)

# An "@" that comes before no host: a digest's, and the network of a Lustre
# server ("192.0.2.7@tcp:/share").
_NO_USER_RE = re.compile(
    r"@sha(?:256|512):[0-9a-f]{64,128}(?![0-9A-Za-z])"
    r"|(?<![^\s\"'])(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|fs-[0-9a-f]+\.fsx\.[\w.-]+)"
    r"@(?:tcp|o2ib)[0-9]*:(?=[/\s])"
)
# "?" and "#", escaped or not: a query or a fragment begins there, and the rest of
# the text goes with it. Nothing tells its end but in the forms below, a closed
# list, each one met in public reports. There the named part alone goes, or none:
# - what a client asked for, quoted: 'Get "https://h/v2/x?ns=y": dial tcp: ...';
# - the same without quotes, when the query has no other parameters than these:
#   'GET request to https://h/token?scope=x&service=h: 403 Forbidden';
# - the name Azure's and Samba's drivers give a volume: "volume(group#account#x) ";
# - the name Azure's programs give a call: "azure.BearerAuthorizer#WithAuthorization: ".
_PATH = r"""https?://(?:[^\s"'`\\?#%]|%(?!3F|23))*+"""
_PARAMETER = r"(?:scope|service|api-version)=[\w.%:/+-]*?"
_QUERY_RE = re.compile(
    rf"""\b(?:Get|Head)\ (?P<quote>\\*")"""
    rf"""{_PATH}(?P<quoted>\?[^\s"'`\\?#]*)(?P=quote):\s"""
    rf"""|\b(?:Get|request\ to)\ """
    rf"""{_PATH}(?P<bare>\?{_PARAMETER}(?:&{_PARAMETER})*:)\s"""
    r"""|\bdesc\ =\ volume\([^\s()"'`?#%]*(?P<volume>\#[^\s()"'`?%]*)\)\s"""
    r"""|(?<![^\s\\"'(])[\w.]++(?-i:(?:(?<=Client)|(?<=Authorizer))\#[A-Z][A-Za-z]*):\s"""
    r"""|(?P<rest>[?\#]|%(?:3F|23))""",
    re.IGNORECASE | re.VERBOSE,
)
_HOST_RE = re.compile(r"://([^\s/?#]*)")
# What can be read as a host and its port, and what closes the words around it.
_AUTHORITY_RE = re.compile(
    r"""(?:\[[0-9A-Fa-f:.]+\]|[\w.-]*+)(?::[0-9]*)?[\\"'`:,;.)>}]*"""
)

# An ordinary image: its digest is no token.
_IMAGE_RE = re.compile(
    r"[A-Za-z0-9._-]+(:[0-9]+)?(/[A-Za-z0-9._-]+)*(:[A-Za-z0-9._-]+)?"
    r"(@sha(256|512):[0-9a-f]{64,128})?"
)
# A commit's id, as a tag: it reads as a token, and says which version runs.
# Behind "glptt-" it is one: GitLab makes these tokens of 40 digits, the only
# known ones that have a commit's length.
_COMMIT_RE = re.compile(
    r"(?<![0-9A-Za-z])(?<!glptt-)([0-9a-f]{40}(?:[0-9a-f]{24})?)(?![0-9A-Za-z])"
)
_SHA1_RE = re.compile(r"(?<![0-9A-Za-z])(?<!glptt-)([0-9a-f]{40})(?![0-9A-Za-z])")

# What the kubelet says of a container it cannot configure, when it names an
# object and not what the container holds: another of its texts quotes the path
# it made from an environment variable.
_CONFIG_RE = re.compile(
    r"(secret|configmap)s? \"[^\"]*\" not found"
    r"|couldn't find key [^ ]+ in (Secret|ConfigMap) "
    r"|container has runAsNonRoot and "
    r"|container's runAsUser breaks non-root policy "
)

# The tokens that say what they are, by what services put before them.
_TOKEN_RE = re.compile(
    r"(?<![0-9A-Za-z])"
    r"(?:"
    # GitHub; what follows a dot is a part of the longest ones.
    r"gh[oprsu]_[0-9A-Za-z_]{30,}[\w.-]*|github_pat_[0-9A-Za-z_]{30,}"
    # GitLab; "glagent-kubernetes-controller-RC1" names an image.
    r"|gl(?:pat|oas|dt|rtr?|cbt|ptt|ft|imt|soat|ffct)-[\w.-]{20,}"
    r"|glagent-(?![\w-]{10}[0-9a-f]{40})[\w-]{50}(?![\w-])"
    r"|dckr_[op]at_[\w-]{20,}"  # Docker Hub
    # Slack, the old ones that end with a short run too; "xoxo-2026-12-23" is a
    # version.
    r"|xox(?!o-[0-9]{4}-[0-9]{2}-[0-9]{2}-)[a-z]-(?=[0-9])"
    r"(?:(?:[0-9A-Za-z]{1,19}-){1,4}[0-9A-Za-z]{20,}|(?:[0-9]+-){3}[0-9a-fA-F]{10,})"
    r"[\w.-]*"
    # Slack too; "xapp-controller" names an image, and "xapp-2026-12-23" a
    # version, with a commit's id behind it or not.
    r"|xapp-[0-9]-[0-9A-Z]+-[0-9]+-[0-9A-Za-z]{20,}"
    r"|(?:npm|hf)_[0-9A-Za-z]{30,}"  # npm, Hugging Face
    r"|pypi-AgE[\w-]{30,}"
    r"|[rs]k_(?:live|test)_[0-9A-Za-z]{16,}|whsec_[0-9A-Za-z+/=]{20,}"  # Stripe
    r"|sk-(?:ant|proj|svcacct|admin|or)-[\w-]{30,}"  # Models
    r"|hv[bsr]\.[\w-]{20,}"  # Vault
    r"|do[opr]_v1_[0-9a-f]{40,}"  # DigitalOcean
    r"|shp(?:at|ca|pa|ss)_[0-9A-Fa-f]{32,}"  # Shopify
    r"|gl(?:sa|c)_[\w+/=]{32,}"  # Grafana
    r"|AIza[\w-]{35}|ya29\.[\w-]{20,}"  # Google
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}"  # AWS
    r"|SG\.[\w-]{16,}\.[\w-]{16,}"  # SendGrid
    r")"
)

# A name made of words is no token, whatever it begins with; nor is a path of
# such names, since some tokens can hold a "/". A random token is made so about
# once in a million at most, but for two kinds: Slack's old ones, whose last
# part can be ten digits, and GitLab's for incoming mail, made without a
# capital.
_WORDS_RE = re.compile(r"(?!xox|glimt-)(?:(?:[a-z]++[0-9]*+|[0-9]++)(?:[-_./]|\Z))+")

PULL_FAILED = "Failed to pull image "
# How a text begins that says what failed, when the rest of it cannot be shown.
_BEGINNING_RE = re.compile(
    rf"{PULL_FAILED}|{_CONFIG_RE.pattern}"
    r'|\w+\.\w+ failed for volume "[a-z0-9.-]+" ?: '
    r'|failed to provision volume with StorageClass "[a-z0-9.-]+": '
)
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


def _without_secrets(text):
    """`text` without the queries of its addresses, up to the first word that
    announces a secret, the start of a PEM block, or the first address that
    cannot be read."""
    block = _PEM_RE.search(text)
    gone, stop = [], block.end() if block else len(text)
    for host in _HOST_RE.finditer(text):
        if not _AUTHORITY_RE.fullmatch(host[1]):
            stop = min(stop, host.start(1))
            break
    for query in _QUERY_RE.finditer(text):
        if query["rest"]:
            stop = min(stop, query.start())
            break
        gone += [
            query.span(name) for name in ("quoted", "bare", "volume") if query[name]
        ]
    for label in _ASSIGNED_RE.finditer(text):
        # "?token=x" went with its query, its value included.
        if not any(a <= label.start() and label.end() < b for a, b in gone):
            stop = min(stop, label.end())
            break
    kept, at = [], 0
    for start, end in gone:
        kept.append(text[at : min(start, stop)])
        at = max(at, end)
    kept.append(text[at:stop])
    return "".join(kept) + (_REDACTED if stop < len(text) else "")


def _without_tokens(text):
    """`text` without the tokens a known prefix begins. A commit's id is a part of
    none: what stands before it, and behind, is looked at alone."""
    parts = _SHA1_RE.split(text)
    parts[::2] = [_TOKEN_RE.sub(_token, part) for part in parts[::2]]
    return "".join(parts)


def _token(match):
    return match[0] if _WORDS_RE.fullmatch(match[0]) else _REDACTED


def _redact(text):
    """Without tokens: those that say what they are, then those that look like
    one. What no secret can be is not read as the value of the word before."""
    return "".join(map(redact, _PHRASE_START_RE.split(_without_tokens(text))))


def message(value):
    """`value` ready to leave, or None."""
    if not isinstance(value, str):
        return None
    value = _without_mount(value)
    value = _ARGS_RE.sub(lambda m: f"args: [{_start_in(m[0])}{_REDACTED}", value)
    value = _OPTIONS_RE.sub(lambda m: f"options:({_start_in(m[0])}{_REDACTED})", value)
    if "@" in _NO_USER_RE.sub("", value):
        # A password can hold anything, and the text can say it again anywhere.
        known = _BEGINNING_RE.match(value)
        known = known[0] if known else ""
        if "@" in known or _PEM_RE.search(known):
            known = ""
        return clean(_redact(known) + _REDACTED, MESSAGE_MAX)
    if len(value) > _READ_MAX:
        # Without its last word: half a token no longer looks like one.
        value = value[:_READ_MAX]
        value = value[: len(value) - len(re.split(r"\s", value)[-1])]
    value = _without_secrets(value)
    return clean(_redact(value), MESSAGE_MAX)


def _start_in(piece):
    """The start of a PEM block in `piece`, which is taken out, else nothing. It
    stays in its place: what follows the piece goes too."""
    block = _PEM_RE.search(piece)
    return block[0] if block else ""


def _without_mount(value):
    command = _MOUNT_RE.search(value)
    if command is None:
        return value
    before = value[: command.start()]
    end = value.rfind(_OUTPUT, command.end())
    if end < 0:
        return before
    # Another command after it, cut before its own output.
    output = _MOUNT_RE.split(value[end:], maxsplit=1)[0]
    return before + _start_in(value[command.end() : end]) + output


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
    if len(value) <= STRING_MAX and _IMAGE_RE.fullmatch(value):
        # Piece by piece: a long path is no token, and what tells two versions
        # apart stays whatever goes from the name.
        image, at, digest = value.partition("@")
        *path, last = _without_tokens(image).split("/")
        name, colon, tag = last.partition(":")
        first, *rest = _COMMIT_RE.split(tag)
        rest[1::2] = map(redact, rest[1::2])
        pieces = [*map(redact, path), redact(name + colon + first) + "".join(rest)]
        cleaned = "/".join(pieces) + at + digest
        if "=" not in cleaned and not _PEM_RE.search(value):
            return clean(cleaned, STRING_MAX)
        # "password:x/y", or a PEM block: what follows goes, to the end.
    if "@" in _NO_USER_RE.sub("", value):
        return _REDACTED
    # One address, whatever it holds.
    return clean(message(re.split(r"[?#]", value, maxsplit=1)[0]), STRING_MAX)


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
