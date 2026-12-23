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
# A mail address that is a word of its own: an account, in a refusal. No label
# ends one: "bob@h.example.password: x".
_MAIL = rf"[\w.%+-]+@[\w-]+(?:\.[\w-]+)*\.(?![\w-]*(?i:{_LABEL}))[\w-]+"
_WRAPPED = rf"'{_MAIL}'|\({_MAIL}\)|<{_MAIL}>"
_WORD_ENDS = r"(?=[.,;:]?(?!\S))"
_MAIL_RE = re.compile(rf"(?<!\S)(?:{_MAIL}|\"{_MAIL}\"|{_WRAPPED}){_WORD_ENDS}")
_QUOTED_MAIL_RE = re.compile(rf"(?<!\S)\"{_MAIL}\"{_WORD_ENDS}")
_WRAPPED_MAIL_RE = re.compile(rf"(?<!\S)(?:{_WRAPPED}){_WORD_ENDS}")
# It is no account when it only ends what was opened before it, which can be an
# address with a blank in its password: "bob:my password@h.example ". A quote
# opens where a word begins, or stuck to what follows it, but in "can't". In
# parentheses, only behind a ":" as in that address, "(user bob@h.example ...)"
# being an account, or where they hold the name of an image.
_QUOTES = (re.compile(r'(?<!\\)"'), re.compile(r'\\+"'))
_OPEN_USER_RE = re.compile(
    r"""(?:(?<![^\s(\[{=:,])\\*["'`]|(?:["`]|(?<![A-Za-z])'|'(?=[^\s"'`:]+:\S))(?=[^\s.,;:)\]}>]))"""
    r"""[^'"`]*@|\((?:[^():]|:(?=\s))*:(?=\S)[^()]*@|repository name \([^()]*@"""
)
# "?" and "#", escaped or not: a query or a fragment begins there, before a blank
# too. But not in the name Azure's own programs give a call:
# "azure.BearerAuthorizer#WithAuthorization: ".
_QUERY_RE = re.compile(r"[?#]|%(?:3F|23)", re.IGNORECASE)
_CALL_RE = re.compile(r"""[\\"'(]*[\w.]+(?:Client|Authorizer)#[A-Z][A-Za-z]*:\s""")
# What can be open before one, and what closes it.
_OPENING_RE = re.compile(r"""\\*["'`]|\(""")
_HOST_RE = re.compile(r"://([^\s\"'`\\/?#]*)")
# What can be read as a host and its port, and what closes the words around it.
_AUTHORITY_RE = re.compile(r"(?:\[[0-9A-Fa-f:.]+\]|[\w.-]*+)(?::[0-9]*)?[:,;.)>}]*")
_BLANK_RE = re.compile(r"\s|\Z")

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
    r"(?<![0-9A-Za-z])"
    # Not a commit's id behind a few short words, "glpat-rotator-<commit>": none
    # of these tokens is 40 hexadecimal digits, and the words cannot hold one.
    r"(?!(?:[0-9A-Za-z]{1,8}[-_.]){1,3}[0-9a-f]{40}(?![0-9A-Za-z]))(?:"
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


def _names_a_user(text):
    """Whether an "@" of `text` can come after a user name or a password."""
    text = _NO_USER_RE.sub("", _QUOTED_MAIL_RE.sub('""', text))
    if any("@" in "".join(quote.split(text)[1::2]) for quote in _QUOTES):
        return True
    text = _WRAPPED_MAIL_RE.sub("", text)
    return "@" in _MAIL_RE.sub("", text) or bool(_OPEN_USER_RE.search(text))


def _query_end(text, start, head):
    """Where the query read from `start`, behind `head` in its word, ends; None
    when nothing tells."""
    if not text[start : start + 1].strip():
        # A blank: a query cut in two, or the end of a sentence.
        return None if text[start:].strip() else len(text)
    opened = _OPENING_RE.findall(head)
    if not opened:
        # One opened in a word before: a parenthesis, a plain quote, an escaped
        # one, or the last quote of any kind if it is where one opens a word. The
        # wrong one of two finds no end.
        escaped = text.count('\\"', 0, start)
        parts = text.count("(", 0, start) - text.count(")", 0, start)
        if parts > 0 or text.rfind("(", 0, start) > text.rfind(")", 0, start):
            opened = ["("]
        elif (text.count('"', 0, start) - escaped) % 2:
            opened = ['"']
        elif escaped % 2:
            opened = ['\\"']
        else:
            last = max(text.rfind(quote, 0, start) for quote in "\"'`")
            before = text[:last].rstrip("\\") if last >= 0 else "x"
            if not before[-1:].strip(" \n\t([{=:,\"'`"):
                opened = [text[len(before) : last + 1]]
    if not opened:
        end = _BLANK_RE.search(text, start).start()
        cut = end < len(text) and text[end - 1] in "&=;"
        return None if cut or _OPENING_RE.search(text, start, end) else end
    mark = ")" if opened[-1] == "(" else opened[-1]
    # A quote in it closes nothing for sure.
    closed = re.compile(
        rf"[^\s\"'`]*?(?<!\\)(?={re.escape(mark)}[.,;:)\]}}>]*(?:\s|\Z))"
    )
    found = closed.match(text, start)
    return found and found.end()


def _without_secrets(text):
    """`text` without the queries of its addresses, up to the first word that
    announces a secret, or the first address that cannot be read."""
    gone, at, stop = [], 0, len(text)
    for host in _HOST_RE.finditer(text):
        if not _AUTHORITY_RE.fullmatch(host[1]):
            stop = host.start(1)
            break
    while (query := _QUERY_RE.search(text, at, stop)) is not None:
        head = re.split(r"\s", text[at : query.start()])[-1]
        if query[0] == "#" and _CALL_RE.match(text, query.start() - len(head)):
            at = query.end()
            continue
        end = _query_end(text, query.end(), head)
        if end is None:
            stop = query.start()
            break
        gone.append((query.start(), end))
        at = end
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


def _redact(text):
    """Without tokens: those that say what they are, then those that look like
    one. What no secret can be is not read as the value of the word before."""
    text = _TOKEN_RE.sub(_REDACTED, text)
    return "".join(map(redact, _PHRASE_START_RE.split(text)))


def message(value):
    """`value` ready to leave, or None."""
    if not isinstance(value, str):
        return None
    value = _ARGS_RE.sub(f"args: [{_REDACTED}", _without_mount(value))
    value = _OPTIONS_RE.sub(f"options:({_REDACTED})", value)
    if _names_a_user(value):
        # A password can hold anything, and the text can say it again anywhere.
        known = _BEGINNING_RE.match(value)
        known = known[0] if known and "@" not in known[0] else ""
        return clean(_redact(known) + _REDACTED, MESSAGE_MAX)
    if len(value) > _READ_MAX:
        # Without its last word: half a token no longer looks like one.
        value = value[:_READ_MAX]
        value = value[: len(value) - len(re.split(r"\s", value)[-1])]
    value = _without_secrets(_MAIL_RE.sub(_REDACTED, value))
    return clean(_redact(value), MESSAGE_MAX)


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
