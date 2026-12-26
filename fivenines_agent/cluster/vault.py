"""The one Secret the agent keeps the cluster's secret in, the rule of where a
credential may go (may_go), and what that Secret says of it (Vault._judged).

It reads it as a mounted file and writes it with a `patch` on its name, the
only right its Role gives. The API answers a patch with the whole Secret: that
answer is never logged, and neither is the text of any exception met here.

What installs the agent makes that Secret with MARK alone, and never carries the
field `secret`: `kubectl apply` and `helm upgrade` put back the fields that they
carry, so an empty one would erase the cluster's secret each time.

Beside the secret stands the address of the server that gave it, written with it.
"""

import base64
import json
import os
import re
import time
import uuid

from fivenines_agent.cluster.api import read_token
from fivenines_agent.cluster.door import CONNECT_TIMEOUT, SECRET, NoAnswer, send
from fivenines_agent.cluster.settings import address

# A field, and what it holds: this Secret is the agent's. With it, no `secret`
# means that the cluster has none yet; without it, that something is wrong.
MARK, MARKED = "kept_for", "fivenines-agent"
# The field of a server's address, beside the enrollment key as beside the secret.
ADDRESS = "api-url"
MAX_FILE_BYTES = 4096
# A Secret holds 1 MiB at most, a third more in base64.
MAX_ANSWER_BYTES = 2 * 1024 * 1024
# A field that is there and cannot be read: neither an address nor a secret.
UNREADABLE = "?"

_UID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")


class VaultError(Exception):
    """The Secret could not be read or written. The text is safe to log."""


class Elsewhere(VaultError):
    """What the Secret holds is not for this server: nothing may be sent."""


class _NotASecret(VaultError):
    """This server's address stands beside something that is not a secret."""


class _Changed(VaultError):
    """Something else wrote the Secret since its last answer."""


def read_file(path):
    """A mounted file's text without the blanks around it; OSError, or a
    ValueError for one that is not text or not that small."""
    with open(path, "rb") as f:
        data = f.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise ValueError("too large")
    return data.decode("utf-8").strip()


def may_go(beside, url):
    """Whether a credential may go to `url`. The one rule, for the enrollment key
    and for the cluster's secret: each goes to the server whose address stands
    beside it, and nowhere else: nowhere at all when no address does."""
    try:
        return beside is not None and address(beside) == url
    except ValueError:
        return False


def shown(beside):
    """An address to log: what is not one can be anything."""
    if beside is None:
        return f"a server it does not name (no field {ADDRESS})"
    try:
        return address(beside)
    except ValueError:
        return "an address that cannot be read"


def read_address(directory):
    """The address in `directory`, None without one."""
    try:
        return read_file(os.path.join(directory, ADDRESS))
    except FileNotFoundError:
        return None


def of_one_version(directory, read):
    """read() of the directory in which Kubernetes keeps one version of the files
    it mounts in `directory`. It makes another, turns the link `..data` to it,
    only then makes the links of new files, and deletes the one before. So never
    read through those links, and read again when the version changed meanwhile:
    a file that is missing may be one that it was deleting."""
    link = os.path.join(directory, "..data")
    while True:
        version = os.path.realpath(link) if os.path.islink(link) else directory
        try:
            found = read(version)
        except VaultError:
            if version in (directory, os.path.realpath(link)):
                raise
        else:
            if version in (directory, os.path.realpath(link)):
                return found


def _encoded(text):
    return base64.b64encode(text.encode("ascii")).decode("ascii")


def _decoded(value):
    """The text of a field of the API's answer, None without one."""
    if value is None:
        return None
    try:
        data = base64.b64decode(value, validate=True)
        return UNREADABLE if len(data) > MAX_FILE_BYTES else data.decode("utf-8")
    except (TypeError, ValueError):
        return UNREADABLE


class Vault:
    def __init__(self, settings):
        self._dir = settings.secret_dir
        self._account = settings.service_account
        self._name = settings.secret_name
        self._namespace = settings.namespace
        self._server = settings.url
        self._url = (
            f"{settings.kubernetes_url}/api/v1/namespaces/{settings.namespace}"
            f"/secrets/{settings.secret_name}"
        )
        # The version of the Secret its last answer showed; None when the last
        # write was refused or lost, and what it holds is not known any more.
        self._version = None

    def read(self):
        """The cluster's secret, None when it has none: the file is there and
        empty, or is not there and MARK is. Elsewhere when nothing may be sent;
        any other VaultError says nothing of a secret already known."""
        return of_one_version(self._dir, self._read)

    def _read(self, directory):
        why = None
        try:
            secret = read_file(os.path.join(directory, "secret"))
        except (OSError, ValueError) as e:
            why = type(e).__name__
            secret = None if isinstance(e, FileNotFoundError) else UNREADABLE
        try:
            beside = read_address(directory)
        except (OSError, ValueError):
            beside = UNREADABLE
        try:
            held = self._judged(secret, beside)
        except _NotASecret:
            if why is None:
                raise VaultError(
                    f"What {self._dir} holds is not a cluster's secret: not enrolling"
                ) from None
        else:
            if why is None or self._marked(directory):
                return held
        raise VaultError(
            f"Cannot read the cluster's secret in {self._dir} ({why}): not "
            "enrolling, since there may be one"
        )

    def _judged(self, secret, beside):
        """The one judgement of what the Secret holds, mounted or in an answer of
        the API: `secret`, None for none; _NotASecret; or Elsewhere, after which
        nothing is sent. The address first: one that is not this server's stops
        all, whatever stands beside it. Without an address, what the field
        `secret` holds does, whatever it is; with neither, nothing is kept yet."""
        secret = (secret or "").strip()
        if (secret or beside is not None) and not may_go(beside, self._server):
            self._version = None  # save() never writes over this one
            fix = json.dumps({"stringData": {ADDRESS: self._server}})
            raise Elsewhere(
                f"The Secret {self._name} is for {shown(beside)}, and this agent "
                f"reports to {self._server}: nothing is sent. If that is the same "
                f"server: kubectl -n {self._namespace} patch secret {self._name} "
                f"-p '{fix}'. If not, give the agent its address back; to enroll "
                f"in another server, delete the Secret {self._name} and install "
                "again"
            )
        if secret and not SECRET.fullmatch(secret):
            raise _NotASecret(
                f"The Secret {self._name} holds something that is not a "
                "cluster's secret: leaving it as it is"
            )
        return secret or None

    def _marked(self, directory):
        try:
            return read_file(os.path.join(directory, MARK)) == MARKED
        except (OSError, ValueError):
            return False

    def uid(self):
        """The cluster's uid as kept beside its secret, None without one."""
        try:
            uid = read_file(os.path.join(self._dir, "cluster_uid"))
        except (OSError, ValueError):
            return None
        return uid if _UID.fullmatch(uid) else None

    def try_write(self, now, timeout):
        """Prove that the Secret can be written, VaultError when it cannot,
        and return the secret it already holds, or None: the mounted file
        follows the API a minute or more late."""
        kept = self._try(now, time.monotonic() + timeout)
        held = self._secret_of(kept)
        if "secret" not in kept and kept.get(MARK) != _encoded(MARKED):
            raise VaultError(
                f"The Secret {self._name} has no field `secret`, and no "
                f"`{MARK}: {MARKED}` that says it is the agent's: not enrolling"
            )
        return held

    def save(self, secret, uid, spent, now, timeout):
        """Write `secret` and its server's address, or return the other secret
        that somebody put there meanwhile; one of `spent` is not another one.

        The write names the version of the last answer: Kubernetes refuses it
        with a 409 when anything changed since. Without a version, or after
        that 409 (once, at once: until it is written this process alone has
        the secret), it looks at what is there first. What is not a secret is
        written over. All of it within `timeout`."""
        deadline = time.monotonic() + timeout
        values = {"secret": secret, "cluster_uid": uid, ADDRESS: self._server}
        if self._version is not None:
            try:
                self._patch(values, deadline, self._version)
                return None
            except _Changed:
                pass
        kept = self._try(now, deadline)
        try:
            held = self._secret_of(kept)
        except _NotASecret:
            held = None
        if held not in (None, secret) and held not in spent:
            # The caller may have given this up, and then does not know: the
            # next write looks again.
            self._version = None
            return held
        self._patch(values, deadline, self._version)
        return None

    def _try(self, now, deadline):
        """Each try writes a new value, whatever the clock says: a patch that
        changes nothing passes on a Secret that is immutable."""
        return self._patch({"tried_at": f"{now} {uuid.uuid4()}"}, deadline)

    def _secret_of(self, kept):
        return self._judged(_decoded(kept.get("secret")), _decoded(kept.get(ADDRESS)))

    def _patch(self, values, deadline, version=None):
        """Write `values`, over that `version` alone when it is given, and
        return the Secret's data after it. VaultError too when the API answers
        200 without them: an admission webhook can change what is written, and
        a secret lost that way is missed at the next start only."""
        left = deadline - time.monotonic()
        if left <= CONNECT_TIMEOUT:
            raise VaultError(self._cannot("the API takes too long to answer"))
        data = {key: _encoded(value) for key, value in values.items()}
        body = {"data": data}
        if version is not None:
            body["metadata"] = {"resourceVersion": version}
        try:
            token = read_token(os.path.join(self._account, "token"))
        except (OSError, ValueError):
            raise VaultError("Cannot read the service account's token") from None
        # Once it is sent, only its answer says which version is there; a write
        # that was not leaves the one that is known to the next.
        self._version = None
        try:
            status, _headers, raw = send(
                "PATCH",
                self._url,
                token,
                json.dumps(body).encode("ascii"),
                {"Content-Type": "application/merge-patch+json"},
                left,
                MAX_ANSWER_BYTES,
                verify=os.path.join(self._account, "ca.crt"),
            )
        except NoAnswer as e:
            raise VaultError(self._cannot(f"no answer: {e}")) from None
        if status == 409:
            raise _Changed(self._cannot("something else keeps changing it"))
        if status != 200:
            raise VaultError(self._cannot(_REASONS.get(status, f"HTTP {status}")))
        try:
            answer = json.loads(raw)
            kept = dict(answer.get("data") or {})
            version = str(answer["metadata"]["resourceVersion"])
        except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
            raise VaultError(self._cannot("its answer cannot be read")) from None
        changed = [key for key in data if kept.get(key) != data[key]]
        if changed:
            try:
                self._secret_of(kept)  # with another address, that comes first
            except _NotASecret:
                pass
            raise VaultError(
                self._cannot(
                    f"the API did not keep {' and '.join(changed)} as sent: "
                    "something in the cluster changes it, an admission webhook "
                    "for instance"
                )
            )
        self._version = version
        return kept

    def _cannot(self, why):
        return f"Cannot write the Secret {self._name}: {why}"


_REASONS = {
    401: "the API refuses the service account's token",
    403: "the agent's Role must allow `patch` on it",
    404: "it does not exist",
}
