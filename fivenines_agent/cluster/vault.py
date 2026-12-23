"""The one Secret the agent keeps the cluster's secret in.

It reads it as a mounted file and writes it with a `patch` on its name, the
only right its Role gives. The API answers a patch with the whole Secret: that
answer is never logged, and neither is the text of any exception met here.
"""

import base64
import json
import os
import re

from fivenines_agent.cluster.api import read_token
from fivenines_agent.cluster.door import SECRET, NoAnswer, send

MAX_FILE_BYTES = 4096
# A Secret holds 1 MiB at most, a third more in base64.
MAX_ANSWER_BYTES = 2 * 1024 * 1024

_UID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")


class VaultError(Exception):
    """The Secret could not be read or written. The text is safe to log."""


def read_file(path):
    """A mounted file's text without the blanks around it; OSError, or a
    ValueError for one that is not text or not that small."""
    with open(path, "rb") as f:
        data = f.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise ValueError("too large")
    return data.decode("ascii").strip()


class Vault:
    def __init__(self, settings):
        self._dir = settings.secret_dir
        self._account = settings.service_account
        self._name = settings.secret_name
        self._url = (
            f"{settings.kubernetes_url}/api/v1/namespaces/{settings.namespace}"
            f"/secrets/{settings.secret_name}"
        )

    def read(self):
        """The cluster's secret, None when the file is there and empty: only
        that says that this cluster has none."""
        try:
            secret = read_file(os.path.join(self._dir, "secret"))
        except (OSError, ValueError) as e:
            raise VaultError(
                f"Cannot read the cluster's secret in {self._dir} "
                f"({type(e).__name__}): not enrolling, since there may be one"
            ) from None
        if secret and not SECRET.fullmatch(secret):
            raise VaultError(
                f"What {self._dir} holds is not a cluster's secret: not enrolling"
            )
        return secret or None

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
        follows the API a minute or more late.

        Each try writes a new value: a patch that changes nothing passes on a
        Secret that is immutable."""
        held = self._patch({"tried_at": now}, timeout).get("secret") or ""
        try:
            secret = base64.b64decode(held, validate=True).decode("ascii").strip()
            usable = not secret or SECRET.fullmatch(secret)
        except (TypeError, ValueError):
            usable = False
        if not usable:
            raise VaultError(
                f"The Secret {self._name} holds something that is not a "
                "cluster's secret: not enrolling"
            )
        return secret or None

    def save(self, secret, uid, timeout):
        self._patch({"secret": secret, "cluster_uid": uid}, timeout)

    def _patch(self, values, timeout):
        """Write `values`; the Secret's data after it. VaultError too when the
        API answers 200 without them: an admission webhook can change what is
        written, and a secret lost that way is missed at the next start only."""
        data = {
            key: base64.b64encode(value.encode("ascii")).decode("ascii")
            for key, value in values.items()
        }
        try:
            token = read_token(os.path.join(self._account, "token"))
        except (OSError, ValueError):
            raise VaultError("Cannot read the service account's token") from None
        try:
            status, _headers, raw = send(
                "PATCH",
                self._url,
                token,
                json.dumps({"data": data}).encode("ascii"),
                {"Content-Type": "application/merge-patch+json"},
                timeout,
                MAX_ANSWER_BYTES,
                verify=os.path.join(self._account, "ca.crt"),
            )
        except NoAnswer as e:
            raise VaultError(self._cannot(f"no answer: {e}")) from None
        if status != 200:
            raise VaultError(self._cannot(_REASONS.get(status, f"HTTP {status}")))
        try:
            kept = dict(json.loads(raw).get("data") or {})
        except (ValueError, TypeError, AttributeError, RecursionError):
            raise VaultError(self._cannot("its answer cannot be read")) from None
        changed = [key for key in data if kept.get(key) != data[key]]
        if changed:
            raise VaultError(
                self._cannot(
                    f"the API did not keep {' and '.join(changed)} as sent: "
                    "something in the cluster changes it, an admission webhook "
                    "for instance"
                )
            )
        return kept

    def _cannot(self, why):
        return f"Cannot write the Secret {self._name}: {why}"


_REASONS = {
    401: "the API refuses the service account's token",
    403: "the agent's Role must allow `patch` on it",
    404: "it does not exist",
}
