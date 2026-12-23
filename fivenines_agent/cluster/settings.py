"""What the pod's environment says. Read once, at start."""

import os
from typing import NamedTuple
from urllib.parse import urlsplit

SERVICE_ACCOUNT = "/var/run/secrets/kubernetes.io/serviceaccount"
TEXT_MAX = 255

_CONTROL_TO_SPACE = {c: " " for c in (*range(0x20), 0x7F)}


class Settings(NamedTuple):
    url: str  # the Fivenines server, no trailing slash
    node: str  # the name of the node this pod runs on
    cluster_name: str | None  # what the person who installed it calls it
    chart_version: str | None
    key_file: str  # the enrollment key, mounted
    secret_dir: str  # the agent's own Secret, mounted
    secret_name: str
    namespace: str
    kubernetes_url: str
    service_account: str  # where the pod's token and the cluster's CA are
    liveness_file: str


def text(value):
    """`value` as the contract's strings are, None when nothing is left."""
    return (value or "").translate(_CONTROL_TO_SPACE).strip()[:TEXT_MAX] or None


def from_env(environ):
    """The Settings; ValueError says which one is missing or unusable."""
    node = text(environ.get("NODE_NAME"))
    if node is None:
        raise ValueError("NODE_NAME is not set: the node this pod runs on")
    try:
        with open(os.path.join(SERVICE_ACCOUNT, "namespace"), encoding="utf-8") as f:
            namespace = f.read().strip()
    except (OSError, ValueError):
        raise ValueError("cannot read the service account's namespace") from None
    return Settings(
        url=_server_url(environ.get("API_URL") or "api.fivenines.io"),
        node=node,
        cluster_name=text(environ.get("CLUSTER_NAME")),
        chart_version=text(environ.get("CHART_VERSION")),
        key_file=environ.get("KEY_FILE") or "/etc/fivenines/key/key",
        secret_dir=environ.get("SECRET_DIR") or "/etc/fivenines/secret",
        secret_name=environ.get("SECRET_NAME") or "fivenines-agent",
        namespace=namespace,
        kubernetes_url=_kubernetes_url(environ),
        service_account=SERVICE_ACCOUNT,
        liveness_file=environ.get("LIVENESS_FILE") or "/run/fivenines/alive",
    )


def _server_url(value):
    """API_URL, a host name alone being HTTPS, as in the Linux agent. The
    value is never quoted back: it can hold a password."""
    url = (value if "://" in value else f"https://{value}").rstrip("/")
    try:
        parts = urlsplit(url)
        usable = parts.scheme in ("http", "https") and parts.hostname
        # Reading the port raises when it is not one.
        usable = usable and parts.port != 0
    except ValueError:
        usable = False
    if not usable or "@" in parts.netloc or parts.query or parts.fragment:
        raise ValueError("API_URL is not the address of a server")
    return url


def _kubernetes_url(environ):
    host = environ.get("KUBERNETES_SERVICE_HOST")
    if not host:
        raise ValueError("KUBERNETES_SERVICE_HOST is not set: not in a pod")
    if ":" in host:
        host = f"[{host}]"
    return f"https://{host}:{environ.get('KUBERNETES_SERVICE_PORT') or 443}"
