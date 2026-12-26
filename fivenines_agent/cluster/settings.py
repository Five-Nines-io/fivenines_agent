"""What the pod's environment says. Read once, at start."""

import ipaddress
import os
import ssl
from typing import NamedTuple

import certifi

from fivenines_agent.server_address import (
    add_authorities,
    check_settings,
    parse_address,
)

# The one setting that weakens a check, off by default.
SKIP_VERIFY = "KUBELET_INSECURE_SKIP_VERIFY"

SERVICE_ACCOUNT = "/var/run/secrets/kubernetes.io/serviceaccount"
TEXT_MAX = 255

_CONTROL_TO_SPACE = {c: " " for c in (*range(0x20), 0x7F)}


class Settings(NamedTuple):
    url: str  # the Fivenines server, no trailing slash
    tls: ssl.SSLContext  # the authorities its certificate is checked against
    node: str  # the name of the node this pod runs on
    cluster_name: str | None  # what the person who installed it calls it
    chart_version: str | None
    key_file: str  # the enrollment key, mounted
    secret_dir: str  # the agent's own Secret, mounted
    secret_name: str
    namespace: str
    kubernetes_url: str
    service_account: str  # where the pod's token and the cluster's CA are
    verify_kubelets: bool  # whether a kubelet's certificate is checked
    liveness_file: str


def text(value):
    """`value` as the contract's strings are, None when nothing is left."""
    return (value or "").translate(_CONTROL_TO_SPACE).strip()[:TEXT_MAX] or None


def address(value):
    """An address as API_URL takes it, in one spelling: a host name in capitals,
    a slash at the end or the usual port make no other server. ValueError when
    `value` names none."""
    found = parse_address(value)
    host = found.host.lower()
    if ":" in host:
        host = str(ipaddress.ip_address(host))
    return str(found._replace(host=host))


def from_env():
    """The Settings; ValueError says which one is missing or unusable."""
    environ = os.environ
    node = text(environ.get("NODE_NAME"))
    if node is None:
        raise ValueError("NODE_NAME is not set: the node this pod runs on")
    account = environ.get("SERVICE_ACCOUNT_DIR") or SERVICE_ACCOUNT
    try:
        with open(os.path.join(account, "namespace"), encoding="utf-8") as f:
            namespace = f.read().strip()
    except (OSError, ValueError):
        raise ValueError("cannot read the service account's namespace") from None
    url, tls = _server()
    return Settings(
        url=url,
        tls=tls,
        node=node,
        cluster_name=text(environ.get("CLUSTER_NAME")),
        chart_version=text(environ.get("CHART_VERSION")),
        key_file=environ.get("KEY_FILE") or "/etc/fivenines/key/key",
        secret_dir=environ.get("SECRET_DIR") or "/etc/fivenines/secret",
        secret_name=environ.get("SECRET_NAME") or "fivenines-agent",
        namespace=namespace,
        kubernetes_url=_kubernetes_url(environ),
        service_account=account,
        verify_kubelets=environ.get(SKIP_VERIFY, "").strip().lower() != "true",
        liveness_file=environ.get("LIVENESS_FILE") or "/run/fivenines/alive",
    )


def _server():
    """(API_URL as address() spells it, the authorities its certificate is
    checked against), as the Linux agent reads API_URL and API_CA_FILE. But no
    address is fivenines.io's here: one that was lost would send it the key of
    another server."""
    given = os.environ.get("API_URL")
    if given is None:
        raise ValueError(
            "API_URL is not set: the address of the Fivenines server, "
            "https://api.fivenines.io for fivenines.io"
        )
    url = address(given)
    check_settings()
    tls = ssl.create_default_context(cafile=certifi.where())
    add_authorities(tls)
    return url, tls


def _kubernetes_url(environ):
    host = environ.get("KUBERNETES_SERVICE_HOST")
    if not host:
        raise ValueError("KUBERNETES_SERVICE_HOST is not set: not in a pod")
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"https://{host}:{environ.get('KUBERNETES_SERVICE_PORT') or 443}"
