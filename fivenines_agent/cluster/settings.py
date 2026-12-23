"""What the pod's environment says. Read once, at start."""

import ipaddress
import os
import re
import ssl
from typing import NamedTuple
from urllib.parse import urlsplit

import certifi

SERVICE_ACCOUNT = "/var/run/secrets/kubernetes.io/serviceaccount"
TEXT_MAX = 255

# A name or an address, and a port: nothing that a credential needs.
_HOST = re.compile(r"[A-Za-z0-9._:\[\]-]+")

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
    liveness_file: str


def text(value):
    """`value` as the contract's strings are, None when nothing is left."""
    return (value or "").translate(_CONTROL_TO_SPACE).strip()[:TEXT_MAX] or None


def from_env(environ):
    """The Settings; ValueError says which one is missing or unusable."""
    node = text(environ.get("NODE_NAME"))
    if node is None:
        raise ValueError("NODE_NAME is not set: the node this pod runs on")
    account = environ.get("SERVICE_ACCOUNT_DIR") or SERVICE_ACCOUNT
    try:
        with open(os.path.join(account, "namespace"), encoding="utf-8") as f:
            namespace = f.read().strip()
    except (OSError, ValueError):
        raise ValueError("cannot read the service account's namespace") from None
    return Settings(
        url=_server_url(environ.get("API_URL", "api.fivenines.io")),
        tls=_authorities(environ),
        node=node,
        cluster_name=text(environ.get("CLUSTER_NAME")),
        chart_version=text(environ.get("CHART_VERSION")),
        key_file=environ.get("KEY_FILE") or "/etc/fivenines/key/key",
        secret_dir=environ.get("SECRET_DIR") or "/etc/fivenines/secret",
        secret_name=environ.get("SECRET_NAME") or "fivenines-agent",
        namespace=namespace,
        kubernetes_url=_kubernetes_url(environ),
        service_account=account,
        liveness_file=environ.get("LIVENESS_FILE") or "/run/fivenines/alive",
    )


# API_URL and API_CA_FILE mean what they mean for the Linux agent
# (Five-Nines-io/fivenines_agent#501), whose module is to replace these two
# functions: it also takes the system's list, and DER.


def _server_url(value):
    """API_URL as scheme://host[:port]. A host alone is HTTPS, but for the name
    localhost. Plain http is for this machine: each request carries the
    cluster's secret. The value is never quoted back: it can hold a password."""
    value = value.strip()
    try:
        parts = urlsplit(value if "://" in value else f"//{value}")
        host = parts.hostname or ""
        # Reading the port raises when it is not one.
        usable = parts.port != 0 and _HOST.fullmatch(parts.netloc)
    except ValueError:
        usable = False
    if not usable or parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ValueError("API_URL is not host, host:port or https://host:port")
    scheme = parts.scheme or ("http" if host == "localhost" else "https")
    if scheme not in ("http", "https"):
        raise ValueError("API_URL is not an https address")
    if scheme == "http" and not _loopback(host):
        raise ValueError("API_URL asks for plain http, allowed for this machine only")
    return f"{scheme}://{parts.netloc}"


def _loopback(host):
    try:
        return host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _authorities(environ):
    """The bundled list, and what API_CA_FILE holds when API_URL is set. A file
    that cannot be used stops the agent: it never goes on with less."""
    context = ssl.create_default_context(cafile=certifi.where())
    path = environ.get("API_CA_FILE", "").strip()
    if path and "API_URL" in environ:
        try:
            context.load_verify_locations(cafile=path)
        except (OSError, ValueError) as e:  # ssl.SSLError is an OSError
            raise ValueError(
                f"API_CA_FILE {path} cannot be used ({type(e).__name__}): it must "
                "hold your certificate authority, PEM"
            ) from None
    return context


def _kubernetes_url(environ):
    host = environ.get("KUBERNETES_SERVICE_HOST")
    if not host:
        raise ValueError("KUBERNETES_SERVICE_HOST is not set: not in a pod")
    if ":" in host:
        host = f"[{host}]"
    return f"https://{host}:{environ.get('KUBERNETES_SERVICE_PORT') or 443}"
