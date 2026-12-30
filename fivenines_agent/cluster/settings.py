"""What the pod's environment says. Read once, at start."""

import ipaddress
import os
import ssl
from typing import NamedTuple

import certifi

from fivenines_agent.server_address import (
    add_authorities,
    add_ca_file,
    ca_file,
    check_settings,
    parse_address,
)

# The one setting that weakens a check, off by default.
SKIP_VERIFY = "KUBELET_INSECURE_SKIP_VERIFY"

SERVICE_ACCOUNT = "/var/run/secrets/kubernetes.io/serviceaccount"
# In the directory of the enrollment key, from the same Secret: the authority of
# its server, with that server's address beside it.
AUTHORITY = ("authority", "ca.crt")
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
    key_file = environ.get("KEY_FILE") or "/etc/fivenines/key/key"
    url, tls = _server(os.path.dirname(key_file))
    return Settings(
        url=url,
        tls=tls,
        node=node,
        cluster_name=text(environ.get("CLUSTER_NAME")),
        chart_version=text(environ.get("CHART_VERSION")),
        key_file=key_file,
        secret_dir=environ.get("SECRET_DIR") or "/etc/fivenines/secret",
        secret_name=environ.get("SECRET_NAME") or "fivenines-agent",
        namespace=namespace,
        kubernetes_url=_kubernetes_url(environ),
        service_account=account,
        verify_kubelets=environ.get(SKIP_VERIFY, "").strip().lower() != "true",
        liveness_file=environ.get("LIVENESS_FILE") or "/run/fivenines/alive",
    )


def _server(key_directory):
    """(API_URL as address() spells it, the authorities its certificate is
    checked against), as the Linux agent reads API_URL and API_CA_FILE. But no
    address is fivenines.io's here: one that was lost would send it the key of
    another server. When API_CA_FILE names no authority, the key's Secret may."""
    given = os.environ.get("API_URL")
    if given is None:
        raise ValueError(
            "API_URL is not set: the address of the Fivenines server, "
            "https://api.fivenines.io for fivenines.io"
        )
    url = address(given)
    check_settings()
    from fivenines_agent.cluster import vault  # which takes address() from here

    def read(version):
        # A list of its own for each version read: one that is gone leaves nothing.
        tls = ssl.create_default_context(cafile=certifi.where())
        add_authorities(tls)
        if ca_file() is None:
            _add_the_keys_authority(tls, version, url)
        return tls

    try:
        return url, vault.of_one_version(key_directory, read)
    except vault.VaultError as e:
        raise ValueError(str(e)) from None


def _add_the_keys_authority(tls, version, url):
    """Trust the authority that the key's Secret holds, if it holds one, for the
    server whose address stands beside it. That Secret can change while the pod
    starts: one server is never checked with the authority of another, nor
    without its own."""
    from fivenines_agent.cluster import vault

    path = os.path.join(version, *AUTHORITY)
    try:
        beside = vault.read_address(os.path.dirname(path))
    except (OSError, ValueError):
        beside = ""  # shown as one that cannot be read
    try:
        os.lstat(path)
    except FileNotFoundError:
        if beside is None:
            return  # nothing of that Secret is mounted there
        path = None
    except OSError:
        pass  # there, and add_ca_file() says that it cannot be read
    if not vault.may_go(beside, url):
        raise vault.VaultError(
            f"what the key's Secret holds is for {vault.shown(beside)}, and this "
            f"process reports to {url}: ending, for Kubernetes to start it again "
            "with what that Secret holds now"
        )
    if path is None:
        return
    try:
        add_ca_file(tls, path)
    except ValueError as e:
        # The setting of that name is not where it came from.
        said = str(e).replace("API_CA_FILE", "the authority", 1)
        raise vault.VaultError(said) from None


def _kubernetes_url(environ):
    host = environ.get("KUBERNETES_SERVICE_HOST")
    if not host:
        raise ValueError("KUBERNETES_SERVICE_HOST is not set: not in a pod")
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"https://{host}:{environ.get('KUBERNETES_SERVICE_PORT') or 443}"
