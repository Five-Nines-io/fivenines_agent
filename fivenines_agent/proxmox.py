"""
Proxmox VE monitoring collector.

Collects metrics from Proxmox VE clusters and standalone nodes including:
- Cluster status and quorum
- Node resources (CPU, memory, uptime)
- VM metrics (QEMU/KVM)
- LXC container metrics
- Storage pool usage
- Backups (#156): per-guest latest backup per storage, vzdump task outcomes,
  backup job definitions and guests covered by no job -- everything the server
  needs to answer "has every guest had a backup in the last N hours, whatever
  the target" without a new credential (all four reads sit inside PVEAuditor)
- Subscription (#348): the subscription status of the node the agent runs on
"""

import datetime
import ipaddress
import platform
import re
import socket
import time

import psutil

from fivenines_agent.cache import TTLCache
from fivenines_agent.debug import debug, log
from fivenines_agent.scrub import ERROR_MAX_LEN, ERROR_PRE_REDACT_MAX_LEN, FIELD_MAX_LEN
from fivenines_agent.scrub import as_bool as _as_bool
from fivenines_agent.scrub import as_int as _as_int
from fivenines_agent.scrub import log_safe as _log_safe
from fivenines_agent.scrub import scrub_message
from fivenines_agent.scrub import scrub_str as _scrub_str

try:
    from proxmoxer import ProxmoxAPI
except ImportError:  # pragma: no cover
    ProxmoxAPI = None  # type: ignore[assignment, misc]


# The wire and log sanitation of customer-controlled values (_scrub_str,
# _log_safe, scrub_message) and its caps live in scrub.py, shared with the PBS
# collector.

# --- backups block (#156) ---------------------------------------------------
#
# The storage content listing is the most expensive call this collector makes
# (a PBS datastore with thousands of snapshots, proxied through to PBS) and
# backup age has a granularity of hours, so the whole block is computed once
# per BACKUPS_CACHE_TTL through the shared TTLCache and re-emitted with `age_s`
# in between. Not a config key: config["proxmox"] is splatted into
# proxmox_metrics(**config), so a key the server started sending would be a
# TypeError on every older agent and kill the whole Proxmox collector there.
BACKUPS_CACHE_TTL = 600

# Wall-clock budget for one build of the block. proxmoxer bounds each request
# at 5s (its default `timeout`), but the block chains 1 + 2*nodes + storages
# + 2 requests, so a wedged PVE/PBS could otherwise hold the single-threaded,
# WatchdogSec=90 collection loop for a minute (the docker COLLECT_DEADLINE /
# openvpn _COLLECT_DEADLINE / agent PING_LOOP_DEADLINE posture). Once the
# budget is spent, every remaining read is SKIPPED and recorded in `errors`
# under its own scope with _DEADLINE_MESSAGE, so the server reads its guests
# as unknown -- a short block is never mistaken for a complete one. The budget
# is checked BETWEEN reads, so on a healthy endpoint the worst case is the
# ~10s ungated prefix (the node list + the one /storage config call, neither
# budget-gated) plus the budget plus one in-flight request; proxmoxer's 5s is
# an inactivity timeout, so a single slow-trickling PBS listing can still run
# past it (bounded by the response size, not the clock) -- the PVE API is the
# operator's own server.
BACKUPS_COLLECT_DEADLINE = 30
_DEADLINE_MESSAGE = 'skipped: backups collection deadline exceeded'

# Backup volumes are read from the prune-PREVIEW endpoint
# (GET /nodes/{n}/storage/{s}/prunebackups, always a dry run: the real prune is
# the DELETE method, which the agent never calls), NOT the content listing.
# The content listing filters backup volumes per-volume via
# check_volume_access -- an audit-only PVEAuditor token gets HTTP 200 with the
# backups REMOVED (confirmed on a real PVE, agent #156) and would need an
# allocate-class privilege. The prune preview returns the SAME present-volume
# evidence (volid, ctime, vmid, mark) under plain Datastore.Audit, with no
# check_volume_access filter and no write privilege. So the whole feature works
# under the PVEAuditor role the setup guide already provisions. It carries fewer
# fields than the content listing (no size / verification / encrypted); for a
# PBS storage those come from the PBS collector (pbs.py), joined through the
# storage row's `pbs` key. The allocate-gated content listing stays rejected:
# Datastore.Allocate also authorizes DELETING the backup volumes.
#
# The retention passed only decides each volume's `mark`, never which volumes
# are listed, and keep-last=1 (rather than keep-all=1, #246) is what makes the
# marks tell an unfinished PBS snapshot apart: see _drop_unfinished, which
# reads them on PBS storages only. Every storage gets the same params: the
# `protected` mark the block reads on the others is the same under both.
_PRUNE_BACKUPS_PARAMS = {'prune-backups': 'keep-last=1'}

# Hard caps on every array in the block. A trim is never silent: it lands in
# `errors` with scope "cap", because a trimmed guest_backups reads as "never
# backed up" for whoever fell off the end.
MAX_GUEST_BACKUPS = 5000
MAX_TASKS_PER_NODE = 50
MAX_BACKUP_JOBS = 200
MAX_NOT_BACKED_UP = 2000
# A degraded cluster (every node erroring, or 1000s of nodes past the deadline)
# must not emit an unbounded `errors` array. Past this many entries the tail is
# dropped and one 'cap'-scope error records how many, so the payload stays
# bounded without hiding that the read was massively incomplete.
MAX_ERRORS = 500
# A /storage 'nodes' option names cluster members, a few KB at most; one past
# this is not split (a hostile API could make that cost many times its size)
# and reads as "possibly enabled anywhere".
NODES_OPTION_MAX_CHARS = 65536

# Keyed on the connection identity (host, port, token id) the way ceph keys on
# its conf/keyring: proxmox_metrics builds a fresh ProxmoxCollector every tick,
# so the cache has to live at module level, and a re-pointed config must not be
# served the previous cluster's block for the rest of the TTL.
_backups_cache = TTLCache()

# --- subscription (#348) ------------------------------------------------------
#
# GET /nodes/{node}/subscription answers every token (pve-manager:
# `permissions => { user => 'all' }`): `status` always, `nextduedate` only to a
# token with Sys.Audit on /nodes/{node} (PVEAuditor has it). The status set is
# pve-manager's return schema; before PVE 7.3 (the switch to
# Proxmox::RS::Subscription) the same values were spelled 'Active', 'NotFound',
# 'New', 'Invalid', hence the lower-casing. The key and the server id are never
# read into the payload.
SUBSCRIPTION_STATUSES = frozenset(
    {'new', 'notfound', 'active', 'invalid', 'expired', 'suspended'}
)
_DUE_DATE = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}')


def _scrub_csv(value, max_len=FIELD_MAX_LEN):
    """Scrub a comma-separated ID list (a job's `vmid`/`exclude`) WITHOUT
    splitting an ID. A plain char cap can turn ",224" into ",22" and name a
    guest that was never configured; truncate at the last comma instead, so the
    result is always a prefix of WHOLE ids.
    """
    cleaned = _scrub_str(value, max_len=ERROR_PRE_REDACT_MAX_LEN)
    if cleaned is None or len(cleaned) <= max_len:
        return cleaned
    cut = cleaned.rfind(',', 0, max_len)
    return cleaned[:cut] if cut != -1 else cleaned[:max_len]


def _backup_error(errors, scope, message, node=None, storage=None):
    """Append one structured failure to the block's `errors` list.

    Per-storage entries are load-bearing, not diagnostics: the server's rule for
    a partial read is that a guest with NO backup found is `unknown`, never
    `never`/`aged`, because its backups may live on the storage that failed --
    which only works if the entry says WHICH storage. The message carries the
    API's own reason (a 403 naming the missing privilege is the hint the
    operator needs) through the same prefix-bound + redact + cap posture as the
    ceph error envelope.
    """
    errors.append({
        "scope": scope,
        # node/storage are customer-controlled (a hostile PVE can return an
        # oversized/NUL-laden node name); bound them like every other field.
        "node": _scrub_str(node),
        "storage": _scrub_str(storage),
        "message": scrub_message(message),
    })


def _cap_list(rows, limit, errors, noun, node=None):
    """Trim `rows` to `limit`, recording a 'cap'-scope error naming how many
    were dropped when it trims -- a trimmed array must never be mistaken for a
    complete one (a dropped guest_backups entry reads as "never backed up").
    """
    if len(rows) > limit:
        _backup_error(
            errors,
            'cap',
            f'{noun} capped at {limit}: {len(rows) - limit} dropped',
            node=node,
        )
        return rows[:limit]
    return rows


def _as_list_or_error(listing, errors, scope, node=None, storage=None):
    """Return `listing` if it is a list, else record a scoped error and return
    None. A dict/str/None envelope (a malformed response or a proxmoxer quirk)
    must never be iterated into a silent empty result -- that reads as "no
    backups" when the truth is "unreadable", the false all-clear this block
    exists to prevent.
    """
    if isinstance(listing, list):
        return listing
    _backup_error(
        errors, scope, 'unexpected response shape (not a list)',
        node=node, storage=storage,
    )
    return None


def _deadline_hit(deadline, errors, scope, node=None, storage=None):
    """True (and one `errors` entry recorded) when the block's wall-clock
    budget is spent; False when there is still time or no budget applies
    (`deadline` None, the unit-test entry point)."""
    if deadline is None or time.monotonic() < deadline:
        return False
    _backup_error(errors, scope, _DEADLINE_MESSAGE, node=node, storage=storage)
    return True


def _backup_content(storage):
    """Whether a storage's `content` set allows backups: one that lacks
    `backup` (lvmthin, zfspool, rbd...) cannot hold one, on any node. When
    `content` is missing (older PVE) or not a string, we assume it can."""
    content = storage.get("content")
    return not (isinstance(content, str) and "backup" not in content.split(","))


def _may_be_enabled_on(config, node_names):
    """Whether a storage's datacenter /storage `config` ({} when absent)
    leaves it possibly enabled on one of `node_names` (a set of str): not when
    it is disabled cluster-wide (`disable`), nor when its `nodes` option names
    none of them. Anything this cannot read -- no config entry (a token that
    cannot read /storage), a `disable` outside PVE's spellings, a `nodes` that
    is not a string -- is possible: the caller then names the storage as
    unknown. One set test per storage, so a long /nodes listing and many
    storages cost their sum, not their product."""
    if _pve_flag(config.get('disable')):
        return False
    nodes = config.get('nodes')
    if not isinstance(nodes, str) or len(nodes) > NODES_OPTION_MAX_CHARS:
        return True
    # PVE's own list syntax (PVE::Tools::split_list): ',' ';' or whitespace.
    allowed = set(nodes.replace(',', ' ').replace(';', ' ').split())
    return not allowed or not node_names.isdisjoint(allowed)


def _pve_flag(value):
    """A PVE 0/1 flag as a bool, or None when `value` is not one of PVE's own
    spellings -- a JSON bool, the integers 0/1, or "0"/"1" (a surrounding
    space, tab, CR or LF is stripped, nothing else). None for a missing value
    too, so "unknown" never reads as either answer."""
    if isinstance(value, str):
        value = value.strip(' \t\r\n')
    elif not isinstance(value, int):
        return None
    if value in (0, 1, '0', '1'):
        return _as_bool(value)
    return None


def _storage_shared(storage, config):
    """Whether a storage holds the same content on every node that lists it
    (PBS/NFS/CIFS/Ceph, or a storage marked shared by hand, e.g. dir/lvm/btrfs),
    or None when unknown.

    `storage` is the per-node /nodes/<n>/storage row, `config` the storage's
    datacenter /storage entry ({} when absent). The row's flag wins -- PVE's
    storage_info always sets it, 0 or 1 -- then the config's. None, never
    False, when neither carries it: "unknown" must not read as "not shared".
    Only PVE's own spellings are read (`_pve_flag`), and the value that
    decides is final: one outside them is unknown too, never True, and does
    not fall back to the config, since a wrong True tells the server to merge
    separate node-local disks into one.
    """
    for source in (storage, config):
        value = source.get('shared')
        if value is not None:
            return _pve_flag(value)
    return None


def _storage_enabled(storage):
    """Whether a storage is enabled on the node whose /nodes/<n>/storage row
    `storage` is, or None when unknown.

    PVE lists every storage of storage.cfg on every node, and storage_info sets
    the row's `enabled` to 0 (and never activates it) when the storage is
    disabled or its `nodes` option excludes that node -- so `enabled` is what
    tells such a row from a storage that is down there (both read active 0).
    Read from the row alone: the datacenter /storage config carries `disable`
    and `nodes`, not this per-node verdict. Only PVE's own spellings are read
    (`_pve_flag`); None, never False, otherwise: "unknown" must not read as
    "disabled".
    """
    return _pve_flag(storage.get('enabled'))


def _pbs_storage_ref(config):
    """Where a 'pbs' storage points: the key that lines a PVE guest's backups up
    with the PBS collector's own report of the same datastore.

    The PBS collector keys a backup group on (datastore, namespace, type, id),
    and a vmid alone is ambiguous there: two clusters backing up to one PBS
    both have a vm/100, told apart only by namespace. The PBS identity is the
    certificate fingerprint plus the datastore (pbs_contract_payload.json's
    pve_join_contract; proxmox_contract_payload.json's pbs_join_contract):
    `fingerprint` is the SHA-256 of the PBS certificate PVE pinned
    (lowercased, the spelling the PBS collector reports its own
    certificate in), null when PVE trusts a CA-signed certificate; a
    fingerprint alone is not unique (PBS VMs cloned from one template share
    their certificate), and `server` + `port` break that tie only against a
    reporter whose configured host (config["pbs"]["host"]:port) is remote.
    `namespace` is "" for the root namespace, which is how the PBS API itself
    spells it. None when the config does not name both a
    server and a datastore (a restricted token that could not read /storage).
    """
    server = config.get('server')
    datastore = config.get('datastore')
    if not server or not datastore:
        return None
    return {
        'server': _scrub_str(server),
        'port': _as_int(config.get('port')),
        'datastore': _scrub_str(datastore),
        'namespace': _scrub_str(config.get('namespace')) or '',
        'fingerprint': (_scrub_str(config.get('fingerprint')) or '').strip().lower() or None,
    }


def _record_failure(collection, flag, message):
    """Flip a section completeness flag off and record the first failure.

    `collection` is the mutable flags block collect() threads through every
    section. It is None when a _collect_* helper is exercised in isolation (the
    unit tests call them directly), in which case recording is a no-op so the
    helper's return value is unchanged. collect() runs the sections in a fixed
    order (cluster, nodes, vms, lxc, storage), so the first message recorded is
    deterministic: it wins, and later failures only flip their own flag.
    """
    if collection is None:
        return
    collection[flag] = False
    if collection["error"] is None:
        collection["error"] = message[:ERROR_MAX_LEN]


def _own_node_name():
    """This machine's PVE node name, or None when it has none.

    PVE names a node after uname's nodename up to its first dot
    (PVE::INotify::nodename). A name is not an identity: another cluster may
    have a node of the same name ("pve"), which is why the read is made only
    through this machine's own API (_api_is_this_machine)."""
    name = platform.node().split('.', 1)[0]
    return name or None


def _api_address(host):
    """The address part of a configured API host, as proxmoxer splits it
    (`name`, `name:port`, a bare IPv6 address, `[v6]` or `[v6]:port`), or
    None when there is none."""
    if not isinstance(host, str):
        return None
    if len(host.split(':')) > 2:
        if host.startswith('['):
            end = host.find(']')
            return host[1:end] if end > 1 else None
        return host
    return host.split(':', 1)[0] or None


def _api_is_this_machine(host):
    """True when the configured API host is this machine: the name localhost,
    or a name or address whose every address is a loopback address or one an
    interface of this machine carries. Anything that cannot be settled (no
    address, a name that does not resolve, interfaces that cannot be listed)
    is False: the subscription is attributed to this host, so it is read only
    when the node that answers is certainly this one."""
    name = _api_address(host)
    if name is None:
        return False
    if name.rstrip('.').lower() == 'localhost':
        return True
    try:
        # An IPv6 zone is kept (ipaddress compares it): a link-local
        # address is unique on its own link only.
        resolved = {
            ipaddress.ip_address(info[4][0])
            for info in socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
        }
        local = {
            ipaddress.ip_address(addr.address)
            for addrs in psutil.net_if_addrs().values()
            for addr in addrs
            if addr.family in (socket.AF_INET, socket.AF_INET6)
        }
    except Exception as e:
        log(
            f"Proxmox API host {_log_safe(name)} not settled as this machine: "
            f"{_log_safe(str(e))}",
            'debug',
        )
        return False
    return bool(resolved) and all(a.is_loopback or a in local for a in resolved)


def _due_date(value):
    """A next due date as PVE writes it (YYYY-MM-DD), else None."""
    if not isinstance(value, str) or not _DUE_DATE.fullmatch(value):
        return None
    try:
        datetime.date.fromisoformat(value)
    except ValueError:
        return None
    return value


def _subscription_fields(info):
    """{status, next_due_date} from a subscription answer, None when the
    answer carries no known status (a read that cannot be trusted is unknown,
    never "no subscription")."""
    if not isinstance(info, dict):
        return None
    status = info.get('status')
    if not isinstance(status, str) or status.lower() not in SUBSCRIPTION_STATUSES:
        return None
    return {
        'status': status.lower(),
        'next_due_date': _due_date(info.get('nextduedate')),
    }


class ProxmoxCollector:
    """Collector for Proxmox VE metrics."""

    def __init__(self, host="localhost", port=8006,
                 token_id=None, token_secret=None, verify_ssl=True):
        """
        Initialize Proxmox connection.

        Args:
            host: Proxmox host address
            port: Proxmox API port (default 8006)
            token_id: API token ID for token auth (e.g., user@pam!mytoken)
            token_secret: API token secret
            verify_ssl: Whether to verify SSL certificates
        """
        self.host = host
        self.port = port
        self.verify_ssl = verify_ssl
        self.proxmox = None
        # Identity of the cluster this collector talks to, for the backups TTL
        # cache. verify_ssl is part of it (a TLS-posture change must invalidate);
        # the secret is deliberately not, so it never sits in a cache key -- a
        # rotated secret on the same token_id serves the same cluster's block
        # for at most the TTL, which is benign.
        self._backups_cache_key = (host, port, token_id, verify_ssl)
        self._connect(token_id, token_secret)

    def _connect(self, token_id, token_secret):
        """Establish connection to Proxmox API."""
        try:
            if token_id and token_secret:
                # Token-based authentication
                self.proxmox = ProxmoxAPI(
                    self.host,
                    port=self.port,
                    user=token_id.split('!')[0] if '!' in token_id else token_id,
                    token_name=token_id.split('!')[1] if '!' in token_id else None,
                    token_value=token_secret,
                    verify_ssl=self.verify_ssl
                )
                log(f"Connected to Proxmox at {self.host}:{self.port} using API token", 'debug')
            else:
                log("No valid authentication credentials provided for Proxmox", 'error')
        except Exception as e:
            log(f"Failed to connect to Proxmox at {self.host}:{self.port}: {e}", 'error')
            self.proxmox = None

    def _safe_append(self, data, metric_name, value, labels):
        """Safely append a metric to the data list."""
        try:
            if value is not None:
                data.append({
                    'name': metric_name,
                    'value': value,
                    'labels': labels
                })
        except Exception as e:
            log(f"Error appending metric {metric_name}: {e}", 'error')

    def collect(self):
        """Collect all Proxmox metrics.

        Returns None when the Proxmox API is unreachable (host down, connection
        refused, or auth failure). proxmoxer builds the token-auth client
        lazily, so an unreachable API is not caught at construction time --
        every request raises instead. Left un-normalized the result would be
        an empty-but-shaped dict a reachable node can never produce (it always
        reports a version and lists at least itself) yet still easy to misread
        as "empty but healthy". Collapsing whole-module failure to None gives
        the server one unambiguous signal -- data["proxmox"] is null iff the
        API was unreachable -- instead of inferring reachability from empty
        arrays.

        A non-null payload also carries an explicit `collection` flags block
        (reachable / cluster_ok / nodes_ok / guests_ok / storage_ok / error),
        ceph-style, so the server no longer has to infer per-section
        completeness from the payload shape. Each *_ok flag is True iff every
        API call backing that section succeeded (`guests_ok` covers both the
        qemu and lxc loops); `error` is the first failure message. The key
        disambiguation the block adds: cluster:null with cluster_ok True is a
        genuine standalone node, whereas cluster:null with cluster_ok False is
        a clustered reporter whose /cluster/status call failed -- two shapes
        the server otherwise could not tell apart. See
        tests/fixtures/proxmox_contract_payload.json.

        `backups` (#156) is the one section OUTSIDE the flags block. It carries
        its own three-level signal -- key absent (older agent: "unknown"),
        null (the block could not be built at all), or an object whose
        `errors` list names every sub-read that failed -- and never touches
        `collection`: on the server completeness_score is a stored generated
        column over the five flags that elects the authoritative reporter, so
        a sixth bit would be a migration plus a rollout window in which every
        not-yet-upgraded reporter loses authority. The _storage_config_map
        precedent, applied to a whole block.

        `subscription` (#348) sits outside the flags block for the same
        reason: {status, next_due_date} of the node the agent runs on
        (_own_node_name), each reporter its own node, or null when it could
        not be read (the configured API is not this machine's own, no such
        node, the API refused or failed, an answer with no known status).
        Null is unknown, never "no subscription": that is status 'notfound'.
        """
        if not self.proxmox:
            return None

        result = {
            'version': None,
            'cluster': None,
            'nodes': [],
            'vms': [],
            'lxc': [],
            'storage': [],
            'backups': None,
            'subscription': None,
            'collection': {
                'reachable': False,
                'cluster_ok': True,
                'nodes_ok': True,
                'guests_ok': True,
                'storage_ok': True,
                'error': None,
            },
        }
        collection = result['collection']

        reachable = False

        try:
            # Get Proxmox version
            version_info = self.proxmox.version.get()
            result['version'] = version_info.get('version', 'unknown')
            reachable = True
            log(f"Proxmox version: {result['version']}", 'debug')
        except Exception as e:
            log(f"Error getting Proxmox version: {e}", 'error')

        if not reachable:
            # /version failed. Probe the node listing before declaring the
            # whole module unreachable: a reachable-but-restricted token whose
            # /version is denied still enumerates nodes and must count as
            # reachable (partial payload), whereas a down/unreachable API fails
            # here too and yields a None payload the server reads as
            # unreachable.
            try:
                self.proxmox.nodes.get()
                reachable = True
            except Exception as e:
                log(f"Proxmox API unreachable, skipping collection: {e}", 'debug')
                return None

        # We reached this point, so the API responded (an unreachable API
        # returned None above). State reachability explicitly rather than
        # leaving the server to re-derive it from a non-null payload.
        collection['reachable'] = True

        # Collect cluster status
        try:
            result['cluster'] = self._collect_cluster(collection)
        except Exception as e:
            log(f"Error collecting cluster metrics: {e}", 'error')
            _record_failure(collection, 'cluster_ok', 'cluster status query failed')

        # Collect node metrics
        try:
            result['nodes'] = self._collect_nodes(collection)
        except Exception as e:
            log(f"Error collecting node metrics: {e}", 'error')
            _record_failure(collection, 'nodes_ok', 'node listing failed')

        # Collect VM metrics
        try:
            result['vms'] = self._collect_vms(collection)
        except Exception as e:
            log(f"Error collecting VM metrics: {e}", 'error')
            _record_failure(collection, 'guests_ok', 'node listing failed')

        # Collect LXC metrics
        try:
            result['lxc'] = self._collect_lxc(collection)
        except Exception as e:
            log(f"Error collecting LXC metrics: {e}", 'error')
            _record_failure(collection, 'guests_ok', 'node listing failed')

        # Collect storage metrics
        try:
            result['storage'] = self._collect_storage(collection)
        except Exception as e:
            log(f"Error collecting storage metrics: {e}", 'error')
            _record_failure(collection, 'storage_ok', 'node listing failed')

        # The node's own subscription (#348): outside `collection` like the
        # backups block; a failed read is subscription:null, nothing else.
        result['subscription'] = self._collect_subscription()

        # Backups block (#156): deliberately NOT recorded into `collection`
        # (see the docstring). A failure here is backups:null, nothing else.
        try:
            result['backups'] = self._collect_backups()
        except Exception as e:
            log(f"Error collecting backup metrics: {e}", 'error')
            result['backups'] = None

        return result

    def _collect_cluster(self, collection=None):
        """Collect cluster status information.

        Returns None both for a genuine standalone node (no cluster-type entry
        in /cluster/status) and when the /cluster/status call itself fails --
        but only the latter flips cluster_ok, so the server can tell the two
        apart. A standalone node leaves cluster_ok True.

        `members` (server #1366) names each node corosync lists, with its
        `online` flag, sorted by name. A DOWN node drops out of every
        per-node section (each call to it raises), so this is the only place
        the payload names it: the counts alone say a node is missing, never
        which one. A node entry without a string name still counts but is not
        listed.
        """
        try:
            cluster_status = self.proxmox.cluster.status.get()

            cluster_info = None
            nodes_total = 0
            nodes_online = 0
            members = []

            for item in cluster_status:
                if item.get('type') == 'cluster':
                    cluster_info = {
                        'name': item.get('name'),
                        'quorate': item.get('quorate', 0) == 1,
                        'nodes': item.get('nodes', 0),
                        'nodes_online': 0  # Will be counted below
                    }
                elif item.get('type') == 'node':
                    nodes_total += 1
                    # One reading for the count and the member, so the two
                    # can never disagree about a node.
                    online = item.get('online', 0) == 1
                    if online:
                        nodes_online += 1
                    name = item.get('name')
                    if isinstance(name, str) and name:
                        members.append({'name': name, 'online': online})

            if cluster_info:
                cluster_info['nodes'] = nodes_total
                cluster_info['nodes_online'] = nodes_online
                cluster_info['members'] = sorted(members, key=lambda m: m['name'])
                return cluster_info

            # Single node (not in cluster)
            return None

        except Exception as e:
            log(f"Error getting cluster status: {e}", 'debug')
            _record_failure(collection, 'cluster_ok', 'cluster status query failed')
            return None

    def _collect_nodes(self, collection=None):
        """Collect metrics for all nodes."""
        nodes = []
        try:
            node_list = self.proxmox.nodes.get()

            for node_info in node_list:
                node_name = node_info.get('node')
                if not node_name:
                    continue

                try:
                    # Get detailed node status
                    node_status = self.proxmox.nodes(node_name).status.get()

                    # Count running VMs and LXC containers
                    vms_running = 0
                    lxc_running = 0

                    try:
                        qemu_list = self.proxmox.nodes(node_name).qemu.get()
                        vms_running = sum(1 for vm in qemu_list if vm.get('status') == 'running')
                    except Exception:
                        pass  # nosec B110  # a failed guest listing leaves this node's running count at 0

                    try:
                        lxc_list = self.proxmox.nodes(node_name).lxc.get()
                        lxc_running = sum(1 for ct in lxc_list if ct.get('status') == 'running')
                    except Exception:
                        pass  # nosec B110  # a failed guest listing leaves this node's running count at 0

                    node_data = {
                        'name': node_name,
                        'status': node_info.get('status', 'unknown'),
                        'cpu_usage': node_info.get('cpu') or 0,
                        'memory_used': node_info.get('mem') or 0,
                        'memory_total': node_info.get('maxmem') or 0,
                        'uptime': node_status.get('uptime') or 0,
                        'vms_running': vms_running,
                        'lxc_running': lxc_running
                    }
                    nodes.append(node_data)

                except Exception as e:
                    log(f"Error getting status for node {node_name}: {e}", 'error')
                    _record_failure(
                        collection,
                        'nodes_ok',
                        f'node {node_name}: status query failed',
                    )

        except Exception as e:
            log(f"Error listing nodes: {e}", 'error')
            _record_failure(collection, 'nodes_ok', 'node listing failed')

        return nodes

    def _collect_vms(self, collection=None):
        """Collect metrics for all QEMU/KVM VMs."""
        vms = []
        try:
            node_list = self.proxmox.nodes.get()

            for node_info in node_list:
                node_name = node_info.get('node')
                if not node_name:
                    continue

                try:
                    # full=1 makes Proxmox query each VM's QEMU monitor for
                    # diskread/diskwrite. Without it those fields are null.
                    # ~3ms per running VM extra.
                    qemu_list = self.proxmox.nodes(node_name).qemu.get(full=1)

                    for vm in qemu_list:
                        vmid = vm.get('vmid')
                        if vmid is None:
                            continue

                        vm_data = {
                            'vmid': vmid,
                            'name': vm.get('name', f'vm-{vmid}'),
                            'node': node_name,
                            'status': vm.get('status', 'unknown'),
                            'cpu_usage': vm.get('cpu') or 0,
                            'memory_used': vm.get('mem') or 0,
                            'memory_max': vm.get('maxmem') or 0,
                            'disk_read': vm.get('diskread') or 0,
                            'disk_write': vm.get('diskwrite') or 0,
                            'net_in': vm.get('netin') or 0,
                            'net_out': vm.get('netout') or 0,
                            'uptime': vm.get('uptime') or 0
                        }
                        vms.append(vm_data)

                except Exception as e:
                    log(f"Error getting VMs for node {node_name}: {e}", 'error')
                    _record_failure(
                        collection,
                        'guests_ok',
                        f'node {node_name}: qemu query failed',
                    )

        except Exception as e:
            log(f"Error listing VMs: {e}", 'error')
            _record_failure(collection, 'guests_ok', 'node listing failed')

        return vms

    def _collect_lxc(self, collection=None):
        """Collect metrics for all LXC containers."""
        containers = []
        try:
            node_list = self.proxmox.nodes.get()

            for node_info in node_list:
                node_name = node_info.get('node')
                if not node_name:
                    continue

                try:
                    lxc_list = self.proxmox.nodes(node_name).lxc.get()

                    for ct in lxc_list:
                        vmid = ct.get('vmid')
                        if vmid is None:
                            continue

                        ct_data = {
                            'vmid': vmid,
                            'name': ct.get('name', f'ct-{vmid}'),
                            'node': node_name,
                            'status': ct.get('status', 'unknown'),
                            'cpu_usage': ct.get('cpu') or 0,
                            'memory_used': ct.get('mem') or 0,
                            'memory_max': ct.get('maxmem') or 0,
                            'disk_read': ct.get('diskread') or 0,
                            'disk_write': ct.get('diskwrite') or 0,
                            'net_in': ct.get('netin') or 0,
                            'net_out': ct.get('netout') or 0,
                            'uptime': ct.get('uptime') or 0
                        }
                        containers.append(ct_data)

                except Exception as e:
                    log(f"Error getting LXC containers for node {node_name}: {e}", 'error')
                    _record_failure(
                        collection,
                        'guests_ok',
                        f'node {node_name}: lxc query failed',
                    )

        except Exception as e:
            log(f"Error listing LXC containers: {e}", 'error')
            _record_failure(collection, 'guests_ok', 'node listing failed')

        return containers

    def _storage_config_map(self):
        """Map storage id -> its datacenter /storage config entry.

        The per-node /nodes/<n>/storage endpoint returns runtime status
        (total/used/avail/active) plus the row's own 'shared' and 'enabled'
        flags; the 'pool' property -- a zfspool's ZFS dataset (e.g.
        'rpool/data'), an rbd/cephfs's Ceph pool -- and the 'pbs' target live
        in the cluster-wide datacenter storage config (/storage), which is also
        the 'shared' fallback and, for the backups block, the source of the
        'disable'/'nodes' that `_may_be_enabled_on` reads. One call per
        collect, used to enrich each per-node storage row (the ZFS<->Proxmox
        join key, issue #49).
        Best-effort: a restricted token that cannot read /storage, or an older
        PVE, yields {} and no enrichment rather than failing the storage
        section -- deliberately NOT threaded through the `collection` flags
        block, so it never flips storage_ok.
        """
        config = {}
        try:
            for entry in self.proxmox.storage.get():
                storage_id = entry.get('storage')
                if storage_id:
                    config[storage_id] = entry
        except Exception as e:
            log(f"Error listing datacenter storage config: {e}", 'debug')
        return config

    def _collect_storage(self, collection=None):
        """Collect metrics for all storage pools."""
        storage_pools = []
        try:
            node_list = self.proxmox.nodes.get()

            # Datacenter storage config (/storage), one cluster-wide call, maps
            # storage id -> its config entry so each per-node storage row can be
            # enriched with 'pool' (the ZFS<->Proxmox join key, issue #49), and
            # 'shared' when the row itself does not carry the flag.
            config_map = self._storage_config_map()

            for node_info in node_list:
                node_name = node_info.get('node')
                if not node_name:
                    continue

                try:
                    storage_list = self.proxmox.nodes(node_name).storage.get()

                    for storage in storage_list:
                        storage_name = storage.get('storage')
                        if not storage_name:
                            continue

                        storage_data = {
                            'name': storage_name,
                            'node': node_name,
                            'type': storage.get('type', 'unknown'),
                            'total': storage.get('total') or 0,
                            'used': storage.get('used') or 0,
                            'available': storage.get('avail') or 0,
                            'active': storage.get('active', 0) == 1
                        }

                        # 'shared' is what tells one shared storage, listed
                        # once per node, from node-local storages that merely
                        # share an id ('local-lvm' on every node, different
                        # disks, possibly of identical size). Omitted (never
                        # null) when unknown, like 'pool'.
                        shared = _storage_shared(
                            storage, config_map.get(storage_name, {})
                        )
                        if shared is not None:
                            storage_data['shared'] = shared

                        # 'enabled' false: the storage is disabled, or its
                        # 'nodes' option excludes this node, which PVE still
                        # lists with active 0 -- not a storage that is down
                        # here. Omitted (never null) when unknown, like
                        # 'shared'.
                        enabled = _storage_enabled(storage)
                        if enabled is not None:
                            storage_data['enabled'] = enabled

                        # Additive 'pool' enrichment: present only for storage
                        # types that carry one (zfspool/rbd/cephfs), omitted
                        # (never null) otherwise, so 'pool' adds nothing to a
                        # host with only dir/lvmthin.
                        pool = config_map.get(storage_name, {}).get('pool')
                        if pool is not None:
                            storage_data['pool'] = pool

                        # Same additive posture for the PBS join key: present
                        # only on a 'pbs' storage whose config names a server
                        # and a datastore.
                        if storage_data['type'] == 'pbs':
                            pbs_ref = _pbs_storage_ref(config_map.get(storage_name, {}))
                            if pbs_ref is not None:
                                storage_data['pbs'] = pbs_ref

                        storage_pools.append(storage_data)

                except Exception as e:
                    log(f"Error getting storage for node {node_name}: {e}", 'error')
                    _record_failure(
                        collection,
                        'storage_ok',
                        f'node {node_name}: storage query failed',
                    )

        except Exception as e:
            log(f"Error listing storage: {e}", 'error')
            _record_failure(collection, 'storage_ok', 'node listing failed')

        return storage_pools

    # --- subscription (#348) ------------------------------------------------

    def _collect_subscription(self):
        """The `subscription` field: see collect()'s docstring."""
        node = _own_node_name()
        if node is None:
            return None
        if not _api_is_this_machine(self.host):
            log(
                "Proxmox subscription not read: the configured API is not "
                "this machine's own",
                'debug',
            )
            return None
        try:
            info = self.proxmox.nodes(node).subscription.get()
        except Exception as e:
            log(
                f"Proxmox subscription of node {_log_safe(node)} not read: "
                f"{_log_safe(str(e))}",
                'debug',
            )
            return None
        fields = _subscription_fields(info)
        if fields is None:
            log(
                f"Proxmox subscription of node {_log_safe(node)}: no known status",
                'debug',
            )
        return fields

    # --- backups block (#156) -----------------------------------------------

    def _collect_backups(self):
        """Return the `backups` block, computed at most once per TTL.

        The cached value is (computed_at_monotonic, block); every tick inside
        the TTL re-emits the same block with a fresh `age_s` = seconds since it
        was computed, the subscribed_age_s / handshake-age pattern: the server
        anchors freshness as received_at - age_s and never trusts the agent's
        wall clock. `age_s` is taken when the tick collects; the time from
        the tick's start to the payload's delivery travels beside it, as the
        synchronizer's QUEUED_MS_HEADER (#246). `latest_ctime` and the task
        times are PVE's own data timestamps and pass through untouched.

        store_if rejects None so a failed build (node listing down) is retried
        next tick and a recovered API is reported promptly instead of serving
        the failure for the rest of the TTL. A PARTIAL block (some sub-read in
        `errors`) IS cached: retrying a 403 every tick would not change it, and
        the per-storage errors already tell the server what is missing.
        """
        cached = _backups_cache.get_or_compute(
            self._backups_cache_key,
            BACKUPS_CACHE_TTL,
            self._build_backups_block,
            store_if=lambda value: value is not None,
        )
        if cached is None:
            return None
        computed_at, block = cached
        age = int(time.monotonic() - computed_at)
        return {'age_s': max(age, 0), **block}

    def _build_backups_block(self):
        """One full pass over the four reads. None iff the node listing fails
        (nothing below can run without it); every other failure is an entry
        in `errors` and the block is still emitted with whatever was read."""
        deadline = time.monotonic() + BACKUPS_COLLECT_DEADLINE
        try:
            node_list = self.proxmox.nodes.get()
        except Exception as e:
            log(f"Error listing nodes for backups: {_log_safe(e)}", 'error')
            return None
        # A non-list node envelope is a build failure, not an empty cluster:
        # backups:null, never a block of empty arrays the server reads as
        # "no backups anywhere".
        if not isinstance(node_list, list):
            log("Proxmox node listing for backups was not a list", 'error')
            return None

        node_names = [
            n.get('node') for n in node_list if isinstance(n, dict) and n.get('node')
        ]
        errors = []
        block = {
            'guest_backups': self._collect_guest_backups(node_names, errors, deadline),
            'tasks': self._collect_vzdump_tasks(node_names, errors, deadline),
            'jobs': self._collect_backup_jobs(errors, deadline),
            'not_backed_up': self._collect_not_backed_up(errors, deadline),
            'errors': errors,
        }
        # Bound the errors array itself (a 1000-node cluster past the deadline
        # would otherwise emit thousands of entries). errors is the same list
        # referenced by block['errors'], so trim it in place.
        if len(errors) > MAX_ERRORS:
            dropped = len(errors) - (MAX_ERRORS - 1)
            del errors[MAX_ERRORS - 1:]
            _backup_error(errors, 'cap', f'errors capped at {MAX_ERRORS}: {dropped} dropped')
        # Stamped AFTER the reads, like TTLCache's own timestamp, so a slow
        # PBS listing is not charged against the block's age.
        return (time.monotonic(), block)

    def _collect_guest_backups(self, node_names, errors, deadline=None):
        """Latest backup per (vmid, storage), aggregated agent-side.

        The raw listing is never shipped: a PBS datastore with thousands of
        snapshots would otherwise put thousands of entries on every emission.
        One entry per guest x storage-with-backups, carrying the latest
        volume's ctime/volid, its protected flag (prune `mark`), and a count.

        A SHARED storage (PBS/NFS/CIFS) is the same content from every node,
        so it is listed once -- from the first node where it is active -- and
        emitted with node:null; a local storage is listed per node with node
        set. The `shared` flag is `_storage_shared`'s: the per-node row's when it
        carries one, else the datacenter /storage config's; a storage whose flag
        is unknown (an unusable value is final) is listed per node, like a local
        one, whatever its type. A storage that is inactive everywhere it is
        seen is not listed (the call would only fail) but IS recorded as an
        error naming it, so the server treats its guests as unknown -- except
        on a node where it is KNOWN not enabled (disabled, or outside its
        `nodes` option): that row is skipped without an error, since PVE never
        activates it there. A shared storage seen ONLY on such rows is named
        when some node could not be listed this build, since that node may be
        the one it is enabled on -- unless its /storage config rules that out
        (`_may_be_enabled_on`). Volumes are read from the prune-preview
        endpoint (works under Datastore.Audit); a read that fails -- e.g. a PBS
        storage whose PBS credentials lack prune rights -- is a storage-scoped
        error, so those guests read unknown.
        """
        config_map = self._storage_config_map()
        latest = {}
        shared_done = set()
        shared_inactive = set()
        # Storages seen on a row where they are not known disabled, whatever
        # their shared flag (each such sighting ends in a listing or an error),
        # and shared ones seen on a row where they are.
        enabled_seen = set()
        shared_not_enabled = {}
        unread_nodes = []

        for node_name in node_names:
            if _deadline_hit(deadline, errors, 'storage', node=node_name):
                unread_nodes.append(node_name)
                continue
            try:
                storage_list = self.proxmox.nodes(node_name).storage.get()
            except Exception as e:
                log(
                    f"Error listing storage on {_log_safe(node_name)} "
                    f"for backups: {_log_safe(e)}",
                    'error',
                )
                _backup_error(
                    errors, 'storage', f'storage listing failed: {e}', node=node_name
                )
                unread_nodes.append(node_name)
                continue
            storage_list = _as_list_or_error(storage_list, errors, 'storage', node=node_name)
            if storage_list is None:
                unread_nodes.append(node_name)
                continue

            unreadable_row = False
            for storage in storage_list:
                raw_sid = storage.get('storage') if isinstance(storage, dict) else None
                # A storage id is a string: a row without one (a hostile or
                # broken API) cannot be looked up, and would null the whole
                # block. It may have been where a shared storage is enabled, so
                # its node then counts as not read for the 'not read' rule.
                if not isinstance(raw_sid, str) or not raw_sid:
                    unreadable_row = True
                    continue
                if not _backup_content(storage):
                    continue
                storage_name = _scrub_str(raw_sid)
                # Unknown (None) is listed per node, like a local storage,
                # whatever its type: listing shared content twice costs a call,
                # merging two local storages would hide one node's backups.
                shared = _storage_shared(storage, config_map.get(raw_sid, {}))
                # Not enabled on this node (disabled, or outside its `nodes`
                # option): the operator took it out of service there and PVE
                # never activates it -- listing it would fail every TTL and
                # keep the block partial. An `enabled` outside PVE's spellings
                # is unknown and listed anyway.
                if _storage_enabled(storage) is False:
                    if shared:
                        shared_not_enabled.setdefault(storage_name, raw_sid)
                    continue
                enabled_seen.add(storage_name)
                active = _as_bool(storage.get('active', 0))

                if shared:
                    if storage_name in shared_done:
                        continue
                    if not active:
                        shared_inactive.add(storage_name)
                        continue
                    if _deadline_hit(
                        deadline, errors, 'storage', node=node_name, storage=storage_name
                    ):
                        # Budget spent: don't re-error for this storage on every
                        # later node (the deadline is global once hit).
                        shared_done.add(storage_name)
                        shared_inactive.discard(storage_name)
                        continue
                    # Mark done only on a SUCCESSFUL listing, so a transient
                    # failure on this node lets the next ACTIVE node retry the
                    # same shared storage rather than freezing its guests unknown.
                    if self._merge_backup_volumes(
                        node_name, storage_name, None, latest, errors,
                        pbs=storage.get('type') == 'pbs',
                    ):
                        shared_done.add(storage_name)
                        shared_inactive.discard(storage_name)
                elif not active:
                    _backup_error(
                        errors,
                        'storage',
                        'storage not active on this node',
                        node=node_name,
                        storage=storage_name,
                    )
                elif not _deadline_hit(
                    deadline, errors, 'storage', node=node_name, storage=storage_name
                ):
                    self._merge_backup_volumes(
                        node_name, storage_name, node_name, latest, errors,
                        pbs=storage.get('type') == 'pbs',
                    )
            if unreadable_row:
                unread_nodes.append(node_name)

        # Every name left here was never active on a node that was scanned
        # (an active sighting discards it), so the set itself is the guard.
        for storage_name in shared_inactive:
            _backup_error(
                errors, 'storage', 'shared storage not active on any node',
                storage=storage_name,
            )
        # Seen only where it is not enabled, so read nowhere. A node that could
        # not be listed may be the one it is enabled on, and that node's own
        # error names no storage: name it, or its guests read never backed up
        # -- unless its /storage config rules those nodes out. With every node
        # listed it is enabled nowhere and stays error-free.
        if unread_nodes:
            unread = {name for name in unread_nodes if isinstance(name, str)}
            for storage_name, raw_sid in sorted(shared_not_enabled.items()):
                if storage_name in enabled_seen or not _may_be_enabled_on(
                    config_map.get(raw_sid, {}), unread
                ):
                    continue
                _backup_error(
                    errors, 'storage',
                    'shared storage not read: not enabled on any node listed',
                    storage=storage_name,
                )

        entries = sorted(
            latest.values(), key=lambda e: (e['vmid'], e['storage'], e['node'] or '')
        )
        return _cap_list(entries, MAX_GUEST_BACKUPS, errors, 'guest_backups')

    def _merge_backup_volumes(
        self, node_name, storage_name, entry_node, latest, errors, pbs=False
    ):
        """List one storage's backup volumes and fold them into `latest`.

        Aggregated into a local dict and merged only on success, so a listing
        that fails mid-way leaves no half-counted entry behind -- the storage
        is then an `errors` entry and nothing else. Volumes without `vmid` or
        `ctime` (both optional in the schema) are skipped: they cannot feed a
        latest-per-guest computation and must not produce a latest_ctime:null
        entry the server would have to special-case. Returns True on a clean
        listing (so the caller can mark a shared storage done only on success),
        False when the read failed or was malformed.

        Reads the prune PREVIEW (dryrun), not the content listing, so a
        read-only PVEAuditor token sees the volumes -- see _PRUNE_BACKUPS_PARAMS.
        On a 'pbs' storage (`pbs`), a snapshot the preview's marks prove
        unfinished (_drop_unfinished) is left out of the entry, its latest_*
        and its count alike; the marks of other storage types are read as is.
        """
        try:
            volumes = (
                self.proxmox.nodes(node_name)
                .storage(storage_name)
                .prunebackups.get(**_PRUNE_BACKUPS_PARAMS)
            )
            if not isinstance(volumes, list):
                _backup_error(
                    errors, 'storage', 'unexpected response shape (not a list)',
                    node=node_name, storage=storage_name,
                )
                return False
            # PBS marks per backup group, which is (type, vmid): a vm/100 and
            # a ct/100 (a vmid reused) are two groups with a finished snapshot
            # each, read together they would look like one in progress.
            groups = {}
            undated = 0
            for volume in volumes:
                if not isinstance(volume, dict):
                    continue
                vmid = _as_int(volume.get('vmid'))
                ctime = _as_int(volume.get('ctime'))
                if vmid is None or ctime is None:
                    # A backup volume we cannot attribute or date: skip the entry
                    # (never emit latest_ctime:null) but count it, so the storage
                    # is flagged incomplete below and its unmatched guests read
                    # unknown, never a false "never backed up".
                    undated += 1
                    continue
                kind = volume.get('type')
                group = (vmid, kind if isinstance(kind, str) else None)
                groups.setdefault(group, []).append((ctime, volume))

            per_guest = {}
            for (vmid, _kind), group_volumes in groups.items():
                if pbs:
                    group_volumes = _drop_unfinished(group_volumes)
                for ctime, volume in group_volumes:
                    entry = per_guest.get(vmid)
                    if entry is None:
                        entry = {
                            'vmid': vmid,
                            'storage': storage_name,
                            'node': _scrub_str(entry_node),
                            'latest_ctime': None,
                            'latest_volid': None,
                            'count': 0,
                            'protected': False,
                        }
                        per_guest[vmid] = entry
                    entry['count'] += 1
                    if entry['latest_ctime'] is None or ctime > entry['latest_ctime']:
                        _set_latest_volume(entry, volume, ctime)
        except Exception as e:
            log(
                f"Error listing backups on {_log_safe(node_name)}/"
                f"{_log_safe(storage_name)}: {_log_safe(e)}",
                'error',
            )
            _backup_error(
                errors,
                'storage',
                f'backup listing failed: {e}',
                node=node_name,
                storage=storage_name,
            )
            return False

        if undated:
            _backup_error(
                errors,
                'storage',
                f'{undated} backup volume(s) skipped (missing vmid or ctime)',
                node=node_name,
                storage=storage_name,
            )
        for vmid, entry in per_guest.items():
            latest[(vmid, storage_name, entry_node)] = entry
        return True

    def _collect_vzdump_tasks(self, node_names, errors, deadline=None):
        """Finished vzdump tasks per node, `status` verbatim (capped).

        `status` is a free string -- OK, "WARNINGS: <n>", or an error message
        -- and the server classifies it, not the agent. `id` is the vmid only
        when exactly one guest was backed up (pve-manager VZDump.pm forks the
        worker with $local_vmids->[0] iff there is one); a scheduled
        multi-guest job has an empty id, shipped as null. Tasks are therefore a
        JOB-level signal; the per-guest verdict is guest_backups.
        """
        tasks = []
        for node_name in node_names:
            if _deadline_hit(deadline, errors, 'tasks', node=node_name):
                continue
            try:
                # Ask PVE for one more than the cap: PVE applies `limit`
                # server-side, so requesting exactly MAX_TASKS_PER_NODE would
                # make the _cap_list overflow check below unreachable and a node
                # with more tasks would drop the excess with no cap error. With
                # +1, an over-cap node still yields a 'cap'-scope error (the
                # dropped count is a floor once PVE itself has trimmed).
                listing = self.proxmox.nodes(node_name).tasks.get(
                    typefilter='vzdump', limit=MAX_TASKS_PER_NODE + 1
                )
            except Exception as e:
                log(
                    f"Error listing vzdump tasks on {_log_safe(node_name)}: {_log_safe(e)}",
                    'error',
                )
                _backup_error(errors, 'tasks', f'task listing failed: {e}', node=node_name)
                continue
            listing = _as_list_or_error(listing, errors, 'tasks', node=node_name)
            if listing is None:
                continue
            rows = [t for t in listing if isinstance(t, dict)]
            rows = _cap_list(rows, MAX_TASKS_PER_NODE, errors, 'tasks', node=node_name)

            for task in rows:
                tasks.append({
                    'upid': _scrub_str(task.get('upid')),
                    'node': _scrub_str(node_name),
                    'id': _scrub_str(task.get('id')) or None,
                    'starttime': _as_int(task.get('starttime')),
                    'endtime': _as_int(task.get('endtime')),
                    'status': _scrub_str(task.get('status')),
                    'user': _scrub_str(task.get('user')),
                })
        return tasks

    def _collect_backup_jobs(self, errors, deadline=None):
        """Backup job definitions from /cluster/backup: display context ("VM
        101 is backed up by job X to storage Y on schedule Z") and the schedule
        the server can size a default threshold from. bwlimit/compress/mailto/
        hooks are dropped. /cluster/backup/{id}/included_volumes is deliberately
        not read: it is an ExtJS tree, and not_backed_up answers its question.
        """
        if _deadline_hit(deadline, errors, 'jobs'):
            return []
        try:
            listing = self.proxmox.cluster.backup.get()
        except Exception as e:
            log(f"Error listing backup jobs: {_log_safe(e)}", 'error')
            _backup_error(errors, 'jobs', f'backup job listing failed: {e}')
            return []
        listing = _as_list_or_error(listing, errors, 'jobs')
        if listing is None:
            return []
        rows = [j for j in listing if isinstance(j, dict)]
        rows = _cap_list(rows, MAX_BACKUP_JOBS, errors, 'jobs')

        jobs = []
        for job in rows:
            schedule = job.get('schedule')
            if schedule is None and job.get('starttime') is not None:
                # Pre-7.0 job format (dow + starttime), spelled the way PVE's
                # own converter does so both formats read alike downstream.
                dow = job.get('dow')
                schedule = f"{dow} {job['starttime']}" if dow else str(job['starttime'])
            jobs.append({
                'id': _scrub_str(job.get('id')),
                'enabled': _as_bool(job.get('enabled', 1)),
                'schedule': _scrub_str(schedule),
                'storage': _scrub_str(job.get('storage')),
                'vmid': _scrub_csv(job.get('vmid')),
                'all': _as_bool(job.get('all', 0)),
                'exclude': _scrub_csv(job.get('exclude')),
                'pool': _scrub_str(job.get('pool')),
                'node': _scrub_str(job.get('node')),
                'mode': _scrub_str(job.get('mode')),
                'comment': _scrub_str(job.get('comment')),
                'next_run': _as_int(job.get('next-run')),
            })
        return jobs

    def _collect_not_backed_up(self, errors, deadline=None):
        """Guests covered by no backup job (/cluster/backup-info/not-backed-up):
        the signal a job-level webhook can never produce -- a guest that
        quietly dropped out of every job."""
        if _deadline_hit(deadline, errors, 'not_backed_up'):
            return []
        try:
            listing = self.proxmox.cluster('backup-info')('not-backed-up').get()
        except Exception as e:
            log(f"Error listing not-backed-up guests: {_log_safe(e)}", 'error')
            _backup_error(errors, 'not_backed_up', f'not-backed-up listing failed: {e}')
            return []
        listing = _as_list_or_error(listing, errors, 'not_backed_up')
        if listing is None:
            return []
        rows = [g for g in listing if isinstance(g, dict) and _as_int(g.get('vmid')) is not None]

        rows = _cap_list(rows, MAX_NOT_BACKED_UP, errors, 'not_backed_up')

        return [
            {
                'vmid': _as_int(g.get('vmid')),
                'name': _scrub_str(g.get('name')),
                'type': _scrub_str(g.get('type')),
            }
            for g in rows
        ]


def _drop_unfinished(group):
    """`group` without the snapshots PBS's marks prove unfinished.

    `group` is [(ctime, volume)] for one (vmid, type) of a keep-last=1 prune
    preview. PBS (pbs-datastore prune.rs, the same since PBS 1.0) treats a
    snapshot with no manifest -- one still uploading, or one left behind when
    PBS died mid-backup, which it keeps listing -- as unfinished: the newest
    one, when it is newer than every finished snapshot, is marked KeepPartial,
    and every other one Remove. keep-last=1 then marks Keep the newest
    finished snapshot that is not protected; the remaining finished ones are
    Remove, protected ones Protected. PVE relays KeepPartial and Keep both as
    'keep'. So, with F the finished 'keep':

    - two 'keep', the newer being the group's newest volume: the newer is the
      unfinished one, and the older is F;
    - one 'keep': it is F, or the unfinished newest of a group whose finished
      snapshots, if any, are all protected -- a guest's first backup to this
      PBS, or a run of a backup job with `protected` set while the group holds
      no unprotected finished backup (every run of a job that always set it:
      vzdump protects a backup only once it is written), running or dead. The
      marks cannot tell those apart, so it stays;
    - either way, every 'remove' newer than F is unfinished too: a finished
      snapshot there would have been F. That is a crash orphan between F and a
      run now going on, or every orphan of a PBS that dies during each run.

    Those are left out (#246), so the block names F, never a snapshot that may
    still fail. Any other shape leaves the group as read: no 'keep' at all (a
    group whose finished snapshots are all protected; its newest volume is
    then a protected one) is named as it reads, and more than two 'keep', a
    tie or a volume newer than both is not a shape PBS produces. It runs on
    PBS storages only: the rule is PBS's marking, and nothing obliges another
    storage plugin to mark the same way (PVE's own mark 'keep' on each
    guest's newest volume, and a plugin that marked every volume 'keep' would
    lose a two-backup group's newest).
    """
    keeps = sorted(
        (ctime for ctime, volume in group if volume.get('mark') == 'keep'),
        reverse=True,
    )
    if len(keeps) == 1:
        unfinished, finished = None, keeps[0]
    elif (
        len(keeps) == 2
        and keeps[0] > keeps[1]
        and keeps[0] == max(ctime for ctime, _ in group)
    ):
        unfinished, finished = keeps
    else:
        return group
    return [
        (ctime, volume)
        for ctime, volume in group
        if not (volume.get('mark') == 'keep' and ctime == unfinished)
        and not (volume.get('mark') == 'remove' and ctime > finished)
    ]


def _set_latest_volume(entry, volume, ctime):
    """Overwrite the entry's latest-* fields from a newer prune-preview volume.
    `mark` == 'protected' is a retention-exempt (protected) backup; the prune
    preview does not carry size / verification / encrypted.

    The prune preview reports a snapshot's EXISTENCE by ctime, not its
    COMPLETION: PBS lists a snapshot from the start of its upload, and forever
    when PBS dies before the manifest is written. _drop_unfinished leaves such
    snapshots out whenever the group holds a finished one that is not
    protected (#246). KNOWN LIMITATION: in a group whose finished snapshots,
    if any, are all protected -- a guest's first backup to that PBS, or a run
    of a backup job with `protected` set while the group holds no unprotected
    finished backup (every run of a job that always set it, since vzdump
    protects a backup only once it is written) -- the newest unfinished one is
    still named, running or dead, since the marks cannot tell it from a
    finished one; the PBS collector (pbs.py) reports each group's last
    FINISHED backup, which the server can prefer where the two are joined.
    Local/NFS/dir storages are unaffected: vzdump writes to a temp name and
    the archive is only listed once renamed on completion."""
    entry['latest_ctime'] = ctime
    entry['latest_volid'] = _scrub_str(volume.get('volid'))
    entry['protected'] = volume.get('mark') == 'protected'


@debug('proxmox_metrics')
def proxmox_metrics(host="localhost", port=8006,
                    token_id=None, token_secret=None, verify_ssl=True):
    """
    Collect Proxmox VE metrics.

    Args:
        host: Proxmox host address
        port: Proxmox API port (default 8006)
        token_id: API token ID for token auth (e.g., user@pam!mytoken)
        token_secret: API token secret
        verify_ssl: Whether to verify SSL certificates

    Returns:
        dict: Proxmox metrics data or None if collection fails
    """
    if ProxmoxAPI is None:
        log("proxmoxer not available, skipping Proxmox metrics", "debug")
        return None
    try:
        collector = ProxmoxCollector(
            host=host,
            port=port,
            token_id=token_id,
            token_secret=token_secret,
            verify_ssl=verify_ssl
        )
        return collector.collect()
    except Exception as e:
        log(f"Error collecting Proxmox metrics: {e}", 'error')
        return None
