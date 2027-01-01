"""Shared fixtures.

The agent caches a number of things at module level for per-tick performance
(package reads, the Docker client, the mysql replication-verb memo, the NVML
session, the synchronizer TLS context). Tests patch the underlying functions
per test, so any cached value leaking across tests makes them order-dependent;
the first autouse fixture resets every such cache before each test.

The next two keep the suite off host state it would otherwise read: the
operator's journal allowlist under CONFIG_DIR, and the host's own IPv6
configuration (get_ip(ipv6=True) short-circuits when there is no routable
IPv6 address, which is most CI runners). The next starts every test in the
default run mode, whatever the shell running pytest exported, and the last two
keep dry-run ticks off the host's apt and the network, and every test off the
host's remote shell.
"""

import itertools
import os
import stat
import sys
from unittest.mock import MagicMock, patch

import pytest

import fivenines_agent.apt_state as apt_state_module
import fivenines_agent.dnf_state as dnf_state_module
import fivenines_agent.dns_resolver as dns_resolver_module
import fivenines_agent.docker as docker_module
import fivenines_agent.fail2ban as fail2ban_module
import fivenines_agent.gpu as gpu_module
import fivenines_agent.ip as ip_module
import fivenines_agent.journal_policy as journal_policy
import fivenines_agent.mysql as mysql_module
import fivenines_agent.packages as packages_module
import fivenines_agent.qemu as qemu_module
import fivenines_agent.raid_storage as raid_module
import fivenines_agent.server_address as server_address_module
import fivenines_agent.shutdown as shutdown_module
import fivenines_agent.sudo_refusals as sudo_refusals
import fivenines_agent.synchronizer as synchronizer_module
from fivenines_agent import cli, remote_shell
from fivenines_agent.cache import TTLCache

# Windows has no remote shell, nor the library this file needs.
collect_ignore = (
    ["test_remote_shell_relay.py", "test_remote_shell_session.py"]
    if sys.platform == "win32"
    else []
)


@pytest.fixture(autouse=True)
def _reset_process_caches():
    packages_module._packages_cache = TTLCache()
    packages_module._refresh.update(completed=None, read_for=None)
    mysql_module._rejected_statements = (None, 0.0, frozenset())
    mysql_module._stalled_worker = None
    mysql_module._plaintext_until.clear()
    mysql_module._last_logged_error = None
    mysql_module._tls_failures.clear()
    mysql_module._read_cap_reported.clear()
    mysql_module._channel_cap_reported = False
    raid_module._mdadm_version = None
    fail2ban_module._version_cache = None
    gpu_module._nvml_ready = False
    synchronizer_module._ssl_context = None
    ip_module._ssl_context = None
    dns_resolver_module._resolver = None
    server_address_module._stalled_lookups.clear()
    server_address_module._unread.clear()
    docker_module.invalidate_docker_client()
    # qemu's process-global state: the log-once register and the
    # LIBVIRT_AUTOSTART QEMUCollector writes into the real environment, and the
    # single-flight worker and timeout backoff qemu_metrics keeps across ticks.
    qemu_module._clear_refusal()  # the production reset path, not a bare assignment
    os.environ.pop("LIBVIRT_AUTOSTART", None)
    qemu_module._stalled_worker = None
    qemu_module._reset_backoff()
    journal_policy.reset_cache()
    # The sudo calls refused in an earlier test must not be skipped in this
    # one: a fresh memory, read from this test's CONFIG_DIR on first use.
    sudo_refusals._refusals = sudo_refusals.SudoRefusals()
    # apt_state's abandoned command and repository-check workers.
    apt_state_module._stalled_command = None
    apt_state_module._stalled_fetches = {}
    apt_state_module._pending_failures = {}
    # dnf_state's abandoned commands (step 1's, step 2's and step 3's) and
    # its log-once register of step 2 failures.
    dnf_state_module._stalled_command = None
    dnf_state_module._stalled_pending = None
    dnf_state_module._stalled_events = None
    dnf_state_module._pending_failures = {}
    yield


@pytest.fixture(autouse=True)
def _not_in_an_admin_group(monkeypatch):
    """sudo_refusals picks its first question by the process's groups: pin
    them, so a suite run by a member of sudo or wheel asks what CI asks."""
    monkeypatch.setattr(sudo_refusals, "_in_admin_group", lambda: False)


@pytest.fixture(scope="session")
def _config_dirs(tmp_path_factory):
    """An empty directory for each test, numbered here: tmp_path_factory lists
    every directory of the run to number the next one, and made for each test
    that took a quarter of the suite's time on Linux."""
    root = tmp_path_factory.mktemp("cfg")
    return (root / str(n) for n in itertools.count())


@pytest.fixture(autouse=True)
def _no_host_journal_policy(_config_dirs, monkeypatch):
    """Keep the suite off the real host's journal allowlist.

    journal_policy reads CONFIG_DIR/journal_units.allow, and env.config_dir()
    falls back to /etc/fivenines_agent. Without this, a developer who actually
    uses the feature cannot run the suite: an allowlist on the box makes the
    positive-control tests for all four journal read paths fail (measured: 12
    failures across test_logs, test_log_signals, test_log_capture,
    test_systemd). test_journal_policy.py's own config_dir fixture overrides
    this one, which is what lets it exercise a real file.
    """
    config_dir = next(_config_dirs)
    config_dir.mkdir(mode=0o700)
    monkeypatch.setenv("CONFIG_DIR", str(config_dir))
    journal_policy.reset_cache()
    yield
    journal_policy.reset_cache()


@pytest.fixture(autouse=True)
def _no_event_left_set(_no_host_journal_policy):
    """Left set by a test, they end the collection loop or the wait of the
    next. Imported here: the module reads CONFIG_DIR/.env when it loads, and
    the fixture asked for above takes CONFIG_DIR off the host's."""
    from fivenines_agent import agent

    agent.exit_event.clear()
    agent.refresh_permissions_event.clear()


@pytest.fixture(autouse=True)
def _assume_ipv6_configured():
    """Pretend the host has a routable IPv6 address.

    get_ip(ipv6=True) now short-circuits on a host with no IPv6, which is most
    CI runners and every v4-only container -- without this, every IPv6 test
    would pass or fail depending on the machine it ran on. Tests that exercise
    the short-circuit patch this back to False; the detection function itself
    is tested directly against a faked psutil in test_ip.py.
    """
    with patch.object(ip_module, "_ipv6_configured", return_value=True):
        yield


@pytest.fixture(autouse=True)
def _default_run_mode(monkeypatch):
    """No DRY_RUN, no LOG_LEVEL and no parsed command line.

    env.dry_run() reads DRY_RUN and the namespace cli.parse_args() stores in a
    module global, env.log_level() reads LOG_LEVEL unless dry_run() is on, and
    between them they decide whether @debug times and prints every call and
    which log lines print. An exported `LOG_LEVEL=debug` or `DRY_RUN=true`, or
    a --dry-run a test parsed, would otherwise switch tests to debug output.
    Going through monkeypatch puts back whatever was there afterwards.
    """
    monkeypatch.delenv("DRY_RUN", raising=False)
    monkeypatch.delenv("LOG_LEVEL", raising=False)
    monkeypatch.delenv("APT_REPOSITORY_CHECKS", raising=False)
    # fivenines.io's agent, whatever the shell or a .env names.
    # Set first, so that what a test's own .env puts there is taken back too.
    for name in ("API_URL", "API_CA_FILE"):
        monkeypatch.setenv(name, "")
        monkeypatch.delenv(name)
    monkeypatch.setattr(cli, "_args", None)


@pytest.fixture(autouse=True)
def _no_host_apt_read(monkeypatch):
    """A dry-run tick reads the host's apt state and checks its repositories
    over the network (agent #347). Agent tests run dry-run ticks: give them a
    canned answer. tests/test_agent_apt_state.py patches it back per test,
    and tests/test_apt_state.py calls the module directly."""
    monkeypatch.setattr(
        "fivenines_agent.agent.dry_run_payload",
        lambda journal_readable, config=None: {"status": "unavailable"},
    )


@pytest.fixture(autouse=True)
def _no_host_remote_shell(monkeypatch):
    """A test that builds an Agent on a machine where root set the remote shell
    up would start its thread, and ask the machine's own root side."""
    monkeypatch.setattr(remote_shell, "CONFIG_PATH", "/nonexistent/fivenines_shell")


@pytest.fixture
def make_fake_libvirt():
    """Factory for a libvirt module double whose openReadOnly yields a usable
    connection (zero domains, no host info). A factory rather than a plain
    fixture so a test can build one per configuration under test."""

    def _make():
        lib = MagicMock()
        lib.VIR_ERR_NO_DOMAIN = 42  # libvirt's own value
        conn = MagicMock()
        conn.listAllDomains.return_value = []
        conn.getInfo.return_value = None
        lib.openReadOnly.return_value = conn
        return lib

    return _make


@pytest.fixture
def fake_libvirt(make_fake_libvirt):
    """A libvirt module double installed as fivenines_agent.qemu.libvirt for
    the test."""
    lib = make_fake_libvirt()
    with patch("fivenines_agent.qemu.libvirt", lib):
        yield lib


@pytest.fixture
def quiet_qemu_log():
    """fivenines_agent.qemu.log replaced by a mock (refusals log at error
    level, which would otherwise print during the run); yields the mock."""
    with patch("fivenines_agent.qemu.log") as mock_log:
        yield mock_log


@pytest.fixture(autouse=True)
def _no_exit_deadline(request, monkeypatch):
    """Agent._cleanup arms a timer that ends the process with os._exit() a few
    seconds later, and exits with os._exit() at once when it abandoned a
    worker -- which a mock worker always looks like (#284). Every test that
    calls _cleanup would otherwise kill the pytest run itself, and one that
    calls setup_signals would leave it a thread that does so after a Ctrl-C;
    tests/test_shutdown.py tests all three directly."""
    if request.module.__name__.endswith("test_shutdown"):
        return
    monkeypatch.setattr(shutdown_module, "arm_exit_deadline", MagicMock())
    monkeypatch.setattr(shutdown_module, "exit_now", MagicMock())
    monkeypatch.setattr(shutdown_module, "watch_stop", MagicMock())


@pytest.fixture
def program(tmp_path, monkeypatch):
    """Puts a program of ours in place of journalctl."""
    if sys.platform == "win32":
        pytest.skip("a sh script, for the journal of systemd")

    def put(text):
        path = tmp_path / "journalctl"
        path.write_text("#!/bin/sh\n" + text)
        path.chmod(path.stat().st_mode | stat.S_IXUSR)

    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    return put
