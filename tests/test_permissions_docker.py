"""Tests for the Docker socket resolution in PermissionProbe.

_can_access_docker used to hardcode /var/run/docker.sock, which made a reachable
rootless / relocated socket look permanently unavailable. It now resolves the
socket the way the collector does (configured socket_url -> DOCKER_HOST ->
/var/run/docker.sock -> $XDG_RUNTIME_DIR/docker.sock) and reports the path it
actually tried.
"""

from unittest.mock import patch

import docker
import pytest
from docker.errors import DockerException

from fivenines_agent.permissions import PermissionProbe


def _probe():
    """A PermissionProbe with just the attributes the docker methods touch, built
    without running the (expensive, host-dependent) full startup probe."""
    p = PermissionProbe.__new__(PermissionProbe)
    p._docker_socket_url = None
    p._current_reason = None
    return p


# --- _docker_socket_from_url ---


def test_socket_from_unix_url_strips_scheme():
    assert PermissionProbe._docker_socket_from_url(
        "unix:///run/user/1000/docker.sock", "src"
    ) == ("/run/user/1000/docker.sock", "src")


def test_socket_from_bare_path_is_refused_like_the_collector_refuses_it():
    """docker-py's DockerClient refuses a bare path ('Invalid bind address
    format'), so the collector cannot open it: the probe no longer reads it as
    a socket the collector would use."""
    with pytest.raises(DockerException):
        PermissionProbe._docker_socket_from_url("/var/run/docker.sock", "s")
    with pytest.raises(DockerException):
        docker.DockerClient(base_url="/var/run/docker.sock")


# Value: protects=a user install configured with the server's old two-slash
# default reports docker available (#331); fails_when=the probe strips the
# scheme by hand again and checks a path relative to the working directory;
# why_new=no test fed the probe a unix:// URL without its third slash;
# seam=docker-py's own parse (real, not mocked) and os.path.exists;
# no_claim=a real Docker daemon on the socket.
@pytest.mark.parametrize(
    "url", ["unix://var/run/docker.sock", "http+unix://var/run/docker.sock"]
)
def test_two_slash_url_is_the_absolute_socket_docker_py_opens(
    url, tmp_path, monkeypatch
):
    # The socket the collector's client would really dial: docker-py's adapter.
    client = docker.DockerClient(base_url=url, version="1.41")
    opened = client.api.get_adapter("http+docker://localhost/").socket_path
    assert opened == "/var//run/docker.sock"

    # A user install runs from its home: nothing there may decide the answer.
    monkeypatch.chdir(tmp_path)
    (tmp_path / "var" / "run").mkdir(parents=True)
    (tmp_path / "var" / "run" / "docker.sock").touch()
    p = _probe()
    p._docker_socket_url = url
    checked = []

    def exists(path):
        checked.append(path)
        return True

    with patch("fivenines_agent.permissions.os.path.exists", side_effect=exists), patch(
        "fivenines_agent.permissions.os.access", return_value=True
    ):
        assert p._can_access_docker() is True
    assert checked == [opened]


def test_two_slash_docker_host_is_read_the_same_way():
    p = _probe()
    with patch.dict("os.environ", {"DOCKER_HOST": "unix://run/user/1000/docker.sock"}):
        assert p._resolve_docker_socket() == (
            "/run//user/1000/docker.sock",
            "DOCKER_HOST",
        )


def test_endpoint_docker_py_refuses_is_unavailable_without_echoing_it():
    """A URL docker-py refuses (here: a password in a unix URL) is
    unavailable, as the collector cannot open it either, and the shipped
    reason does not quote it."""
    p = _probe()
    p._docker_socket_url = "unix://user:hunter2@var/run/docker.sock"
    with patch("fivenines_agent.permissions.log") as mock_log:
        assert p._can_access_docker() is False
    assert p._current_reason == (
        "Docker endpoint (from configured socket_url) is not one docker-py can open"
    )
    lines = " ".join(c.args[0] for c in mock_log.call_args_list)
    assert "hunter2" not in lines
    assert "docker-py refuses the endpoint" in lines


def test_socket_from_tcp_url_has_no_path():
    assert PermissionProbe._docker_socket_from_url("tcp://10.0.0.1:2375", "s") == (
        None,
        "s",
    )


# --- _resolve_docker_socket resolution order ---


def test_resolve_prefers_configured_socket_url():
    p = _probe()
    p._docker_socket_url = "unix:///custom/docker.sock"
    with patch.dict("os.environ", {"DOCKER_HOST": "unix:///env/docker.sock"}):
        assert p._resolve_docker_socket() == (
            "/custom/docker.sock",
            "configured socket_url",
        )


def test_resolve_falls_back_to_docker_host():
    p = _probe()
    with patch.dict(
        "os.environ", {"DOCKER_HOST": "unix:///run/user/1000/docker.sock"}, clear=False
    ):
        assert p._resolve_docker_socket() == (
            "/run/user/1000/docker.sock",
            "DOCKER_HOST",
        )


def test_resolve_uses_default_socket_when_present():
    p = _probe()
    env = {k: v for k, v in _no_docker_env().items()}
    with patch.dict("os.environ", env, clear=True), patch(
        "fivenines_agent.permissions.os.path.exists", return_value=True
    ):
        assert p._resolve_docker_socket() == ("/var/run/docker.sock", "default socket")


def test_resolve_uses_xdg_runtime_dir_when_no_default():
    p = _probe()
    with patch.dict(
        "os.environ", {"XDG_RUNTIME_DIR": "/run/user/1000"}, clear=True
    ), patch("fivenines_agent.permissions.os.path.exists", return_value=False):
        assert p._resolve_docker_socket() == (
            "/run/user/1000/docker.sock",
            "XDG_RUNTIME_DIR (rootless)",
        )


def test_resolve_defaults_when_nothing_resolves():
    p = _probe()
    with patch.dict("os.environ", {}, clear=True), patch(
        "fivenines_agent.permissions.os.path.exists", return_value=False
    ):
        assert p._resolve_docker_socket() == ("/var/run/docker.sock", "default socket")


def _no_docker_env():
    import os

    return {
        k: v
        for k, v in os.environ.items()
        if k not in ("DOCKER_HOST", "XDG_RUNTIME_DIR")
    }


# --- _can_access_docker ---


def test_can_access_tcp_endpoint_assumed_reachable():
    p = _probe()
    p._docker_socket_url = "tcp://10.0.0.1:2375"
    assert p._can_access_docker() is True
    assert p._current_reason is None  # no os.access check, no reason recorded


def test_can_access_missing_socket_reports_path_and_source():
    p = _probe()
    p._docker_socket_url = "unix:///run/user/1000/docker.sock"
    with patch("fivenines_agent.permissions.os.path.exists", return_value=False):
        assert p._can_access_docker() is False
    assert "/run/user/1000/docker.sock" in p._current_reason
    assert "configured socket_url" in p._current_reason


def test_can_access_readable_writable_socket_is_available():
    p = _probe()
    p._docker_socket_url = "unix:///var/run/docker.sock"
    with patch("fivenines_agent.permissions.os.path.exists", return_value=True), patch(
        "fivenines_agent.permissions.os.access", return_value=True
    ):
        assert p._can_access_docker() is True


def test_can_access_present_but_not_writable_reports_bits():
    p = _probe()
    p._docker_socket_url = "unix:///var/run/docker.sock"

    def _access(path, mode):
        import os

        return mode == os.R_OK  # readable but not writable

    with patch("fivenines_agent.permissions.os.path.exists", return_value=True), patch(
        "fivenines_agent.permissions.os.access", side_effect=_access
    ):
        assert p._can_access_docker() is False
    assert "readable=True, writable=False" in p._current_reason


def test_unsupported_endpoint_scheme_is_refused():
    """A garbage or typo'd socket_url must NOT report the capability available.

    The non-unix branch assumes reachable (Ceph light-probe precedent: a
    transient network failure must not disable a collector). But that must apply
    only to endpoints docker-py can actually dial -- otherwise a malformed
    backend value reports Docker as available on a host with no Docker at all."""
    p = _probe()
    p._docker_socket_url = "htp:/typo.example:2375"
    assert p._can_access_docker() is False
    assert "unsupported Docker endpoint" in p._current_reason


@pytest.mark.parametrize(
    "endpoint",
    ["UNIX:///run/d.sock", " unix:///run/d.sock\n", "Http+Unix:///run/d.sock"],
)
def test_endpoint_scheme_is_read_as_docker_py_reads_it(endpoint):
    """docker-py takes the scheme in any case and drops the blanks around the
    value: an endpoint the collector can open is not kept off (#441)."""
    p = _probe()
    p._docker_socket_url = endpoint
    with patch(
        "fivenines_agent.permissions.os.path.exists",
        side_effect=lambda path: path == "/run/d.sock",
    ), patch("fivenines_agent.permissions.os.access", return_value=True):
        assert p._can_access_docker() is True


# Value: protects=a malformed server-pushed socket_url (or DOCKER_HOST)
# probes False instead of raising out of the probe, where nothing catches it
# and the agent exits on every re-probe; fails_when=the probe catches
# DockerException alone again (parse_host raises ValueError for these), or
# reads "http+unix:" as a remote endpoint; why_new=review of #331; seam=real
# docker-py parse; no_claim=what a real daemon answers.
@pytest.mark.parametrize(
    "endpoint",
    [
        "tcp://h:abc",
        "tcp://localhost:65536",
        "http://h:99999",
        "unix://[x",
        "tcp://[::1",
        "npipe://[",
        "unix:///",
        "http+unix://",
    ],
)
def test_malformed_endpoint_is_unavailable_never_raised(endpoint):
    p = _probe()
    p._docker_socket_url = endpoint
    assert p._can_access_docker() is False
    assert p._current_reason == (
        "Docker endpoint (from configured socket_url) is not one docker-py can open"
    )


@pytest.mark.parametrize("endpoint", ["unix:///", "http+unix://"])
def test_unix_endpoint_without_a_path_is_refused_like_the_collector(endpoint):
    """parse_host turns these into "http+unix:", which docker-py's client
    does not read as a socket: the collector cannot connect either."""
    with pytest.raises(DockerException):
        PermissionProbe._docker_socket_from_url(endpoint, "s")


def _unsupported(source):
    return (
        f"unsupported Docker endpoint scheme (from {source}); expected one of "
        "unix://, http+unix://, tcp://, http://, https://, ssh://, npipe://"
    )


# Value: protects=a mistyped endpoint carrying a password never reaches the
# shipped capability reason nor the log; fails_when=the value is quoted again
# (log_safe's redaction needs "://" and a user name, so these pass it);
# why_new=review of #331; seam=the probe with the agent's log captured.
@pytest.mark.parametrize(
    "endpoint",
    [
        "htps://user:hunter2@host:2376",
        "tcp:/user:hunter2@host:2376",
        "tcp:user:hunter2@host",
        "tcp//:hunter2@host",
        "://:hunter2@host",
    ],
)
def test_unsupported_endpoint_is_never_quoted(endpoint):
    p = _probe()
    with patch.dict("os.environ", {"DOCKER_HOST": endpoint}), patch(
        "fivenines_agent.permissions.log"
    ) as log:
        assert p._can_access_docker() is False
    assert p._current_reason == _unsupported("DOCKER_HOST")
    assert "hunter2" not in repr(log.call_args_list)


def test_refused_endpoint_message_is_not_logged():
    p = _probe()
    p._docker_socket_url = "tcp://h:hunter2"
    with patch("fivenines_agent.permissions.log") as log:
        assert p._can_access_docker() is False
    assert "hunter2" not in repr(log.call_args_list)
    assert "ValueError" in repr(log.call_args_list)


def test_non_string_socket_url_is_refused_not_raised():
    p = _probe()
    p._docker_socket_url = 2375
    assert p._can_access_docker() is False
    assert p._current_reason == _unsupported("configured socket_url")


@pytest.mark.parametrize("endpoint", ["/var/run/docker.sock", "localhost:2375"])
def test_endpoint_without_a_supported_scheme_is_refused(endpoint):
    """A bare path, which docker-py refuses, and a bare host:port, which it
    would dial as tcp, both stay refused: the probe never widens what a
    server-pushed URL makes the collector reach."""
    p = _probe()
    p._docker_socket_url = endpoint
    assert p._can_access_docker() is False
    assert p._current_reason == _unsupported("configured socket_url")


def test_unsupported_docker_host_scheme_names_docker_host():
    p = _probe()
    with patch.dict("os.environ", {"DOCKER_HOST": "fd://"}):
        assert p._can_access_docker() is False
    assert p._current_reason == _unsupported("DOCKER_HOST")


@pytest.mark.parametrize(
    "endpoint",
    ["tcp://10.0.0.1:2375", "ssh://user@host", "npipe:////./pipe/docker_engine"],
)
def test_supported_remote_schemes_are_assumed_reachable(endpoint):
    p = _probe()
    p._docker_socket_url = endpoint
    assert p._can_access_docker() is True
    assert p._current_reason is None


@pytest.mark.parametrize("exists", [False, True])
@pytest.mark.parametrize("scheme", ["unix", " UNIX"])
def test_the_reason_does_not_quote_an_address_written_as_a_path(scheme, exists):
    p = _probe()
    p._docker_socket_url = f"{scheme}:///ops:Zq9xVb7Lm2@dock.example:2375"
    with patch("fivenines_agent.permissions.log") as log, patch(
        "os.path.exists", return_value=exists
    ), patch("os.access", return_value=False):
        assert p._can_access_docker() is False
    said = [p._current_reason] + [call.args[0] for call in log.call_args_list]
    assert p._current_reason.startswith("the socket ")
    assert not any("Zq9x" in line or "dock.example" in line for line in said)


def test_http_unix_scheme_is_treated_as_a_socket_path():
    """docker-py's own DEFAULT_UNIX_SOCKET is 'http+unix://...', so the probe
    must resolve it to a path rather than mistake it for a remote endpoint."""
    assert PermissionProbe._docker_socket_from_url(
        "http+unix:///var/run/docker.sock", "s"
    ) == ("/var/run/docker.sock", "s")


# --- set_docker_socket_url ---


def test_set_docker_socket_url_updates_probe_target():
    p = _probe()
    p.set_docker_socket_url("unix:///new/docker.sock")
    assert p._docker_socket_url == "unix:///new/docker.sock"
    assert p._resolve_docker_socket()[0] == "/new/docker.sock"


def test_docker_socket_url_exists_before_the_startup_probe_runs():
    """__init__ must set _docker_socket_url BEFORE calling _probe_all(), because
    the startup probe runs _can_access_docker, which reads it. If the assignment
    ever moves below _probe_all() the agent dies with AttributeError on boot --
    and no other test catches it: every full-probe test patches
    _can_access_docker out."""
    seen = {}

    def _spy(self):
        # AttributeError here if the attribute is initialised after _probe_all.
        seen["socket_url"] = self._docker_socket_url

    with patch.object(PermissionProbe, "_probe_all", _spy):
        PermissionProbe()

    assert seen["socket_url"] is None
