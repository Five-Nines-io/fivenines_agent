"""Tests for the Docker container-state + metrics collector."""

import json
import os
import threading
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import docker as docker_lib
import pytest
import requests

import fivenines_agent.docker as docker_mod
from fivenines_agent.docker import (
    CLIENT_TIMEOUT,
    _block_io,
    _clean_name,
    _cpu_usage_percent,
    _health,
    _image_metadata,
    _normalize_timestamp,
    calculate_cpu_percent,
    calculate_memory_percent,
    calculate_memory_usage,
    docker_metrics,
    get_docker_client,
    invalidate_docker_client,
    rootless_socket_url,
)

# ---------------------------------------------------------------------------
# Isolation: the warm-up cache and cap-log guard are module globals.
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _reset_docker_state():
    docker_mod.previous_stats.clear()
    docker_mod._failing.clear()
    docker_mod._asked.clear()
    docker_mod._cap_logged = False
    yield
    docker_mod.previous_stats.clear()
    docker_mod._failing.clear()
    docker_mod._asked.clear()
    docker_mod._cap_logged = False


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_OMIT = object()


def docker_containers():
    """The containers of a report, or None."""
    block = docker_metrics()
    return None if block is None else block["containers"]


def _attrs(
    name="/web-1",
    image_id="sha256:img",
    config_image="nginx:1.27",
    status="running",
    exit_code=0,
    oom=False,
    restart_count=0,
    started="2026-01-01T00:00:00Z",
    finished="0001-01-01T00:00:00Z",
    health=_OMIT,
):
    """Build a full-inspect attrs dict (what container.attrs is after reload)."""
    state = {
        "Status": status,
        "ExitCode": exit_code,
        "OOMKilled": oom,
        "StartedAt": started,
        "FinishedAt": finished,
    }
    if health is not _OMIT:
        state["Health"] = {"Status": health}
    return {
        "Name": name,
        "Image": image_id,
        "RestartCount": restart_count,
        "Config": {"Image": config_image},
        "State": state,
    }


def _stats(
    total=2000,
    kernel=500,
    user=1500,
    system=10000,
    online=4,
    throttle=None,
    usage=500,
    limit=1000,
    mem_stats=None,
    blkio=_OMIT,
    pids=None,
    networks=None,
):
    """Build a realistic container.stats() dict."""
    s = {
        "cpu_stats": {
            "cpu_usage": {
                "total_usage": total,
                "usage_in_kernelmode": kernel,
                "usage_in_usermode": user,
            },
            "system_cpu_usage": system,
            "online_cpus": online,
            "throttling_data": throttle
            or {"periods": 0, "throttled_periods": 0, "throttled_time": 0},
        },
        "memory_stats": {"usage": usage, "limit": limit, "stats": mem_stats or {}},
        "pids_stats": pids or {"current": 10, "limit": 4096},
    }
    if blkio is not _OMIT:
        s["blkio_stats"] = blkio
    if networks is not None:
        s["networks"] = networks
    return s


def _prev_stats(
    total=1000, kernel=100, user=400, system=5000, started="2026-01-01T00:00:00Z"
):
    """A prior CPU sample, of the run _attrs() gives a container."""
    return {
        "started_at": started,
        "cpu_stats": {
            "cpu_usage": {
                "total_usage": total,
                "usage_in_kernelmode": kernel,
                "usage_in_usermode": user,
            },
            "system_cpu_usage": system,
        },
    }


def _make_container(cid, full_attrs, sparse_attrs=None, stats=None, reload_error=None):
    """Mock a docker-py Container.

    Before reload(), attrs is the sparse listing; reload() swaps in the full
    inspect (matching real docker-py). Set reload_error to make reload() raise.
    """
    c = MagicMock()
    c.id = cid
    status = full_attrs["State"]["Status"]
    c.attrs = sparse_attrs if sparse_attrs is not None else {"Id": cid, "State": status}

    if reload_error is not None:
        c.reload.side_effect = reload_error
    else:

        def _reload(_c=c, _full=full_attrs):
            _c.attrs = _full

        c.reload.side_effect = _reload

    if stats is None:
        c.stats.side_effect = AssertionError("stats() must not be called")
    else:
        c.stats.return_value = stats
    return c


def _make_image(tags=None, repo_digests=None):
    img = MagicMock()
    img.tags = tags if tags is not None else []
    img.attrs = {"RepoDigests": repo_digests if repo_digests is not None else []}
    return img


def _make_client(containers, images=None, list_error=None):
    images = images or {}
    client = MagicMock()
    if list_error is not None:
        client.containers.list.side_effect = list_error
    else:
        client.containers.list.return_value = containers

    def _images_get(image_id):
        if image_id in images:
            return images[image_id]
        raise docker_lib.errors.NotFound(f"no such image: {image_id}")

    client.images.get.side_effect = _images_get
    return client


# ===========================================================================
# get_docker_client
# ===========================================================================


class TestGetDockerClient:
    @patch("docker.from_env")
    def test_from_env(self, from_env):
        client = MagicMock()
        from_env.return_value = client
        assert get_docker_client() is client
        from_env.assert_called_once_with(timeout=CLIENT_TIMEOUT)

    @patch("docker.DockerClient")
    def test_with_socket_url(self, docker_client):
        client = MagicMock()
        docker_client.return_value = client
        assert get_docker_client(socket_url="unix:///var/run/docker.sock") is client
        docker_client.assert_called_once_with(
            base_url="unix:///var/run/docker.sock", timeout=CLIENT_TIMEOUT
        )

    @patch("docker.from_env")
    def test_connection_error(self, from_env):
        from_env.side_effect = docker_lib.errors.DockerException("nope")
        assert get_docker_client() is None


class TestRootlessSocketFallback:
    """docker.from_env() reads DOCKER_HOST but has NO XDG_RUNTIME_DIR fallback,
    so without this a rootless host whose operator never exported DOCKER_HOST
    fails to connect -- while the permission probe (which DOES check XDG) reports
    the capability available. The collector and the probe must agree."""

    def test_uses_xdg_socket_when_it_is_the_only_one(self):
        with patch.dict(
            "os.environ", {"XDG_RUNTIME_DIR": "/run/user/1000"}, clear=True
        ), patch(
            "fivenines_agent.docker.os.path.exists",
            side_effect=lambda p: p == "/run/user/1000/docker.sock",
        ):
            assert rootless_socket_url() == "unix:///run/user/1000/docker.sock"

    def test_defers_to_from_env_when_docker_host_is_set(self):
        """DOCKER_HOST must keep going through from_env so its TLS env vars
        (DOCKER_TLS_VERIFY, DOCKER_CERT_PATH) keep working."""
        with patch.dict(
            "os.environ",
            {"DOCKER_HOST": "tcp://x:2375", "XDG_RUNTIME_DIR": "/run/user/1000"},
            clear=True,
        ):
            assert rootless_socket_url() is None

    def test_defers_when_the_rootful_socket_exists(self):
        with patch.dict(
            "os.environ", {"XDG_RUNTIME_DIR": "/run/user/1000"}, clear=True
        ), patch("fivenines_agent.docker.os.path.exists", return_value=True):
            assert rootless_socket_url() is None

    def test_none_without_xdg_runtime_dir(self):
        with patch.dict("os.environ", {}, clear=True), patch(
            "fivenines_agent.docker.os.path.exists", return_value=False
        ):
            assert rootless_socket_url() is None

    def test_none_when_the_xdg_socket_does_not_exist(self):
        with patch.dict(
            "os.environ", {"XDG_RUNTIME_DIR": "/run/user/1000"}, clear=True
        ), patch("fivenines_agent.docker.os.path.exists", return_value=False):
            assert rootless_socket_url() is None

    @patch("docker.from_env")
    @patch("docker.DockerClient")
    def test_client_dials_the_rootless_socket(self, docker_client, from_env):
        client = MagicMock()
        docker_client.return_value = client
        with patch(
            "fivenines_agent.docker.rootless_socket_url",
            return_value="unix:///run/user/1000/docker.sock",
        ):
            assert get_docker_client() is client
        docker_client.assert_called_once_with(
            base_url="unix:///run/user/1000/docker.sock", timeout=CLIENT_TIMEOUT
        )
        from_env.assert_not_called()

    @patch("docker.DockerClient")
    def test_explicit_socket_url_still_wins(self, docker_client):
        client = MagicMock()
        docker_client.return_value = client
        with patch(
            "fivenines_agent.docker.rootless_socket_url",
            return_value="unix:///run/user/1000/docker.sock",
        ):
            assert get_docker_client(socket_url="unix:///custom.sock") is client
        docker_client.assert_called_once_with(
            base_url="unix:///custom.sock", timeout=CLIENT_TIMEOUT
        )


# ===========================================================================
# Small state helpers
# ===========================================================================


class TestCleanName:
    def test_strips_leading_slash(self):
        assert _clean_name("/web-1") == "web-1"

    def test_none(self):
        assert _clean_name(None) is None

    def test_empty(self):
        assert _clean_name("") is None


class TestNormalizeTimestamp:
    def test_passthrough_verbatim(self):
        assert (
            _normalize_timestamp("2026-07-15T09:12:33.123456789Z")
            == "2026-07-15T09:12:33.123456789Z"
        )

    def test_go_zero_value_becomes_null(self):
        assert _normalize_timestamp("0001-01-01T00:00:00Z") is None

    def test_none_and_empty(self):
        assert _normalize_timestamp(None) is None
        assert _normalize_timestamp("") is None


class TestHealth:
    def test_no_healthcheck_is_null(self):
        assert _health({"Status": "running"}) is None

    def test_healthy(self):
        assert _health({"Health": {"Status": "healthy"}}) == "healthy"

    def test_unhealthy(self):
        assert _health({"Health": {"Status": "unhealthy"}}) == "unhealthy"

    def test_non_dict_health_is_null(self):
        assert _health({"Health": "weird"}) is None


# ===========================================================================
# _block_io
# ===========================================================================


class TestBlockIo:
    def test_cgroup_v2_lowercase(self):
        stats = _stats(
            blkio={
                "io_service_bytes_recursive": [
                    {"op": "read", "value": 100},
                    {"op": "write", "value": 200},
                ]
            }
        )
        assert _block_io(stats) == (100, 200)

    def test_cgroup_v1_capitalized(self):
        stats = _stats(
            blkio={
                "io_service_bytes_recursive": [
                    {"op": "Read", "value": 10},
                    {"op": "Write", "value": 20},
                ]
            }
        )
        assert _block_io(stats) == (10, 20)

    def test_sums_multiple_entries_per_op(self):
        stats = _stats(
            blkio={
                "io_service_bytes_recursive": [
                    {"op": "read", "value": 100},
                    {"op": "write", "value": 900},
                    {"op": "read", "value": 23},
                    {"op": "write", "value": 54},
                ]
            }
        )
        assert _block_io(stats) == (123, 954)

    def test_ignores_other_ops_and_null_values(self):
        stats = _stats(
            blkio={
                "io_service_bytes_recursive": [
                    {"op": "read", "value": 5},
                    {"op": "sync", "value": 999},
                    {"op": "write", "value": None},
                ]
            }
        )
        assert _block_io(stats) == (5, 0)

    def test_missing_blkio_key_is_none(self):
        assert _block_io(_stats()) is None

    def test_none_list_is_none(self):
        assert _block_io(_stats(blkio={"io_service_bytes_recursive": None})) is None

    def test_empty_list_is_none(self):
        assert _block_io(_stats(blkio={"io_service_bytes_recursive": []})) is None


# ===========================================================================
# _image_metadata / image cache
# ===========================================================================


class TestImageMetadata:
    def test_reads_config_image_and_fetches_tags(self):
        client = MagicMock()
        client.images.get.return_value = _make_image(
            tags=["nginx:1.27", "nginx:latest"],
            repo_digests=["nginx@sha256:abc"],
        )
        cache = {}
        result = _image_metadata(
            {"Image": "sha256:id"}, {"Image": "nginx:1.27"}, client, cache
        )
        assert result == {
            "image": "nginx:1.27",
            "image_id": "sha256:id",
            "image_tags": ["nginx:1.27", "nginx:latest"],
            "image_repo_digests": ["nginx@sha256:abc"],
        }

    def test_image_falls_back_to_image_id_when_no_config_image(self):
        client = MagicMock()
        client.images.get.return_value = _make_image(tags=[])
        result = _image_metadata({"Image": "sha256:id"}, {}, client, {})
        assert result["image"] == "sha256:id"
        assert result["image_tags"] == []

    def test_image_fetch_failure_yields_empty_lists(self):
        client = MagicMock()
        client.images.get.side_effect = docker_lib.errors.NotFound("gone")
        result = _image_metadata(
            {"Image": "sha256:id"}, {"Image": "nginx:1.27"}, client, {}
        )
        assert result["image"] == "nginx:1.27"
        assert result["image_id"] == "sha256:id"
        assert result["image_tags"] == []
        assert result["image_repo_digests"] == []

    def test_cache_is_used_across_containers_sharing_an_image(self):
        client = MagicMock()
        client.images.get.return_value = _make_image(tags=["shared:1"])
        cache = {}
        _image_metadata(
            {"Image": "sha256:shared"}, {"Image": "shared:1"}, client, cache
        )
        _image_metadata(
            {"Image": "sha256:shared"}, {"Image": "shared:1"}, client, cache
        )
        assert client.images.get.call_count == 1


# ===========================================================================
# docker_containers -- state block, all statuses, warm-up
# ===========================================================================


class TestDockerContainersStateBlock:
    def _run(self, containers, images=None, seed=None):
        client = _make_client(containers, images or {})
        with patch(
            "fivenines_agent.docker.get_docker_client", return_value=client
        ), patch(
            "fivenines_agent.docker.previous_stats", seed if seed is not None else {}
        ):
            return docker_containers()

    def test_lists_all_containers_sparse(self):
        client = _make_client([])
        with patch("fivenines_agent.docker.get_docker_client", return_value=client):
            docker_containers()
        client.containers.list.assert_called_once_with(all=True, sparse=True)

    def test_exited_container_ships_state_only(self):
        c = _make_container(
            "e1",
            _attrs(
                name="/job",
                status="exited",
                exit_code=137,
                oom=True,
                finished="2026-07-15T08:05:00Z",
            ),
        )
        result = self._run([c], {"sha256:img": _make_image(tags=["busybox:latest"])})
        entry = result["e1"]
        assert entry["status"] == "exited"
        assert entry["exit_code"] == 137
        assert entry["oom_killed"] is True
        assert entry["finished_at"] == "2026-07-15T08:05:00Z"
        assert entry["health"] is None
        # No stats keys at all.
        assert "cpu_percent" not in entry
        assert "memory_usage" not in entry
        assert "block_read_bytes" not in entry

    def test_created_container_has_null_timestamps(self):
        c = _make_container(
            "c1",
            _attrs(
                status="created",
                started="0001-01-01T00:00:00Z",
                finished="0001-01-01T00:00:00Z",
            ),
        )
        entry = self._run([c], {"sha256:img": _make_image()})["c1"]
        assert entry["status"] == "created"
        assert entry["started_at"] is None
        assert entry["finished_at"] is None

    def test_status_passed_through_verbatim(self):
        for status in ("paused", "restarting", "removing", "dead"):
            c = _make_container(f"x-{status}", _attrs(status=status))
            entry = self._run([c], {"sha256:img": _make_image()})[f"x-{status}"]
            assert entry["status"] == status
            assert "cpu_percent" not in entry

    def test_running_first_sighting_is_state_only(self):
        c = _make_container(
            "r1", _attrs(status="running", health="starting"), stats=_stats()
        )
        seed = {}
        client = _make_client([c], {"sha256:img": _make_image(tags=["a:1"])})
        with patch(
            "fivenines_agent.docker.get_docker_client", return_value=client
        ), patch("fivenines_agent.docker.previous_stats", seed):
            entry = docker_containers()["r1"]
        assert entry["status"] == "running"
        assert entry["health"] == "starting"
        assert "cpu_percent" not in entry
        # The sample is still recorded (in the patched cache) for the next tick.
        assert "r1" in seed

    def test_running_second_tick_has_full_stats(self):
        c = _make_container(
            "r2",
            _attrs(status="running", health="healthy"),
            stats=_stats(
                total=2000,
                system=10000,
                kernel=600,
                user=1400,
                usage=500,
                limit=1000,
                blkio={
                    "io_service_bytes_recursive": [
                        {"op": "read", "value": 111},
                        {"op": "write", "value": 222},
                    ]
                },
                networks={"eth0": {"rx_bytes": 1, "tx_bytes": 2}},
            ),
        )
        seed = {"r2": _prev_stats(total=1000, system=5000, kernel=100, user=400)}
        entry = self._run([c], {"sha256:img": _make_image(tags=["a:1"])}, seed=seed)[
            "r2"
        ]
        assert entry["cpu_percent"] == 20.0
        assert entry["memory_usage"] == 500
        assert entry["memory_limit"] == 1000
        assert entry["online_cpus"] == 4
        assert entry["block_read_bytes"] == 111
        assert entry["block_write_bytes"] == 222
        assert entry["networks"] == {"eth0": {"rx_bytes": 1, "tx_bytes": 2}}
        assert isinstance(entry["cpu_kernelmode_percent"], float)

    def test_running_without_blkio_omits_block_keys(self):
        c = _make_container("r3", _attrs(status="running"), stats=_stats())
        seed = {"r3": _prev_stats()}
        entry = self._run([c], {"sha256:img": _make_image()}, seed=seed)["r3"]
        assert "cpu_percent" in entry
        assert "block_read_bytes" not in entry
        assert "block_write_bytes" not in entry

    def test_running_without_networks_omits_networks_key(self):
        c = _make_container("r4", _attrs(status="running"), stats=_stats())
        seed = {"r4": _prev_stats()}
        entry = self._run([c], {"sha256:img": _make_image()}, seed=seed)["r4"]
        assert "networks" not in entry

    def test_zero_containers_is_empty_dict_not_none(self):
        assert self._run([]) == {}


# ===========================================================================
# docker_containers -- error isolation and failure signalling
# ===========================================================================


# An answer that is an error, one that is not JSON, one of another shape.
ERRORS_OF_ONE_CONTAINER = [
    docker_lib.errors.APIError("500 for one"),
    requests.exceptions.JSONDecodeError("Expecting value", "", 0),
    KeyError("Id"),
]


class TestDockerContainersErrors:
    def _run(
        self, containers, images=None, seed=None, list_error=None, client="__build__"
    ):
        if client == "__build__":
            client = _make_client(containers, images or {}, list_error=list_error)
        with patch(
            "fivenines_agent.docker.get_docker_client", return_value=client
        ), patch(
            "fivenines_agent.docker.previous_stats", seed if seed is not None else {}
        ):
            return docker_containers()

    def _block(self, containers):
        client = _make_client(containers)
        with patch(
            "fivenines_agent.docker.get_docker_client", return_value=client
        ), patch("fivenines_agent.docker.previous_stats", {}):
            return docker_metrics()

    def test_connect_failure_returns_none(self):
        assert self._run([], client=None) is None

    def test_list_failure_returns_none(self):
        assert self._run([], list_error=RuntimeError("boom")) is None

    def test_notfound_race_skips_only_that_container(self):
        gone = _make_container(
            "gone", _attrs(), reload_error=docker_lib.errors.NotFound("removed")
        )
        alive = _make_container("alive", _attrs(status="exited"))
        result = self._run([gone, alive], {"sha256:img": _make_image()})
        assert "gone" not in result
        assert "alive" in result

    @pytest.mark.parametrize("error", ERRORS_OF_ONE_CONTAINER)
    def test_a_container_that_cannot_be_read_is_named_unread(self, error):
        """Value: protects=the row and the alerts of a container Docker lists but answers an error for, beside the ones it answers; fails_when=it is left out without a word, or it alone fails the whole report; survives=its name in the list, or none"""
        listed = {"Id": "bad", "Names": ["/other/alias", "/web-1"]}
        good = _make_container("good", _attrs(status="exited"))
        for attrs, name in ((listed, "web-1"), ({"Id": "bad"}, None)):
            bad = _make_container("bad", _attrs(), attrs, reload_error=error)
            block = self._block([bad, good])
            assert list(block["containers"]) == ["good"]
            assert block["unread"] == {"bad": name}
            assert "unread_truncated" not in block

    def test_a_removed_container_is_not_unread(self):
        """Value: protects=the removal of a container gone between the list and its read, its stats included; fails_when=it is named unread, so its row never goes; survives=which of the two reads finds it gone"""
        gone = docker_lib.errors.NotFound("removed")
        at_stats = _make_container("late", _attrs(status="running"))
        at_stats.stats.side_effect = gone
        early = _make_container("early", _attrs(), reload_error=gone)
        good = _make_container("good", _attrs(status="exited"))
        block = self._block([early, at_stats, good])
        assert list(block) == ["containers"]
        assert list(block["containers"]) == ["good"]

    def test_no_container_read_is_a_failure(self):
        """Value: protects=every row of a host whose Docker answers an error for each container; fails_when=the report says there are none; survives=how many there are"""
        bad = _make_container("bad", _attrs(), reload_error=RuntimeError("kaboom"))
        assert self._run([bad]) is None

    @pytest.mark.parametrize("error", ERRORS_OF_ONE_CONTAINER)
    def test_a_stats_failure_keeps_the_state(self, error):
        """Value: protects=the state and the alerts of a running container whose stats Docker cannot give; fails_when=the whole container is left out; survives=the kind of error"""
        broken = _make_container("broken", _attrs(status="running"))
        broken.stats.side_effect = error
        block = self._block([broken])
        assert list(block) == ["containers"]
        assert block["containers"]["broken"]["status"] == "running"
        assert "cpu_percent" not in block["containers"]["broken"]

    def test_a_state_read_timeout_is_a_failure(self):
        """Value: protects=the never-prune answer when Docker stops answering at the states; fails_when=the pass goes on, each next container waiting as long; survives=the message"""
        wedged = _make_container("wedged", _attrs(status="running"))
        wedged.reload.side_effect = requests.exceptions.ReadTimeout("10s elapsed")
        after = _make_container("after", _attrs(status="exited"))
        assert self._run([wedged, after]) is None
        after.reload.assert_not_called()

    @pytest.mark.parametrize(
        "stats, kept, absent",
        [
            # A kernel that does not account containers' memory: Docker 29's answer.
            (
                {**_stats(), "memory_stats": {"stats": {"inactive_file": 0}}},
                {"cpu_percent", "cpu_usermode_percent"},
                {"memory_usage", "memory_percent", "memory_limit"},
            ),
            # Stopped after its inspect: Docker answers zeros and no system CPU.
            (
                {"cpu_stats": {"cpu_usage": {"total_usage": 0}}, "memory_stats": {}},
                set(),
                {"cpu_percent", "cpu_kernelmode_percent", "memory_usage"},
            ),
            ({"cpu_stats": None, "memory_stats": None}, set(), {"cpu_percent"}),
            # No counter of the CPU time spent: not a CPU at rest.
            (
                {**_stats(), "cpu_stats": {"cpu_usage": {}, "system_cpu_usage": 9999}},
                {"memory_usage"},
                {"cpu_percent", "cpu_kernelmode_percent", "cpu_usermode_percent"},
            ),
        ],
    )
    def test_a_missing_figure_is_left_out_alone(self, stats, kept, absent):
        """Value: protects=a running container whose stats miss figures, on every report; fails_when=it disappears from one report in two, its prior sample dropped with it; survives=which figure is missing"""
        seed = {"c1": _prev_stats()}
        for _ in range(4):
            c = _make_container("c1", _attrs(status="running"), stats=stats)
            entry = self._run([c], {"sha256:img": _make_image()}, seed=seed)["c1"]
            assert entry["status"] == "running"
            assert kept <= set(entry)
            assert not absent & set(entry)

    def test_the_sample_of_an_unread_container_is_kept(self):
        """Value: protects=the figures of a container on the report that follows an unread one; fails_when=its CPU sample is dropped, one more report without figures; survives=how the read failed"""
        seed = {"bad": _prev_stats(), "gone": _prev_stats()}
        bad = _make_container("bad", _attrs(), reload_error=RuntimeError("kaboom"))
        good = _make_container("good", _attrs(status="exited"))
        self._run([bad, good], seed=seed)
        assert list(seed) == ["bad"]

    @pytest.mark.parametrize("last", ["500", requests.exceptions.ReadTimeout()])
    def test_nothing_is_kept_of_a_container_docker_no_longer_lists(self, last):
        """Value: protects=the agent's memory on a host where every report fails while containers come and go; fails_when=what is kept of a removed container goes only with a report that succeeds; survives=how the reports fail"""
        refused = docker_lib.errors.APIError("500")
        seed = {"removed": _prev_stats(), "job-4": _prev_stats()}
        docker_mod._asked.update(seed.fromkeys(seed, 1))
        for minute in range(4, -1, -1):
            job = _make_container(f"job-{minute}", _attrs(status="running"))
            job.reload.side_effect = refused
            bad = _make_container("bad", _attrs())
            bad.reload.side_effect = refused if last == "500" else last
            assert self._run([job, bad], seed=seed) is None
            assert list(seed) == (["job-4"] if minute == 4 else [])
            assert list(docker_mod._asked) == list(seed)
        assert "job-0" in docker_mod._failing
        assert docker_mod._failing <= {"job-0", "bad"}

    @pytest.mark.parametrize("at_stats", [False, True])
    def test_a_container_that_stays_unread_is_said_once(self, at_stats):
        """Value: protects=the journal and the errors sent of a host with one container Docker cannot read, for months; fails_when=the same error line at every report, or none when it fails again after a good read; survives=the message"""
        bad = _make_container("bad", _attrs(status="running"), stats=_stats())
        good = _make_container("good", _attrs(status="exited"))
        target = bad.stats if at_stats else bad.reload
        answer = target.side_effect
        with patch("fivenines_agent.docker.log") as log:
            for error in ("500", "500", None, "500"):
                refused = docker_lib.errors.APIError(error)
                target.side_effect = refused if error else answer
                self._block([bad, good])
        said = [c.args[1] for c in log.call_args_list if "container bad" in c.args[0]]
        assert said == ["error", "debug", "error"]

    def test_one_read_stopped_then_unread_again_is_said_again(self):
        """Value: protects=the error line of a container that fails again, months after; fails_when=a good read of one that does not run is not counted as one; survives=the message"""
        refused = docker_lib.errors.APIError("500")
        good = _make_container("good", _attrs(status="exited"))
        with patch("fivenines_agent.docker.log") as log:
            for error in (refused, None, refused):
                bad = _make_container("bad", _attrs(status="exited"), None, None, error)
                self._block([bad, good])
        said = [c.args[1] for c in log.call_args_list if "container bad" in c.args[0]]
        assert said == ["error", "error"]

    def test_image_metadata_failure_keeps_entry(self):
        # No image registered -> images.get raises NotFound inside the helper.
        c = _make_container("c1", _attrs(status="exited", config_image="myapp:v1"))
        result = self._run([c], images={})
        entry = result["c1"]
        assert entry["image"] == "myapp:v1"
        assert entry["image_tags"] == []
        assert entry["image_repo_digests"] == []


# ===========================================================================
# previous_stats pruning / warm-up lifecycle
# ===========================================================================


class TestPreviousStatsLifecycle:
    def _run(self, containers, seed, images=None):
        client = _make_client(containers, images or {"sha256:img": _make_image()})
        with patch(
            "fivenines_agent.docker.get_docker_client", return_value=client
        ), patch("fivenines_agent.docker.previous_stats", seed):
            docker_containers()
            return seed

    def test_vanished_container_is_pruned(self):
        c = _make_container("keep", _attrs(status="running"), stats=_stats())
        seed = {"keep": _prev_stats(), "vanished": _prev_stats()}
        after = self._run([c], seed)
        assert "vanished" not in after
        assert "keep" in after

    def test_restart_same_id_keeps_warmup(self):
        # Same id present with a prior sample -> stats ship this tick (warm-up
        # survived the restart) and the id stays in the cache.
        c = _make_container("same", _attrs(status="running"), stats=_stats(total=9999))
        seed = {"same": _prev_stats()}
        client = _make_client([c], {"sha256:img": _make_image()})
        with patch(
            "fivenines_agent.docker.get_docker_client", return_value=client
        ), patch("fivenines_agent.docker.previous_stats", seed):
            result = docker_containers()
        assert "cpu_percent" in result["same"]
        assert "same" in seed

    def _ticks(self, *ticks):
        """The one container's entry at each tick, and what is kept after it.
        A tick: the state Docker lists, StartedAt, the CPU time used, and what
        its read raises. The machine's own CPU time goes up by 10000 a tick."""
        seen, kept = [], {}
        for number, (state, started, total, error) in enumerate(ticks):
            stats = _stats(total=total, system=10000 * (number + 1))
            c = _make_container(
                "c1", _attrs(status=state, started=started), None, stats, error
            )
            other = _make_container("other", _attrs(status="exited"))
            client = _make_client([c, other], {"sha256:img": _make_image()})
            with patch(
                "fivenines_agent.docker.get_docker_client", return_value=client
            ), patch("fivenines_agent.docker.previous_stats", kept):
                seen.append((docker_containers().get("c1"), dict(kept["c1"])))
        return seen

    def test_a_container_started_again_has_no_cpu_for_one_tick(self):
        """Value: protects=the CPU figures of a container stopped and started between two ticks, whose counters began again; fails_when=they are worked out from the run before, 0 or too low, or the other figures wait with them; why_new=a sample does not say which run it is of; seam=the Docker SDK mocked; no_claim=a start between the inspect and the stats"""
        first, second = "2026-01-01T00:00:00Z", "2026-01-01T00:01:30Z"
        ticks = self._ticks(
            ("running", first, 1000, None),
            ("running", first, 2000, None),
            ("running", second, 4000, None),
            ("running", second, 9000, None),
        )
        entries = [entry for entry, _ in ticks]
        cpu = ("cpu_percent", "cpu_kernelmode_percent", "cpu_usermode_percent")
        assert [e.get("cpu_percent") for e in entries] == [None, 10.0, None, 50.0]
        assert set(entries[1]) - set(entries[2]) == set(cpu)
        assert entries[2]["memory_usage"] == 500

    def test_an_ended_container_keeps_no_sample(self):
        """Value: protects=the agent's memory on a machine that never removes its ended containers; fails_when=the last sample of each stays as long as Docker lists it, or one started again sends no memory figure at its first tick; why_new=only a removal let go of a sample; seam=the Docker SDK mocked; no_claim=the memory of docker-py"""
        for state in ("exited", "created", "dead", "restarting", "removing"):
            ticks = self._ticks(
                ("running", "1", 1000, None),
                (state, "1", 0, None),
                ("running", "2", 5000, None),
            )
            assert ticks[1][1] == {}
            assert ticks[2][0]["memory_usage"] == 500
            assert "cpu_percent" not in ticks[2][0]

    @pytest.mark.parametrize(
        "state, error", [("paused", None), ("running", RuntimeError("500"))]
    )
    def test_a_live_container_without_stats_keeps_its_rate(self, state, error):
        """Value: protects=the CPU rate of a container paused, or that Docker could not describe, at one tick; fails_when=its sample goes with those of the ended ones; why_new=samples go by the listed state; seam=the Docker SDK mocked; no_claim=none"""
        ticks = self._ticks(
            ("running", "1", 1000, None),
            (state, "1", 0, error),
            ("running", "1", 5000, None),
        )
        assert ticks[2][0]["cpu_percent"] == 20.0

    def test_recreate_new_id_restarts_warmup(self):
        # Old id vanished, new id first-sighted -> new entry is state-only and
        # old id's warm-up is pruned.
        new = _make_container("new-id", _attrs(status="running"), stats=_stats())
        seed = {"old-id": _prev_stats()}
        after = self._run([new], seed)
        assert "old-id" not in after
        assert "new-id" in after  # sample recorded, but...
        # ...the emitted entry had no stats (first sighting on the new id).


# ===========================================================================
# The states first, the stats in what is left of the time
# ===========================================================================


class _Docker:
    """Running containers c0, c1... on a clock of its own. `answers` gives, by
    container, the seconds its stats take, or what they raise; `others`, the
    seconds of all the others. Those asked together take the slowest's time."""

    def __init__(self, count, others=0.0):
        self.now = 1000.0
        self.others = others
        self.answers = {}
        self.used = {}  # the CPU counter of each, 1000 more a tick by default
        self.started = {}
        self.ids = [f"c{n}" for n in range(count)]
        self.calls = []
        self.rounds = []  # the containers whose stats were asked, by clock time
        self.threads = 0
        self.ticks = 0
        self.lock = threading.Lock()

    def _stats(self, cid):
        with self.lock:
            self.calls.append(("stats", cid))
            if not self.rounds or self.rounds[-1][0] != self.now:
                self.rounds.append((self.now, set()))
            self.rounds[-1][1].add(cid)
        answer = self.answers.get(cid, self.others)
        if isinstance(answer, Exception):
            raise answer
        self.took = max(self.took, answer)
        total = self.used.get(cid, 1000 * self.ticks)
        return _stats(total=total, system=10000 * self.ticks)

    def _together(self, containers):
        self.took = 0.0
        answers = self.real(containers)
        assert threading.active_count() == self.threads  # every one has ended
        self.now += self.took
        return answers

    def tick(self, listed="running"):
        """One report, as docker_metrics gives it."""
        self.ticks += 1
        self.calls, self.rounds = [], []
        containers = []
        for cid in self.ids:
            full = _attrs(cid, started=self.started.get(cid, "2026-01-01T00:00:00Z"))
            c = _make_container(cid, full, {"Id": cid, "State": listed})
            inspect = c.reload.side_effect

            def reload(cid=cid, inspect=inspect):
                self.calls.append(("state", cid))
                inspect()

            c.reload.side_effect = reload
            c.stats.side_effect = lambda cid=cid, **_: self._stats(cid)
            containers.append(c)
        client = _make_client(containers, {"sha256:img": _make_image()})
        self.real = docker_mod._stats_of
        self.threads = threading.active_count()
        clock = SimpleNamespace(monotonic=lambda: self.now)
        with patch(
            "fivenines_agent.docker.get_docker_client", return_value=client
        ), patch.object(docker_mod, "time", clock), patch.object(
            docker_mod, "_stats_of", self._together
        ):
            return docker_metrics()

    def asked(self):
        return [cid for what, cid in self.calls if what == "stats"]


def _with_figures(block):
    return [cid for cid, e in block["containers"].items() if "memory_usage" in e]


class TestStatesBeforeStats:
    def test_every_state_is_read_before_the_first_stats(self):
        """Value: protects=the state of every container when the stats take all the time; fails_when=the stats of one are asked before the state of another; survives=how many there are"""
        docker = _Docker(5)
        docker.tick()
        assert [what for what, _ in docker.calls] == ["state"] * 5 + ["stats"] * 5

    def test_a_docker_that_answers_in_a_second_ships_every_state(self):
        """Value: protects=the map of a host with more running containers than Docker can measure in the time; fails_when=the report is a failure, or misses a container, or names unread one whose figures did not come; survives=how many figures a report has"""
        docker = _Docker(500, others=1.0)
        with_figures = set()
        for tick in range(6):
            before = docker.now
            block = docker.tick()
            assert list(block) == ["containers"]
            assert list(block["containers"]) == docker.ids
            assert docker.now - before <= docker_mod.COLLECT_DEADLINE + 1
            with_figures |= set(_with_figures(block))
        # Two measures of each are needed for its figures.
        assert len(with_figures) == 500

    def test_the_ones_not_asked_go_first_at_the_next_tick(self):
        """Value: protects=the turn of each container; fails_when=the first ones of the list take the time of every report; survives=how many a report can ask"""
        docker = _Docker(4, others=20.0)
        with patch("fivenines_agent.docker._AT_ONCE", 1):
            turns = []
            for _ in range(3):
                docker.tick()
                turns.append(docker.asked())
        assert turns == [["c0", "c1"], ["c2", "c3"], ["c0", "c1"]]

    def test_figures_are_computed_since_the_last_sample(self):
        """Value: protects=the CPU figures of a container measured at one report in two; fails_when=its sample goes when it is not renewed; survives=the time between two samples"""
        docker = _Docker(2, others=26.0)
        seen = [_with_figures(docker.tick()) for _ in range(4)]
        assert seen == [[], [], ["c0"], ["c1"]]
        docker.others = 0.0
        entry = docker.tick()["containers"]["c0"]
        assert entry["cpu_percent"] == 10.0  # 2000 of 20000, over two ticks

    def test_one_that_never_answers_leaves_their_turn_to_the_others(self):
        """Value: protects=the states of a host where the stats of one container never come, and the figures of the others; fails_when=the report is a failure, the others wait behind it at every report, or it is said at each; survives=which one it is"""
        docker = _Docker(4)
        docker.answers["c1"] = requests.exceptions.ReadTimeout("10s elapsed")
        asked = []
        with patch("fivenines_agent.docker.log") as log, patch(
            "fivenines_agent.docker.invalidate_docker_client"
        ) as invalidate:
            for _ in range(4):
                block = docker.tick()
                assert list(block) == ["containers"]
                assert list(block["containers"]) == docker.ids
                asked.append(docker.asked())
        assert asked[0] == ["c0", "c1"]
        assert asked[1] == asked[2] == ["c2", "c3", "c0", "c1"]
        assert _with_figures(block) == ["c0", "c2", "c3"]
        assert invalidate.call_count == 4
        said = [c.args[1] for c in log.call_args_list if "container c1:" in c.args[0]]
        assert said == ["error", "debug", "debug", "debug"]


class TestSeveralAtOnce:
    def test_a_docker_that_answers_at_once_is_asked_one_at_a_time(self):
        """Value: protects=the daemon and the threads of a host whose Docker answers at once; fails_when=a thread is made, or two requests are open together; survives=how many containers there are"""
        docker = _Docker(30, others=0.1)
        with patch("fivenines_agent.docker.threading.Thread") as thread:
            docker.tick()
        thread.assert_not_called()
        assert [len(ids) for _, ids in docker.rounds] == [1] * 30

    def test_a_slow_answer_has_the_next_ones_asked_together(self):
        """Value: protects=the time of a report where Docker answers once a second all those that wait; fails_when=they are asked one after the other, or more than ten together; survives=the threads' order"""
        docker = _Docker(25, others=1.0)
        docker.tick()
        assert [len(ids) for _, ids in docker.rounds] == [1, 10, 10, 4]
        assert sorted(docker.asked()) == sorted(docker.ids)

    def test_those_asked_together_wait_together(self):
        """Value: protects=the one round of Docker's that answers ten requests; fails_when=one is asked after the answer of another; survives=the threads' order"""
        barrier = threading.Barrier(10, timeout=10)
        containers = [MagicMock() for _ in range(10)]
        for number, container in enumerate(containers):
            container.stats.side_effect = lambda number=number, **_: (
                barrier.wait(),
                number,
            )
        answers = docker_mod._stats_of(containers)
        assert [number for _, number in answers] == list(range(10))

    def test_one_at_a_time_again_after_a_quick_answer(self):
        """Value: protects=a Docker that was slow once; fails_when=it is asked ten together until the end; survives=the number asked together"""
        docker = _Docker(14)
        docker.answers["c0"] = 1.0
        docker.tick()
        # The clock stands still from the second answer on.
        asked = docker.asked()
        assert asked[0] == "c0" and sorted(asked) == sorted(docker.ids)
        assert asked[11:] == ["c11", "c12", "c13"]

    def test_a_thread_that_cannot_start_costs_speed_alone(self):
        """Value: protects=the figures of a host at its limit of threads; fails_when=the report fails, or a container whose thread did not start loses its turn; survives=how many threads start"""
        docker = _Docker(8, others=1.0)
        real = threading.Thread

        class Limited(real):
            starts = 0

            def start(self):
                Limited.starts += 1
                if Limited.starts == 3:
                    raise RuntimeError("can't start new thread")
                super().start()

        with patch("fivenines_agent.docker.threading.Thread", Limited):
            docker.tick()
        assert [len(ids) for _, ids in docker.rounds] == [1, 3, 4]
        assert set(docker_mod.previous_stats) == set(docker.ids)

    def test_the_answers_that_came_with_a_failure_are_kept(self):
        """Value: protects=the figures of the containers asked with one that never answers, and the removal of one gone; fails_when=their answers are dropped, or more are asked after it; survives=the order of the answers"""
        docker = _Docker(13, others=1.0)
        docker.tick()
        docker.answers["c3"] = requests.exceptions.ReadTimeout("10s elapsed")
        docker.answers["c4"] = docker_lib.errors.NotFound("removed")
        docker.answers["c5"] = docker_lib.errors.APIError("500")
        block = docker.tick()
        assert list(block) == ["containers"]
        assert list(block["containers"]) == [c for c in docker.ids if c != "c4"]
        assert _with_figures(block) == ["c0", "c1", "c2", *docker.ids[6:11]]


class TestStartedAgainBeforeItsStats:
    def test_a_counter_that_went_back_gives_no_cpu_figure(self):
        """Value: protects=the CPU figures of a container started again between its state and its stats; fails_when=a false 0 % is sent, or the other figures go with it, or the next report compares the two runs; survives=the time between the two reads"""
        docker = _Docker(1)
        docker.used["c0"] = 50000
        docker.tick()
        docker.used["c0"] = 3000  # the new run's, under the old start
        between = docker.tick()["containers"]["c0"]
        assert "cpu_percent" not in between and "cpu_usermode_percent" not in between
        assert between["memory_usage"] == 500
        docker.started["c0"] = "2026-01-01T00:02:00Z"
        docker.used["c0"] = 4000
        assert "cpu_percent" not in docker.tick()["containers"]["c0"]
        docker.used["c0"] = 5000
        assert docker.tick()["containers"]["c0"]["cpu_percent"] == 10.0


# ===========================================================================
# container cap
# ===========================================================================


class TestContainerCap:
    def _sparse(self, cid, state, created):
        return {"Id": cid, "State": state, "Created": created}

    def test_cap_prioritizes_running_and_logs_once(self):
        containers = []
        # One running container, deliberately the OLDEST by Created, so it would
        # be dropped if running were not prioritized.
        running = _make_container(
            "run-old",
            _attrs(status="running"),
            sparse_attrs=self._sparse("run-old", "running", 1),
            stats=_stats(),
        )
        containers.append(running)
        # 600 newer exited containers.
        for i in range(600):
            cid = f"ex-{i}"
            containers.append(
                _make_container(
                    cid,
                    _attrs(name=f"/{cid}", status="exited"),
                    sparse_attrs=self._sparse(cid, "exited", 1000 + i),
                )
            )

        client = _make_client(containers, {"sha256:img": _make_image()})
        with patch(
            "fivenines_agent.docker.get_docker_client", return_value=client
        ), patch("fivenines_agent.docker.previous_stats", {}), patch(
            "fivenines_agent.docker.log"
        ) as mock_log:
            result = docker_containers()
            # Second call: over-cap again, but must not log a second time.
            docker_containers()

        assert len(result) == docker_mod._MAX_CONTAINERS
        assert "run-old" in result  # running prioritized despite being oldest
        cap_logs = [
            call for call in mock_log.call_args_list if "exceeds cap" in call.args[0]
        ]
        assert len(cap_logs) == 1

    @pytest.mark.parametrize("beyond, truncated", [(500, False), (501, True)])
    def test_the_containers_past_the_cap_are_unread(self, beyond, truncated):
        """Value: protects=the rows of the containers past the 500 the agent reads; fails_when=they are left out without a word and the server removes them, or more than 500 are named; survives=their number"""
        containers = [
            _make_container(
                f"c{i}",
                _attrs(name=f"/c{i}", status="exited"),
                {**self._sparse(f"c{i}", "exited", 9999 - i), "Names": [f"/c{i}"]},
            )
            for i in range(500 + beyond)
        ]
        client = _make_client(containers)
        with patch(
            "fivenines_agent.docker.get_docker_client", return_value=client
        ), patch("fivenines_agent.docker.previous_stats", {}):
            block = docker_metrics()
        assert len(block["containers"]) == 500
        assert block["unread"] == {f"c{i}": f"c{i}" for i in range(500, 1000)}
        assert block.get("unread_truncated", False) is truncated

    def test_under_cap_returns_all(self):
        containers = [
            _make_container(f"c{i}", _attrs(name=f"/c{i}", status="exited"))
            for i in range(3)
        ]
        client = _make_client(containers, {"sha256:img": _make_image()})
        with patch(
            "fivenines_agent.docker.get_docker_client", return_value=client
        ), patch("fivenines_agent.docker.previous_stats", {}):
            result = docker_containers()
        assert len(result) == 3


# ===========================================================================
# CPU / memory math (unchanged core)
# ===========================================================================


class TestCpuUsagePercent:
    def test_kernelmode(self):
        stats = _stats(kernel=600, system=10000)
        prev = _stats(kernel=100, system=5000)
        assert (
            _cpu_usage_percent(stats, prev, "usage_in_kernelmode")
            == (500 / 5000) * 100.0
        )

    def test_usermode(self):
        stats = _stats(user=1400, system=10000)
        prev = _stats(user=400, system=5000)
        assert (
            _cpu_usage_percent(stats, prev, "usage_in_usermode")
            == (1000 / 5000) * 100.0
        )

    def test_zero_system_delta(self):
        stats = _stats(kernel=600, system=5000)
        prev = _stats(kernel=100, system=5000)
        assert _cpu_usage_percent(stats, prev, "usage_in_kernelmode") == 0.0

    def test_zero_cpu_delta(self):
        stats = _stats(kernel=100, system=10000)
        prev = _stats(kernel=100, system=5000)
        assert _cpu_usage_percent(stats, prev, "usage_in_kernelmode") == 0.0


class TestCalculateCpuPercent:
    def test_normal(self):
        stats = _stats(total=2000, system=10000)
        prev = _stats(total=1000, system=5000)
        assert calculate_cpu_percent(stats, prev) == (1000 / 5000) * 100.0

    def test_zero_delta(self):
        stats = _stats(total=1000, system=5000)
        prev = _stats(total=1000, system=5000)
        assert calculate_cpu_percent(stats, prev) == 0.0


class TestCalculateMemoryPercent:
    def test_with_total_inactive_file(self):
        stats = _stats(usage=500, limit=1000, mem_stats={"total_inactive_file": 100})
        assert calculate_memory_percent(stats) == (400 / 1000) * 100.0

    def test_with_inactive_file(self):
        stats = _stats(usage=500, limit=1000, mem_stats={"inactive_file": 50})
        assert calculate_memory_percent(stats) == (450 / 1000) * 100.0

    def test_fallback(self):
        stats = _stats(usage=500, limit=1000)
        assert calculate_memory_percent(stats) == (500 / 1000) * 100.0


class TestCalculateMemoryUsage:
    def test_with_total_inactive_file(self):
        stats = _stats(usage=500, mem_stats={"total_inactive_file": 100})
        assert calculate_memory_usage(stats) == 400

    def test_with_inactive_file(self):
        stats = _stats(usage=500, mem_stats={"inactive_file": 50})
        assert calculate_memory_usage(stats) == 450

    def test_fallback(self):
        stats = _stats(usage=500)
        assert calculate_memory_usage(stats) == 500


# ===========================================================================
# docker_metrics wrapper
# ===========================================================================


class TestDockerMetrics:
    @patch("fivenines_agent.docker._read_containers")
    def test_wraps_containers(self, mock_containers):
        mock_containers.return_value = {"c1": {"name": "web"}}, {}
        result = docker_metrics(socket_url="unix:///custom.sock")
        mock_containers.assert_called_once_with("unix:///custom.sock")
        assert result == {"containers": {"c1": {"name": "web"}}}

    @patch("fivenines_agent.docker._read_containers")
    def test_empty_is_wrapped_not_none(self, mock_containers):
        mock_containers.return_value = {}, {}
        assert docker_metrics() == {"containers": {}}

    @patch("fivenines_agent.docker._read_containers")
    def test_none_propagates_as_none(self, mock_containers):
        mock_containers.return_value = None
        assert docker_metrics() is None

    @patch("fivenines_agent.docker._read_containers")
    def test_ignores_unknown_kwargs(self, mock_containers):
        """HAZARD guard: collectors.py splats config['docker'] as **kwargs. A new
        server-side key nested under docker must be swallowed, not raise
        TypeError (which _collect_with_telemetry would turn into data['docker']=
        None and freeze container-state rows fleet-wide). Matches systemd/ceph."""
        mock_containers.return_value = {}, {}
        result = docker_metrics(socket_url=None, image_inventory=True, future_key=42)
        assert result == {"containers": {}}
        mock_containers.assert_called_once_with(None)


# ===========================================================================
# Shared contract fixture (cross-repo, see docker_contract_payload.json)
# ===========================================================================
#
# For each scenario, docker_metrics() built from the mocked Docker SDK in
# scenario["sdk"] must equal scenario["payload"] byte-for-byte -- the exact
# value the server's DockerContainer ingester parses under data["docker"].
# The server posts each payload and asserts ingestion; change only in lockstep
# with the byte-identical copy in the server's spec/fixtures/.

_CONTRACT_FIXTURE_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)),
    "tests/fixtures/docker_contract_payload.json",
)

with open(_CONTRACT_FIXTURE_PATH) as _f:
    _CONTRACT = json.load(_f)

_CONTRACT_SCENARIOS = _CONTRACT["scenarios"]

# The unconditional identity + state block: present on EVERY container entry.
_STATE_KEYS = {
    "name",
    "image",
    "image_id",
    "image_tags",
    "image_repo_digests",
    "status",
    "exit_code",
    "oom_killed",
    "restart_count",
    "started_at",
    "finished_at",
    "health",
}
# Stats keys, added only for a running container with a prior sample.
_STATS_KEYS = {
    "cpu_percent",
    "memory_percent",
    "memory_usage",
    "memory_limit",
    "pids_stats",
    "cpu_throttling",
    "online_cpus",
    "cpu_kernelmode_percent",
    "cpu_usermode_percent",
}
_OPTIONAL_STATS_KEYS = {"block_read_bytes", "block_write_bytes", "networks"}
_STATE_ONLY_SCENARIOS = {
    "running_first_sighting",
    "exited_oom",
    "exited_clean",
    "restart_looping",
    "paused",
    "created_never_started",
}


def _container_from_spec(spec):
    c = MagicMock()
    c.id = spec["id"]
    full = spec.get("attrs")
    state = (full or {}).get("State", {}).get("Status")
    c.attrs = {"Id": spec["id"], "State": state, **spec.get("list_attrs", {})}

    def _reload(_c=c, _full=full):
        if "inspect_error" in spec:
            raise docker_lib.errors.APIError(spec["inspect_error"])
        _c.attrs = _full

    c.reload.side_effect = _reload
    if "stats" in spec:
        c.stats.return_value = spec["stats"]
    else:
        c.stats.side_effect = AssertionError(
            "stats() called on a non-running container"
        )
    return c


def _client_from_sdk(sdk):
    if sdk.get("connect_error"):
        return None
    containers = [_container_from_spec(c) for c in sdk.get("containers", [])]
    images = {
        iid: _make_image(tags=meta["tags"], repo_digests=meta["repo_digests"])
        for iid, meta in sdk.get("images", {}).items()
    }
    return _make_client(containers, images)


@pytest.mark.parametrize("scenario_name", sorted(_CONTRACT_SCENARIOS))
def test_contract_fixture_scenarios(scenario_name):
    """SHARED FIXTURE (cross-repo contract): each scenario's payload is exactly
    what docker_metrics() emits under data['docker'] for that Docker SDK state,
    with only the SDK mocked."""
    scenario = _CONTRACT_SCENARIOS[scenario_name]
    sdk = scenario["sdk"]
    seed = {
        c["id"]: {
            **c["previous_stats"],
            "started_at": c["attrs"]["State"]["StartedAt"],
        }
        for c in sdk.get("containers", [])
        if "previous_stats" in c
    }
    client = _client_from_sdk(sdk)
    with patch("fivenines_agent.docker.get_docker_client", return_value=client), patch(
        "fivenines_agent.docker.previous_stats", seed
    ), patch(
        "fivenines_agent.docker._MAX_CONTAINERS", sdk.get("max_containers", 500)
    ), patch(
        "fivenines_agent.docker._MAX_UNREAD", sdk.get("max_unread", 500)
    ):
        out = docker_metrics()
    assert out == scenario["payload"]


@pytest.mark.parametrize("scenario_name", sorted(_CONTRACT_SCENARIOS))
def test_contract_state_block_always_present(scenario_name):
    """Every container entry carries the full state block; any extra keys are
    strictly stats keys. A renamed/dropped state field fails HERE."""
    payload = _CONTRACT_SCENARIOS[scenario_name]["payload"]
    if payload is None:
        return
    for entry in payload["containers"].values():
        assert _STATE_KEYS <= set(entry)
        extra = set(entry) - _STATE_KEYS
        assert extra <= _STATS_KEYS | _OPTIONAL_STATS_KEYS


def test_contract_state_only_scenarios_have_no_stats():
    """Non-running (and first-sighting running) entries are state-only."""
    for name in _STATE_ONLY_SCENARIOS:
        for entry in _CONTRACT_SCENARIOS[name]["payload"]["containers"].values():
            assert set(entry) == _STATE_KEYS


def test_contract_running_with_stats_has_full_stats_block():
    """Second-tick running entries carry the full stats key set."""
    for name in ("running_healthy", "running_no_healthcheck", "unhealthy"):
        for entry in _CONTRACT_SCENARIOS[name]["payload"]["containers"].values():
            assert _STATS_KEYS <= set(entry)


def test_contract_raw_blkio_stats_dropped():
    """The raw blkio_stats dict is never in the payload (replaced by the clean
    block_read_bytes / block_write_bytes counters)."""
    for scenario in _CONTRACT_SCENARIOS.values():
        payload = scenario["payload"]
        if payload is None:
            continue
        for entry in payload["containers"].values():
            assert "blkio_stats" not in entry


def test_contract_failure_signal_is_null_payload():
    """Only a failure of the whole read yields a null payload; zero_containers is
    the prune-safe empty dict."""
    failures = {n for n, s in _CONTRACT_SCENARIOS.items() if s["payload"] is None}
    assert failures == {"daemon_unreachable", "no_container_read"}
    assert _CONTRACT_SCENARIOS["zero_containers"]["payload"] == {"containers": {}}


# ===========================================================================
# Collection deadline / client cache
# ===========================================================================


class TestCollectionDeadline:
    def test_deadline_exceeded_returns_none_not_partial(self):
        """A slow daemon must surface as a collection failure (None), never a
        partial container map the server would prune against."""
        c1 = _make_container("c1", _attrs(status="exited"))
        c2 = _make_container("c2", _attrs(status="exited"))
        client = _make_client([c1, c2], {"sha256:img": _make_image()})
        with patch(
            "fivenines_agent.docker.get_docker_client", return_value=client
        ), patch("fivenines_agent.docker.previous_stats", {}), patch(
            "fivenines_agent.docker.COLLECT_DEADLINE", -1
        ):
            assert docker_containers() is None

    def test_deadline_spent_by_a_reload_stops_before_the_secondary_calls(self):
        """The budget is re-checked between a container's reload and its
        image inspect + stats calls: a reload that used the rest of it ends
        the pass as None right there, without the (CLIENT_TIMEOUT-bounded)
        calls that would overshoot it, and without touching the next
        container."""
        clock = [1000.0]
        slow = _make_container("slow", _attrs(status="running"))
        inspect = slow.reload.side_effect

        def slow_reload():
            clock[0] += docker_mod.COLLECT_DEADLINE + 1
            inspect()

        slow.reload.side_effect = slow_reload
        later = _make_container("later", _attrs(status="exited"))
        client = _make_client([slow, later], {"sha256:img": _make_image()})
        fake_time = SimpleNamespace(monotonic=lambda: clock[0])
        with patch(
            "fivenines_agent.docker.get_docker_client", return_value=client
        ), patch("fivenines_agent.docker.previous_stats", {}), patch.object(
            docker_mod, "time", fake_time
        ), patch(
            "fivenines_agent.docker.log"
        ) as mock_log:
            assert docker_containers() is None
        slow.reload.assert_called_once()
        slow.stats.assert_not_called()
        client.images.get.assert_not_called()
        later.reload.assert_not_called()
        (error,) = [
            c.args[0] for c in mock_log.call_args_list if c.args[1:] == ("error",)
        ]
        assert error == (
            f"Docker collection exceeded {docker_mod.COLLECT_DEADLINE}s budget "
            "after 0 of 2 containers; reporting collection failure"
        )


class TestClientCache:
    @patch("docker.DockerClient")
    def test_client_is_reused_across_calls(self, docker_client):
        client = MagicMock()
        docker_client.return_value = client
        assert get_docker_client(socket_url="unix:///a.sock") is client
        assert get_docker_client(socket_url="unix:///a.sock") is client
        assert docker_client.call_count == 1

    @patch("docker.DockerClient")
    def test_socket_url_change_rebuilds_client(self, docker_client):
        old, new = MagicMock(), MagicMock()
        docker_client.side_effect = [old, new]
        assert get_docker_client(socket_url="unix:///a.sock") is old
        assert get_docker_client(socket_url="unix:///b.sock") is new
        old.close.assert_called_once()

    @patch("docker.DockerClient")
    def test_invalidate_swallows_close_errors(self, docker_client):
        client = MagicMock()
        client.close.side_effect = OSError("gone")
        docker_client.return_value = client
        get_docker_client(socket_url="unix:///a.sock")
        invalidate_docker_client()  # must not raise
        assert get_docker_client(socket_url="unix:///a.sock") is not None
        assert docker_client.call_count == 2

    def test_list_failure_invalidates_cached_client(self):
        client = _make_client([], list_error=RuntimeError("daemon gone"))
        with patch(
            "fivenines_agent.docker.get_docker_client", return_value=client
        ) as get_client, patch(
            "fivenines_agent.docker.invalidate_docker_client"
        ) as invalidate:
            assert docker_containers() is None
        get_client.assert_called_once()
        invalidate.assert_called_once()


class TestTransportErrorHonesty:
    def test_per_container_transport_error_returns_none(self):
        """A read timeout on ONE container means the daemon side is sick; the
        pass must return None (never-prune), not a partial map that reads as
        the wedged container having been removed."""
        import requests as requests_lib

        wedged = _make_container(
            "wedged",
            _attrs(status="running"),
            reload_error=requests_lib.exceptions.ReadTimeout("10s elapsed"),
        )
        ok = _make_container("ok", _attrs(status="exited"))
        client = _make_client([wedged, ok], {"sha256:img": _make_image()})
        with patch(
            "fivenines_agent.docker.get_docker_client", return_value=client
        ), patch("fivenines_agent.docker.previous_stats", {}), patch(
            "fivenines_agent.docker.invalidate_docker_client"
        ) as invalidate:
            assert docker_containers() is None
        invalidate.assert_called_once()


def test_error_lines_are_one_line_with_no_password(monkeypatch):
    """What the Docker SDK raised can hold several lines, characters stdout
    cannot encode, and the endpoint with its password (#450)."""
    lines = []
    monkeypatch.setattr(docker_mod, "log", lambda text, level: lines.append(text))
    text = "no answer\nfrom tcp://ops:Zq9xVb7Lm2@dock.example:2375 \u63a5"

    def fail(error):
        def raise_it(*_args, **_kwargs):
            raise error(text)

        return raise_it

    def client(**over):
        container = SimpleNamespace(id="c" * 64, reload=lambda: None, attrs={})
        for name, value in over.items():
            setattr(container, name, value)
        return SimpleNamespace(
            containers=SimpleNamespace(list=lambda **_kwargs: [container]),
            images=SimpleNamespace(get=fail(RuntimeError)),
        )

    invalidate_docker_client()
    monkeypatch.setattr(
        docker_lib, "DockerClient", fail(docker_lib.errors.DockerException)
    )
    assert get_docker_client("tcp://dock.example:2375") is None
    docker_mod._image_tags_and_digests(client(), "sha256:img", {})
    for one in (
        SimpleNamespace(containers=SimpleNamespace(list=fail(RuntimeError))),
        client(reload=fail(requests.exceptions.ConnectionError)),
        client(reload=fail(RuntimeError)),
        client(attrs={"State": {"Status": "running"}}, stats=fail(RuntimeError)),
    ):
        monkeypatch.setattr(docker_mod, "get_docker_client", lambda _url, c=one: c)
        docker_containers()
    assert len(lines) == 7
    for line in lines:
        assert "no answer from tcp://" in line and "dock.example" in line
        assert line.isascii() and line.isprintable() and "Zq9xVb7Lm2" not in line


@pytest.mark.parametrize("given", ["config", "environment"])
def test_an_endpoint_with_an_at_sign_is_not_quoted(monkeypatch, given):
    """docker-py's own refusal quotes the endpoint whole."""
    lines = []
    monkeypatch.setattr(docker_mod, "log", lambda text, level: lines.append(text))
    endpoint = "tcp:/ops:" + "SAMPLE_123" + "@dock.example:2375"
    if given == "environment":
        monkeypatch.setenv("DOCKER_HOST", endpoint)
        endpoint = None
    invalidate_docker_client()
    assert get_docker_client(endpoint) is None
    assert lines == ["Error connecting to Docker daemon: DockerException"]


@pytest.mark.parametrize(
    "endpoint, said",
    [
        ("tcp://dock.example:port", "Port could not be cast"),
        ("tcp://ops@dock.example:port", "ValueError"),
    ],
)
def test_a_port_that_is_no_number_is_an_endpoint_refused(monkeypatch, endpoint, said):
    """docker-py lets urllib's ValueError through for it."""
    lines = []
    monkeypatch.setattr(docker_mod, "log", lambda text, level: lines.append(text))
    invalidate_docker_client()
    assert get_docker_client(endpoint) is None
    assert len(lines) == 1
    assert lines[0].startswith("Error connecting to Docker daemon: " + said)
