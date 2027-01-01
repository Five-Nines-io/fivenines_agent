"""Tests for the collector registry and dispatch loop."""

import sys
from unittest.mock import MagicMock, patch

import pytest

# Mock libvirt before any fivenines_agent imports that transitively need it
sys.modules.setdefault("libvirt", MagicMock())


from fivenines_agent.collectors import (  # noqa: E402
    COLLECTORS,
    FORGET_KEPT_READ,
    collect_metrics,
)


def test_registry_has_expected_config_keys():
    """All known config keys are present in the registry."""
    config_keys = [entry[0] for entry in COLLECTORS]
    expected = [
        "cpu",
        "memory",
        "network",
        "network_interfaces",
        "partitions",
        "io",
        "io_topology",
        "logs",
        "smart_storage_health",
        "raid_storage_health",
        "ceph",
        "zfs",
        "processes",
        "ports",
        "temperatures",
        "fans",
        "nvidia_gpu",
        "redis",
        "memcached",
        "nginx",
        "apache",
        "php_fpm",
        "haproxy",
        "docker",
        "qemu",
        "fail2ban",
        "caddy",
        "tsdb",
        "vllm",
        "sglang",
        "postgresql",
        "mysql",
        "mongodb",
        "rabbitmq",
        "proxmox",
        "pbs",
        "wireguard",
        "tailscale",
        "openvpn",
        "systemd",
        "disk_health",
        "windows_services",
    ]
    assert config_keys == expected


def test_collect_metrics_skips_disabled():
    """Collectors are skipped when their config key is falsy."""
    config = {"cpu": False, "memory": None, "network": 0}
    data = {}
    collect_metrics(config, data)
    assert data == {}


@pytest.mark.parametrize("key", ["raid_storage_health", "smart_storage_health"])
def test_a_tick_with_a_collector_off_forgets_what_it_keeps(key):
    """Value: protects=each collector that sends a kept read again forgets it at
    a tick with its key off or absent, and keeps it at one with its key on;
    fails_when=what a host said before the toggle is sent after it; why_new=
    server #4644; seam=FORGET_KEPT_READ; no_claim=what each one keeps."""
    forget, collect = MagicMock(), MagicMock(return_value=[])
    with patch.dict(FORGET_KEPT_READ, {key: forget}), patch(
        "fivenines_agent.collectors.COLLECTORS", [(key, [(key, collect, False)])]
    ):
        collect_metrics({key: True}, {})
        forget.assert_not_called()
        collect_metrics({key: False}, {})
        collect_metrics({}, {})
        assert forget.call_count == 2
    collect.assert_called_once()


def test_collect_metrics_calls_simple_collector():
    """A simple (no-kwargs) collector is called when config key is truthy."""
    mock_fn = MagicMock(return_value=42)
    registry = [("metric", [("metric", mock_fn, False)])]
    config = {"metric": True}
    data = {}

    with patch("fivenines_agent.collectors.COLLECTORS", registry):
        collect_metrics(config, data)

    mock_fn.assert_called_once_with()
    assert data == {"metric": 42}


def test_collect_metrics_calls_kwargs_collector():
    """A kwargs collector unpacks the config dict as keyword arguments."""
    mock_fn = MagicMock(return_value={"ok": True})
    registry = [("svc", [("svc", mock_fn, True)])]
    config = {"svc": {"host": "localhost", "port": 8080}}
    data = {}

    with patch("fivenines_agent.collectors.COLLECTORS", registry):
        collect_metrics(config, data)

    mock_fn.assert_called_once_with(host="localhost", port=8080)
    assert data == {"svc": {"ok": True}}


def test_collect_metrics_kwargs_with_non_dict_config():
    """When pass_kwargs=True but config value is not a dict, call with no args."""
    mock_fn = MagicMock(return_value="result")
    registry = [("svc", [("svc", mock_fn, True)])]
    config = {"svc": True}
    data = {}

    with patch("fivenines_agent.collectors.COLLECTORS", registry):
        collect_metrics(config, data)

    mock_fn.assert_called_once_with()
    assert data == {"svc": "result"}


def test_pbs_registry_entry_splats_config_and_never_nulls():
    """config['pbs'] is splatted into the real pbs_metrics: a key the server adds
    later is ignored rather than a TypeError (which the dispatcher would turn
    into data['pbs'] = None), and a bare `true` still yields an envelope. Both
    configs fail agent-side before any request, so nothing touches the network."""
    data = {}
    collect_metrics(
        {
            "pbs": {
                "host": "pbs.example",
                "verify_ssl": False,
                "token_id": "a@pbs!t",
                "token_secret": "s",
                "future_key": 1,
            }
        },
        data,
    )
    assert data["pbs"]["error_type"] == "config_error"
    assert data["pbs"]["error_message"].startswith("refusing to send the API token")
    data = {}
    collect_metrics({"pbs": True}, data)
    assert data["pbs"] == {
        "reachable": False,
        "error_type": "config_error",
        "error_message": "no API token configured",
    }


def test_collect_metrics_multi_key():
    """A config key mapping to multiple data keys calls each collector."""
    mock_a = MagicMock(return_value="a")
    mock_b = MagicMock(return_value="b")
    registry = [("multi", [("key_a", mock_a, False), ("key_b", mock_b, False)])]
    config = {"multi": True}
    data = {}

    with patch("fivenines_agent.collectors.COLLECTORS", registry):
        collect_metrics(config, data)

    mock_a.assert_called_once_with()
    mock_b.assert_called_once_with()
    assert data == {"key_a": "a", "key_b": "b"}


def test_collect_metrics_only_enabled():
    """Only collectors with truthy config are invoked."""
    mock_on = MagicMock(return_value="on")
    mock_off = MagicMock(return_value="off")
    registry = [
        ("enabled", [("enabled", mock_on, False)]),
        ("disabled", [("disabled", mock_off, False)]),
    ]
    config = {"enabled": True}
    data = {}

    with patch("fivenines_agent.collectors.COLLECTORS", registry):
        collect_metrics(config, data)

    mock_on.assert_called_once()
    mock_off.assert_not_called()
    assert data == {"enabled": "on"}


def test_registry_entries_are_tuples():
    """Each registry entry has the expected structure."""
    for config_key, collectors in COLLECTORS:
        assert isinstance(config_key, str)
        assert isinstance(collectors, list)
        for data_key, fn, pass_kwargs in collectors:
            assert isinstance(data_key, str)
            assert callable(fn)
            assert isinstance(pass_kwargs, bool)


# --- Telemetry support ---


def test_collect_metrics_with_telemetry_records_timing():
    """When telemetry dict is passed, duration_ms is recorded per collector."""
    mock_fn = MagicMock(return_value=42)
    registry = [("metric", [("metric", mock_fn, False)])]
    config = {"metric": True}
    data = {}
    telemetry = {}

    with patch("fivenines_agent.collectors.COLLECTORS", registry):
        collect_metrics(config, data, telemetry)

    assert data == {"metric": 42}
    assert "metric" in telemetry
    assert "duration_ms" in telemetry["metric"]
    assert isinstance(telemetry["metric"]["duration_ms"], float)
    assert "errors" not in telemetry["metric"]


def test_collect_metrics_with_telemetry_captures_error():
    """When a collector raises, telemetry records errors and data gets None."""
    mock_fn = MagicMock(side_effect=RuntimeError("fail"))
    registry = [("broken", [("broken", mock_fn, False)])]
    config = {"broken": True}
    data = {}
    telemetry = {}

    with patch("fivenines_agent.collectors.COLLECTORS", registry):
        collect_metrics(config, data, telemetry)

    assert data["broken"] is None
    assert "broken" in telemetry
    assert "duration_ms" in telemetry["broken"]
    assert "errors" in telemetry["broken"]
    assert "fail" in telemetry["broken"]["errors"]


# Value: protects=a collector failure whose message a Windows service's strict
# ANSI-code-page stdout cannot encode still reads null instead of ending the
# collection loop; fails_when=the dispatcher's 'Error collecting' line prints the
# raw message again; why_new=every error-path test raised ASCII text; seam=none;
# no_claim=WinSW's own stdout (an io.TextIOWrapper stands in for it)
def test_a_failure_message_stdout_cannot_encode_still_reads_null():
    import io

    message = "OpenSCManager: \u62d2\u5426\u8bbf\u95ee"
    registry = [
        ("broken", [("broken", MagicMock(side_effect=OSError(message)), False)])
    ]
    stdout = io.TextIOWrapper(io.BytesIO(), encoding="cp1252", errors="strict")
    data, telemetry = {}, {}

    with patch("fivenines_agent.collectors.COLLECTORS", registry), patch.object(
        sys, "stdout", stdout
    ):
        collect_metrics({"broken": True}, data, telemetry)

    assert data == {"broken": None}
    assert telemetry["broken"]["errors"] == [message]  # the telemetry keeps it raw
    stdout.flush()
    logged = stdout.buffer.getvalue().decode("cp1252")
    assert "Error collecting broken: OpenSCManager: \\u62d2" in logged


def test_collect_metrics_with_telemetry_kwargs():
    """Kwargs collector works correctly with telemetry."""
    mock_fn = MagicMock(return_value={"ok": True})
    registry = [("svc", [("svc", mock_fn, True)])]
    config = {"svc": {"host": "localhost", "port": 8080}}
    data = {}
    telemetry = {}

    with patch("fivenines_agent.collectors.COLLECTORS", registry):
        collect_metrics(config, data, telemetry)

    mock_fn.assert_called_once_with(host="localhost", port=8080)
    assert data == {"svc": {"ok": True}}
    assert "svc" in telemetry
    assert "duration_ms" in telemetry["svc"]


def test_collect_metrics_without_telemetry_unchanged():
    """When telemetry is None (default), original behavior is preserved."""
    mock_fn = MagicMock(return_value=42)
    registry = [("metric", [("metric", mock_fn, False)])]
    config = {"metric": True}
    data = {}

    with patch("fivenines_agent.collectors.COLLECTORS", registry):
        collect_metrics(config, data)

    mock_fn.assert_called_once_with()
    assert data == {"metric": 42}


# --- Capability gating ---


def _reset_skip_log():
    from fivenines_agent.collectors import (
        _logged_capability_nulls,
        _logged_capability_skips,
    )

    _logged_capability_skips.clear()
    _logged_capability_nulls.clear()


def test_capability_false_skips_collector():
    """When capability is False, the collector is not invoked."""
    _reset_skip_log()
    mock_fn = MagicMock(return_value="data")
    registry = [("nvidia_gpu", [("nvidia_gpu", mock_fn, False)])]
    config = {"nvidia_gpu": True}
    permissions = {"nvidia_gpu": False}
    data = {}
    telemetry = {}

    with patch("fivenines_agent.collectors.COLLECTORS", registry):
        collect_metrics(config, data, telemetry, permissions)

    mock_fn.assert_not_called()
    assert data == {}
    assert "nvidia_gpu" not in telemetry


def test_capability_true_invokes_collector():
    """When capability is True, the collector runs normally."""
    _reset_skip_log()
    mock_fn = MagicMock(return_value="data")
    registry = [("nvidia_gpu", [("nvidia_gpu", mock_fn, False)])]
    config = {"nvidia_gpu": True}
    permissions = {"nvidia_gpu": True}
    data = {}

    with patch("fivenines_agent.collectors.COLLECTORS", registry):
        collect_metrics(config, data, permissions=permissions)

    mock_fn.assert_called_once()
    assert data == {"nvidia_gpu": "data"}


def test_capability_missing_does_not_gate():
    """When the capability key is absent from the dict, no gating happens."""
    _reset_skip_log()
    mock_fn = MagicMock(return_value="ok")
    registry = [("redis", [("redis", mock_fn, False)])]
    config = {"redis": True}
    permissions = {"cpu": True}  # 'redis' absent
    data = {}

    with patch("fivenines_agent.collectors.COLLECTORS", registry):
        collect_metrics(config, data, permissions=permissions)

    mock_fn.assert_called_once()
    assert data == {"redis": "ok"}


def test_capability_overrides_smart_storage():
    """smart_storage_health config gates on smart_storage capability."""
    _reset_skip_log()
    mock_fn = MagicMock(return_value="x")
    registry = [("smart_storage_health", [("smart_storage_health", mock_fn, False)])]
    config = {"smart_storage_health": True}
    permissions = {"smart_storage": False}
    data = {}

    with patch("fivenines_agent.collectors.COLLECTORS", registry):
        collect_metrics(config, data, permissions=permissions)

    mock_fn.assert_not_called()


def test_capability_overrides_raid_storage():
    """raid_storage_health config gates on raid_storage capability."""
    _reset_skip_log()
    mock_fn = MagicMock(return_value="x")
    registry = [("raid_storage_health", [("raid_storage_health", mock_fn, False)])]
    config = {"raid_storage_health": True}
    permissions = {"raid_storage": False}
    data = {}

    with patch("fivenines_agent.collectors.COLLECTORS", registry):
        collect_metrics(config, data, permissions=permissions)

    mock_fn.assert_not_called()


def test_capability_overrides_logs_journald():
    """logs config gates on the journald capability (not a 'logs' capability)."""
    _reset_skip_log()
    mock_fn = MagicMock(return_value="x")
    registry = [("logs", [("logs", mock_fn, True)])]
    config = {"logs": {"units": ["nginx.service"]}}
    permissions = {"journald": False}
    data = {}

    with patch("fivenines_agent.collectors.COLLECTORS", registry):
        collect_metrics(config, data, permissions=permissions)

    mock_fn.assert_not_called()


def test_wireguard_capability_false_still_contributes_a_null_key():
    """wireguard is probed (#144) but never GATED: an enabled collector must
    contribute its key even when the privilege is missing.

    data["wireguard"] = null is a COLLECTION FAILURE the server skips; an
    absent key is a different statement, and the contract fixture pins the
    presence of the key to the config flag, not to the privilege.

    What the agent does NOT do is run the collector anyway: the spawn is
    guaranteed to be refused, and each refusal writes a sudo authentication
    failure to the auth log (~1440/day, a fail2ban/Wazuh signature) on exactly
    the VPN gateways this collects from. Same payload, no doomed spawn.
    """
    _reset_skip_log()
    mock_fn = MagicMock(return_value={"peers": []})
    registry = [("wireguard", [("wireguard", mock_fn, False)])]
    config = {"wireguard": True}
    permissions = {"wireguard": False}
    data = {}

    with patch("fivenines_agent.collectors.COLLECTORS", registry):
        collect_metrics(config, data, permissions=permissions)

    mock_fn.assert_not_called()
    assert data == {"wireguard": None}


def test_wireguard_runs_normally_when_the_capability_is_available():
    """The skip is keyed on a KNOWN-False capability, nothing else: with the
    rule granted the collector runs and its real payload travels."""
    _reset_skip_log()
    mock_fn = MagicMock(return_value={"peers": []})
    registry = [("wireguard", [("wireguard", mock_fn, False)])]
    data = {}

    with patch("fivenines_agent.collectors.COLLECTORS", registry):
        collect_metrics({"wireguard": True}, data, permissions={"wireguard": True})

    mock_fn.assert_called_once()
    assert data == {"wireguard": {"peers": []}}


def test_capability_null_is_logged_once_per_process():
    """Same reason the skip log is throttled: this fires on every tick of every
    unconfigured host, and the state it reports does not change tick to tick."""
    _reset_skip_log()
    registry = [("wireguard", [("wireguard", MagicMock(), False)])]
    config = {"wireguard": True}
    permissions = {"wireguard": False}

    with patch("fivenines_agent.collectors.COLLECTORS", registry):
        with patch("fivenines_agent.collectors.log") as mock_log:
            for _ in range(3):
                collect_metrics(config, {}, permissions=permissions)

    null_logs = [c for c in mock_log.call_args_list if "as null" in c.args[0]]
    assert len(null_logs) == 1


def test_gate_exempt_null_needs_the_capability_to_be_present_and_false():
    """An absent capability key (Windows, or a probe that never ran) must NOT
    suppress the collector -- only a probe that actually said False does."""
    _reset_skip_log()
    mock_fn = MagicMock(return_value={"peers": []})
    registry = [("wireguard", [("wireguard", mock_fn, False)])]
    data = {}

    with patch("fivenines_agent.collectors.COLLECTORS", registry):
        collect_metrics({"wireguard": True}, data, permissions={"cpu": True})

    mock_fn.assert_called_once()


def test_gate_exempt_keys_are_an_explicit_short_list():
    """Guard on the exemption set itself: it suppresses a real safety check, so
    a new entry must be a deliberate contract decision, not a convenient way to
    silence a failing capability probe.

    Both members are there because their contract distinguishes a null (a
    collection failure the server skips) from a MISSING key, and gating would
    collapse the first into the second.
    """
    from fivenines_agent.collectors import CAPABILITY_GATE_EXEMPT

    assert CAPABILITY_GATE_EXEMPT == frozenset({"wireguard", "openvpn"})


def test_null_when_unavailable_is_a_subset_that_excludes_openvpn():
    """The narrower set: gate-exempt collectors that are ALSO not run once the
    probe reads False.

    That shortcut is only ever a cost optimisation (wireguard's doomed `sudo -n`
    writes an auth-log failure every tick). For openvpn it would be WRONG, not
    merely wasteful: only the collector can tell {"instances": []} (no OpenVPN
    on this host, prune-all) from null (OpenVPN running with no readable
    socket), and the probe reports False for both.
    """
    from fivenines_agent.collectors import (
        CAPABILITY_GATE_EXEMPT,
        CAPABILITY_NULL_WHEN_UNAVAILABLE,
    )

    assert CAPABILITY_NULL_WHEN_UNAVAILABLE <= CAPABILITY_GATE_EXEMPT
    assert "openvpn" not in CAPABILITY_NULL_WHEN_UNAVAILABLE


def test_openvpn_collector_runs_even_when_its_capability_is_false():
    """The behavioural half of the test above."""
    _reset_skip_log()
    mock_fn = MagicMock(return_value={"instances": []})
    registry = [("openvpn", [("openvpn", mock_fn, False)])]
    data = {}

    with patch("fivenines_agent.collectors.COLLECTORS", registry):
        collect_metrics({"openvpn": True}, data, permissions={"openvpn": False})

    mock_fn.assert_called_once()
    assert data == {"openvpn": {"instances": []}}


def test_skip_logged_only_once_per_process():
    """Subsequent skipped invocations do not re-log."""
    _reset_skip_log()
    mock_fn = MagicMock(return_value="x")
    registry = [("nvidia_gpu", [("nvidia_gpu", mock_fn, False)])]
    config = {"nvidia_gpu": True}
    permissions = {"nvidia_gpu": False}

    with patch("fivenines_agent.collectors.COLLECTORS", registry):
        with patch("fivenines_agent.collectors.log") as mock_log:
            collect_metrics(config, {}, permissions=permissions)
            collect_metrics(config, {}, permissions=permissions)
            collect_metrics(config, {}, permissions=permissions)

    skip_calls = [c for c in mock_log.call_args_list if "Skipping" in c.args[0]]
    assert len(skip_calls) == 1


def test_no_permissions_no_gating():
    """When permissions is None, capability gating is bypassed."""
    _reset_skip_log()
    mock_fn = MagicMock(return_value="x")
    registry = [("nvidia_gpu", [("nvidia_gpu", mock_fn, False)])]
    config = {"nvidia_gpu": True}
    data = {}

    with patch("fivenines_agent.collectors.COLLECTORS", registry):
        collect_metrics(config, data)

    mock_fn.assert_called_once()


def test_qemu_refused_uri_reaches_payload_as_null(fake_libvirt, quiet_qemu_log):
    """End to end through the real registry: a config-driven qemu URI outside
    the local-socket allowlist (agent #142) never reaches libvirt and lands in
    the payload as data["qemu"] = None -- a collection failure the server
    skips -- not [] (zero VMs, which would prune every VM row)."""
    config = {"qemu": {"uri": "qemu+ext:///system?command=/tmp/evil"}}
    data = {}

    collect_metrics(config, data, permissions={"qemu": True})

    assert "qemu" in data
    assert data["qemu"] is None
    fake_libvirt.openReadOnly.assert_not_called()


def test_qemu_config_shapes_open_the_expected_uri_through_registry(make_fake_libvirt):
    """Regression guard for the shipped configurations, end to end through the
    real registry: the plain boolean splats no kwargs and still opens the
    collector's qemu:///system default, and a dashboard-configured URI on the
    allowlist is opened verbatim. Both report [] (zero VMs) -- never None --
    so the allowlist is inert for every accepted shape."""
    for config_value, expected_uri in [
        (True, "qemu:///system"),
        ({"uri": "qemu:///session"}, "qemu:///session"),
        (
            {"uri": "qemu+unix:///system?socket=/run/libvirt/libvirt-sock"},
            "qemu+unix:///system?socket=/run/libvirt/libvirt-sock",
        ),
    ]:
        fake_libvirt = make_fake_libvirt()
        conn = fake_libvirt.openReadOnly.return_value
        data = {}

        with patch("fivenines_agent.qemu.libvirt", fake_libvirt):
            collect_metrics({"qemu": config_value}, data, permissions={"qemu": True})

        fake_libvirt.openReadOnly.assert_called_once_with(expected_uri)
        assert data["qemu"] == []
        conn.close.assert_called_once()


def test_qemu_refused_uri_is_still_capability_gated_through_registry(
    fake_libvirt, quiet_qemu_log
):
    """The allowlist sits BEHIND the capability gate, not in front of it: when
    the qemu capability is unavailable the collector is skipped entirely and
    the key stays absent, so a refused URI cannot turn a skipped collector
    into a null row."""
    _reset_skip_log()
    data = {}
    collect_metrics(
        {"qemu": {"uri": "qemu+ssh://root@host/system"}},
        data,
        permissions={"qemu": False},
    )
    assert "qemu" not in data
    fake_libvirt.openReadOnly.assert_not_called()


@pytest.mark.parametrize("key", ["name", "fn", "telemetry"])
def test_a_pushed_key_named_like_the_wrapper_arguments_reaches_the_collector(key):
    """A server-pushed dict is splatted through _collect_with_telemetry: a key
    named like one of ITS parameters must reach the collector (which ignores
    it) instead of raising a TypeError outside the collector's error handling,
    where it would stop the whole agent."""
    data = {}
    collect_metrics({"pbs": {"host": "pbs.example", key: "x"}}, data, telemetry={})
    assert data["pbs"]["error_type"] == "config_error"


def test_a_pbs_failure_logged_on_its_bounded_worker_reaches_telemetry(monkeypatch):
    """pbs_metrics runs its collection on a bounded worker thread, while log
    capture is thread-local: the error line the worker logs must still land in
    the dispatcher's telemetry for "pbs", as it did when the collection ran on
    the calling thread. (Reset first: a steady failure logs at error only once
    per process, and other tests here hit the same config error.)"""
    from fivenines_agent import pbs

    monkeypatch.setattr(pbs, "_last_logged_failure", None)
    data, telemetry = {}, {}
    collect_metrics(
        {
            "pbs": {
                "host": "pbs.example",
                "verify_ssl": False,
                "token_id": "a@pbs!t",
                "token_secret": "s",
            }
        },
        data,
        telemetry,
    )
    assert data["pbs"]["error_type"] == "config_error"
    assert telemetry["pbs"]["errors"] == [
        "PBS collection failed (config_error): " + data["pbs"]["error_message"]
    ]
