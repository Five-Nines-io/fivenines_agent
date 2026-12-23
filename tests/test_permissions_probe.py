"""Tests for PermissionProbe initial-probe and flip logging."""

from contextlib import ExitStack
from unittest.mock import MagicMock, call, patch

import pytest

from fivenines_agent.permissions import (
    CAPABILITY_HINTS,
    PermissionProbe,
    print_capabilities_banner,
)


@pytest.fixture(autouse=True)
def _default_to_linux_probe():
    """Existing tests exercise the Linux capability probe; force
    is_windows=False by default so they run identically on Windows CI.
    Windows-specific tests explicitly override via @patch (decorator wins)."""
    with patch("fivenines_agent.permissions.is_windows", return_value=False):
        yield

_PROBE_METHODS = (
    "_can_read",
    "_can_access_hwmon",
    "_can_access_gpu",
    "_can_run_sudo",
    "_can_run_zfs",
    "_can_access_docker",
    "_can_access_openvpn",
    "_can_access_libvirt",
    "_can_access_proxmox",
    "_can_list_packages",
    "_has_snmpget",
    "_can_send_ping",
    "_can_query_psutil_sensors",
    "_can_query_wmi_storage",
    "_can_read_uninstall_registry",
    "_can_list_services",
    "_can_read_windows_update",
)

_ALL_TRUE_CAPS = {
    "cpu": True,
    "memory": True,
    "load_average": True,
    "io": True,
    "network": True,
    "partitions": True,
    "file_handles": True,
    "ports": True,
    "processes": True,
    "temperatures": True,
    "fans": True,
    "nvidia_gpu": True,
    "smart_storage": True,
    "raid_storage": True,
    "fail2ban": True,
    "zfs": True,
    "docker": True,
    "qemu": True,
    "proxmox": True,
    "packages": True,
    "snmp": True,
    "wireguard": True,
}


def _patched_probe(returns, exclude=()):
    """Stack patches for every probe method with the given return value.

    Pass *exclude* to skip patching specific methods so the caller can patch
    them separately (e.g. with a side_effect).
    """
    stack = ExitStack()
    for name in _PROBE_METHODS:
        if name in exclude:
            continue
        rv = (
            returns.get(name, returns.get("default"))
            if isinstance(returns, dict)
            else returns
        )
        stack.enter_context(patch.object(PermissionProbe, name, return_value=rv))
    return stack


def _new_probe_with(caps):
    """Build a PermissionProbe instance bypassing __init__, with capabilities set."""
    probe = PermissionProbe.__new__(PermissionProbe)
    probe.capabilities = caps
    probe._capability_reasons = {}
    probe._current_reason = None
    probe._last_probe_time = 0
    return probe


def test_initial_probe_logs_unavailable_capabilities_with_hint():
    """First probe (old_capabilities empty) emits info per unavailable cap with a hint."""
    returns = {"default": False, "_can_read": True}
    with _patched_probe(returns), patch("fivenines_agent.permissions.log") as mock_log:
        PermissionProbe()

    info_msgs = [c.args[0] for c in mock_log.call_args_list if c.args[1] == "info"]
    assert any("nvidia_gpu" in m and "NVIDIA driver" in m for m in info_msgs)
    assert any("docker" in m and "docker group" in m for m in info_msgs)
    # Available capabilities (cpu via _can_read True) must not produce an unavailable log.
    assert not any("'cpu' unavailable" in m for m in info_msgs)


def test_flip_to_unavailable_includes_hint():
    """Flipping a capability false adds the hint to the existing flip log."""
    probe = _new_probe_with(dict(_ALL_TRUE_CAPS))

    returns = {"default": True, "_can_access_gpu": False}
    with _patched_probe(returns), patch("fivenines_agent.permissions.log") as mock_log:
        probe._probe_all()

    info_msgs = [c.args[0] for c in mock_log.call_args_list if c.args[1] == "info"]
    flip_msg = [m for m in info_msgs if "nvidia_gpu" in m and "now UNAVAILABLE" in m]
    assert len(flip_msg) == 1
    assert "requires NVIDIA driver" in flip_msg[0]


def test_flip_to_available_logs_without_hint():
    """Flipping a capability to available logs the transition (no hint needed)."""
    probe = _new_probe_with({**_ALL_TRUE_CAPS, "docker": False})

    returns = {"default": True}
    with _patched_probe(returns), patch("fivenines_agent.permissions.log") as mock_log:
        probe._probe_all()

    info_msgs = [c.args[0] for c in mock_log.call_args_list if c.args[1] == "info"]
    avail_msg = [m for m in info_msgs if "docker" in m and "now AVAILABLE" in m]
    assert len(avail_msg) == 1
    # The available transition does not append a hint.
    assert "requires" not in avail_msg[0]


def test_flip_cgroup_none_to_available_logs():
    """F6: cgroup is tri-state ('v1'/'v2'/None), so None is a legitimate prior
    value -- a None->'v2' mount on a subsequent full probe must log 'now
    AVAILABLE'. The old `old_value is None` guard wrongly suppressed it (treated
    None as 'newly tracked')."""
    probe = _new_probe_with({**_ALL_TRUE_CAPS, "cgroup": None, "systemd": True})
    with _patched_probe({"default": True}), patch.object(
        PermissionProbe, "_detect_cgroup_hierarchy", return_value="v2"
    ), patch.object(
        PermissionProbe, "_can_probe_systemd", return_value=True
    ), patch(
        "fivenines_agent.permissions.log"
    ) as mock_log:
        probe._probe_all()

    info_msgs = [c.args[0] for c in mock_log.call_args_list if c.args[1] == "info"]
    assert any("cgroup" in m and "now AVAILABLE" in m for m in info_msgs)


def test_capability_hints_keys_are_known_capabilities():
    """Every hint key must correspond to a capability in some OS probe."""
    with _patched_probe({"default": True}):
        probe = PermissionProbe()
        linux_keys = set(probe._build_linux_capabilities().keys())
        with patch("fivenines_agent.permissions.is_windows", return_value=True):
            windows_keys = set(probe._build_windows_capabilities().keys())
    all_keys = linux_keys | windows_keys

    for hint_key in CAPABILITY_HINTS:
        assert (
            hint_key in all_keys
        ), f"hint {hint_key!r} has no matching capability"


def test_wireguard_probe_never_logs_the_dump_it_read():
    """The probe runs the real `wg show all dump`, whose first line carries the
    interface PRIVATE KEY and whose peer lines carry every PRESHARED KEY.

    _can_run_sudo debug-logs a command's stdout, and env.log_level() returns
    "debug" for the whole of --dry-run -- the command the README tells
    operators to run and paste into a support ticket. So logging this one
    probe's output would put a live private key on their terminal and in the
    journal, defeating the stripping wireguard.py exists to do. Length only.
    """
    import subprocess as subprocess_module

    from fivenines_agent.permissions import SECRET_OUTPUT_PROBES
    from fivenines_agent.wireguard import WG_DUMP_ARGV

    assert WG_DUMP_ARGV in SECRET_OUTPUT_PROBES

    completed = MagicMock(returncode=0)
    completed.stdout = None  # what DEVNULL yields
    completed.stderr = b""
    seen = {}

    def fake_run(cmd, **kwargs):
        seen.update(kwargs)
        return completed

    probe = _new_probe_with({})
    with patch(
        "fivenines_agent.permissions.shutil.which", return_value="/usr/bin/wg"
    ), patch("fivenines_agent.permissions.subprocess.run", fake_run), patch(
        "fivenines_agent.permissions.log"
    ):
        assert probe._can_run_sudo(*WG_DUMP_ARGV, secret_output=True) is True

    # The key never enters the process at all -- not captured, so it cannot be
    # logged, cored, or read out of the agent's heap.
    assert seen["stdout"] is subprocess_module.DEVNULL
    assert seen["stderr"] is subprocess_module.PIPE


def test_wireguard_probe_fails_on_a_partial_read_like_the_collector_does():
    """`wg` exits 0 while printing a per-interface EPERM line when it can
    enumerate interfaces but not read them. The collector calls that a poisoned
    view and ships null, so the probe must not call it AVAILABLE -- otherwise
    the dashboard shows a granted capability with no data behind it, which is
    the confusion the probe was added to remove."""
    from fivenines_agent.wireguard import WG_DUMP_ARGV

    completed = MagicMock(returncode=0)
    completed.stdout = None
    completed.stderr = b"Unable to access interface wg0: Operation not permitted\n"

    probe = _new_probe_with({})
    probe._current_reason = None
    with patch(
        "fivenines_agent.permissions.shutil.which", return_value="/usr/bin/wg"
    ), patch(
        "fivenines_agent.permissions.subprocess.run", return_value=completed
    ), patch(
        "fivenines_agent.permissions.log"
    ):
        assert probe._can_run_sudo(*WG_DUMP_ARGV, secret_output=True) is False
    assert "Operation not permitted" in probe._current_reason


def test_wireguard_probe_tolerates_sudos_own_warning():
    """The mirror image: sudo warns ("unable to resolve host" on a box whose
    hostname is not in /etc/hosts) and still runs the command. The collector
    tolerates that, so the probe must too -- otherwise the capability reads
    UNAVAILABLE on a host that collects perfectly."""
    from fivenines_agent.wireguard import WG_DUMP_ARGV

    completed = MagicMock(returncode=0)
    completed.stdout = None
    completed.stderr = b"sudo: unable to resolve host wg-gw: Name or service not known\n"

    probe = _new_probe_with({})
    with patch(
        "fivenines_agent.permissions.shutil.which", return_value="/usr/bin/wg"
    ), patch(
        "fivenines_agent.permissions.subprocess.run", return_value=completed
    ), patch(
        "fivenines_agent.permissions.log"
    ):
        assert probe._can_run_sudo(*WG_DUMP_ARGV, secret_output=True) is True


def test_non_secret_sudo_probe_still_logs_its_stdout():
    """The suppression is per-argv, not a blanket loss of diagnostics: a
    version string is exactly what makes the other probes debuggable."""
    completed = MagicMock(returncode=0)
    completed.stdout = b"smartctl 7.4 2023-08-01 r5530"
    completed.stderr = b""

    probe = _new_probe_with({})
    with patch("fivenines_agent.permissions.shutil.which", return_value="/usr/sbin/smartctl"), \
         patch("fivenines_agent.permissions.subprocess.run", return_value=completed), \
         patch("fivenines_agent.permissions.log") as mock_log:
        assert probe._can_run_sudo("smartctl", "--version") is True

    logged = " ".join(str(call.args[0]) for call in mock_log.call_args_list)
    assert "smartctl 7.4" in logged


def test_banner_lists_wireguard_with_its_sudoers_hint(capsys):
    """The reason wireguard is probed at all (#144).

    The collector reports null with or without a probe, so the probe's only job
    is to turn that silence into something actionable: the banner (and the
    dashboard's pending-capability panel, which reads the same hint) names the
    command the operator has to grant. Collection itself is NOT gated on it --
    see collectors.CAPABILITY_GATE_EXEMPT.
    """

    class FakeProbe:
        def get_all(self):
            return {"snmp": True, "wireguard": False}

        def get_unavailable(self):
            return ["wireguard"]

    with patch("fivenines_agent.permissions.get_permissions", return_value=FakeProbe()):
        print_capabilities_banner()

    out = capsys.readouterr().out
    assert "[-] Wireguard (requires sudo wg show all dump)" in out
    assert "[+] Snmp" in out


class _FullDiskStdout:
    """A stdout every write of which fails like OpenRC's output_log on a
    full disk (ENOSPC)."""

    errors = "strict"

    def __init__(self):
        self.attempts = 0

    def write(self, text):
        self.attempts += 1
        raise OSError(28, "No space left on device")

    def flush(self):
        pass


# Value: protects=the agent starts on a stdout it cannot write, since the
# banner runs in Agent.__init__ (#285); fails_when=a banner line goes
# through a bare print() again; why_new=the banner tests used capsys, which
# always writes; seam=sys.stdout; no_claim=what a supervisor does with the
# lost banner.
def test_banner_never_raises_on_a_stdout_it_cannot_write(monkeypatch):
    class FakeProbe:
        def get_all(self):
            return {"cpu": True, "docker": False}

        def get_unavailable(self):
            return ["docker"]

    stream = _FullDiskStdout()
    monkeypatch.setattr("sys.stdout", stream)
    with patch("fivenines_agent.permissions.get_permissions", return_value=FakeProbe()):
        print_capabilities_banner()

    assert stream.attempts > 0  # every line was tried, each one dropped


# --- Reason capture ---


def test_probe_captures_failure_reason():
    """Probe wrapper records the probe method's set_reason on False return."""
    probe = _new_probe_with({})

    def fake_probe(self):
        self._set_reason("specific failure")
        return False

    with patch.object(
        PermissionProbe, "_can_access_gpu", autospec=True, side_effect=fake_probe
    ):
        result = probe._probe("nvidia_gpu", probe._can_access_gpu)

    assert result is False
    assert probe._capability_reasons["nvidia_gpu"] == "specific failure"


def test_probe_clears_reason_when_capability_recovers():
    """A previously-unavailable capability that returns True clears its reason."""
    probe = _new_probe_with({})
    probe._capability_reasons["nvidia_gpu"] = "stale reason"

    with patch.object(
        PermissionProbe, "_can_access_gpu", autospec=True, return_value=True
    ):
        result = probe._probe("nvidia_gpu", probe._can_access_gpu)

    assert result is True
    assert "nvidia_gpu" not in probe._capability_reasons


def test_probe_no_reason_set_does_not_record():
    """If a probe returns False without calling _set_reason, no reason is recorded."""
    probe = _new_probe_with({})

    with patch.object(
        PermissionProbe, "_can_access_gpu", autospec=True, return_value=False
    ):
        result = probe._probe("nvidia_gpu", probe._can_access_gpu)

    assert result is False
    assert "nvidia_gpu" not in probe._capability_reasons


def test_get_reasons_returns_copy():
    """get_reasons returns a snapshot the caller can safely mutate."""
    probe = _new_probe_with({})
    probe._capability_reasons["nvidia_gpu"] = (
        "nvmlInit failed: NVML Shared Library Not Found"
    )

    snapshot = probe.get_reasons()
    snapshot["nvidia_gpu"] = "tampered"

    assert (
        probe._capability_reasons["nvidia_gpu"]
        == "nvmlInit failed: NVML Shared Library Not Found"
    )


def test_initial_probe_log_includes_reason():
    """Initial probe info log appends the captured reason inline."""

    def gpu_unavailable_with_reason(self):
        self._set_reason("nvmlInit failed: NVML Shared Library Not Found")
        return False

    returns = {"default": True}
    with _patched_probe(returns, exclude=["_can_access_gpu"]), patch.object(
        PermissionProbe,
        "_can_access_gpu",
        autospec=True,
        side_effect=gpu_unavailable_with_reason,
    ), patch("fivenines_agent.permissions.log") as mock_log:
        PermissionProbe()

    info_msgs = [c.args[0] for c in mock_log.call_args_list if c.args[1] == "info"]
    gpu_msg = next(m for m in info_msgs if "nvidia_gpu" in m and "unavailable" in m)
    assert "requires NVIDIA driver" in gpu_msg
    assert "(nvmlInit failed: NVML Shared Library Not Found)" in gpu_msg


def test_flip_to_unavailable_log_includes_reason():
    """Flip-to-unavailable info log appends the captured reason inline."""
    probe = _new_probe_with(dict(_ALL_TRUE_CAPS))

    def gpu_unavailable_with_reason(self):
        self._set_reason("nvmlInit failed: driver removed")
        return False

    returns = {"default": True}
    with _patched_probe(returns, exclude=["_can_access_gpu"]), patch.object(
        PermissionProbe,
        "_can_access_gpu",
        autospec=True,
        side_effect=gpu_unavailable_with_reason,
    ), patch("fivenines_agent.permissions.log") as mock_log:
        probe._probe_all()

    info_msgs = [c.args[0] for c in mock_log.call_args_list if c.args[1] == "info"]
    flip_msg = next(
        m for m in info_msgs if "nvidia_gpu" in m and "now UNAVAILABLE" in m
    )
    assert "requires NVIDIA driver" in flip_msg
    assert "(nvmlInit failed: driver removed)" in flip_msg


def test_unavailable_log_without_reason_omits_parens():
    """When no reason was captured, the log line ends after the hint."""
    returns = {"default": False, "_can_read": True}
    with _patched_probe(returns), patch("fivenines_agent.permissions.log") as mock_log:
        PermissionProbe()

    info_msgs = [c.args[0] for c in mock_log.call_args_list if c.args[1] == "info"]
    docker_msg = next(m for m in info_msgs if "docker" in m and "unavailable" in m)
    # Patched probe returns False without calling _set_reason -> no parens.
    assert docker_msg.endswith("docker group")


def test_unavailable_log_line_survives_a_cp1252_service_stdout():
    """A reason can carry OS text in the system language (a com_error's
    message, a "DLL load failed" ImportError). The startup log prints it, and
    a Windows service's stdout encodes in the ANSI code page with
    errors='strict': the line must encode in cp1252 and stay on one line,
    while the reason itself (shipped in capability_reasons) is unchanged."""
    reason = "WMI unavailable: com_error: (-2147217394, '\u30b5\u30fc\u30d3\u30b9\nstopped', None, None)"

    def gpu_unavailable_with_reason(self):
        self._set_reason(reason)
        return False

    returns = {"default": True}
    with _patched_probe(returns, exclude=["_can_access_gpu"]), patch.object(
        PermissionProbe,
        "_can_access_gpu",
        autospec=True,
        side_effect=gpu_unavailable_with_reason,
    ), patch("fivenines_agent.permissions.log") as mock_log:
        probe = PermissionProbe()

    info_msgs = [c.args[0] for c in mock_log.call_args_list if c.args[1] == "info"]
    gpu_msg = next(m for m in info_msgs if "nvidia_gpu" in m and "unavailable" in m)
    gpu_msg.encode("cp1252")  # print() on the service's stdout must not raise
    assert "\n" not in gpu_msg
    assert "\\u30b5" in gpu_msg
    assert probe._capability_reasons["nvidia_gpu"] == reason


# ----- T2: Windows-tailored capability set, banner, and probe methods -----


@patch("fivenines_agent.permissions.is_windows", return_value=True)
def test_build_windows_capabilities_has_windows_shape(mock_iw):
    """Windows probe omits Linux-only keys and includes Windows-native keys."""
    with _patched_probe({"default": True}):
        probe = PermissionProbe()

    # Linux-only keys are absent (D13 - the payload is Windows-shaped).
    for absent in ("raid_storage", "zfs", "fail2ban", "proxmox", "qemu",
                   "smart_storage", "packages", "snmp", "docker"):
        assert absent not in probe.capabilities, \
            f"Linux-only key {absent!r} leaked into Windows capability set"

    # Windows-native entries are present.
    assert "disk_health" in probe.capabilities
    assert "software_inventory" in probe.capabilities
    assert "windows_services" in probe.capabilities
    assert "windows_update" in probe.capabilities

    # Core metrics are unconditionally True on Windows (psutil works).
    # load_average is intentionally absent on Windows - see comment in
    # _build_windows_capabilities.
    for core in ("cpu", "memory", "io", "network",
                 "partitions", "file_handles", "ports", "processes"):
        assert probe.capabilities[core] is True
    assert "load_average" not in probe.capabilities


def test_can_query_psutil_sensors_returns_true_when_data():
    probe = _new_probe_with({})
    with patch("fivenines_agent.permissions.psutil") as fake_psutil:
        fake_psutil.sensors_temperatures = MagicMock(
            return_value={"coretemp": [object()]}
        )
        assert probe._can_query_psutil_sensors("temperatures") is True


def test_can_query_psutil_sensors_returns_false_when_empty():
    probe = _new_probe_with({})
    with patch("fivenines_agent.permissions.psutil") as fake_psutil:
        fake_psutil.sensors_temperatures = MagicMock(return_value={})
        assert probe._can_query_psutil_sensors("temperatures") is False


def test_can_query_psutil_sensors_attribute_missing():
    """Windows psutil typically lacks sensors_fans; probe handles AttributeError."""
    probe = _new_probe_with({})
    fake_psutil = MagicMock(spec=[])  # no attributes at all
    with patch("fivenines_agent.permissions.psutil", fake_psutil):
        assert probe._can_query_psutil_sensors("fans") is False


def test_can_query_psutil_sensors_raises_oserror():
    probe = _new_probe_with({})
    with patch("fivenines_agent.permissions.psutil") as fake_psutil:
        fake_psutil.sensors_temperatures = MagicMock(side_effect=OSError("boom"))
        assert probe._can_query_psutil_sensors("temperatures") is False


def test_can_query_wmi_storage_present():
    probe = _new_probe_with({})
    with patch.dict("sys.modules", {"wmi": MagicMock()}):
        assert probe._can_query_wmi_storage() is True


def test_can_query_wmi_storage_absent():
    """wmi package not installed -> probe is False with a reason."""
    probe = _new_probe_with({})
    import builtins
    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "wmi":
            raise ImportError("not installed")
        return real_import(name, *args, **kwargs)

    with patch.object(builtins, "__import__", fake_import):
        assert probe._can_query_wmi_storage() is False
    assert "wmi package not installed" in probe._capability_reasons.get(
        "_current", probe._current_reason or ""
    )


def test_can_query_wmi_storage_wmi_service_unavailable():
    """wmi calls GetObject("winmgmts:") at import, so a disabled WMI service
    or a broken repository raises pywintypes.com_error, not ImportError: the
    probe must report disk_health unavailable instead of letting it escape
    and crash Agent.__init__."""

    class com_error(Exception):  # stands in for pywintypes.com_error
        pass

    probe = _new_probe_with({})
    import builtins

    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "wmi":
            raise com_error(-2147217394, "OLE error 0x8004100e", None, None)
        return real_import(name, *args, **kwargs)

    with patch.object(builtins, "__import__", fake_import):
        assert probe._probe("disk_health", probe._can_query_wmi_storage) is False
    reason = probe._capability_reasons["disk_health"]
    assert reason.startswith("WMI unavailable: com_error: ")
    assert "0x8004100e" in reason


def test_can_read_uninstall_registry_success():
    probe = _new_probe_with({})
    fake_winreg = MagicMock()
    fake_winreg.HKEY_LOCAL_MACHINE = "HKLM"
    fake_winreg.OpenKey.return_value = "key-handle"
    with patch.dict("sys.modules", {"winreg": fake_winreg}):
        assert probe._can_read_uninstall_registry() is True
    fake_winreg.OpenKey.assert_called_once()
    fake_winreg.CloseKey.assert_called_once_with("key-handle")


def test_can_read_uninstall_registry_missing_winreg():
    """winreg unimportable on non-Windows -> probe False."""
    probe = _new_probe_with({})
    import builtins
    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "winreg":
            raise ImportError("not on this OS")
        return real_import(name, *args, **kwargs)

    with patch.object(builtins, "__import__", fake_import):
        assert probe._can_read_uninstall_registry() is False


def test_can_read_uninstall_registry_openkey_oserror():
    probe = _new_probe_with({})
    fake_winreg = MagicMock()
    fake_winreg.HKEY_LOCAL_MACHINE = "HKLM"
    fake_winreg.OpenKey.side_effect = OSError("access denied")
    with patch.dict("sys.modules", {"winreg": fake_winreg}):
        assert probe._can_read_uninstall_registry() is False


def test_can_list_services_delegates_to_the_collector_probe():
    probe = _new_probe_with({})
    with patch(
        "fivenines_agent.permissions.probe_services_access", return_value=(True, None)
    ):
        assert probe._can_list_services() is True


def test_can_list_services_records_the_reason():
    probe = _new_probe_with({})
    with patch(
        "fivenines_agent.permissions.probe_services_access",
        return_value=(False, "Service Control Manager unavailable: error: denied"),
    ), patch.object(probe, "_set_reason") as set_reason:
        assert probe._can_list_services() is False
    set_reason.assert_called_once_with(
        "Service Control Manager unavailable: error: denied"
    )


@pytest.mark.parametrize("refusal", [None, "the ping command is missing"])
def test_can_send_ping_asks_what_the_checks_use(refusal):
    probe = _new_probe_with({})
    with patch(
        "fivenines_agent.permissions.ping_refusal", return_value=refusal
    ), patch.object(probe, "_set_reason") as set_reason:
        assert probe._can_send_ping() is (refusal is None)
    assert [one.args for one in set_reason.call_args_list] == (
        [(refusal,)] if refusal else []
    )


def test_can_read_windows_update_delegates_to_the_reader_probe():
    probe = _new_probe_with({})
    with patch(
        "fivenines_agent.permissions.probe_windows_update_access",
        return_value=(True, None),
    ) as reader_probe:
        assert probe._can_read_windows_update() is True
        # N4: the COM read only while the config enables the reader.
        probe.set_enabled_capabilities(["windows_update"])
        assert probe._can_read_windows_update() is True
        probe.set_enabled_capabilities(["cpu"])
        probe._can_read_windows_update()
    assert reader_probe.call_args_list == [
        call(com=False),
        call(com=True),
        call(com=False),
    ]


def test_can_read_windows_update_records_the_reason():
    probe = _new_probe_with({})
    with patch(
        "fivenines_agent.permissions.probe_windows_update_access",
        return_value=(False, "Windows Update did not answer within 10s"),
    ), patch.object(probe, "_set_reason") as set_reason:
        assert probe._can_read_windows_update() is False
    set_reason.assert_called_once_with("Windows Update did not answer within 10s")


def test_windows_update_is_not_a_linux_capability():
    probe = _new_probe_with({})
    assert "windows_update" not in probe._linux_probe_specs()
    assert "windows_update" in probe._windows_probe_specs()


def test_windows_services_is_not_a_linux_capability():
    """The Linux probe never lists it: the collector reports None there."""
    probe = _new_probe_with({})
    assert "windows_services" not in probe._linux_probe_specs()
    assert "windows_services" in probe._windows_probe_specs()


@pytest.mark.parametrize("windows", [False, True])
@pytest.mark.parametrize("refusal", [None, "the ping command is missing"])
def test_the_ping_is_reported_on_both_systems(windows, refusal):
    with patch(
        "fivenines_agent.permissions.is_windows", return_value=windows
    ), patch(
        "fivenines_agent.permissions.ping_refusal", return_value=refusal
    ), _patched_probe({"default": True}, exclude=("_can_send_ping",)):
        probe = PermissionProbe()
        assert probe.get_all()["icmp_ping"] is (refusal is None)
        assert probe.get_reasons().get("icmp_ping") == refusal


@pytest.mark.parametrize(
    "windows, remedy, not_there",
    [
        (False, "ping_group_range", "iphlpapi"),
        (True, "iphlpapi", "ping_group_range"),
    ],
)
def test_the_hint_for_the_ping_is_true_of_the_system(
    windows, remedy, not_there, capsys, monkeypatch
):
    import fivenines_agent.permissions as perm
    monkeypatch.setattr(perm, "_probe", None)
    with patch(
        "fivenines_agent.permissions.is_windows", return_value=windows
    ), patch(
        "fivenines_agent.permissions.ping_refusal", return_value="refused"
    ), _patched_probe({"default": True}, exclude=("_can_send_ping",)):
        perm.print_capabilities_banner()
        line = perm.get_permissions()._format_unavailable("icmp_ping", "unavailable")
    out = capsys.readouterr().out
    assert remedy in line and not_there not in line
    assert remedy in out and not_there not in out


def test_banner_uses_windows_groups(capsys):
    """On Windows, the banner shows Windows groupings: its Services section holds
    Windows services only, its Networking one the ping only, and there is no
    Security section."""
    import fivenines_agent.permissions as perm
    original_probe = perm._probe
    perm._probe = None  # force fresh singleton inside the Windows mock
    try:
        with patch("fivenines_agent.permissions.is_windows", return_value=True), \
             _patched_probe({"default": True}):
            perm.print_capabilities_banner()
    finally:
        perm._probe = original_probe
    out = capsys.readouterr().out
    assert "Inventory" in out  # Windows-only banner section
    assert "Disk Health" in out  # Windows-only capability
    assert "Windows Services" in out  # Windows-only capability
    for linux_service in ("Docker", "Qemu", "Proxmox", "Systemd", "Cgroup"):
        assert linux_service not in out  # Linux services absent
    assert "Security" not in out
    assert "Icmp Ping" in out.split("Networking")[1]
    for linux_tool in ("Snmp", "Wireguard", "Openvpn"):
        assert linux_tool not in out
    assert "Fail2Ban" not in out  # Linux-only capability absent
