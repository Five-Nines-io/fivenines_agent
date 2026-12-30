"""Tests for the PermissionProbe's local probes and accessors.

Covers the probes that read the local host directly -- file readability
(core metrics), sudo -n failure paths, hwmon sensors, zpool, Proxmox node
detection and the net-snmp CLI -- plus the get()/get_available() accessors.
Every filesystem and subprocess touch is mocked, so the tests run identically
on Windows CI. Constructed via __new__ so only the probe under test runs, not
the full _probe_all.
"""

import os
import subprocess
from unittest.mock import MagicMock, patch

import pytest

from fivenines_agent import permissions, sudo_refusals
from fivenines_agent.permissions import PermissionProbe

HWMON = "/sys/class/hwmon"


def _probe(capabilities=None):
    p = PermissionProbe.__new__(PermissionProbe)
    p.capabilities = dict(capabilities or {})
    p._capability_reasons = {}
    p._current_reason = None
    return p


def _completed(returncode=0, stdout=b"", stderr=b""):
    result = MagicMock(returncode=returncode)
    result.stdout = stdout
    result.stderr = stderr
    return result


def _debug_lines(mock_log):
    return [c.args[0] for c in mock_log.call_args_list if c.args[1] == "debug"]


# --- _can_read (every core-metric capability) ---


def test_can_read_missing_path_is_false_with_reason():
    p = _probe()
    with patch.object(permissions.os.path, "exists", return_value=False), patch.object(
        permissions.os, "access"
    ) as access:
        assert p._can_read("/proc/stat") is False
    assert p._current_reason == "/proc/stat does not exist"
    # A missing path is never handed to os.access.
    access.assert_not_called()


def test_can_read_readable_path_is_true_without_reason():
    p = _probe()
    with patch.object(permissions.os.path, "exists", return_value=True), patch.object(
        permissions.os, "access", return_value=True
    ) as access:
        assert p._can_read("/proc/meminfo") is True
    access.assert_called_once_with("/proc/meminfo", os.R_OK)
    assert p._current_reason is None


def test_can_read_unreadable_path_is_false_with_reason():
    p = _probe()
    with patch.object(permissions.os.path, "exists", return_value=True), patch.object(
        permissions.os, "access", return_value=False
    ):
        assert p._can_read("/proc/net/tcp") is False
    assert p._current_reason == "/proc/net/tcp is not readable"


def test_can_read_exception_is_false_with_reason():
    """A probe that raises must not take _probe_all down with it: the
    capability reads False and the exception becomes the reason."""
    p = _probe()
    with patch.object(permissions.os.path, "exists", return_value=True), patch.object(
        permissions.os, "access", side_effect=PermissionError("denied")
    ), patch("fivenines_agent.permissions.log") as mock_log:
        assert p._can_read("/proc/loadavg") is False
    assert p._current_reason == "/proc/loadavg: PermissionError: denied"
    assert any("exception: PermissionError" in m for m in _debug_lines(mock_log))


def test_can_read_reason_reaches_capability_reasons():
    """End to end through _probe: the reason lands under the capability."""
    p = _probe()
    with patch.object(permissions.os.path, "exists", return_value=False):
        assert p._probe("cpu", p._can_read, "/proc/stat") is False
    assert p._capability_reasons == {"cpu": "/proc/stat does not exist"}


# --- _can_run_sudo failure paths ---


def test_can_run_sudo_command_missing_never_runs_sudo():
    p = _probe()
    with patch.object(permissions.shutil, "which", return_value=None), patch(
        "fivenines_agent.sudo_refusals.run_privileged"
    ) as run_privileged:
        assert p._can_run_sudo("smartctl", "--version") is False
    run_privileged.assert_not_called()
    assert p._current_reason == "smartctl not found in PATH"


def test_can_run_sudo_timeout_is_false_with_reason():
    """A sudo -n that times out (a wedged sudoers backend) reads UNAVAILABLE,
    and the reason names the deadline that was actually applied."""
    p = _probe()
    seen = {}

    def fake_run(cmd, **kwargs):
        seen["cmd"] = cmd
        seen["timeout"] = kwargs["timeout"]
        raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])

    with patch.object(
        permissions.shutil, "which", return_value="/sbin/mdadm"
    ), patch.object(permissions.subprocess, "run", fake_run), patch(
        "fivenines_agent.permissions.log"
    ):
        assert p._can_run_sudo("mdadm", "--version", timeout=7) is False
    # The first call is the question about the account (run_checked), whose
    # deadline is capped at QUESTION_TIMEOUT; the reason names that one.
    assert seen == {"cmd": ["sudo", "-n", "-v"], "timeout": 5}
    assert p._current_reason == "sudo -n mdadm timed out after 5s"


def test_can_run_sudo_default_timeout_in_reason():
    p = _probe()
    with patch.object(
        permissions.shutil, "which", return_value="/usr/bin/fail2ban-client"
    ), patch(
        "fivenines_agent.sudo_refusals.run_privileged",
        side_effect=subprocess.TimeoutExpired(["sudo"], 5),
    ) as run_privileged:
        assert p._can_run_sudo("fail2ban-client", "status") is False
    assert run_privileged.call_args.kwargs["timeout"] == permissions.SUDO_PROBE_TIMEOUT
    assert p._current_reason == (
        f"sudo -n fail2ban-client timed out after " f"{permissions.SUDO_PROBE_TIMEOUT}s"
    )


@pytest.fixture
def own_policy(tmp_path, monkeypatch):
    """sudo_refusals reads policy files of our own, not the host's."""
    sudoers_d = tmp_path / "sudoers.d"
    sudoers_d.mkdir()
    monkeypatch.setattr(sudo_refusals, "POLICY_FILES", (str(tmp_path / "sudoers"),))
    monkeypatch.setattr(sudo_refusals, "POLICY_DIR", str(sudoers_d))
    return sudoers_d


_PASSWORD_REQUIRED = b"sudo: a password is required"


def test_refused_sudo_probe_is_asked_once_across_probes(own_policy):
    """The mail storm: on Debian/Ubuntu every refused sudo mails root, and the
    full probe (5 min) plus the gap probes (60-120s) repeated it. Five probes
    now ask sudo once, and the reason stays on the capability."""
    p = _probe()
    with patch.object(
        permissions.shutil, "which", return_value="/usr/bin/fail2ban-client"
    ), patch(
        "fivenines_agent.sudo_refusals.run_privileged",
        return_value=_completed(1, stderr=_PASSWORD_REQUIRED),
    ) as run, patch(
        "fivenines_agent.permissions.log"
    ):
        for _ in range(5):
            assert (
                p._probe("fail2ban", p._can_run_sudo, "fail2ban-client", "status")
                is False
            )
    assert [call.args[0] for call in run.call_args_list] == [
        ["sudo", "-n", "-v"],
        ["sudo", "-n", "-l"],
    ]
    assert p._capability_reasons["fail2ban"] == (
        "sudo -n fail2ban-client: sudo: a password is required"
    )


def test_refused_sudo_probe_is_asked_again_once_a_rule_is_added(own_policy):
    p = _probe()
    with patch.object(
        permissions.shutil, "which", return_value="/usr/sbin/smartctl"
    ), patch("fivenines_agent.sudo_refusals.run_privileged") as run, patch(
        "fivenines_agent.permissions.log"
    ):
        run.return_value = _completed(1, stderr=_PASSWORD_REQUIRED)
        assert (
            p._probe("smart_storage", p._can_run_sudo, "smartctl", "--version") is False
        )
        (own_policy / "fivenines").write_text(
            "fivenines ALL=(ALL) NOPASSWD: /usr/sbin/smartctl\n"
        )
        run.return_value = _completed(0, stdout=b"smartctl 7.4")
        assert (
            p._probe("smart_storage", p._can_run_sudo, "smartctl", "--version") is True
        )
    # The account refused (-v, then -l); once the rule is added, -v, the
    # command's listing and the run.
    assert run.call_count == 5
    assert "smart_storage" not in p._capability_reasons


def test_force_refresh_asks_sudo_again():
    """SIGHUP and the dashboard's recheck: the operator wants a real answer."""
    p = _probe()
    with patch.object(sudo_refusals, "reset") as reset, patch.object(
        PermissionProbe, "_probe_all"
    ) as probe_all, patch("fivenines_agent.permissions.log"):
        p.force_refresh()
    reset.assert_called_once_with()
    probe_all.assert_called_once_with()


@pytest.mark.parametrize(
    "enabled, retry_interval",
    [
        (["smart_storage", "docker"], sudo_refusals.REFUSAL_RETRY_INTERVAL),
        (["docker"], None),
        ([], None),
    ],
)
def test_refusal_retried_daily_only_for_an_enabled_feature(enabled, retry_interval):
    """An enabled feature without its rule is retried once a day (rules from
    LDAP/sssd change no local file); one the operator has not enabled is
    retried only when the policy files change or on a recheck."""
    p = _probe()
    p.set_enabled_capabilities(enabled)
    assert p._enabled_capabilities == frozenset(enabled)
    with patch.object(
        permissions.shutil, "which", return_value="/usr/sbin/smartctl"
    ), patch.object(
        sudo_refusals, "run_checked", return_value=(None, "refused")
    ) as run_checked, patch(
        "fivenines_agent.permissions.log"
    ):
        assert (
            p._probe("smart_storage", p._can_run_sudo, "smartctl", "--version") is False
        )
    assert run_checked.call_args.kwargs["retry_interval"] == retry_interval
    assert p._capability_reasons["smart_storage"] == "refused"


def test_can_run_sudo_unexpected_exception_is_false_with_reason():
    """e.g. the EPERM a non-root parent gets when it tries to kill a sudo
    child: it must become a reason, not escape the probe."""
    p = _probe()
    with patch.object(
        permissions.shutil, "which", return_value="/usr/bin/fail2ban-client"
    ), patch.object(
        permissions.subprocess,
        "run",
        side_effect=PermissionError("Operation not permitted"),
    ), patch(
        "fivenines_agent.permissions.log"
    ) as mock_log:
        assert p._can_run_sudo("fail2ban-client", "status") is False
    assert p._current_reason == (
        "sudo -n fail2ban-client: PermissionError: Operation not permitted"
    )
    assert any("exception: PermissionError" in m for m in _debug_lines(mock_log))


# --- _can_access_hwmon (temperatures, fans) ---


def _run_hwmon(tree, readable, errors=(), sensor="temp"):
    """Run the probe against a fake /sys/class/hwmon.

    *tree* maps a directory path to its listing (a path it does not hold
    does not exist), *readable* is the set of paths os.access reports
    readable, *errors* maps a directory to the exception its listing raises.
    Paths are built with os.path.join, as the probe builds them, so the fake
    matches on every OS.
    """
    errors = dict(errors)

    def listdir(path):
        if path in errors:
            raise errors[path]
        if path not in tree:
            raise FileNotFoundError(2, "No such file or directory", path)
        return list(tree[path])

    accessed = []

    def access(path, mode):
        accessed.append((path, mode))
        return path in readable

    p = _probe()
    with patch.object(
        permissions.os.path,
        "exists",
        side_effect=lambda path: path in tree or path in errors,
    ), patch.object(permissions.os, "listdir", side_effect=listdir), patch.object(
        permissions.os, "access", side_effect=access
    ), patch(
        "fivenines_agent.permissions.log"
    ) as mock_log:
        result = p._can_access_hwmon(sensor)
    return p, result, accessed, mock_log


def test_hwmon_specs_probe_each_sensor_through_its_own_inputs():
    """temperatures reads temp*_input, fans reads fan*_input (#237): the fans
    capability used to be probed through temperature inputs."""
    specs = _probe()._linux_probe_specs()
    assert specs["temperatures"][1] == ("temp",)
    assert specs["fans"][1] == ("fan",)
    assert specs["temperatures"][0].__func__ is PermissionProbe._can_access_hwmon
    assert specs["fans"][0].__func__ is PermissionProbe._can_access_hwmon


@pytest.mark.parametrize("sensor", ["temp", "fan"])
def test_hwmon_missing_root_is_false_with_reason(sensor):
    p = _probe()
    with patch.object(permissions.os.path, "exists", return_value=False), patch.object(
        permissions.os, "listdir"
    ) as listdir:
        listdir.return_value = []
        assert p._can_access_hwmon(sensor) is False
    assert not [c for c in listdir.call_args_list if c.args[0].startswith(HWMON)]
    assert p._current_reason == f"{HWMON} does not exist"


def test_hwmon_readable_temp_input_is_true():
    """Only temp*_input files count; one unreadable device (its listing
    raises) does not hide a readable sensor on the next one."""
    hwmon0 = os.path.join(HWMON, "hwmon0")
    hwmon1 = os.path.join(HWMON, "hwmon1")
    good = os.path.join(hwmon1, "temp2_input")
    tree = {
        HWMON: ["hwmon0", "hwmon1"],
        hwmon1: ["name", "fan1_input", "temp1_label", "temp1_input", "temp2_input"],
    }
    p, result, accessed, mock_log = _run_hwmon(
        tree,
        readable={good},
        errors={hwmon0: PermissionError("denied")},
    )

    assert result is True
    assert p._current_reason is None
    # name / fan1_input / temp1_label are never checked; the probe stops at
    # the first readable sensor.
    assert accessed == [
        (os.path.join(hwmon1, "temp1_input"), os.R_OK),
        (good, os.R_OK),
    ]
    lines = _debug_lines(mock_log)
    assert any(f"cannot list {hwmon0}: PermissionError" in m for m in lines)
    assert any("AVAILABLE (found readable temp sensor)" in m for m in lines)


# Value: protects=a host whose hwmon exposes readable fans and no readable
# temperature keeps its fans collector (#237); fails_when=the fans probe
# looks at temp*_input again, or skips fan*_input; why_new=every hwmon test
# probed temperature inputs only; seam=os.listdir/os.access; no_claim=what
# psutil.sensors_fans reads from a real fan input.
def test_hwmon_fans_only_device_makes_fans_available_not_temperatures():
    hwmon0 = os.path.join(HWMON, "hwmon0")
    hwmon1 = os.path.join(HWMON, "hwmon1")
    fan = os.path.join(hwmon1, "fan1_input")
    tree = {
        HWMON: ["hwmon0", "hwmon1"],
        hwmon0: ["temp1_input"],
        hwmon1: ["fan1_input", "name"],
    }
    readable = {fan}

    p, result, accessed, _ = _run_hwmon(tree, readable=readable, sensor="fan")
    assert result is True
    assert accessed == [(fan, os.R_OK)]  # no temperature input asked

    p, result, accessed, _ = _run_hwmon(tree, readable=readable, sensor="temp")
    assert result is False
    assert accessed == [(os.path.join(hwmon0, "temp1_input"), os.R_OK)]
    assert p._current_reason == f"no readable temp*_input under {HWMON}"


THERMAL = "/sys/class/thermal"


def _thermal_tree(hwmon):
    return {
        **hwmon,
        THERMAL: ["cooling_device0", "thermal_zone0", "thermal_zone1"],
    }, {
        os.path.join(THERMAL, "thermal_zone1", "temp"),
        os.path.join(THERMAL, "thermal_zone1", "type"),
        os.path.join(THERMAL, "cooling_device0", "temp"),
    }


@pytest.mark.parametrize(
    "hwmon",
    [{}, {HWMON: []}, {HWMON: ["hwmon0"], os.path.join(HWMON, "hwmon0"): ["name"]}],
    ids=["no hwmon", "empty hwmon", "hwmon without a temperature"],
)
def test_thermal_zones_make_temperatures_available(hwmon):
    """With no temperature in hwmon psutil reads the thermal zones, so the
    collector has readings to send (#442). Fans have no such source."""
    tree, readable = _thermal_tree(hwmon)
    assert _run_hwmon(tree, readable)[1] is True
    assert _run_hwmon(tree, readable, sensor="fan")[1] is False
    unreadable_type = readable - {os.path.join(THERMAL, "thermal_zone1", "type")}
    assert _run_hwmon(tree, unreadable_type)[1] is False


@pytest.mark.parametrize("nested", [False, True], ids=["top level", "device"])
def test_thermal_zones_are_not_read_beside_a_hwmon_temperature(nested):
    """psutil goes to the thermal zones only when hwmon lists no temp*_* file
    at all: an unreadable one there means no reading."""
    hwmon0 = os.path.join(HWMON, "hwmon0")
    holder = os.path.join(hwmon0, "device") if nested else hwmon0
    hwmon = {HWMON: ["hwmon0"], hwmon0: ["name"], holder: ["temp1_input"]}
    p, result, _, _ = _run_hwmon(*_thermal_tree(hwmon))
    assert result is False
    assert p._current_reason == f"no readable temp*_input under {HWMON}"


def test_hwmon_reads_the_intermediate_device_directory():
    """CentOS kernels put the inputs under <device>/device/, where psutil
    looks too (psutil issue 971)."""
    hwmon0 = os.path.join(HWMON, "hwmon0")
    nested = os.path.join(hwmon0, "device")
    fan = os.path.join(nested, "fan2_input")
    tree = {HWMON: ["hwmon0"], hwmon0: ["device", "name"], nested: ["fan2_input"]}

    p, result, accessed, _ = _run_hwmon(tree, readable={fan}, sensor="fan")

    assert result is True
    assert accessed == [(fan, os.R_OK)]


def test_hwmon_fans_skip_device_directory_when_a_top_level_fan_exists():
    """psutil reads <device>/device/fan* only when no <device>/ lists a fan
    file at all; an unreadable top-level fan with a readable nested one is
    {} to the collector, so the probe says no too."""
    hwmon0 = os.path.join(HWMON, "hwmon0")
    hwmon1 = os.path.join(HWMON, "hwmon1")
    nested = os.path.join(hwmon1, "device")
    tree = {
        HWMON: ["hwmon0", "hwmon1"],
        hwmon0: ["fan1_input"],
        hwmon1: ["device"],
        nested: ["fan2_input"],
    }
    p, result, accessed, _ = _run_hwmon(
        tree, readable={os.path.join(nested, "fan2_input")}, sensor="fan"
    )
    assert result is False
    assert accessed == [(os.path.join(hwmon0, "fan1_input"), os.R_OK)]


def test_hwmon_temperatures_read_the_device_directory_beside_top_level_ones():
    """psutil reads both temperature layouts, so the probe does too."""
    hwmon0 = os.path.join(HWMON, "hwmon0")
    hwmon1 = os.path.join(HWMON, "hwmon1")
    nested = os.path.join(hwmon1, "device")
    good = os.path.join(nested, "temp2_input")
    tree = {
        HWMON: ["hwmon0", "hwmon1"],
        hwmon0: ["temp1_input"],
        hwmon1: ["device"],
        nested: ["temp2_input"],
    }
    p, result, accessed, _ = _run_hwmon(tree, readable={good}, sensor="temp")
    assert result is True
    assert accessed[-1] == (good, os.R_OK)


def test_hwmon_no_readable_fan_is_false_with_reason():
    hwmon0 = os.path.join(HWMON, "hwmon0")
    tree = {HWMON: ["hwmon0"], hwmon0: ["fan1_input", "temp1_input"]}
    p, result, accessed, _ = _run_hwmon(tree, readable=set(), sensor="fan")

    assert result is False
    assert accessed == [(os.path.join(hwmon0, "fan1_input"), os.R_OK)]
    assert p._current_reason == f"no readable fan*_input under {HWMON}"


def test_hwmon_empty_root_is_false_with_reason():
    p, result, accessed, _ = _run_hwmon({HWMON: []}, readable=set())
    assert result is False
    assert accessed == []
    assert p._current_reason == f"no readable temp*_input under {HWMON}"


def test_hwmon_unlistable_root_is_false_with_reason():
    p, result, _, mock_log = _run_hwmon(
        {}, readable=set(), errors={HWMON: OSError("I/O error")}
    )
    assert result is False
    assert p._current_reason == f"{HWMON}: OSError: I/O error"
    assert any("exception: OSError" in m for m in _debug_lines(mock_log))


# --- _can_run_zfs ---


def _run_zfs(**run_kwargs):
    p = _probe()
    with patch.object(
        permissions.shutil, "which", return_value="/usr/sbin/zpool"
    ), patch.object(permissions.subprocess, "run", **run_kwargs) as run, patch(
        "fivenines_agent.permissions.log"
    ) as mock_log:
        result = p._can_run_zfs()
    return p, result, run, mock_log


def test_zfs_missing_zpool_never_spawns():
    p = _probe()
    with patch.object(permissions.shutil, "which", return_value=None), patch.object(
        permissions.subprocess, "run"
    ) as run:
        assert p._can_run_zfs() is False
    run.assert_not_called()
    assert p._current_reason == "zpool not found in PATH"


def test_zfs_returncode_zero_is_true():
    p, result, run, mock_log = _run_zfs(
        return_value=_completed(0, stdout=b"tank\t1.81T\t...\n")
    )
    assert result is True
    assert p._current_reason is None
    args, kwargs = run.call_args
    assert args[0] == ["zpool", "list", "-H"]
    assert kwargs["timeout"] == 5
    assert kwargs["capture_output"] is True
    assert kwargs["env"]["LC_ALL"] == "C"
    lines = _debug_lines(mock_log)
    assert any("stdout: tank" in m for m in lines)
    assert any("AVAILABLE (returncode 0)" in m for m in lines)


def test_zfs_no_pools_is_still_available():
    """ZFS that works but has no pools is a usable capability, not a failure."""
    p, result, _, mock_log = _run_zfs(
        return_value=_completed(1, stderr=b"No pools available\n")
    )
    assert result is True
    assert p._current_reason is None
    lines = _debug_lines(mock_log)
    assert any("stderr: No pools available" in m for m in lines)
    assert any("no pools but ZFS works" in m for m in lines)


def test_zfs_failure_reason_is_first_stderr_line():
    p, result, _, _ = _run_zfs(
        return_value=_completed(
            1,
            stderr=(
                b"Permission denied the ZFS utilities must be run as root.\n"
                b"second line\n"
            ),
        )
    )
    assert result is False
    assert p._current_reason == (
        "zpool list: Permission denied the ZFS utilities must be run as root."
    )


def test_zfs_failure_without_stderr_reports_returncode():
    p, result, _, _ = _run_zfs(return_value=_completed(2))
    assert result is False
    assert p._current_reason == "zpool list: returncode 2"


def test_zfs_timeout_is_false_with_reason():
    p, result, _, _ = _run_zfs(
        side_effect=subprocess.TimeoutExpired(["zpool", "list", "-H"], 5)
    )
    assert result is False
    assert p._current_reason == "zpool list timed out after 5s"


def test_zfs_unexpected_exception_is_false_with_reason():
    p, result, _, mock_log = _run_zfs(
        side_effect=FileNotFoundError("No such file or directory: 'zpool'")
    )
    assert result is False
    assert p._current_reason == (
        "zpool list: FileNotFoundError: No such file or directory: 'zpool'"
    )
    assert any("exception: FileNotFoundError" in m for m in _debug_lines(mock_log))


# --- _can_access_proxmox ---


def test_proxmox_etc_pve_directory_is_true():
    p = _probe()
    with patch.object(
        permissions.os.path, "exists", side_effect=lambda path: path == "/etc/pve"
    ), patch.object(
        permissions.os.path, "isdir", side_effect=lambda path: path == "/etc/pve"
    ), patch.object(
        permissions.shutil, "which"
    ) as which:
        assert p._can_access_proxmox() is True
    which.assert_not_called()
    assert p._current_reason is None


def test_proxmox_etc_pve_not_a_directory_falls_back_to_pvesh():
    p = _probe()
    with patch.object(permissions.os.path, "exists", return_value=True), patch.object(
        permissions.os.path, "isdir", return_value=False
    ), patch.object(
        permissions.shutil, "which", return_value="/usr/bin/pvesh"
    ) as which:
        assert p._can_access_proxmox() is True
    which.assert_called_once_with("pvesh")
    assert p._current_reason is None


def test_proxmox_neither_signal_is_false_with_reason():
    p = _probe()
    with patch.object(permissions.os.path, "exists", return_value=False), patch.object(
        permissions.shutil, "which", return_value=None
    ):
        assert p._can_access_proxmox() is False
    assert p._current_reason == "/etc/pve missing and pvesh not in PATH"


# --- _has_snmpget ---


def test_snmpget_found_is_true():
    p = _probe()
    with patch.object(
        permissions.shutil, "which", return_value="/usr/bin/snmpget"
    ) as which, patch("fivenines_agent.permissions.log") as mock_log:
        assert p._has_snmpget() is True
    which.assert_called_once_with("snmpget")
    assert p._current_reason is None
    assert "_has_snmpget: found" in _debug_lines(mock_log)


def test_snmpget_missing_is_false_with_reason():
    p = _probe()
    with patch.object(permissions.shutil, "which", return_value=None), patch(
        "fivenines_agent.permissions.log"
    ) as mock_log:
        assert p._has_snmpget() is False
    assert p._current_reason == "snmpget not found in PATH"
    assert "_has_snmpget: not found" in _debug_lines(mock_log)


# --- accessors ---


def test_get_returns_stored_value_or_default():
    p = _probe({"docker": True, "zfs": False, "cgroup": "v2"})
    assert p.get("docker") is True
    assert p.get("zfs") is False
    # cgroup is tri-state: the hierarchy string itself is returned.
    assert p.get("cgroup") == "v2"
    # Unknown capability: False unless the caller supplies a default.
    assert p.get("not_probed") is False
    assert p.get("not_probed", None) is None
    # A stored False wins over the default.
    assert p.get("zfs", True) is False


def test_get_available_lists_truthy_capabilities_only():
    p = _probe(
        {
            "cpu": True,
            "zfs": False,
            "cgroup": "v1",
            "systemd": None,
            "docker": True,
        }
    )
    assert p.get_available() == ["cpu", "cgroup", "docker"]
    assert p.get_unavailable() == ["zfs", "systemd"]
