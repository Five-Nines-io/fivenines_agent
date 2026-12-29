"""Tests for the fail2ban collector.

Pins the payload contract around the None/[] split in get_jail_list:
{} = fail2ban unavailable, {"version":..., "jails": []} = zero jails --
without a separate availability probe (which used to run the exact same
`fail2ban-client status` command a second time every tick).
"""

import os
from unittest.mock import MagicMock, patch

import pytest

import fivenines_agent.fail2ban as fail2ban_module
from fivenines_agent.fail2ban import (
    fail2ban_metrics,
    get_fail2ban_version,
    get_jail_list,
    get_jail_status,
)

STATUS_OUT = (
    "Status\n"
    "|- Number of jail:      2\n"
    "`- Jail list:   sshd, apache-auth\n"
)

JAIL_OUT = (
    "Status for the jail: sshd\n"
    "|- Filter\n"
    "|  |- Currently failed: 3\n"
    "|  |- Total failed:     147\n"
    "|  `- File list:        /var/log/auth.log\n"
    "`- Actions\n"
    "   |- Currently banned: 2\n"
    "   |- Total banned:     45\n"
    "   `- Banned IP list:   1.2.3.4 5.6.7.8\n"
)


def _proc(returncode=0, stdout="", stderr=""):
    proc = MagicMock()
    proc.returncode = returncode
    proc.stdout = stdout
    proc.stderr = stderr
    return proc


def _reset_cache():
    fail2ban_module._fail2ban_cache["timestamp"] = 0
    fail2ban_module._fail2ban_cache["data"] = {}
    fail2ban_module._version_cache = None


# --- get_jail_list: the None/[]/list contract ------------------------------


def test_jail_list_none_when_client_fails():
    with patch.object(
        fail2ban_module.subprocess, "run", return_value=_proc(1, "", "denied")
    ):
        assert get_jail_list() is None


def test_jail_list_none_on_exception():
    with patch.object(
        fail2ban_module.subprocess, "run", side_effect=OSError("no fork")
    ):
        assert get_jail_list() is None


def test_jail_list_empty_when_no_jails():
    with patch.object(
        fail2ban_module.subprocess,
        "run",
        return_value=_proc(0, "Status\n`- Jail list:\n"),
    ):
        assert get_jail_list() == []


def test_jail_list_parses_names():
    with patch.object(
        fail2ban_module.subprocess, "run", return_value=_proc(0, STATUS_OUT)
    ):
        assert get_jail_list() == ["sshd", "apache-auth"]


# --- get_fail2ban_version: process cache -----------------------------------


def test_version_is_cached_after_first_success():
    _reset_cache()
    with patch.object(
        fail2ban_module.subprocess, "run", return_value=_proc(0, "Fail2Ban v0.11.2")
    ) as run:
        assert get_fail2ban_version() == "0.11.2"
        assert get_fail2ban_version() == "0.11.2"
    run.assert_called_once()  # second read served from the process cache


def test_version_unparseable_output_kept_verbatim():
    _reset_cache()
    with patch.object(
        fail2ban_module.subprocess, "run", return_value=_proc(0, "weird")
    ):
        assert get_fail2ban_version() == "weird"


def test_version_failure_not_cached():
    _reset_cache()
    with patch.object(
        fail2ban_module.subprocess, "run", side_effect=OSError("boom")
    ):
        assert get_fail2ban_version() == "unknown"
    with patch.object(
        fail2ban_module.subprocess, "run", return_value=_proc(0, "Fail2Ban v1.0.2")
    ):
        assert get_fail2ban_version() == "1.0.2"  # retried, not stuck on unknown


# --- get_jail_status --------------------------------------------------------


def test_jail_status_parses_counters_and_ips():
    with patch.object(
        fail2ban_module.subprocess, "run", return_value=_proc(0, JAIL_OUT)
    ):
        status = get_jail_status("sshd")
    assert status == {
        "name": "sshd",
        "currently_failed": 3,
        "total_failed": 147,
        "currently_banned": 2,
        "total_banned": 45,
        "banned_ips": ["1.2.3.4", "5.6.7.8"],
    }


def test_jail_status_none_on_failure():
    with patch.object(
        fail2ban_module.subprocess, "run", return_value=_proc(1, "", "denied")
    ):
        assert get_jail_status("sshd") is None


# --- fail2ban_metrics: payload contract ------------------------------------


def test_metrics_unavailable_is_empty_dict():
    _reset_cache()
    with patch.object(fail2ban_module, "get_jail_list", return_value=None):
        assert fail2ban_metrics() == {}


def test_metrics_zero_jails_keeps_version_and_empty_list():
    _reset_cache()
    with patch.object(fail2ban_module, "get_jail_list", return_value=[]), patch.object(
        fail2ban_module, "get_fail2ban_version", return_value="0.11.2"
    ):
        assert fail2ban_metrics() == {"version": "0.11.2", "jails": []}


def test_metrics_lists_a_jail_whose_status_cannot_be_read_with_null_figures():
    """fail2ban listed it, so it is there: its name ships as any other's (a
    byte that is not UTF-8 replaced), its figures as unknown (#438)."""
    _reset_cache()
    statuses = {"sshd": {"name": "sshd"}, "caf\udce9": None}
    with patch.object(
        fail2ban_module, "get_jail_list", return_value=["sshd", "caf\udce9"]
    ), patch.object(
        fail2ban_module, "get_jail_status", side_effect=lambda j: statuses[j]
    ), patch.object(
        fail2ban_module, "get_fail2ban_version", return_value="0.11.2"
    ):
        assert fail2ban_metrics() == {
            "version": "0.11.2",
            "jails": [
                {"name": "sshd"},
                {
                    "name": "caf\ufffd",
                    "currently_failed": None,
                    "total_failed": None,
                    "currently_banned": None,
                    "total_banned": None,
                    "banned_ips": None,
                },
            ],
        }


def test_metrics_cached_within_ttl():
    _reset_cache()
    with patch.object(
        fail2ban_module, "get_jail_list", return_value=None
    ) as jail_list:
        fail2ban_metrics()
        fail2ban_metrics()
    jail_list.assert_called_once()  # second call inside the 60s TTL


# --- get_jail_status: malformed counters and a failed call -----------------


# Value: protects=an unparseable counter ships as unknown (null), never as 0,
# which reads as "nothing banned / nothing failed" (#235); fails_when=the
# counters start at 0 again, or int() takes a signed or underscored count;
# why_new=this test pinned the 0 before the fix; seam=run_privileged;
# no_claim=what a real fail2ban-client prints.
def test_jail_status_unparseable_counters_are_unknown_and_the_rest_parse():
    """A counter that is not a whole number is None instead of failing the
    jail: the other fields and the banned IPs still ship."""
    garbled = (
        "Status for the jail: sshd\n"
        "|- Filter\n"
        "|  |- Currently failed: n/a\n"
        "|  |- Total failed:     lots\n"
        "|  `- File list:        /var/log/auth.log\n"
        "`- Actions\n"
        "   |- Currently banned: ?\n"
        "   |- Total banned:     12x\n"
        "   `- Banned IP list:   203.0.113.7\n"
    )
    with patch.object(
        fail2ban_module, "run_privileged", return_value=_proc(0, garbled)
    ) as run:
        status = get_jail_status("sshd")
    assert status == {
        "name": "sshd",
        "currently_failed": None,
        "total_failed": None,
        "currently_banned": None,
        "total_banned": None,
        "banned_ips": ["203.0.113.7"],
    }
    # Non-interactive sudo, the jail name as its own argv element, in the
    # bytes fail2ban printed it with.
    assert run.call_args.args[0] == [
        "sudo",
        "-n",
        "fail2ban-client",
        "status",
        b"sshd",
    ]


@pytest.mark.parametrize(
    "value", ["+3", "-3", "1_000", "3.0", "", "1" * 19, "9" * 5000]
)
def test_jail_status_counter_that_is_not_plain_digits_is_unknown(value):
    out = JAIL_OUT.replace("Currently banned: 2", f"Currently banned: {value}")
    with patch.object(fail2ban_module, "run_privileged", return_value=_proc(0, out)):
        status = get_jail_status("sshd")
    assert status["currently_banned"] is None
    assert status["total_banned"] == 45


def test_jail_status_fields_not_printed_are_unknown():
    """A counter line or the IP list line fail2ban-client did not print is
    None, never 0 or [] (an empty list reads as "no address banned")."""
    out = "Status for the jail: sshd\n|- Filter\n|  |- Currently failed: 3\n"
    with patch.object(fail2ban_module, "run_privileged", return_value=_proc(0, out)):
        status = get_jail_status("sshd")
    assert status == {
        "name": "sshd",
        "currently_failed": 3,
        "total_failed": None,
        "currently_banned": None,
        "total_banned": None,
        "banned_ips": None,
    }


def test_jail_status_empty_banned_list_stays_empty():
    """`Banned IP list:` with nothing after it is zero bans, not a [""] entry."""
    out = JAIL_OUT.replace("1.2.3.4 5.6.7.8", "")
    with patch.object(fail2ban_module, "run_privileged", return_value=_proc(0, out)):
        status = get_jail_status("sshd")
    assert status["banned_ips"] == []
    assert status["total_banned"] == 45


def test_jail_status_none_and_logged_when_call_raises():
    """A sudo call that raises (here: run_privileged's TimeoutExpired for a
    wedged sudoers backend) is a per-jail None with an error line, never an
    exception out of the collector."""
    timeout = fail2ban_module.subprocess.TimeoutExpired(
        cmd=["sudo", "-n", "fail2ban-client", "status", "sshd"], timeout=12
    )
    with patch.object(
        fail2ban_module, "run_privileged", side_effect=timeout
    ), patch.object(fail2ban_module, "log") as log:
        assert get_jail_status("sshd") is None
    log.assert_called_once()
    message, level = log.call_args.args
    assert level == "error"
    assert "sshd" in message


def test_a_failed_jail_list_logs_its_stderr_with_bytes_replaced():
    """The jail list keeps the bytes of the names (surrogateescape): its
    stderr must not carry a lone surrogate into the log line."""
    proc = _proc(1, "", "bad \udcff byte")
    with patch.object(fail2ban_module, "run_privileged", return_value=proc), patch.object(
        fail2ban_module, "log"
    ) as log:
        assert get_jail_list() is None
    log.assert_called_once_with(
        "fail2ban-client status failed: bad \ufffd byte", "error"
    )


# --- #212: the UTF-8 locale, and output read as UTF-8 ----------------------


def _fake_run(seen, raw):
    """subprocess.run as it decodes: the output bytes through the encoding and
    errors the call asked for (strictly, by the agent's locale, for text=True)."""
    import locale
    import subprocess

    def fake(cmd, **kwargs):
        seen.append((cmd, kwargs))
        if kwargs.get("text"):
            out = raw.decode(locale.getpreferredencoding(False))
        else:
            out = raw.decode(kwargs["encoding"], kwargs["errors"])
        return subprocess.CompletedProcess(cmd, 0, out, "")

    return fake


# Value: protects=fail2ban-client runs in C.UTF-8 behind sudo (Python 3.6 on
# Ubuntu 18.04/EL8 exits 255 under C on a non-ASCII jail name or log path,
# measured) and its output is read as UTF-8 with replacement, never by the
# agent's locale codec strictly; fails_when=a call passes the C env or reads
# text=True; why_new=the other tests replace run_privileged whole;
# seam=subprocess.run, behind the real run_privileged; no_claim=the real
# fail2ban-client (measured on GitHub runners, see subprocess_utils).
def test_every_call_runs_in_the_utf8_locale_and_reads_utf8(monkeypatch):
    import subprocess

    seen = []
    raw = "Status\n`- Jail list:\tjail\u00e9, sshd\n".encode("utf-8") + b"\xff\n"
    monkeypatch.setattr(subprocess, "run", _fake_run(seen, raw))
    assert get_jail_list() == ["jail\u00e9", "sshd"]
    get_jail_status("jail\u00e9")
    get_fail2ban_version()
    assert [cmd[:3] for cmd, _ in seen] == [["sudo", "-n", "fail2ban-client"]] * 3
    assert seen[1][0][4] == "jail\u00e9".encode("utf-8")
    for _, kwargs in seen:
        assert kwargs["env"]["LC_ALL"] == "C.UTF-8"
        assert "LANGUAGE" not in kwargs["env"]
    # The jail list keeps the bytes of a name, everything else replaces them.
    assert [kwargs["errors"] for _, kwargs in seen] == [
        "surrogateescape",
        "replace",
        "replace",
    ]
    assert {kwargs["encoding"] for _, kwargs in seen} == {"utf-8"}


FAKE_SUDO = """#!/bin/sh
[ "$1" = -n ] && shift
exec "$@"
"""

# A fail2ban-client that knows one jail, named with a latin-1 byte (not
# UTF-8) and a non-ASCII character, and answers its status only to the exact
# bytes of that name.
FAKE_CLIENT = r"""#!/bin/sh
name=$(printf 'jail\303\251\351')
if [ "$#" -eq 1 ] && [ "$1" = status ]; then
    printf 'Status\n`- Jail list:\t%s, sshd\n' "$name"
elif [ "$1" = status ] && [ "$2" = "$name" ]; then
    printf 'Status for the jail: x\n|  |- Currently failed: 4\n'
    printf '   `- Banned IP list:   192.0.2.9\n'
else
    echo "Sorry but the jail does not exist" >&2
    exit 255
fi
"""


# Value: protects=a jail name holding a byte that is not UTF-8 (or one the
# agent's locale cannot encode) reaches fail2ban-client as the exact bytes it
# printed, so its jail is read, and ships with the byte replaced;
# fails_when=the name is decoded with replacement (the lookup then names
# another jail and the jail is left out) or encoded by the locale;
# why_new=the other tests replace subprocess.run; seam=PATH (fake sudo and
# fail2ban-client), behind the real run_privileged and subprocess.run;
# no_claim=the real fail2ban-client.
@pytest.mark.skipif(os.name != "posix", reason="sh scripts found through PATH")
def test_a_jail_name_goes_back_to_fail2ban_as_the_bytes_it_printed(
    monkeypatch, tmp_path
):
    for name, body in (("sudo", FAKE_SUDO), ("fail2ban-client", FAKE_CLIENT)):
        script = tmp_path / name
        script.write_text(body)
        script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    _reset_cache()
    jails = get_jail_list()
    assert jails[1] == "sshd"
    status = get_jail_status(jails[0])
    assert status["name"] == "jail\u00e9\ufffd"
    assert status["currently_failed"] == 4
    assert status["banned_ips"] == ["192.0.2.9"]
    # The name decoded with replacement is not the jail's name.
    assert get_jail_status(status["name"]) is None
