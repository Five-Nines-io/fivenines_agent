"""
Subprocess utilities for fivenines agent.
Provides helpers for running system commands safely from PyInstaller bundles.
"""

import os
import re
import subprocess
from typing import Sequence, Union

from fivenines_agent.bounded import WorkerTimeout, call_bounded
from fivenines_agent.debug import log

# Environment variables that can interfere with system commands when running
# from a PyInstaller bundle. These are set by PyInstaller to point to bundled
# libraries (e.g., libselinux.so.1) which can conflict with system utilities
# like sudo that expect system versions.
SANITIZE_ENV_VARS = [
    'LD_LIBRARY_PATH',
    'LD_PRELOAD',
    'LIBPATH',
    'DYLD_LIBRARY_PATH',
    'DYLD_FALLBACK_LIBRARY_PATH',
]

# Locale every child runs in (#172). The agent parses, or ships verbatim, the
# output of every command it spawns, so that output must not follow the host's
# language -- which it did: on systemd, LANG from /etc/locale.conf reaches the
# service and every child inherited it.
#   - smartctl formats `User Capacity` / `Total NVM Capacity` with the locale's
#     thousands separator ("500.107.862.016 bytes" under de_DE, U+202F under
#     fr_FR), and total_capacity ships that string as is.
#   - zpool before OpenZFS 2.0 does not pin LC_NUMERIC itself, so under a
#     comma-decimal locale a resilver reads "45,67% done" and the "% done"
#     regex in zfs.py takes 67 from it: a wrong progress, not a failure.
#   - systemd < 232 (CentOS 7's 219) formats `systemctl show` timestamps with
#     strftime("%a ..."), so active_enter_timestamp carried a localized weekday
#     ("lun. 2026-09-29 ..."); from 232 on systemd writes English weekdays.
#   - sudo translates its own diagnostics, which reach the logs verbatim.
# Plain C, NOT C.UTF-8. C is the one locale POSIX guarantees to exist; C.UTF-8
# is missing on glibc < 2.35 without a distro patch (CentOS 7). And GNU gettext
# ignores LANGUAGE only under plain C: with LANGUAGE=fr LC_ALL=C.UTF-8, sudo
# still answers in French (measured, Debian 12). LANGUAGE is dropped as well,
# because Python's gettext module reads it BEFORE LC_ALL, even under C, and
# `pro` is a Python child that translates its messages. Measured unchanged
# under C on Debian 12 (systemd 252): systemctl list-units/show/list-dependencies
# and journalctl -o json pass non-ASCII descriptions, argv and messages through
# byte for byte; snmpget's output is identical. On Ubuntu 18.04 and 20.04
# (Python 3.6 and 3.8), `pro api` gives the same answer. LC_ALL overrides LANG
# and every LC_* variable, and sudo's
# default env_check list (LC_*) carries it across env_reset to the command it
# runs, since "C" contains no '/' or '%'.
CHILD_LOCALE = 'C'

# The one exception (#212): programs that run on Python 3.6 on some supported
# hosts get CHILD_UTF8_LOCALE instead. Python 3.7+ switches to UTF-8 mode under
# C, 3.6 does not (and PEP 538 coercion, which EL8 backported, is skipped when
# LC_ALL is set), so under C a 3.6 child writes ASCII and print() of any
# non-ASCII str raises. MEASURED with fail2ban-client from Ubuntu 18.04
# (fail2ban 0.10.2, Python 3.6.9) and Rocky 8 EPEL (1.0.2, platform-python
# 3.6.8), the server started under C.UTF-8: under LC_ALL=C, `status` with a
# jail named "jail<e-acute>", and `status <jail>` with a log path holding one,
# exit 255 ("'ascii' codec can't encode character"), so the jail list, that
# jail, and the capability probe (the same `status`) failed; `status
# <non-ASCII jail>` answered "does not exist" (the argv decoded as
# surrogates). PYTHONIOENCODING does not help: sudo's env_reset drops it
# (measured, and so is PYTHONUTF8, which 3.6 does not read anyway). Under
# LC_ALL=C.UTF-8 every one answers, with output byte-identical to C for an
# ASCII jail, and sudo passes the value on (env_check refuses only a '/' or a
# '%'). C.UTF-8 exists on both (EL8 ships C.utf8, which glibc also finds under
# that spelling); where it does not (glibc < 2.35 without a distro patch, CentOS
# 7) setlocale() fails, the program runs in C and nothing changes. LANGUAGE is
# dropped either way, so a translated program still answers in English; the
# programs here translate nothing. Not measured: the ceph CLI on EL8, which
# writes its JSON as bytes, and fail2ban on Python 2 (EL7).
CHILD_UTF8_LOCALE = 'C.UTF-8'
UTF8_PROGRAMS = frozenset({'fail2ban-client'})


def get_clean_env(utf8: bool = False) -> dict:
    """
    Return a sanitized copy of the environment for subprocess calls.

    Removes PyInstaller-injected library paths that can interfere with
    system commands like sudo, smartctl, mdadm, etc.

    This is necessary because PyInstaller bundles libraries (like libselinux.so.1
    from libvirt) that can conflict with system utilities when they inherit
    LD_LIBRARY_PATH from the parent process.

    Also pins LC_ALL to CHILD_LOCALE (CHILD_UTF8_LOCALE with utf8=True, for
    the UTF8_PROGRAMS: use clean_env_for) and drops LANGUAGE, so command output
    is the same on every host whatever its language. The agent's own locale is
    untouched.
    """
    env = os.environ.copy()
    for var in SANITIZE_ENV_VARS:
        env.pop(var, None)
    env['LC_ALL'] = CHILD_UTF8_LOCALE if utf8 else CHILD_LOCALE
    env.pop('LANGUAGE', None)
    return env


# sudo's options that take an argument, short and long (sudo 1.8-1.9 and
# sudo-rs): the word after one is its argument, never the program. -h is not
# here: its host is optional (alone, -h is --help), see _program.
_SUDO_SHORT_WITH_ARGUMENT = frozenset('CDRTUacgprtu')
_SUDO_LONG_WITH_ARGUMENT = frozenset(
    {
        '--auth-type',
        '--chdir',
        '--chroot',
        '--close-from',
        '--command-timeout',
        '--group',
        '--host',
        '--login-class',
        '--other-user',
        '--prompt',
        '--role',
        '--type',
        '--user',
    }
)
_ENV_ASSIGNMENT = re.compile(r'[A-Za-z_][A-Za-z0-9_]*=')


def _program(argv) -> str:
    """The program argv runs, past a leading sudo, its options (with their
    arguments: `sudo -u root fail2ban-client`) and the VAR=value words sudo
    reads among them (sudo's own parser takes both until `--` or the first
    other word); '' when that word is not a str."""
    words = list(argv)
    if words and isinstance(words[0], str) and os.path.basename(words[0]) == 'sudo':
        i = 1
        while i < len(words) and isinstance(words[i], str):
            word = words[i]
            if word == '--':
                i += 1
                break
            if _ENV_ASSIGNMENT.match(word):
                i += 1
                continue
            if not word.startswith('-'):
                break
            i += 1
            if word.startswith('--'):
                if word in _SUDO_LONG_WITH_ARGUMENT:
                    i += 1
                continue
            for position, letter in enumerate(word[1:], 1):
                if letter == 'h':
                    # The attached host, else sudo's lookahead: a next word
                    # that is neither an option nor VAR=value is the host
                    # (none: --help).
                    if position == len(word) - 1 and i < len(words):
                        following = words[i]
                        if (
                            isinstance(following, str)
                            and not following.startswith('-')
                            and '=' not in following
                        ):
                            i += 1
                    break
                if letter in _SUDO_SHORT_WITH_ARGUMENT:
                    if position == len(word) - 1:
                        i += 1  # the argument is the next word
                    break  # the rest of the word is the argument
        words = words[i:]
    first = words[0] if words else ''
    return os.path.basename(first) if isinstance(first, str) else ''


def clean_env_for(argv) -> dict:
    """get_clean_env() for the command argv, a sudo argv included: in the
    UTF-8 locale for the UTF8_PROGRAMS (#212), in C for everything else."""
    return get_clean_env(utf8=_program(argv) in UTF8_PROGRAMS)


# Extra seconds the caller waits past a privileged command's own timeout before
# abandoning it. Only covers the interpreter's own teardown; the deadline that
# matters is the command's.
_ABANDON_GRACE = 2


def run_privileged(cmd: Sequence[Union[str, bytes]], timeout: float, **kwargs):
    """Run a sudo-wrapped command without ever blocking the caller past the deadline.

    `subprocess.run(timeout=...)` does NOT bound a `sudo` child. sudo switches
    to full root before its sudoers lookup, so the kill() CPython issues after
    the timeout comes back EPERM for an unprivileged parent; that
    PermissionError escapes the TimeoutExpired handler into Popen.__exit__,
    which then waits with NO timeout at all. A wedged sudoers backend (sudo-ldap
    and sssd default to bind timeouts of tens of seconds) pins the
    single-threaded collection loop between two watchdog pings until systemd
    SIGABRTs the agent -- and Restart=always makes that a loop.

    Killing the process group instead does not help: the group is root-owned
    too, so the kill fails the same way. What protects the loop is not waiting:
    bounded.call_bounded (shared with the libvirt probe and the io_topology,
    qemu and pbs collectors) runs it
    in a daemon worker, gives up at the deadline, and lets the wedged child and
    its thread finish in the background whenever sudo returns.

    Returns the CompletedProcess. When the command outlives its timeout it
    raises subprocess.TimeoutExpired, whether it then ends within the grace
    (the kill's PermissionError is not what the caller sees, #420) or not.
    When the deadline passes it raises subprocess.TimeoutExpired -- the same exception the caller would have seen
    from a bounded command, so every existing handler treats it correctly
    without a None check at ten call sites. The difference from a normal
    timeout is only that the child is still out there; the exception then
    carries the abandoned thread as `worker`.
    """
    kwargs.setdefault("env", clean_env_for(cmd))

    def bounded_run():
        try:
            return subprocess.run(cmd, timeout=timeout, **kwargs)
        except PermissionError as e:
            # The kill subprocess.run makes after the timeout failed (EPERM,
            # a root-owned sudo child), then the command ended within the
            # grace, so Popen.__exit__'s wait returned and this
            # PermissionError reached us (#420). The command DID time out:
            # raise the TimeoutExpired subprocess.run was raising, with its
            # timeout and the output read until then.
            if isinstance(e.__context__, subprocess.TimeoutExpired):
                raise e.__context__ from None
            raise

    try:
        return call_bounded(
            bounded_run,
            timeout + _ABANDON_GRACE,
            name="run-privileged",
        )
    except WorkerTimeout as abandoned:
        # The command outlived its own timeout AND the interpreter's teardown,
        # which in practice means sudo is wedged and unkillable. Abandon it:
        # the worker is a daemon, so it dies with the process, and the caller
        # gets the timeout it was promised.
        words = " ".join(
            w if isinstance(w, str) else w.decode("utf-8", "replace") for w in cmd[:3]
        )
        log(
            f"run_privileged: abandoning '{words}' after "
            f"{timeout + _ABANDON_GRACE}s (unkillable sudo child)",
            "error",
        )
        expired = subprocess.TimeoutExpired(cmd, timeout + _ABANDON_GRACE)
        # For a caller that must not start a second one behind it (raid_storage).
        expired.worker = abandoned.worker  # type: ignore[attr-defined]  # diff-guard-ok: an attribute the standard class does not declare
        raise expired from None
