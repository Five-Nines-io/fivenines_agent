import importlib
import os
import signal
import sys
import traceback

from fivenines_agent.cli import VERSION, parse_args


def escape_unencodable_output():
    """Make stdout and stderr write a backslash escape for a character their
    encoding lacks instead of raising (#273).

    A Windows service's stdout (WinSW redirects it to the log file) encodes in
    the ANSI code page with errors="strict", so a print() of a localized OS
    error message raised UnicodeEncodeError -- inside the except blocks that
    log it, ending the synchronizer thread or the collection loop. Only a
    "strict" stream is changed: CPython's stderr already escapes, and under
    the C locale stdout uses surrogateescape, which writes undecodable bytes
    (U+DC80..U+DCFF) back as they were read; it still raises on any other
    character its encoding lacks, which debug.log() then writes escaped. The
    encoding itself is kept, so nothing that encoded before is written
    differently.
    """
    for stream in (sys.stdout, sys.stderr):
        if getattr(stream, "errors", None) == "strict" and hasattr(
            stream, "reconfigure"
        ):
            stream.reconfigure(errors="backslashreplace")


# What the root side of the remote shell starts with, whatever it was given.
SHELL_ENVIRONMENT = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "LC_ALL": "C",
    # Our OpenSSL reads its settings, when it is loaded, at a path nobody owns.
    "OPENSSL_CONF": "/dev/null",
}


def shell(arguments):
    """The root side of the remote shell, a program of its own. It runs before
    anything of the agent is imported: the agent's .env and its environment are
    not for a program that is root."""
    os.environ.clear()
    os.environ.update(SHELL_ENVIRONMENT)
    if arguments[:1] == ["reap"]:  # it loads no cryptography
        from fivenines_agent.shell import cleaner

        return cleaner.main(arguments)
    if arguments[:1] == ["session"]:  # what systemd starts for a connection
        from fivenines_agent.shell import program

        return program.main(arguments)
    from fivenines_agent.shell import commands

    return commands.main(arguments)


def check_imports(optional):
    """Import what importing the agent does not: the modules the agent imports
    only inside a function (snmp; tests/test_main_entry.py checks that no
    module of the package is left out), the client libraries every build
    bundles and only their collectors import, then each optional module the
    build says it bundles. An ImportError propagates, so the frozen binary exits
    non-zero."""
    lazy = ["fivenines_agent.snmp", "fivenines_agent.windows_update_helper"]
    lazy += ["docker", "paho.mqtt.client", "pg8000.dbapi", "requests"]
    if sys.platform != "win32":
        # The remote shell, with websockets, which no Windows build bundles.
        lazy.append("fivenines_agent.remote_shell_session")
    if sys.platform == "linux":
        # The remote shell's root side: these two import all the others.
        lazy += ["fivenines_agent.shell.program", "fivenines_agent.shell.commands"]
    for name in lazy + list(optional):
        importlib.import_module(name)


def start():
    if sys.platform == "linux" and sys.argv[1:2] == ["shell"]:
        sys.exit(shell(sys.argv[2:]))

    # Before anything prints: every print() of the process, the agent's log
    # lines, its capabilities banner and its threads' included.
    escape_unencodable_output()
    # Parse args first: --version prints and exits here, BEFORE the agent is
    # imported. fivenines_agent.agent pulls in the whole collector graph
    # (psutil, dnspython, libvirt, ...): about 70% of the frozen
    # binary's --version time (~210ms -> ~60ms measured). The import stays in
    # this function so nothing can drag the graph back in at module import.
    args = parse_args()

    if args.windows_update_snapshot:
        # The Windows Update helper, run as SYSTEM by its scheduled task
        # (WIN.3). Before the agent is imported: the agent loads
        # <config_dir>/.env and reads what its own account writes, which a
        # SYSTEM process must not (eng review E2). Given alone, exactly:
        # anything else beside it (another option, an abbreviation argparse
        # would accept) runs nothing.
        if sys.argv[1:] != ["--windows-update-snapshot"]:
            sys.stderr.write("--windows-update-snapshot takes no other argument\n")
            sys.exit(2)
        from fivenines_agent import windows_update_helper

        sys.exit(windows_update_helper.main())

    from fivenines_agent.agent import Agent

    if args.check_imports is not None:
        # Build/install smoke check. The import above loaded the agent and
        # every module it imports at load time, so in a frozen binary a
        # missing hidden import or an unloadable extension module has already
        # raised. check_imports() adds what that import does not prove: the
        # modules and libraries the agent imports lazily (snmp; pg8000, which
        # reads its package metadata at import), and each optional module the
        # build names on the command line -- the ones the agent imports under
        # try/except ImportError and would otherwise silently go without
        # (libvirt, pynvml, proxmoxer, systemd_watchdog; wmi and win32pdh on
        # Windows). Still not proven: the agent's own metadata (cli.py falls
        # back to 0.0.0+unknown; py2exe.sh checks the --version string for
        # it). The import also ran agent.py's module-level load of
        # <config_dir>/.env, so an unreadable .env fails this check too. Stop
        # before Agent(), which probes permissions, reads TOKEN and starts
        # the agent.
        check_imports(args.check_imports)
        print(
            f"fivenines-agent {VERSION}: imported "
            + ", ".join(["agent", *args.check_imports])
        )
        return

    from fivenines_agent.agent import CONFIG_DIR
    from fivenines_agent.debug import log
    from fivenines_agent.env import dry_run
    from fivenines_agent.server_address import (
        SettingError,
        check_settings,
        custom_server,
    )

    # Before anything is sent: an agent told to report to a customer's own
    # server never starts with an address or a certificate file it cannot
    # use. Its supervisor starts it again, so it recovers once that is fixed.
    # After --check-imports returned: the setting is not the release's fault.
    try:
        check_settings()
    except SettingError as e:
        log(str(e), "critical")
        if not dry_run():
            sys.exit(1)

    if custom_server() and hasattr(sys.stdout, "reconfigure"):
        # The frozen binary ignores the unit's PYTHONUNBUFFERED (PyInstaller
        # runs Python isolated), so a log line waits for 8 KB of them: the
        # reason a customer's own server is not reached must show at once.
        sys.stdout.reconfigure(line_buffering=True)

    if not dry_run():
        # One agent per installation (I6 of the auto-update design): taken
        # here, after --version and --check-imports returned (the updater
        # runs --check-imports as the agent account while the old agent still
        # runs) and never for --dry-run (an operator's dry run beside the
        # service must not fail). Kept in a module global for the process's
        # life: closing the descriptor would release it.
        global _agent_lock
        from fivenines_agent.agent_update import LOCK_WAIT, acquire_agent_lock

        # The directory the agent's other state files use (agent.py read it
        # before loading .env), and a bounded wait for a predecessor still
        # exiting. A SIGHUP meanwhile (refresh.sh, a capability refresh) must
        # not end the waiting agent: ignored until Agent() installs its
        # handler.
        if hasattr(signal, "SIGHUP"):
            signal.signal(signal.SIGHUP, signal.SIG_IGN)
        # A TERM inherited ignored (a launcher that held it ignored, as the
        # user updater does while it switches) would leave stop.sh unable to
        # end the agent while it waits: its default action, until Agent()
        # installs its handler.
        if signal.getsignal(signal.SIGTERM) == signal.SIG_IGN:
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
        state, _agent_lock = acquire_agent_lock(CONFIG_DIR, wait=LOCK_WAIT)
        if state == "busy":
            log("Another agent of this installation is running; exiting", "error")
            sys.exit(1)

    try:
        agent = Agent()
    except Exception:
        # Agent() may have started its worker threads (daemons, #284) before
        # it raised: the interpreter's exit beside one holding stdout's lock
        # aborts (a SIGABRT, not the exit code 1), and nothing bounded it.
        # Not under --dry-run, which starts no worker (see
        # Agent._arm_exit_deadline).
        from fivenines_agent import shutdown

        try:
            if not dry_run():
                shutdown.arm_exit_deadline(1)
            traceback.print_exc()
        finally:
            # Even when stderr fails (a full disk, a closed pipe).
            shutdown.exit_now(1)
        raise  # reached only where exit_now is replaced (tests)
    agent.run()


# The agent.lock descriptor (see start()); None when not taken.
_agent_lock = None


if __name__ == "__main__":
    start()
