"""Tests for the console entry point (fivenines_agent.__main__) and the CLI.

pyproject.toml maps the `fivenines_agent` script to __main__.start, and
`python -m fivenines_agent` runs __main__.py as a script (so does the
PyInstaller entry script, py2exe_entrypoint.py). All must parse the command
line BEFORE importing the agent module, so `--version` exits without ever
loading the collector graph, touching the config dir, the API or the
collection loop. The Agent is always mocked here: no test may start the real
agent.
"""

import importlib.util
import io
import json
import os
import re
import runpy
import signal
import subprocess
import sys
from argparse import Namespace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, call, patch

import pytest

import fivenines_agent.__main__ as main_module
from fivenines_agent import cli


@pytest.fixture(autouse=True)
def _keep_the_sighup_handler():
    """start() ignores SIGHUP while it waits for agent.lock: put the test
    process's own handler back after each test that runs it."""
    if not hasattr(signal, "SIGHUP"):
        yield
        return
    handler = signal.getsignal(signal.SIGHUP)
    yield
    signal.signal(signal.SIGHUP, handler)


def _argv(monkeypatch, *args):
    monkeypatch.setattr(sys, "argv", ["fivenines_agent", *args])


REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def _private_config_dir(monkeypatch, tmp_path):
    """start() takes agent.lock in agent.CONFIG_DIR (read when the agent
    module was imported): keep it in this test's directory, never the host's
    /etc/fivenines_agent, and release it after the test, since a second flock
    of the same file in this process would wait LOCK_WAIT."""
    import fivenines_agent.agent as agent_module

    monkeypatch.setenv("CONFIG_DIR", str(tmp_path))
    monkeypatch.setattr(agent_module, "CONFIG_DIR", str(tmp_path))
    monkeypatch.setattr(main_module, "_agent_lock", None)
    yield
    if isinstance(main_module._agent_lock, int):
        os.close(main_module._agent_lock)


# --- cli.parse_args / cli.get_args ----------------------------------------


def test_get_args_is_none_before_parse_args():
    """The module default, read from a fresh copy of cli.py: the conftest
    fixture sets cli._args to None before every test, so the shared module
    would only echo that."""
    spec = importlib.util.spec_from_file_location("_fresh_cli", cli.__file__)
    fresh = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fresh)
    assert fresh.get_args() is None


def test_parse_args_without_flags(monkeypatch):
    _argv(monkeypatch)
    args = cli.parse_args()
    assert args == Namespace(
        dry_run=False, check_imports=None, windows_update_snapshot=False
    )
    assert cli.get_args() is args


def test_parse_args_dry_run(monkeypatch):
    _argv(monkeypatch, "--dry-run")
    args = cli.parse_args()
    assert args.dry_run is True
    assert cli.get_args() is args


def test_parse_args_check_imports_alone_names_no_optional_module(monkeypatch):
    _argv(monkeypatch, "--check-imports")
    args = cli.parse_args()
    assert args.check_imports == []
    assert args.dry_run is False


def test_parse_args_check_imports_collects_the_optional_modules(monkeypatch):
    _argv(monkeypatch, "--check-imports", "libvirt", "proxmoxer.backends.https")
    args = cli.parse_args()
    assert args.check_imports == ["libvirt", "proxmoxer.backends.https"]


def test_parse_args_version_prints_and_exits_zero(monkeypatch, capsys):
    _argv(monkeypatch, "--version")
    with pytest.raises(SystemExit) as exc:
        cli.parse_args()
    assert exc.value.code == 0
    assert capsys.readouterr().out == f"fivenines-agent {cli.VERSION}\n"
    # argparse exits before the assignment: nothing is stored.
    assert cli.get_args() is None


def test_parse_args_unknown_flag_exits_with_usage_error(monkeypatch, capsys):
    _argv(monkeypatch, "--no-such-flag")
    with pytest.raises(SystemExit) as exc:
        cli.parse_args()
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "unrecognized arguments: --no-such-flag" in err
    assert cli.get_args() is None


# --- __main__.start ---------------------------------------------------------


def test_start_parses_args_before_building_and_running_the_agent(monkeypatch):
    calls = MagicMock()
    calls.parse_args.return_value = Namespace(
        dry_run=False, check_imports=None, windows_update_snapshot=False
    )
    monkeypatch.setattr(
        main_module, "escape_unencodable_output", calls.escape_unencodable_output
    )
    monkeypatch.setattr(main_module, "parse_args", calls.parse_args)
    monkeypatch.setattr("fivenines_agent.agent.Agent", calls.Agent)

    main_module.start()

    # The output is made safe before anything can print (#273).
    assert calls.mock_calls == [
        call.escape_unencodable_output(),
        call.parse_args(),
        call.Agent(),
        call.Agent().run(),
    ]


def test_start_ends_through_exit_now_when_the_agent_cannot_be_built(
    monkeypatch, capsys
):
    """An error in Agent() (worker threads may already run) exits 1 through
    os._exit, bounded, with the traceback on stderr (#284)."""
    from fivenines_agent import shutdown

    monkeypatch.setattr(main_module, "escape_unencodable_output", MagicMock())
    monkeypatch.setattr(
        main_module,
        "parse_args",
        MagicMock(
            return_value=Namespace(
                dry_run=False, check_imports=None, windows_update_snapshot=False
            )
        ),
    )
    monkeypatch.setattr(
        "fivenines_agent.agent.Agent",
        MagicMock(side_effect=RuntimeError("worker setup failed")),
    )
    with pytest.raises(RuntimeError):
        main_module.start()
    shutdown.arm_exit_deadline.assert_called_once_with(1)
    shutdown.exit_now.assert_called_once_with(1)
    assert "RuntimeError: worker setup failed" in capsys.readouterr().err


def test_start_ends_through_exit_now_even_when_stderr_fails(monkeypatch):
    """A traceback that cannot be printed (stderr on a full disk) still ends
    the process through exit_now(1); a dry run arms no deadline."""
    from fivenines_agent import shutdown

    monkeypatch.setattr(main_module, "escape_unencodable_output", MagicMock())
    monkeypatch.setattr(
        main_module,
        "parse_args",
        MagicMock(
            return_value=Namespace(
                dry_run=True, check_imports=None, windows_update_snapshot=False
            )
        ),
    )
    monkeypatch.setattr("fivenines_agent.env.dry_run", lambda: True)
    monkeypatch.setattr(
        "fivenines_agent.agent.Agent",
        MagicMock(side_effect=RuntimeError("worker setup failed")),
    )
    monkeypatch.setattr(
        main_module.traceback,
        "print_exc",
        MagicMock(side_effect=OSError(28, "No space left on device")),
    )
    with pytest.raises(OSError):
        main_module.start()
    shutdown.arm_exit_deadline.assert_not_called()
    shutdown.exit_now.assert_called_once_with(1)


def test_start_version_exits_before_the_agent_is_built(monkeypatch, capsys):
    """The real parser: --version must end the process before Agent()."""
    _argv(monkeypatch, "--version")
    agent_cls = MagicMock()
    monkeypatch.setattr("fivenines_agent.agent.Agent", agent_cls)

    with pytest.raises(SystemExit) as exc:
        main_module.start()

    assert exc.value.code == 0
    assert capsys.readouterr().out == f"fivenines-agent {cli.VERSION}\n"
    agent_cls.assert_not_called()


def test_start_version_never_imports_the_agent(monkeypatch, capsys):
    """A None entry in sys.modules makes any import of the module raise
    ImportError, so --version must exit 0 without ever reaching it."""
    _argv(monkeypatch, "--version")
    monkeypatch.setitem(sys.modules, "fivenines_agent.agent", None)

    with pytest.raises(SystemExit) as exc:
        main_module.start()

    assert exc.value.code == 0
    assert capsys.readouterr().out == f"fivenines-agent {cli.VERSION}\n"


@pytest.mark.parametrize(
    "script",
    [
        # The console script / python -m path.
        "from fivenines_agent.__main__ import start\nstart()\n",
        # The frozen binary's entry script, run exactly as PyInstaller runs it.
        "import runpy\nrunpy.run_path(%r, run_name='__main__')\n"
        % str(REPO_ROOT / "py2exe_entrypoint.py"),
    ],
    ids=["start", "py2exe_entrypoint"],
)
def test_version_in_a_fresh_interpreter_loads_no_collector_module(script):
    """End to end, in a clean process (this one has long imported everything):
    --version must load neither the agent nor any of its heavy dependencies.
    This is what keeps `fivenines_agent --version` fast."""
    heavy = [
        "fivenines_agent.agent",
        "fivenines_agent.collectors",
        "psutil",
        "requests",
        "docker",
        "pg8000",
        "pymysql",
    ]
    probe = (
        "import sys\n"
        "sys.argv = ['fivenines_agent', '--version']\n"
        "try:\n"
        + "".join(f"    {line}\n" for line in script.splitlines())
        + "except SystemExit as exc:\n"
        "    assert exc.code == 0, exc.code\n"
        f"print(sorted(m for m in {heavy!r} if m in sys.modules))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=REPO_ROOT,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [f"fivenines-agent {cli.VERSION}", "[]"]


def test_the_agent_in_a_fresh_interpreter_loads_no_client_library():
    """The agent runs for months on hosts with none of the services these
    libraries talk to: importing it must not load them, or they stay in its
    memory (about 10 MB). Only the collector that needs one imports it, inside
    a function."""
    libraries = [
        "docker",
        "paho",
        "pg8000",
        "pymongo",
        "pymysql",
        "requests",
        "urllib3",
    ]
    probe = (
        "import sys\n"
        "import fivenines_agent.agent\n"
        f"print(sorted(m for m in {libraries!r} if m in sys.modules))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=REPO_ROOT,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines()[-1] == "[]"


def test_start_check_imports_imports_the_agent_then_exits_without_building_it(
    monkeypatch, capsys
):
    """The real parser: --check-imports goes through the agent import (the
    frozen binary's smoke check; the tests below show a failing import fails
    it) and returns before Agent() reads any config."""
    _argv(monkeypatch, "--check-imports")
    agent_cls = MagicMock()
    monkeypatch.setattr("fivenines_agent.agent.Agent", agent_cls)

    main_module.start()

    assert capsys.readouterr().out == f"fivenines-agent {cli.VERSION}: imported agent\n"
    agent_cls.assert_not_called()


def test_start_check_imports_imports_each_optional_module_named(monkeypatch, capsys):
    """The build names the optional modules it bundles; each is imported and
    listed in the confirmation line."""
    _argv(monkeypatch, "--check-imports", "json", "colorsys")
    monkeypatch.delitem(sys.modules, "colorsys", raising=False)
    monkeypatch.setattr("fivenines_agent.agent.Agent", MagicMock())

    main_module.start()

    assert "colorsys" in sys.modules
    assert (
        capsys.readouterr().out
        == f"fivenines-agent {cli.VERSION}: imported agent, json, colorsys\n"
    )


def test_start_check_imports_fails_on_a_missing_optional_module(monkeypatch, capsys):
    """An optional module the build says it bundles but the binary lacks (a
    dropped hidden import, an uninstalled dependency) fails the check instead
    of the agent silently going without it at runtime."""
    _argv(monkeypatch, "--check-imports", "fivenines_no_such_module")
    monkeypatch.setattr("fivenines_agent.agent.Agent", MagicMock())

    with pytest.raises(ModuleNotFoundError, match="fivenines_no_such_module"):
        main_module.start()

    assert capsys.readouterr().out == ""


def test_start_check_imports_fails_when_a_lazy_module_cannot_be_imported(
    monkeypatch,
):
    """The agent imports snmp inside a function, so importing the agent does
    not prove it: --check-imports loads it explicitly, even with no optional
    module named."""
    _argv(monkeypatch, "--check-imports")
    monkeypatch.setitem(sys.modules, "fivenines_agent.snmp", None)
    monkeypatch.setattr("fivenines_agent.agent.Agent", MagicMock())

    with pytest.raises(ImportError):
        main_module.start()


def test_check_imports_in_a_fresh_interpreter_leaves_no_package_module_out():
    """check_imports() must load every module the agent imports only inside a
    function: after --check-imports, no fivenines_agent module may be left
    unloaded, or a missing hidden import there would pass the smoke check. Nor
    may the client libraries that every build bundles.

    `cluster` is the Kubernetes agent, another program: nothing of it is ever
    loaded here."""
    probe = (
        "import sys, pkgutil\n"
        "sys.argv = ['fivenines_agent', '--check-imports']\n"
        "from fivenines_agent.__main__ import start\n"
        "start()\n"
        "import fivenines_agent\n"
        "names = ['fivenines_agent.' + m.name for m in pkgutil.iter_modules(fivenines_agent.__path__)]\n"
        # Windows has no remote shell, nor the library it needs.
        "names = [n for n in names if sys.platform != 'win32' or not n.startswith('fivenines_agent.remote_shell_')]\n"
        "names += ['docker', 'paho.mqtt.client', 'pg8000.dbapi', 'requests']\n"
        "print(sorted(n for n in names if n not in sys.modules))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=REPO_ROOT,
    )
    assert result.returncode == 0, result.stderr
    # The Kubernetes agent is another program; the remote shell is for Linux.
    left_out = ["fivenines_agent.cluster"]
    if sys.platform != "linux":
        left_out.append("fivenines_agent.shell")
    assert result.stdout.splitlines() == [
        f"fivenines-agent {cli.VERSION}: imported agent",
        str(left_out),
    ]


def test_start_check_imports_fails_when_the_agent_cannot_be_imported(monkeypatch):
    """What the build smoke check relies on: a module that cannot be imported
    makes --check-imports raise (a non-zero exit in the frozen binary)."""
    _argv(monkeypatch, "--check-imports")
    monkeypatch.setitem(sys.modules, "fivenines_agent.agent", None)

    with pytest.raises(ImportError):
        main_module.start()


# Value: protects=each build/distro smoke check invokes the binary with --check-imports; fails_when=the invocation is dropped or switched back to --version while a quoted PASS/FAIL message (test-distro.sh record_result, py2exe_windows.ps1 Write-Error) still names the flag; why_new=the comment-only filter accepted any mention, so in two of the four scripts a message string alone passed; seam=none; no_claim=that a failing check aborts the build (exit 1 / FAIL_COUNT) or that the frozen binary passes it
@pytest.mark.parametrize(
    "script",
    ["py2exe.sh", "py2exe_alpine.sh", "py2exe_windows.ps1", "ci/test-distro.sh"],
)
def test_every_binary_smoke_check_runs_check_imports(script):
    """--version no longer imports the agent, so a build or distro smoke check
    that ran only --version would stop catching a missing hidden import or an
    extension module that does not load on the target libc. Each one must run
    --check-imports: as a bare argument, on a line that is not a comment and
    outside any quoted string, since test-distro.sh and py2exe_windows.ps1 also
    name the flag in their PASS/FAIL messages."""
    lines = (REPO_ROOT / script).read_text(encoding="utf-8").splitlines()
    code = [line.split("#", 1)[0] for line in lines]
    bare = [re.sub(r"\"[^\"]*\"|'[^']*'", "", line) for line in code]
    assert any("--check-imports" in line for line in bare)


def _check_imports_lists(script, pattern):
    text = (REPO_ROOT / script).read_text(encoding="utf-8")
    return [found.split() for found in re.findall(pattern, text, re.MULTILINE)]


def _check_imports_list(script, pattern):
    found = _check_imports_lists(script, pattern)
    assert len(found) == 1, (script, pattern, found)
    return found[0]


def test_distro_test_checks_the_optional_modules_each_build_checks():
    """The distro matrix re-runs each build's --check-imports on other libcs,
    so its per-variant module list must stay the list that build proves: a
    module added to one and not the other is either unproven on the distros
    or fails a binary that never bundled it."""
    # py2exe.sh sets the Synology variant's list first, then the standard one.
    synology, linux = _check_imports_lists(
        "py2exe.sh", r"^\s*CHECK_IMPORTS=\(([^)]+)\)$"
    )
    alpine = _check_imports_list("py2exe_alpine.sh", r'^CHECK_IMPORTS="([^"]+)"$')
    distro = "ci/test-distro.sh"
    assert linux == _check_imports_list(
        distro, r'^\s*linux-\*\) CHECK_IMPORTS="([^"]+)"'
    )
    assert alpine == _check_imports_list(
        distro, r'^\s*alpine-\*\) CHECK_IMPORTS="([^"]+)"'
    )
    assert "libvirt" in linux and "libvirt" in alpine
    assert "proxmoxer.backends.https" in alpine  # bundled on Alpine since 1.21.6
    # pymongo and pymysql are main dependencies the agent imports only inside
    # the mongodb (#258) and mysql collectors: every artifact bundles them, so
    # every build proves them, the Windows build included.
    # pymysql swallows an ImportError of cryptography (RSA authentication for
    # caching_sha2_password over TCP without TLS): the builds import it too.
    rsa = "cryptography.hazmat.primitives.asymmetric.padding"
    assert synology == ["pymongo", "pymysql", rsa]
    windows = (REPO_ROOT / "py2exe_windows.ps1").read_text(encoding="utf-8")
    # pynvml: without it the agent starts all the same, and reads no NVIDIA card.
    for driver in ("pymongo", "pymysql", rsa, "pynvml"):
        assert driver in linux and driver in alpine
        assert re.search(
            rf"^& \$exePath --check-imports .*\b{driver}\b", windows, re.MULTILINE
        )
    # Value: protects=the Windows build proves win32service, which the
    # windows_services collector and its probe import only inside a function;
    # fails_when=win32service is dropped from py2exe_windows.ps1's
    # --check-imports line; why_new=only pymongo was pinned there; seam=none;
    # no_claim=that PyInstaller bundles it or that the frozen import succeeds
    # (the Windows build job runs the check itself)
    assert re.search(
        r"^& \$exePath --check-imports .*\bwin32service\b", windows, re.MULTILINE
    )
    # Value: protects=the Windows build proves the windows_update reader's
    # pywin32 modules, which it imports only inside functions; fails_when=one
    # is dropped from the --check-imports line; why_new=WIN.1 added the
    # reader; seam=none; no_claim=that the frozen import succeeds (the Windows
    # build job runs the check itself)
    from fivenines_agent.windows_update import PYWIN32_MODULES

    for module in (m for m in PYWIN32_MODULES if m != "winreg"):
        assert re.search(
            rf"^& \$exePath --check-imports .*(?<![\w.]){re.escape(module)}(?![\w.])",
            windows,
            re.MULTILINE,
        )
    # Each script passes its list to the binary.
    assert (
        '--check-imports "${CHECK_IMPORTS[@]}"' in (REPO_ROOT / "py2exe.sh").read_text()
    )
    for script in ("py2exe_alpine.sh", distro):
        assert "--check-imports $CHECK_IMPORTS" in (REPO_ROOT / script).read_text()


# Value: protects=every PyInstaller build (Synology too) bundles all pymongo/bson submodules, incl. pymongo.synchronous.auth, imported only at login; fails_when=a --collect-submodules is dropped from one build or moved out of py2exe.sh's shared PYI_BASE: --check-imports pymongo loads only the top package and passes; why_new=the build tests pin only the CHECK_IMPORTS lists, nothing reads the PyInstaller arguments; seam=none; no_claim=that PyInstaller's static analysis would miss a module without them
@pytest.mark.parametrize(
    "script, block, uses",
    [
        ("py2exe.sh", r"^PYI_BASE=\((.*?)^\)$", '"${PYI_BASE[@]}"'),
        (
            "py2exe_alpine.sh",
            r'^PYINSTALLER_ARGS="(.*?)"$',
            "pyinstaller $PYINSTALLER_ARGS",
        ),
        (
            "py2exe_windows.ps1",
            r"^\$pyInstallerArgs = @\((.*?)^\)$",
            "PyInstaller @pyInstallerArgs",
        ),
    ],
)
def test_every_build_collects_the_pymongo_submodules(script, block, uses):
    """The agent imports pymongo only inside the mongodb collector, and pymongo
    imports its authentication code only at login: the binary smoke check
    (--check-imports pymongo) imports the top-level package alone, so each
    build must collect every submodule in the argument block it hands
    PyInstaller (py2exe.sh's PYI_BASE is shared with the Synology variant)."""
    text = (REPO_ROOT / script).read_text(encoding="utf-8")
    found = re.findall(block, text, re.MULTILINE | re.DOTALL)
    assert len(found) == 1, (script, found)
    code = " ".join(line.split("#", 1)[0] for line in found[0].splitlines())
    # One token per argument, whatever the quoting: sh words, PowerShell items.
    tokens = [t for t in (w.strip('",\\') for w in code.split()) if t]
    pairs = set(zip(tokens, tokens[1:]))
    for package in ("pymongo", "bson"):
        assert ("--collect-submodules", package) in pairs, (script, package)
    assert uses in text


def test_start_dry_run_flag_is_visible_to_the_agent(monkeypatch):
    """Agent() reads --dry-run through env.dry_run() -> cli.get_args(), so the
    flag must already be parsed when the Agent is constructed."""
    from fivenines_agent.env import dry_run

    _argv(monkeypatch, "--dry-run")
    seen = []
    agent_cls = MagicMock(side_effect=lambda: seen.append(dry_run()) or MagicMock())
    monkeypatch.setattr("fivenines_agent.agent.Agent", agent_cls)

    main_module.start()

    assert seen == [True]


# --- __main__.escape_unencodable_output (#273) --------------------------------


def _stream(encoding, errors):
    return io.TextIOWrapper(
        io.BytesIO(), encoding=encoding, errors=errors, newline="\n"
    )


def test_escape_unencodable_output_makes_a_strict_stream_escape(monkeypatch):
    """A Windows service's stdout encodes in the ANSI code page with
    errors="strict": a localized OS error message made print() raise inside
    the except block logging it. The stream now escapes what its code page
    lacks and still writes what it has (the e-acute) in that code page."""
    out, err = _stream("cp1252", "strict"), _stream("cp1252", "strict")
    # In the test body: pytest re-installs its capture streams after setup.
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)

    main_module.escape_unencodable_output()
    print("\u63a5\u7d9a caf\u00e9")
    print("\u63a5", file=sys.stderr)

    out.flush()
    err.flush()
    assert out.buffer.getvalue() == b"\\u63a5\\u7d9a caf\xe9\n"
    assert err.buffer.getvalue() == b"\\u63a5\n"


def test_escape_unencodable_output_keeps_a_stream_that_does_not_raise(monkeypatch):
    """Under the C locale CPython gives stdout surrogateescape, which writes
    the original bytes back: replacing it would change what is written."""
    out = _stream("utf-8", "surrogateescape")
    err = _stream("utf-8", "backslashreplace")
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)

    main_module.escape_unencodable_output()

    assert (out.errors, err.errors) == ("surrogateescape", "backslashreplace")


def test_escape_unencodable_output_skips_a_stream_it_cannot_reconfigure(monkeypatch):
    """No stdout at all (None: a frozen build without a console), or a
    replacement stream that is not a TextIOWrapper: left alone, no error."""
    stand_in = SimpleNamespace(errors="strict")
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", stand_in)

    main_module.escape_unencodable_output()

    assert stand_in.errors == "strict"


# Value: protects=the real stdout CPython builds for a redirected stream (a
# Windows service's, under WinSW) stops raising on a character its encoding
# lacks; fails_when=escape_unencodable_output no longer reaches sys.stdout, or
# reconfigures something CPython does not build; why_new=the in-process tests
# use hand-built TextIOWrappers; seam=PYTHONIOENCODING stands for the ANSI
# code page; no_claim=that WinSW's stdout is cp1252 strict on a given host.
@pytest.mark.parametrize("escaped", [False, True], ids=["as_built", "escaped"])
def test_redirected_strict_stdout_in_a_fresh_interpreter(escaped):
    probe = (
        "from fivenines_agent.__main__ import escape_unencodable_output\n"
        + ("escape_unencodable_output()\n" if escaped else "")
        + "print('\\u63a5 caf\\u00e9')\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        timeout=60,
        cwd=REPO_ROOT,
        env={**os.environ, "PYTHONIOENCODING": "cp1252:strict"},
    )
    if escaped:
        assert result.returncode == 0, result.stderr
        assert result.stdout.splitlines() == [b"\\u63a5 caf\xe9"]
    else:
        # The premise: as CPython builds it, the stream raises.
        assert result.returncode == 1
        assert b"UnicodeEncodeError" in result.stderr


# --- python -m fivenines_agent ----------------------------------------------


def _run_main_module(monkeypatch, run_name):
    # runpy warns when the module it is about to execute is already imported
    # (this file imports it above); monkeypatch puts the entry back afterwards.
    monkeypatch.delitem(sys.modules, "fivenines_agent.__main__", raising=False)
    calls = MagicMock()
    calls.parse_args.return_value = Namespace(
        dry_run=False, check_imports=None, windows_update_snapshot=False
    )
    # runpy runs start() in globals of its own, where the fixture would never
    # find (and close) a real lock descriptor: the lock is not taken here.
    with patch("fivenines_agent.cli.parse_args", calls.parse_args), patch(
        "fivenines_agent.agent.Agent", calls.Agent
    ), patch(
        "fivenines_agent.agent_update.acquire_agent_lock",
        return_value=("held", None),
    ):
        runpy.run_module("fivenines_agent", run_name=run_name)
    return calls


def test_python_dash_m_runs_start(monkeypatch):
    calls = _run_main_module(monkeypatch, "__main__")
    assert calls.mock_calls == [call.parse_args(), call.Agent(), call.Agent().run()]


def test_importing_the_entry_module_does_not_start_the_agent(monkeypatch):
    calls = _run_main_module(monkeypatch, "fivenines_agent.__main__")
    assert calls.mock_calls == []


# --- agent.lock -------------------------------------------------------------


def _start_with(monkeypatch, args, lock_state):
    agent_cls = MagicMock()
    monkeypatch.setattr(main_module, "parse_args", lambda: args)
    monkeypatch.setattr(main_module, "escape_unencodable_output", lambda: None)
    monkeypatch.setattr("fivenines_agent.agent.Agent", agent_cls)
    acquire = MagicMock(return_value=lock_state)
    monkeypatch.setattr("fivenines_agent.agent_update.acquire_agent_lock", acquire)
    return agent_cls, acquire


# A stand-in for the lock descriptor (never an int the fixture would close).
LOCK = object()


def test_start_takes_the_lock_before_building_the_agent(monkeypatch):
    agent_cls, acquire = _start_with(
        monkeypatch,
        Namespace(dry_run=False, check_imports=None, windows_update_snapshot=False),
        ("held", LOCK),
    )

    handlers = []
    # Windows has no SIGHUP.
    expected = [(signal.SIGHUP, signal.SIG_IGN)] if hasattr(signal, "SIGHUP") else []

    def acquire_before_the_agent(*_args, **_kwargs):
        agent_cls.assert_not_called()
        # SIGHUP is ignored BEFORE the wait starts.
        assert handlers == expected
        return "held", LOCK

    acquire.side_effect = acquire_before_the_agent
    monkeypatch.setattr(
        main_module.signal,
        "signal",
        lambda sig, handler: handlers.append((sig, handler)),
    )
    main_module.start()
    # A SIGHUP during the wait must not end the waiting agent.
    assert handlers == expected
    from fivenines_agent.agent import CONFIG_DIR
    from fivenines_agent.agent_update import LOCK_WAIT

    # The directory the agent's other state files use, with a bounded wait.
    acquire.assert_called_once_with(CONFIG_DIR, wait=LOCK_WAIT)
    agent_cls.return_value.run.assert_called_once_with()
    assert main_module._agent_lock is LOCK


def test_start_puts_back_the_default_action_of_a_term_inherited_ignored(monkeypatch):
    _, acquire = _start_with(
        monkeypatch,
        Namespace(dry_run=False, check_imports=None, windows_update_snapshot=False),
        ("held", LOCK),
    )
    handlers = []
    monkeypatch.setattr(
        main_module.signal, "getsignal", lambda sig: main_module.signal.SIG_IGN
    )
    monkeypatch.setattr(
        main_module.signal,
        "signal",
        lambda sig, handler: handlers.append((sig, handler)),
    )

    def acquire_after_the_reset(*_args, **_kwargs):
        # stop.sh's TERM ends an agent WAITING for agent.lock: put back
        # before the wait starts.
        assert (signal.SIGTERM, signal.SIG_DFL) in handlers
        return ("held", LOCK)

    acquire.side_effect = acquire_after_the_reset
    main_module.start()
    acquire.assert_called_once()


def test_start_exits_when_another_agent_holds_the_lock(monkeypatch, capsys):
    agent_cls, _ = _start_with(
        monkeypatch,
        Namespace(dry_run=False, check_imports=None, windows_update_snapshot=False),
        ("busy", None),
    )
    with pytest.raises(SystemExit) as exc:
        main_module.start()
    assert exc.value.code == 1
    agent_cls.assert_not_called()
    assert "Another agent of this installation is running" in capsys.readouterr().out


def test_start_runs_without_the_lock_when_it_cannot_be_taken(monkeypatch):
    agent_cls, _ = _start_with(
        monkeypatch,
        Namespace(dry_run=False, check_imports=None, windows_update_snapshot=False),
        ("error", None),
    )
    main_module.start()
    agent_cls.return_value.run.assert_called_once_with()


def test_dry_run_never_takes_the_lock(monkeypatch):
    _argv(monkeypatch, "--dry-run")
    agent_cls = MagicMock()
    monkeypatch.setattr("fivenines_agent.agent.Agent", agent_cls)
    acquire = MagicMock()
    monkeypatch.setattr("fivenines_agent.agent_update.acquire_agent_lock", acquire)
    main_module.start()
    acquire.assert_not_called()
    agent_cls.return_value.run.assert_called_once_with()


def test_check_imports_never_takes_the_lock(monkeypatch, capsys):
    """Nor judges API_URL: the updaters run it on a new release, which a bad
    setting of the host would then get refused."""
    monkeypatch.setenv("API_URL", "http://mon.corp")
    _argv(monkeypatch, "--check-imports")
    monkeypatch.setattr("fivenines_agent.agent.Agent", MagicMock())
    acquire = MagicMock()
    monkeypatch.setattr("fivenines_agent.agent_update.acquire_agent_lock", acquire)
    main_module.start()
    acquire.assert_not_called()
    assert "imported agent" in capsys.readouterr().out


def test_a_second_agent_of_the_installation_waits_for_the_first(tmp_path):
    """Two real processes: the second finds agent.lock held, waits, and takes
    it once the first exits, then builds and runs its Agent. The exit on a lock still held after the wait is
    test_start_exits_when_another_agent_holds_the_lock's."""
    hold = (
        "import sys, time\n"
        "from fivenines_agent.agent_update import acquire_agent_lock\n"
        "print(acquire_agent_lock(sys.argv[1])[0], flush=True)\n"
        "time.sleep(60)\n"
    )
    import subprocess

    # The real start(), with an Agent that only says it was built: a real one
    # would probe the host's sudo, smartctl and journal on every test run.
    start_with_a_stub_agent = (
        "import sys\n"
        "import fivenines_agent.agent as agent\n"
        "class Built:\n"
        "    def run(self):\n"
        "        print('built', flush=True)\n"
        "agent.Agent = Built\n"
        "from fivenines_agent.__main__ import start\n"
        "sys.argv = ['fivenines_agent']\n"
        "start()\n"
    )
    holder = subprocess.Popen(
        [sys.executable, "-c", hold, str(tmp_path)], stdout=subprocess.PIPE, text=True
    )
    second = None
    try:
        assert holder.stdout.readline().strip() == "held"
        second = subprocess.Popen(
            [sys.executable, "-c", start_with_a_stub_agent],
            env={**os.environ, "CONFIG_DIR": str(tmp_path), "PYTHONUNBUFFERED": "1"},
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        assert "is held; waiting up to 120s" in second.stdout.readline()
        assert second.poll() is None
        holder.kill()
        holder.wait()
        out, _ = second.communicate(timeout=60)
    finally:
        holder.kill()
        holder.wait()
        if second is not None and second.poll() is None:
            second.kill()
            second.wait()
    assert second.returncode == 0
    assert "Another agent of this installation is running" not in out
    assert out.strip().endswith("built")


# --- --windows-update-snapshot (WIN.3) -----------------------------------------------------

# A fresh interpreter faking just enough of Windows to run the helper's mode
# through start(), over the COM answers recorded on Server 2025 and an
# in-memory helper directory. It prints what the run touched.
_SNAPSHOT_PROBE = r"""
import ctypes, json, os, sys, types
import shutil  # Before sys.platform reads win32: Python 3.12+'s then wants _winapi.

config_dir = sys.argv[1]
touched = []

def audit(event, args):
    if event in ("open", "os.listdir", "os.scandir", "os.chdir", "os.remove"):
        path = args[0] if args else None
        if isinstance(path, (str, bytes, os.PathLike)):
            path = os.fsdecode(path)
            if os.path.realpath(path).startswith(os.path.realpath(config_dir)):
                touched.append((event, path))

sys.addaudithook(audit)


class Win32ComFinder:
    # Any import of win32com, even one that fails, is a regression.
    def find_spec(self, name, path=None, target=None):
        if name == "win32com" or name.startswith("win32com."):
            touched.append(("import", name))
        return None


sys.meta_path.insert(0, Win32ComFinder())
for name in ("pythoncom", "pywintypes", "win32evtlog"):
    sys.modules[name] = types.ModuleType(name)
winreg = types.ModuleType("winreg")
winreg.HKEY_LOCAL_MACHINE = 0
winreg.KEY_READ = winreg.KEY_WOW64_64KEY = 0
def open_key(*_):
    raise FileNotFoundError(2, "no policy")
winreg.OpenKey = open_key
sys.modules["winreg"] = winreg

from fivenines_agent import windows_update_helper as helper
from tests.windows_update_files_fake import FakeApi
from tests.windows_update_helper_replay import load, recorded_com

api = FakeApi()
com = recorded_com(load("server2025"), "after_online_pending", "after_online_hidden")
helper.Api = lambda: api
helper.Com = lambda pythoncom, pywintypes: com
sys.platform = "win32"
sys.argv = ["fivenines_agent", "--windows-update-snapshot"]
try:
    from fivenines_agent.__main__ import start
    start()
except SystemExit as exc:
    code = exc.code
sys.platform = "linux"
forbidden = [
    "fivenines_agent.agent",
    "fivenines_agent.env",
    "fivenines_agent.debug",
    "fivenines_agent.bounded",
    "fivenines_agent.apt_state",
    "fivenines_agent.windows_update",
    "fivenines_agent.synchronizer",
    "dotenv",
    "requests",
    "win32com",
]
print(json.dumps({
    "code": code,
    "touched": touched,
    "loaded": sorted(m for m in forbidden if m in sys.modules),
    "poison": os.environ.get("FIVENINES_POISON"),
    "snapshot": json.loads(api.file("snapshot.json"))["search"]["outcome"],
}))
"""


def test_the_snapshot_mode_reads_nothing_of_the_agent_s(tmp_path):
    """E2: the SYSTEM helper's mode imports nothing that reads the config
    directory, its .env, TOKEN or the agent's logs, and never imports
    win32com (whose generated-code cache is a path other accounts can
    write). Checked with a .env and a TOKEN in CONFIG_DIR and an
    audit hook on every open and listing."""
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    (config_dir / ".env").write_text("FIVENINES_POISON=1\nAPI_URL=http://x\n")
    (config_dir / "TOKEN").write_text("token")
    env = dict(os.environ, CONFIG_DIR=str(config_dir))
    env.pop("FIVENINES_POISON", None)
    result = subprocess.run(
        [sys.executable, "-c", _SNAPSHOT_PROBE, str(config_dir)],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=REPO_ROOT,
        env=env,
    )
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout.splitlines()[-1])
    assert report == {
        "code": 0,
        "touched": [],
        "loaded": [],
        "poison": None,
        "snapshot": "ok",
    }


@pytest.mark.parametrize(
    "argv",
    [
        ["--windows-update-snapshot", "--dry-run"],
        ["--dry-run", "--windows-update-snapshot"],
        ["--windows-update"],
        ["--windows-update-snap"],
    ],
)
def test_the_snapshot_mode_runs_only_when_given_alone(argv):
    """An abbreviation argparse accepts, or another option beside it, exits
    2 before the helper (or the agent) is imported."""
    probe = (
        "import sys\n"
        f"sys.argv = ['fivenines_agent'] + {argv!r}\n"
        "from fivenines_agent.__main__ import start\n"
        "try:\n"
        "    start()\n"
        "except SystemExit as exc:\n"
        "    print(exc.code)\n"
        "print(sorted(m for m in ('fivenines_agent.windows_update_helper',"
        " 'fivenines_agent.agent') if m in sys.modules))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=REPO_ROOT,
    )
    assert result.stdout.splitlines() == ["2", "[]"], result.stderr
    assert "--windows-update-snapshot takes no other argument" in result.stderr


def test_start_runs_the_helper_and_exits_with_its_code(monkeypatch):
    _argv(monkeypatch, "--windows-update-snapshot")
    from fivenines_agent import windows_update_helper

    monkeypatch.setattr(windows_update_helper, "main", lambda: 3)
    with pytest.raises(SystemExit) as exc:
        main_module.start()
    assert exc.value.code == 3


def test_start_refuses_the_helper_beside_another_argument(monkeypatch, capsys):
    # In process (the fresh-interpreter tests above check nothing is
    # imported): another option beside it runs nothing and exits 2.
    _argv(monkeypatch, "--windows-update-snapshot", "--dry-run")
    from fivenines_agent import windows_update_helper

    monkeypatch.setattr(
        windows_update_helper, "main", lambda: pytest.fail("the helper ran")
    )
    with pytest.raises(SystemExit) as exc:
        main_module.start()
    assert exc.value.code == 2
    assert "takes no other argument" in capsys.readouterr().err
