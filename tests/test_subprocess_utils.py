"""Tests for the clean child environment (#172) and the privileged subprocess
runner (#144).

`run_privileged` exists because `subprocess.run(timeout=...)` does NOT bound a
sudo child: sudo switches to full root before its sudoers lookup, so the kill
CPython issues after the timeout comes back EPERM, the PermissionError escapes
the TimeoutExpired handler, and `Popen.__exit__` waits with no timeout at all.
On the single-threaded collection loop that is a watchdog SIGABRT and, with
Restart=always, a restart loop.
"""

import ast
import inspect
import os
import pathlib
import subprocess
import sys
import threading
import time

import pytest

from fivenines_agent.subprocess_utils import get_clean_env, run_privileged

# getoutput/getstatusoutput run a shell command and take no env= at all, so the
# "no env=" rule below refuses them like any other spawn without one.
_SPAWNS = {
    "run",
    "Popen",
    "check_output",
    "check_call",
    "call",
    "getoutput",
    "getstatusoutput",
}
# What a module may import from subprocess by name: anything that is not a way
# to start a process.
_SUBPROCESS_NON_SPAWNS = {
    "CalledProcessError",
    "CompletedProcess",
    "DEVNULL",
    "PIPE",
    "STDOUT",
    "SubprocessError",
    "TimeoutExpired",
}
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


def _is_locale_key(node):
    return (
        isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and (node.value.startswith("LC_") or node.value in ("LANG", "LANGUAGE"))
    )


def _locale_override(node):
    """A write that undoes the pin on a clean env: env["LC_ALL"] = "C.UTF-8",
    env["LANGUAGE"] = ..., del env["LC_ALL"], env.pop("LC_ALL"). Only the
    literal "C" may be written (packages.py re-pins dpkg and rpm that way)."""
    if isinstance(node, ast.Assign):
        return any(
            isinstance(t, ast.Subscript)
            and _is_locale_key(t.slice)
            and not (isinstance(node.value, ast.Constant) and node.value.value == "C")
            for t in node.targets
        )
    if isinstance(node, ast.Delete):
        return any(
            isinstance(t, ast.Subscript) and _is_locale_key(t.slice)
            for t in node.targets
        )
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "pop"
        and bool(node.args)
        and _is_locale_key(node.args[0])
    )


def _is_subprocess_spawn(node):
    return (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "subprocess"
        and node.attr in _SPAWNS
    )


def _spawn_name(call):
    if isinstance(call.func, ast.Name) and call.func.id == "run_privileged":
        return "run_privileged"
    if _is_subprocess_spawn(call.func):
        return "subprocess." + call.func.attr
    return None


def _is_clean_env_call(node):
    # clean_env_for(argv) is get_clean_env() with the locale subprocess_utils
    # chooses for that program (#212).
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in ("get_clean_env", "clean_env_for")
    )


def _own_nodes(fn):
    """Nodes of fn's own scope: nested functions, lambdas and classes excluded."""
    stack = list(ast.iter_child_nodes(fn))
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(node, (*_FUNCTIONS, ast.Lambda, ast.ClassDef)):
            stack.extend(ast.iter_child_nodes(node))


def _names_in(target):
    return [n.id for n in ast.walk(target) if isinstance(n, ast.Name)]


def _bindings(fn):
    """{name: True if EVERY binding of it in fn's own scope is get_clean_env()}.

    Parameters, for/with/comprehension targets and tuple unpacking are not
    provably clean. Item assignment (env["LC_ALL"] = ...) does not rebind
    the name and is allowed: that is how packages re-pins dpkg/rpm's locale."""
    bound = {}

    def bind(name, clean):
        bound[name] = bound.get(name, True) and clean

    args = fn.args
    for arg in [
        *args.posonlyargs,
        *args.args,
        *args.kwonlyargs,
        args.vararg,
        args.kwarg,
    ]:
        if arg is not None:
            bind(arg.arg, False)
    for node in _own_nodes(fn):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    bind(target.id, _is_clean_env_call(node.value))
                elif not isinstance(target, (ast.Subscript, ast.Attribute)):
                    for name in _names_in(target):
                        bind(name, False)
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
            if isinstance(node.target, ast.Name):
                bind(node.target.id, False)
        elif isinstance(node, ast.NamedExpr):
            bind(node.target.id, _is_clean_env_call(node.value))
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            for name in _names_in(node.target):
                bind(name, False)
        elif isinstance(node, ast.withitem) and node.optional_vars is not None:
            for name in _names_in(node.optional_vars):
                bind(name, False)
    return bound


def _fixed_envs(tree):
    """The module's constants that are a whole environment of literals, a PATH and
    the C locale: nothing of the agent's own can be in it. Bound once, or not here."""
    named = [n for n in ast.walk(tree) if isinstance(n, ast.Name)]
    bound = [n.id for n in named if not isinstance(n.ctx, ast.Load)]
    fixed = set()
    for node in tree.body:
        if not (isinstance(node, ast.Assign) and isinstance(node.value, ast.Dict)):
            continue
        try:
            value = ast.literal_eval(node.value)
        except ValueError:
            continue
        if set(value) == {"PATH", "LC_ALL"} and value["LC_ALL"] == "C":
            for target in node.targets:
                fixed.update(_names_in(target))
    return {name for name in fixed if bound.count(name) == 1}


def _spawn_offenders(path):
    """(["file:line (reason)", ...], spawn sites checked) for one module."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    fixed = _fixed_envs(tree)
    parents = {
        child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)
    }

    def enclosing_functions(node):
        node = parents.get(node)
        while node is not None:
            if isinstance(node, _FUNCTIONS):
                yield node
            node = parents.get(node)

    offenders, checked = [], 0

    def refuse(node, reason):
        offenders.append(f"{path.name}:{node.lineno} ({reason})")

    for node in ast.walk(tree):
        # An aliased module or a by-name import would hide a spawn from the
        # `subprocess.<name>(...)` match below.
        if isinstance(node, ast.Import) and any(
            a.name == "subprocess" and a.asname for a in node.names
        ):
            refuse(node, "aliased subprocess import")
        if isinstance(node, ast.ImportFrom) and node.module == "subprocess":
            if any(a.name not in _SUBPROCESS_NON_SPAWNS for a in node.names):
                refuse(node, "spawn imported by name")
        if _locale_override(node):
            refuse(node, "locale key overridden")
        # subprocess.run handed around (functools.partial, call_bounded) is a
        # spawn whose env= this walk cannot see.
        if _is_subprocess_spawn(node) and not (
            isinstance(parents.get(node), ast.Call) and parents[node].func is node
        ):
            refuse(node, "spawn referenced, not called")
        if not isinstance(node, ast.Call) or not _spawn_name(node):
            continue
        checked += 1
        scopes = list(enclosing_functions(node))
        env = next((k.value for k in node.keywords if k.arg == "env"), None)
        if not scopes:
            refuse(node, "spawn outside any function")
        elif any(k.arg is None for k in node.keywords):
            refuse(node, "env may hide in **kwargs")
        elif env is None:
            if _spawn_name(node) != "run_privileged":  # it defaults to the clean env
                refuse(node, "no env=")
        elif not _is_clean_env_call(env):
            # Python's closure lookup: the nearest enclosing function that
            # binds the name decides.
            owner = None
            if isinstance(env, ast.Name):
                owner = next((b for b in map(_bindings, scopes) if env.id in b), None)
                if owner is None and env.id in fixed:
                    continue
            if owner is None or not owner[env.id]:
                refuse(node, "env not provably get_clean_env()")
    return offenders, checked


@pytest.mark.parametrize(
    "source, refused",
    [
        ("import subprocess as sp\ndef f():\n    sp.run(['x'])\n", True),
        ("from subprocess import run\ndef f():\n    run(['x'])\n", True),
        ("import subprocess\ndef f():\n    subprocess.getoutput('x')\n", True),
        ("import subprocess\ndef f(**kw):\n    subprocess.run(['x'], **kw)\n", True),
        ("import subprocess\nsubprocess.run(['x'], env=get_clean_env())\n", True),
        ("import subprocess\ndef f():\n    subprocess.run(['x'])\n", True),
        (
            "import subprocess\ndef f():\n    env = get_clean_env()\n"
            "    env = dict()\n    subprocess.run(['x'], env=env)\n",
            True,
        ),
        (
            "import subprocess\ndef f(cmd, env=None):\n    if env is None:\n"
            "        env = get_clean_env()\n    subprocess.run(cmd, env=env)\n",
            True,
        ),
        (
            "import functools, subprocess\ndef f():\n"
            "    return functools.partial(subprocess.run, ['x'])\n",
            True,
        ),
        (
            "import subprocess\ndef f():\n    env = get_clean_env()\n"
            "    env['MYSQL_PWD'] = 'p'\n    subprocess.run(['x'], env=env)\n",
            False,
        ),
        (
            "import subprocess\ndef f(cmd):\n    env = get_clean_env()\n"
            "    def read():\n        return subprocess.run(cmd, env=env)\n"
            "    return read()\n",
            False,
        ),
        (
            "import subprocess\ndef f():\n    env = get_clean_env()\n"
            "    env['LC_ALL'] = 'C.UTF-8'\n    subprocess.run(['x'], env=env)\n",
            True,
        ),
        ("def f():\n    env = get_clean_env()\n    env['LANGUAGE'] = 'fr'\n", True),
        ("def f():\n    env = get_clean_env()\n    env.pop('LC_ALL')\n", True),
        ("def f():\n    env = get_clean_env()\n    del env['LANG']\n", True),
        (
            "import subprocess\ndef f():\n    env = get_clean_env()\n"
            "    env['LC_ALL'] = 'C'\n    subprocess.run(['x'], env=env)\n",
            False,
        ),
        *(
            (
                f"import subprocess\nE = {env}\n{more}def f():\n"
                "    subprocess.run(['x'], env=E)\n",
                refused,
            )
            for env, more, refused in (
                ("{'PATH': '/bin', 'LC_ALL': 'C'}", "", False),
                ("{'PATH': '/bin', 'LC_ALL': 'fr_FR.UTF-8'}", "", True),
                ("{'PATH': '/bin'}", "", True),
                ("{'PATH': '/bin', 'LC_ALL': 'C', 'A': 'b'}", "", True),
                ("{**os.environ, 'LC_ALL': 'C'}", "", True),
                ("{'PATH': '/bin', 'LC_ALL': 'C'}", "E = dict(os.environ)\n", True),
            )
        ),
        (
            "import subprocess\nE = {'PATH': '/bin', 'LC_ALL': 'C'}\ndef f(E):\n"
            "    subprocess.run(['x'], env=E)\n",
            True,
        ),
        ("def f():\n    run_privileged(['sudo'], timeout=1)\n", False),
        ("from subprocess import TimeoutExpired\n", False),
    ],
)
def test_the_spawn_guard_refuses_what_it_claims_to(tmp_path, source, refused):
    """The guard below only ever sees a clean package, so without this its
    refusals could all break and it would still pass. Each shape here is one
    it promises to refuse -- or a legitimate one it must accept."""
    path = tmp_path / "module.py"
    path.write_text(source, encoding="utf-8")
    offenders, _ = _spawn_offenders(path)
    assert bool(offenders) is refused, offenders


def test_every_spawn_site_passes_the_clean_env():
    """#172: the C locale lives in get_clean_env(), so "every child runs in C"
    holds only while every spawn site passes that env -- or a name every
    binding in its scope sets to it, like packages' copy that re-pins LC_ALL, or a
    constant that holds a PATH and the C locale and nothing else (the shell's). A
    hand-built env, or a dropped env=, silently puts that command back in the
    host's language (and drops the PyInstaller library-path strip with it).
    Before this test, mutating raid_storage, fail2ban, systemd, snmp,
    permissions, logs or ceph that way left the whole suite green.
    run_privileged with no env= is fine: it defaults to get_clean_env(). The
    shapes it refuses are pinned by the test above. Out of scope: the two
    os.popen calls in cpu.py/network.py, constant macOS-only dev paths that
    cannot take an env."""
    package = pathlib.Path(inspect.getfile(get_clean_env)).parent
    offenders, checked = [], 0
    for path in sorted(package.rglob("*.py")):  # the shell too
        if path.name == "subprocess_utils.py":
            continue
        found, count = _spawn_offenders(path)
        offenders += found
        checked += count
    assert offenders == [], offenders
    # Not vacuous: 30 spawn sites when this test was written, 29 since the
    # mysql collector moved from the `mysql` CLI to PyMySQL. A lower count
    # means sites went missing from the walk, not that the agent spawns less.
    assert checked >= 29, checked


def test_clean_env_pins_every_child_to_the_c_locale(monkeypatch):
    """#172: children used to inherit the host's language, so the same disk's
    smartctl `User Capacity` read "500,107,862,016 bytes" or
    "500.107.862.016 bytes" depending on LANG, and a pre-2.0 zpool wrote
    "45,67% done", which the zfs parser reads as 67.

    The literal "C", not the constant: "C.UTF-8" looks equivalent and is not.
    gettext still honours LANGUAGE under C.UTF-8, so a LANGUAGE=fr host would
    keep translated sudo messages, and C.UTF-8 does not exist on CentOS 7.
    LANGUAGE itself goes too: Python's gettext module reads it BEFORE LC_ALL,
    even under C, and `pro` is a Python child that translates."""
    monkeypatch.setenv("LANG", "de_DE.UTF-8")
    monkeypatch.setenv("LC_ALL", "fr_FR.UTF-8")
    monkeypatch.setenv("LANGUAGE", "fr")
    env = get_clean_env()
    assert env["LC_ALL"] == "C"
    assert "LANGUAGE" not in env
    # A copy: the agent's own locale, and its own environment, are untouched.
    assert os.environ["LC_ALL"] == "fr_FR.UTF-8"


def test_clean_env_adds_the_pin_when_the_host_sets_only_lang(monkeypatch):
    """The shape systemd actually hands the agent (#172): LANG, and possibly a
    single LC_* category, from /etc/locale.conf -- and no LC_ALL. The pin has
    to be ADDED there, not only substituted for an LC_ALL the host already
    set: LC_ALL is what outranks LANG and LC_NUMERIC in the child, so a helper
    that only rewrote an existing LC_ALL would leave smartctl and zpool in the
    host's language on exactly the hosts the issue is about."""
    monkeypatch.delenv("LC_ALL", raising=False)
    monkeypatch.setenv("LANG", "de_DE.UTF-8")
    monkeypatch.setenv("LC_NUMERIC", "de_DE.UTF-8")
    env = get_clean_env()
    assert env["LC_ALL"] == "C"
    assert "LC_ALL" not in os.environ


def test_clean_env_strips_every_bundled_library_path(monkeypatch):
    """The PyInstaller sanitization still runs next to the pin. Each of these
    points a child (sudo, smartctl, mdadm) at the bundle's own libraries;
    only LD_LIBRARY_PATH was asserted before, and only through run_privileged.
    Everything else passes through untouched -- a child still needs the
    agent's PATH to find its tools."""
    bundled = (
        "LD_LIBRARY_PATH",
        "LD_PRELOAD",
        "LIBPATH",
        "DYLD_LIBRARY_PATH",
        "DYLD_FALLBACK_LIBRARY_PATH",
    )
    for var in bundled:
        monkeypatch.setenv(var, "/opt/fivenines/_internal")
    monkeypatch.setenv("FIVENINES_TEST_PASSTHROUGH", "kept")
    env = get_clean_env()
    for var in bundled:
        assert var not in env, var
    assert env["FIVENINES_TEST_PASSTHROUGH"] == "kept"
    assert env["LC_ALL"] == "C"


def test_returns_the_completed_process_on_the_normal_path():
    # sys.executable, not /bin/echo: the Windows job runs this whole suite.
    result = run_privileged(
        [sys.executable, "-c", "print('hello')"],
        timeout=30,
        stdout=subprocess.PIPE,
        text=True,
    )
    assert result.returncode == 0
    assert result.stdout.strip() == "hello"


def test_supplies_a_clean_env_by_default(monkeypatch):
    """Callers must not have to remember: a PyInstaller LD_LIBRARY_PATH leaking
    into a sudo child is the documented breaker for every sudo collector."""
    seen = {}

    def fake_run(cmd, **kwargs):
        seen.update(kwargs)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setenv("LD_LIBRARY_PATH", "/opt/fivenines/_internal")
    run_privileged(["sudo", "-n", "wg", "show", "all", "dump"], timeout=3)
    assert "LD_LIBRARY_PATH" not in seen["env"]
    # smartctl runs behind sudo: the pinned locale has to be in the env sudo
    # gets (its default env_check list carries LC_* across env_reset).
    assert seen["env"]["LC_ALL"] == "C"
    assert seen["timeout"] == 3


def test_an_explicit_env_is_not_overwritten(monkeypatch):
    seen = {}

    def fake_run(cmd, **kwargs):
        seen.update(kwargs)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(subprocess, "run", fake_run)
    run_privileged(["sudo", "-n", "true"], timeout=1, env={"PATH": "/usr/bin"})
    assert seen["env"] == {"PATH": "/usr/bin"}


def test_a_normal_timeout_still_reaches_the_caller(monkeypatch):
    """A killable child times out the ordinary way; the caller's existing
    TimeoutExpired handling must keep working unchanged."""

    def fake_run(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])

    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(subprocess.TimeoutExpired):
        run_privileged(["sudo", "-n", "true"], timeout=1)


def test_other_exceptions_are_re_raised_on_the_callers_thread(monkeypatch):
    """A worker thread that swallowed OSError would turn "sudo is not
    installed" into a silent success."""

    def fake_run(cmd, **kwargs):
        raise FileNotFoundError(2, "No such file or directory: 'sudo'")

    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(FileNotFoundError):
        run_privileged(["sudo", "-n", "true"], timeout=1)


def test_an_unkillable_child_is_abandoned_instead_of_blocking(monkeypatch):
    """THE reason this helper exists.

    The stand-in models a wedged sudo: `subprocess.run` does not return when
    its own timeout expires, because the root-owned child cannot be killed.
    The caller must still be freed, and must see the timeout it was promised.
    """
    released = threading.Event()

    def wedged_run(cmd, **kwargs):
        released.wait(30)  # far past the caller's deadline
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(subprocess, "run", wedged_run)
    started = time.monotonic()
    try:
        with pytest.raises(subprocess.TimeoutExpired):
            run_privileged(["sudo", "-n", "wg", "show", "all", "dump"], timeout=1)
        waited = time.monotonic() - started
        # timeout + the 2s abandon grace, not the 30s the child would take.
        assert waited < 10
    finally:
        released.set()


def test_the_abandon_line_names_a_bytes_argv_word(monkeypatch):
    """fail2ban passes a jail name as bytes: the line naming an abandoned
    command must not raise on it (a TypeError there would replace the
    promised TimeoutExpired)."""
    import fivenines_agent.subprocess_utils as subprocess_utils

    released = threading.Event()

    def wedged_run(cmd, **kwargs):
        released.wait(30)
        return subprocess.CompletedProcess(cmd, 0)

    logged = []
    monkeypatch.setattr(subprocess, "run", wedged_run)
    monkeypatch.setattr(subprocess_utils, "_ABANDON_GRACE", 0.05)
    monkeypatch.setattr(subprocess_utils, "log", lambda *args: logged.append(args))
    try:
        with pytest.raises(subprocess.TimeoutExpired):
            run_privileged(["sudo", "status", b"jail\xe9", b"x"], timeout=0.05)
    finally:
        released.set()
    assert logged[0][0].startswith(
        "run_privileged: abandoning 'sudo status jail\ufffd'"
    )


def test_a_command_finishing_just_past_its_own_timeout_is_not_abandoned(monkeypatch):
    """The caller waits the command's timeout PLUS the abandon grace: a
    killable child whose teardown runs a moment past its own timeout returns
    normally instead of being reported as a wedged, abandoned sudo."""

    def slow_teardown_run(cmd, **kwargs):
        time.sleep(kwargs["timeout"] + 0.3)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(subprocess, "run", slow_teardown_run)
    result = run_privileged(["sudo", "-n", "true"], timeout=1)
    assert result.returncode == 0


def test_the_abandoned_worker_is_a_daemon(monkeypatch):
    """An abandoned worker must never keep the process alive at shutdown: the
    agent has to be able to exit while a wedged sudo is still out there."""
    import fivenines_agent.subprocess_utils as subprocess_utils

    released = threading.Event()
    captured = {}
    real_thread = threading.Thread

    def recording_thread(*args, **kwargs):
        thread = real_thread(*args, **kwargs)
        captured["thread"] = thread
        return thread

    def wedged_run(cmd, **kwargs):
        released.wait(30)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(subprocess, "run", wedged_run)
    monkeypatch.setattr(subprocess_utils, "_ABANDON_GRACE", 0.05)
    monkeypatch.setattr(threading, "Thread", recording_thread)
    try:
        with pytest.raises(subprocess.TimeoutExpired):
            run_privileged(["sudo", "-n", "true"], timeout=0.05)
        assert captured["thread"].daemon is True
        assert captured["thread"].is_alive()
    finally:
        released.set()


# Value: protects=a sudo command that outlives its timeout and then ends within
# the abandon grace reaches the caller as the TimeoutExpired it was promised
# (#420: smartctl's read_error timeout, mdadm's timeout handling);
# fails_when=run_privileged lets the PermissionError of the failed kill out;
# why_new=every other test replaces subprocess.run, so the kill CPython makes
# after a timeout never ran; seam=Popen.kill raises EPERM as for a root-owned
# sudo child, the real subprocess.run and a real child otherwise;
# no_claim=that a real sudo child refuses the kill (that needs root).
def test_a_child_ending_inside_the_grace_after_a_refused_kill_times_out(
    monkeypatch,
):
    def refused_kill(self):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(subprocess.Popen, "kill", refused_kill)
    started = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired) as exc_info:
        run_privileged(
            [sys.executable, "-c", "import time; time.sleep(1)"],
            timeout=0.2,
            stdout=subprocess.PIPE,
        )
    # The command's own timeout, as subprocess.run reported it, and the child
    # was waited for (within the grace), not abandoned.
    assert exc_info.value.timeout == 0.2
    # gstack-timing-ok: waited within the 2s abandon grace is the contract (not abandoned)
    assert time.monotonic() - started < 0.2 + 2
    assert exc_info.value.__suppress_context__


def test_a_permission_error_without_a_timeout_is_not_a_timeout(monkeypatch):
    """Only the failed kill after a timeout is converted: sudo itself not
    executable, say, stays the PermissionError it is."""

    def fake_run(cmd, **kwargs):
        raise PermissionError(13, "Permission denied: 'sudo'")

    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(PermissionError):
        run_privileged(["sudo", "-n", "true"], timeout=1)


def test_a_permission_error_raised_while_handling_another_error_stays(monkeypatch):
    def fake_run(cmd, **kwargs):
        try:
            raise ValueError("first")
        except ValueError:
            raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(PermissionError):
        run_privileged(["sudo", "-n", "true"], timeout=1)


# --- #212: the UTF-8 locale for the programs that need it -------------------


@pytest.mark.parametrize(
    "argv, locale",
    [
        (["sudo", "-n", "fail2ban-client", "status"], "C.UTF-8"),
        (["/usr/bin/sudo", "-n", "/usr/bin/fail2ban-client", "status"], "C.UTF-8"),
        (["fail2ban-client", "status"], "C.UTF-8"),
        (["sudo", "-n", "smartctl", "-i", "/dev/sda"], "C"),
        (["sudo", "-n", "-l", "fail2ban-client", "status"], "C.UTF-8"),
        (["sudo", "-n", "-v"], "C"),
        (["sudo"], "C"),
        ([], "C"),
        (["systemctl", "show"], "C"),
        # An option's argument is not the program: `-u root` runs
        # fail2ban-client, and `-u fail2ban-client` names a user.
        (["sudo", "-n", "-u", "root", "fail2ban-client", "status"], "C.UTF-8"),
        (["sudo", "-nu", "root", "fail2ban-client", "status"], "C.UTF-8"),
        (["sudo", "-uroot", "fail2ban-client", "status"], "C.UTF-8"),
        (["sudo", "-u", "fail2ban-client", "smartctl"], "C"),
        (["sudo", "--user", "root", "fail2ban-client", "status"], "C.UTF-8"),
        (["sudo", "--user=root", "fail2ban-client", "status"], "C.UTF-8"),
        (["sudo", "--preserve-env", "fail2ban-client", "status"], "C.UTF-8"),
        (["sudo", "-n", "--", "fail2ban-client", "status"], "C.UTF-8"),
        (["sudo", "-n", "PYTHONUTF8=1", "fail2ban-client", "status"], "C.UTF-8"),
        # sudo reads assignments among its options, and none after `--`.
        (["sudo", "-n", "FOO=bar", "-u", "root", "fail2ban-client"], "C.UTF-8"),
        (["sudo", "--", "FOO=bar", "fail2ban-client"], "C"),
        (["sudo", "-a", "bsdauth", "fail2ban-client", "status"], "C.UTF-8"),
        # -h takes the next plain word as its host, as sudo's parser does.
        (["sudo", "-h", "fail2ban-client"], "C"),
        (["sudo", "-n", "-h", "localhost", "fail2ban-client", "status"], "C.UTF-8"),
        (["sudo", "-nh", "localhost", "fail2ban-client"], "C.UTF-8"),
        (["sudo", "-h", "-n", "fail2ban-client"], "C.UTF-8"),
        (["sudo", "-h", "LC_ALL=C", "fail2ban-client"], "C.UTF-8"),
        (["sudo", "-h", b"host", "fail2ban-client"], "C"),
        (["sudo", "-h"], "C"),
        (["sudo", "-hhost", "fail2ban-client"], "C.UTF-8"),
        (["sudo", "-n", "-u"], "C"),
        (["sudo", "-n", b"fail2ban-client"], "C"),
        ([b"sudo", "fail2ban-client"], "C"),
        ([b"fail2ban-client"], "C"),
    ],
)
def test_clean_env_for_picks_the_locale_by_program(monkeypatch, argv, locale):
    from fivenines_agent.subprocess_utils import clean_env_for

    monkeypatch.setenv("LANGUAGE", "fr")
    monkeypatch.setenv("LD_LIBRARY_PATH", "/opt/fivenines/_internal")
    env = clean_env_for(argv)
    assert env["LC_ALL"] == locale
    assert "LANGUAGE" not in env
    assert "LD_LIBRARY_PATH" not in env


def test_run_privileged_defaults_to_the_programs_locale(monkeypatch):
    seen = []

    def fake_run(cmd, **kwargs):
        seen.append(kwargs["env"]["LC_ALL"])
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(subprocess, "run", fake_run)
    run_privileged(["sudo", "-n", "fail2ban-client", "status"], timeout=1)
    run_privileged(["sudo", "-n", "mdadm", "--detail", "/dev/md0"], timeout=1)
    assert seen == ["C.UTF-8", "C"]


def test_only_the_listed_programs_get_the_utf8_locale():
    """Every other child keeps C (#172: CentOS 7 has no C.UTF-8, and C is
    what the parsers were measured against)."""
    from fivenines_agent.subprocess_utils import UTF8_PROGRAMS

    assert UTF8_PROGRAMS == frozenset({"fail2ban-client"})
    assert get_clean_env()["LC_ALL"] == "C"
    assert get_clean_env(utf8=True)["LC_ALL"] == "C.UTF-8"
