"""The remote shell, the agent's part: what the collection loop sees of it.

A person opens a shell from the browser with a passkey. A relay carries the
encrypted bytes, and the root side (`fivenines-shell`, a program of its own
that root turned on) checks the signature and holds the terminal. The agent
stands between the two with no right of its own: it keeps one idle WebSocket
to the relay (the line, remote_shell_relay.py), and reports how things stand
under `remote_shell` in /collect. It decides nothing.

The shell can never harm the monitoring:

- everything that waits (the root side's socket, DNS, the relay) runs on one
  daemon thread with an asyncio loop of its own. The collection loop and the
  synchronizer only read or replace a reference, so neither ever waits for it;
- that thread exists only where root created /etc/fivenines_shell. Anywhere
  else the shell costs one stat per tick, and neither asyncio nor websockets
  is imported;
- an error on that thread ends there: it is logged and the thread starts over
  a minute later.

What the server can say is `config["remote_shell"]`, read member by member
(read_settings) and never spread into arguments: an address, a token, the ids
(UUIDs, checked) of the sessions asked for. None becomes a command or a path.

This module imports neither asyncio nor websockets.
"""

import json
import os
import re
import threading
import time
from typing import NamedTuple

from fivenines_agent.debug import log
from fivenines_agent.env import os_family, remote_shell_domain
from fivenines_agent.scrub import log_safe, scrub_str

# What root made for the shell. Its presence starts the thread.
CONFIG_PATH = "/etc/fivenines_shell"
KEYS_PATH = CONFIG_PATH + "/authorized_keys"
OFF_PATH = CONFIG_PATH + "/off"
# The root side's sockets: the listener, and one for each open session.
SOCKET_PATH = "/run/fivenines-shell/shell.sock"
SESSIONS_PATH = "/run/fivenines-shell/sessions"

SYSTEMD_PATH = "/run/systemd/system"
CONTAINER_PATHS = ("/run/systemd/container", "/.dockerenv", "/run/.containerenv")
# The one link a system installation keeps on the live release.
LAUNCHER_PATH = "/opt/fivenines/fivenines_agent"

# Groups whose members are root already, with or without the shell.
ROOT_GROUPS = frozenset(("docker", "libvirt", "lxd", "disk"))

# How long the thread rests after an error before it starts over.
RESTART_WAIT = 60

KEYS_MAX_BYTES = 65536
MAX_KEYS = 50
NAME_MAX = 253
LABEL_MAX = 64

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DNS_NAME = re.compile(rf"{_LABEL}(?:\.{_LABEL})*")
_HOST = re.compile(r"([a-z0-9.-]{1,253})(?::([1-9][0-9]{0,4}))?")
_TOKEN = re.compile(r"[A-Za-z0-9._-]{1,4096}")
_REASON = re.compile(r"[a-z0-9_]{1,64}")
_KEY_HASH = re.compile(r"[A-Za-z0-9_-]{43}")
SESSION_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")

DEFAULT_DOMAIN = "fivenines.io"
# After one of our names: room for others beside it.
ANOTHER = r"(?:-[a-z0-9-]{0,56}[a-z0-9])?"
_OUR_RELAYS = rf"relay{ANOTHER}"

# How many ids of one configuration are looked at.
MAX_OPEN = 10


class Settings(NamedTuple):
    """What the server asked for, once checked."""

    host: str
    port: int
    token: str
    # The sessions that wait for this machine. The line brings the same ids,
    # sooner: a dead line only delays the opening.
    open: tuple[str, ...] = ()

    def __repr__(self):
        return f"Settings({self.host}:{self.port})"  # never the token


class Refused(ValueError):
    """A value that is not what the contract says. Its message never quotes it."""


def read_host(value, what, scheme, path, ours, domain):
    """(host, port) of an address that the server gives, which is *scheme*, one
    of the names allowed under *domain*, and *path*, nothing else.

    On our domain those are the ones that *ours* matches, not any name: a
    forgotten one, with a certificate that is valid, must not be enough to
    receive a token. So the server cannot name a host of its choice either.
    What a name answers is up to whoever holds it in DNS: a private address gets
    a TLS hello from here, and never the token, which waits for the certificate.

    The agent's environment can name another domain instead: the host may then be
    any name under it, or that very name, and have a port. It is a setting, not
    a barrier: the agent's own account can write it (.env).
    """
    if not isinstance(value, str):
        raise Refused(f"{what} is not a string")
    match = None
    if value.startswith(scheme) and value.endswith(path):
        match = _HOST.fullmatch(value[len(scheme) : len(value) - len(path)])
    if match is None or _DNS_NAME.fullmatch(match[1]) is None:
        raise Refused(f"{what} is not {scheme} and a DNS name{path and ' and '}{path}")
    host, port = match[1], int(match[2] or 443)
    own = domain != DEFAULT_DOMAIN
    if own:
        allowed = host == domain or host.endswith("." + domain)
    else:
        allowed = re.fullmatch(rf"(?:{ours})\.fivenines\.io", host) is not None
    if not allowed:
        raise Refused(f"{what} is not a name this machine allows")
    if port > 65535 or (match[2] and not own):
        raise Refused(f"{what} names a port")
    return host, port


def read_relay(value, domain):
    """(host, port) of a relay's address: relay.fivenines.io or
    relay-<something>. REMOTE_SHELL_DOMAIN names another domain."""
    return read_host(value, "relay", "wss://", "", _OUR_RELAYS, domain)


def read_settings(section, domain):
    """The Settings of `config["remote_shell"]`, None when the server sent none.
    Raises Refused on anything the contract does not say."""
    if section is None:
        return None
    if not isinstance(section, dict):
        raise Refused("not an object")
    host, port = read_relay(section.get("relay"), domain)
    token = section.get("token")
    if not isinstance(token, str) or _TOKEN.fullmatch(token) is None:
        raise Refused("token is not a token")
    asked = section.get("open", [])
    if not isinstance(asked, list):
        raise Refused("open is not a list")
    asked = asked[:MAX_OPEN]
    if not all(isinstance(i, str) and SESSION_ID.fullmatch(i) for i in asked):
        raise Refused("open holds something else than ids")
    return Settings(host, port, token, tuple(asked))


def read_answer(content):
    """The root side's report (bytes of JSON), with only the members the server
    knows, each checked for type and size. Raises Refused otherwise."""
    try:
        answer = json.loads(content.decode("utf-8"))
    except (ValueError, RecursionError):
        raise Refused("not JSON") from None
    if not isinstance(answer, dict):
        raise Refused("not an object")
    state, reason = answer.get("state"), answer.get("reason")
    if reason is not None and not (
        isinstance(reason, str) and _REASON.fullmatch(reason)
    ):
        raise Refused("reason")
    if state in ("off", "unsupported"):
        return {"state": state, "reason": reason}
    if state != "ready":
        raise Refused("state")
    return {
        "state": state,
        "reason": reason,
        "protocol": _count(answer.get("protocol"), "protocol"),
        "name": _text(answer.get("name"), NAME_MAX, "name"),
        "keys": _keys(answer.get("keys")),
        "limits": _limits(answer.get("limits")),
    }


def _count(value, what):
    if type(value) is not int or not 0 <= value <= 1_000_000:
        raise Refused(what)
    return value


def _text(value, most, what):
    if not isinstance(value, str) or not value or len(value) > most:
        raise Refused(what)
    return scrub_str(value, most)


def _keys(value):
    if not isinstance(value, list) or len(value) > MAX_KEYS:
        raise Refused("keys")
    keys = []
    for key in value:
        if not isinstance(key, dict) or type(key.get("sudo")) is not bool:
            raise Refused("keys")
        fingerprint = _text(key.get("hash"), 43, "keys")
        if _KEY_HASH.fullmatch(fingerprint) is None:
            raise Refused("keys")
        label = _text(key.get("label"), LABEL_MAX, "keys")
        keys.append({"hash": fingerprint, "label": label, "sudo": key["sudo"]})
    return keys


def _limits(value):
    if not isinstance(value, dict):
        raise Refused("limits")
    names = ("max_minutes", "idle_minutes", "max_sessions")
    return {name: _count(value.get(name), "limits") for name in names}


def answer_alone():
    """The report when nothing listens on the root side's socket. Raises OSError
    when a file that is there cannot be read: unknown, not "no key"."""
    if not _has_a_key():
        return {"state": "off", "reason": "no_key"}
    if _exists(OFF_PATH):
        return {"state": "off", "reason": "turned_off"}
    return {"state": "off", "reason": "not_listening"}


def _has_a_key():
    try:
        with open(KEYS_PATH, "rb") as f:
            return bool(f.read(KEYS_MAX_BYTES).strip())
    except (FileNotFoundError, NotADirectoryError):
        return False


def _exists(path):
    """os.path.exists, but a path that cannot be looked at raises."""
    try:
        os.stat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    return True


def unsupported_reason(user_install):
    """Why this machine cannot have the shell, None when it can."""
    if user_install:
        return "user_install"
    if any(os.path.exists(path) for path in CONTAINER_PATHS):
        return "container"
    if not os.path.isdir(SYSTEMD_PATH):
        return "init_system"
    if not os.path.exists(LAUNCHER_PATH):
        return "not_installed"
    # Not at the top: Windows loads nothing of the shell, and never comes here.
    from fivenines_agent.shell import systems

    if systems.unsupported(systems.OS_RELEASE, systems.CGROUPS, systems.PVEVERSION):
        return "system"
    return None


def session_ids():
    """The sessions the root side holds: one socket for each. None when that
    cannot be told."""
    try:
        names = os.listdir(SESSIONS_PATH)
    except (FileNotFoundError, NotADirectoryError):
        return []
    except OSError:
        return None
    ids = [name[: -len(".sock")] for name in names if name.endswith(".sock")]
    return [i for i in ids if SESSION_ID.fullmatch(i)]


def is_root_already(context):
    """Whether the agent's account is root without the shell (get_user_context)."""
    groups = [context.get("groupname"), *context.get("groups", [])]
    return bool(context.get("is_root")) or not ROOT_GROUPS.isdisjoint(groups)


class LineState(NamedTuple):
    """The line, as the report shows it. `since` is on the monotonic clock."""

    state: str
    since: float
    error: str | None = None


class RemoteShell:
    """The shell as the agent holds it. Every method returns at once."""

    # The thread's Worker (remote_shell_relay), once its loop runs.
    worker = None

    def __init__(self, user_context, stopping=lambda: False):
        # Whether the agent is stopping: a new session is then left to the next.
        self.stopping = stopping
        self.domain = remote_shell_domain()
        self.unsupported = unsupported_reason(user_context.get("is_user_install"))
        self.is_root = is_root_already(user_context)
        # Written by the synchronizer (configure), read by the thread.
        self.settings = None
        self.configs = 0  # how many configurations came
        # Written by the thread, read by the collection loop (report).
        self.answer = None  # the root side's report; None: not known
        self.sessions = 0
        self.line = LineState("off", time.monotonic())
        self._thread = None
        self._refusal = None
        self.start()

    def start(self):
        """Start the thread, once, where root set the shell up. At the agent's
        start, then on the collection loop only."""
        if self._thread is not None or self.unsupported:
            return
        if not os.path.exists(CONFIG_PATH):
            return
        thread = threading.Thread(target=self._run, name="remote-shell", daemon=True)
        try:
            thread.start()
        except RuntimeError as e:  # no room for a thread: the next tick tries
            log(f"Remote shell: thread not started: {log_safe(e)}", "error")
            return
        self._thread = thread

    def configure(self, config):
        """The server's newest configuration, as soon as its answer is read. On
        the thread that read it, under the synchronizer's lock: nothing here
        waits, and what is to be logged is returned."""
        settings, refusal = None, None
        try:
            settings = read_settings(config.get("remote_shell"), self.domain)
        except Refused as e:
            refusal = str(e)
        said, self._refusal = self._refusal, refusal
        self.settings = settings
        self.configs += 1
        worker = self.worker
        if worker is not None:
            worker.wake()
        if refusal and refusal != said:
            return f"Remote shell: configuration refused: {refusal}"
        return None

    def report(self):
        """`remote_shell` in /collect. None: could not be read."""
        if self.unsupported:
            return {"state": "unsupported", "reason": self.unsupported}
        self.start()
        if self._thread is None:
            if os.path.exists(CONFIG_PATH):
                return None  # set up, and no room for the thread that asks
            return {"state": "off", "reason": "no_key"}
        answer = self.answer
        if answer is None or answer["state"] != "ready":
            return answer
        line = self.line
        return {
            **answer,
            "agent_is_root": self.is_root,
            "sessions": self.sessions,
            "line": {
                "state": line.state,
                "for_s": max(0, int(time.monotonic() - line.since)),
                "error": line.error,
            },
        }

    def _run(self):
        """The thread: the asyncio side, started over after an error."""
        said = None
        while True:
            try:
                # Here and not at the top: only a machine with the shell pays
                # for asyncio and websockets.
                from fivenines_agent import remote_shell_session

                remote_shell_session.run(self)
            except Exception as e:
                problem = f"{type(e).__name__}: {log_safe(e)}"
                level = "debug" if problem == said else "error"
                said = problem
                log(f"Remote shell: stopped, back in {RESTART_WAIT}s: {problem}", level)
            self.worker = None
            self.answer = None
            self.line = LineState("off", time.monotonic())
            time.sleep(RESTART_WAIT)


def make_remote_shell(user_context, stopping):
    """The agent's RemoteShell, None where the shell does not exist (anything
    but Linux) or could not be made: it must never stop the agent's start."""
    if os_family() != "linux":
        return None
    try:
        return RemoteShell(user_context, stopping)
    except Exception as e:
        log(f"Remote shell: not started: {type(e).__name__}: {log_safe(e)}", "error")
        return None
