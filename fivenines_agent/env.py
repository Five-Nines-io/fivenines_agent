import os
import platform

try:
    import grp
    import pwd
except ImportError:  # pragma: no cover - Windows has no pwd/grp modules
    grp = None  # type: ignore[assignment]
    pwd = None  # type: ignore[assignment]

from fivenines_agent.cli import get_args


def os_family():
    """Return the OS family: 'windows', 'linux', 'darwin', etc."""
    return platform.system().lower()


def is_windows():
    """True when the agent is running on Windows."""
    return os_family() == 'windows'


def api_url():
  return os.environ.get('API_URL', 'api.fivenines.io')

def remote_shell_domain():
  """The domain a remote shell relay must be under (remote_shell.py). Read from
  the agent's environment (its .env too, which its account can write), never
  from the server."""
  return os.environ.get('REMOTE_SHELL_DOMAIN', 'fivenines.io')

def log_lines_domain():
  """The domain that the address of the journal's lines must be under
  (log_lines.py). Read as the one above, never from the server."""
  return os.environ.get('LOG_LINES_DOMAIN', 'fivenines.io')

def config_dir():
  env_dir = os.environ.get('CONFIG_DIR')
  if env_dir:
    return env_dir
  if is_windows():
    program_data = os.environ.get('ProgramData', r'C:\ProgramData')
    return os.path.join(program_data, 'fivenines_agent')
  return '/etc/fivenines_agent'

def env_file():
  return os.path.join(config_dir(), '.env')

def restrict_to_owner(fd):
  """Best-effort owner-only (0600) mode on an ALREADY-OPEN fd.

  Called on the temp file of every config-dir state write
  (state_file.replace_file, which suppresses its OSError: the temp file is
  created 0600 already, so this only restores an owner bit an exotic umask
  took away) and on agent.lock, which is opened in place and may predate
  the mode rule.

  It has to be guarded, because os.fchmod is Unix-only and does not exist at
  all on Windows. Calling it unguarded raised AttributeError from inside the
  write path -- AFTER the O_TRUNC open had already emptied the file and BEFORE
  the write -- so on Windows a token swap left an EMPTY TOKEN behind and the
  agent lost its credential on the next restart. Skipping it there is correct
  and not a compromise: Windows file security is ACL-based (POSIX modes are not
  enforced), and the MSI provisions the config dir with util:PermissionEx for
  Administrators + SYSTEM + the service account only.
  """
  if hasattr(os, 'fchmod'):
    os.fchmod(fd, 0o600)

def dry_run():
  # Check environment variable first
  if os.environ.get('DRY_RUN') == 'true':
    return True
  # Check parsed args
  args = get_args()
  return args is not None and args.dry_run

def log_level():
  if dry_run():
    return 'debug'
  else:
    return os.environ.get('LOG_LEVEL', 'info')


def _windows_user_context(cfg_dir):
    """User context on Windows, where pwd/grp/uid are unavailable."""
    import getpass

    from fivenines_agent.debug import log

    home_dir = os.path.expanduser("~")
    try:
        username = getpass.getuser()
    except Exception:
        username = os.environ.get("USERNAME", "unknown")
    try:
        import ctypes

        is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception as e:
        log(f"Could not determine Windows admin status: {e}", "error")
        is_admin = False
    return {
        "username": username,
        "is_admin": is_admin,
        "is_root": is_admin,
        "is_user_install": cfg_dir.startswith(home_dir),
        "config_dir": cfg_dir,
        "home_dir": home_dir,
        "os_family": "windows",
    }


def _group_name(gid):
    """The group's name, or its number: one without a name must not hide the
    names of the others."""
    try:
        return grp.getgrgid(gid).gr_name  # type: ignore[union-attr]
    except Exception:
        return str(gid)


def get_user_context(cfg_dir):
    """Get information about the user running the agent."""
    from fivenines_agent.debug import log

    if is_windows():
        return _windows_user_context(cfg_dir)

    try:
        uid = os.getuid()
        euid = os.geteuid()
        gid = os.getgid()

        try:
            username = pwd.getpwuid(uid).pw_name  # type: ignore[union-attr]
        except KeyError:
            username = str(uid)

        try:
            groupname = grp.getgrgid(gid).gr_name  # type: ignore[union-attr]
        except KeyError:
            groupname = str(gid)

        groups = [_group_name(g) for g in os.getgroups()]

        is_user_install = cfg_dir.startswith(os.path.expanduser("~"))

        return {
            "username": username,
            "uid": uid,
            "euid": euid,
            "gid": gid,
            "groupname": groupname,
            "groups": groups,
            "is_root": uid == 0,
            "is_user_install": is_user_install,
            "config_dir": cfg_dir,
            "home_dir": os.path.expanduser("~"),
        }
    except Exception as e:
        log(f"Error getting user context: {e}", "error")
        return {
            "username": "unknown",
            "is_root": False,
            "is_user_install": False,
        }
