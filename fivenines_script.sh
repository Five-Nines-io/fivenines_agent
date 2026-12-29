#!/bin/sh
# Fivenines Agent Boot Script for UNRAID

# Kill any existing instances
if pgrep -f "fivenines-agent-linux" > /dev/null; then
  echo "Killing existing fivenines agent instances"
  pkill -f "fivenines-agent-linux" 2>/dev/null || true
fi

# Detect architecture and set paths. The same architecture mapping as the
# installers' select_agent_binary (this script sources nothing), for the glibc
# builds only, since UNRAID is glibc: an architecture no release ships is
# refused, never handed the amd64 build (issue #170). Its 32-bit-userland
# check is not repeated: UNRAID ships a 64-bit x86_64 userland only, and the
# installer refuses anything else before this script is ever put in place.
CURRENT_ARCH=$(uname -m)
case "$CURRENT_ARCH" in
  x86_64)
    BINARY_NAME="fivenines-agent-linux-amd64"
    ;;
  aarch64)
    BINARY_NAME="fivenines-agent-linux-arm64"
    ;;
  *)
    echo "Error: unsupported architecture $CURRENT_ARCH (agent binaries are published for x86_64 and aarch64 only)"
    exit 1
    ;;
esac

AGENT_DIR="/boot/config/custom/fivenines_agent/${BINARY_NAME}"
AGENT_EXEC="${AGENT_DIR}/${BINARY_NAME}"
LOG_FILE="/var/log/fivenines-agent.log"

# Verify agent exists
if [ ! -f "$AGENT_EXEC" ]; then
  echo "Error: Agent executable not found at $AGENT_EXEC"
  exit 1
fi

# Create symlink for easy access
ln -sf "$AGENT_EXEC" /usr/local/bin/fivenines_agent

FLASH_DIR="/boot/config/custom/fivenines_agent"

mkdir -p /etc/fivenines_agent

# Create user if it doesn't exist
if ! id -u fivenines >/dev/null 2>&1; then
  useradd --system --user-group fivenines --shell /bin/false --create-home
fi

# Without a terminal of root's: a process of the fivenines account could
# otherwise push keystrokes into it (TIOCSTI) or read it, when this script
# runs from an administrator's shell (the installer runs it). setsid does not
# fork here (a command of a non-interactive shell is no process group
# leader).
# $1 is the whole command, run by /bin/sh as the account.
as_agent() {
  if command -v setsid > /dev/null 2>&1; then
    setsid su fivenines -s /bin/sh -c "$1" < /dev/null
  else
    su fivenines -s /bin/sh -c "$1" < /dev/null
  fi
}

# /etc is a ramdisk on UNRAID; the agent user must own the directory so the
# agent can persist MACHINE_ID (and the swapped per-host TOKEN) at runtime.
# While root writes the identity from flash into it, the directory is root's
# alone: root writes there by name, and a link the fivenines account left at
# one of those names would be followed (by the write, and by the chown that
# hands the file over). Each file is removed and created anew (noclobber:
# O_EXCL), then given to the account, and the directory given back last,
# however this script ends meanwhile. A file that could not be put there (a full
# ramdisk) ends it: an agent without its MACHINE_ID would make another one, which
# the read-back below would then write over the one on flash.
trap 'chown fivenines:fivenines /etc/fivenines_agent; chmod 750 /etc/fivenines_agent' EXIT
trap 'exit 1' INT TERM HUP
chown 0:0 /etc/fivenines_agent
chmod 700 /etc/fivenines_agent
for f in TOKEN MACHINE_ID; do
  # MACHINE_ID is restored from flash so a reboot does not look like a
  # brand-new machine to the backend (which would enroll a duplicate host on
  # enrollment-token installs).
  if [ -f "$FLASH_DIR/$f" ]; then
    rm -f "/etc/fivenines_agent/$f"
    if ! (set -C && umask 077 && cat "$FLASH_DIR/$f" > "/etc/fivenines_agent/$f") \
      || ! chown fivenines:fivenines "/etc/fivenines_agent/$f" \
      || ! chmod 600 "/etc/fivenines_agent/$f"; then
      rm -f "/etc/fivenines_agent/$f"
      said="Error: $FLASH_DIR/$f could not be put in /etc/fivenines_agent (is its file system full?): the agent was not started"
      echo "$said"
      # At boot nobody reads this script's output.
      logger -t fivenines "$said" 2> /dev/null
      exit 1
    fi
  elif [ -L "/etc/fivenines_agent/$f" ] \
    || { [ -e "/etc/fivenines_agent/$f" ] && [ ! -f "/etc/fivenines_agent/$f" ]; }; then
    # Nothing on flash yet (a re-run before the read-back below copied it):
    # a regular file the agent wrote is its identity and stays; anything
    # else at that name is removed, never followed.
    rm -f "/etc/fivenines_agent/$f"
  fi
done
# A server of your own (fivenines_setup.sh --server): its address, and its
# authority's certificate file, before the agent starts, or it would send its
# token to fivenines.io. Only what the installer recorded: a .env on flash is
# otherwise the operator's own business.
if grep -q '^server=' "$FLASH_DIR/updater.conf" 2> /dev/null; then
  if [ -f "$FLASH_DIR/fivenines_server_ca.crt" ]; then
    cp "$FLASH_DIR/fivenines_server_ca.crt" /etc/fivenines_server_ca.crt
    chmod 644 /etc/fivenines_server_ca.crt
  fi
  rm -rf /etc/fivenines_agent/.env
  if ! (set -C && umask 077 && cat "$FLASH_DIR/.env" > /etc/fivenines_agent/.env) \
    || ! chown fivenines:fivenines /etc/fivenines_agent/.env; then
    chown fivenines:fivenines /etc/fivenines_agent
    echo "Error: $FLASH_DIR/.env, which names this agent's server, could not be put in place: the agent was not started"
    exit 1
  fi
fi
chown fivenines:fivenines /etc/fivenines_agent
chmod 750 /etc/fivenines_agent
trap - EXIT INT TERM HUP

# Run the agent from its directory (so it can find its bundled libraries)
cd "$AGENT_DIR" || exit 1
as_agent "./${BINARY_NAME}" > $LOG_FILE 2>&1 &

# Copy the agent's runtime identity back to flash so it survives a reboot
# (/etc is wiped every boot). MACHINE_ID appears seconds after start, no
# network needed; TOKEN is rewritten once if an enrollment token is swapped
# for a per-host token. Bounded loop, not a daemon: with MACHINE_ID on flash,
# even a TOKEN swap missed after the window only causes a re-enrollment that
# the backend dedups onto the same host.
#
# The files are read AS the fivenines account, never by root: the directory
# is the account's, so a name in it can be a link to any file root can read,
# which root would copy to flash and, at the next boot, hand to the account.
# Only a regular file, at most 4096 bytes (a token or a machine id is far
# smaller), is copied. Each read is a session of the account (su), which the
# system logs, so the two are read again only once one of them has changed:
# root's stat, which follows no link, tells.
(
  tmp=$(mktemp) || exit 0
  i=0
  seen=""
  while [ "$i" -lt 40 ]; do
    sleep 15
    i=$((i + 1))
    now=$(stat -c '%n %i %s %Y %Z' /etc/fivenines_agent/MACHINE_ID /etc/fivenines_agent/TOKEN 2>/dev/null)
    if [ "$now" = "$seen" ]; then
      continue
    fi
    seen="$now"
    for f in MACHINE_ID TOKEN; do
      src="/etc/fivenines_agent/$f"
      dst="$FLASH_DIR/$f"
      if [ -L "$src" ] || [ ! -f "$src" ]; then
        continue
      fi
      # $src is one of two fixed paths, written into the command as is. One
      # that could not be read, or copied, is tried again at the next round.
      size=""
      if as_agent "[ -f $src ] && [ ! -L $src ] && head -c 4097 -- $src" > "$tmp" 2>/dev/null; then
        size=$(wc -c < "$tmp")
      fi
      case "$size" in
        "" | *[!0-9]*) seen="" ;;
        *)
          if [ "$size" -gt 0 ] && [ "$size" -le 4096 ] && ! cmp -s "$tmp" "$dst" 2>/dev/null; then
            cp "$tmp" "${dst}.tmp" && mv "${dst}.tmp" "$dst" || seen=""
          fi
          ;;
      esac
    done
  done
  rm -f "$tmp"
) > /dev/null 2>&1 &
