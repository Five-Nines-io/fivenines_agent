#!/bin/sh
# This script is used to uninstall the fivenines agent

# userdel, deluser, rc-update and the like live in the sbin directories,
# which a root shell reached through su without -, or a sudo that keeps the
# caller's PATH (sudo-rs reports no secure_path), may not search: each
# removal would then fail as "not found".
PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"
export PATH

# Check if running as root (use `id -u` for BusyBox/ash compatibility)
if [ "$(id -u)" -ne 0 ]; then
  echo "This script must be run as root"
  exit 1
fi

detect_system() {
  if command -v rc-service >/dev/null 2>&1 && [ -d "/etc/init.d" ]; then
    echo "openrc"
  elif command -v systemctl >/dev/null 2>&1 && [ -d "/etc/systemd/system" ]; then
    echo "systemd"
  else
    echo "unknown"
  fi
}

setup_lock_script() {
    cat << 'SETUP_LOCK_EOF'
lock_path=/etc/fivenines_setup.lock
if [ -d /run ]; then
    lock_path=/run/fivenines_setup.lock
fi
# A directory there would take the link inside it (ln -s DIR), and every run
# would believe it held the lock.
if [ -d "$lock_path" ] && [ ! -L "$lock_path" ]; then
    printf 'unknown %s\n' "$lock_path"
    exit 1
fi
lock_tries=0
while ! ln -s "$1" "$lock_path" 2> /dev/null; do
    lock_tries=$((lock_tries + 1))
    lock_pid=$(readlink "$lock_path" 2> /dev/null)
    case "$lock_pid" in
        "")
            # Released between the two: tried again, once.
            if [ "$lock_tries" -le 1 ] && [ ! -L "$lock_path" ]; then
                continue
            fi
            ;;
        *[!0-9]*) ;;
        *)
            if [ "$lock_tries" -le 1 ] && ! kill -0 "$lock_pid" 2> /dev/null \
                && ln -s "$1" "$lock_path.takeover" 2> /dev/null; then
                if [ "$(readlink "$lock_path" 2> /dev/null)" = "$lock_pid" ]; then
                    rm -f "$lock_path"
                fi
                rm -f "$lock_path.takeover"
                continue
            fi
            ;;
    esac
    printf '%s %s\n' "${lock_pid:-unknown}" "$lock_path"
    exit 1
done
# Made by this run, not inside a directory that appeared meanwhile.
if [ "$(readlink "$lock_path" 2> /dev/null)" != "$1" ]; then
    if [ -L "$lock_path/$1" ]; then
        rm -f "$lock_path/$1"
    fi
    printf 'unknown %s\n' "$lock_path"
    exit 1
fi
printf '%s\n' "$lock_path"
SETUP_LOCK_EOF
}

remove_selinux_modules() {
  # The agent's policy modules, the optional ones first: they require a type
  # of the main one, and semodule removes no module another one still needs
  # (#481). Each priority holds a module of its own; only the two the agent's
  # have been installed at are looked at: 400, semodule's default, and 100.
  # One of the same name at another priority is the administrator's own.
  # A semodule before 2.4 has no priorities, so it cannot give this list; it
  # holds no module of the agent's either, all installed with -X 100.
  if rsm_loaded=$(semodule --list-modules=full 2>&1); then
    :
  else
    rsm_status=$?
    echo "WARNING: the SELinux modules could not be listed, so none was removed (semodule --list-modules=full):"
    printf '%s\n' "${rsm_loaded:-exit status $rsm_status}" | sed 's/^/  /'
    return 0
  fi
  set --
  for rsm_name in fivenines_agent_docker fivenines_agent_libvirt fivenines_agent; do
    for rsm_priority in 400 100; do
      if [ "$(printf '%s\n' "$rsm_loaded" | grep -c "^ *$rsm_priority  *$rsm_name\( \|\$\)")" != 0 ]; then
        set -- "$@" -X "$rsm_priority" -r "$rsm_name"
      fi
    done
  done
  [ $# -gt 0 ] || return 0

  # All in one transaction: the policy is rebuilt once, seconds each time.
  semodule "$@" >/dev/null 2>&1 && return 0

  # Refused as a whole: remove what can be, and say what stays and why.
  while [ $# -gt 0 ]; do
    if rsm_error=$(semodule "$1" "$2" "$3" "$4" 2>&1); then
      :
    else
      rsm_status=$?
      echo "WARNING: the SELinux module $4 could not be removed (semodule $1 $2 $3 $4):"
      printf '%s\n' "${rsm_error:-exit status $rsm_status}" | sed 's/^/  /'
    fi
    shift 4
  done
  return 0
}

cleanup_selinux_contexts() {
  # Detect SELinux using getenforce (same as setup script)
  if command -v getenforce >/dev/null 2>&1; then
    selinux_mode=$(getenforce 2>/dev/null | tr '[:upper:]' '[:lower:]')
  elif command -v sestatus >/dev/null 2>&1; then
    selinux_mode=$(sestatus 2>/dev/null | awk -F: '/^Current mode:/ {gsub(/^[ \t]+|[ \t]+$/, "", $2); print tolower($2)}')
  else
    echo "SELinux is not installed on this system."
    return 0
  fi

  if [ -z "$selinux_mode" ] || [ "$selinux_mode" = "disabled" ]; then
    echo "SELinux status: Disabled"
    return 0
  fi

  echo "Cleaning up SELinux policy module and contexts..."

  if command -v semodule >/dev/null 2>&1; then
    remove_selinux_modules
  fi

  if command -v semanage >/dev/null 2>&1; then
    # Remove potential custom fcontext rules from older/manual installs.
    semanage fcontext -d "/opt/fivenines(/.*)?" 2>/dev/null || true
    semanage fcontext -d "/etc/fivenines_agent(/.*)?" 2>/dev/null || true
    semanage fcontext -d "/boot/config/custom/fivenines_agent(/.*)?" 2>/dev/null || true
    semanage fcontext -d "/var/log/fivenines-agent.log" 2>/dev/null || true
  fi

  if command -v restorecon >/dev/null 2>&1; then
    if [ -d /opt/fivenines ]; then restorecon -Rv /opt/fivenines 2>/dev/null || true; fi
    if [ -d /etc/fivenines_agent ]; then restorecon -Rv /etc/fivenines_agent 2>/dev/null || true; fi
    if [ -d /boot/config/custom/fivenines_agent ]; then restorecon -Rv /boot/config/custom/fivenines_agent 2>/dev/null || true; fi
    if [ -f /var/log/fivenines-agent.log ]; then restorecon -v /var/log/fivenines-agent.log 2>/dev/null || true; fi
    if [ -f /etc/systemd/system/fivenines-agent.service ]; then restorecon -v /etc/systemd/system/fivenines-agent.service 2>/dev/null || true; fi
    if [ -f /etc/init.d/fivenines-agent ]; then restorecon -v /etc/init.d/fivenines-agent 2>/dev/null || true; fi
  fi
}

# Remove $1 -- a file, a link or a directory tree, in a directory of root's
# alone -- without root ever walking a directory another account can change.
# rm -r walks a tree by name, and BusyBox's (Alpine) looks at each name before
# it opens it: in a directory the agent account owns (every release up to
# 1.24.6 gave it the whole install directory, and /etc/fivenines_agent is
# its), that account can swap a subdirectory for a link in between, and root
# then deletes what the link names. So a directory another account owns is
# emptied AS that account (it deletes only what it could delete anyway), and
# root then removes it if it is empty; root deletes a directory itself only
# when it is root's, writable by no one else (made so first), its entries
# removed the same way, one by one (or at once when find shows every entry
# below is root's and writable by no one else). Run as root. Returns non-zero,
# leaving what could not be removed, when $1 is still there: an owner with
# no name (no account to run as), no setsid, or entries its owner could not
# delete.
remove_as_owner() {
    rao_path="$1"
    if [ -L "$rao_path" ] || { [ -e "$rao_path" ] && [ ! -d "$rao_path" ]; }; then
        rm -f -- "$rao_path"
        return
    fi
    if [ ! -d "$rao_path" ]; then
        return 0
    fi
    rao_owner=$(stat -c '%U' -- "$rao_path" 2>/dev/null || true)
    case "$rao_owner" in
        root)
            chmod go-w -- "$rao_path" || return 1
            if command -v find > /dev/null 2>&1 \
                && rao_other=$(find "$rao_path" \( ! -user 0 -o -perm -0002 -o -perm -0020 \) -print 2>/dev/null) \
                && [ -z "$rao_other" ]; then
                rm -rf -- "$rao_path"
                return
            fi
            rao_rc=0
            for rao_entry in "$rao_path"/* "$rao_path"/.[!.]* "$rao_path"/..?*; do
                if [ -e "$rao_entry" ] || [ -L "$rao_entry" ]; then
                    (remove_as_owner "$rao_entry") || rao_rc=1
                fi
            done
            rmdir -- "$rao_path" 2>/dev/null || rao_rc=1
            return "$rao_rc"
            ;;
        "" | UNKNOWN)
            return 1
            ;;
    esac
    # Without a terminal of root's: a process of that account could otherwise
    # push keystrokes into it (TIOCSTI) or read it. setsid does not fork here
    # (a command of a non-interactive shell is no process group leader), so
    # this waits for rm. No variable of root's environment but PATH reaches
    # that process. util-linux's setpriv, else coreutils' chroot --userspec,
    # drop to the account without a PAM session; su only where neither is
    # there (BusyBox, whose su has no PAM): on a systemd host su's session
    # (pam_systemd) can start user@<uid>.service for the account, which then
    # outlives this call and makes the uninstaller's userdel refuse the
    # account as in use (#401). The account's own groups only: it deletes no
    # more than it owns.
    command -v setsid > /dev/null 2>&1 || return 1
    rao_uid=$(stat -c '%u' -- "$rao_path" 2>/dev/null || true)
    rao_gid=$(id -g "$rao_owner" 2>/dev/null || true)
    case "${rao_uid}:${rao_gid}" in
        *[!0-9:]* | :* | *:) rao_uid="" ;;
    esac
    # shellcheck disable=SC2016
    if [ -n "$rao_uid" ] && setpriv --help 2>&1 | grep -q -- --reuid; then
        env -i PATH="$PATH" setsid setpriv --reuid="$rao_uid" --regid="$rao_gid" --clear-groups \
            -- /bin/sh -c 'rm -rf -- "$1"' sh "$rao_path" < /dev/null > /dev/null 2>&1
    elif [ -n "$rao_uid" ] && chroot --help 2>&1 | grep -q -- --userspec; then
        env -i PATH="$PATH" setsid chroot --userspec="${rao_uid}:${rao_gid}" --groups="$rao_gid" \
            / /bin/sh -c 'rm -rf -- "$1"' sh "$rao_path" < /dev/null > /dev/null 2>&1
    else
        env -i PATH="$PATH" setsid su -s /bin/sh -c 'rm -rf -- "$1"' "$rao_owner" sh "$rao_path" \
            < /dev/null > /dev/null 2>&1
    fi
    rmdir -- "$rao_path" 2>/dev/null
    [ ! -e "$rao_path" ] && [ ! -L "$rao_path" ]
}

# Owned by root and writable by nobody else?
root_only_path() {
    [ -n "$(find "$1" -prune -user 0 ! -perm -020 ! -perm -002 2>/dev/null)" ]
}

# Can only root change what PATH resolves to? (fivenines_common.sh)
root_only_chain() {
    if [ "${2:-0}" -gt 40 ]; then
        return 1
    fi
    chain_path="$1"
    chain_steps=0
    while :; do
        chain_steps=$((chain_steps + 1))
        if [ "$chain_steps" -gt 4096 ]; then
            return 1
        fi
        if [ -L "$chain_path" ]; then
            if [ -z "$(find "$chain_path" -prune -user 0 2>/dev/null)" ]; then
                return 1
            fi
            chain_target=$(readlink "$chain_path") || return 1
            case "$chain_target" in
                /*) ;;
                *)
                    chain_dir=$(dirname "$chain_path")
                    chain_target="${chain_dir%/}/${chain_target}"
                    ;;
            esac
            ( root_only_chain "$chain_target" $((${2:-0} + 1)) ) || return 1
        elif ! root_only_path "$chain_path"; then
            return 1
        fi
        case "$chain_path" in
            / | //) return 0 ;;
        esac
        chain_path=$(dirname "$chain_path")
    done
}

# The directory a link names, when root may act through it
# (fivenines_common.sh, claim_install_dir).
linked_dir_target() {
    ldt_link="$1"
    ldt_target=$(readlink "$ldt_link") || return 1
    while :; do
        case "$ldt_target" in
            */) ldt_target="${ldt_target%/}" ;;
            *) break ;;
        esac
    done
    case "$ldt_target" in
        "") return 1 ;;
        /*) ;;
        *) ldt_target="$(dirname "$ldt_link")/${ldt_target}" ;;
    esac
    if [ -L "$ldt_target" ] || [ ! -d "$ldt_target" ]; then
        return 1
    fi
    # The path as written first, each link on it followed and checked: one
    # another account can re-point would choose, later, where the install
    # directory leads, whatever the resolved path below is.
    root_only_chain "$(dirname -- "$ldt_target")" || return 1
    # The directory as the kernel resolves it ("." and ".." gone): never /,
    # the directory holding the link or one of its ancestors, nor a
    # directory others can write or a sticky one (/tmp), which the claim
    # would make root's 0755.
    ldt_target=$(cd -P -- "$ldt_target" 2>/dev/null && pwd -P) || return 1
    ldt_parent=$(cd -P -- "$(dirname -- "$ldt_link")" 2>/dev/null && pwd -P) || return 1
    case "$ldt_target" in
        / | "") return 1 ;;
    esac
    case "${ldt_parent%/}/" in
        "${ldt_target}/"*) return 1 ;;
    esac
    if [ -n "$(find "$ldt_target" -prune \( -perm -002 -o -perm -1000 \) -print 2>/dev/null)" ] \
        || ! find "$ldt_target" -prune > /dev/null 2>&1; then
        return 1
    fi
    root_only_chain "$ldt_parent" || return 1
    root_only_chain "$(dirname -- "$ldt_target")" || return 1
    printf '%s\n' "$ldt_target"
}

# Test mode: skip service management for CI testing
if [ "${FIVENINES_TEST_MODE:-}" = "1" ]; then
  echo "WARNING: Test mode enabled - skipping service management"
fi

SYSTEM_TYPE=$(detect_system)

# This script runs as root (checked above), so nothing below goes through
# sudo: on a host where root has no sudo (a minimal image, a container), every
# removal failed with "sudo: not found" and the script still ended with
# "complete" and exit 0, leaving the service, its TOKEN and the account (#302).
# Each failed step is said, and makes the exit status 1.
UNINSTALL_FAILED=0
step_failed() {
  echo "ERROR: $1"
  UNINSTALL_FAILED=1
}

# The updater first: stopped while it switched or rolled back, it would
# otherwise start the agent again after the stop below.
if [ "${FIVENINES_TEST_MODE:-}" != "1" ]; then
  if [ "$SYSTEM_TYPE" = "openrc" ]; then
    if [ -f /etc/init.d/fivenines-agent-updater ]; then
      rc-service fivenines-agent-updater stop > /dev/null 2>&1 || true
    fi
  else
    for unit in fivenines-agent-updater.path fivenines-agent-updater.timer fivenines-agent-updater.service; do
      if [ -f "/etc/systemd/system/$unit" ]; then
        systemctl stop "$unit" > /dev/null 2>&1 || true
      fi
    done
  fi
fi
# The setup lock the installers and the updater share: a manual update
# (an installer, the updater's --update-now or --install-tarball) is not
# removed from under itself. An automatic run was stopped with its units
# above, so its lock is a dead one, which setup_lock_script takes over.
# fivenines_setup_user.sh --from-system holds the lock itself while it runs
# this script as root, and names its PID in FIVENINES_LOCK_HOLDER: checked
# against the lock, not believed (only root runs this script, so only root
# can name a holder).
take_uninstall_lock() {
  SETUP_LOCK=""
  if [ -n "${FIVENINES_LOCK_HOLDER:-}" ]; then
    for tul_path in /run/fivenines_setup.lock /etc/fivenines_setup.lock; do
      if [ "$(readlink "$tul_path" 2> /dev/null)" = "$FIVENINES_LOCK_HOLDER" ]; then
        lock_out=""
        return 0
      fi
    done
    lock_out="held by another"
    return 1
  fi
  lock_rc=0
  lock_out=$(sh -c "$(setup_lock_script)" sh "$$") || lock_rc=$?
  return "$lock_rc"
}

SETUP_LOCK=""
if [ "${FIVENINES_TEST_MODE:-}" != "1" ]; then
  lock_rc=0
  take_uninstall_lock || lock_rc=$?
  if [ "$lock_rc" -ne 0 ]; then
    case "$lock_out" in
      "held by another")
        echo "ERROR: The process FIVENINES_LOCK_HOLDER names does not hold the setup lock. Nothing was removed."
        ;;
      [0-9]*" /"*)
        echo "ERROR: A fivenines installer or update runs (PID ${lock_out%% *}, ${lock_out#* }): wait for it to end and re-run. Nothing was removed."
        ;;
      *)
        echo "ERROR: Could not take the setup lock (/run/fivenines_setup.lock): if no fivenines installer runs, remove it and re-run. Nothing was removed."
        ;;
    esac
    echo "The updater's units were stopped: they start again at the next boot, or now with"
    if [ "$SYSTEM_TYPE" = "openrc" ]; then
      echo "  rc-service fivenines-agent-updater start"
    else
      echo "  systemctl start fivenines-agent-updater.path fivenines-agent-updater.timer"
    fi
    exit 1
  fi
  SETUP_LOCK="$lock_out"
  trap 'if [ -n "$SETUP_LOCK" ] && [ "$(readlink "$SETUP_LOCK" 2> /dev/null)" = "$$" ]; then rm -f "$SETUP_LOCK"; fi' EXIT
  if [ "$SYSTEM_TYPE" = "openrc" ]; then
    if [ -f /etc/init.d/fivenines-agent-updater ]; then
      echo "Removing the fivenines-agent-updater service..."
      rc-update del fivenines-agent-updater default > /dev/null 2>&1 || true
      rm -f /etc/init.d/fivenines-agent-updater || step_failed "could not remove /etc/init.d/fivenines-agent-updater."
    fi
  else
    for unit in fivenines-agent-updater.path fivenines-agent-updater.timer fivenines-agent-updater.service; do
      if [ -f "/etc/systemd/system/$unit" ]; then
        echo "Removing $unit..."
        systemctl disable --now "$unit" > /dev/null 2>&1 || true
        rm -f "/etc/systemd/system/$unit" || step_failed "could not remove /etc/systemd/system/$unit."
      fi
    done
  fi
fi
# Clean up SELinux contexts before removing files
cleanup_selinux_contexts

# A server of your own (fivenines_setup.sh --server): which one goes last,
# with its certificate file, once the TOKEN is gone (below). Cut short, or
# failing, this script then never leaves an agent, or a move that puts it
# back, without the server its token is for.
SERVER_FILES=""
if grep -qs '^server=' /etc/fivenines_updater.conf; then
  SERVER_FILES="/etc/fivenines_updater.conf /etc/fivenines_server_ca.crt"
fi

for updater_path in /usr/local/libexec/fivenines /var/lib/fivenines-updater /etc/fivenines_updater.conf /etc/fivenines_server_ca.crt /var/log/fivenines-agent-updater.log; do
  case " $SERVER_FILES " in *" $updater_path "*) continue ;; esac
  if [ -e "$updater_path" ] || [ -L "$updater_path" ]; then
    echo "Removing $updater_path..."
    remove_as_owner "$updater_path" || step_failed "could not remove $updater_path."
  fi
done

# Service management (skip in test mode)
if [ "${FIVENINES_TEST_MODE:-}" != "1" ]; then
  if [ "$SYSTEM_TYPE" = "openrc" ]; then
    # OpenRC: Stop the service
    if rc-service fivenines-agent status >/dev/null 2>&1; then
      echo "Stopping fivenines-agent service..."
      rc-service fivenines-agent stop || step_failed "could not stop the fivenines-agent service."
    else
      echo "fivenines-agent service is not running."
    fi

    # OpenRC: Remove from default runlevel
    if rc-update show default | grep -q fivenines-agent; then
      echo "Removing fivenines-agent from default runlevel..."
      rc-update del fivenines-agent default || step_failed "could not remove fivenines-agent from the default runlevel."
    fi

    # OpenRC: Remove the init script
    if [ -f /etc/init.d/fivenines-agent ]; then
      echo "Removing fivenines-agent init script..."
      rm -f /etc/init.d/fivenines-agent || step_failed "could not remove /etc/init.d/fivenines-agent."
    fi
    # The copy an interrupted switch left beside it.
    rm -f /etc/init.d/fivenines-agent.fivenines-back
  else
    # systemd: Stop the service
    if systemctl is-active --quiet fivenines-agent.service; then
      echo "Stopping fivenines-agent service..."
      systemctl stop fivenines-agent.service || step_failed "could not stop the fivenines-agent service."
    else
      echo "fivenines-agent service is not running."
    fi

    # systemd: Disable the service
    if systemctl is-enabled --quiet fivenines-agent.service; then
      echo "Disabling fivenines-agent service..."
      systemctl disable fivenines-agent.service || step_failed "could not disable the fivenines-agent service."
    else
      echo "fivenines-agent service is not enabled."
    fi

    # systemd: Remove the service file
    if [ -f /etc/systemd/system/fivenines-agent.service ]; then
      echo "Removing fivenines-agent.service file..."
      rm -f /etc/systemd/system/fivenines-agent.service || step_failed "could not remove /etc/systemd/system/fivenines-agent.service."
    fi
    # The copy an interrupted switch left beside it.
    rm -f /etc/systemd/system/fivenines-agent.service.fivenines-back

    # systemd: Reload daemon
    echo "Reloading systemd daemon..."
    systemctl daemon-reload || true
  fi
else
  echo "Skipping service management (test mode)"
fi

# Remove the /etc/fivenines_agent directory, which the fivenines account owns,
# and the install directory /opt/fivenines (the account's home): each before
# the account is removed, since what it owns there is deleted as that account
# (remove_as_owner: root never walks a directory another account can change).
if [ -d /etc/fivenines_agent ] || [ -L /etc/fivenines_agent ]; then
  echo "Removing /etc/fivenines_agent directory..."
  if [ -n "$SERVER_FILES" ]; then
    # Before the .env beside it, which names the server.
    rm -f /etc/fivenines_agent/TOKEN || true
  fi
  remove_as_owner /etc/fivenines_agent || step_failed "could not remove /etc/fivenines_agent, which holds the agent's TOKEN."
else
  echo "/etc/fivenines_agent directory does not exist."
fi
# /opt/fivenines is the account's home. It is removed here, as its owner
# where earlier releases left it to the account, and the account below
# without -r / --remove-home: userdel -r and deluser --remove-home walk the
# home as root by name, whoever owns it, so a home this could not remove
# (or one of an earlier layout, still the account's) would be walked as root.
# A link there (an installation moved to another volume, #399), or a mount
# point (the bind mount the README offers instead): in the directory it
# names, accepted by the installers' rule (linked_dir_target) and made
# root's alone first so no other account can swap an entry while it is
# removed, only the installation's own entries go, by their exact names (the
# releases, the launcher, the trees of earlier releases, the release
# record, what an interrupted install or switch left), and the account's own
# files there; the directory itself and anything else in it, the operator's,
# are left, said. A link root cannot follow safely goes alone, and what it
# names is left, said.
remove_agent_entries() {
  rae_dir="$1"
  if ! chown 0:0 "$rae_dir" || ! chmod 755 "$rae_dir"; then
    step_failed "could not make ${rae_dir} root's alone: it was left as it was."
    return
  fi
  for rae_entry in "$rae_dir"/releases "$rae_dir"/fivenines_agent \
    "$rae_dir"/fivenines_agent.legacy "$rae_dir"/fivenines_agent.fivenines-new \
    "$rae_dir"/fivenines_agent.fivenines-back \
    "$rae_dir"/fivenines-agent "$rae_dir"/fivenines-agent-linux-amd64 \
    "$rae_dir"/fivenines-agent-linux-arm64 "$rae_dir"/fivenines-agent-alpine-amd64 \
    "$rae_dir"/fivenines-agent-alpine-arm64 "$rae_dir"/release_version \
    "$rae_dir"/release_version.fivenines-new "$rae_dir"/run_agent.sh \
    "$rae_dir"/.fivenines-old.?????? "$rae_dir"/.fivenines-new.??????; do
    # The two holders are directories install_agent_tree made (mktemp -d);
    # the way back is a link.
    case "${rae_entry##*/}" in
      fivenines_agent.fivenines-back)
        if [ ! -L "$rae_entry" ]; then
          continue
        fi
        ;;
      .fivenines-old.* | .fivenines-new.*)
        if [ -L "$rae_entry" ] || [ ! -d "$rae_entry" ]; then
          continue
        fi
        ;;
    esac
    if [ -e "$rae_entry" ] || [ -L "$rae_entry" ]; then
      remove_as_owner "$rae_entry" || step_failed "could not remove all of ${rae_entry}."
    fi
  done
  # The account's own files there (its home: .profile and the like),
  # removed as the account, since the account goes below.
  rae_uid=$(id -u fivenines 2>/dev/null) || rae_uid=""
  if [ -n "$rae_uid" ] && [ "$rae_uid" != 0 ]; then
    for rae_entry in "$rae_dir"/* "$rae_dir"/.[!.]* "$rae_dir"/..?*; do
      if { [ -e "$rae_entry" ] || [ -L "$rae_entry" ]; } \
        && [ "$(stat -c '%u' "$rae_entry" 2>/dev/null)" = "$rae_uid" ]; then
        remove_as_owner "$rae_entry" || step_failed "could not remove all of ${rae_entry}."
      fi
    done
  fi
  # Names another account may have chosen: each printed with %s, every
  # control character (tab and newline included) and byte past ASCII shown
  # as '?'.
  rae_left=""
  for rae_entry in "$rae_dir"/* "$rae_dir"/.[!.]* "$rae_dir"/..?*; do
    if [ -e "$rae_entry" ] || [ -L "$rae_entry" ]; then
      rae_left="${rae_left} $(printf '%s' "${rae_entry##*/}" | LC_ALL=C tr -c ' -~' '?')"
    fi
  done
  if [ -n "$rae_left" ]; then
    printf '%s\n' "${rae_dir} itself is left in place, with what else it holds:${rae_left}"
  else
    echo "${rae_dir} itself is left in place, empty."
  fi
}
# A mount point, or nothing to tell (no mountpoint and no readable
# /proc/self/mountinfo, as in a maintenance chroot): the safe side, only the
# installation's entries removed.
opt_is_mount_point() {
  if command -v mountpoint > /dev/null 2>&1; then
    mountpoint -q /opt/fivenines 2> /dev/null && return 0
  fi
  if [ ! -r /proc/self/mountinfo ]; then
    command -v mountpoint > /dev/null 2>&1 || return 0
    return 1
  fi
  awk '$5 == "/opt/fivenines" { found = 1 } END { exit !found }' /proc/self/mountinfo 2> /dev/null
}
if [ -L /opt/fivenines ]; then
  if OPT_TARGET=$(linked_dir_target /opt/fivenines); then
    echo "Removing the agent's files from ${OPT_TARGET} (/opt/fivenines is a link to it)..."
    remove_agent_entries "$OPT_TARGET"
  else
    echo "/opt/fivenines is a link root cannot follow safely: only the link is removed, what it names is left."
  fi
  rm -f /opt/fivenines || step_failed "could not remove the link /opt/fivenines."
elif [ -d /opt/fivenines ] && opt_is_mount_point; then
  echo "Removing the agent's files from /opt/fivenines (a mount point)..."
  remove_agent_entries /opt/fivenines
elif [ -d /opt/fivenines ]; then
  echo "Removing /opt/fivenines directory..."
  remove_as_owner /opt/fivenines || step_failed "could not remove all of /opt/fivenines."
fi
# The account's entry (/etc/passwd where there is no getent), read while
# the account exists.
FIVENINES_PASSWD=$( (getent passwd fivenines || grep '^fivenines:' /etc/passwd) 2>/dev/null | head -n 1)
# The home of releases before /opt/fivenines, if an update never moved it.
if [ "$(printf '%s\n' "$FIVENINES_PASSWD" | cut -d: -f6)" = "/home/fivenines" ] \
  && { [ -d /home/fivenines ] || [ -L /home/fivenines ]; }; then
  echo "Removing /home/fivenines directory..."
  remove_as_owner /home/fivenines || step_failed "could not remove all of /home/fivenines."
fi
# A mail spool of the account, if one exists, is left: userdel removes it
# only with -r, and root would remove it by name in a directory other
# accounts may write (the mail spool directory).

# The server of your own, now that no TOKEN is left to send elsewhere.
if [ -n "$SERVER_FILES" ] && { [ -e /etc/fivenines_agent/TOKEN ] || [ -L /etc/fivenines_agent/TOKEN ]; }; then
  echo "$SERVER_FILES: left in place, with the TOKEN they are for."
elif [ -n "$SERVER_FILES" ]; then
  for updater_path in $SERVER_FILES; do
    if [ -e "$updater_path" ] || [ -L "$updater_path" ]; then
      echo "Removing $updater_path..."
      rm -f "$updater_path" || step_failed "could not remove $updater_path."
    fi
  done
fi

# Remove the sudoers rules the installer wrote (--with-sudoers), recognised by
# their first line. A file without it was written by the operator: it is left,
# and said, since its rules name the user removed below.
SUDOERS_MARKER="# Managed by the fivenines agent installer (--with-sudoers)"
if [ -f /etc/sudoers.d/fivenines ]; then
  if head -n 1 /etc/sudoers.d/fivenines | grep -qxF "$SUDOERS_MARKER"; then
    echo "Removing /etc/sudoers.d/fivenines..."
    rm -f /etc/sudoers.d/fivenines || step_failed "could not remove /etc/sudoers.d/fivenines."
  else
    echo "/etc/sudoers.d/fivenines was not written by the installer: left in place (its rules name the fivenines user)."
  fi
fi

# Remove the system user for the agent
if id -u fivenines >/dev/null 2>&1; then
  echo "Removing system user fivenines..."
  # Without -r / --remove-home: the home was removed above, as its owner.
  if [ "$SYSTEM_TYPE" = "openrc" ]; then
    deluser fivenines 2>/dev/null || userdel fivenines 2>/dev/null || true
    delgroup fivenines 2>/dev/null || true
  else
    userdel fivenines
  fi
  if id -u fivenines >/dev/null 2>&1; then
    step_failed "could not remove the system user fivenines."
  fi
else
  echo "System user fivenines does not exist."
fi

rm -f fivenines_uninstall.sh 2>/dev/null || true

if [ "$UNINSTALL_FAILED" != "0" ]; then
  echo "fivenines agent uninstallation finished with errors (see above)."
  exit 1
fi
echo "fivenines agent uninstallation complete."
