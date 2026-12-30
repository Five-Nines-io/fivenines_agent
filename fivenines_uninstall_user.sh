#!/bin/sh

# Fivenines Agent User-Level Uninstall Script
# Removes a user-level installation
#
# Usage: bash fivenines_uninstall_user.sh

INSTALL_DIR="${FIVENINES_INSTALL_DIR:-$HOME/.local/fivenines}"
# pregate-literal: CONFIG_DIR="${FIVENINES_CONFIG_DIR:-$HOME/.config/fivenines_agent}" the default, unchanged (start.sh exports the value)
CONFIG_DIR="${FIVENINES_CONFIG_DIR:-$HOME/.config/fivenines_agent}"

# What fivenines_setup_user.sh and the agent write in the two directories,
# and all this script removes there, with the .env the agent reads and the
# .env.system --from-system leaves: FIVENINES_INSTALL_DIR or
# FIVENINES_CONFIG_DIR may name a directory that holds other files ($HOME/bin,
# $HOME/.config), which rm -rf took with them (#313). The agent directories
# (fivenines-agent-*, the update's .old backup among them, and the user
# updater's releases/ and updater/) and the agent's temporary files
# (sudo_refusals. and 8 hexadecimal digits, and .update_request, .progress, .acked, .TOKEN,
# .MACHINE_ID and .last_capture_id followed by .fivenines-tmp. and mkstemp's 8
# characters) are found by name. ci/build-scripts.sh keeps
# both lines equal to fivenines_setup.sh's.
USER_INSTALL_FILES="start.sh stop.sh status.sh logs.sh refresh.sh release_version agent.pid agent.log current fivenines_updater.sh updater.conf updater.log updater.log.1 updater.lock updater.lock.takeover start.sh.fivenines-new current.fivenines-new fivenines_updater.sh.fivenines-new updater.conf.fivenines-new release_version.fivenines-new"
USER_CONFIG_FILES="TOKEN MACHINE_ID last_capture_id journal_units.allow image_inventory_done image_inventory_done.tmp sudo_refusals dpkg_log_cursor dpkg_log_cursor.tmp dnf_events_cursor dnf_events_cursor.tmp apk_events_state apk_events_state.tmp log_lines_cursor log_lines_cursor.tmp update_request progress acked agent.lock fivenines_server_ca.crt fivenines_server_ca.crt.fivenines-new .env.fivenines-new"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# The message is printed as it is (%s): through %b, a backslash sequence in a
# path it names (a directory another account chose) became an escape.
print_success() {
    printf '%b%s\n' "${GREEN}[+]${NC} " "$1"
}

print_warning() {
    printf '%b%s\n' "${YELLOW}[!]${NC} " "$1"
}

# The pgrep -f pattern for an agent run from INSTALL_DIR: anchored on the
# agent's own path (start.sh runs it by that path), so neither another user's
# agent nor a shell or a tail -f that merely names a file in that directory
# ever matches, with the regex characters a path may hold (/home/a+b) escaped.
# $2, what follows the directory: the agent tree of the layout before the
# user updater (the default), current$ (the link start.sh runs since), or
# releases/ (a release run by its own path).
agent_pattern() {
    printf '^%s/%s' "$(printf '%s' "$1" | sed 's/[][\.*^$+?(){}|]/\\&/g')" "${2:-fivenines-agent-}"
}

# How a crontab line can name INSTALL_DIR's start.sh: the absolute path the
# installers print and, when INSTALL_DIR is under HOME, the ~/ form the README
# shows and its $HOME/ and ${HOME}/ forms; and the absolute path as it reads
# between single quotes, each ' written '\'' (shell_quote, the way
# add_reboot_entry writes a path that needs quoting, #319). Sets
# START_SPELLING_1 to _5 (each the absolute path when it has no other form).
start_spellings() {
    START_SPELLING_1="$1/start.sh"
    START_SPELLING_2="$START_SPELLING_1"
    START_SPELLING_3="$START_SPELLING_1"
    START_SPELLING_4="$START_SPELLING_1"
    START_SPELLING_5=$(printf '%s' "$START_SPELLING_1" | sed "s/'/'\\\\''/g")
    start_rel="${1#"$2"/}"
    if [ -n "$2" ] && [ "$start_rel" != "$1" ]; then
        # The tilde and the dollar signs are the literal text of the line.
        # shellcheck disable=SC2088
        START_SPELLING_2="~/$start_rel/start.sh"
        START_SPELLING_3="\$HOME/$start_rel/start.sh"
        START_SPELLING_4="\${HOME}/$start_rel/start.sh"
    fi
}

# The installation is found by its start.sh. Without one at INSTALL_DIR (one
# made with FIVENINES_INSTALL_DIR, run here without it), its agent could not
# be stopped nor its @reboot line found, while the default config directory,
# with the TOKEN that agent may be using, would still be deleted: refused.
# One case apart: an install for a server of your own (--server) cut before
# it wrote start.sh. Its record there and the .env here name the same server,
# so the two directories are one installation's.
cut_short() {
    cs_server=$(sed -n 's/^server=//p' "$INSTALL_DIR/updater.conf" 2> /dev/null | head -n 1)
    [ -n "$cs_server" ] && [ "$(head -n 1 "$CONFIG_DIR/.env" 2> /dev/null)" = "API_URL=$cs_server" ]
}
if [ ! -f "$INSTALL_DIR/start.sh" ] && ! cut_short; then
    print_warning "No user-level installation in $INSTALL_DIR (no start.sh)."
    echo "If it was installed with FIVENINES_INSTALL_DIR or FIVENINES_CONFIG_DIR, run this again with the same values."
    echo "To remove what is left of one whose directory is already gone, delete $CONFIG_DIR yourself."
    exit 1
fi

# Test mode: skip interactive confirmation for CI testing
if [ "${FIVENINES_TEST_MODE:-}" = "1" ]; then
  print_warning "WARNING: Test mode enabled - skipping confirmation prompt"
fi

echo ""
printf '%b\n' "${BLUE}===============================================================${NC}"
printf '%b\n' "${BLUE}  Fivenines Agent - User-Level Uninstall${NC}"
printf '%b\n' "${BLUE}===============================================================${NC}"
echo ""

# Confirm (skip in test mode)
if [ "${FIVENINES_TEST_MODE:-}" != "1" ]; then
  printf "This will remove the Fivenines agent. Continue? [y/N] "
  read -r REPLY
  case "$REPLY" in
      [Yy]*) ;;
      *)
          echo "Cancelled."
          exit 0
          ;;
  esac
fi

echo ""

# The live holder of the installation's lock (<install>/updater.lock, a
# link naming its PID and start time), if any: the user updater the agent
# started, or an installer.
lock_holder() {
    lh=$(readlink "$INSTALL_DIR/updater.lock" 2> /dev/null) || return 1
    lh_pid=${lh%%:*}
    case "$lh_pid" in
        "" | *[!0-9]*) return 1 ;;
    esac
    lh_stat=$(sed 's/.*) //' "/proc/$lh_pid/stat" 2> /dev/null) || return 1
    # A zombie (an updater that ended, not reaped yet) holds nothing.
    case "$lh_stat" in
        Z*) return 1 ;;
    esac
    [ "$(printf '%s\n' "$lh_stat" | cut -d' ' -f20)" = "${lh#*:}" ] || return 1
    printf '%s' "$lh_pid"
}

# The installation's lock (the user updater's and the installers'):
# identical in fivenines_updater.sh and both user installers
# (ci/build-scripts.sh). Taken once the updater holding it is ended, so no
# installer starts on what this run removes.
user_lock_script() {
    # Quoted, never a here-document: bash before 5.1 writes one to a file
    # first, and prints nothing on a full disk.
    # shellcheck disable=SC2016
    printf '%s\n' 'lock_path="$1/updater.lock"
lock_start() {
    lock_stat=$(sed "s/.*) //" "/proc/${1}/stat" 2> /dev/null) || return 0
    # A zombie (a holder killed, not reaped yet) holds nothing.
    case "$lock_stat" in
        Z*) return 0 ;;
    esac
    printf "%s\n" "$lock_stat" | cut -d" " -f20
}
lock_me="$2:$(lock_start "$2")"
case "$lock_me" in
    *:)
        printf "unknown %s\n" "$lock_path"
        exit 1
        ;;
esac
if [ -d "$lock_path" ] && [ ! -L "$lock_path" ]; then
    printf "unknown %s\n" "$lock_path"
    exit 1
fi
lock_tries=0
while ! ln -s "$lock_me" "$lock_path" 2> /dev/null; do
    lock_tries=$((lock_tries + 1))
    lock_holder=$(readlink "$lock_path" 2> /dev/null)
    case "$lock_holder" in
        "")
            if [ "$lock_tries" -le 1 ] && [ ! -L "$lock_path" ]; then
                continue
            fi
            ;;
        *[!0-9:]* | :* | *: | *:*:*) ;;
        *)
            if [ "$lock_tries" -le 1 ] \
                && [ "${lock_holder%%:*}:$(lock_start "${lock_holder%%:*}")" != "$lock_holder" ]; then
                # One taker at a time: .takeover, made by ln like the lock.
                # Never removed by another run (no run can remove by name a
                # link another has just made without a race that lets two
                # take the lock), so a taker killed between its two links
                # leaves the lock to be freed by hand (the installers say
                # where).
                if ln -s "$lock_me" "$lock_path.takeover" 2> /dev/null; then
                    if [ "$(readlink "$lock_path.takeover" 2> /dev/null)" = "$lock_me" ]; then
                        if [ "$(readlink "$lock_path" 2> /dev/null)" = "$lock_holder" ]; then
                            rm -f "$lock_path"
                        fi
                        rm -f "$lock_path.takeover"
                    fi
                    continue
                fi
            fi
            ;;
    esac
    lock_pid=${lock_holder%%:*}
    printf "%s %s\n" "${lock_pid:-unknown}" "$lock_path"
    exit 1
done
if [ "$(readlink "$lock_path" 2> /dev/null)" != "$lock_me" ]; then
    printf "unknown %s\n" "$lock_path"
    exit 1
fi
printf "%s\n" "$lock_path"'
}

take_installation_lock() {
    til_rc=0
    til_out=$(sh -c "$(user_lock_script)" sh "$INSTALL_DIR" "$$") || til_rc=$?
    til_out=$(printf '%s\n' "$til_out" | tail -n 1)
    if [ "$til_rc" -ne 0 ]; then
        case "$til_out" in
            [0-9]*" /"*)
                print_warning "Another fivenines installer, or the automatic updater, works on this installation (PID ${til_out%% *}): wait for it to end and re-run. If none runs, remove ${til_out#* } (and ${til_out#* }.takeover, if there is one)."
                ;;
            *)
                print_warning "Could not take the installation's lock ${til_out##* }: something other than a lock is there. Remove it and re-run."
                ;;
        esac
        exit 1
    fi
}

# The user updater holding the lock is ended (its process group: the agent
# starts it as a session of its own) before the agent is stopped, or it
# would start the agent again; an installer holding it makes this run stop.
stop_user_updater() {
    # Until no live process holds the lock: an updater that ended may have
    # handed it to another run (an installer makes this run stop, another
    # updater is ended too), and only the holder the lock still names is
    # signalled.
    suu_rounds=0
    while suu_pid=$(lock_holder); do
        suu_rounds=$((suu_rounds + 1))
        if [ "$suu_rounds" -gt 5 ]; then
            print_warning "The installation's lock keeps being taken (PID $suu_pid): re-run once it is free."
            exit 1
        fi
        if ! tr '\000' '\n' < "/proc/$suu_pid/cmdline" 2> /dev/null | sed -n 2p | grep -Eq '(^|/)fivenines_updater\.sh$'; then
            print_warning "An installer works on this installation (PID $suu_pid): wait for it to end and re-run."
            exit 1
        fi
        echo "Stopping the automatic updater (PID $suu_pid)..."
        # TERM again every 5 seconds: between the agent's stop and its start
        # the updater ignores it (an agent must run again first), up to about
        # two minutes (its stop's bound and the new agent's start).
        suu_waited=0
        while [ "$(lock_holder)" = "$suu_pid" ] && [ "$suu_waited" -lt 120 ]; do
            if [ $((suu_waited % 5)) -eq 0 ]; then
                kill -TERM "-$suu_pid" 2> /dev/null || kill -TERM "$suu_pid" 2> /dev/null || true
            fi
            sleep 1
            suu_waited=$((suu_waited + 1))
        done
        if [ "$(lock_holder)" = "$suu_pid" ]; then
            # Killed, it releases nothing: its lock names it, dead (or a
            # zombie until the agent reaps it), which lock_holder reads as
            # free; another run may have taken it over meanwhile, which
            # the next round looks at.
            kill -KILL "-$suu_pid" 2> /dev/null || kill -KILL "$suu_pid" 2> /dev/null || true
            sleep 1
        fi
    done
}

# Only this installation's agent: the binary name alone also matched any
# shell or tail -f naming it. Its path, before the user updater; current
# (the link start.sh runs) or a release's, since. 0 when one was found.
kill_installation_agents() {
  kia_found=1
  for kia_pattern in "$(agent_pattern "$INSTALL_DIR")" "$(agent_pattern "$INSTALL_DIR" 'current$')" \
      "$(agent_pattern "$INSTALL_DIR" releases/)"; do
    if pkill -f "$kia_pattern" 2>/dev/null; then
      kia_found=0
    fi
  done
  return "$kia_found"
}

# Stop the agent if running (skip in test mode)
if [ "${FIVENINES_TEST_MODE:-}" != "1" ]; then
  stop_user_updater
  # Removed with the installation's files (updater.lock).
  take_installation_lock
  echo "Stopping agent..."
  if [ -f "$INSTALL_DIR/stop.sh" ]; then
      sh "$INSTALL_DIR/stop.sh" 2>/dev/null || true
  fi
  kill_installation_agents
  sleep 1
  print_success "Agent stopped"
else
  print_warning "Skipping agent stop (test mode)"
fi

# Remove the crontab line that starts this installation, however it spells
# start.sh's path (start_spellings), and only that line: matching "fivenines"
# anywhere also removed the user's own lines that merely mentioned it.
# A crontab that cannot be read is left as it is: nothing is written.
start_spellings "$INSTALL_DIR" "$HOME"
if CRON_ENTRIES=$(crontab -l 2>/dev/null) \
    && printf '%s\n' "$CRON_ENTRIES" | grep -qF -e "$START_SPELLING_1" -e "$START_SPELLING_2" \
    -e "$START_SPELLING_3" -e "$START_SPELLING_4" -e "$START_SPELLING_5"; then
    echo "Removing crontab entry..."
    printf '%s\n' "$CRON_ENTRIES" | grep -vF -e "$START_SPELLING_1" -e "$START_SPELLING_2" \
        -e "$START_SPELLING_3" -e "$START_SPELLING_4" -e "$START_SPELLING_5" | crontab - 2>/dev/null || true
    print_success "Crontab entry removed"
fi

# Whether $1 is a directory the user updater made: it holds the marker
# file the updater writes in releases/ and updater/ (claim_user_dir). The
# two are removed whole only then, never a directory of the user's own
# that shares the name (an install directory of $HOME/bin).
updater_made() {
    [ -d "$1" ] && [ ! -L "$1" ] && [ -f "$1/.fivenines-updater" ] && [ ! -L "$1/.fivenines-updater" ]
}

# Only the files the installers and the agent write, then each directory once
# nothing else is left in it (it holds start.sh, checked above).
echo "Removing the installation's files..."
REMOVE_FAILED=0
for name in $USER_INSTALL_FILES; do
    # The installation's lock, this run's, goes last: held, no installer
    # starts on what is still being removed.
    if [ "$name" = updater.lock ]; then
        continue
    fi
    rm -f -- "${INSTALL_DIR:?}/${name:?}" || REMOVE_FAILED=1
done
# A link when the updater made it (a switch cut short leaves it), never a file
# of the user's own of that name.
if [ -L "$INSTALL_DIR/current.fivenines-back" ]; then
    rm -f -- "$INSTALL_DIR/current.fivenines-back" || REMOVE_FAILED=1
fi
for agent_dir in "$INSTALL_DIR"/fivenines-agent-* "$INSTALL_DIR/releases" "$INSTALL_DIR/updater"; do
    case "$agent_dir" in
        "$INSTALL_DIR/releases" | "$INSTALL_DIR/updater")
            # Only the updater's (its marker), never a directory of the
            # user's own of that name.
            updater_made "$agent_dir" || continue
            ;;
    esac
    if [ -d "$agent_dir" ] && [ ! -L "$agent_dir" ]; then
        rm -rf -- "${agent_dir:?}" || REMOVE_FAILED=1
    fi
done
for name in $USER_CONFIG_FILES .env .env.system; do
    rm -f -- "${CONFIG_DIR:?}/${name:?}" || REMOVE_FAILED=1
done
# An agent a killed updater was starting may come up only now: stopped
# again until none is found (its files are gone, it would not run long).
if [ "${FIVENINES_TEST_MODE:-}" != "1" ]; then
  kia_round=0
  while kill_installation_agents && [ "$kia_round" -lt 10 ]; do
    sleep 1
    kia_round=$((kia_round + 1))
  done
fi
for name in "$CONFIG_DIR"/sudo_refusals.[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f] "$CONFIG_DIR"/.update_request.fivenines-tmp.???????? \
    "$CONFIG_DIR"/.progress.fivenines-tmp.???????? "$CONFIG_DIR"/.acked.fivenines-tmp.???????? \
    "$CONFIG_DIR"/.TOKEN.fivenines-tmp.???????? "$CONFIG_DIR"/.MACHINE_ID.fivenines-tmp.???????? \
    "$CONFIG_DIR"/.last_capture_id.fivenines-tmp.????????; do
    if [ -e "$name" ] || [ -L "$name" ]; then
        rm -f -- "$name" || REMOVE_FAILED=1
    fi
done
rm -f -- "${INSTALL_DIR:?}/updater.lock" || REMOVE_FAILED=1
for dir in "$INSTALL_DIR" "$CONFIG_DIR"; do
    if [ ! -e "$dir" ]; then
        continue
    fi
    if rmdir -- "$dir" 2>/dev/null; then
        print_success "Removed $dir"
    else
        # Names for a message, at most ten: ls -A lists the dot files too.
        # shellcheck disable=SC2012
        print_warning "Kept $dir: it still holds $(ls -A -- "$dir" 2>/dev/null | head -n 10 | tr '\n' ' ')"
    fi
done
if [ "$REMOVE_FAILED" != "0" ]; then
    print_warning "Some files could not be removed (see above)."
fi

echo ""
printf '%b\n' "${GREEN}Uninstall complete!${NC}"
echo ""

# Clean up script
rm -f "$0" 2>/dev/null || true
