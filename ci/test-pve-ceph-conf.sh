#!/bin/sh
# The copy of a Proxmox VE node's Ceph client settings the system installers
# write into the agent's config directory (write_pve_ceph_conf,
# fivenines_server#3011).
#
# On a PVE node whose Ceph is managed by Proxmox, /etc/ceph/ceph.conf links to
# /etc/pve/ceph.conf, which pmxcfs serves root:www-data 0640: the agent's
# account cannot read it. The installers, as root, copy the settings a client
# reads (fsid, monitors, auth_* and ms_*) into /etc/fivenines_agent/pve_ceph.conf,
# and the agent passes it to ceph with -c (fivenines_agent/ceph.py).
#
# Without an argument: runs the real function from fivenines_common.sh with
# chown stubbed (it records each call), on the PVE formats in
# tests/fixtures/pve_ceph/ (PVE 8, written by pve-storage's
# PVE::CephConfig::write_ceph_config; PVE 5, keys with spaces and the keyring
# in [global]), and checks where the two system scripts call it.
#
# With --ceph-conf: reads the copies with the real ceph-conf and ceph CLI of
# Debian 12's ceph-common, in a container (needs docker and the network): the
# copy parses, names the monitors, sends client.fivenines' key lookup to
# /etc/ceph instead of /etc/pve/priv, and monitors that no longer answer give
# the error the agent reports as an unreachable cluster.
#
# Usage: sh ci/test-pve-ceph-conf.sh [--ceph-conf]

set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FIXTURES="$ROOT/tests/fixtures/pve_ceph"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

sed -n '/^write_pve_ceph_conf()/,/^}/p' "$ROOT/fivenines_common.sh" > "$WORK/fn.sh"

# The probe of /etc/pve runs ls in a child shell, which no function reaches:
# an ls first on PATH records each call in $PROBE_LOG and the probe's pid in
# $PROBE_LOG.pid; with $PROBE_HANGS it never answers in time (25 seconds), with
# $PROBE_DIES the probe is killed under it, with $PROBE_SLOW it answers in a
# second (still running when its start time is first read).
REAL_LS="$(command -v ls)"
mkdir -p "$WORK/stubs"
cat > "$WORK/stubs/ls" <<STUB
#!/bin/sh
echo "ls \$*" >> "\$PROBE_LOG"
echo "\$PPID" > "\$PROBE_LOG.pid"
if [ -n "\${PROBE_DIES:-}" ]; then
  kill -9 "\$PPID"
  exit 1
fi
if [ -n "\${PROBE_HANGS:-}" ]; then
  sleep 25
fi
if [ -n "\${PROBE_SLOW:-}" ]; then
  sleep 1
fi
exec "$REAL_LS" "\$@"
STUB
command chmod 755 "$WORK/stubs/ls"

PASS=0
FAIL=0
check() {
  if [ "$2" = "$3" ]; then
    PASS=$((PASS + 1))
    echo "  ok   $1"
  else
    FAIL=$((FAIL + 1))
    echo "  FAIL $1: got '$2' want '$3'"
  fi
}

MARKER="# fivenines agent: the Ceph client settings of /etc/pve/ceph.conf, rewritten by every install and update."

# Runs write_pve_ceph_conf SRC on a fresh config directory (mode 750), with
# chown recorded in $CASE/chown.log and failing for the arguments in
# $CHOWN_FAILS (a regex, empty: never), and chmod failing for the arguments in
# $CHMOD_FAILS; with $AWK_PROBE set, awk records the directory's mode in
# $CASE/mode_at_read when it runs, with $AWK_FAILS it fails (status 2), and
# with $PROBE_HANGS the probe of the source's directory never answers in time
# and kill only records its arguments in $CASE/kill.log (a probe stuck in the
# kernel does not die either). The probe's ls calls go to $CASE/probe.log.
# With $PROC_UNREADABLE, sed reads nothing from /proc (not mounted, or no fork);
# with $PROC_LATER, every read of /proc after the first shows another process
# under the probe's pid (start time 999), and the first one reads nothing
# when it is first_unreadable; with zombie, every later read shows the probe
# itself as a zombie (dash and busybox ash reap it only when they wait).
# Setup: $1 the case name, $2 the source
# (may not exist). A function SETUP, when defined, runs in the directory
# before the call. Leaves the output in $CASE/out, the status in $CASE/rc.
run_case() {
  CASE="$WORK/$1"
  mkdir -p "$CASE/dir"
  chmod 750 "$CASE/dir"
  if command -v setup_case > /dev/null 2>&1; then
    (cd "$CASE/dir" && setup_case)
  fi
  (
    # shellcheck disable=SC2317,SC2329
    print_success() { printf '[+] %s\n' "$1"; }
    # shellcheck disable=SC2317,SC2329
    print_warning() { printf '[!] %s\n' "$1"; }
    # shellcheck disable=SC2317,SC2329
    print_error() { printf '[-] %s\n' "$1"; }
    # shellcheck disable=SC2317,SC2329
    chown() {
      echo "chown $*" >> "$CASE/chown.log"
      if [ -n "${CHOWN_FAILS:-}" ] && printf '%s\n' "$*" | grep -qE "$CHOWN_FAILS"; then
        return 1
      fi
      return 0
    }
    # shellcheck disable=SC2317,SC2329
    awk() {
      if [ -n "${AWK_PROBE:-}" ]; then
        stat -c '%a' "$CASE/dir" > "$CASE/mode_at_read"
      fi
      if [ -n "${AWK_FAILS:-}" ]; then
        return 2
      fi
      command awk "$@"
    }
    # shellcheck disable=SC2317,SC2329
    kill() {
      echo "kill $*" >> "$CASE/kill.log"
      if [ -z "${PROBE_HANGS:-}" ] || [ "$1" = "-0" ]; then
        command kill "$@"
      fi
    }
    # shellcheck disable=SC2317,SC2329
    sed() {
      if printf '%s\n' "$*" | grep -q '/proc/'; then
        if [ -n "${PROC_UNREADABLE:-}" ]; then
          return 2
        fi
        if [ "${PROC_LATER:-}" = "zombie" ] && [ -e "$CASE/proc_read" ]; then
          command sed 's/^[^ ]*/Z/' "$CASE/proc_read"
          return 0
        fi
        if [ -n "${PROC_LATER:-}" ] && [ -e "$CASE/proc_read" ]; then
          echo "S 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 999"
          return 0
        fi
        if [ -n "${PROC_LATER:-}" ]; then
          if [ "$PROC_LATER" = "first_unreadable" ]; then
            : > "$CASE/proc_read"
            return 2
          fi
          command sed "$@" > "$CASE/proc_read"
          cat "$CASE/proc_read"
          return 0
        fi
      fi
      command sed "$@"
    }
    PATH="$WORK/stubs:$PATH"
    PROBE_LOG="$CASE/probe.log"
    export PATH PROBE_LOG
    # shellcheck disable=SC2317,SC2329
    chmod() {
      if [ -n "${CHMOD_FAILS:-}" ] && printf '%s\n' "$*" | grep -qE "$CHMOD_FAILS"; then
        return 1
      fi
      command chmod "$@"
    }
    # shellcheck source=/dev/null
    . "$WORK/fn.sh"
    write_pve_ceph_conf "$2" "$CASE/dir" fivenines > "$CASE/out" 2>&1
    echo "$?" > "$CASE/rc"
  )
  unset -f setup_case 2> /dev/null || true
}

mode_of() { stat -c '%a' "$1" 2> /dev/null || echo none; }
chown_log() { [ -f "$CASE/chown.log" ] && tr '\n' '|' < "$CASE/chown.log" | sed "s#$CASE/dir#D#g"; }

if [ "${1:-}" != "--ceph-conf" ]; then

# ---------------------------------------------------------------------------
# PVE 8 (pveceph init + three monitors), as pve-storage's write_ceph_config
# writes it: the copy holds the fsid, the monitors, the auth_* and ms_*
# settings, nothing else -- the [client] keyring in /etc/pve/priv above all.
# Value: protects=the agent's copy carries what a client needs and no keyring path or other setting;
#   fails_when=a key leaves the allowlist or another joins it, [client] keys are copied, the marker or the mode changes;
#   why_new=the copy is new; seam=chown stubbed; no_claim=that ceph reads it (--ceph-conf below)
run_case pve8 "$FIXTURES/pve8_ceph.conf"
check "PVE 8: written, status 0" "$(cat "$CASE/rc")" "0"
check "PVE 8: the copy is exactly the client settings" "$(cat "$CASE/dir/pve_ceph.conf")" "$MARKER
# Written as root from /etc/pve/ceph.conf, which only root and www-data
# can read: what a client needs (no keyring path, no other setting).
# After a change of monitors, run the agent update again.
[global]
	auth_client_required = cephx
	auth_cluster_required = cephx
	auth_service_required = cephx
	fsid = 5b0f6c2e-3d8a-4e51-9c47-1f2a8b6d7e90
	mon_host = 10.10.10.11 10.10.10.12 10.10.10.13
	ms_bind_ipv4 = true
	ms_bind_ipv6 = false"
check "PVE 8: the copy is the account's, 0600" "$(mode_of "$CASE/dir/pve_ceph.conf")" "600"
check "PVE 8: root's directory for the write, the account's again after" \
  "$(chown_log)" "chown 0:0 D|chown fivenines:fivenines D/.pve_ceph.conf.new|chown fivenines:fivenines D|"
check "PVE 8: no temporary file left" "$(ls -A "$CASE/dir")" "pve_ceph.conf"
check "PVE 8: the directory is 0750 again" "$(mode_of "$CASE/dir")" "750"

# Value: protects=a PVE 5 file (spaced keys, keyring in [global], monitors only in [mon.<id>]) gives a usable copy;
#   fails_when=spaced keys are no longer normalised, the [global] keyring is copied, the legacy mon_addr is dropped;
#   why_new=the copy is new; seam=chown stubbed; no_claim=that ceph reads it (--ceph-conf below)
run_case pve5 "$FIXTURES/pve5_ceph.conf"
check "PVE 5: the keyring in [global] is left out, the spaced keys read" "$(cat "$CASE/dir/pve_ceph.conf")" "$MARKER
# Written as root from /etc/pve/ceph.conf, which only root and www-data
# can read: what a client needs (no keyring path, no other setting).
# After a change of monitors, run the agent update again.
[global]
	auth_client_required = cephx
	auth_cluster_required = cephx
	auth_service_required = cephx
	fsid = 9d1c3a52-71e4-4b0a-8f36-2c5e8a1b4d07
[mon.pve1]
	mon_addr = 10.10.10.11:6789
[mon.pve2]
	mon_addr = 10.10.10.12:6789"

# Value: protects=ceph's own syntax (comments, quotes, continuations) is read as ceph reads it, and no secret-bearing key is copied;
#   fails_when=an inline comment stays in a value, a quoted value loses its quotes, a continued line is cut, key/keyfile/keyring are copied from [global];
#   why_new=the copy is new; seam=chown stubbed; no_claim=every corner of ceph's grammar
# shellcheck disable=SC1003
printf '%s\n' '# a comment' '; another' '[ global ]' \
  '  key = AQBsecretsecretsecretsecretsecretsecret==' \
  '  keyfile = /root/secret' 'keyring = /etc/pve/priv/ceph.keyring' \
  'mon-host = 10.0.0.1, \' '  10.0.0.2  # the second one' \
  'auth_client_required = "cephx" ; quoted' 'fsid=' 'ms_client_mode = secure crc' \
  '[mon.a b]' 'mon_addr = 10.0.0.9' '[client]' 'mon_host = 10.0.0.66' > "$WORK/syntax.conf"
run_case syntax "$WORK/syntax.conf"
check "ceph's syntax: comments, quotes, continuation; no key, keyfile or keyring" \
  "$(sed 1,4d "$CASE/dir/pve_ceph.conf")" "[global]
	mon_host = 10.0.0.1,   10.0.0.2
	auth_client_required = \"cephx\"
	ms_client_mode = secure crc"

# Value: protects=a host with no Ceph configuration is not touched at all (no ownership change, no file);
#   fails_when=the early return goes or tests something else;
#   why_new=every non-PVE install runs this; seam=chown stubbed; no_claim=none
run_case absent "$WORK/no-such.conf"
check "no source, no copy: status 0" "$(cat "$CASE/rc")" "0"
check "no source, no copy: nothing changed hands" "$(chown_log)" ""
check "no source, no copy: no file, nothing said" "$(ls -A "$CASE/dir")|$(cat "$CASE/out")" "|"

# Value: protects=a node whose Ceph went away loses the copy; a file of the operator's at that name is never removed nor overwritten;
#   fails_when=the removal goes, or the marker check goes or reads past the first line;
#   why_new=the copy is new; seam=chown stubbed; no_claim=none
# A live pmxcfs serves .version beside ceph.conf.
mkdir -p "$WORK/pve-live"
: > "$WORK/pve-live/.version"
setup_case() { printf '%s\n%s\n' "$MARKER" "[global]" > pve_ceph.conf; }
run_case gone "$WORK/pve-live/ceph.conf"
check "no source any more: the installer's copy is removed" \
  "$(ls -A "$CASE/dir")|$(grep -c 'no Ceph configuration any more' "$CASE/out")|$(cat "$CASE/rc")" "|1|0"
setup_case() { printf '%s\n%s\n' "$MARKER" "[global]" > pve_ceph.conf; }
run_case gone_dir "$WORK/no-pve/ceph.conf"
check "no /etc/pve at all (no longer a PVE node): the copy is removed" "$(ls -A "$CASE/dir")|$(cat "$CASE/rc")" "|0"

# Value: protects=a cluster file system that is not mounted (pve-cluster stopped, or crashed: ENOTCONN) never costs the copy;
#   fails_when=the copy is removed on a source that is merely absent, as before the review;
#   why_new=only case with /etc/pve present but not served; seam=chown stubbed; no_claim=the ENOTCONN stat itself (a FUSE mount)
mkdir -p "$WORK/pve-down"
setup_case() { printf '%s\nkept\n' "$MARKER" > pve_ceph.conf; }
run_case unmounted "$WORK/pve-down/ceph.conf"
check "/etc/pve not mounted: the copy stays, said, status 0" \
  "$(sed -n 2p "$CASE/dir/pve_ceph.conf")|$(grep -c 'is not mounted' "$CASE/out")|$(cat "$CASE/rc")|$(chown_log)" \
  "kept|1|0|chown 0:0 D|chown fivenines:fivenines D|"

# Value: protects=the source is read before the directory is made root's, so a read that hangs on pmxcfs and an interrupt leave the agent's directory as it was;
#   fails_when=the claim moves back before the read;
#   why_new=the read's order is new; seam=awk replaced by a function recording the directory's mode; no_claim=a real pmxcfs hang
AWK_PROBE=1
run_case read_first "$FIXTURES/pve8_ceph.conf"
AWK_PROBE=""
check "the source is read while the directory is still 0750, the copy written after" \
  "$(cat "$CASE/mode_at_read")|$(mode_of "$CASE/dir/pve_ceph.conf")" "750|600"

setup_case() { printf '%s\n%s\n' "[global]" "$MARKER" > pve_ceph.conf; }
run_case foreign_gone "$WORK/pve-live/ceph.conf"
check "no source: the operator's file stays, said" \
  "$(head -n 1 "$CASE/dir/pve_ceph.conf")|$(grep -c 'not written by this installer' "$CASE/out")" "[global]|1"
setup_case() { printf 'mine\n' > pve_ceph.conf; }
run_case foreign "$FIXTURES/pve8_ceph.conf"
check "source present: the operator's file is not overwritten" "$(cat "$CASE/dir/pve_ceph.conf")" "mine"
check "source present: the directory is the account's again" "$(chown_log)" "chown 0:0 D|chown fivenines:fivenines D|"

# Value: protects=root never writes through, nor removes the target of, a link the account put at the name;
#   fails_when=the link test goes (-f follows it), so root writes into the target;
#   why_new=the copy is new; seam=chown stubbed; no_claim=races (the directory is root-only meanwhile)
# The target even starts with the marker: a link is never the installer's.
printf '%s\ntarget\n' "$MARKER" > "$WORK/target"
setup_case() { ln -s "$WORK/target" pve_ceph.conf; }
run_case link "$FIXTURES/pve8_ceph.conf"
check "a link at the name is left, its target untouched" \
  "$(sed -n 2p "$WORK/target")|$([ -L "$CASE/dir/pve_ceph.conf" ] && echo link)" "target|link"

# Value: protects=every update rewrites the copy, so a change of monitors reaches the agent;
#   fails_when=an existing copy of the installer's is kept instead of replaced;
#   why_new=the copy is new; seam=chown stubbed; no_claim=none
sed 's/^\tmon_host = .*/\tmon_host = 10.10.10.21 10.10.10.22/' "$FIXTURES/pve8_ceph.conf" > "$WORK/moved.conf"
setup_case() { cp "$WORK/pve8/dir/pve_ceph.conf" pve_ceph.conf; }
run_case moved "$WORK/moved.conf"
check "the update rewrites the copy with the new monitors" \
  "$(grep -c 'mon_host = 10.10.10.21 10.10.10.22' "$CASE/dir/pve_ceph.conf")|$(grep -c '10.10.10.11' "$CASE/dir/pve_ceph.conf")" "1|0"

# Value: protects=a ceph.conf with no monitor (Ceph being set up) writes nothing, and leaves the last copy;
#   fails_when=the monitor check goes, so the agent is handed a copy ceph cannot use;
#   why_new=the copy is new; seam=chown stubbed; no_claim=none
printf '[global]\n\tfsid = 1\n[mon.a]\n\tpublic_addr = 10.0.0.1\n' > "$WORK/nomon.conf"
run_case nomon "$WORK/nomon.conf"
check "no monitor: nothing written, said" \
  "$(ls -A "$CASE/dir")|$(grep -c 'names no monitor' "$CASE/out")|$(cat "$CASE/rc")" "|1|0"
setup_case() { printf '%s\nold\n' "$MARKER" > pve_ceph.conf; }
run_case nomon_kept "$WORK/nomon.conf"
check "no monitor: the last copy stays" "$(sed -n 2p "$CASE/dir/pve_ceph.conf")" "old"

# Value: protects=a refresh that fails keeps the last copy (the new one replaces it only once finished);
#   fails_when=the old copy is removed before the new one is complete, or the temporary file is left;
#   why_new=the atomic replace is new; seam=chmod fails on the temporary file; no_claim=a full disk
CHMOD_FAILS='^600 '
setup_case() { printf '%s\nlast\n' "$MARKER" > pve_ceph.conf; }
run_case refresh_fails "$FIXTURES/pve8_ceph.conf"
CHMOD_FAILS=""
check "a refresh that fails: the last copy stays, no temporary file, said, status 0" \
  "$(sed -n 2p "$CASE/dir/pve_ceph.conf")|$(ls -A "$CASE/dir")|$(grep -c 'was not refreshed' "$CASE/out")|$(cat "$CASE/rc")" \
  "last|pve_ceph.conf|1|0"

# Value: protects=a read that fails half-way (awk status other than 3, EIO on pmxcfs) is said as a read failure, never as "no monitor", and keeps the copy;
#   fails_when=every awk failure reads as no monitor, or the copy is touched;
#   why_new=the exit-status split is new; seam=awk stubbed to fail; no_claim=a real EIO
AWK_FAILS=1
setup_case() { printf '%s\nlast\n' "$MARKER" > pve_ceph.conf; }
run_case read_fails "$FIXTURES/pve8_ceph.conf"
AWK_FAILS=""
check "a source read that fails: said as such, the copy stays" \
  "$(sed -n 2p "$CASE/dir/pve_ceph.conf")|$(grep -c 'cannot be read' "$CASE/out")|$(grep -c 'names no monitor' "$CASE/out")" "last|1|0"

# Value: protects=a deadlocked pmxcfs never hangs the install or the update, even when the probe cannot be killed or /proc cannot be read, and nothing is touched;
#   fails_when=the probe goes, it is waited for past its bound (or after the kill, or once /proc reads nothing), the bound changes, another pid is killed, or it runs after the first stat of the source;
#   why_new=the bound is new; seam=ls on PATH hangs, kill only recorded, sed of /proc failing; no_claim=a real FUSE deadlock
stalled_case() {
  PROBE_HANGS=1
  export PROBE_HANGS
  setup_case() { printf '%s\nlast\n' "$MARKER" > pve_ceph.conf; }
  STARTED=$(date +%s)
  run_case "$1" "$FIXTURES/pve8_ceph.conf"
  TOOK=$(( $(date +%s) - STARTED ))
  PROBE_HANGS=""
  check "$1: a source that does not answer: nothing touched, said, status 0" \
    "$(sed -n 2p "$CASE/dir/pve_ceph.conf")|$(chown_log)|$(grep -c 'did not answer' "$CASE/out")|$(cat "$CASE/rc")" "last||1|0"
  check "$1: the probe is abandoned after 10 seconds, never waited for" \
    "$([ "$TOOK" -ge 9 ] && [ "$TOOK" -le 14 ] && echo bounded || echo "took $TOOK s")|$(grep -v '^kill -0 ' "$CASE/kill.log")" \
    "bounded|kill -9 $(cat "$CASE/probe.log.pid")"
}
stalled_case stalled
PROC_UNREADABLE=1
export PROC_UNREADABLE
stalled_case stalled_noproc
run_case noproc "$FIXTURES/pve8_ceph.conf"
PROC_UNREADABLE=""
# A start time that could not be read at first proves nothing: a probe that
# hangs is still abandoned, not waited for, when a later read shows one.
PROC_LATER=first_unreadable
export PROC_LATER
stalled_case stalled_nostart
# Another process under the probe's pid: the probe was reaped, so it is
# waited for (its status is kept), not killed after 10 seconds.
PROC_LATER=reused
PROBE_SLOW=1
export PROBE_SLOW
run_case reused "$FIXTURES/pve8_ceph.conf"
PROC_LATER=""
check "a pid taken by another process: the probe ended, nothing killed, the copy written" \
  "$(cat "$CASE/kill.log" 2> /dev/null | grep -c '^kill -9')|$(sed -n 1p "$CASE/dir/pve_ceph.conf")|$(cat "$CASE/rc")" "0|$MARKER|0"
PROC_LATER=zombie
run_case zombie "$FIXTURES/pve8_ceph.conf"
PROC_LATER=""
PROBE_SLOW=""
check "a probe seen as a zombie has ended: nothing killed, the copy written" \
  "$(cat "$CASE/kill.log" 2> /dev/null | grep -c '^kill -9')|$(sed -n 1p "$CASE/dir/pve_ceph.conf")|$(cat "$CASE/rc")" "0|$MARKER|0"
check "no /proc: a probe that answers is waited for, the copy written" \
  "$(cat "$CASE/kill.log" 2> /dev/null | grep -c '^kill -9')|$(sed -n 1p "$CASE/dir/pve_ceph.conf")|$(cat "$CASE/rc")" "0|$MARKER|0"
run_case probed "$FIXTURES/pve8_ceph.conf"
check "a source that answers: probed once, nothing killed" \
  "$(sed "s#$FIXTURES#F#" "$CASE/probe.log")|$(cat "$CASE/kill.log" 2> /dev/null | grep -c '^kill -9')|$(cat "$CASE/rc")" "ls -a F|0|0"
run_case probe_skipped "$WORK/no-pve/ceph.conf"
check "no /etc/pve listed: no probe at all" "$([ -e "$CASE/probe.log" ] && echo probed)|$(cat "$CASE/rc")" "|0"
# Value: protects=a probe that ends without answering (killed under it) is no answer: nothing touched;
#   fails_when=the probe's status is ignored and the source is read in the foreground anyway;
#   why_new=found in review; seam=the ls stub kills the probe; no_claim=what killed it
PROBE_DIES=1
export PROBE_DIES
setup_case() { printf '%s\nlast\n' "$MARKER" > pve_ceph.conf; }
run_case probe_dies "$FIXTURES/pve8_ceph.conf"
PROBE_DIES=""
check "a probe that dies: nothing touched, said, status 0" \
  "$(sed -n 2p "$CASE/dir/pve_ceph.conf")|$(chown_log)|$(grep -c 'could not be checked' "$CASE/out")|$(cat "$CASE/rc")" "last||1|0"

# Value: protects=an empty quoted mon_host is no monitor, and DNS discovery (mon_dns_srv_name alone) is one;
#   fails_when=the "" value is copied as a monitor, or a DNS-only cluster writes no copy;
#   why_new=found in review; seam=none; no_claim=ceph's DNS lookup itself
printf '[global]\n\tfsid = 1\n\tmon_host = ""\n' > "$WORK/emptymon.conf"
run_case emptymon "$WORK/emptymon.conf"
check "an empty quoted mon_host: no monitor" "$(ls -A "$CASE/dir")|$(grep -c 'names no monitor' "$CASE/out")" "|1"
printf '[global]\n\tfsid = 1\n\tmon_dns_srv_name = ceph-mon\n' > "$WORK/dnsmon.conf"
run_case dnsmon "$WORK/dnsmon.conf"
check "DNS discovery alone: written" "$(sed 1,4d "$CASE/dir/pve_ceph.conf")" "[global]
	fsid = 1
	mon_dns_srv_name = ceph-mon"

# Value: protects=a copy that cannot be handed to the account is not left behind root's; the directory is given back;
#   fails_when=the failure branch no longer removes the file;
#   why_new=the copy is new; seam=chmod fails on the file; no_claim=none
CHMOD_FAILS='^600 '
run_case chmod_fails "$FIXTURES/pve8_ceph.conf"
CHMOD_FAILS=""
check "a copy that cannot be set 0600 is removed, said, status 0" \
  "$(ls -A "$CASE/dir")|$(grep -c 'Could not write' "$CASE/out")|$(cat "$CASE/rc")" "|1|0"

# Value: protects=a directory that cannot be given back to the account fails the run (the agent could not write its state);
#   fails_when=the give-back's failure is ignored;
#   why_new=the copy is new; seam=chown fails on the directory's give-back; no_claim=none
CHOWN_FAILS='^fivenines:fivenines [^ ]*/dir$'
run_case giveback_fails "$FIXTURES/pve8_ceph.conf"
CHOWN_FAILS=""
check "a directory not given back: status 1, said" \
  "$(cat "$CASE/rc")|$(grep -c 'Could not give' "$CASE/out")" "1|1"
CHOWN_FAILS='^0:0 '
run_case claim_fails "$FIXTURES/pve8_ceph.conf"
CHOWN_FAILS=""
check "a directory not made root's: no copy, given back, status 0" \
  "$(ls -A "$CASE/dir")|$(chown_log)|$(cat "$CASE/rc")" "|chown 0:0 D|chown fivenines:fivenines D||0"

CHOWN_FAILS='^0:0 |^fivenines:fivenines [^ ]*/dir$'
run_case claim_and_giveback_fail "$FIXTURES/pve8_ceph.conf"
CHOWN_FAILS=""
check "a directory neither made root's nor given back: status 1, said once" \
  "$(ls -A "$CASE/dir")|$(cat "$CASE/rc")|$(grep -c 'Could not give' "$CASE/out")" "|1|1"

# Value: protects=a source that is not a regular file (a FIFO would hang awk) or cannot be read is warned about, never read;
#   fails_when=the -f/-r guard goes;
#   why_new=no other case has a non-regular source; seam=none; no_claim=pmxcfs (root reads it there)
mkdir -p "$WORK/srcdir"
run_case src_not_file "$WORK/srcdir"
check "a source that is no regular file: nothing written, said, status 0" \
  "$(ls -A "$CASE/dir")|$(grep -c 'cannot be read' "$CASE/out")|$(cat "$CASE/rc")" "|1|0"

# Value: protects=an interrupt while the directory is root's (Ctrl-C, a job runner's TERM) never leaves it root-only: the window ignores it and the installer's trap runs after;
#   fails_when=the subshell or its trap '' goes; why_new=the window's signal handling is new;
#   seam=chown of the temporary file sends INT to its own process group (setsid); no_claim=SIGKILL
if command -v setsid > /dev/null 2>&1; then
  CASE="$WORK/interrupted"
  mkdir -p "$CASE/dir"
  chmod 750 "$CASE/dir"
  # shellcheck disable=SC2016
  setsid sh -c '
    CASE=$1
    print_success() { :; }
    print_warning() { :; }
    print_error() { :; }
    chown() {
      case "$*" in *.pve_ceph.conf.new) kill -INT 0 ;; esac
      return 0
    }
    . "$2"
    trap "echo trapped > \"\$CASE/trap\"; exit 130" INT
    write_pve_ceph_conf "$3" "$CASE/dir" fivenines
    echo returned > "$CASE/trap"
  ' sh "$CASE" "$WORK/fn.sh" "$FIXTURES/pve8_ceph.conf" < /dev/null > /dev/null 2>&1
  check "an interrupt in the window: the trap runs after, the directory 0750 again, the copy written" \
    "$(cat "$CASE/trap" 2> /dev/null)|$(mode_of "$CASE/dir")|$(mode_of "$CASE/dir/pve_ceph.conf")" "trapped|750|600"
else
  echo "  skip an interrupt in the window: no setsid"
fi

# Value: protects=a link or a file at the config directory's path is not written through;
#   fails_when=the directory check goes;
#   why_new=the copy is new; seam=none; no_claim=none
CASE="$WORK/notdir"
mkdir -p "$CASE"
ln -s "$WORK" "$CASE/dir-link"
(
  # shellcheck disable=SC2317,SC2329
  print_warning() { printf '[!] %s\n' "$1"; }
  # shellcheck disable=SC2317,SC2329
  chown() { echo "chown $*" >> "$CASE/chown.log"; }
  # shellcheck source=/dev/null
  . "$WORK/fn.sh"
  write_pve_ceph_conf "$FIXTURES/pve8_ceph.conf" "$CASE/dir-link" fivenines > "$CASE/out" 2>&1
  echo "$?" > "$CASE/rc"
)
check "a link at the directory's path: nothing written, status 0" \
  "$(cat "$CASE/rc")|$(chown_log)|$([ -e "$WORK/pve_ceph.conf" ] && echo written)" "0||"

# ---------------------------------------------------------------------------
# Where the system scripts call it: before the service (re)starts, with the
# config directory already the account's, and a failure to give it back
# fatal. Not in the user scripts: their agent's account cannot read the
# source either.
in_order() {
  _in_file=$1
  shift
  _in_line=0
  for _in_pat in "$@"; do
    _in_found=$(awk -v start="$_in_line" -v pat="$_in_pat" 'NR > start && index($0, pat) { print NR; exit }' "$_in_file")
    if [ -z "$_in_found" ]; then
      echo "no (missing after line $_in_line: $_in_pat)"
      return
    fi
    _in_line=$_in_found
  done
  echo yes
}
# Value: protects=the install and every update write the copy before the agent starts, and stop when the directory is not given back;
#   fails_when=a call is dropped, moved after the start, or loses its failure branch;
#   why_new=the call sites are new; seam=none; no_claim=what the run does (ci/test-distro.sh)
check "the setup writes the copy once the directory is the account's, before the service starts" \
  "$(in_order "$ROOT/fivenines_setup.sh" 'chown fivenines:fivenines /etc/fivenines_agent' \
    'write_pve_ceph_conf /etc/pve/ceph.conf /etc/fivenines_agent fivenines' \
    '  || exit_with_contact "Could not give /etc/fivenines_agent back' '      setup_systemd')" "yes"
check "the update writes the copy after the directory heal, before the restart" \
  "$(in_order "$ROOT/fivenines_update.sh" '        chown fivenines:fivenines /etc/fivenines_agent' \
    'write_pve_ceph_conf /etc/pve/ceph.conf /etc/fivenines_agent fivenines' \
    '  || exit_with_error "Could not give /etc/fivenines_agent back' 'systemctl restart fivenines-agent.service')" "yes"
check "the user scripts do not carry it" \
  "$(grep -l 'write_pve_ceph_conf' "$ROOT/fivenines_setup_user.sh" "$ROOT/fivenines_update_user.sh" | wc -l | tr -d ' ')" "0"

else

# ---------------------------------------------------------------------------
# --ceph-conf: the copies against the real ceph-conf and ceph CLI.
# ---------------------------------------------------------------------------
for f in pve8 pve5; do
  run_case "$f" "$FIXTURES/${f}_ceph.conf"
  cp "$CASE/dir/pve_ceph.conf" "$WORK/${f}_copy.conf"
  cp "$FIXTURES/${f}_ceph.conf" "$WORK/${f}_orig.conf"
done
chmod 644 "$WORK"/*.conf
chmod 755 "$WORK"
IMAGE="debian:bookworm-slim"
# The $ in the inline script is meant for the container's shell.
# shellcheck disable=SC2016
OUT=$(docker run --rm -v "$WORK:/w:ro" "$IMAGE" sh -c '
  apt-get update -qq > /dev/null && apt-get install -y -qq --no-install-recommends ceph-common > /dev/null 2>&1 || { echo "apt failed"; exit 1; }
  echo "version=$(ceph --version | cut -d" " -f3)"
  for f in pve8 pve5; do
    echo "$f.copy.stderr=$(ceph-conf -c /w/${f}_copy.conf --lookup fsid 2>&1 >/dev/null)"
    echo "$f.copy.fsid=$(ceph-conf -c /w/${f}_copy.conf --lookup fsid)"
    echo "$f.copy.keyring=$(ceph-conf -c /w/${f}_copy.conf --name client.fivenines --show-config-value keyring)"
    echo "$f.orig.keyring=$(ceph-conf -c /w/${f}_orig.conf --name client.fivenines --show-config-value keyring)"
  done
  echo "pve8.copy.mon_host=$(ceph-conf -c /w/pve8_copy.conf --lookup mon_host)"
  echo "pve5.copy.mon_addr=$(ceph-conf -c /w/pve5_copy.conf -s mon.pve1 --lookup mon_addr)"
  # Monitors that no longer answer (the copy older than a change of
  # monitors): the agent classifies this stderr as an unreachable cluster.
  mkdir -p /etc/ceph
  printf "[client.fivenines]\n\tkey = %s\n" "$(ceph-authtool --gen-print-key)" > /etc/ceph/ceph.client.fivenines.keyring
  timeout 60 ceph --connect-timeout 5 -c /w/pve8_copy.conf --name client.fivenines status -f json > /dev/null 2> /tmp/err
  echo "stale.rc=$?"
  echo "stale.stderr=$(tr "\n" " " < /tmp/err)"
' 2>&1)
printf '%s\n' "$OUT"
field() { printf '%s\n' "$OUT" | sed -n "s/^$1=//p" | head -n 1; }

check "ceph reads the PVE 8 copy without a word" "$(field pve8.copy.stderr)" ""
check "ceph reads the PVE 5 copy without a word" "$(field pve5.copy.stderr)" ""
check "the PVE 8 copy carries the fsid" "$(field pve8.copy.fsid)" "5b0f6c2e-3d8a-4e51-9c47-1f2a8b6d7e90"
check "the PVE 5 copy carries the fsid" "$(field pve5.copy.fsid)" "9d1c3a52-71e4-4b0a-8f36-2c5e8a1b4d07"
check "the PVE 8 copy names the monitors" "$(field pve8.copy.mon_host)" "10.10.10.11 10.10.10.12 10.10.10.13"
check "the PVE 5 copy names the legacy monitor address" "$(field pve5.copy.mon_addr)" "10.10.10.11:6789"
# The original points client.fivenines at /etc/pve/priv, which the agent's
# account cannot read: the reason [client] keyring is left out.
check "the PVE 8 original looks for the key in /etc/pve/priv" \
  "$(field pve8.orig.keyring | cut -d, -f1)" "/etc/pve/priv/ceph.client.fivenines.keyring"
check "the PVE 5 original looks for the key in /etc/pve/priv" \
  "$(field pve5.orig.keyring | cut -d, -f1)" "/etc/pve/priv/ceph.client.fivenines.keyring"
check "the PVE 8 copy looks for the key in /etc/ceph first" \
  "$(field pve8.copy.keyring | cut -d, -f1)" "/etc/ceph/ceph.client.fivenines.keyring"
check "the PVE 5 copy looks for the key in /etc/ceph first" \
  "$(field pve5.copy.keyring | cut -d, -f1)" "/etc/ceph/ceph.client.fivenines.keyring"
STALE=$(field stale.stderr | tr '[:upper:]' '[:lower:]')
check "monitors that do not answer: ceph fails" "$(field stale.rc | grep -qvx 0 && echo failed)" "failed"
# The words fivenines_agent/ceph.py's _classify_error reads as unreachable.
check "monitors that do not answer: an error the agent reads as unreachable" \
  "$(printf '%s' "$STALE" | grep -qE 'connect|unreachable|no mon|timed out|timeout' && echo unreachable)" "unreachable"

fi

echo ""
echo "PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
