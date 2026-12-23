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
# The PATH each case's subshell runs with, built once here: a subshell that
# read $PATH after another one set it would read the caller's, not the
# other's (shellcheck SC2030/SC2031).
STUB_PATH="$WORK/stubs:$PATH"
UPDATER_PATH="$WORK/svcstubs:$STUB_PATH"

sed -n '/^write_pve_ceph_conf()/,/^}/p' "$ROOT/fivenines_common.sh" > "$WORK/fn.sh"
# The probe's bound cut from 10 seconds to 2, for the cases that check what
# happens after it; `stalled`, here and in the updater, waits the real one.
# shellcheck disable=SC2016
sed 's/"$pcc_tenths" -ge 100 /"$pcc_tenths" -ge 20 /' "$WORK/fn.sh" > "$WORK/fn-2s.sh"
FN=fn.sh

# The probe of /etc/pve runs ls in a child shell, which no function reaches:
# an ls first on PATH records each call in $PROBE_LOG; with $PROBE_HANGS it
# never answers in time (25 seconds), with $PROBE_DIES a signal ends it, with
# $LS_FAILS it fails (status 2, as on ENOTCONN); a cat first on PATH is killed by a signal with $CAT_KILLED.
REAL_LS="$(command -v ls)"
mkdir -p "$WORK/stubs"
cat > "$WORK/stubs/ls" <<STUB
#!/bin/sh
echo "ls \$*" >> "\$PROBE_LOG"
if [ -n "\${PROBE_DIES:-}" ]; then
  kill -9 "\$\$"
fi
if [ -n "\${LS_FAILS:-}" ]; then
  exit 2
fi
if [ -n "\${PROBE_HANGS:-}" ]; then
  sleep 25
fi
exec "$REAL_LS" "\$@"
STUB
command chmod 755 "$WORK/stubs/ls"
REAL_CAT="$(command -v cat)"
cat > "$WORK/stubs/cat" <<STUB
#!/bin/sh
if [ -n "\${CAT_KILLED:-}" ]; then
  kill -9 "\$\$"
fi
exec "$REAL_CAT" "\$@"
STUB
command chmod 755 "$WORK/stubs/cat"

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
# with $PROBE_HANGS the probe of the source's directory never answers in time,
# with $PROBE_DIES its listing is ended by a signal, with $CAT_KILLED its read is.
# with $MKTEMP_FAILS no directory can be made for the probe, with $SELF_PIPE
# the claim of the directory sends PIPE to the process making it.
# The probe's ls calls go to $CASE/probe.log, its directory (mktemp -d) under
# $CASE/tmp; kill only records its arguments in $CASE/kill.log.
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
      case "$*" in
        "0:0 $CASE/dir") [ -z "${SELF_PIPE:-}" ] || sh -c 'kill -PIPE "$PPID"' ;;
      esac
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
    kill() { echo "kill $*" >> "$CASE/kill.log"; }
    # shellcheck disable=SC2317,SC2329
    mktemp() {
      if [ -n "${MKTEMP_FAILS:-}" ]; then
        return 1
      fi
      command mktemp "$@"
    }
    PATH="$STUB_PATH"
    PROBE_LOG="$CASE/probe.log"
    TMPDIR="$CASE/tmp"
    mkdir -p "$TMPDIR"
    export PATH PROBE_LOG TMPDIR
    # shellcheck disable=SC2317,SC2329
    chmod() {
      if [ -n "${CHMOD_FAILS:-}" ] && printf '%s\n' "$*" | grep -qE "$CHMOD_FAILS"; then
        return 1
      fi
      command chmod "$@"
    }
    # shellcheck source=/dev/null
    . "$WORK/$FN"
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
# Value: protects=a closed output (SIGPIPE) while the directory is root's never leaves it root-only: the give-back still runs;
#   fails_when=the claim's subshell stops ignoring PIPE;
#   why_new=the Codex review of #410; seam=the claim sends PIPE to its own subshell; no_claim=a real closed pipe
SELF_PIPE=1
export SELF_PIPE
run_case piped "$FIXTURES/pve8_ceph.conf"
SELF_PIPE=""
check "SIGPIPE while the directory is root's: written and given back" \
  "$(chown_log)|$(sed -n 1p "$CASE/dir/pve_ceph.conf")" \
  "chown 0:0 D|chown fivenines:fivenines D/.pve_ceph.conf.new|chown fivenines:fivenines D||$MARKER"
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

# Value: protects=a deadlocked pmxcfs never hangs the install or the update, even when the probe never ends, and nothing is touched;
#   fails_when=the probe goes, it is waited for (or past its bound), the bound changes, its answer is not required, or it runs after the first stat of the source;
#   why_new=the bound is new; seam=ls on PATH hangs or kills the probe; no_claim=a real FUSE deadlock
# $1 case name, $2 the bound in seconds: 10, as shipped, or 2 (fn-2s.sh)
stalled_case() {
  setup_case() { printf '%s\nlast\n' "$MARKER" > pve_ceph.conf; }
  STARTED=$(date +%s)
  run_case "$1" "$FIXTURES/pve8_ceph.conf"
  TOOK=$(( $(date +%s) - STARTED ))
  check "$1: nothing touched, said, status 0, the probe's directory left" \
    "$(sed -n 2p "$CASE/dir/pve_ceph.conf")|$(chown_log)|$(grep -c 'did not answer' "$CASE/out")|$(cat "$CASE/rc")|$(find "$CASE/tmp" -mindepth 1 -maxdepth 1 | wc -l)" "last||1|0|1"
  check "$1: the probe is never signalled" "$(cat "$CASE/kill.log" 2> /dev/null)" ""
  check "$1: the probe is abandoned after $2 seconds, never waited for" \
    "$([ "$TOOK" -ge "$(($2 - 1))" ] && [ "$TOOK" -le "$(($2 + 4))" ] && echo bounded || echo "took $TOOK s")" "bounded"
}
PROBE_HANGS=1
export PROBE_HANGS
stalled_case stalled 10
PROBE_HANGS=""
check "the bound of 2 seconds is the only change in the function the next two run" \
  "$(diff "$WORK/fn.sh" "$WORK/fn-2s.sh" | grep -c '^[<>]')|$(grep -c 'pcc_tenths" -ge 20 ]' "$WORK/fn-2s.sh")" "2|1"
FN=fn-2s.sh
# A listing or a read a signal ended is no answer either (an error is one).
PROBE_DIES=1
export PROBE_DIES
stalled_case probe_dies 2
PROBE_DIES=""
CAT_KILLED=1
export CAT_KILLED
stalled_case cat_killed 2
CAT_KILLED=""
FN=fn.sh
# Value: protects=no directory for the probe (a full disk) never lets the read of pmxcfs run unbounded: nothing is read or touched;
#   fails_when=a failed mktemp falls through to the source's stat and read again;
#   why_new=the adversarial reviews of #410 (the updater's TMPDIR is its state directory); seam=mktemp fails; no_claim=a real full disk
MKTEMP_FAILS=1
export MKTEMP_FAILS
setup_case() { printf '%s\nlast\n' "$MARKER" > pve_ceph.conf; }
run_case no_probe_dir "$FIXTURES/pve8_ceph.conf"
MKTEMP_FAILS=""
check "no directory for the probe: nothing read or touched, said, status 0" \
  "$(sed -n 2p "$CASE/dir/pve_ceph.conf")|$(chown_log)|$([ -e "$CASE/probe.log" ] && echo probed)|$(grep -c 'No directory could be made' "$CASE/out")|$(cat "$CASE/rc")" "last|||1|0"
run_case probed "$FIXTURES/pve8_ceph.conf"
check "a source that answers: probed once, written, the probe's directory removed" \
  "$(sed "s#$FIXTURES#F#" "$CASE/probe.log")|$(sed -n 1p "$CASE/dir/pve_ceph.conf")|$(ls -A "$CASE/tmp")|$(cat "$CASE/rc")" "ls -a F|$MARKER||0"
LS_FAILS=1
export LS_FAILS
run_case ls_fails "$FIXTURES/pve8_ceph.conf"
LS_FAILS=""
check "a listing that fails is an answer: the copy written" \
  "$(sed -n 1p "$CASE/dir/pve_ceph.conf")|$(grep -c 'did not answer' "$CASE/out")|$(cat "$CASE/rc")" "$MARKER|0|0"
run_case probe_skipped "$WORK/no-pve/ceph.conf"
check "no /etc/pve listed: no probe at all" "$([ -e "$CASE/probe.log" ] && echo probed)|$(cat "$CASE/rc")" "|0"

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
  FAIL=$((FAIL + 1))
  echo "  FAIL an interrupt in the window: not run, no setsid here"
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
# The update writes it once the agent is stopped and before either of its
# paths (the hand-over to the updater, which exits 0 on its own, and the
# install without one), never after the hand-over (#410). Before the heal of
# the directory's owner is fine: the function claims the directory itself and
# gives it back fivenines:fivenines 750, what the heal sets, which then still
# runs on both paths for a host with no copy to write.
check "the update writes the copy with the agent stopped, before the hand-over to the updater and before the restart" \
  "$(in_order "$ROOT/fivenines_update.sh" '    systemctl stop fivenines-agent.service' \
    'write_pve_ceph_conf /etc/pve/ceph.conf /etc/fivenines_agent fivenines' \
    '  || exit_with_error "Could not give /etc/fivenines_agent back' \
    'install_updater_files "' '    chown fivenines:fivenines /etc/fivenines_agent' \
    'exec sh /usr/local/libexec/fivenines/fivenines_updater.sh' \
    '        chown fivenines:fivenines /etc/fivenines_agent' 'systemctl restart fivenines-agent.service')" "yes"
check "the user scripts do not carry it" \
  "$(grep -l 'write_pve_ceph_conf' "$ROOT/fivenines_setup_user.sh" "$ROOT/fivenines_update_user.sh" | wc -l | tr -d ' ')" "0"

# ---------------------------------------------------------------------------
# The background updater (fivenines_updater.sh, #410): it switches releases
# without the installers, so its restart_agent stops the agent, refreshes the
# copy with its own write_pve_ceph_conf (identical to fivenines_common.sh's:
# ci/build-scripts.sh), then starts it. Run here with its own functions, the
# init system's commands stubbed: each records its call and the agent's state
# in $CASE/svc.log, chown records the agent's state when the copy lands. The
# whole run is ci/test-updater.sh (containers) and ci/test-updater-real.sh.
sed -n '/^write_pve_ceph_conf()/,/^}/p; /^restart_agent()/,/^}/p; /^stop_agent()/,/^}/p; /^start_agent()/,/^}/p; /^refresh_pve_ceph_conf()/,/^}/p' \
  "$ROOT/fivenines_updater.sh" > "$WORK/updater_fn.sh"
# Value: protects=the updater writes the copy exactly as the installers do (allowlist, give-back, pmxcfs probe, an operator's file kept);
#   fails_when=its copy of write_pve_ceph_conf drifts from fivenines_common.sh's;
#   why_new=the updater's copy is new; seam=none; no_claim=none (ci/build-scripts.sh --check says the same in CI)
check "the updater carries fivenines_common.sh's write_pve_ceph_conf, unchanged" \
  "$(sed -n '/^write_pve_ceph_conf()/,/^}/p' "$ROOT/fivenines_updater.sh" | cksum)" "$(cksum < "$WORK/fn.sh")"
# The harness runs as a process of its own ($$ is the updater's shell, which
# a signal test reaches). Its arguments: the case directory, the init system,
# the source. $STOP_FAILS, $START_FAILS, $RESTART_FAILS: those commands fail; $RC_STATUS: what
# rc-service status returns; $SEND_TERM: chown of the copy sends TERM to the
# updater's shell; $AGENT_UID: the account's uid (4242). The directory's owner is
# $CASE/owner (the account's unless the case wrote another), which chown of
# the directory sets and stat reads: the tests run unprivileged.
cat > "$WORK/updater_harness.sh" <<'HARNESS'
CASE=$1
INIT=$2
PVE_CEPH_CONF=$3
AGENT_CONFIG_DIR="$CASE/dir"
AGENT_USER=fivenines
log() { printf '[log] %s\n' "$1"; }
print_success() { log "$1"; }
print_warning() { log "warning: $1"; }
print_error() { log "error: $1"; }
agent_state() { cat "$CASE/agent"; }
[ -f "$CASE/owner" ] || echo "$AGENT_UID" > "$CASE/owner"
chown() {
  echo "chown $* [$(agent_state)]" >> "$CASE/chown.log"
  case "$*" in
    *.pve_ceph.conf.new)
      [ -z "${SEND_TERM:-}" ] || kill -TERM $$
      [ -z "${SEND_PIPE:-}" ] || kill -PIPE $$
      ;;
  esac
  if [ -n "${CHOWN_FAILS:-}" ] && printf '%s\n' "$*" | grep -qE "$CHOWN_FAILS"; then
    return 1
  fi
  case "$*" in
    "0:0 $AGENT_CONFIG_DIR") echo 0 > "$CASE/owner" ;;
    "fivenines:fivenines $AGENT_CONFIG_DIR") echo "$AGENT_UID" > "$CASE/owner" ;;
  esac
  return 0
}
stat() {
  if [ "$*" = "-c %u $AGENT_CONFIG_DIR" ]; then
    cat "$CASE/owner"
  else
    command stat "$@"
  fi
}
. "$4"
trap 'exit 1' INT TERM HUP
rc=0
restart_agent || rc=$?
echo "$rc" > "$CASE/rc"
HARNESS
# systemctl and rc-service (no shell function can carry a dash in its name).
mkdir -p "$WORK/svcstubs"
for _svc in systemctl rc-service; do
  cat > "$WORK/svcstubs/$_svc" <<STUB
#!/bin/sh
echo "$_svc \$* [\$(cat "\$CASE/agent")]" >> "\$CASE/svc.log"
case "\$*" in
  *stop*) [ -z "\${STOP_FAILS:-}" ] || exit 1; echo stopped > "\$CASE/agent" ;;
  *status*) [ "\${RC_STATUS:-0}" != 3 ] || echo stopped > "\$CASE/agent"; exit "\${RC_STATUS:-0}" ;;
  *restart*) [ -z "\${RESTART_FAILS:-}" ] || exit 1; echo running > "\$CASE/agent" ;;
  *start*) [ -z "\${START_FAILS:-}" ] || exit 1; echo running > "\$CASE/agent" ;;
esac
exit 0
STUB
  command chmod 755 "$WORK/svcstubs/$_svc"
done
# run_restart NAME INIT SOURCE: the agent running, a fresh 0750 directory
# (SETUP_CASE runs in it first, when defined); the harness's status in
# $CASE/exit, its output in $CASE/out.
# How SIGPIPE stands when the updater's shell starts: a non-interactive shell
# cannot trap a signal ignored at its entry (POSIX), and a runner, like
# systemd (IgnoreSIGPIPE=yes), may start it ignored. Each case sets it
# ($PIPE_AT_ENTRY ignored, else default), so the result is the same on every
# host and both states are tested.
with_pipe_at_entry() {
  if [ "${PIPE_AT_ENTRY:-default}" = "ignored" ]; then
    (trap '' PIPE; exec "$@")
  elif env --default-signal=PIPE true 2> /dev/null; then
    env --default-signal=PIPE "$@"
  else
    python3 -c 'import os, signal, sys; signal.signal(signal.SIGPIPE, signal.SIG_DFL); os.execvp(sys.argv[1], sys.argv[1:])' "$@"
  fi
}
pipe_ignored_here() {
  # SIGPIPE is signal 13: bit 12 of SigIgn.
  awk '/^SigIgn:/ { v = substr($2, length($2) - 3); exit } END { print v }' /proc/$$/status 2> /dev/null
}
echo "  (SIGPIPE ignored mask of this shell, last 4 hex digits: $(pipe_ignored_here); bit 0x1000 is PIPE)"
run_restart() {
  CASE="$WORK/u_$1"
  mkdir -p "$CASE/dir" "$CASE/tmp"
  chmod 750 "$CASE/dir"
  echo running > "$CASE/agent"
  if command -v setup_case > /dev/null 2>&1; then
    (cd "$CASE/dir" && setup_case)
  fi
  (
    PATH="$UPDATER_PATH"
    PROBE_LOG="$CASE/probe.log"
    TMPDIR="$CASE/tmp"
    # Never 0, whoever runs the tests: as root, id -u would make the
    # account's directory and root's read the same.
    AGENT_UID=4242
    export PATH PROBE_LOG TMPDIR AGENT_UID CASE
    with_pipe_at_entry sh "$WORK/updater_harness.sh" "$CASE" "$2" "$3" "$WORK/updater_fn.sh" > "$CASE/out" 2>&1
    echo "$?" > "$CASE/exit"
  )
  unset -f setup_case 2> /dev/null || true
}
svc_log() { tr '\n' '|' < "$CASE/svc.log"; }
# The agent's state when the copy landed, '' when it did not.
landed() { sed -n 's/^chown fivenines:fivenines .*\.pve_ceph\.conf\.new \[\(.*\)\]$/\1/p' "$CASE/chown.log" 2> /dev/null; }

# Value: protects=a release switch or rollback by the background updater rewrites the copy with the agent stopped, under systemd and OpenRC;
#   fails_when=the refresh goes, runs before the stop or after the start, or the restart is one command again;
#   why_new=the updater never wrote the copy (#410); seam=systemctl, rc-service and chown stubbed; no_claim=the real init systems (ci/test-updater-real.sh)
run_restart systemd systemd "$FIXTURES/pve8_ceph.conf"
check "updater, systemd: stopped, written with the agent stopped, started, status 0" \
  "$(svc_log)|$(landed)|$(sed -n 1p "$CASE/dir/pve_ceph.conf")|$(cat "$CASE/rc")|$(cat "$CASE/agent")" \
  "systemctl daemon-reload [running]|systemctl stop fivenines-agent.service [running]|systemctl start fivenines-agent.service [stopped]||stopped|$MARKER|0|running"
check "updater, systemd: the copy is exactly the installers' one" \
  "$(cat "$CASE/dir/pve_ceph.conf")" "$(cat "$WORK/pve8/dir/pve_ceph.conf")"
run_restart openrc openrc "$FIXTURES/pve8_ceph.conf"
check "updater, OpenRC: stopped, written with the agent stopped, started, status 0" \
  "$(svc_log)|$(landed)|$(sed -n 1p "$CASE/dir/pve_ceph.conf")|$(cat "$CASE/rc")|$(cat "$CASE/agent")" \
  "rc-service fivenines-agent stop [running]|rc-service fivenines-agent start [stopped]||stopped|$MARKER|0|running"

# Value: protects=the copy is never refreshed under a running agent: a stop that fails restarts as before and leaves the copy;
#   fails_when=the refresh runs whatever the stop said, or the agent is not restarted then;
#   why_new=the stop is new in the updater; seam=the stop fails; no_claim=none
setup_case() { printf '%s\nlast\n' "$MARKER" > pve_ceph.conf; }
STOP_FAILS=1
RC_STATUS=0
export STOP_FAILS RC_STATUS
run_restart stop_fails systemd "$FIXTURES/pve8_ceph.conf"
check "updater, systemd: a stop that fails: restarted, the copy left, status 0" \
  "$(svc_log)|$(landed)|$(sed -n 2p "$CASE/dir/pve_ceph.conf")|$(cat "$CASE/rc")|$(grep -c 'did not stop' "$CASE/out")" \
  "systemctl daemon-reload [running]|systemctl stop fivenines-agent.service [running]|systemctl restart fivenines-agent.service [running]|||last|0|1"
setup_case() { printf '%s\nlast\n' "$MARKER" > pve_ceph.conf; }
run_restart openrc_stop_fails openrc "$FIXTURES/pve8_ceph.conf"
check "updater, OpenRC: a stop that fails on a running service: restarted, the copy left" \
  "$(svc_log)|$(landed)|$(sed -n 2p "$CASE/dir/pve_ceph.conf")|$(cat "$CASE/rc")" \
  "rc-service fivenines-agent stop [running]|rc-service fivenines-agent status [running]|rc-service fivenines-agent restart [running]|||last|0"
# A restart that fails is said (1); OpenRC's falls back on a start.
RESTART_FAILS=1
export RESTART_FAILS
setup_case() { printf '%s\nlast\n' "$MARKER" > pve_ceph.conf; }
run_restart restart_fails systemd "$FIXTURES/pve8_ceph.conf"
check "updater, systemd: a stop and a restart that fail: status 1, the copy left" \
  "$(cat "$CASE/rc")|$(landed)|$(sed -n 2p "$CASE/dir/pve_ceph.conf")" "1||last"
setup_case() { printf '%s\nlast\n' "$MARKER" > pve_ceph.conf; }
run_restart openrc_restart_fails openrc "$FIXTURES/pve8_ceph.conf"
check "updater, OpenRC: a restart that fails falls back on a start: status 0, the copy left" \
  "$(svc_log)|$(landed)|$(sed -n 2p "$CASE/dir/pve_ceph.conf")|$(cat "$CASE/rc")|$(cat "$CASE/agent")" \
  "rc-service fivenines-agent stop [running]|rc-service fivenines-agent status [running]|rc-service fivenines-agent restart [running]|rc-service fivenines-agent start [running]|||last|0|running"
START_FAILS=1
export START_FAILS
run_restart openrc_restart_start_fail openrc "$FIXTURES/pve8_ceph.conf"
START_FAILS=""
RESTART_FAILS=""
check "updater, OpenRC: a restart and a start that fail: status 1" "$(cat "$CASE/rc")" "1"
# OpenRC may fail the stop of a service already stopped: its status says.
RC_STATUS=3
run_restart openrc_already_stopped openrc "$FIXTURES/pve8_ceph.conf"
STOP_FAILS=""
RC_STATUS=0
check "updater, OpenRC: a service already stopped (status 3): written with it stopped, started" \
  "$(svc_log)|$(landed)|$(sed -n 1p "$CASE/dir/pve_ceph.conf")|$(cat "$CASE/rc")|$(cat "$CASE/agent")" \
  "rc-service fivenines-agent stop [running]|rc-service fivenines-agent status [running]|rc-service fivenines-agent start [stopped]||stopped|$MARKER|0|running"

# Value: protects=a host without Ceph is not touched by a release switch, and a pmxcfs-served node without ceph.conf loses the copy;
#   fails_when=the updater writes or removes anything without a reason, or a missing source fails the switch;
#   why_new=the updater's call is new; seam=none; no_claim=none
run_restart no_ceph systemd "$WORK/no-pve/ceph.conf"
check "updater, no Proxmox VE: nothing touched, started, status 0" \
  "$(ls -A "$CASE/dir")|$(mode_of "$CASE/dir")|$([ -e "$CASE/chown.log" ] && echo chowned)|$(cat "$CASE/rc")|$(cat "$CASE/agent")" "|750||0|running"
mkdir -p "$WORK/served/pve"
: > "$WORK/served/pve/.version"
setup_case() { printf '%s\nold\n' "$MARKER" > pve_ceph.conf; }
run_restart gone systemd "$WORK/served/pve/ceph.conf"
check "updater, pmxcfs serves no ceph.conf: the copy removed, started" \
  "$(ls -A "$CASE/dir")|$(cat "$CASE/rc")|$(cat "$CASE/agent")" "|0|running"

# Value: protects=a deadlocked pmxcfs never stops a release switch: the copy is left, the agent started within the bound;
#   fails_when=the updater waits on the probe or treats it as a failure;
#   why_new=the updater's call is new; seam=ls on PATH hangs; no_claim=a real FUSE deadlock
setup_case() { printf '%s\nlast\n' "$MARKER" > pve_ceph.conf; }
PROBE_HANGS=1
export PROBE_HANGS
STARTED=$(date +%s)
run_restart stalled systemd "$FIXTURES/pve8_ceph.conf"
TOOK=$(( $(date +%s) - STARTED ))
PROBE_HANGS=""
check "updater, a probe that never answers: the copy left, started, status 0, within the bound" \
  "$(sed -n 2p "$CASE/dir/pve_ceph.conf")|$(grep -c 'did not answer' "$CASE/out")|$(cat "$CASE/rc")|$(cat "$CASE/agent")|$([ "$TOOK" -le 14 ] && echo bounded || echo "took $TOOK s")" \
  "last|1|0|running|bounded"

# Value: protects=a config directory left root's (no agent can run) is reported as such (2), the agent still started; one whose claim never changed it is not;
#   fails_when=the give-back's failure is ignored, the agent is left stopped, or a refused chown on an untouched directory fails the switch;
#   why_new=the updater's handling of it is new; seam=chown fails, $AGENT_UID names another owner; no_claim=the rollback that follows (ci/test-updater.sh)
CHOWN_FAILS='^fivenines:fivenines [^ ]*/u_giveback[^ ]*/dir$'
export CHOWN_FAILS
run_restart giveback_fails systemd "$FIXTURES/pve8_ceph.conf"
check "updater, the directory not given back: status 2, said, the agent started" \
  "$(cat "$CASE/rc")|$(grep -c 'error: .*is not the fivenines account' "$CASE/out")|$(cat "$CASE/agent")|$(cat "$CASE/owner")" "2|1|running|0"
# An immutable /etc: neither the claim nor the give-back changes anything.
CHOWN_FAILS='^(0:0|fivenines:fivenines) [^ ]*/u_giveback[^ ]*/dir$'
run_restart giveback_fails_untouched systemd "$FIXTURES/pve8_ceph.conf"
CHOWN_FAILS=""
check "updater, a give-back refused on a directory still the account's: status 0" \
  "$(cat "$CASE/rc")|$(grep -c 'is not the fivenines account' "$CASE/out")|$(cat "$CASE/agent")" "0|0|running"

# Value: protects=a config directory an earlier run left root's (killed between the claim and the give-back) is given back at the next restart, even when the write has nothing to do;
#   fails_when=the owner is read back only when the write failed, or the give-back is not retried;
#   why_new=the red team and Codex reviews of #410; seam=chown and stat stubbed (the owner a file); no_claim=a real root-owned directory (ci/test-updater.sh)
setup_case() { echo 0 > ../owner; }
run_restart left_root systemd "$WORK/no-pve/ceph.conf"
check "updater, a directory an earlier run left root's, no Ceph: given back, status 0" \
  "$(cat "$CASE/rc")|$(cat "$CASE/owner")|$(grep -c 'was root.s: given back' "$CASE/out")|$(cat "$CASE/agent")" "0|4242|1|running"
CHOWN_FAILS='^fivenines:fivenines [^ ]*/u_left_root_stays/dir$'
setup_case() { echo 0 > ../owner; }
run_restart left_root_stays systemd "$WORK/no-pve/ceph.conf"
CHOWN_FAILS=""
check "updater, a directory left root's that cannot be given back: status 2, said" \
  "$(cat "$CASE/rc")|$(grep -c 'error: .*is not the fivenines account' "$CASE/out")|$(cat "$CASE/agent")" "2|1|running"
# Value: protects=a config directory that is a link or is missing is never chowned by name nor read as the account's, and no switch fails over it (no release can change it);
#   fails_when=the owner check follows the link (root would chown what it names) or a missing directory fails the switch;
#   why_new=the pass 2 review of #410; seam=stat stubbed to read root's, so only the early return keeps the give-back away
setup_case() { echo 0 > ../owner; mkdir ../real; cd .. && rm -rf dir && ln -s real dir; }
run_restart dir_link systemd "$FIXTURES/pve8_ceph.conf"
check "updater, a config directory that is a link: status 0, never chowned, nothing written through it, started" \
  "$(cat "$CASE/rc")|$(cat "$CASE/chown.log" 2> /dev/null | grep -c " $CASE/dir \[")|$(find "$CASE/real" -mindepth 1 | wc -l)|$(cat "$CASE/agent")" "0|0|0|running"
setup_case() { echo 0 > ../owner; cd .. && rm -rf dir; }
run_restart dir_missing systemd "$FIXTURES/pve8_ceph.conf"
check "updater, no config directory: status 0, never chowned, started" \
  "$(cat "$CASE/rc")|$(cat "$CASE/chown.log" 2> /dev/null | grep -c " $CASE/dir \[")|$([ -e "$CASE/dir" ] && echo made || echo absent)|$(cat "$CASE/agent")" "0|0|absent|running"
START_FAILS=1
export START_FAILS
run_restart start_fails systemd "$FIXTURES/pve8_ceph.conf"
check "updater, a start that fails: status 1" "$(cat "$CASE/rc")|$(cat "$CASE/agent")" "1|stopped"
# No agent can start in a directory not the account's: that, not the start,
# is what the switch must hear (2), or the health window blames the release.
CHOWN_FAILS='^fivenines:fivenines [^ ]*/u_giveback[^ ]*/dir$'
run_restart giveback_and_start_fail systemd "$FIXTURES/pve8_ceph.conf"
START_FAILS=""
CHOWN_FAILS=""
check "updater, the directory not given back and a start that fails: status 2" \
  "$(cat "$CASE/rc")|$(cat "$CASE/agent")" "2|stopped"
# No init system the updater knows: nothing stopped, written or started.
run_restart no_init none "$FIXTURES/pve8_ceph.conf"
check "updater, no known init system: status 0, nothing done" \
  "$(cat "$CASE/rc")|$([ -e "$CASE/svc.log" ] && echo called)|$([ -e "$CASE/chown.log" ] && echo chowned)|$(ls -A "$CASE/dir")" "0|||"

# Value: protects=a signal while the agent is stopped (the updater's unit stopped) never leaves it stopped: started first, then the run ends;
#   fails_when=the signal's hold goes, or the run goes on after it;
#   why_new=the stop is new in the updater; seam=chown of the copy sends TERM to the updater's shell; no_claim=SIGKILL
SEND_TERM=1
export SEND_TERM
run_restart signalled systemd "$FIXTURES/pve8_ceph.conf"
SEND_TERM=""
check "updater, TERM while the agent is stopped: started, then the run ends (status 1)" \
  "$(cat "$CASE/agent")|$(cat "$CASE/exit")|$([ -e "$CASE/rc" ] && echo returned)|$(mode_of "$CASE/dir")" "running|1||750"
# A closed output (an installer's pipe: fivenines_update.sh runs the
# updater with SIGPIPE at its default) is held the same way.
SEND_PIPE=1
export SEND_PIPE
run_restart piped systemd "$FIXTURES/pve8_ceph.conf"
check "updater, PIPE while the agent is stopped: started, then the run ends (status 1)" \
  "$(cat "$CASE/agent")|$(cat "$CASE/exit")|$([ -e "$CASE/rc" ] && echo returned)|$(mode_of "$CASE/dir")" "running|1||750"
# SIGPIPE ignored when the updater started (systemd's IgnoreSIGPIPE=yes):
# the trap cannot catch it, and nothing needs to: the PIPE ends nothing, the
# run goes on to the end, the copy written and the agent started.
PIPE_AT_ENTRY=ignored
run_restart piped_ignored systemd "$FIXTURES/pve8_ceph.conf"
PIPE_AT_ENTRY=""
SEND_PIPE=""
check "updater, PIPE ignored at entry: nothing ends, the copy written, started, status 0" \
  "$(cat "$CASE/agent")|$(cat "$CASE/exit")|$(cat "$CASE/rc" 2> /dev/null)|$(grep -c '^[[:space:]]*mon_host = ' "$CASE/dir/pve_ceph.conf" 2> /dev/null)|$(mode_of "$CASE/dir")" "running|0|0|1|750"

# Value: protects=the updater restarts the agent through restart_agent at a switch and at a rollback, and a directory no agent can use fails the switch rather than being judged against the release;
#   fails_when=a switch or a rollback restarts the service directly again, or the status 2 is dropped;
#   why_new=the call sites are new; seam=none; no_claim=what the run does (ci/test-updater.sh)
# shellcheck disable=SC2016 # the patterns are the script's own text
check "updater: a switch restarts through restart_agent, and a directory no agent can use fails it" \
  "$(in_order "$ROOT/fivenines_updater.sh" 'switch_to_target() {' 'restart_agent || sw_rc=$?' \
    'if [ "$sw_rc" = "2" ]; then' 'return 1' 'start_health_window' 'J_PHASE=restarted')" "yes"
check "updater: a rollback restarts through restart_agent" \
  "$(in_order "$ROOT/fivenines_updater.sh" 'roll_back() {' 'if ! restart_agent; then' \
    'the next run tries again' 'await_health')" "yes"

else

# ---------------------------------------------------------------------------
# --ceph-conf: the copies against the real ceph-conf and ceph CLI.
# ---------------------------------------------------------------------------
# Each copy under the name the agent passes (pve_ceph.conf), each original
# under PVE's (ceph.conf): ceph names the cluster after a -c file it is not
# told otherwise, and the key path follows the cluster name.
for f in pve8 pve5; do
  run_case "$f" "$FIXTURES/${f}_ceph.conf"
  mkdir -p "$WORK/w/$f"
  cp "$CASE/dir/pve_ceph.conf" "$WORK/w/$f/pve_ceph.conf"
  cp "$FIXTURES/${f}_ceph.conf" "$WORK/w/$f/ceph.conf"
done
chmod 644 "$WORK"/w/*/*.conf
chmod 755 "$WORK" "$WORK/w" "$WORK"/w/*
IMAGE="debian:bookworm-slim"
# The $ in the inline script is meant for the container's shell.
# shellcheck disable=SC2016
OUT=$(docker run --rm -v "$WORK/w:/w:ro" "$IMAGE" sh -c '
  # A slow mirror gets a minute, then a second try at its own pace. What apt
  # says goes to the log, never into the answers read below.
  patient_apt() {
    timeout -k 10 60 apt-get "$@" || apt-get "$@"
  }
  { patient_apt update -qq \
    && patient_apt install -y -qq --no-install-recommends --download-only ceph-common \
    && apt-get install -y -qq --no-install-recommends ceph-common; } > /dev/null || { echo "apt failed"; exit 1; }
  echo "version=$(ceph --version | cut -d" " -f3)"
  # The copy is read as the agent passes it: --cluster ceph -c pve_ceph.conf.
  for f in pve8 pve5; do
    echo "$f.copy.stderr=$(ceph-conf --cluster ceph -c /w/$f/pve_ceph.conf --lookup fsid 2>&1 >/dev/null)"
    echo "$f.copy.fsid=$(ceph-conf --cluster ceph -c /w/$f/pve_ceph.conf --lookup fsid)"
    echo "$f.copy.keyring=$(ceph-conf --cluster ceph -c /w/$f/pve_ceph.conf --name client.fivenines --show-config-value keyring)"
    echo "$f.orig.keyring=$(ceph-conf -c /w/$f/ceph.conf --name client.fivenines --show-config-value keyring)"
  done
  echo "pve8.copy.nocluster.keyring=$(ceph-conf -c /w/pve8/pve_ceph.conf --name client.fivenines --show-config-value keyring)"
  echo "pve8.copy.mon_host=$(ceph-conf --cluster ceph -c /w/pve8/pve_ceph.conf --lookup mon_host)"
  echo "pve5.copy.mon_addr=$(ceph-conf --cluster ceph -c /w/pve5/pve_ceph.conf -s mon.pve1 --lookup mon_addr)"
  # Monitors that no longer answer (the copy older than a change of
  # monitors): the agent classifies this stderr as an unreachable cluster.
  mkdir -p /etc/ceph
  printf "[client.fivenines]\n\tkey = %s\n" "$(ceph-authtool --gen-print-key)" > /etc/ceph/ceph.client.fivenines.keyring
  timeout 60 ceph --connect-timeout 5 --cluster ceph -c /w/pve8/pve_ceph.conf --name client.fivenines status -f json > /dev/null 2> /tmp/err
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
# Why the agent passes --cluster ceph with the copy: without it, ceph names
# the cluster after the file and looks for a key the README never creates.
check "without --cluster, ceph would name the cluster after the copy" \
  "$(field pve8.copy.nocluster.keyring | cut -d, -f1)" "/etc/ceph/pve_ceph.client.fivenines.keyring"
STALE=$(field stale.stderr | tr '[:upper:]' '[:lower:]')
check "monitors that do not answer: ceph fails" "$(field stale.rc | grep -qvx 0 && echo failed)" "failed"
# The words fivenines_agent/ceph.py's _classify_error reads as unreachable.
check "monitors that do not answer: an error the agent reads as unreachable" \
  "$(printf '%s' "$STALE" | grep -qE 'connect|unreachable|no mon|timed out|timeout' && echo unreachable)" "unreachable"
# It found the key the README creates: a missing key fails the same way.
check "monitors that do not answer: the key was found" \
  "$(printf '%s' "$STALE" | grep -q 'keyring' && echo "keyring: $STALE" || echo found)" "found"

fi

echo ""
echo "PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
