#!/bin/sh
# The updater with a real init system (systemd or OpenRC, not test mode), the
# real agent and the real installers, against a local mirror and a mock API:
#
#   sudo sh ci/test-updater-real.sh AGENT_TARBALL [all|system|user]
#
# "system" runs steps 1 to 5 below, "user" step 6, "all" (the default) both;
# the run fails when a step it should have run did not.
#
# Runs as root on a throwaway host (a CI runner, a container booted with
# OpenRC, a VM). From the tarball the CI built, releases are made, 9.0.0,
# 9.0.1, 9.0.2, 9.0.4 and 9.0.5 (the bundled metadata's version edited), each
# carrying a copy of the updater whose mirrors, and signing key, are this
# test's: a key made here, never the release key. Then:
#
#   1. fivenines_setup.sh installs 9.0.0 through the updater;
#   2. the mock API asks for 9.0.1: the agent relays it, the updater
#      installs it, the new agent reports, the update is committed;
#      An operator restarts the service meanwhile, which changes nothing;
#   3. the mock API asks for 9.0.2 and refuses every payload of 9.0.2: the
#      updater rolls back to 9.0.1; then for 9.0.4, whose service definition
#      names a config directory that does not exist, so its agent ends before
#      its first tick: rolled back after a few restarts, not at the end of
#      the health window (#499). 9.0.4 also states 9.0.2 as the oldest
#      version the updaters accept (MIN_VERSION, #497): the rollback goes
#      below it all the same, and 9.0.1 keeps running and reporting; then
#      for 9.0.5, whose every process is killed right after its first
#      report: rolled back the same way (#517);
#   4. fivenines_update.sh, given 9.0.3 as the latest release, installs it
#      through the updater; 9.0.3 states itself as the oldest version, and
#      the mock API then asks for 9.0.1, committed here before: refused;
#   5. fivenines_uninstall.sh removes everything, updater included;
#   6. a user installation, as an account made here: fivenines_setup_user.sh
#      installs 9.1.0 with its updater, the mock API asks for 9.1.1, the
#      agent writes the request and starts the user updater itself, which
#      installs 9.1.1 (one agent at every step); fivenines_uninstall_user.sh
#      removes it.
#
# From step 2 the host is a Proxmox VE node with Ceph (a /etc/pve/ceph.conf
# as pmxcfs serves it): each switch the updater makes, step 4's included,
# rewrites the agent's copy of its client settings with the agent stopped
# (#410).
set -u

SRC=$(cd "$(dirname "$0")/.." && pwd)
TARBALL_IN="${1:?usage: test-updater-real.sh AGENT_TARBALL [all|system|user]}"
case "${2:-all}" in
    all) STEPS_EXPECTED="1 2 3 4 5 6" ;;
    system) STEPS_EXPECTED="1 2 3 4 5" ;;
    user) STEPS_EXPECTED="6" ;;
    *) echo "FAIL: unknown part: $2"; exit 2 ;;
esac
STEPS_RUN=""
PASS=0
FAIL=0
# Steps 2-4 write /etc/pve, then remove it: never on a real Proxmox VE node.
# The listing of /etc too: a pmxcfs mount that lost its daemon fails stat
# (ENOTCONN), so -e alone would read it as absent.
if [ -e /etc/pve ] || [ -L /etc/pve ] || [ -n "$(find /etc -maxdepth 1 -name pve 2> /dev/null)" ]; then
    echo "FAIL: /etc/pve exists: this test writes and removes it, so it runs only on a throwaway host without one"
    exit 1
fi
T=$(mktemp -d /var/tmp/fivenines-real.XXXXXX)
chmod 755 "$T"
MIRROR="$T/mirror"
API="$T/api"
PORT_MIRROR=18601
# http_port_t: the confined agent may connect there under SELinux.
PORT_API=8008
PY=$(command -v python3 || command -v python)

# The updater acts only under directories root alone can write; a CI image
# may ship /opt (or /) writable by others, which no real host should.
ls -ld / /opt
for d in / /opt; do
    if [ -n "$(find "$d" -prune \( -perm -020 -o -perm -002 -o ! -user 0 \) 2> /dev/null)" ]; then
        echo "note: $d is not root's alone on this image; fixing it for the test"
        chown 0 "$d" && chmod go-w "$d"
    fi
done

# step NUMBER TITLE: names the step in the log and records that it ran.
step() {
    echo "=== $1. $2 ==="
    STEPS_RUN="${STEPS_RUN:+$STEPS_RUN }$1"
}

pass() {
    PASS=$((PASS + 1))
    echo "PASS: $1"
}

fail() {
    FAIL=$((FAIL + 1))
    echo "FAIL: $1"
}

check() {
    if eval "$2"; then pass "$1"; else fail "$1"; show_state; fi
}

# The user installation's state (step 6).
ucheck() {
    if eval "$2"; then pass "$1"; else fail "$1"; show_user_state; fi
}

show_user_state() {
    for sus_f in "$UINST/updater/status" "$UINST/updater/journal"; do
        echo "    --- $sus_f"
        sed 's/^/    | /' "$sus_f" 2> /dev/null
    done
    echo "    --- current: $(readlink "$UINST/current" 2> /dev/null)"
    echo "    --- agents: $(user_agents | tr '\n' ' ')"
    echo "    --- updater log"
    tail -n 60 "$UINST/updater.log" 2> /dev/null | sed 's/^/    | /'
    echo "    --- agent log"
    tail -n 20 "$UINST/agent.log" 2> /dev/null | sed 's/^/    | /'
}

# Whether the updater's log names an agent process that ended by itself
# (watch_main_process): $1 "before its first report", "after it reported", or
# nothing for either.
ends_logged() {
    if [ "$INIT" = systemd ]; then
        journalctl -u fivenines-agent-updater --no-pager 2> /dev/null
    else
        cat /var/log/fivenines-agent-updater.log 2> /dev/null
    fi | grep -q "agent process [0-9]* ended ${1:-}"
}

show_state() {
    echo "    --- status"
    sed 's/^/    | /' /var/lib/fivenines-updater/status 2> /dev/null
    echo "    --- journal"
    sed 's/^/    | /' /var/lib/fivenines-updater/journal 2> /dev/null
    echo "    --- launcher: $(readlink /opt/fivenines/fivenines_agent 2> /dev/null)"
    echo "    --- $(ls -ld /opt/fivenines 2> /dev/null)"
    echo "    --- updater log"
    if [ "$INIT" = systemd ]; then
        journalctl -u fivenines-agent-updater -n 40 --no-pager 2> /dev/null | sed 's/^/    | /'
        echo "    --- agent log"
        journalctl -u fivenines-agent -n 20 --no-pager 2> /dev/null | sed 's/^/    | /'
    else
        tail -n 40 /var/log/fivenines-agent-updater.log 2> /dev/null | sed 's/^/    | /'
        echo "    --- agent log"
        tail -n 20 /var/log/fivenines-agent.log 2> /dev/null | sed 's/^/    | /'
    fi
}

if [ "$(id -u)" -ne 0 ]; then
    echo "run as root, on a throwaway host"
    exit 2
fi
if [ -d /run/systemd/system ]; then
    INIT=systemd
else
    INIT=openrc
fi
echo "init: $INIT"

BIN=$(tar -tzf "$TARBALL_IN" | head -n 1 | cut -d/ -f1)
case "$BIN" in
    fivenines-agent-linux-* | fivenines-agent-alpine-*) ;;
    *) echo "not an agent tarball: $BIN"; exit 2 ;;
esac

# ---------------------------------------------------------------------------
# A signing key, the patched scripts, the releases.

openssl ecparam -name prime256v1 -genkey -noout -out "$T/test.key" 2> /dev/null
openssl ec -in "$T/test.key" -pubout -out "$T/test.pub" 2> /dev/null

# patch FILE OUT: the embedded key and the mirrors replaced.
patch_script() {
    awk -v pub="$T/test.pub" '
        /^release_signing_pubkey\(\) \{/ {
            print
            print "    cat <<'"'"'PUBKEY'"'"'"
            while ((getline line < pub) > 0) print line
            print "PUBKEY"
            print "}"
            skip = 1
            next
        }
        skip && /^}/ { skip = 0; next }
        skip { next }
        { print }
    ' "$1" | sed \
        -e "s|https://releases.fivenines.io/latest|http://127.0.0.1:$PORT_MIRROR/latest|g" \
        -e "s|https://github.com/Five-Nines-io/fivenines_agent/releases/latest/download|http://127.0.0.1:$PORT_MIRROR/latest|g" \
        -e "s|^R2_URL=.*|R2_URL=\"http://127.0.0.1:$PORT_MIRROR\"|" \
        -e "s|^GITHUB_URL=.*|GITHUB_URL=\"http://127.0.0.1:$PORT_MIRROR/gh\"|" \
        > "$2"
}

mkdir -p "$T/scripts"
# A script missing from SRC (a copy that left it out) would be patched into
# an empty file, which sh runs as a success.
for s in fivenines_setup.sh fivenines_update.sh fivenines_uninstall.sh fivenines_updater.sh \
    fivenines_setup_user.sh fivenines_uninstall_user.sh; do
    if [ ! -s "$SRC/$s" ]; then
        echo "FAIL: $SRC/$s is missing"
        exit 1
    fi
done
for s in fivenines_setup.sh fivenines_update.sh fivenines_uninstall.sh fivenines_updater.sh \
    fivenines_setup_user.sh fivenines_uninstall_user.sh; do
    patch_script "$SRC/$s" "$T/scripts/$s"
done
# The OpenRC loop of the test's updater sleeps 5 seconds between two looks at
# the request, not the shipped 60: the steps below wait for it. Exactly one
# line may change, so a renamed or reworded setting stops the run instead of
# leaving it at another value (ci/test-signing.sh holds the shipped 60). The
# health window and every delay of a rollback stay the product's.
loop_lines=$(grep 'LOOP_SLEEP=' "$T/scripts/fivenines_updater.sh" | tr '\n' ' ')
sed -i 's/^LOOP_SLEEP=60$/LOOP_SLEEP=5/' "$T/scripts/fivenines_updater.sh"
loop_lines="$loop_lines> $(grep 'LOOP_SLEEP=' "$T/scripts/fivenines_updater.sh" | tr '\n' ' ')"
if [ "$loop_lines" != "LOOP_SLEEP=60 > LOOP_SLEEP=5 " ]; then
    echo "FAIL: the test must turn exactly one line of fivenines_updater.sh from LOOP_SLEEP=60 into LOOP_SLEEP=5, got: $loop_lines"
    exit 1
fi
# Nor does it wait for the host to be up 5 minutes: a CI runner may have
# booted for this very job (test_updater_loop.py runs the wait).
boot_lines=$(grep 'LOOP_BOOT_WAIT=' "$T/scripts/fivenines_updater.sh" | tr '\n' ' ')
sed -i 's/^LOOP_BOOT_WAIT=300$/LOOP_BOOT_WAIT=0/' "$T/scripts/fivenines_updater.sh"
boot_lines="$boot_lines> $(grep 'LOOP_BOOT_WAIT=' "$T/scripts/fivenines_updater.sh" | tr '\n' ' ')"
if [ "$boot_lines" != "LOOP_BOOT_WAIT=300 > LOOP_BOOT_WAIT=0 " ]; then
    echo "FAIL: the test must turn exactly one line of fivenines_updater.sh from LOOP_BOOT_WAIT=300 into LOOP_BOOT_WAIT=0, got: $boot_lines"
    exit 1
fi
check "the scripts embed the test key" "grep -q \"\$(sed -n 2p '$T/test.pub')\" '$T/scripts/fivenines_updater.sh' && ! grep -q 'releases.fivenines.io' '$T/scripts/fivenines_updater.sh'"

# make_release VERSION DIR [baddir|good] [MIN]: the CI tarball with its
# version and its updater replaced, signed, under the mirror's DIR
# (v<VERSION>, or latest). With baddir, its service definitions name a config
# directory that does not exist: the agent finds no TOKEN there and ends
# before its first tick. MIN is its MIN_VERSION (default 0.0.0), an asset
# under the manifest and a file beside its updater, as a release has it.
make_release() {
    mr_tree="$T/tree-$1"
    rm -rf "$mr_tree"
    mkdir -p "$mr_tree"
    tar -xzf "$TARBALL_IN" -C "$mr_tree"
    for mr_meta in "$mr_tree/$BIN"/_internal/fivenines_agent-*.dist-info/METADATA; do
        sed -i "s/^Version: .*/Version: $1/" "$mr_meta"
    done
    cp "$T/scripts/fivenines_updater.sh" "$mr_tree/$BIN/updater/fivenines_updater.sh"
    printf '%s\n' "${4:-0.0.0}" > "$mr_tree/$BIN/updater/MIN_VERSION"
    if [ "${3:-}" = "baddir" ]; then
        sed -i 's|^Environment=PYTHONUNBUFFERED=1$|&\nEnvironment=CONFIG_DIR=/nonexistent/fivenines|' \
            "$mr_tree/$BIN/updater/fivenines-agent.service"
        sed -i 's|^supervise_daemon_args="|&--env CONFIG_DIR=/nonexistent/fivenines |' \
            "$mr_tree/$BIN/updater/fivenines-agent.openrc"
        if ! grep -q 'CONFIG_DIR=/nonexistent' "$mr_tree/$BIN/updater/fivenines-agent.service" \
            || ! grep -q 'CONFIG_DIR=/nonexistent' "$mr_tree/$BIN/updater/fivenines-agent.openrc"; then
            echo "FAIL: the service definitions of $1 were not changed"
            exit 1
        fi
    fi
    mr_dir="$MIRROR/$2"
    mkdir -p "$mr_dir"
    # gzip -1: the tarball is read back on this host, right away. Over the
    # one before it, for "latest", which is made again for each version.
    if ! (cd "$mr_tree" && tar -cf "$mr_dir/$BIN.tar" "$BIN" \
        && gzip -1 -c "$mr_dir/$BIN.tar" > "$mr_dir/$BIN.tar.gz" && rm "$mr_dir/$BIN.tar"); then
        echo "FAIL: the release $1 could not be packed"
        exit 1
    fi
    rm -rf "$mr_tree"
    printf '%s\n' "$1" > "$mr_dir/VERSION"
    printf '%s\n' "${4:-0.0.0}" > "$mr_dir/MIN_VERSION"
    for mr_f in fivenines-agent.service fivenines-agent.openrc fivenines_script.sh; do
        cp "$SRC/$mr_f" "$mr_dir/$mr_f"
    done
    cp "$T/scripts/fivenines_uninstall.sh" "$mr_dir/fivenines_uninstall.sh"
    (cd "$mr_dir" && sha256sum "$BIN.tar.gz" VERSION MIN_VERSION fivenines-agent.service fivenines-agent.openrc \
        fivenines_script.sh fivenines_uninstall.sh > SHA256SUMS)
    openssl dgst -sha256 -sign "$T/test.key" -out "$mr_dir/SHA256SUMS.sig" "$mr_dir/SHA256SUMS"
    mkdir -p "$MIRROR/gh"
    rm -rf "$MIRROR/gh/$2"
    cp -R "$mr_dir" "$MIRROR/gh/$2"
}

mkdir -p "$MIRROR"
case "$STEPS_EXPECTED" in
    1*)
        for v in 9.0.0 9.0.1 9.0.2; do
            make_release "$v" "v$v"
        done
        make_release 9.0.4 v9.0.4 baddir 9.0.2
        make_release 9.0.5 v9.0.5
        make_release 9.0.0 latest
        ;;
esac

mkdir -p "$API"
: > "$API/target"
: > "$API/refuse"
(cd "$MIRROR" && exec "$PY" -m http.server "$PORT_MIRROR" --bind 127.0.0.1 > /dev/null 2>&1) &
MIRROR_PID=$!
"$PY" "$SRC/ci/mock_update_api.py" "$PORT_API" "$API" > /dev/null 2>&1 &
API_PID=$!
trap 'kill "$MIRROR_PID" "$API_PID" ${KILLER_PID:+"$KILLER_PID"} 2> /dev/null' EXIT
sleep 1

# The setup's connectivity check pings the API hosts: answered here.
mkdir -p "$T/bin"
printf '#!/bin/sh\nexit 0\n' > "$T/bin/ping"
chmod 755 "$T/bin/ping"

status_of() {
    sed -n "s/^${1}=//p" /var/lib/fivenines-updater/status 2> /dev/null | head -n 1
}

# The oldest version the updaters accept, as the updater recorded it: what
# other programs read (min_version_contract.json, among the test fixtures).
min_version_is() {
    [ "$(cat /var/lib/fivenines-updater/min_version 2> /dev/null)" = "version=$1" ] \
        && [ "$(wc -l < /var/lib/fivenines-updater/min_version)" -eq 1 ] \
        && [ "$(stat -c '%U:%G %a' /var/lib/fivenines-updater/min_version)" = 'root:root 600' ] \
        && [ "$(stat -c '%U:%G %a' /var/lib/fivenines-updater)" = 'root:fivenines 750' ]
}

live_version() {
    readlink /opt/fivenines/fivenines_agent | sed 's|^/opt/fivenines/releases/||; s|-.*||'
}

# The version the running agent reports in its progress record.
reported_version() {
    sed -n 's/^version=//p' /etc/fivenines_agent/progress 2> /dev/null
}

# Is the updater judging release $1 (its service restarted, no verdict yet)?
judging() {
    grep -qx 'phase=restarted' /var/lib/fivenines-updater/journal 2> /dev/null \
        && grep -qx "target=$1" /var/lib/fivenines-updater/journal
}

# wait_for SECONDS CONDITION
wait_for() {
    wf_end=$(($(date +%s) + $1))
    while [ "$(date +%s)" -lt "$wf_end" ]; do
        if eval "$2"; then
            return 0
        fi
        sleep 1
    done
    return 1
}

# by_hand LOG COMMAND...: a person's own update, run in $T. The automatic
# updater may be at work at that second (the agent has just written its request
# again): the command then says so and changes nothing. Do as it asks: wait,
# and run it again, for 2 minutes at most. What it said is printed when it
# fails.
by_hand() {
    bh_log=$1
    shift
    bh_end=$(($(date +%s) + 120))
    while :; do
        bh_rc=0
        (cd "$T" && "$@") > "$bh_log" 2>&1 || bh_rc=$?
        if [ "$bh_rc" -eq 0 ] || ! grep -q 'Another fivenines installer' "$bh_log"; then
            break
        fi
        if [ "$(date +%s)" -ge "$bh_end" ]; then
            break
        fi
        echo "    the automatic updater is at work: again in 2 seconds"
        sleep 2
    done
    [ "$bh_rc" -eq 0 ] || sed 's/^/    | /' "$bh_log"
    return "$bh_rc"
}

# ---------------------------------------------------------------------------
run_system_steps() {
step 1 "install 9.0.0"
mkdir -p /etc/fivenines_agent
printf 'API_URL=localhost:%s\n' "$PORT_API" > /etc/fivenines_agent/.env
cp "$T/scripts/fivenines_setup.sh" "$T/run-setup.sh"
(cd "$T" && PATH="$T/bin:$PATH" sh ./run-setup.sh test-token-real > "$T/setup.log" 2>&1)
rc=$?
check "fivenines_setup.sh succeeds" "[ $rc -eq 0 ]"
[ "$rc" -eq 0 ] || sed 's/^/    | /' "$T/setup.log"
check "the launcher points into releases/9.0.0-*" "[ \"\$(live_version)\" = 9.0.0 ]"
check "the updater is installed root's" "[ \"\$(stat -c '%U %a' /usr/local/libexec/fivenines/fivenines_updater.sh)\" = 'root 755' ]"
check "automatic updates are on" "grep -qx 'enabled=1' /etc/fivenines_updater.conf"
if [ "$INIT" = systemd ]; then
    check "the path and timer units are active" "systemctl is-active --quiet fivenines-agent-updater.path && systemctl is-active --quiet fivenines-agent-updater.timer"
else
    check "the updater loop runs" "rc-service fivenines-agent-updater status > /dev/null 2>&1"
fi
# The setup only warns when the module cannot be built or loaded, and the
# updater then has none to load again: the steps below would not test it.
if [ "$(getenforce 2> /dev/null)" = Enforcing ]; then
    check "the setup loaded the SELinux policy module" "semodule -l | grep -q '^fivenines_agent'"
fi
check "the agent reports 9.0.0" "wait_for 90 '[ \"\$(reported_version)\" = 9.0.0 ]'"
check "the updater writes its status" "wait_for 60 '[ -n \"\$(status_of last_run)\" ]'"
check "MIN_VERSION stands beside the updater, and its value is recorded" \
    "[ \"\$(cat /usr/local/libexec/fivenines/MIN_VERSION)\" = 0.0.0 ] && min_version_is 0.0.0"
check "the installed updater names what it keeps" \
    "[ \"\$(sh /usr/local/libexec/fivenines/fivenines_updater.sh --features)\" = min_version=1 ]"
check "the agent reports the updater's status to the API" "wait_for 90 'grep -q \"\\\"updater\\\": \\\"$INIT\\\"\" \"$API/agent_update\"'"

# The agent's copy of the Proxmox VE Ceph configuration: its monitors.
pve_copy() {
    sed -n 's/^[[:space:]]*mon_host = //p' /etc/fivenines_agent/pve_ceph.conf 2> /dev/null
}

# Steps 2-4 need the installed agent (each waits minutes for it otherwise).
if [ "$(live_version)" = 9.0.0 ]; then
# Made here, never reused: nothing below writes or removes an /etc/pve this
# run did not create.
if ! mkdir /etc/pve; then
    echo "FAIL: /etc/pve appeared during the run: steps 2-4 stopped"
    exit 1
fi
# Inline, not the fixture: ci/test-selinux-vm.sh copies only ci/ into its VM.
# shellcheck disable=SC2016 # ceph's own $cluster.$name
printf '[global]\n\tfsid = 5b0f6c2e-3d8a-4e51-9c47-1f2a8b6d7e90\n\tmon_host = 10.10.10.11 10.10.10.12 10.10.10.13\n[client]\n\tkeyring = /etc/pve/priv/$cluster.$name.keyring\n' > /etc/pve/ceph.conf
: > /etc/pve/.version
chmod 700 /etc/pve
# A run by hand, again while another one holds the lock: that one says nothing.
once_waits() {
    ow_i=0
    while [ "$ow_i" -lt 30 ]; do
        sh /usr/local/libexec/fivenines/fivenines_updater.sh --once > "$T/stopped.log" 2>&1
        if grep -q 'waits until it runs again' "$T/stopped.log"; then
            return 0
        fi
        sleep 1
        ow_i=$((ow_i + 1))
    done
}
# An operator stops the service while a version is asked for: neither the run
# the request starts nor the next one starts the agent again.
if [ "$INIT" = systemd ]; then
    systemctl stop fivenines-agent.service
else
    rc-service fivenines-agent stop > /dev/null 2>&1
fi
su -s /bin/sh -c 'umask 077; printf "version=9.0.1\nretry=\n" > /etc/fivenines_agent/request.tmp && mv /etc/fivenines_agent/request.tmp /etc/fivenines_agent/update_request' fivenines
sleep 5
once_waits
if [ "$INIT" = systemd ]; then
    stopped=$(systemctl show -p ActiveState fivenines-agent.service)
else
    rc-service fivenines-agent status > /dev/null 2>&1
    stopped=$?
fi
check "a service the operator stopped stays stopped, on its version" \
    "[ '$stopped' = ActiveState=inactive ] || [ '$stopped' = 3 ] && [ \"\$(live_version)\" = 9.0.0 ] && grep -q '9.0.1 waits until it runs again' '$T/stopped.log'"
if [ "$INIT" = systemd ]; then
    systemctl start fivenines-agent.service
else
    rc-service fivenines-agent start > /dev/null 2>&1
fi
check "started again, its agent drops a request the server never made" \
    "wait_for 60 '[ ! -e /etc/fivenines_agent/update_request ]'"
if [ "$INIT" = systemd ]; then
    # The same stop, of an agent that does not end in time: the signal it is
    # sent is one it ignores (held by STOP, systemd would wake it).
    mkdir -p /run/systemd/system/fivenines-agent.service.d
    printf '[Service]\nTimeoutStopSec=5\nKillSignal=SIGWINCH\n' > /run/systemd/system/fivenines-agent.service.d/stop.conf
    systemctl daemon-reload
    systemctl stop fivenines-agent.service
    systemctl show -p ActiveState -p Result -p Restart fivenines-agent.service
    su -s /bin/sh -c 'umask 077; printf "version=9.0.1\nretry=\n" > /etc/fivenines_agent/request.tmp && mv /etc/fivenines_agent/request.tmp /etc/fivenines_agent/update_request' fivenines
    sleep 5
    once_waits
    check "nor is one whose agent did not end in time at the stop started again" \
        "[ \"\$(systemctl show -p ActiveState fivenines-agent.service)\" = ActiveState=failed ] && [ \"\$(live_version)\" = 9.0.0 ] && grep -q '9.0.1 waits until it runs again' '$T/stopped.log'"
    rm -rf /run/systemd/system/fivenines-agent.service.d
    systemctl daemon-reload
    systemctl start fivenines-agent.service
    check "started again after that one too" "wait_for 60 '[ ! -e /etc/fivenines_agent/update_request ]'"
fi

step 2 "the server asks for 9.0.1"
printf '9.0.1\n' > "$API/target"
# The path unit can start the updater, and the switch end, before a poll here
# sees the request: the updater's record of a run toward 9.0.1 counts too.
check "the agent relays the request" "wait_for 60 'grep -qx version=9.0.1 /etc/fivenines_agent/update_request 2> /dev/null || [ \"\$(status_of last_version)\" = 9.0.1 ]'"
check "the updater is judging 9.0.1 when an operator restarts the agent" "wait_for 120 'judging 9.0.1'"
# Once only: this agent reports every few seconds, so a second restart could
# come after the verdict (ci/test-updater.sh restarts one three times).
if [ "$INIT" = systemd ]; then
    systemctl restart fivenines-agent.service
else
    rc-service fivenines-agent restart > /dev/null 2>&1
fi
echo "    the operator's restart, the updater at: $(grep '^phase=' /var/lib/fivenines-updater/journal)"
check "9.0.1 is installed and committed" "wait_for 420 '[ \"\$(status_of last_version)\" = 9.0.1 ] && [ \"\$(status_of last_result)\" = installed ]'"
check "the operator's restart is not counted as a crash" "! ends_logged"
check "the launcher points at 9.0.1" "[ \"\$(live_version)\" = 9.0.1 ]"
check "the agent reports the commit to the API" "wait_for 90 'grep -q \"\\\"result\\\": \\\"installed\\\"\" \"$API/agent_update\" && grep -q \"\\\"version\\\": \\\"9.0.1\\\"\" \"$API/agent_update\"'"
check "the agent reports 9.0.1" "wait_for 60 '[ \"\$(reported_version)\" = 9.0.1 ]'"
check "the agent removed its request" "wait_for 60 '[ ! -e /etc/fivenines_agent/update_request ]'"
check "high-water 9.0.1" "[ \"\$(status_of high_water)\" = 9.0.1 ]"
check "9.0.1 brings the remote shell's units, and the updater installs none" \
    "[ -s \"\$(dirname \"\$(readlink /opt/fivenines/fivenines_agent)\")/shell/fivenines-shell.socket\" ] && [ -s \"\$(dirname \"\$(readlink /opt/fivenines/fivenines_agent)\")/shell/fivenines-shell@.service\" ] && ! ls /etc/systemd/system /etc/init.d 2> /dev/null | grep -q fivenines-shell"
check "the switch wrote the Proxmox VE Ceph copy, the account's" \
    "[ \"\$(pve_copy)\" = '10.10.10.11 10.10.10.12 10.10.10.13' ] && [ \"\$(stat -c '%U %a' /etc/fivenines_agent/pve_ceph.conf)\" = 'fivenines 600' ] && [ \"\$(stat -c '%U:%G %a' /etc/fivenines_agent)\" = 'fivenines:fivenines 750' ]"

# From here on the machine has the remote shell, as an older release left it:
# its two units, whose socket listens, and root's files. No update touches a
# byte of these files.
SHELL_UNITS="/etc/systemd/system/fivenines-shell.socket /etc/systemd/system/fivenines-shell@.service"
# shellcheck disable=SC2086 # two paths
shell_units_end() {
    [ "$(tail -qn 1 $SHELL_UNITS | sort -u)" = "$1" ]
}
shell_units_are_live() {
    shell_live="$(dirname "$(readlink /opt/fivenines/fivenines_agent)")/shell"
    cmp -s "$shell_live/fivenines-shell.socket" /etc/systemd/system/fivenines-shell.socket \
        && cmp -s "$shell_live/fivenines-shell@.service" /etc/systemd/system/fivenines-shell@.service
}
shell_files() {
    find /etc/fivenines_shell /etc/sudoers.d/fivenines-shell-none -exec stat -c '%n %a %U:%G %s %Y' {} + | sort
    find /etc/fivenines_shell /etc/sudoers.d/fivenines-shell-none -type f -exec sha256sum {} + | sort
}
if [ "$INIT" = systemd ]; then
    mkdir -m 755 /etc/fivenines_shell
    for shell_file in config machine_key authorized_keys accounts; do
        printf '# %s of this machine\n' "$shell_file" > "/etc/fivenines_shell/$shell_file"
    done
    chmod 600 /etc/fivenines_shell/machine_key /etc/fivenines_shell/accounts
    printf '# a rule of the shell\n' > /etc/sudoers.d/fivenines-shell-none
    chmod 440 /etc/sudoers.d/fivenines-shell-none
    shell_live="$(dirname "$(readlink /opt/fivenines/fivenines_agent)")/shell"
    for shell_unit in $SHELL_UNITS; do
        cp "$shell_live/$(basename "$shell_unit")" "$shell_unit"
        sed -i 's/^SocketMode=0660$/SocketMode=0600/' "$shell_unit"
        printf '# older\n' >> "$shell_unit"
    done
    systemctl daemon-reload
    systemctl enable --now fivenines-shell.socket
    shell_before=$(shell_files)
    check "the shell's socket of an older release listens" \
        "systemctl is-active --quiet fivenines-shell.socket && [ \"\$(stat -c %a /run/fivenines-shell/shell.sock)\" = 600 ]"
fi

step 3 "the server asks for 9.0.2, then refuses it: rollback"
printf '9.0.2\n' > "$API/refuse"
printf '9.0.2\n' > "$API/target"
check "9.0.2 is rolled back" "wait_for 600 '[ \"\$(status_of last_version)\" = 9.0.2 ] && [ \"\$(status_of last_result)\" = rolled_back ]'"
check "the reason is the API's answer" "[ \"\$(status_of last_reason)\" = api_error ]"
# The restored agent asks again and is refused: the rollback stays on record
# until it reported it (#456, #512).
check "the agent reports the rollback to the API" "wait_for 90 'grep -q \"\\\"result\\\": \\\"rolled_back\\\"\" \"$API/agent_update\" && grep -q \"\\\"version\\\": \\\"9.0.2\\\"\" \"$API/agent_update\"'"
check "the launcher points at 9.0.1 again" "[ \"\$(live_version)\" = 9.0.1 ]"
check "9.0.1 runs and reports again" "wait_for 90 '[ \"\$(reported_version)\" = 9.0.1 ]'"
check "the mock API saw 9.0.2's payloads" "grep -qx 9.0.2 '$API/seen'"
check "high-water still 9.0.1, 9.0.2 in the failed set" "[ \"\$(status_of high_water)\" = 9.0.1 ] && grep -q '^9.0.2 ' /var/lib/fivenines-updater/failed"
: > "$API/refuse"
printf '9.0.4\n' > "$API/target"
check "9.0.4 is switched to" "wait_for 180 'judging 9.0.4'"
early_started=$(date +%s)
check "9.0.4, whose agent ends before its first tick, is rolled back" "wait_for 600 '[ \"\$(status_of last_version)\" = 9.0.4 ] && [ \"\$(status_of last_result)\" = rolled_back ]'"
early_took=$(($(date +%s) - early_started))
echo "    9.0.4 rolled back ${early_took} s after its service was restarted"
check "the reason is the crash loop, found within 90 seconds" "[ \"\$(status_of last_reason)\" = crash_loop ] && [ $early_took -le 90 ]"
check "the updater's log names the processes that ended" "ends_logged 'before its first report'"
check "the launcher points at 9.0.1 again after 9.0.4" "[ \"\$(live_version)\" = 9.0.1 ] && ! grep -rq 'CONFIG_DIR=/nonexistent' /etc/systemd/system/fivenines-agent.service /etc/init.d/fivenines-agent 2> /dev/null"
# The copy prepared beside it waits at 600: OpenRC runs its file, systemd
# reads its own.
if [ "$INIT" = systemd ]; then
    DEFINITION=/etc/systemd/system/fivenines-agent.service
    DEFINITION_MODE=644
else
    DEFINITION=/etc/init.d/fivenines-agent
    DEFINITION_MODE=755
fi
check "its service definition is back with its mode ($DEFINITION_MODE), nothing beside it" \
    "[ \"\$(stat -c %a $DEFINITION)\" = $DEFINITION_MODE ] && [ ! -e $DEFINITION.fivenines-back ]"
check "9.0.1 runs and reports again after 9.0.4" "wait_for 90 '[ \"\$(reported_version)\" = 9.0.1 ]'"
check "9.0.4's oldest accepted version stays recorded, 9.0.1 now below it" "min_version_is 9.0.2"
check "the status names it, and lists no release below it" \
    "wait_for 60 '[ \"\$(status_of min_version)\" = 9.0.2 ]' && ! status_of on_disk | grep -q '9\.0\.[01]'"
check "the agent reports it to the API" "wait_for 90 'grep -q \"\\\"min_version\\\": \\\"9.0.2\\\"\" \"$API/agent_update\"'"
# Each process of 9.0.5 ends as a crash would, right after its first report:
# before its second tick, 3 seconds on, which would commit it.
(
    killed=""
    while :; do
        if grep -qx 'version=9.0.5' /etc/fivenines_agent/progress 2> /dev/null; then
            reporter=$(sed -n 's/^pid=//p' /etc/fivenines_agent/progress)
            if [ -n "$reporter" ] && [ "$reporter" != "$killed" ]; then
                killed=$reporter
                kill -KILL "$reporter"
                echo "    process $reporter of 9.0.5 killed after its report"
            fi
        fi
        sleep 0.5
    done
) &
KILLER_PID=$!
printf '9.0.5\n' > "$API/target"
check "9.0.5 is switched to" "wait_for 180 'judging 9.0.5'"
early_started=$(date +%s)
check "9.0.5, whose processes end after their first report, is rolled back" "wait_for 600 '[ \"\$(status_of last_version)\" = 9.0.5 ] && [ \"\$(status_of last_result)\" = rolled_back ]'"
early_took=$(($(date +%s) - early_started))
kill "$KILLER_PID"
echo "    9.0.5 rolled back ${early_took} s after its service was restarted"
check "the reason is the crash loop, found within 150 seconds" "[ \"\$(status_of last_reason)\" = crash_loop ] && [ $early_took -le 150 ]"
check "the updater's log names the processes that ended after they reported" "ends_logged 'after it reported'"
check "9.0.1 runs and reports again after 9.0.5" "[ \"\$(live_version)\" = 9.0.1 ] && wait_for 90 '[ \"\$(reported_version)\" = 9.0.1 ]'"
: > "$API/target"
if [ "$INIT" = systemd ]; then
    check "the rollbacks leave the shell's units and root's files" \
        "shell_units_end '# older' && systemctl is-active --quiet fivenines-shell.socket && [ \"\$(shell_files)\" = \"\$shell_before\" ]"
fi

step 4 "a manual update to 9.0.3, through the updater"
sed -i 's/mon_host = .*/mon_host = 10.10.10.21 10.10.10.22/' /etc/pve/ceph.conf
make_release 9.0.3 latest good 9.0.3
cp "$T/scripts/fivenines_update.sh" "$T/run-update.sh"
by_hand "$T/update.log" sh ./run-update.sh
rc=$?
check "fivenines_update.sh succeeds" "[ $rc -eq 0 ]"
check "9.0.3 is live and committed" "[ \"\$(live_version)\" = 9.0.3 ] && [ \"\$(status_of last_result)\" = installed ] && [ \"\$(status_of high_water)\" = 9.0.3 ]"
check "the agent reports 9.0.3" "wait_for 90 '[ \"\$(reported_version)\" = 9.0.3 ]'"
if [ "$INIT" = systemd ]; then
    check "the update refreshed the shell's units, and the socket listens by them" \
        "shell_units_are_live && systemctl is-active --quiet fivenines-shell.socket && [ \"\$(stat -c %a /run/fivenines-shell/shell.sock)\" = 660 ]"
    check "and left root's files" "[ \"\$(shell_files)\" = \"\$shell_before\" ]"
    # `off`, then a unit that is damaged: a re-run of the update.
    : > /etc/fivenines_shell/off
    systemctl disable --now fivenines-shell.socket
    printf '# damaged\n' > /etc/systemd/system/fivenines-shell.socket
    shell_before=$(shell_files)
    by_hand "$T/update-again.log" sh ./run-update.sh
    rc=$?
    check "fivenines_update.sh over the same version repairs the unit" "[ $rc -eq 0 ] && shell_units_are_live"
    check "a shell that is off stays off" \
        "[ \"\$(systemctl is-active fivenines-shell.socket) \$(systemctl is-enabled fivenines-shell.socket)\" = 'inactive disabled' ] && [ \"\$(shell_files)\" = \"\$shell_before\" ]"
fi
check "the update recorded 9.0.3 as the oldest accepted version" "min_version_is 9.0.3"
printf '9.0.1\n' > "$API/target"
check "9.0.1, committed here before, is refused below it" \
    "wait_for 180 '[ \"\$(status_of last_version)\" = 9.0.1 ] && [ \"\$(status_of last_result)\" = refused ] && [ \"\$(status_of last_reason)\" = below_min_version ]'"
check "9.0.3 still runs, 9.0.1 not in the failed set" "[ \"\$(live_version)\" = 9.0.3 ] && ! grep -q '^9.0.1 ' /var/lib/fivenines-updater/failed"
by_hand "$T/update-now.log" sh /usr/local/libexec/fivenines/fivenines_updater.sh --update-now 9.0.1
check "root's --update-now 9.0.1 is refused too" "grep -q 'refusing 9.0.1: below_min_version' '$T/update-now.log' && [ \"\$(live_version)\" = 9.0.3 ]"
check "the agent reports the refusal to the API" "wait_for 90 'grep -q \"below_min_version\" \"$API/agent_update\"'"
: > "$API/target"
check "at most three releases are kept" "[ \"\$(ls /opt/fivenines/releases | wc -l)\" -le 3 ]"
check "the release tree is root's alone" "[ -z \"\$(find /opt/fivenines/releases ! -user 0 -print | head -n 1)\" ]"
check "the update's switch rewrote the copy with the new monitors" \
    "[ \"\$(pve_copy)\" = '10.10.10.21 10.10.10.22' ] && [ \"\$(stat -c '%U:%G %a' /etc/fivenines_agent)\" = 'fivenines:fivenines 750' ]"
rm -rf /etc/pve

# The supervisor's default schedule waits 5 seconds for the agent, then goes
# away and leaves it running. A held agent (SIGSTOP) stands for a long round.
# Not on systemd, whose stop sends SIGCONT too.
if [ "$INIT" = openrc ]; then
    held=$(sed -n 's/^pid=//p' /etc/fivenines_agent/progress)
    # The first line of its own shutdown: one killed before that writes none.
    said_goodbye() { grep -c 'fivenines agent shutting down' /var/log/fivenines-agent.log; }
    goodbyes=$(said_goodbye)
    kill -STOP "$held"
    held_rc=$?
    stop_started=$(date +%s)
    (sleep 10; kill -CONT "$held") &
    cont=$!
    rc-service fivenines-agent stop
    rc=$?
    stop_took=$(($(date +%s) - stop_started))
    wait "$cont"
    cont_rc=$?
    echo "    stopped in ${stop_took} s"
    check "the agent was held, and let go while the stop waited" "[ $held_rc -eq 0 ] && [ $cont_rc -eq 0 ]"
    # Far from the 60 seconds after which OpenRC kills it, and says 0 too.
    check "OpenRC's stop waits for an agent that needs 10 seconds" "[ $rc -eq 0 ] && [ $stop_took -ge 9 ] && [ $stop_took -lt 40 ]"
    check "the agent began its own shutdown, once" "[ \"\$(said_goodbye)\" -eq $((goodbyes + 1)) ]"
    check "it leaves no agent running" "[ ! -e /proc/$held ]"
    rc-service fivenines-agent start > /dev/null 2>&1
    rc=$?
    # A round of another process that lives, not the file's old or missing pid.
    new_agent() {
        new=$(sed -n 's/^pid=//p' /etc/fivenines_agent/progress)
        case "$new" in '' | *[!0-9]* | "$held") return 1 ;; esac
        [ -e "/proc/$new" ]
    }
    check "the agent starts again after it" "[ $rc -eq 0 ] && wait_for 60 new_agent"
fi

else
    echo "FAIL: steps 2-4 skipped, the install failed"
    FAIL=$((FAIL + 1))
fi

step 5 "uninstall"
cp "$T/scripts/fivenines_uninstall.sh" "$T/run-uninstall.sh"
(cd "$T" && sh ./run-uninstall.sh > "$T/uninstall.log" 2>&1)
rc=$?
check "fivenines_uninstall.sh succeeds" "[ $rc -eq 0 ]"
[ "$rc" -eq 0 ] || sed 's/^/    | /' "$T/uninstall.log"
check "the updater is gone" "[ ! -e /usr/local/libexec/fivenines ] && [ ! -e /var/lib/fivenines-updater ] && [ ! -e /etc/fivenines_updater.conf ] && [ ! -e /etc/systemd/system/fivenines-agent-updater.path ] && [ ! -e /etc/init.d/fivenines-agent-updater ]"
check "the agent is gone" "[ ! -e /opt/fivenines ] && ! id fivenines > /dev/null 2>&1"
check "the remote shell is gone" \
    "[ ! -e /etc/fivenines_shell ] && [ ! -e /etc/sudoers.d/fivenines-shell-none ] && [ ! -e /etc/systemd/system/fivenines-shell.socket ] && [ ! -e /etc/systemd/system/fivenines-shell@.service ]"
}

run_user_steps() {
step 6 "a user installation: 9.1.0, then 9.1.1 started by the agent"
UUSER=fivenines-real-user
if command -v useradd > /dev/null 2>&1; then
    useradd --create-home --shell /bin/sh "$UUSER"
else
    adduser -D -s /bin/sh "$UUSER"
fi
UHOME=$(awk -F: -v u="$UUSER" '$1 == u { print $6 }' /etc/passwd)
UINST="$UHOME/.local/fivenines"
UCONF="$UHOME/.config/fivenines_agent"
UUID=$(id -u "$UUSER")

# as_user COMMAND...: a login-less shell of the account, its HOME and PATH.
as_user() {
    env -i HOME="$UHOME" PATH="$T/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin" \
        su -s /bin/sh -c "$*" "$UUSER" < /dev/null
}

# The account's agent processes: its own, running a binary of the installation.
user_agents() {
    for ua_p in /proc/[0-9]*; do
        [ "$(stat -c %u "$ua_p" 2> /dev/null)" = "$UUID" ] || continue
        case "$(readlink "$ua_p/exe" 2> /dev/null)" in
            "$UINST"/releases/*/fivenines-agent-*/fivenines-agent-*) echo "${ua_p#/proc/}" ;;
        esac
    done
}

user_live_version() {
    readlink "$UINST/current" | sed 's|^.*/releases/||; s|-.*||'
}

user_status_of() {
    sed -n "s/^${1}=//p" "$UINST/updater/status" 2> /dev/null | head -n 1
}

user_reported_version() {
    sed -n 's/^version=//p' "$UCONF/progress" 2> /dev/null
}

make_release 9.1.0 v9.1.0
make_release 9.1.1 v9.1.1
make_release 9.1.0 latest
: > "$API/target"
: > "$API/refuse"
rm -f "$API/agent_update"
UT="$UHOME/fivenines-test"
mkdir -p "$UT" "$UCONF"
printf 'API_URL=localhost:%s\n' "$PORT_API" > "$UCONF/.env"
cp "$T/scripts/fivenines_setup_user.sh" "$UT/run-setup-user.sh"
cp "$T/scripts/fivenines_uninstall_user.sh" "$UT/run-uninstall-user.sh"
chown -R "$UUSER" "$UT" "$UHOME/.config"
as_user "cd '$UT' && sh ./run-setup-user.sh test-token-user > '$UT/setup.log' 2>&1"
rc=$?
ucheck "fivenines_setup_user.sh succeeds" "[ $rc -eq 0 ]"
[ "$rc" -eq 0 ] && [ -L "$UINST/current" ] || sed 's/^/    | /' "$UT/setup.log"
ucheck "current points into releases/9.1.0-*" "[ \"\$(user_live_version)\" = 9.1.0 ]"
ucheck "the user updater is installed, the account's, on" \
    "[ \"\$(stat -c %u '$UINST/fivenines_updater.sh')\" = '$UUID' ] && grep -qx 'enabled=1' '$UINST/updater.conf'"
ucheck "one agent runs, 9.1.0" "wait_for 90 '[ \"\$(user_reported_version)\" = 9.1.0 ]' && [ \"\$(user_agents | wc -l)\" -eq 1 ]"
ucheck "the agent reports the user updater to the API" "wait_for 90 'grep -q \"\\\"updater\\\": \\\"user\\\"\" \"$API/agent_update\"'"

if [ "$(user_live_version)" = 9.1.0 ]; then
    printf '9.1.1\n' > "$API/target"
    # The agent starts the updater the moment it writes the request, and the
    # switch can end (the new agent removing the request) before a poll here
    # sees it: the updater's record of a run toward 9.1.1 counts too.
    ucheck "the agent relays the request" "wait_for 60 'grep -qx version=9.1.1 \"$UCONF/update_request\" 2> /dev/null || [ \"\$(user_status_of last_version)\" = 9.1.1 ]'"
    ucheck "the agent started the updater, which installed and committed 9.1.1" \
        "wait_for 420 '[ \"\$(user_status_of last_version)\" = 9.1.1 ] && [ \"\$(user_status_of last_result)\" = installed ]'"
    ucheck "current points at 9.1.1" "[ \"\$(user_live_version)\" = 9.1.1 ]"
    ucheck "one agent runs, 9.1.1" "wait_for 60 '[ \"\$(user_reported_version)\" = 9.1.1 ]' && [ \"\$(user_agents | wc -l)\" -eq 1 ]"
    ucheck "the agent reports the commit to the API" "wait_for 90 'grep -q \"\\\"result\\\": \\\"installed\\\"\" \"$API/agent_update\" && grep -q \"\\\"version\\\": \\\"9.1.1\\\"\" \"$API/agent_update\"'"
    ucheck "the agent removed its request" "wait_for 60 '[ ! -e \"$UCONF/update_request\" ]'"
    ucheck "the release tree is the account's" "[ -z \"\$(find '$UINST/releases' ! -user '$UUID' -print | head -n 1)\" ]"
    : > "$API/target"
else
    echo "FAIL: the user update skipped, the user install failed"
    FAIL=$((FAIL + 1))
fi

as_user "cd '$UT' && printf 'y\\n' | sh ./run-uninstall-user.sh > '$UT/uninstall.log' 2>&1"
rc=$?
ucheck "fivenines_uninstall_user.sh succeeds" "[ $rc -eq 0 ]"
[ "$rc" -eq 0 ] || sed 's/^/    | /' "$UT/uninstall.log"
ucheck "no agent of the account runs" "wait_for 30 '[ -z \"\$(user_agents)\" ]'"
ucheck "the installation is gone" "[ ! -e '$UINST/releases' ] && [ ! -e '$UINST/updater' ] && [ ! -e '$UINST/fivenines_updater.sh' ] && [ ! -e '$UINST/current' ]"
pkill -KILL -u "$UUSER" 2> /dev/null
sleep 1
if command -v userdel > /dev/null 2>&1; then
    userdel -r "$UUSER" 2> /dev/null
else
    deluser --remove-home "$UUSER" 2> /dev/null
fi
}

case "$STEPS_EXPECTED" in 1*) run_system_steps ;; esac
case "$STEPS_EXPECTED" in *6) run_user_steps ;; esac

echo ""
echo "steps expected: $STEPS_EXPECTED"
echo "steps run:      $STEPS_RUN"
if [ "$STEPS_RUN" != "$STEPS_EXPECTED" ]; then
    echo "FAIL: the steps run are not the steps expected"
    FAIL=$((FAIL + 1))
fi
echo "PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
