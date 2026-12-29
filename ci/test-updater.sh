#!/bin/sh
# fivenines_updater.sh against a fake mirror, a fake agent and a stub
# systemctl, as root, in a throwaway container:
#
#   gcc -static -O2 -o fake-agent ci/fake-agent.c
#   docker run --rm --cap-add SYS_PTRACE --tmpfs /sbx:exec,mode=755,size=512m,nr_inodes=10000 \
#     -v "$PWD:/src:ro" -v "$PWD/fake-agent:/fake-agent:ro" \
#     debian:12 sh /src/ci/test-updater.sh /fake-agent
#
# /sbx is a small file system of its own, which one section fills.
# SYS_PTRACE: the updater knows the agent by /proc/PID/exe, which root reads
# for another account's process only with it (a host's root has it, Docker's
# does not). Everything lives under /sbx: a copy of the updater with its paths, its
# mirrors (a local HTTP server), its health timings and its signing key (a
# throwaway one made here; never the release key) replaced. Covered: a first
# install, an update A->B, a forced rollback, the failed set and the retry
# nonce, the high-water mark, a committed version still on disk, forged and
# mixed manifests, a tampered tarball, a VERSION and a binary that do not
# match, --check-imports, hostile requests (FIFO, symlink, hard link, another
# owner, bad grammar), the local veto, a crash at each journal phase, the
# setup lock, a failed download and its backoff, the move from the layout
# before the updater, and the copy of a Proxmox VE node's Ceph configuration
# each switch and rollback rewrites with the agent stopped (#410), a disk that
# fills up while a release is judged, and the oldest accepted version, its
# daily read included (#497).
set -u

# With 1 or 2 after the binary, that half of the sections alone: CI runs the
# two side by side, each in a container of its own. A line above a title says
# which half runs the section, and the release it finds running if it needs one:
# `half 2 1.45.4`. To move the section, change its 1 or 2. A title without such a
# line needs what the section above left, and is always in the same half as it.
# `test-updater.sh titles [1|2]` prints the titles of a half, or all.
FAKE_BIN="${1:?usage: test-updater.sh FAKE_AGENT_BINARY|titles [1|2]}"
HALF="${2:-all}"
case "$HALF" in
    all | 1 | 2) ;;
    *) echo "no such half: $HALF"; exit 2 ;;
esac
# This script without the other half's sections. LEFT_OUT tells the section
# after one of those that nothing prepared the release it needs.
LEFT_OUT=0
half_script() {
    awk -v half="$HALF" '
        /^half / {
            skip = half != "all" && $2 != half
            if (skip) print "LEFT_OUT=1"
        }
        /^echo ""$/ { skip = 0 }
        !skip
    ' "$0"
}
if [ "$FAKE_BIN" = titles ]; then
    half_script | sed -n 's/^echo "=== \(.*\) ==="$/\1/p'
    exit
fi

SRC=${UPDATER_TEST_SRC:-$(cd "$(dirname "$0")/.." && pwd)}
SBX=/sbx
# What the last run printed.
RUN_LOG="$SBX/last.log"
PASS=0
FAIL=0

pass() {
    PASS=$((PASS + 1))
    echo "PASS: $1"
}

fail() {
    FAIL=$((FAIL + 1))
    echo "FAIL: $1"
    if [ -f "$RUN_LOG" ]; then
        sed 's/^/    | /' "$RUN_LOG"
    fi
}

check() {
    if eval "$2"; then pass "$1"; else fail "$1"; fi
}

if [ "$(id -u)" -ne 0 ]; then
    echo "run as root, in a throwaway container"
    exit 2
fi

if [ "$HALF" != all ]; then
    half_file=$(mktemp) && half_script > "$half_file" || exit 1
    export UPDATER_TEST_SRC="$SRC"
    exec sh "$half_file" "$FAKE_BIN"
fi

# ---------------------------------------------------------------------------
# Tools.

# dnf by default stays on a mirror as slow as 1 kB/s for as long as it takes:
# under 1 MB/s for 10 seconds, it goes to the next one. Should that leave no
# mirror, the second try takes whatever there is. Each has a limit, and only
# downloads (under 47 seconds as a rule): the install then takes what they left
# on the disk, and is never cut in the middle.
dnf_install() {
    timeout -k 10 60 dnf --setopt=timeout=10 --setopt=minrate=1000k install -y -q --downloadonly "$@" \
        || timeout -k 10 180 dnf install -y -q --downloadonly "$@" \
        || {
            echo "dnf could not download the packages, in two tries of 70 and 190 seconds at most" >&2
            return 1
        }
    dnf install -y -q "$@"
}

# apt waits for a slow mirror as long as it answers: past a minute (a few
# seconds as a rule) the download starts again, on what may be another server,
# then at apt's own pace.
patient_apt() {
    timeout -k 10 60 apt-get "$@" || apt-get "$@"
}

if command -v apk > /dev/null 2>&1; then
    apk add --no-cache openssl python3 procps > /dev/null
    LIBC=alpine
elif command -v apt-get > /dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    patient_apt update -qq > /dev/null \
        && patient_apt install -y -qq --download-only openssl python3 wget procps > /dev/null \
        && apt-get install -y -qq openssl python3 wget procps > /dev/null
    LIBC=linux
elif command -v dnf > /dev/null 2>&1; then
    dnf_install openssl python3 wget procps-ng findutils util-linux diffutils > /dev/null
    LIBC=linux
else
    echo "no package manager known here"
    exit 2
fi
case "$(uname -m)" in
    x86_64) ARCH=amd64 ;;
    aarch64) ARCH=arm64 ;;
    *) echo "unsupported architecture"; exit 2 ;;
esac
BIN="fivenines-agent-${LIBC}-${ARCH}"

if ! id fivenines > /dev/null 2>&1; then
    if command -v useradd > /dev/null 2>&1; then
        useradd --system --user-group --shell /bin/false fivenines
    else
        addgroup -S fivenines && adduser -S -G fivenines -s /sbin/nologin fivenines
    fi
fi

# ---------------------------------------------------------------------------
# The sandbox, a signing key, a mirror.

KEYS=$(mktemp -d)
openssl ecparam -name prime256v1 -genkey -noout -out "$KEYS/test.key" 2> /dev/null
openssl ec -in "$KEYS/test.key" -pubout -out "$KEYS/test.pub" 2> /dev/null
openssl ecparam -name prime256v1 -genkey -noout -out "$KEYS/other.key" 2> /dev/null

MIRROR="$SBX-mirror"
rm -rf "$MIRROR"
mkdir -p "$MIRROR/r2" "$MIRROR/gh"
PORT=18555
# What the mirrors are asked (http.server logs each request).
HTTP_LOG="$MIRROR.log"
(cd "$MIRROR" && exec python3 -u -m http.server "$PORT" --bind 127.0.0.1 > /dev/null 2> "$HTTP_LOG") &
HTTP_PID=$!
# The stub service's supervisor (Restart=always), outside the sandbox.
SUP=/tmp/fivenines-test-supervisor.pid
stop_supervisor() {
    if [ -f "$SUP" ]; then
        kill "$(cat "$SUP")" 2> /dev/null
        rm -f "$SUP"
    fi
    pkill -KILL -u fivenines 2> /dev/null
}
trap 'kill "$HTTP_PID" 2> /dev/null; stop_supervisor; rm -f /run/fivenines_setup.lock /etc/fivenines_setup.lock' EXIT
sleep 1

CFG="$SBX/etc/fivenines_agent"
REAL_CHOWN=$(command -v chown)
REAL_LS=$(command -v ls)
REAL_MV=$(command -v mv)
INSTALL="$SBX/opt/fivenines"
STATE="$SBX/var/lib/fivenines-updater"
UPDATER="$SBX/updater.sh"

# The updater with its constants pointed at the sandbox, and a crash hook:
# journal_save kills the run once the file crash_at_<phase> exists. With an
# argument, the health window lasts that many seconds; with a second one, a
# process that ends without a report is a crash under that many (default 4).
# More hooks: a kill right after the manifest check (crash_after_manifest) or
# once the way back of a switch is prepared (crash_after_way_back), a request
# the agent writes while the latest version is read (request_during_read), a
# count of tries that cannot be written (refuse_disk_tries), and a file system
# of the sandbox filled by the journal's phase (full_at_<phase>): not a block
# nor an inode left, which root's own next writes prove ($FULL_PROOF).
FULL_PROOF=/tmp/fivenines-test-full
make_updater() {
    awk -v pub="$KEYS/test.pub" '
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
    ' "$SRC/fivenines_updater.sh" | sed \
        -e "s|^INSTALL_DIR=.*|INSTALL_DIR=$INSTALL|" \
        -e "s|^RELEASES_DIR=.*|RELEASES_DIR=$INSTALL/releases|" \
        -e "s|^LAUNCHER=.*|LAUNCHER=$INSTALL/fivenines_agent|" \
        -e "s|^LEGACY_LAUNCHER=.*|LEGACY_LAUNCHER=$INSTALL/fivenines_agent.legacy|" \
        -e "s|^ACTIVE_DIR=.*|ACTIVE_DIR=$SBX/libexec|" \
        -e "s|^ACTIVE_UPDATER=.*|ACTIVE_UPDATER=$SBX/libexec/fivenines_updater.sh|" \
        -e "s|^UPDATER_CONF=.*|UPDATER_CONF=$SBX/etc/fivenines_updater.conf|" \
        -e "s|^STATE_DIR=.*|STATE_DIR=$STATE|" \
        -e "s|^AGENT_CONFIG_DIR=.*|AGENT_CONFIG_DIR=$CFG|" \
        -e "s|^PVE_CEPH_CONF=.*|PVE_CEPH_CONF=$SBX/etc/pve/ceph.conf|" \
        -e "s|^SYSTEMD_DIR=.*|SYSTEMD_DIR=$SBX/etc/systemd/system|" \
        -e "s|^OPENRC_DIR=.*|OPENRC_DIR=$SBX/etc/init.d|" \
        -e "s|^OPENRC_VALUES=.*|OPENRC_VALUES=$SBX/run/openrc|" \
        -e "s|^R2_URL=.*|R2_URL=\"http://127.0.0.1:$PORT/r2\"|" \
        -e "s|^GITHUB_URL=.*|GITHUB_URL=\"http://127.0.0.1:$PORT/gh\"|" \
        -e "s|https://github.com/Five-Nines-io/fivenines_agent/releases/latest/download|http://127.0.0.1:$PORT/gh/latest|" \
        -e "s|^SAFE_PATH=.*|SAFE_PATH=$SBX/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin|" \
        -e "s|^HEALTH_MIN=.*|HEALTH_MIN=${1:-8}|" \
        -e "s|^HEALTH_MAX=.*|HEALTH_MAX=${1:-20}|" \
        -e "s|^CRASH_LIFE_MAX=.*|CRASH_LIFE_MAX=${2:-4}|" \
        -e "s|^TICK_MARGIN=.*|TICK_MARGIN=2|" \
        -e "s|^HEALTH_POLL=.*|HEALTH_POLL=1|" \
        -e "s|^START_MAX=.*|START_MAX=6|" \
        -e "s|^SMOKE_TIMEOUT=.*|SMOKE_TIMEOUT=20|" \
        -e "s|/run/systemd/system|$SBX/run/systemd/system|" \
        -e "s|^journal_save() {|journal_save_real() {|" \
        -e "s|^load_manifest() {|load_manifest_real() {|" \
        -e "s|^latest_version_hint() {|latest_version_hint_real() {|" \
        -e "s|^prepare_way_back() {|prepare_way_back_real() {|" \
        -e "s|^state_write() {|state_write_real() {|" \
        | sed '$d' > "$UPDATER"
    cat >> "$UPDATER" << EOF
journal_save() {
    journal_save_real || return 1
    if [ -f "$SBX/crash_at_\${J_PHASE}" ]; then
        rm -f "$SBX/crash_at_\${J_PHASE}"
        kill -9 \$\$
    fi
    if [ -f "$SBX/full_at_\${J_PHASE}" ]; then
        rm -f "$SBX/full_at_\${J_PHASE}"
        mkdir "$SBX/filler"
        dd if=/dev/zero of="$SBX/filler/blocks" bs=1048576 2> /dev/null
        dd if=/dev/zero bs=4096 >> "$SBX/filler/blocks" 2> /dev/null
        : > "$SBX/filler/one"
        dd if=/dev/zero of="$SBX/filler/one" bs=4096 count=1 2> "$FULL_PROOF"
        (
            fi=0
            while : > "$SBX/filler/\$fi"; do
                fi=\$((fi + 1))
            done
        ) 2>> "$FULL_PROOF"
    fi
    return 0
}

prepare_way_back() {
    prepare_way_back_real || return 1
    if [ -f "$SBX/crash_after_way_back" ]; then
        rm -f "$SBX/crash_after_way_back"
        kill -9 \$\$
    fi
}

state_write() {
    if [ "\$1" = disk_tries ] && [ -f "$SBX/refuse_disk_tries" ]; then
        return 1
    fi
    state_write_real "\$@"
}

load_manifest() {
    load_manifest_real || return 1
    if [ -f "$SBX/crash_after_manifest" ]; then
        rm -f "$SBX/crash_after_manifest"
        kill -9 \$\$
    fi
}

latest_version_hint() {
    if [ -s "$SBX/request_during_read" ]; then
        # Renamed into place, as the agent does: written over, it could keep
        # its inode, size and second, and not read as a new one.
        printf 'version=%s\n' "\$(cat "$SBX/request_during_read")" > "$CFG/update_request.tmp"
        "$REAL_CHOWN" fivenines:fivenines "$CFG/update_request.tmp"
        mv -f "$CFG/update_request.tmp" "$CFG/update_request"
        rm -f "$SBX/request_during_read"
    fi
    latest_version_hint_real
}

updater_main "\$@"
EOF
}

# A systemctl that starts the fake agent as the agent account, and starts it
# again whenever it exits (Restart=always, after $SBX/restart_delay seconds,
# 0.5 without it); its stop waits for the agent to end, as systemd's does,
# and its show prints the last main PID and the unit's sub-state. A chown that records whether an agent process runs
# when the Ceph configuration's copy lands ($SBX/pve_writes), and refuses to
# give the config directory back while $SBX/chown_fails exists; an ls whose
# listing of the Proxmox VE directory does not answer in time while
# $SBX/pve_hangs exists (a deadlocked pmxcfs). An mv that $SBX/mv_hook stops
# once, at one file's last step into place: "fail PATH", or "crash PATH", the
# updater killed right before it. The shell's socket does not start again while
# $SBX/shell_restart_fails exists.
make_stubs() {
    mkdir -p "$SBX/bin" "$SBX/run/systemd/system"
    cat > "$SBX/bin/chown" << EOF
#!/bin/sh
case "\$*" in
    "fivenines:fivenines $CFG/.pve_ceph.conf.new")
        if pgrep -u fivenines > /dev/null 2>&1; then
            echo running >> "$SBX/pve_writes"
        else
            echo stopped >> "$SBX/pve_writes"
        fi
        ;;
    "fivenines:fivenines $CFG")
        if [ -f "$SBX/chown_fails" ]; then
            exit 1
        fi
        ;;
esac
exec "$REAL_CHOWN" "\$@"
EOF
    cat > "$SBX/bin/ls" << EOF
#!/bin/sh
case "\$*" in
    *"$SBX/etc/pve"*)
        if [ -f "$SBX/pve_hangs" ]; then
            sleep 25
        fi
        ;;
esac
exec "$REAL_LS" "\$@"
EOF
    cat > "$SBX/bin/mv" << EOF
#!/bin/sh
for mv_to in "\$@"; do :; done
if read -r mv_what mv_path 2> /dev/null < "$SBX/mv_hook" && [ "\$mv_to" = "\$mv_path" ]; then
    : > "$SBX/mv_hook"
    if [ "\$mv_what" = crash ]; then
        kill -9 "\$PPID"
    fi
    exit 1
fi
exec "$REAL_MV" "\$@"
EOF
    chmod 755 "$SBX/bin/chown" "$SBX/bin/ls" "$SBX/bin/mv"
    cat > "$SBX/bin/systemctl" << EOF
#!/bin/sh
echo "systemctl \$*" >> "$SBX/systemctl.log"
case "\$*" in
    "stop fivenines-agent.service")
        if [ -f "$SUP" ]; then
            kill "\$(cat "$SUP")" 2> /dev/null
            rm -f "$SUP"
        fi
        pkill -KILL -u fivenines 2> /dev/null
        st_i=0
        while pgrep -u fivenines > /dev/null 2>&1 && [ "\$st_i" -lt 50 ]; do
            sleep 0.1
            st_i=\$((st_i + 1))
        done
        ;;
    "restart fivenines-agent.service"|"start fivenines-agent.service")
        if [ -f "$SUP" ]; then
            kill "\$(cat "$SUP")" 2> /dev/null
        fi
        pkill -KILL -u fivenines 2> /dev/null
        sleep 0.3
        : > "$SBX/main_pid"
        "$REAL_CHOWN" fivenines "$SBX/main_pid"
        (
            while :; do
                echo running > "$SBX/main_state"
                echo "\$(cut -d' ' -f1 /proc/uptime | tr -d .)0000" > "$SBX/main_start"
                su -s /bin/sh -c 'echo "\$\$" > "\$3"; CONFIG_DIR="\$1" exec "\$2" > /dev/null 2>&1' fivenines sh "$CFG" "$INSTALL/fivenines_agent" "$SBX/main_pid" < /dev/null > /dev/null 2>&1
                echo "\$(cut -d' ' -f1 /proc/uptime | tr -d .)0000" > "$SBX/main_exit"
                echo auto-restart > "$SBX/main_state"
                sleep "\$(cat "$SBX/restart_delay" 2> /dev/null || echo 0.5)"
            done
        ) > /dev/null 2>&1 &
        echo "\$!" > "$SUP"
        ;;
    "show -p LoadState -p ActiveState -p Restart -p Result fivenines-agent.service")
        if [ -f "$SUP" ]; then sc_state=active; else sc_state=inactive; fi
        printf 'Restart=always\nResult=success\nLoadState=loaded\nActiveState=%s\n' "\$sc_state"
        ;;
    "show -p ExecMainPID -p SubState -p ExecMainStartTimestampMonotonic -p ExecMainExitTimestampMonotonic fivenines-agent.service")
        printf 'ExecMainPID=%s\nSubState=%s\n' "\$(cat "$SBX/main_pid")" "\$(cat "$SBX/main_state")"
        printf 'ExecMain%sTimestampMonotonic=%s\n' Start "\$(cat "$SBX/main_start")" Exit "\$(cat "$SBX/main_exit")"
        ;;
    "try-restart fivenines-shell.socket")
        [ ! -f "$SBX/shell_restart_fails" ] || exit 1
        ;;
esac
exit 0
EOF
    chmod 755 "$SBX/bin/systemctl"
}

reset_sandbox() {
    stop_supervisor
    sleep 0.3
    # Itself a file system (--tmpfs): emptied, not removed.
    rm -rf "$SBX" 2> /dev/null
    rm -f /run/fivenines_setup.lock /etc/fivenines_setup.lock
    mkdir -p "$SBX/etc/systemd/system" "$SBX/libexec" "$INSTALL" "$CFG"
    chmod 755 "$SBX" "$SBX/etc" "$SBX/opt" "$INSTALL"
    chown fivenines:fivenines "$CFG"
    chmod 750 "$CFG"
    make_updater
    make_stubs
    cp "$UPDATER" "$SBX/libexec/fivenines_updater.sh"
}

sha() {
    sha256sum "$1" | cut -d' ' -f1
}

# make_release VERSION BEHAVIOR [checkfail|checkkilled|checkended|slowversion|slowcheck|migratefail|noshell]
# [printed-version]: a signed release on both mirrors, stating $STATED_MIN as its MIN_VERSION when that is
# set. With noshell in the third place, it is one from before the remote shell.
STATED_MIN=""
make_release() {
    mr_dir="$MIRROR/r2/v$1"
    rm -rf "$mr_dir" "$MIRROR/gh/v$1"
    mkdir -p "$mr_dir"
    mr_tree=$(mktemp -d)
    mkdir -p "$mr_tree/$BIN/_internal"
    cp "$FAKE_BIN" "$mr_tree/$BIN/$BIN"
    cp "$SRC/ci/fake_agent.sh" "$mr_tree/$BIN/fake_agent.sh"
    printf '%s\n' "${4:-$1}" > "$mr_tree/$BIN/FAKE_VERSION"
    printf '%s\n' "$2" > "$mr_tree/$BIN/FAKE_BEHAVIOR"
    printf 'pymongo pymysql\n' > "$mr_tree/$BIN/CHECK_IMPORTS"
    printf 'library\n' > "$mr_tree/$BIN/_internal/base_library.zip"
    case "${3:-}" in
        checkfail) : > "$mr_tree/$BIN/FAKE_CHECK_FAIL" ;;
        checkkilled) echo KILL > "$mr_tree/$BIN/FAKE_CHECK_SIGNAL" ;;
        checkended) echo TERM > "$mr_tree/$BIN/FAKE_CHECK_SIGNAL" ;;
        slowversion) echo "--version" > "$mr_tree/$BIN/FAKE_SLOW" ;;
        slowcheck) echo "--check-imports" > "$mr_tree/$BIN/FAKE_SLOW" ;;
    esac
    # What a real release carries, put there by the script that puts it there.
    sh "$SRC/ci/bundle-updater.sh" "$mr_tree/$BIN" > /dev/null || exit 1
    cp "$UPDATER" "$mr_tree/$BIN/updater/fivenines_updater.sh"
    if [ "${3:-}" = "migratefail" ]; then
        # A release whose migration hook fails.
        # shellcheck disable=SC2016 # the hook's own $1
        printf '#!/bin/sh\n[ "$1" = --migrate ] && exit 1\nexit 0\n' > "$mr_tree/$BIN/updater/fivenines_updater.sh"
    fi
    # A third unit of the shell, should the repository have two: an update takes
    # what the release has.
    mr_reap="$mr_tree/$BIN/shell/fivenines-shell-reap@.service"
    [ -e "$mr_reap" ] || cp "$mr_tree/$BIN/shell/fivenines-shell@.service" "$mr_reap"
    for mr_unit in "$mr_tree/$BIN/updater/fivenines-agent.service" "$mr_tree/$BIN/shell/"*; do
        printf '# release %s\n' "$1" >> "$mr_unit"
    done
    if [ -n "$STATED_MIN" ]; then
        printf '%s\n' "$STATED_MIN" > "$mr_tree/$BIN/updater/MIN_VERSION"
        cp "$mr_tree/$BIN/updater/MIN_VERSION" "$mr_dir/MIN_VERSION"
    else
        # The repository's own came with the script: a release from before it.
        rm -f "$mr_tree/$BIN/updater/MIN_VERSION"
    fi
    mr_without=nothing
    if [ "${3:-}" = "noshell" ]; then
        mr_without="$BIN/shell"
    fi
    (cd "$mr_tree" && tar -czf "$mr_dir/$BIN.tar.gz" --exclude="$mr_without" "$BIN")
    rm -rf "$mr_tree"
    printf '%s\n' "$1" > "$mr_dir/VERSION"
    sign_release "$1" test
    cp -R "$mr_dir" "$MIRROR/gh/v$1"
}

# Where the live release holds the units of the remote shell.
live_shell_units() {
    printf '%s/shell' "$(dirname "$(readlink "$INSTALL/fivenines_agent")")"
}

# sign_release VERSION KEY: SHA256SUMS over what v<VERSION> holds.
sign_release() {
    sr_dir="$MIRROR/r2/v$1"
    : > "$sr_dir/SHA256SUMS"
    for sr_f in "$BIN.tar.gz" VERSION MIN_VERSION; do
        if [ -f "$sr_dir/$sr_f" ]; then
            printf '%s  %s\n' "$(sha "$sr_dir/$sr_f")" "$sr_f" >> "$sr_dir/SHA256SUMS"
        fi
    done
    openssl dgst -sha256 -sign "$KEYS/$2.key" -out "$sr_dir/SHA256SUMS.sig" "$sr_dir/SHA256SUMS"
}

# The request, written by the agent account as the agent writes it.
request() {
    rm -f "$CFG/update_request"
    if [ -n "${2:-}" ]; then
        # shellcheck disable=SC2016 # expanded by the agent's shell
        su -s /bin/sh -c 'umask 077; printf "version=%s\nretry=%s\n" "$1" "$2" > "$3.tmp" && mv "$3.tmp" "$3"' \
            fivenines sh "$1" "$2" "$CFG/update_request"
    else
        # shellcheck disable=SC2016 # expanded by the agent's shell
        su -s /bin/sh -c 'umask 077; printf "version=%s\n" "$1" > "$2.tmp" && mv "$2.tmp" "$2"' \
            fivenines sh "$1" "$CFG/update_request"
    fi
}

run_updater() {
    timeout 120 sh "$UPDATER" "$@" > "$RUN_LOG" 2>&1
}

status_of() {
    sed -n "s/^${1}=//p" "$STATE/status" 2> /dev/null | head -n 1
}

live_dir() {
    readlink "$INSTALL/fivenines_agent" | sed "s|^$INSTALL/releases/||; s|/.*||"
}

live_version() {
    live_dir | sed 's/-.*//'
}

# The fake agent's reported version, once it reported.
running_version() {
    rv_i=0
    while [ "$rv_i" -lt 10 ]; do
        rv=$(sed -n 's/^version=//p' "$CFG/progress" 2> /dev/null)
        rv_pid=$(sed -n 's/^pid=//p' "$CFG/progress" 2> /dev/null)
        if [ -n "$rv_pid" ] && kill -0 "$rv_pid" 2> /dev/null; then
            printf '%s' "$rv"
            return 0
        fi
        sleep 0.5
        rv_i=$((rv_i + 1))
    done
    printf 'none'
}

# Each case: what was live, and must still be, unless it says otherwise.
LIVE=""
live_is() {
    [ "$(live_version)" = "$1" ] && [ "$(running_version)" = "$1" ]
}

# The last attempt as the server reads it: version $1, result $2, reason $3.
last_is() {
    [ "$(status_of last_version)" = "$1" ] && [ "$(status_of last_result)" = "$2" ] && [ "$(status_of last_reason)" = "${3:-}" ]
}

# The titles under the marker number $1.
titles_of() {
    awk -v n="$1" '/^half / { seen++ } seen == n' "$0" | sed -n 's/^echo "=== \(.*\) ==="$/\1/p'
}

# half N [RELEASE|any]: the section below is in half N, and needs RELEASE
# running, or any release. The section above leaves it so. Only when that one is
# in the other half is it installed here, in a new sandbox; otherwise a release
# that is not there is a failure of the section above, and the script stops.
HALVES=0
half() {
    HALVES=$((HALVES + 1))
    half_left_out=$LEFT_OUT
    LEFT_OUT=0
    case "${2:-}" in
        "") return 0 ;;
        any) half_live=$(live_version) ;;
        *) half_live=$2 ;;
    esac
    if [ -n "$half_live" ] && live_is "$half_live"; then
        return 0
    fi
    half_title=$(titles_of "$HALVES" | head -n 1)
    if [ "$half_left_out" = 0 ]; then
        fail "'$(titles_of "$((HALVES - 1))" | tail -n 1)' left $(live_version) installed and $(running_version) running, '$half_title' needs $2: stopping here"
        exit 1
    fi
    [ "$2" != any ] || set -- "$1" 1.30.0
    echo "--- a new sandbox, with $2 running"
    reset_sandbox
    [ -f "$MIRROR/r2/v$2/$BIN.tar.gz" ] || make_release "$2" healthy
    cp "$MIRROR/r2/v$2/$BIN.tar.gz" "$SBX/a.tar.gz"
    if ! run_updater --install-tarball "$SBX/a.tar.gz" --version "$2" || ! live_is "$2"; then
        fail "$2 could not be installed for '$half_title': stopping here"
        exit 1
    fi
}

# ---------------------------------------------------------------------------
echo "=== releases ==="
reset_sandbox
echo "=== diagnostics (not counted) ==="
sed '$d' "$UPDATER" > "$SBX/diag.sh"
cat >> "$SBX/diag.sh" << 'DIAG'
AGENT_UID=$(id -u fivenines)
AGENT_GID=$(id -g fivenines)
printf 'setpriv: %s\n' "$(command -v setpriv)"
as_agent id
echo "as_agent id: $?"
as_agent timeout 5 sh -c 'echo "args: $1 $2"' sh one two
echo "as_agent args: $?"
DIAG
sh "$SBX/diag.sh" 2>&1 | sed 's/^/    /'
for spec in "1.29.0 healthy" "1.30.0 healthy" "1.30.1 healthy" "1.30.2 answer" "1.30.3 hang" \
    "1.31.0 healthy" "1.31.2 network" "1.31.3 idle" "1.42.0 healthy" "1.43.0 healthy" \
    "1.44.0 healthy" "1.44.1 healthy" "1.44.2 healthy" "1.44.3 answer" "1.44.4 answer" "1.44.5 healthy" "1.44.6 healthy" \
    "1.45.0 healthy" "1.45.1 crashtick" "1.45.2 slow" "1.45.3 hourly" \
    "1.45.5 crash" "1.45.6 crashtwice" "1.45.7 slowstart" "1.45.8 slowstart" "1.45.9 longcrash" "1.45.10 crash" \
    "1.45.11 slow" "1.45.12 crashtick" \
    "1.46.0 healthy" "1.46.1 answer" "1.46.2 healthy" "1.46.3 healthy" "1.46.4 healthy" "1.46.5 healthy"; do
    # shellcheck disable=SC2086 # two words
    make_release $spec
done
make_release 1.30.4 healthy checkfail
make_release 1.30.10 healthy migratefail
make_release 1.30.11 healthy slowversion
make_release 1.30.12 healthy slowcheck
make_release 1.30.13 healthy checkkilled
make_release 1.30.14 healthy checkended
make_release 1.30.5 healthy
sign_release 1.30.5 other
cp "$MIRROR/r2/v1.30.5/SHA256SUMS.sig" "$MIRROR/gh/v1.30.5/SHA256SUMS.sig"
make_release 1.30.6 healthy
printf 'tampered' >> "$MIRROR/r2/v1.30.6/$BIN.tar.gz"
cp "$MIRROR/r2/v1.30.6/$BIN.tar.gz" "$MIRROR/gh/v1.30.6/$BIN.tar.gz"
make_release 1.30.7 healthy
printf '1.30.1\n' > "$MIRROR/r2/v1.30.7/VERSION"
sign_release 1.30.7 test
cp "$MIRROR/r2/v1.30.7/"* "$MIRROR/gh/v1.30.7/"
# A genuinely signed release whose binary prints another version.
make_release 1.30.8 healthy "" 1.30.1
# Mixed: v1.30.9 serves 1.30.1's genuine manifest, signature and files.
mkdir -p "$MIRROR/r2/v1.30.9" "$MIRROR/gh/v1.30.9"
cp "$MIRROR/r2/v1.30.1/"* "$MIRROR/r2/v1.30.9/"
cp "$MIRROR/r2/v1.30.1/"* "$MIRROR/gh/v1.30.9/"
# Mixed the other way: 1.31.1's genuine manifest and VERSION, 1.30.1's tarball.
make_release 1.31.1 healthy
cp "$MIRROR/r2/v1.30.1/$BIN.tar.gz" "$MIRROR/r2/v1.31.1/$BIN.tar.gz"
cp "$MIRROR/r2/v1.30.1/$BIN.tar.gz" "$MIRROR/gh/v1.31.1/$BIN.tar.gz"

# ---------------------------------------------------------------------------
half 1
echo "=== first install ==="
cp "$MIRROR/r2/v1.30.0/$BIN.tar.gz" "$SBX/a.tar.gz"
run_updater --install-tarball "$SBX/a.tar.gz" --version 1.30.1
check "a tarball whose binary prints another version is refused" \
    "grep -q 'prints 1.30.0, not 1.30.1' '$SBX/last.log' && [ ! -e '$INSTALL/fivenines_agent' ]"
run_updater --install-tarball "$SBX/a.tar.gz" --version 1.30.0
check "first install: committed" "live_is 1.30.0 && [ \"\$(status_of last_result)\" = installed ]"
check "first install: high-water 1.30.0" "[ \"\$(status_of high_water)\" = 1.30.0 ]"
check "the release tree is root's alone" "[ -z \"\$(find '$INSTALL/releases' ! -user 0 -print | head -n 1)\" ] && [ \"\$(stat -c '%a' '$INSTALL/releases')\" = 755 ]"
check "status: root:fivenines 0640 in a 0750 directory" "[ \"\$(stat -c '%U:%G %a' '$STATE/status')\" = 'root:fivenines 640' ] && [ \"\$(stat -c '%U:%G %a' '$STATE')\" = 'root:fivenines 750' ]"
check "status names the init system" "[ \"\$(status_of updater)\" = systemd ] && [ \"\$(status_of enabled)\" = 1 ]"
check "the agent account can read the status" "su -s /bin/sh -c 'cat $STATE/status' fivenines > /dev/null"
check "the agent account cannot read the journal" "! su -s /bin/sh -c 'cat $STATE/journal' fivenines > /dev/null 2>&1"
check "the release's unit was installed" "grep -q '# release 1.30.0' '$SBX/etc/systemd/system/fivenines-agent.service'"
run_updater
check "no request: a run changes nothing" "live_is 1.30.0"

half 1 1.30.0
echo "=== update A -> B ==="
request 1.30.1
run_updater
check "1.30.0 -> 1.30.1 installed" "live_is 1.30.1 && [ \"\$(status_of last_result)\" = installed ] && [ \"\$(status_of last_from)\" = 1.30.0 ]"
check "high-water 1.30.1, both on disk" "[ \"\$(status_of high_water)\" = 1.30.1 ] && [ \"\$(status_of on_disk)\" = '1.30.0 1.30.1' ]"
check "the release's updater became the active one" "cmp -s '$UPDATER' '$SBX/libexec/fivenines_updater.sh' && grep -q '^version=1.30.1' '$STATE/updater_version'"
check "the release's updater units were installed" "[ -f '$SBX/etc/systemd/system/fivenines-agent-updater.path' ] && [ -f '$SBX/etc/systemd/system/fivenines-agent-updater.timer' ]"
check "the release brings the remote shell's units, and the updater installs none" \
    "sed '\$d' \"\$(live_shell_units)/fivenines-shell.socket\" | cmp -s '$SRC/systemd/fivenines-shell.socket' - && sed '\$d' \"\$(live_shell_units)/fivenines-shell@.service\" | cmp -s '$SRC/systemd/fivenines-shell@.service' - &&! find '$SBX/etc' '$SBX/libexec' -name '*fivenines-shell*' | grep -q ."
run_updater
check "the same request again: nothing to do" "live_is 1.30.1 && ! grep -q 'refusing\|committed' '$SBX/last.log'"

half 1 1.30.1
echo "=== forced rollback: the API refuses every send ==="
request 1.30.2
run_updater
check "1.30.2 rolled back: api_error" "live_is 1.30.1 && [ \"\$(status_of last_result)\" = rolled_back ] && [ \"\$(status_of last_reason)\" = api_error ]"
check "the previous unit is back" "! grep -q '# release 1.30.2' '$SBX/etc/systemd/system/fivenines-agent.service'"
check "1.30.2 is in the failed set, the high-water unchanged" "grep -q '^1.30.2 ' '$STATE/failed' && [ \"\$(status_of high_water)\" = 1.30.1 ]"
# The rollback stays the last record, its time included, for the agent to
# report (#512).
sed -i 's/^at=.*/at=1700000000/' "$STATE/last"
run_updater
check "a failed version is refused again, its rollback still on record" "live_is 1.30.1 && grep -q 'refusing 1.30.2: failed_before' '$SBX/last.log' && [ \"\$(status_of last_version) \$(status_of last_result) \$(status_of last_reason) \$(status_of last_at)\" = '1.30.2 rolled_back api_error 1700000000' ]"
request 1.30.2 nonce-1
run_updater
check "a new retry nonce retries it" "grep -q 'retrying 1.30.2' '$SBX/last.log' && [ \"\$(status_of last_result)\" = rolled_back ] && live_is 1.30.1"
request 1.30.2 nonce-2
run_updater
check "another nonce within the hour is refused" "grep -q 'refusing 1.30.2: failed_before' '$SBX/last.log' && [ \"\$(status_of last_result)\" = rolled_back ]"

echo "=== health timeout: the new agent never reports ==="
request 1.30.3
run_updater
check "1.30.3 rolled back: health_timeout" "live_is 1.30.1 && [ \"\$(status_of last_reason)\" = health_timeout ]"
request 1.30.2
run_updater
check "a failed version asked for after another one: failed_before is the record" "live_is 1.30.1 && [ \"\$(status_of last_version) \$(status_of last_result) \$(status_of last_reason)\" = '1.30.2 refused failed_before' ]"
rm -f "$STATE/last"
run_updater
check "a failed version with no last record: failed_before is the record" "[ \"\$(status_of last_version) \$(status_of last_result) \$(status_of last_reason)\" = '1.30.2 refused failed_before' ]"

half 1 1.30.1
echo "=== refusals ==="
for case in "1.30.4 check_imports" "1.30.10 migration_hook" "1.30.5 signature" "1.30.6 hash" "1.30.7 version_mismatch" \
    "1.30.8 version_mismatch" "1.30.9 version_mismatch" "1.31.1 hash"; do
    # shellcheck disable=SC2086 # two words
    set -- $case
    request "$1"
    run_updater
    check "$1 refused: $2" "live_is 1.30.1 && [ \"\$(status_of last_result)\" = refused ] && [ \"\$(status_of last_reason)\" = $2 ]"
    case "$1" in
        1.30.4 | 1.30.10 | 1.30.8)
            # In the failed set: refused again, the reason still on record (#512).
            run_updater
            check "$1 refused again: $2 still on record" "grep -q 'refusing $1: failed_before' '$SBX/last.log' && [ \"\$(status_of last_version) \$(status_of last_result) \$(status_of last_reason)\" = '$1 refused $2' ]"
            ;;
    esac
done
check "no staging directory is left behind" "! ls -A '$INSTALL/releases' | grep -q '^\.staging'"
check "no refused release is on disk" "! ls '$INSTALL/releases' | grep -q '^1.30.[4-9]-\|^1.30.10-\|^1.31.1-'"
check "a release whose migration hook failed is in the failed set" "grep -q '^1.30.10 ' '$STATE/failed' && grep -q '^1.30.4 ' '$STATE/failed'"
check "a binary that prints another version is in the failed set, a mirror's VERSION is not" "grep -q '^1.30.8 ' '$STATE/failed' && ! grep -q '^1.30.7 ' '$STATE/failed'"
request 1.30.5
run_updater
check "a refusal is not retried within the hour" "! grep -q 'Release signature' '$SBX/last.log' && live_is 1.30.1"

half 1 1.30.1
echo "=== a check of the new binary that runs out of time ==="
# Does version $1 wait for $2 seconds, but for what time this test took?
waits_seconds() {
    ws_until=$(sed -n "s/^$1 \([0-9]*\) .*/\1/p" "$STATE/backoff" 2> /dev/null)
    ws_left=$((${ws_until:-0} - $(date +%s)))
    [ "$ws_left" -gt "$(($2 - 60))" ] && [ "$ws_left" -le "$2" ]
}
sh "$SRC/ci/test-updater-check.sh" "$UPDATER" > "$SBX/check.log" 2>&1
check_code=$?
sed 's/^/    /' "$SBX/check.log"
check "how a check went, with this image's own timeout" "[ $check_code -eq 0 ]"
sed -i 's/^SMOKE_TIMEOUT=.*/SMOKE_TIMEOUT=5/' "$UPDATER"
for case in "1.30.11 --version" "1.30.12 --check-imports"; do
    # shellcheck disable=SC2086 # two words
    set -- $case
    request "$1"
    run_updater
    check "$1, whose $2 never ends: check_timeout, not in the failed set" "live_is 1.30.1 && last_is $1 refused check_timeout && grep -q 'binary.s $2 gave no answer (5 seconds allowed)' '$RUN_LOG' && ! grep -q '^$1 ' '$STATE/failed'"
    check "$1 waits an hour" "waits_seconds $1 3600"
done
run_updater
check "within its wait it is not tried" "last_is 1.30.12 refused check_timeout && ! grep -q 'gave no answer' '$RUN_LOG'"
sed -i 's/^1.30.12 [0-9]*/1.30.12 0/' "$STATE/backoff"
run_updater
check "past its wait it is tried again by itself, then waits twice as long" "last_is 1.30.12 refused check_timeout && grep -q 'gave no answer' '$RUN_LOG' && waits_seconds 1.30.12 7200"
check "no staging directory is left behind by a check cut short" "! ls -A '$INSTALL/releases' | grep -q '^\.staging'"
sed -i 's/^SMOKE_TIMEOUT=.*/SMOKE_TIMEOUT=20/' "$UPDATER"
for case in "1.30.13 KILL" "1.30.14 TERM"; do
    # shellcheck disable=SC2086 # two words
    set -- $case
    request "$1"
    run_updater
    check "a check that a $2 ended before its time failed: check_imports, in the failed set" "live_is 1.30.1 && last_is $1 refused check_imports && grep -q '^$1 ' '$STATE/failed'"
done
make_release 1.30.12 healthy
sed -i 's/^1.30.12 [0-9]*/1.30.12 0/' "$STATE/backoff"
request 1.30.12
run_updater
check "once its check ends in time, the version is installed, its wait gone" "live_is 1.30.12 && last_is 1.30.12 installed && ! grep -q '^1.30.12 ' '$STATE/backoff'"

half 1 1.30.12
echo "=== kept unconfirmed ==="
request 1.31.2
run_updater
check "no send reaches the API: 1.31.2 kept unconfirmed" "live_is 1.31.2 && [ \"\$(status_of last_result)\" = kept_unconfirmed ] && [ \"\$(status_of high_water)\" = 1.31.2 ]"
request 1.31.3
run_updater
check "the server switched the host off: 1.31.3 kept unconfirmed" "[ \"\$(live_version)\" = 1.31.3 ] && [ \"\$(status_of last_result)\" = kept_unconfirmed ]"

echo "=== a committed version still on disk ==="
mv "$MIRROR/r2/v1.31.2" "$MIRROR/hidden-r2"
mv "$MIRROR/gh/v1.31.2" "$MIRROR/hidden-gh"
request 1.31.2
run_updater
check "back to 1.31.2, from disk" "live_is 1.31.2 && [ \"\$(status_of last_version)\" = 1.31.2 ]"
mv "$MIRROR/hidden-r2" "$MIRROR/r2/v1.31.2"
mv "$MIRROR/hidden-gh" "$MIRROR/gh/v1.31.2"

half 1 1.31.2
echo "=== below the high-water mark ==="
request 1.29.0
run_updater
check "1.29.0, never here: below_high_water" "live_is 1.31.2 && [ \"\$(status_of last_reason)\" = below_high_water ]"
request 1.31.0
run_updater
check "1.31.0, above every version here but below the mark: refused" "live_is 1.31.2 && [ \"\$(status_of last_reason)\" = below_high_water ]"

half 1 1.31.2
echo "=== a failed download ==="
request 1.40.0
run_updater
check "a missing release: failed download, backed off" "live_is 1.31.2 && [ \"\$(status_of last_result)\" = failed ] && [ \"\$(status_of last_reason)\" = download ] && grep -q '^1.40.0 ' '$STATE/backoff'"
make_release 1.40.0 healthy
run_updater
check "within its backoff it is not fetched again" "live_is 1.31.2"
sed -i 's/^1.40.0 [0-9]*/1.40.0 0/' "$STATE/backoff"
rm -rf "$MIRROR/r2/v1.40.0"
run_updater
check "past its backoff, from the second mirror" "live_is 1.40.0 && [ \"\$(status_of last_result)\" = installed ]"
check "at most three releases are kept" "[ \"\$(ls '$INSTALL/releases' | wc -l)\" -le 3 ]"

half 1 1.40.0
echo "=== hostile requests ==="
for kind in fifo symlink hardlink rootowned big grammar; do
    rm -f "$CFG/update_request"
    case "$kind" in
        fifo) su -s /bin/sh -c "mkfifo $CFG/update_request" fivenines ;;
        symlink)
            printf 'version=1.42.0\n' > /root/req
            su -s /bin/sh -c "ln -s /root/req $CFG/update_request" fivenines
            ;;
        hardlink) su -s /bin/sh -c "printf 'version=1.42.0\n' > $CFG/req2 && ln $CFG/req2 $CFG/update_request" fivenines ;;
        rootowned) printf 'version=1.42.0\n' > "$CFG/update_request" ;;
        big) su -s /bin/sh -c "{ printf 'version=1.42.0\n'; yes a | head -c 300; } > $CFG/update_request" fivenines ;;
        grammar) su -s /bin/sh -c "printf 'version=1.42.0;x\n' > $CFG/update_request" fivenines ;;
    esac
    run_updater
    rc=$?
    check "a $kind request is refused, unread" "[ $rc -eq 0 ] && live_is 1.40.0 && grep -q 'refusing' '$SBX/last.log'"
    rm -f "$CFG/update_request" "$CFG/req2" /root/req
done

half 1 1.40.0
echo "=== records that are not root's alone ==="
cp -a "$STATE" "$SBX/state-saved"
printf 'version=99.0.0\n' > "$STATE/high_water"
chown fivenines "$STATE/high_water"
printf 'version=99.0.0\n' > "$STATE/min_version"
chmod 660 "$STATE/min_version"
printf '1.40.0 -\n' > /root/elsewhere
rm -f "$STATE/failed" "$STATE/last" "$STATE/journal"
ln -s /root/elsewhere "$STATE/failed"
ln "$STATE/committed" "$SBX/second-name"
mkfifo "$STATE/journal"
: > "$STATE/.last.AbCd12"
: > "$STATE/.other.AbCd12"
rm -f "$CFG/update_request"
run_updater
rc=$?
check "another owner, a writable file, a link, a FIFO: set aside unread, and said" \
    "[ $rc -eq 0 ] && live_is 1.40.0 && grep -q 'set aside unread in' '$RUN_LOG' && [ \"\$(find '$STATE'/set-aside.* -mindepth 1 | sed 's|.*/||' | sort | tr '\n' ' ')\" = 'failed high_water journal min_version ' ]"
check "none of them counts: no floor nor mark of theirs, what the link names as it was" \
    "! grep -rqs '99.0.0' '$STATE'/min_version '$STATE'/high_water && [ \"\$(cat /root/elsewhere)\" = '1.40.0 -' ]"
check "a write cut before its rename is cleared, a name that is no record's is not" \
    "[ ! -e '$STATE/.last.AbCd12' ] && [ -e '$STATE/.other.AbCd12' ]"
run_updater
check "said once" "! grep -q 'set aside' '$RUN_LOG'"
# That floor could have been above 1.42.0: the latest release answers, not it.
request 1.42.0
run_updater
check "a version below what the set-aside floor said waits for the latest release" \
    "live_is 1.40.0 && last_is 1.42.0 failed download && grep -q 'read again from the latest release before 1.42.0' '$RUN_LOG'"
mkdir -p "$MIRROR/r2/latest"
printf '1.43.0\n' > "$MIRROR/r2/latest/VERSION"
rm -f "$STATE/backoff"
run_updater
check "a latest release from before MIN_VERSION says nothing of it" \
    "live_is 1.40.0 && last_is 1.42.0 failed download && grep -q '1.43.0, which states no MIN_VERSION' '$RUN_LOG'"
STATED_MIN=1.39.0
make_release 1.43.1 healthy
STATED_MIN=""
printf '1.43.1\n' > "$MIRROR/r2/latest/VERSION"
rm -f "$STATE/backoff"
# A backup of hard links, taken while a switch is open: each record is still
# root's alone. The floor is above what the live release states: read again
# from it, it would come back lower.
printf 'version=1.39.9\n' > "$STATE/min_version"
: > "$SBX/crash_at_switching"
request 1.42.0
run_updater
rm -f "$CFG/update_request"
cp -al "$STATE" "$SBX/state-backup"
run_updater
check "a backup of hard links (cp -al): the open switch is resumed, the floor as it was" \
    "live_is 1.40.0 && ! grep -q 'set aside' '$RUN_LOG' && grep -q '1.42.0 was interrupted while switching' '$RUN_LOG' && ! grep -q '^phase=switching' '$STATE/journal' && grep -qx 'version=1.39.9' '$STATE/min_version'"
check "the latest release read: what was set aside asks nothing more, its value never counted" \
    "[ -f \"\$(echo '$STATE'/set-aside-read.*/min_version)\" ] && [ -z \"\$(find '$STATE' -path '*/set-aside.*' -name min_version)\" ]"
rm -rf "$STATE" "$SBX/second-name" "$SBX/state-backup" /root/elsewhere "$MIRROR/r2/latest"
mv "$SBX/state-saved" "$STATE"

half 1 1.40.0
echo "=== the local veto ==="
printf 'enabled=0\n' > "$SBX/etc/fivenines_updater.conf"
request 1.42.0
run_updater
check "enabled=0: the request waits" "live_is 1.40.0 && [ \"\$(status_of enabled)\" = 0 ]"
printf 'enabled=1\n' > "$SBX/etc/fivenines_updater.conf"
chmod 666 "$SBX/etc/fivenines_updater.conf"
run_updater
check "a configuration others can write reads as off" "live_is 1.40.0 && [ \"\$(status_of enabled)\" = 0 ]"
rm -f "$SBX/etc/fivenines_updater.conf" "$CFG/update_request"
sh "$UPDATER" --disable > /dev/null 2>&1
check "--disable writes enabled=0, root's" "grep -qx 'enabled=0' '$SBX/etc/fivenines_updater.conf' && [ \"\$(stat -c '%U %a' '$SBX/etc/fivenines_updater.conf')\" = 'root 644' ]"
run_updater --update-now 1.42.0
check "--update-now X installs X, even with automatic updates off" "live_is 1.42.0"
sh "$UPDATER" --enable > /dev/null 2>&1
check "--enable writes enabled=1" "grep -qx 'enabled=1' '$SBX/etc/fivenines_updater.conf'"

half 1 1.42.0
echo "=== a service the operator stopped ==="
"$SBX/bin/systemctl" stop fivenines-agent.service
request 1.43.0
run_updater
rc=$?
check "an automatic run neither installs what is asked for nor starts the agent" \
    "[ $rc -eq 0 ] && [ \"\$(live_version)\" = 1.42.0 ] && [ ! -f '$SUP' ] && grep -q '1.43.0 waits until it runs again' '$RUN_LOG'"
rm -f "$CFG/update_request"
"$SBX/bin/systemctl" start fivenines-agent.service
check "started again by the operator, on its version" "live_is 1.42.0"

half 1 1.42.0
echo "=== the setup lock ==="
sleep 600 &
HOLDER=$!
ln -s "$HOLDER" /run/fivenines_setup.lock
request 1.43.0
run_updater
rc=$?
check "an automatic run leaves the request to the next one while an installer runs" "[ $rc -eq 0 ] && live_is 1.42.0"
check "--update-now refuses while an installer runs" "! run_updater --update-now 1.43.0"
check "--lock-held without the lock is refused" "! run_updater --install-tarball '$SBX/a.tar.gz' --lock-held"
kill "$HOLDER"
rm -f /run/fivenines_setup.lock
run_updater
check "once the installer is gone, the request is acted on" "live_is 1.43.0"

half 1 1.43.0
echo "=== a crash at each journal phase ==="
: > "$SBX/crash_at_staged"
request 1.44.0
run_updater
check "crash at staged: the run died there" "live_is 1.43.0 && grep -q '^phase=staged' '$STATE/journal'"
check "a dead run's setup lock is left behind" "[ -L /run/fivenines_setup.lock ]"
run_updater
check "crash at staged: the rerun installs it, taking the dead run's lock" "live_is 1.44.0 && [ \"\$(status_of last_result)\" = installed ] && [ ! -L /run/fivenines_setup.lock ]"
: > "$SBX/crash_at_switching"
request 1.44.1
run_updater
check "crash at switching: the run died there" "grep -q '^phase=switching' '$STATE/journal'"
rm -f "$CFG/update_request"
run_updater
check "crash at switching: put back, failed (interrupted), not held against the release" "live_is 1.44.0 && [ \"\$(status_of last_result)\" = failed ] && [ \"\$(status_of last_reason)\" = interrupted ] && ! grep -q '^1.44.1 ' '$STATE/failed'"
check "crash at switching: the release's tree is gone" "! ls '$INSTALL/releases' | grep -q '^1.44.1-'"
: > "$SBX/crash_at_restarted"
request 1.44.2
run_updater
check "crash at restarted: the run died there" "grep -q '^phase=restarted' '$STATE/journal' && [ \"\$(live_version)\" = 1.44.2 ]"
# The next run comes after the window closed (the hourly timer): it judges
# what the agent wrote meanwhile.
sleep 10
run_updater
check "crash at restarted: the health check resumed and committed" "live_is 1.44.2 && [ \"\$(status_of last_result)\" = installed ] && [ \"\$(status_of high_water)\" = 1.44.2 ]"
# Resumed at once (a Ctrl-C, then the timer or the path unit): what is left
# of the window is enough for a release that reports.
: > "$SBX/crash_at_restarted"
run_updater --update-now 1.44.0
check "crash at restarted, the window still open: the run died there" "grep -q '^phase=restarted' '$STATE/journal' && [ \"\$(live_version)\" = 1.44.0 ]"
rm -f "$CFG/update_request"
run_updater
check "resumed inside the window: committed, not held" "live_is 1.44.0 && [ \"\$(status_of last_version) \$(status_of last_result)\" = '1.44.0 installed' ] && ! grep -qs '^1.44.0 ' '$STATE/failed'"
run_updater --update-now 1.44.2
: > "$SBX/crash_at_rolling_back"
request 1.44.3
run_updater
check "crash at rolling_back: the run died there" "grep -q '^phase=rolling_back' '$STATE/journal'"
rm -f "$CFG/update_request"
run_updater
check "crash at rolling_back: the rollback finished" "live_is 1.44.2 && [ \"\$(status_of last_result)\" = rolled_back ] && grep -q '^1.44.3 ' '$STATE/failed'"
# An installer tries that version again and is cut short: its record says
# nothing of why the version is refused, so the refusal replaces it (#512).
cp "$MIRROR/r2/v1.44.3/$BIN.tar.gz" "$SBX/d.tar.gz"
: > "$SBX/crash_at_switching"
run_updater --install-tarball "$SBX/d.tar.gz" --version 1.44.3
run_updater
check "an installer's try of a failed version, cut short: failed (interrupted), still held" "live_is 1.44.2 && [ \"\$(status_of last_version) \$(status_of last_result) \$(status_of last_reason)\" = '1.44.3 failed interrupted' ] && grep -q '^1.44.3 ' '$STATE/failed'"
request 1.44.3
run_updater
check "that version asked for again: failed_before is the record" "live_is 1.44.2 && [ \"\$(status_of last_version) \$(status_of last_result) \$(status_of last_reason)\" = '1.44.3 refused failed_before' ]"
: > "$SBX/crash_at_rolled_back"
request 1.44.4
run_updater
check "crash at rolled_back: the run died there" "grep -q '^phase=rolled_back' '$STATE/journal' && grep -q '^finished=0' '$STATE/journal'"
rm -f "$CFG/update_request"
run_updater
check "crash at rolled_back: its record is written" "live_is 1.44.2 && [ \"\$(status_of last_version)\" = 1.44.4 ] && [ \"\$(status_of last_result)\" = rolled_back ] && grep -q '^finished=1' '$STATE/journal'"
: > "$SBX/crash_at_committed"
request 1.44.5
run_updater
check "crash at committed: the run died there" "grep -q '^phase=committed' '$STATE/journal' && [ \"\$(status_of high_water)\" = 1.44.2 ]"
run_updater
check "crash at committed: finished, high-water raised" "live_is 1.44.5 && [ \"\$(status_of high_water)\" = 1.44.5 ] && [ \"\$(status_of last_result)\" = installed ]"

half 1 1.44.5
echo "=== an installer over a switch never judged ==="
: > "$SBX/crash_at_restarted"
request 1.44.6
run_updater
check "crash at restarted, again: the run died there" "grep -q '^phase=restarted' '$STATE/journal' && [ \"\$(live_version)\" = 1.44.6 ]"
rm -f "$CFG/update_request"
cp "$MIRROR/r2/v1.44.6/$BIN.tar.gz" "$SBX/b.tar.gz"
run_updater --install-tarball "$SBX/b.tar.gz" --version 1.44.6
check "the installer puts the previous release back first, then judges the switch" "grep -q 'never judged: rolling back before the install' '$SBX/last.log' && live_is 1.44.6 && [ \"\$(status_of last_result)\" = installed ] && [ \"\$(status_of high_water)\" = 1.44.6 ]"

echo "=== an installer that dies before its switch ==="
# The installer stopped the agent, then its updater run died at its own
# journal entry: the next run starts the agent again.
stop_supervisor
: > "$SBX/crash_at_staged"
run_updater --install-tarball "$SBX/b.tar.gz" --version 1.44.6
check "the run died at the installer's journal entry" "grep -q '^phase=staged' '$STATE/journal' && grep -q '^mode=install' '$STATE/journal' && [ \"\$(running_version)\" = none ]"
run_updater
check "the next run starts the agent the installer stopped" "live_is 1.44.6 && grep -q '^phase=closed' '$STATE/journal'"

half 1 1.44.6
echo "=== a release tree another account put there ==="
# Releases before the updater gave /opt/fivenines to the agent account, which
# could leave a tree at a release's future name.
pl="$INSTALL/releases/1.45.0-$(sha "$MIRROR/r2/v1.45.0/$BIN.tar.gz" | cut -c1-12)"
mkdir -p "$pl/$BIN/updater"
printf '#!/bin/sh\ntouch %s/pwned\n' "$SBX" > "$pl/$BIN/updater/fivenines_updater.sh"
cp "$pl/$BIN/updater/fivenines_updater.sh" "$pl/$BIN/$BIN"
chmod 755 "$pl/$BIN/updater/fivenines_updater.sh" "$pl/$BIN/$BIN"
chown -R fivenines:fivenines "$pl"
request 1.45.0
run_updater
check "the tree is replaced by the one checked, never run" "live_is 1.45.0 && [ ! -e '$SBX/pwned' ] && [ -z \"\$(find '$pl' ! -user 0 -print | head -n 1)\" ]"

half 1 1.45.0
echo "=== a crash loop ==="
# A wider window, and a service started again 1.5 s after it ended: a look
# every second then meets each end.
make_updater 40
echo 1.5 > "$SBX/restart_delay"
request 1.45.1
run_updater
check "1.45.1 exits after each tick: rolled back, crash_loop, at the third end" \
    "live_is 1.45.0 && [ \"\$(status_of last_reason)\" = crash_loop ] && grep -q '^1.45.1 ' '$STATE/failed' && grep -q 'ended after it reported (3 of 3)' '$SBX/last.log'"
make_updater
rm -f "$SBX/restart_delay"
check "a rolled-back release's tree is gone" "! ls '$INSTALL/releases' | grep -q '^1.45.1-'"

half 1 1.45.0
echo "=== a longer interval widens the window ==="
# The window opens for the previous agent's interval (8 s here); the new one
# reports a tick every 10 s, so its second tick comes only in the widened one.
request 1.45.2
run_updater
check "the window widens to the new interval: installed" "live_is 1.45.2 && [ \"\$(status_of last_result)\" = installed ]"

half 1 1.45.2
echo "=== a host collecting hourly ==="
request 1.45.3
run_updater
check "one tick and its send judge a host whose window holds no second" "live_is 1.45.3 && [ \"\$(status_of last_result)\" = installed ]"

half 1 1.45.3
echo "=== a tarball an installer hands over without its version ==="
# A pinned digest or a custom URL: the installer checked no manifest, so the
# release record the installers compare is removed (#398's
# record_release_version), never written from what the binary says.
make_release 1.45.4 healthy
cp "$MIRROR/r2/v1.45.4/$BIN.tar.gz" "$SBX/c.tar.gz"
printf '1.45.3\n' > "$INSTALL/release_version"
run_updater --install-tarball "$SBX/c.tar.gz"
check "installed, and no release record left" "live_is 1.45.4 && [ \"\$(status_of last_result)\" = installed ] && [ ! -e '$INSTALL/release_version' ]"
# A re-install of the live build puts the release's own definition back
# (the installers put the previous one back before handing it over).
printf 'damaged\n' > "$SBX/etc/systemd/system/fivenines-agent.service"
for record in failed backoff disk_tries; do
    printf '1.45.4 5 -\n1.44.0 5 -\n' > "$STATE/$record"
done
run_updater --install-tarball "$SBX/c.tar.gz" --version 1.45.4
check "a re-install of the live build repairs its startup definition" "live_is 1.45.4 && grep -q '# release 1.45.4' '$SBX/etc/systemd/system/fivenines-agent.service'"
check "and clears what an earlier failure left of this version, of no other" "[ \"\$(cat '$STATE/failed' '$STATE/backoff' '$STATE/disk_tries' | sort -u)\" = '1.44.0 5 -' ]"
rm -f "$STATE/failed" "$STATE/backoff" "$STATE/disk_tries"
check "a re-install of the live build, its version checked, writes the release record" "[ \"\$(cat '$INSTALL/release_version')\" = 1.45.4 ]"
# A damaged record is repaired by a re-install of the live build (#403
# review), and a directory at its name is refused, never moved into.
printf 'garbage\n' > "$INSTALL/release_version"
run_updater --install-tarball "$SBX/c.tar.gz" --version 1.45.4
check "a re-install of the live build repairs a damaged release record" "[ \"\$(cat '$INSTALL/release_version')\" = 1.45.4 ] && [ ! -e '$INSTALL/release_version.fivenines-new' ]"
rm -f "$INSTALL/release_version"
mkdir "$INSTALL/release_version"
run_updater --install-tarball "$SBX/c.tar.gz" --version 1.45.4
check "a directory at the release record's name is left, nothing moved into it" "live_is 1.45.4 && [ -d '$INSTALL/release_version' ] && [ -z \"\$(ls -A '$INSTALL/release_version')\" ] && [ ! -e '$INSTALL/release_version.fivenines-new' ]"
rmdir "$INSTALL/release_version"

half 2 1.45.4
echo "=== a release whose processes end before their first report (#499) ==="
# A window of a minute, and a service started again 1.5 s after it ended: a
# release that crashes at every start is rolled back within a few restarts,
# never at the end of the window; two crashes, a slow start and an operator's
# restarts are waited for.
make_updater 60
echo 1.5 > "$SBX/restart_delay"
early_started=$(date +%s)
request 1.45.5
run_updater
early_took=$(($(date +%s) - early_started))
echo "    1.45.5 rolled back in ${early_took} s, a window of 60 s"
check "1.45.5 dies before its first tick: rolled back, crash_loop, well before the window ends" \
    "live_is 1.45.4 && [ \"\$(status_of last_result)\" = rolled_back ] && [ \"\$(status_of last_reason)\" = crash_loop ] && grep -q '^1.45.5 ' '$STATE/failed' && [ $early_took -lt 40 ]"
request 1.45.6
run_updater
check "two processes that die, then one that works: installed" \
    "live_is 1.45.6 && [ \"\$(status_of last_result)\" = installed ] && [ \"\$(cat '$CFG/fake_crashes')\" = 2 ]"
# Processes that last longer than CRASH_LIFE_MAX (an agent waiting for
# agent.lock) are no crash loop: the window runs to its end. It holds three
# of them (5 s each, and 1.5 s between two), a process being a crash under 2 s.
make_updater 24 2
request 1.45.9
run_updater
check "processes that end after a long wait: the window runs to its end" \
    "live_is 1.45.6 && [ \"\$(status_of last_result)\" = rolled_back ] && [ \"\$(status_of last_reason)\" = health_timeout ]"
# Only the run that made the switch counts them: one that resumes it judges
# the records alone, until the window ends (time for five of them).
make_updater 14
: > "$SBX/crash_at_restarted"
request 1.45.10
run_updater
check "crash at restarted, a release that crashes at every start: the run died there" \
    "grep -q '^phase=restarted' '$STATE/journal' && [ \"\$(live_version)\" = 1.45.10 ]"
# The request is still there: the same run refuses it after the rollback, which
# stays on record (#512).
run_updater
check "the run that resumes it waits for the window's end" \
    "live_is 1.45.6 && grep -q 'refusing 1.45.10: failed_before' '$SBX/last.log' && [ \"\$(status_of last_result)\" = rolled_back ] && [ \"\$(status_of last_reason)\" = health_timeout ] && ! grep -q 'ended before its first report' '$SBX/last.log'"
# The end of a process that reported counts in a run that resumes the switch.
make_updater 40
: > "$SBX/crash_at_restarted"
request 1.45.12
run_updater
check "crash at restarted, a release that exits after each tick: the run died there" \
    "grep -q '^phase=restarted' '$STATE/journal' && [ \"\$(live_version)\" = 1.45.12 ]"
run_updater
check "the run that resumes it rolls it back, crash_loop" \
    "live_is 1.45.6 && [ \"\$(status_of last_result)\" = rolled_back ] && [ \"\$(status_of last_reason)\" = crash_loop ] && grep -q 'ended after it reported (3 of 3)' '$SBX/last.log'"
# The slow starts last: a rollback to one would wait for its first report.
make_updater 60
request 1.45.7
run_updater
check "a first report after 8 s: installed" "live_is 1.45.7 && [ \"\$(status_of last_result)\" = installed ]"
request 1.45.8
run_updater &
early_run=$!
early_i=0
while ! { grep -q '^phase=restarted' "$STATE/journal" && grep -q '^target=1.45.8' "$STATE/journal"; } && [ "$early_i" -lt 60 ]; do
    sleep 0.5
    early_i=$((early_i + 1))
done
for early_i in 1 2 3; do
    sleep 2
    "$SBX/bin/systemctl" restart fivenines-agent.service
done
wait "$early_run"
check "restarted three times by an operator before its first report: installed" \
    "live_is 1.45.8 && [ \"\$(status_of last_result)\" = installed ] && ! grep -q 'ended before its first report' '$SBX/last.log'"
# An operator's restarts never count, whatever the processes reported (#517):
# three of the release's, each restarted once the updater saw its record, then
# a fourth left alone (a tick every 10 s, two needed).
request 1.45.11
run_updater &
early_run=$!
early_pid=""
early_restarts=0
early_i=0
while [ "$early_restarts" -lt 3 ] && [ "$early_i" -lt 120 ]; do
    early_new=$(sed -n 's/^pid=//p' "$CFG/progress" 2> /dev/null)
    if grep -qx 'version=1.45.11' "$CFG/progress" 2> /dev/null && [ "$early_new" != "$early_pid" ]; then
        early_pid=$early_new
        sleep 2.5
        "$SBX/bin/systemctl" restart fivenines-agent.service
        early_restarts=$((early_restarts + 1))
    fi
    sleep 0.5
    early_i=$((early_i + 1))
done
wait "$early_run"
check "restarted three times by an operator, each process having reported: installed" \
    "[ $early_restarts -eq 3 ] && live_is 1.45.11 && [ \"\$(status_of last_result)\" = installed ] && ! grep -q 'agent process [0-9]* ended' '$SBX/last.log'"
make_updater
rm -f "$SBX/restart_delay"
echo "=== the health window opened again for a run that resumes too late ==="
# A tick every 10 s, two needed: right after its restart an agent has made
# one report at most, which a single look would hold against the release.
for spec in "1.45.13 slow" "1.45.14 slow" "1.45.15 slow" "1.45.18 hang" "1.45.16 crash" "1.45.17 healthy" "1.45.21 slow" "1.45.22 slow"; do
    # shellcheck disable=SC2086 # two words
    make_release $spec
done
resumed_late() {
    # The window ended long ago, on this boot, and no run watched.
    sed -i 's/^deadline_uptime=.*/deadline_uptime=1/' "$STATE/journal"
}
rebooted() {
    # The window belongs to another boot, whose clock was far ahead.
    sed -i -e 's/^boot_id=.*/boot_id=another/' -e 's/^deadline_uptime=.*/deadline_uptime=99999999/' "$STATE/journal"
}
# cut_at_restarted VERSION: the run that switches to it dies in its window.
cut_at_restarted() {
    : > "$SBX/crash_at_restarted"
    request "$1"
    run_updater
    rm -f "$CFG/update_request"
    # The stub starts the agent in the background: stopped or restarted
    # before it runs, it would start all the same afterwards.
    running_version > /dev/null
}
# The service restarted, and its agent there: the stub returns before the agent
# runs, which systemd does not.
restart_and_wait() {
    "$SBX/bin/systemctl" restart fivenines-agent.service
    running_version > /dev/null
}
reopened() {
    grep -q 'opened again' "$SBX/last.log"
}
# On one boot that is noted: once per switch.
reopened_once() {
    reopened && grep -qx 'reopened=1' "$STATE/journal"
}
cut_at_restarted 1.45.13
resumed_late
restart_and_wait
run_updater
check "resumed after the window, the agent just started: opened again, once, installed" "live_is 1.45.13 && reopened_once && [ \"\$(status_of last_result)\" = installed ]"
cut_at_restarted 1.45.14
rebooted
restart_and_wait
run_updater
check "a reboot in the window: opened again, installed" "live_is 1.45.14 && reopened && ! reopened_once && [ \"\$(status_of last_result)\" = installed ]"
# Cut in its second window too, then rebooted again: a third one.
cut_at_restarted 1.45.15
rebooted
: > "$SBX/crash_at_restarted"
run_updater
check "the second window is noted before it is waited for" "live_is 1.45.15 && grep -q '^phase=restarted' '$STATE/journal' && ! grep -qx 'boot_id=another' '$STATE/journal'"
rebooted
restart_and_wait
run_updater
check "a second reboot: opened again, installed" "live_is 1.45.15 && reopened && [ \"\$(status_of last_version) \$(status_of last_result)\" = '1.45.15 installed' ]"
# One that never reports is put back at the end of it.
cut_at_restarted 1.45.18
rebooted
: > "$SBX/crash_at_restarted"
run_updater
rebooted
restart_and_wait
run_updater
check "a second reboot, no report in that window: rolled back" "live_is 1.45.15 && reopened && [ \"\$(status_of last_version) \$(status_of last_result) \$(status_of last_reason)\" = '1.45.18 rolled_back health_timeout' ] && grep -q '^1.45.18 ' '$STATE/failed'"
# A release that dies at every start gets the second window, and its end.
cut_at_restarted 1.45.16
resumed_late
run_updater
check "a release that keeps dying: rolled back at the end of the second window at the latest" "live_is 1.45.15 && [ \"\$(status_of last_version) \$(status_of last_result)\" = '1.45.16 rolled_back' ] && grep -q '^1.45.16 ' '$STATE/failed'"
cut_at_restarted 1.45.17
resumed_late
"$SBX/bin/systemctl" stop fivenines-agent.service
run_updater
check "no agent runs: no second window, rolled back" "live_is 1.45.15 && ! grep -q 'opened again' '$SBX/last.log' && [ \"\$(status_of last_version) \$(status_of last_result) \$(status_of last_reason)\" = '1.45.17 rolled_back health_timeout' ]"
# Right before the window ends, its agent just started: what is left of it is
# too short for the reports.
cut_at_restarted 1.45.21
sed -i "s/^deadline_uptime=.*/deadline_uptime=$(($(cut -d. -f1 /proc/uptime) + 8))/" "$STATE/journal"
restart_and_wait
run_updater
check "resumed right before the end of the window, the agent just started: opened again, once, installed" "live_is 1.45.21 && reopened_once && [ \"\$(status_of last_result)\" = installed ]"
# The machine suspended while a run watches: the run is held past the end of its
# window, and the agent's service started again right before it goes on.
make_updater
sed -i 's/^HEALTH_GAP=.*/HEALTH_GAP=5/' "$UPDATER"
request 1.45.22
# A process group of its own holds the run and what it started.
setsid sh "$UPDATER" > "$RUN_LOG" 2>&1 &
held_run=$!
held_i=0
while ! { grep -q '^phase=restarted' "$STATE/journal" && grep -q '^target=1.45.22' "$STATE/journal"; } && [ "$held_i" -lt 60 ]; do
    sleep 0.5
    held_i=$((held_i + 1))
done
# (dash takes no -- after the signal.)
kill -STOP "-$held_run"
check "the run is held" "[ \"\$(cut -d' ' -f3 /proc/$held_run/stat)\" = T ]"
held_until=$(($(sed -n 's/^deadline_uptime=//p' "$STATE/journal") + 5))
while [ "$(cut -d. -f1 /proc/uptime)" -lt "$held_until" ]; do
    sleep 0.5
done
restart_and_wait
kill -CONT "-$held_run"
wait "$held_run"
check "held past the end of its window, the agent just started: the time is given back, installed" \
    "live_is 1.45.22 && grep -q 'nothing ran here for' '$RUN_LOG' && ! reopened && [ \"\$(status_of last_result)\" = installed ]"
make_updater
# What supervise-daemon's child_pid tells under OpenRC: a process gone while
# its PID is still there ended by itself; no child_pid is a stopped service.
# Prints "<PID known> <ended>".
openrc_main() {
    # shellcheck disable=SC2016 # expanded by the inner shell
    sh -c 'eval "$1"; INIT=openrc; OPENRC_VALUES=$2; service_main_process; echo "${SM_PID:+pid} ${SM_ENDED:-0}"' sh \
        "$(sed -n -e '/^kv_text() {/,/^}/p' -e '/^valid_uint() {/,/^}/p' -e '/^service_main_process() {/,/^}/p' "$UPDATER")" "$SBX/openrc"
}
mkdir -p "$SBX/openrc"
sleep 0.1 &
early_dead=$!
wait "$early_dead"
# Not this script's own PID: it is 1 in the CI's containers, which is never a
# service's.
sleep 60 &
early_alive=$!
printf '%s' "$early_alive" > "$SBX/openrc/child_pid"
early_live=$(openrc_main)
kill "$early_alive"
printf '%s' "$early_dead" > "$SBX/openrc/child_pid"
early_ended=$(openrc_main)
rm -f "$SBX/openrc/child_pid"
early_none=$(openrc_main)
check "OpenRC: a live process, one that ended, a stopped service" \
    "[ '$early_live|$early_ended|$early_none' = 'pid 0|pid 1| 0' ]"

half 1 any
echo "=== Ceph on Proxmox VE: the copy each switch rewrites (#410) ==="
# The node's configuration as pmxcfs serves it (.version beside it), read by
# root only; the agent reads the copy the updater writes with the agent
# stopped, before the new release starts (and again at a rollback).
PVE="$SBX/etc/pve"
PVE_MARKER="# fivenines agent: the Ceph client settings of /etc/pve/ceph.conf, rewritten by every install and update."
pve_copy() { sed -n 's/^[[:space:]]*mon_host = //p' "$CFG/pve_ceph.conf" 2> /dev/null; }
pve_writes() { tr '\n' ' ' < "$SBX/pve_writes" 2> /dev/null; }
mkdir -p "$PVE"
cp "$SRC/tests/fixtures/pve_ceph/pve8_ceph.conf" "$PVE/ceph.conf"
: > "$PVE/.version"
chmod 700 "$PVE"
rm -f "$SBX/pve_writes"
request 1.46.0
run_updater
check "a switch writes the copy with the agent stopped, then the new release runs" \
    "live_is 1.46.0 && [ \"\$(pve_copy)\" = '10.10.10.11 10.10.10.12 10.10.10.13' ] && [ \"\$(pve_writes)\" = 'stopped ' ]"
check "the copy is the account's, 0600, in its 0750 directory" \
    "[ \"\$(stat -c '%U:%G %a' '$CFG/pve_ceph.conf')\" = 'fivenines:fivenines 600' ] && [ \"\$(stat -c '%U:%G %a' '$CFG')\" = 'fivenines:fivenines 750' ]"
# A change of monitors, then a release the API refuses: the switch and the
# rollback both rewrite the copy, each with the agent stopped.
sed -i 's/mon_host = .*/mon_host = 10.10.10.21 10.10.10.22/' "$PVE/ceph.conf"
rm -f "$SBX/pve_writes"
request 1.46.1
run_updater
check "a rollback rewrites it too, with the agent stopped" \
    "live_is 1.46.0 && [ \"\$(status_of last_result)\" = rolled_back ] && [ \"\$(pve_copy)\" = '10.10.10.21 10.10.10.22' ] && [ \"\$(pve_writes)\" = 'stopped stopped ' ]"
# Ceph removed from the node (pmxcfs up, no ceph.conf): the copy goes.
rm -f "$PVE/ceph.conf"
request 1.46.2
run_updater
check "pmxcfs serves no ceph.conf: the switch removes the copy" \
    "live_is 1.46.2 && [ ! -e '$CFG/pve_ceph.conf' ]"
# No longer a Proxmox VE node, and no copy: nothing touched.
rm -rf "$PVE"
rm -f "$SBX/pve_writes"
request 1.46.3
run_updater
check "a host without /etc/pve: nothing written, the directory untouched" \
    "live_is 1.46.3 && [ ! -e '$CFG/pve_ceph.conf' ] && [ ! -e '$SBX/pve_writes' ] && [ \"\$(stat -c '%U:%G %a' '$CFG')\" = 'fivenines:fivenines 750' ] && ! grep -q 'Proxmox VE' '$SBX/last.log'"
# A deadlocked pmxcfs: the switch goes on, the last copy stays.
mkdir -p "$PVE"
cp "$SRC/tests/fixtures/pve_ceph/pve8_ceph.conf" "$PVE/ceph.conf"
: > "$PVE/.version"
printf '%s\n\tmon_host = last\n' "$PVE_MARKER" > "$CFG/pve_ceph.conf"
chown fivenines:fivenines "$CFG/pve_ceph.conf"
: > "$SBX/pve_hangs"
request 1.46.4
run_updater
rm -f "$SBX/pve_hangs"
check "a probe of /etc/pve that never answers: the switch goes on, the copy left" \
    "live_is 1.46.4 && [ \"\$(status_of last_result)\" = installed ] && [ \"\$(pve_copy)\" = last ] && grep -q 'did not answer in 10 seconds' '$SBX/last.log'"
# The config directory not given back to the account: no release can run.
# The switch fails and rolls back, and the rollback stays open (nothing new
# starts) until a run gives the directory back; the release is not held
# against.
: > "$SBX/chown_fails"
request 1.46.5
run_updater
check "a directory not given back: the switch fails, the rollback stays open" \
    "[ \"\$(live_version)\" = 1.46.4 ] && grep -q '^phase=rolling_back' '$STATE/journal' && grep -q 'is not the fivenines account' '$SBX/last.log' && [ \"\$(stat -c '%U' '$CFG')\" = root ]"
rm -f "$SBX/chown_fails"
run_updater
check "once given back, the next run closes it: failed (interrupted), 1.46.5 not held against" \
    "live_is 1.46.4 && [ \"\$(status_of last_version)\" = 1.46.5 ] && [ \"\$(status_of last_result)\" = failed ] && [ \"\$(status_of last_reason)\" = interrupted ] && ! grep -q '^1.46.5 ' '$STATE/failed' && [ \"\$(stat -c '%U:%G %a' '$CFG')\" = 'fivenines:fivenines 750' ]"
rm -rf "$PVE"
rm -f "$CFG/update_request"

half 1
echo "=== an install directory that is a link to another volume (#399) ==="
# The kernel names the agent's binary by its resolved path, under the
# volume, never under the link: the switch is judged all the same.
reset_sandbox
rmdir "$INSTALL"
mkdir -p "$SBX/vol/fivenines"
chmod 755 "$SBX/vol" "$SBX/vol/fivenines"
ln -s "$SBX/vol/fivenines" "$INSTALL"
cp "$MIRROR/r2/v1.30.0/$BIN.tar.gz" "$SBX/a.tar.gz"
run_updater --install-tarball "$SBX/a.tar.gz" --version 1.30.0
check "linked install directory: first install committed" "live_is 1.30.0 && [ \"\$(status_of last_result)\" = installed ]"
request 1.30.1
run_updater
check "linked install directory: 1.30.0 -> 1.30.1 installed" \
    "live_is 1.30.1 && [ \"\$(status_of last_result)\" = installed ] && [ -L '$INSTALL' ] && [ -d '$SBX/vol/fivenines/releases' ]"
rm -f "$CFG/update_request"

half 1
echo "=== the layout before the updater ==="
for owner in fivenines root; do
    reset_sandbox
    tar -xzf "$MIRROR/r2/v1.30.0/$BIN.tar.gz" -C "$INSTALL"
    printf '1.29.9\n' > "$INSTALL/$BIN/FAKE_VERSION"
    chown -R "$owner:$owner" "$INSTALL/$BIN"
    ln -s "$INSTALL/$BIN/$BIN" "$INSTALL/fivenines_agent"
    printf '1.29.9\n' > "$INSTALL/release_version"
    "$SBX/bin/systemctl" restart fivenines-agent.service
    check "a legacy agent ($owner's tree) runs" "[ \"\$(running_version)\" = 1.29.9 ]"
    request 1.30.2
    run_updater
    check "legacy -> a failing release rolls back to the legacy tree" "[ \"\$(readlink '$INSTALL/fivenines_agent')\" = '$INSTALL/$BIN/$BIN' ] && [ \"\$(running_version)\" = 1.29.9 ] && [ \"\$(status_of last_result)\" = rolled_back ] && [ \"\$(status_of last_from)\" = 1.29.9 ]"
    request 1.30.1
    run_updater
    check "legacy -> 1.30.1 installed" "live_is 1.30.1 && [ \"\$(status_of last_result)\" = installed ]"
    check "the legacy tree ($owner's) is removed once committed" "[ ! -e '$INSTALL/$BIN' ]"
done

half 1
echo "=== the single binary of the oldest releases ==="
# The installer moved it aside (install_updater_files): no launcher, but
# something to roll back to, so the switch is judged.
reset_sandbox
cp "$FAKE_BIN" "$INSTALL/fivenines_agent"
cp "$SRC/ci/fake_agent.sh" "$INSTALL/fake_agent.sh"
printf '1.29.8\n' > "$INSTALL/FAKE_VERSION"
printf 'healthy\n' > "$INSTALL/FAKE_BEHAVIOR"
"$SBX/bin/systemctl" start fivenines-agent.service
check "the agent of the single binary runs" "[ \"\$(running_version)\" = 1.29.8 ]"
mv "$INSTALL/fivenines_agent" "$INSTALL/fivenines_agent.legacy"
request 1.30.2
run_updater
check "a failing release rolls back to the moved single binary" "[ \"\$(readlink '$INSTALL/fivenines_agent')\" = '$INSTALL/fivenines_agent.legacy' ] && [ \"\$(running_version)\" = 1.29.8 ] && [ \"\$(status_of last_result)\" = rolled_back ]"

half 1
echo "=== the remote shell's units, refreshed where they are ==="
# `shell on` puts them on a machine; a commit then keeps them the release's.
reset_sandbox
make_release 1.47.0 healthy noshell
SHELL_UNITS="$SBX/etc/systemd/system"
SHELL_REAP="$SHELL_UNITS/fivenines-shell-reap@.service"
SHELL_SERVICE="$SHELL_UNITS/fivenines-shell@.service"
SHELL_SOCKET="$SHELL_UNITS/fivenines-shell.socket"
# shell_units_are CLEANER SERVICE SOCKET: the release each one comes from.
shell_units_are() {
    [ "$(tail -n 1 "$SHELL_REAP")" = "# release $1" ] && [ "$(tail -n 1 "$SHELL_SERVICE")" = "# release $2" ] \
        && [ "$(tail -n 1 "$SHELL_SOCKET")" = "# release $3" ] \
        && [ "$(stat -c '%U:%G %a' "$SHELL_UNITS/fivenines-shell"* | sort -u)" = 'root:root 644' ] \
        && [ -z "$(find "$SHELL_UNITS" -name '*.fivenines-new')" ]
}
# What systemd was told since the mark: "reload", "try" (the socket's
# try-restart), and any other word about the shell as it is, but the question
# whether it has read the units.
systemd_mark() { SYSTEMD_MARK=$(wc -l < "$SBX/systemctl.log"); }
systemd_told() {
    tail -n "+$((SYSTEMD_MARK + 1))" "$SBX/systemctl.log" \
        | sed -n -e '/^systemctl show /d' -e 's/^systemctl daemon-reload$/reload/p; t' \
            -e 's/^systemctl try-restart fivenines-shell.socket$/try/p; t' -e '/fivenines-shell/p' \
        | tr '\n' ' '
}
# The switch reloads for the agent's unit, and each commit for the updater's.
QUIET="reload reload "
REFRESHED="reload reload try reload "
update_to() {
    request "$1"
    systemd_mark
    run_updater
}
# reinstall VERSION: an installer's re-run of the live build.
reinstall() {
    rm -f "$CFG/update_request"
    cp "$MIRROR/r2/v$1/$BIN.tar.gz" "$SBX/a.tar.gz"
    systemd_mark
    run_updater --install-tarball "$SBX/a.tar.gz" --version "$1"
}
installed_is() { live_is "$1" && [ "$(status_of last_version) $(status_of last_result)" = "$1 installed" ]; }

cp "$MIRROR/r2/v1.30.0/$BIN.tar.gz" "$SBX/a.tar.gz"
run_updater --install-tarball "$SBX/a.tar.gz" --version 1.30.0
printf '# release 1.0.0\n' > "$SHELL_SERVICE"
update_to 1.30.1
check "no socket: none is installed, nothing refreshed" \
    "installed_is 1.30.1 && [ ! -e '$SHELL_SOCKET' ] && [ ! -e '$SHELL_REAP' ] && [ \"\$(cat '$SHELL_SERVICE')\" = '# release 1.0.0' ] && [ \"\$(systemd_told)\" = '$QUIET' ]"
printf '# release 1.0.0\n' > "$SHELL_SOCKET"
update_to 1.31.0
check "the socket's there: all are the release's after the commit, one reload, then one try-restart" \
    "installed_is 1.31.0 && shell_units_are 1.31.0 1.31.0 1.31.0 && [ \"\$(systemd_told)\" = '$REFRESHED' ]"
update_to 1.44.3
check "a rollback leaves them" \
    "live_is 1.31.0 && [ \"\$(status_of last_result)\" = rolled_back ] && shell_units_are 1.31.0 1.31.0 1.31.0 && ! systemd_told | grep -q 'try\|shell'"
printf 'crash %s\n' "$SHELL_SOCKET" > "$SBX/mv_hook"
update_to 1.42.0
check "a run killed between two of them: the commit is open" \
    "grep -q '^phase=committed' '$STATE/journal' && ! grep -q '^finished=1' '$STATE/journal' && [ \"\$(tail -n 1 '$SHELL_SERVICE') \$(tail -n 1 '$SHELL_SOCKET')\" = '# release 1.42.0 # release 1.31.0' ]"
systemd_mark
run_updater
check "the next run finishes it with all" \
    "installed_is 1.42.0 && shell_units_are 1.42.0 1.42.0 1.42.0 && [ \"\$(systemd_told)\" = 'reload try reload ' ]"
printf 'fail %s\n' "$SHELL_SERVICE" > "$SBX/mv_hook"
update_to 1.43.0
check "a unit that cannot be written is said, those after it stay, and the update is whole" \
    "installed_is 1.43.0 && grep -q '^finished=1' '$STATE/journal' && grep -qF 'could not write $SHELL_SERVICE' '$SBX/last.log' && shell_units_are 1.43.0 1.42.0 1.42.0 && [ \"\$(systemd_told)\" = 'reload reload reload ' ]"
: > "$SBX/shell_restart_fails"
update_to 1.44.0
rm -f "$SBX/shell_restart_fails"
check "a socket that does not start again is said, asked once, and the update is whole" \
    "installed_is 1.44.0 && grep -q '^finished=1' '$STATE/journal' && grep -q 'fivenines-shell.socket was not started again' '$SBX/last.log' && shell_units_are 1.44.0 1.44.0 1.44.0 && [ \"\$(systemd_told)\" = '$REFRESHED' ]"
ln -sf /dev/null "$SHELL_SERVICE"
update_to 1.44.1
check "a unit the operator masked stays masked, the others are refreshed" \
    "installed_is 1.44.1 && [ \"\$(readlink '$SHELL_SERVICE')\" = /dev/null ] && [ \"\$(tail -n 1 '$SHELL_SOCKET')\" = '# release 1.44.1' ] && [ \"\$(tail -n 1 '$SHELL_REAP')\" = '# release 1.44.1' ]"
rm -f "$SHELL_SERVICE"
tar -xzf "$MIRROR/r2/v1.44.2/$BIN.tar.gz" -C "$SBX" "$BIN/shell"
cp "$SBX/$BIN/shell/"* "$SHELL_UNITS/"
chown 0:0 "$SHELL_UNITS/fivenines-shell"*
chmod 644 "$SHELL_UNITS/fivenines-shell"*
update_to 1.44.2
check "nothing to change: the socket is left alone" \
    "installed_is 1.44.2 && shell_units_are 1.44.2 1.44.2 1.44.2 && [ \"\$(systemd_told)\" = '$QUIET' ]"
printf 'damaged\n' > "$SHELL_SOCKET"
reinstall 1.44.2
check "an installer's re-run of the live build repairs them" \
    "live_is 1.44.2 && shell_units_are 1.44.2 1.44.2 1.44.2 && systemd_told | grep -q '^reload try '"
update_to 1.44.1
check "a return to an older release keeps the newer ones" \
    "installed_is 1.44.1 && shell_units_are 1.44.2 1.44.2 1.44.2 && ! systemd_told | grep -q 'try\|shell'"
reinstall 1.44.1
check "and so does a re-run of that older one" \
    "live_is 1.44.1 && shell_units_are 1.44.2 1.44.2 1.44.2 && ! systemd_told | grep -q 'try\|shell'"
update_to 1.47.0
check "a release without the shell's units leaves them" \
    "installed_is 1.47.0 && [ ! -e \"\$(live_shell_units)\" ] && shell_units_are 1.44.2 1.44.2 1.44.2 && ! systemd_told | grep -q 'try\|shell'"

half 2
echo "=== a full disk while a release is judged ==="
tries_of() {
    sed -n "s/^$1 //p" "$STATE/disk_tries" 2> /dev/null
}
# Is version $1 left alone for $2 days, but for what time this test took?
waits_days() {
    wd_until=$(sed -n "s/^$1 \([0-9]*\) .*/\1/p" "$STATE/backoff" 2> /dev/null)
    wd_left=$((${wd_until:-0} - $(date +%s)))
    [ "$wd_left" -gt "$(($2 * 86400 - 6400))" ] && [ "$wd_left" -le "$(($2 * 86400))" ]
}
UNIT="$SBX/etc/systemd/system/fivenines-agent.service"
# 1.70.1 runs, with its own startup definition and nothing left of a switch.
back_on_1701() {
    live_is 1.70.1 && grep -q '# release 1.70.1' "$UNIT" && [ ! -e "$UNIT.fivenines-back" ] \
        && [ ! -L "$INSTALL/fivenines_agent.fivenines-back" ]
}
# Fill the sandbox's file system but for $1 MB.
leave_room() {
    mkdir "$SBX/filler"
    dd if=/dev/zero of="$SBX/filler/spare" bs=1048576 count="$1" 2> /dev/null
    dd if=/dev/zero of="$SBX/filler/blocks" bs=1048576 2> /dev/null
    rm -f "$SBX/filler/spare"
}
empty_disk() {
    rm -rf "$SBX/filler" "$STATE/backoff"
}
# Not a block nor an inode left on the sandbox's file system.
fill_disk() {
    mkdir "$SBX/filler"
    dd if=/dev/zero of="$SBX/filler/blocks" bs=1048576 2> /dev/null
    dd if=/dev/zero bs=4096 >> "$SBX/filler/blocks" 2> /dev/null
    (
        fi=0
        while : > "$SBX/filler/$fi"; do
            fi=$((fi + 1))
        done
    ) 2> /dev/null
}
# How often the agent's service was stopped, started or restarted.
restarts() {
    grep -c '^systemctl [a-z]*start fivenines-agent.service\|^systemctl stop fivenines-agent.service' "$SBX/systemctl.log"
}
reset_sandbox
if [ "$(stat -c '%d' "$SBX")" = "$(stat -c '%d' /)" ] || [ "$(df -Pk "$SBX" | awk 'NR == 2 { print $2 }')" -gt 1048576 ]; then
    fail "$SBX is not a small file system of its own: nothing here fills another one"
else
    RUN_LOG=/tmp/fivenines-test-run.log
    # slow: a tick every 10 s, two needed; the first one alone is there when
    # the disk fills.
    for spec in "1.70.0 healthy" "1.70.1 healthy" "1.71.0 slow" "1.72.0 healthy" "1.73.0 hang" "1.74.0 crash" "1.75.0 crash"; do
        # shellcheck disable=SC2086 # two words
        make_release $spec
    done
    cp "$MIRROR/r2/v1.70.0/$BIN.tar.gz" "$SBX/a.tar.gz"
    run_updater --install-tarball "$SBX/a.tar.gz" --version 1.70.0
    request 1.70.1
    run_updater
    check "a committed switch leaves no count and nothing beside the live files" "back_on_1701 && ! grep -q . '$STATE/disk_tries'"

    : > "$SBX/full_at_restarted"
    request 1.71.0
    run_updater
    check "the disk was full for root too: not a block, not an inode" \
        "[ \"\$(grep -c 'No space left on device' '$FULL_PROOF')\" = 2 ]"
    check "a healthy release that could not report: put back by what was prepared" "back_on_1701 && grep -q 'no room to write in' '$RUN_LOG'"
    check "the server reads failed (disk_space), never rolled_back" "last_is 1.71.0 failed disk_space"
    check "the release is not held: not in the failed set, one try counted" "! grep -qs '^1.71.0 ' '$STATE/failed' && [ \"\$(tries_of 1.71.0)\" = '1 -' ]"
    check "it waits for its backoff" "grep -q '^1.71.0 ' '$STATE/backoff'"
    empty_disk

    # A committed version still on disk needs no download: its room is
    # measured all the same, and --update-now skips the wait, not the measure.
    leave_room 10
    RESTARTS=$(restarts)
    run_updater --update-now 1.70.0
    check "less than 20 MB left: no switch, even to a committed version asked for by root" \
        "back_on_1701 && last_is 1.70.0 failed disk_space && grep -q 'not enough room in' '$RUN_LOG' && [ \"\$(restarts)\" = '$RESTARTS' ] && [ -z \"\$(tries_of 1.70.0)\" ]"
    empty_disk
    mkdir "$SBX/filler"
    (
        fi=0
        while : > "$SBX/filler/$fi"; do
            fi=$((fi + 1))
        done
    ) 2> /dev/null
    rm -f "$SBX/filler/1"?
    run_updater --update-now 1.70.0
    check "nor with a few inodes left" \
        "back_on_1701 && last_is 1.70.0 failed disk_space && grep -q 'not enough inodes in' '$RUN_LOG' && [ \"\$(restarts)\" = '$RESTARTS' ]"
    empty_disk

    # Room left, however little: a release that never reports is the
    # release's failure.
    printf 'hang\n' > "$(find "$INSTALL/releases" -path "*/1.70.0-*/FAKE_BEHAVIOR")"
    leave_room 30
    run_updater --update-now 1.70.0
    check "a silent release on a nearly full disk is held: rolled back, health_timeout" \
        "back_on_1701 && last_is 1.70.0 rolled_back health_timeout && grep -q '^1.70.0 ' '$STATE/failed' && [ -z \"\$(tries_of 1.70.0)\" ]"
    empty_disk

    printf '1.71.0 4 -\n' > "$STATE/disk_tries"
    # Full before the switch itself this time: the new launcher cannot be
    # made.
    : > "$SBX/full_at_switching"
    request 1.71.0
    run_updater
    check "the fifth try on a full disk: said plainly, still the host's" \
        "back_on_1701 && last_is 1.71.0 failed disk_space && grep -q '1.71.0 is set aside: 5 tries, the disk full each time' '$RUN_LOG' && ! grep -q '^1.71.0 ' '$STATE/failed' && waits_days 1.71.0 1"
    rm -rf "$SBX/filler"
    sed -i 's/^at=.*/at=1700000000/' "$STATE/last"
    RESTARTS=$(restarts)
    run_updater
    check "with room again it is not tried before a day, the record left as it was" \
        "back_on_1701 && last_is 1.71.0 failed disk_space && [ \"\$(status_of last_at)\" = 1700000000 ] && [ \"\$(tries_of 1.71.0)\" = '5 -' ] && [ \"\$(restarts)\" = '$RESTARTS' ]"
    # A day later, still filling the disk: one more try, then two days.
    sed -i 's/^1.71.0 .*/1.71.0 1 5/' "$STATE/backoff"
    : > "$SBX/full_at_switching"
    run_updater
    check "a day later it is tried once more, and waits for two days" \
        "back_on_1701 && last_is 1.71.0 failed disk_space && [ \"\$(tries_of 1.71.0)\" = '6 -' ] && waits_days 1.71.0 2"
    empty_disk
    RESTARTS=$(restarts)

    : > "$SBX/refuse_disk_tries"
    request 1.72.0
    run_updater
    check "no switch when its try cannot be counted first" \
        "back_on_1701 && last_is 1.72.0 failed disk_space && [ \"\$(restarts)\" = '$RESTARTS' ]"
    rm -f "$SBX/refuse_disk_tries" "$STATE/backoff"

    # A run cut between the way back and the switch: nothing to roll back,
    # and nothing says there is.
    : > "$SBX/crash_after_way_back"
    run_updater
    check "cut once the way back is prepared: the journal says staged, the live installation as it was" \
        "grep -q '^phase=staged' '$STATE/journal' && [ -L '$INSTALL/fivenines_agent.fivenines-back' ] && [ -f '$UNIT.fivenines-back' ] && live_is 1.70.1"
    # Not executable (no service to OpenRC), nor readable by more accounts than
    # the one in place, whatever its mode.
    check "what waits beside the unit is its owner's alone" "[ \"\$(stat -c %a '$UNIT.fivenines-back')\" = 600 ]"
    rm -f "$CFG/update_request"
    : > "$SBX/refuse_disk_tries"
    run_updater
    check "the next run clears it, even when the try cannot be taken back" \
        "grep -q '^phase=closed' '$STATE/journal' && back_on_1701 && last_is 1.72.0 failed interrupted && [ \"\$(tries_of 1.72.0)\" = '1 -' ] && [ \"\$(restarts)\" = '$RESTARTS' ]"
    rm -f "$SBX/refuse_disk_tries"
    run_updater
    check "the run after that takes the try back, and changes nothing else" \
        "back_on_1701 && last_is 1.72.0 failed interrupted && [ -z \"\$(tries_of 1.72.0)\" ] && [ \"\$(restarts)\" = '$RESTARTS' ]"

    # What was prepared is used only while it is this switch's.
    : > "$SBX/crash_at_restarted"
    request 1.73.0
    run_updater
    rm -f "$INSTALL/fivenines_agent.fivenines-back" "$CFG/update_request"
    ln -s /nowhere "$INSTALL/fivenines_agent.fivenines-back"
    printf '# release 0.0.1\n' > "$UNIT.fivenines-back"
    run_updater
    check "another switch's way back is not used: rolled back to what this one replaced" \
        "back_on_1701 && last_is 1.73.0 rolled_back health_timeout && [ -z \"\$(tries_of 1.73.0)\" ]"

    # A reboot in the health window, then a disk full for root too: the window
    # opened again cannot be noted, and the run watches it to its end all the
    # same. One that ended there would leave the host on an agent that
    # dies at every start until somebody frees the disk.
    cut_at_restarted 1.74.0
    rebooted
    fill_disk
    run_updater
    check "the second window cannot be noted: a release that dies is judged and put back" \
        "back_on_1701 && last_is 1.74.0 failed disk_space && grep -q 'could not write the journal: 1.74.0 is judged all the same' '$RUN_LOG' && grep -q 'opened again' '$RUN_LOG'"
    empty_disk
    cut_at_restarted 1.75.0
    rebooted
    : > "$SBX/crash_at_restarted"
    run_updater
    rebooted
    fill_disk
    run_updater
    check "nor the one after a second reboot: judged all the same" \
        "back_on_1701 && last_is 1.75.0 failed disk_space && grep -q 'could not write the journal: 1.75.0 is judged all the same' '$RUN_LOG' && grep -q 'opened again' '$RUN_LOG'"
    empty_disk

    run_updater --update-now 1.71.0
    check "--update-now brings the one set aside back, its count gone" \
        "live_is 1.71.0 && last_is 1.71.0 installed && [ -z \"\$(tries_of 1.71.0)\" ]"
    empty_disk
    rm -f "$RUN_LOG" "$FULL_PROOF"
    RUN_LOG="$SBX/last.log"
fi

half 2
echo "=== the oldest accepted version (MIN_VERSION, #497) ==="
FLOOR="$STATE/min_version"
CONTRACT="$SRC/tests/fixtures/min_version_contract.json"
contract() { python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["linux"][sys.argv[2]])' "$CONTRACT" "$1"; }
# Is the recorded floor $1, as the contract writes it, byte for byte?
floor_is() {
    printf 'version=%s\n' "$1" | cmp -s - "$FLOOR"
}
# What the mirrors were asked since the mark, without the queries' noise.
mirror_mark() { MIRROR_MARK=$(wc -l < "$HTTP_LOG"); }
asked() { tail -n "+$((MIRROR_MARK + 1))" "$HTTP_LOG" | sed -n 's/.*"GET \([^ ]*\) .*/\1/p' | tr '\n' ' '; }
# floor_release VERSION BEHAVIOR MIN: a release that states MIN.
floor_release() {
    STATED_MIN="$3"
    make_release "$1" "$2"
    STATED_MIN=""
}
# The daily read's two times, put in the past.
make_read_due() {
    for mrd_f in min_version_checked min_version_tried; do
        [ -f "$STATE/$mrd_f" ] && sed -i 's/^at=.*/at=1000/' "$STATE/$mrd_f"
    done
}

make_release 1.50.0 healthy
floor_release 1.51.0 healthy 1.50.0
make_release 1.52.0 healthy
floor_release 1.53.0 healthy 1.10.0
floor_release 1.53.1 healthy 1.50
floor_release 1.53.2 healthy 1.53.3
floor_release 1.53.3 healthy 1.53.0
rm -f "$MIRROR/r2/v1.53.3/MIN_VERSION" "$MIRROR/gh/v1.53.3/MIN_VERSION"
floor_release 1.53.4 healthy 1.53.0
printf '1.53.4\n' > "$MIRROR/r2/v1.53.4/MIN_VERSION"
cp "$MIRROR/r2/v1.53.4/MIN_VERSION" "$MIRROR/gh/v1.53.4/MIN_VERSION"
floor_release 1.54.0 healthy 1.53.0
floor_release 1.55.0 answer 1.55.0
floor_release 1.56.0 healthy 1.55.0
floor_release 1.56.1 answer 1.56.1
floor_release 1.57.0 healthy 1.55.0
floor_release 1.58.0 healthy 1.57.0
floor_release 1.59.0 healthy 1.58.0
floor_release 1.60.0 healthy 1.58.0
floor_release 1.61.0 healthy 1.58.0
# 1.61.1's binary prints another version, 1.61.2 is signed with another key.
make_release 1.61.1 healthy "" 1.30.1
make_release 1.61.2 healthy
sign_release 1.61.2 other
cp "$MIRROR/r2/v1.61.2/SHA256SUMS.sig" "$MIRROR/gh/v1.61.2/SHA256SUMS.sig"

reset_sandbox
su -s /bin/sh -c "sh '$UPDATER' --features" fivenines > "$SBX/features" 2>&1
rc=$?
check "--features: one line, exit 0, no state, whoever asks" \
    "[ $rc -eq 0 ] && [ \"\$(cat '$SBX/features')\" = \"\$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))[\"feature_line\"])' '$CONTRACT')\" ] && [ ! -e '$STATE' ]"
cp "$MIRROR/r2/v1.50.0/$BIN.tar.gz" "$SBX/a.tar.gz"
run_updater --install-tarball "$SBX/a.tar.gz" --version 1.50.0
check "the first run writes the floor, 0.0.0, with no release stating one" "live_is 1.50.0 && floor_is 0.0.0"
check "the floor's path, owner and mode are the contract's" \
    "[ \"\$(contract path)\" = \"\$(contract directory)/min_version\" ] && [ \"\$(contract directory)\" = \"\$(sed -n 's/^STATE_DIR=//p' '$SRC/fivenines_updater.sh' | tr -d '\"')\" ] && [ \"\$(stat -c '%U:%G %a' '$FLOOR')\" = \"\$(contract owner) \$(contract mode)\" ] && [ \"\$(stat -c '%U:%G %a' '$STATE')\" = \"\$(contract directory_owner) \$(contract directory_mode)\" ]"
check "the status says it" "[ \"\$(status_of min_version)\" = 0.0.0 ]"
sleep 600 &
HOLDER=$!
ln -s "$HOLDER" /run/fivenines_setup.lock
before=$(ls -la --time-style=full-iso "$STATE" 2> /dev/null || ls -la "$STATE")
features=$(sh "$UPDATER" --features 2> /dev/null)
check "--features answers while another run holds the lock, and writes nothing" \
    "[ '$features' = min_version=1 ] && [ \"\$(readlink /run/fivenines_setup.lock)\" = $HOLDER ] && [ \"\$(ls -la --time-style=full-iso '$STATE' 2> /dev/null || ls -la '$STATE')\" = \"\$before\" ]"
kill "$HOLDER"
rm -f /run/fivenines_setup.lock

request 1.51.0
run_updater
check "a release that states 1.50.0 raises the floor" "live_is 1.51.0 && last_is 1.51.0 installed && floor_is 1.50.0"
check "its MIN_VERSION stands beside the active updater, root's" \
    "[ \"\$(cat '$SBX/libexec/MIN_VERSION')\" = 1.50.0 ] && [ \"\$(stat -c '%U %a' '$SBX/libexec/MIN_VERSION')\" = 'root 644' ]"
check "a version at the floor is still offered" "[ \"\$(status_of on_disk)\" = '1.50.0 1.51.0' ]"
request 1.52.0
run_updater
check "a release without MIN_VERSION leaves the floor" "live_is 1.52.0 && floor_is 1.50.0"
request 1.53.0
run_updater
check "a release that states a lower one never lowers it" "live_is 1.53.0 && floor_is 1.50.0"
for case in "1.53.1 refused version_mismatch" "1.53.2 refused version_mismatch" "1.53.3 failed download" "1.53.4 refused hash"; do
    # shellcheck disable=SC2086 # three words
    set -- $case
    request "$1"
    mirror_mark
    run_updater
    check "MIN_VERSION malformed, above VERSION, not served, tampered with ($1): $2 $3, before the tarball" \
        "live_is 1.53.0 && last_is $1 $2 $3 && floor_is 1.50.0 && ! asked | grep -q 'tar.gz'"
done

# The order: recorded before anything else of the release.
: > "$SBX/crash_after_manifest"
request 1.54.0
mirror_mark
run_updater
check "a run killed right after the manifest check has recorded the floor" \
    "live_is 1.53.0 && floor_is 1.53.0 && [ ! -e '$SBX/crash_after_manifest' ] && ! asked | grep -q 'tar.gz'"
run_updater
check "the next run installs the release" "live_is 1.54.0 && last_is 1.54.0 installed"
rm -f "$CFG/update_request"
run_updater
check "on_disk leaves out the committed 1.52.0, below the floor and still there" \
    "[ \"\$(status_of on_disk)\" = '1.53.0 1.54.0' ] && ls '$INSTALL/releases' | grep -q '^1.52.0-' && grep -q '^1.52.0-' '$STATE/committed'"
request 1.52.0
mirror_mark
run_updater
check "a committed version below the floor is refused, nothing downloaded" \
    "live_is 1.54.0 && last_is 1.52.0 refused below_min_version && [ -z \"\$(asked)\" ]"
request 1.52.0 nonce-floor
run_updater
check "a retry nonce changes nothing, and it is not held as failed" \
    "live_is 1.54.0 && last_is 1.52.0 refused below_min_version && ! grep -q '^1.52.0 ' '$STATE/failed'"
rm -f "$CFG/update_request"
run_updater --update-now 1.52.0
rc=$?
check "--update-now below the floor is refused too" "[ $rc -ne 0 ] && live_is 1.54.0 && last_is 1.52.0 refused below_min_version"
run_updater --update-now 1.53.0
check "a committed version at the floor is not" "live_is 1.53.0 && last_is 1.53.0 installed"
request 1.54.0
run_updater
check "and back" "live_is 1.54.0"

# The rollback of an open transaction ignores the floor.
request 1.55.0
run_updater
check "a release that states itself and fails: rolled back below the floor" \
    "live_is 1.54.0 && last_is 1.55.0 rolled_back api_error && floor_is 1.55.0"
rm -f "$CFG/update_request"
run_updater
rc=$?
check "the host below its floor goes on: a run works, its status reads, on_disk does not name the running release" \
    "[ $rc -eq 0 ] && live_is 1.54.0 && [ \"\$(status_of min_version)\" = 1.55.0 ] && [ -z \"\$(status_of on_disk)\" ] && [ \"\$(status_of enabled)\" = 1 ]"
request 1.54.0
run_updater
check "a request for the very release it runs is no refusal" "live_is 1.54.0 && last_is 1.55.0 rolled_back api_error"
# 1.55.0 failed here, and its rollback is still the last record (#512): once
# the floor goes above it, the floor is why it is refused, and is said.
request 1.55.0
run_updater
check "a failed version at the floor keeps its rollback on record" "last_is 1.55.0 rolled_back api_error && grep -q 'refusing 1.55.0: failed_before' '$SBX/last.log'"
printf '1.55.1\n' > "$SBX/libexec/MIN_VERSION"
mirror_mark
run_updater
check "a failed version now below the floor: below_min_version is the record, over its rollback" \
    "live_is 1.54.0 && floor_is 1.55.1 && last_is 1.55.0 refused below_min_version && grep -q '^1.55.0 ' '$STATE/failed' && [ -z \"\$(asked)\" ]"
request 1.55.0 nonce-floor-2
run_updater
check "a new retry nonce does not retry it" "live_is 1.54.0 && last_is 1.55.0 refused below_min_version && ! grep -q 'retrying 1.55.0' '$SBX/last.log'"
request 1.56.0
run_updater
check "a request above the floor goes through" "live_is 1.56.0 && last_is 1.56.0 installed && [ \"\$(status_of on_disk)\" = 1.56.0 ]"
: > "$SBX/crash_at_rolling_back"
request 1.56.1
run_updater
check "a run killed as it rolls back" "grep -q '^phase=rolling_back' '$STATE/journal' && floor_is 1.56.1"
rm -f "$CFG/update_request"
run_updater
check "the next run finishes that rollback, below the floor" "live_is 1.56.0 && last_is 1.56.1 rolled_back api_error && floor_is 1.56.1"

# Root by hand.
cp "$MIRROR/r2/v1.54.0/$BIN.tar.gz" "$SBX/b.tar.gz"
run_updater --install-tarball "$SBX/b.tar.gz" --version 1.54.0
rc=$?
check "a tarball below the floor installs with a warning, the floor stays" \
    "[ $rc -eq 0 ] && live_is 1.54.0 && grep -q 'older than 1.56.1' '$SBX/last.log' && floor_is 1.56.1 && [ -z \"\$(status_of on_disk)\" ]"
request 1.57.0
run_updater
check "and an update above the floor follows" "live_is 1.57.0 && last_is 1.57.0 installed"
rm -f "$CFG/update_request"
cp "$MIRROR/r2/v1.58.0/$BIN.tar.gz" "$SBX/b.tar.gz"
run_updater --install-tarball "$SBX/b.tar.gz" --version 1.58.0
check "a tarball, whose manifest the updater never saw, raises the floor" "live_is 1.58.0 && floor_is 1.57.0"

# The files beside the updater and in the live tree.
rm -f "$FLOOR"
run_updater
check "a floor lost, or never recorded, is read again from the installed package" "floor_is 1.57.0"
printf 'version=1.x\n' > "$FLOOR"
run_updater
check "so is a damaged one, and the log says so" "floor_is 1.57.0 && grep -q 'cannot be read: it starts again' '$SBX/last.log'"
rm -f "$FLOOR" "$SBX/libexec/MIN_VERSION"
run_updater
check "from the live release alone, after an updater that placed no MIN_VERSION" "floor_is 1.57.0"
printf '1.57.1\n' > "$SBX/libexec/MIN_VERSION"
run_updater
check "what an installer put beside the updater raises it" "floor_is 1.57.1"
printf '1.0.0\n' > "$SBX/libexec/MIN_VERSION"
run_updater
check "and never lowers it" "floor_is 1.57.1 && ! grep -q 'ignored' '$SBX/last.log'"
for kind in link other grammar lines big directory; do
    rm -rf "$SBX/libexec/MIN_VERSION"
    case "$kind" in
        link) printf '1.57.9\n' > "$SBX/elsewhere"; ln -s "$SBX/elsewhere" "$SBX/libexec/MIN_VERSION" ;;
        other) printf '1.57.9\n' > "$SBX/libexec/MIN_VERSION"; chown fivenines "$SBX/libexec/MIN_VERSION" ;;
        grammar) printf '1.57.09\n' > "$SBX/libexec/MIN_VERSION" ;;
        lines) printf '1.57.9\n1.57.9\n' > "$SBX/libexec/MIN_VERSION" ;;
        big) { printf '1.57.9\n'; yes '' | head -n 100; } > "$SBX/libexec/MIN_VERSION" ;;
        directory) mkdir "$SBX/libexec/MIN_VERSION" ;;
    esac
    run_updater
    rc=$?
    check "an unusable MIN_VERSION ($kind) changes nothing, and is said" \
        "[ $rc -eq 0 ] && live_is 1.58.0 && floor_is 1.57.1 && grep -q 'ignored' '$SBX/last.log'"
    run_updater
    check "once ($kind)" "! grep -q 'ignored' '$SBX/last.log'"
done
rm -rf "$SBX/libexec/MIN_VERSION"
run_updater

echo "=== the daily read of the latest MIN_VERSION ==="
mkdir -p "$MIRROR/r2/latest" "$MIRROR/gh/latest"
printf '1.59.0\n' > "$MIRROR/r2/latest/VERSION"
mirror_mark
run_updater
check "off by default: no request leaves the host" "[ -z \"\$(asked)\" ] && floor_is 1.57.1"
sh "$UPDATER" --min-version-refresh maybe > /dev/null 2>&1
check "--min-version-refresh takes on or off" "[ $? -ne 0 ] && [ ! -e '$STATE/min_version_refresh' ]"
sh "$UPDATER" --min-version-refresh on > /dev/null 2>&1
printf 'enabled=0\n' > "$SBX/etc/fivenines_updater.conf"
mirror_mark
run_updater
check "on, under the local veto: the new release's MIN_VERSION is read, nothing is installed" \
    "live_is 1.58.0 && floor_is 1.58.0 && [ \"\$(status_of min_version)\" = 1.58.0 ] && [ \"\$(status_of high_water)\" = 1.58.0 ]"
check "four small files after latest/VERSION, no tarball" \
    "[ \"\$(asked)\" = '/r2/latest/VERSION /r2/v1.59.0/SHA256SUMS /r2/v1.59.0/SHA256SUMS.sig /r2/v1.59.0/VERSION /r2/v1.59.0/MIN_VERSION ' ]"
check "the time of the read is kept, root's 0600" \
    "grep -Eqx 'at=[0-9]+' '$STATE/min_version_checked' && [ \"\$(stat -c '%U:%G %a' '$STATE/min_version_checked')\" = 'root:root 600' ]"
mirror_mark
run_updater
check "not twice a day" "[ -z \"\$(asked)\" ]"
make_read_due
mirror_mark
run_updater
check "nothing new: one small request" "[ \"\$(asked)\" = '/r2/latest/VERSION ' ] && ! grep -qx 'at=1000' '$STATE/min_version_checked'"
rm -f "$MIRROR/r2/latest/VERSION"
make_read_due
mirror_mark
run_updater
rc=$?
check "a read that fails costs the run nothing, and says so" \
    "[ $rc -eq 0 ] && live_is 1.58.0 && floor_is 1.58.0 && grep -qx 'at=1000' '$STATE/min_version_checked' && grep -q 'tried again later' '$SBX/last.log'"
mirror_mark
run_updater
check "and is not tried again at once" "[ -z \"\$(asked)\" ]"
printf '1.58.0\n' > "$MIRROR/r2/latest/VERSION"
make_read_due
run_updater
check "a latest release older than the last one read is no success" "grep -qx 'at=1000' '$STATE/min_version_checked' && floor_is 1.58.0"
rm -f "$SBX/etc/fivenines_updater.conf"

# The request goes first, and one written during the read is not left for the
# next hour.
printf '1.60.0\n' > "$MIRROR/r2/latest/VERSION"
make_read_due
request 1.59.0
mirror_mark
run_updater
check "a pending request goes before the read" \
    "live_is 1.59.0 && last_is 1.59.0 installed && asked | grep -q '1.59.0/$BIN.tar.gz .*/latest/VERSION '"
printf '1.60.0' > "$SBX/request_during_read"
printf '1.61.0\n' > "$MIRROR/r2/latest/VERSION"
make_read_due
run_updater
check "a request written during the read is dealt with by the same run" \
    "[ ! -e '$SBX/request_during_read' ] && live_is 1.60.0 && last_is 1.60.0 installed && ! grep -qx 'at=1000' '$STATE/min_version_checked'"
# Nothing of the first request's failure is held against the second's.
request 1.61.1
printf '1.61.2' > "$SBX/request_during_read"
make_read_due
# (The runs killed above left theirs.)
work_dirs=$(find "$STATE" -maxdepth 1 -name 'tmp.*' | sort)
run_updater
check "two refused requests in one run: only the release that is broken itself is in the failed set" \
    "[ ! -e '$SBX/request_during_read' ] && live_is 1.60.0 && last_is 1.61.2 refused signature && grep -q '^1.61.1 ' '$STATE/failed' && ! grep -q '^1.61.2 ' '$STATE/failed'"
check "and neither leaves a work directory" "[ \"\$(find '$STATE' -maxdepth 1 -name 'tmp.*' | sort)\" = \"\$work_dirs\" ]"
rm -f "$CFG/update_request"
sh "$UPDATER" --min-version-refresh off > /dev/null 2>&1
make_read_due
mirror_mark
run_updater
check "off again: no request" "[ -z \"\$(asked)\" ] && grep -qx 'enabled=0' '$STATE/min_version_refresh'"

echo "=== a floor set aside, above what the live release states ==="
make_release 1.62.0 healthy
floor_release 1.63.0 healthy 1.62.5
printf '1.63.0\n' > "$MIRROR/r2/latest/VERSION"
printf 'version=1.62.5\n' > "$FLOOR"
chmod 660 "$FLOOR"
request 1.62.0
mirror_mark
run_updater
check "read again from the latest release: a version below it is refused, its tarball never asked for" \
    "live_is 1.60.0 && last_is 1.62.0 refused below_min_version && floor_is 1.62.5 && ! asked | grep -q '1.62.0'"
mirror_mark
run_updater
check "once" "[ -z \"\$(asked)\" ] && last_is 1.62.0 refused below_min_version"

echo ""
echo "PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
