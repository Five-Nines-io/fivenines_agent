#!/bin/sh
# fivenines_updater.sh in user mode, with the user installers, against a
# fake mirror and a fake agent, as a user without any privilege, in a
# throwaway container:
#
#   gcc -static -O2 -o fake-agent ci/fake-agent.c
#   docker run --rm --tmpfs /home/fivenines-test:exec,mode=755,size=512m,nr_inodes=10000 \
#     -v "$PWD:/src:ro" -v "$PWD/fake-agent:/fake-agent:ro" \
#     debian:12 sh /src/ci/test-updater-user.sh /fake-agent
#
# The home is a small file system of its own, which one section fills.
# As root it installs the tools and makes the user, then runs itself as that
# user. Everything the user installers make lives where they put it
# ($HOME/.local/fivenines, $HOME/.config/fivenines_agent); the updater, the
# installers and the uninstaller are copies with their signing key (a
# throwaway one made here; never the release key), their mirrors (a local
# HTTP server) and the updater's health timings replaced. Nothing restarts
# a user's agent: the updater stops and starts it itself, so after every
# step exactly one agent runs (invariant I6), which each check asserts.
# Covered: a first install, an update A->B, a forced rollback, a crash loop,
# refusals (signature, mixed manifests, a tampered tarball, a release below
# the high-water mark, an older release refused by the installer), hostile
# requests (FIFO, symlink, hard link, oversized, bad grammar), the local
# veto, the installation's lock, a crash at each journal phase reconciled by
# the next run, stop.sh never stopping the updater, the move of an existing
# user installation to the releases layout, a release without the updater,
# the oldest accepted version (#497), and the uninstaller.
set -u

SRC=$(cd "$(dirname "$0")/.." && pwd)
FAKE_BIN="${1:?usage: test-updater-user.sh FAKE_AGENT_BINARY}"
TEST_USER=fivenines-test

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

if [ "$(id -u)" -eq 0 ]; then
    if command -v apk > /dev/null 2>&1; then
        apk add --no-cache openssl python3 procps > /dev/null
    elif command -v apt-get > /dev/null 2>&1; then
        export DEBIAN_FRONTEND=noninteractive
        patient_apt update -qq > /dev/null \
            && patient_apt install -y -qq --download-only openssl python3 wget procps > /dev/null \
            && apt-get install -y -qq openssl python3 wget procps > /dev/null
    elif command -v dnf > /dev/null 2>&1; then
        dnf_install openssl python3 wget procps-ng findutils util-linux diffutils > /dev/null
    else
        echo "no package manager known here"
        exit 2
    fi
    if ! id "$TEST_USER" > /dev/null 2>&1; then
        if command -v useradd > /dev/null 2>&1; then
            useradd --create-home --shell /bin/sh "$TEST_USER"
        else
            adduser -D -s /bin/sh "$TEST_USER"
        fi
        # A home that was there before the account (--tmpfs) is root's.
        chown "$TEST_USER" "/home/$TEST_USER"
    fi
    cp "$FAKE_BIN" /tmp/fake-agent-user
    chmod 755 /tmp/fake-agent-user
    # shellcheck disable=SC2016 # expanded by the user's shell
    exec su -s /bin/sh -c 'exec sh "$1" "$2"' "$TEST_USER" sh "$SRC/ci/test-updater-user.sh" /tmp/fake-agent-user
fi

# FIVENINES_TEST_HOME: a directory standing for the home (a run outside a
# container, never in a real home: the uninstaller runs at the end).
HOME=${FIVENINES_TEST_HOME:-$(awk -F: -v u="$(id -un)" '$1 == u { print $6 }' /etc/passwd)}
export HOME
cd "$HOME" || exit 2
SBX="$HOME/sbx"
INST="$HOME/.local/fivenines"
CFG="$HOME/.config/fivenines_agent"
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
    echo "    agents: $(agent_pids | tr '\n' ' ')"
}

check() {
    if eval "$2"; then pass "$1"; else fail "$1"; fi
}

if command -v apk > /dev/null 2>&1; then
    LIBC=alpine
else
    LIBC=linux
fi
case "$(uname -m)" in
    x86_64) ARCH=amd64 ;;
    aarch64) ARCH=arm64 ;;
    *) echo "unsupported architecture"; exit 2 ;;
esac
BIN="fivenines-agent-${LIBC}-${ARCH}"

# ---------------------------------------------------------------------------
# A signing key, a mirror.

rm -rf "$SBX"
mkdir -p "$SBX"
KEYS="$SBX/keys"
mkdir -p "$KEYS"
openssl ecparam -name prime256v1 -genkey -noout -out "$KEYS/test.key" 2> /dev/null
openssl ec -in "$KEYS/test.key" -pubout -out "$KEYS/test.pub" 2> /dev/null
openssl ecparam -name prime256v1 -genkey -noout -out "$KEYS/other.key" 2> /dev/null

MIRROR="$SBX/mirror"
mkdir -p "$MIRROR/r2" "$MIRROR/gh"
PORT=18556
(cd "$MIRROR" && exec python3 -m http.server "$PORT" --bind 127.0.0.1 > /dev/null 2>&1) &
HTTP_PID=$!

# The PIDs of the processes running an agent binary of the installation
# (by /proc/PID/exe), whatever their command line.
agent_pids() {
    ap_inst=$(cd "$INST" 2> /dev/null && pwd -P) || return 0
    for ap_proc in /proc/[0-9]*; do
        ap_exe=$(readlink "$ap_proc/exe" 2> /dev/null) || continue
        case "$ap_exe" in
            "$ap_inst"/*/"$BIN" | "$ap_inst"/*/"$BIN"" (deleted)") printf '%s\n' "${ap_proc#/proc/}" ;;
        esac
    done
}

# The NAME=value entries of the agent's environment (none when no agent, or
# more than one, runs).
agent_env() {
    ae_pid=$(agent_pids)
    case "$ae_pid" in
        "" | *[!0-9]*) return 0 ;;
    esac
    tr '\000' '\n' < "/proc/$ae_pid/environ" 2> /dev/null | grep "^$1=" || true
}

# Whether process $1 ignores TERM (signal 15: bit 14 of SigIgn).
ignores_term() {
    it_mask=$(sed -n 's/^SigIgn:[[:space:]]*//p' "/proc/$1/status" 2> /dev/null)
    [ -n "$it_mask" ] || return 1
    it_low=${it_mask#"${it_mask%????}"}
    [ $((0x$it_low & 0x4000)) -ne 0 ]
}

kill_agents() {
    for ka_pid in $(agent_pids); do
        kill -KILL "$ka_pid" 2> /dev/null
    done
    sleep 0.5
}

trap 'kill "$HTTP_PID" 2> /dev/null; kill_agents' EXIT
sleep 1

# The updater with its key, mirrors and timings replaced, and two hooks:
# journal_save kills the run once the file crash_at_<phase> exists, and fills
# the file system of the home once full_at_<phase> does: not a block nor an
# inode left, which the user's own next writes prove ($FULL_PROOF).
UPDATER="$SBX/updater.sh"
FULL_PROOF=/tmp/fivenines-test-full.$$
replace_key() {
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
    ' "$1"
}
replace_key "$SRC/fivenines_updater.sh" | sed \
    -e "s|^R2_URL=.*|R2_URL=\"http://127.0.0.1:$PORT/r2\"|" \
    -e "s|^GITHUB_URL=.*|GITHUB_URL=\"http://127.0.0.1:$PORT/gh\"|" \
    -e "s|^HEALTH_MIN=.*|HEALTH_MIN=8|" \
    -e "s|^HEALTH_MAX=.*|HEALTH_MAX=20|" \
    -e "s|^TICK_MARGIN=.*|TICK_MARGIN=2|" \
    -e "s|^HEALTH_POLL=.*|HEALTH_POLL=1|" \
    -e "s|^SMOKE_TIMEOUT=.*|SMOKE_TIMEOUT=20|" \
    -e "s|^USER_STOP_WAIT=.*|USER_STOP_WAIT=10|" \
    -e "s|^USER_GONE_GRACE=.*|USER_GONE_GRACE=5|" \
    -e "s|^journal_save() {|journal_save_real() {|" \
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

updater_main "\$@"
EOF

# The installers with their key and mirror replaced (latest/ on the mirror),
# no connectivity test, a fresh copy each run (they delete themselves).
installer() {
    replace_key "$SRC/$1" | sed \
        -e "s|^R2_BASE_URL=.*|R2_BASE_URL=\"http://127.0.0.1:$PORT/r2/latest\"|" \
        -e "s|^GITHUB_RELEASES_URL=.*|GITHUB_RELEASES_URL=\"http://127.0.0.1:$PORT/gh/latest\"|" \
        -e 's|^test_connectivity() {$|test_connectivity() { return 0|' > "$SBX/$1"
    printf '%s' "$SBX/$1"
}

run_installer() {
    ri_script=$(installer "$1")
    shift
    timeout 300 sh "$ri_script" "$@" > "$SBX/last.log" 2>&1 < /dev/null
}

sha() {
    sha256sum "$1" | cut -d' ' -f1
}

# make_release VERSION BEHAVIOR [checkfail|slowversion|slowcheck|noupdater]
# [printed-version]: a signed release on both mirrors, stating $STATED_MIN as its MIN_VERSION when
# that is set.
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
        slowversion) echo "--version" > "$mr_tree/$BIN/FAKE_SLOW" ;;
        slowcheck) echo "--check-imports" > "$mr_tree/$BIN/FAKE_SLOW" ;;
    esac
    if [ "${3:-}" != noupdater ]; then
        # What a real release carries, put there by the script that puts it
        # there.
        sh "$SRC/ci/bundle-updater.sh" "$mr_tree/$BIN" > /dev/null || exit 1
        cp "$UPDATER" "$mr_tree/$BIN/updater/fivenines_updater.sh"
    fi
    if [ -n "$STATED_MIN" ]; then
        printf '%s\n' "$STATED_MIN" > "$mr_tree/$BIN/updater/MIN_VERSION"
        cp "$mr_tree/$BIN/updater/MIN_VERSION" "$mr_dir/MIN_VERSION"
    else
        # The repository's own came with the script: a release from before it.
        rm -f "$mr_tree/$BIN/updater/MIN_VERSION"
    fi
    (cd "$mr_tree" && tar -czf "$mr_dir/$BIN.tar.gz" "$BIN")
    rm -rf "$mr_tree"
    printf '%s\n' "$1" > "$mr_dir/VERSION"
    sign_release "$1" test
    cp -R "$mr_dir" "$MIRROR/gh/v$1"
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

# The release the installers fetch (latest/ on both mirrors).
publish_latest() {
    rm -rf "$MIRROR/r2/latest" "$MIRROR/gh/latest"
    cp -R "$MIRROR/r2/v$1" "$MIRROR/r2/latest"
    cp -R "$MIRROR/gh/v$1" "$MIRROR/gh/latest"
}

# The request, as the agent writes it.
request() {
    rm -f "$CFG/update_request"
    (
        umask 077
        if [ -n "${2:-}" ]; then
            printf 'version=%s\nretry=%s\n' "$1" "$2" > "$CFG/update_request.tmp"
        else
            printf 'version=%s\n' "$1" > "$CFG/update_request.tmp"
        fi
        mv "$CFG/update_request.tmp" "$CFG/update_request"
    )
}

# What the agent starts: the installed updater, --once.
run_updater() {
    if [ "$#" -eq 0 ]; then
        set -- --once
    fi
    timeout 180 sh "$INST/fivenines_updater.sh" "$@" > "$RUN_LOG" 2>&1 < /dev/null
}

status_of() {
    sed -n "s/^${1}=//p" "$INST/updater/status" 2> /dev/null | head -n 1
}

live_version() {
    readlink "$INST/current" | sed "s|^$INST/releases/||; s|-.*||"
}

# The version the one agent running reports, "none" when none runs, "many"
# when more than one does (I6).
running_version() {
    rv_i=0
    while [ "$rv_i" -lt 20 ]; do
        rv_pids=$(agent_pids)
        rv_count=$(printf '%s' "$rv_pids" | grep -c .)
        if [ "$rv_count" -gt 1 ]; then
            sleep 0.5
            rv_i=$((rv_i + 1))
            continue
        fi
        rv=$(sed -n 's/^version=//p' "$CFG/progress" 2> /dev/null)
        rv_pid=$(sed -n 's/^pid=//p' "$CFG/progress" 2> /dev/null)
        if [ "$rv_count" -eq 1 ] && [ "$rv_pid" = "$rv_pids" ]; then
            printf '%s' "$rv"
            return 0
        fi
        sleep 0.5
        rv_i=$((rv_i + 1))
    done
    if [ "$(agent_pids | grep -c .)" -gt 1 ]; then
        printf 'many'
    else
        printf 'none'
    fi
}

# Exactly one agent runs, on the live release, which is $1.
live_is() {
    [ "$(live_version)" = "$1" ] && [ "$(running_version)" = "$1" ]
}

# ---------------------------------------------------------------------------
echo "=== releases ==="
for spec in "1.29.0 healthy" "1.30.0 healthy" "1.30.1 healthy" "1.30.2 answer" "1.30.3 crash" \
    "1.31.0 healthy" "1.32.0 healthy" "1.45.5 slow" \
    "1.44.0 healthy" "1.44.1 healthy" "1.44.2 healthy" "1.44.3 answer" "1.44.4 answer" "1.44.5 healthy" "1.44.6 slow" \
    "1.45.0 healthy" "1.45.2 slow" "1.45.3 healthy" "1.46.0 healthy"; do
    # shellcheck disable=SC2086 # two words
    make_release $spec
done
make_release 1.30.4 healthy checkfail
make_release 1.30.11 healthy slowversion
make_release 1.30.12 healthy slowcheck
make_release 1.30.5 healthy
sign_release 1.30.5 other
cp "$MIRROR/r2/v1.30.5/SHA256SUMS.sig" "$MIRROR/gh/v1.30.5/SHA256SUMS.sig"
make_release 1.30.6 healthy
printf 'tampered' >> "$MIRROR/r2/v1.30.6/$BIN.tar.gz"
cp "$MIRROR/r2/v1.30.6/$BIN.tar.gz" "$MIRROR/gh/v1.30.6/$BIN.tar.gz"
# Mixed: v1.30.9 serves 1.30.1's genuine manifest, signature and files.
mkdir -p "$MIRROR/r2/v1.30.9" "$MIRROR/gh/v1.30.9"
cp "$MIRROR/r2/v1.30.1/"* "$MIRROR/r2/v1.30.9/"
cp "$MIRROR/r2/v1.30.1/"* "$MIRROR/gh/v1.30.9/"
# Mixed the other way: 1.31.1's genuine manifest and VERSION, 1.30.1's tarball.
make_release 1.31.1 healthy
cp "$MIRROR/r2/v1.30.1/$BIN.tar.gz" "$MIRROR/r2/v1.31.1/$BIN.tar.gz"
cp "$MIRROR/r2/v1.30.1/$BIN.tar.gz" "$MIRROR/gh/v1.31.1/$BIN.tar.gz"
make_release 1.47.0 healthy noupdater

# ---------------------------------------------------------------------------
echo "=== a first install ==="
publish_latest 1.30.0
run_installer fivenines_setup_user.sh test-token-0123456789
rc=$?
check "the user setup succeeds" "[ $rc -eq 0 ]"
check "first install: one agent on 1.30.0, through current" "live_is 1.30.0"
check "start.sh runs current, with the config directory" "grep -qF 'nohup \"$INST/current\"' '$INST/start.sh' && grep -qxF 'export CONFIG_DIR=\"$CFG\"' '$INST/start.sh'"
check "the updater is installed, on by default" "[ -f '$INST/fivenines_updater.sh' ] && grep -qx 'enabled=1' '$INST/updater.conf'"
check "status: updater=user, committed 1.30.0" "[ \"\$(status_of updater)\" = user ] && [ \"\$(status_of high_water)\" = 1.30.0 ] && [ \"\$(status_of last_result)\" = installed ]"
check "the release record is written" "[ \"\$(cat '$INST/release_version')\" = 1.30.0 ]"
check "the state directory is the user's alone" "[ \"\$(stat -c '%a' '$INST/updater')\" = 700 ]"
check "the installer's lock is released" "[ ! -L '$INST/updater.lock' ]"
run_updater
check "no request: a run changes nothing" "live_is 1.30.0"

echo "=== update A -> B ==="
request 1.30.1
# The run's own TMPDIR (its state directory) is never the new agent's: it
# gets the one the run inherited.
TMPDIR="$SBX" run_updater
check "1.30.0 -> 1.30.1 installed, one agent" "live_is 1.30.1 && [ \"\$(status_of last_result)\" = installed ] && [ \"\$(status_of last_from)\" = 1.30.0 ]"
check "the agent the updater started has the TMPDIR the run inherited" "[ \"\$(agent_env TMPDIR)\" = 'TMPDIR=$SBX' ]"
check "high-water 1.30.1, both on disk" "[ \"\$(status_of high_water)\" = 1.30.1 ] && [ \"\$(status_of on_disk)\" = '1.30.0 1.30.1' ]"
# Each of the two releases on disk holds every unit.
units=$((2 * $(find "$SRC/systemd" -name 'fivenines-shell*' | wc -l)))
check "the release brings the remote shell's units, and a user's updater puts them nowhere else" \
    "[ \"\$(find '$INST' '$CFG' -name '*fivenines-shell*' | wc -l)\" -eq $units ] && [ \"\$(find '$INST/releases' -path '*/shell/fivenines-shell*' | wc -l)\" -eq $units ]"
check "the release's updater is the active one" "cmp -s '$UPDATER' '$INST/fivenines_updater.sh' && grep -q '^version=1.30.1' '$INST/updater/updater_version'"
run_updater
check "the same request again: nothing to do" "live_is 1.30.1 && ! grep -q 'committed' '$SBX/last.log'"

echo "=== forced rollback: the API refuses every send ==="
request 1.30.2
run_updater
check "1.30.2 rolled back: api_error, one agent on 1.30.1" "live_is 1.30.1 && [ \"\$(status_of last_result)\" = rolled_back ] && [ \"\$(status_of last_reason)\" = api_error ]"
check "1.30.2 is in the failed set, the high-water unchanged" "grep -q '^1.30.2 ' '$INST/updater/failed' && [ \"\$(status_of high_water)\" = 1.30.1 ]"
run_updater
check "a failed version is refused again, its rollback still on record" "live_is 1.30.1 && grep -q 'refusing 1.30.2: failed_before' '$SBX/last.log' && [ \"\$(status_of last_result) \$(status_of last_reason)\" = 'rolled_back api_error' ]"

echo "=== a crash loop: the new agent exits at once ==="
request 1.30.3
run_updater
check "1.30.3 rolled back: crash_loop, one agent on 1.30.1" "live_is 1.30.1 && [ \"\$(status_of last_reason)\" = crash_loop ] && grep -q '^1.30.3 ' '$INST/updater/failed'"
check "the rolled-back release's tree is gone" "! ls '$INST/releases' | grep -q '^1.30.3-'"

echo "=== refusals ==="
for case in "1.30.4 check_imports" "1.30.5 signature" "1.30.6 hash" "1.30.9 version_mismatch" "1.31.1 hash"; do
    # shellcheck disable=SC2086 # two words
    set -- $case
    request "$1"
    run_updater
    check "$1 refused: $2" "live_is 1.30.1 && [ \"\$(status_of last_result)\" = refused ] && [ \"\$(status_of last_reason)\" = $2 ]"
    if [ "$1" = 1.30.4 ]; then
        # In the failed set: refused again, the reason still on record (#512).
        run_updater
        check "$1 refused again: $2 still on record, in the failed set" "grep -q '^$1 ' '$INST/updater/failed' && grep -q 'refusing $1: failed_before' '$SBX/last.log' && [ \"\$(status_of last_version) \$(status_of last_result) \$(status_of last_reason)\" = '$1 refused $2' ]"
    fi
done
check "no staging directory is left behind" "! ls -A '$INST/releases' | grep -q '^\.staging'"
request 1.29.0
run_updater
check "1.29.0, below the high-water mark: refused" "live_is 1.30.1 && [ \"\$(status_of last_reason)\" = below_high_water ]"
rm -f "$CFG/update_request"

echo "=== a check of the new binary that runs out of time ==="
# Does version $1 wait for $2 seconds, but for what time this test took?
waits_seconds() {
    ws_until=$(sed -n "s/^$1 \([0-9]*\) .*/\1/p" "$INST/updater/backoff" 2> /dev/null)
    ws_left=$((${ws_until:-0} - $(date +%s)))
    [ "$ws_left" -gt "$(($2 - 60))" ] && [ "$ws_left" -le "$2" ]
}
sed -i 's/^SMOKE_TIMEOUT=.*/SMOKE_TIMEOUT=5/' "$INST/fivenines_updater.sh"
for case in "1.30.11 --version" "1.30.12 --check-imports"; do
    # shellcheck disable=SC2086 # two words
    set -- $case
    request "$1"
    run_updater
    check "$1, whose $2 never ends: check_timeout, not in the failed set" "live_is 1.30.1 && [ \"\$(status_of last_version) \$(status_of last_result) \$(status_of last_reason)\" = '$1 refused check_timeout' ] && grep -q 'binary.s $2 gave no answer (5 seconds allowed)' '$RUN_LOG' && ! grep -q '^$1 ' '$INST/updater/failed'"
    check "$1 waits an hour" "waits_seconds $1 3600"
done
run_updater
check "within its wait it is not tried" "! grep -q 'gave no answer' '$RUN_LOG'"
sed -i 's/^1.30.12 [0-9]*/1.30.12 0/' "$INST/updater/backoff"
run_updater
check "past its wait it is tried again by itself, then waits twice as long" "live_is 1.30.1 && grep -q 'gave no answer' '$RUN_LOG' && waits_seconds 1.30.12 7200"
sed -i 's/^SMOKE_TIMEOUT=.*/SMOKE_TIMEOUT=20/' "$INST/fivenines_updater.sh"
rm -f "$CFG/update_request"

echo "=== hostile requests ==="
for kind in fifo symlink hardlink big grammar dir; do
    rm -rf "$CFG/update_request"
    case "$kind" in
        fifo) mkfifo "$CFG/update_request" ;;
        symlink)
            printf 'version=1.31.0\n' > "$SBX/req"
            ln -s "$SBX/req" "$CFG/update_request"
            ;;
        hardlink) printf 'version=1.31.0\n' > "$CFG/req2" && ln "$CFG/req2" "$CFG/update_request" ;;
        big) { printf 'version=1.31.0\n'; yes a | head -c 300; } > "$CFG/update_request" ;;
        grammar) printf 'version=1.31.0;x\n' > "$CFG/update_request" ;;
        dir) mkdir "$CFG/update_request" ;;
    esac
    run_updater
    rc=$?
    check "a $kind request is refused, unread" "[ $rc -eq 0 ] && live_is 1.30.1 && grep -q 'refusing' '$SBX/last.log'"
    rm -rf "$CFG/update_request" "$CFG/req2" "$SBX/req"
done

echo "=== the local veto ==="
st_run=$(status_of last_run)
sh "$INST/fivenines_updater.sh" --disable > /dev/null 2>&1
check "--disable writes enabled=0" "grep -qx 'enabled=0' '$INST/updater.conf'"
check "--disable: the status says so at once, its last run kept" "[ \"\$(status_of enabled)\" = 0 ] && [ \"\$(status_of last_run)\" = '$st_run' ]"
request 1.31.0
run_updater
check "enabled=0: the request waits" "live_is 1.30.1 && [ \"\$(status_of enabled)\" = 0 ]"
sh "$INST/fivenines_updater.sh" --enable > /dev/null 2>&1
check "--enable: the status says so at once" "[ \"\$(status_of enabled)\" = 1 ]"
chmod 666 "$INST/updater.conf"
run_updater
check "a configuration others can write reads as off" "live_is 1.30.1 && [ \"\$(status_of enabled)\" = 0 ]"
chmod 644 "$INST/updater.conf"
(
    unset TMPDIR
    run_updater
)
check "--enable: the request is acted on" "live_is 1.31.0 && grep -qx 'enabled=1' '$INST/updater.conf'"
check "a run without TMPDIR starts the agent without one" "[ -z \"\$(agent_env TMPDIR)\" ]"

echo "=== the installation's lock ==="
sleep 600 &
HOLDER=$!
HOLDER_START=$(sed 's/.*) //' "/proc/$HOLDER/stat" | cut -d' ' -f20)
ln -s "$HOLDER:$HOLDER_START" "$INST/updater.lock"
request 1.32.0
run_updater
rc=$?
check "an automatic run leaves the request to the next one while the lock is held" "[ $rc -eq 0 ] && live_is 1.31.0"
check "--lock-held without the lock is refused" "! run_updater --install-tarball '$MIRROR/r2/v1.32.0/$BIN.tar.gz' --lock-held"
publish_latest 1.32.0
run_installer fivenines_update_user.sh
rc=$?
check "an installer refuses while the lock is held, nothing changed" "[ $rc -ne 0 ] && grep -q 'works on this installation' '$SBX/last.log' && live_is 1.31.0"
kill "$HOLDER"
wait "$HOLDER" 2> /dev/null
# A taker that died mid-takeover left its link too: never removed by another
# run, the lock waits to be freed by hand (the installers say where).
ln -s "$HOLDER:$HOLDER_START" "$INST/updater.lock.takeover"
run_updater
check "a dead taker's link holds the lock: the request waits, both links left" "live_is 1.31.0 && [ -L '$INST/updater.lock' ] && [ -L '$INST/updater.lock.takeover' ]"
run_installer fivenines_update_user.sh
rc=$?
check "an installer then says which links to remove" "[ $rc -ne 0 ] && grep -q 'updater.lock.takeover, if there is one' '$SBX/last.log' && live_is 1.31.0"
rm -f "$INST/updater.lock.takeover"
run_updater
check "a dead holder's lock is taken over: the request is acted on" "live_is 1.32.0 && [ ! -L '$INST/updater.lock' ] && [ ! -L '$INST/updater.lock.takeover' ]"

echo "=== a crash at each journal phase, reconciled by the next run ==="
# A holder killed and not reaped yet (a zombie) holds nothing: its parent
# here execs a sleep that never waits for it.
# (A foreground command in that shell would reap it: the exec comes first.)
sh -c 'sleep 1 & echo "$!" > "$1/zpid"; exec sleep 120' sh "$SBX" < /dev/null > /dev/null 2>&1 &
ZPARENT=$!
sleep 3
ZPID=$(cat "$SBX/zpid")
ZSTAT=$(sed 's/.*) //' "/proc/$ZPID/stat" 2> /dev/null)
ln -s "$ZPID:$(printf '%s\n' "$ZSTAT" | cut -d' ' -f20)" "$INST/updater.lock"
: > "$SBX/crash_at_staged"
request 1.44.0
run_updater
check "a zombie's lock is taken over" "[ \"\${ZSTAT%% *}\" = Z ] && [ \"\$(readlink '$INST/updater.lock' | cut -d: -f1)\" != '$ZPID' ]"
kill "$ZPARENT" 2> /dev/null
wait "$ZPARENT" 2> /dev/null
# Left by a failed takeover, the zombie's lock would hold every check below.
if [ "$(readlink "$INST/updater.lock" 2> /dev/null | cut -d: -f1)" = "$ZPID" ]; then
    rm -f "$INST/updater.lock"
fi
check "crash at staged: the run died there, one agent on 1.32.0" "grep -q '^phase=staged' '$INST/updater/journal' && live_is 1.32.0"
run_updater
check "crash at staged: the next run installs it, taking the dead run's lock" "live_is 1.44.0 && [ \"\$(status_of last_result)\" = installed ] && [ ! -L '$INST/updater.lock' ]"
: > "$SBX/crash_at_switching"
request 1.44.1
run_updater
check "crash at switching: the run died there, one agent" "grep -q '^phase=switching' '$INST/updater/journal' && [ \"\$(running_version)\" = 1.44.0 ]"
rm -f "$CFG/update_request"
run_updater
check "crash at switching: put back, failed (interrupted), one agent on 1.44.0" "live_is 1.44.0 && [ \"\$(status_of last_result)\" = failed ] && [ \"\$(status_of last_reason)\" = interrupted ]"
: > "$SBX/crash_at_restarted"
request 1.44.2
run_updater
check "crash at restarted: the run died there, one agent on 1.44.2" "grep -q '^phase=restarted' '$INST/updater/journal' && live_is 1.44.2"
sleep 10
run_updater
check "crash at restarted: the health check resumed and committed" "live_is 1.44.2 && [ \"\$(status_of last_result)\" = installed ] && [ \"\$(status_of high_water)\" = 1.44.2 ]"
# Resumed at once (a Ctrl-C, then the timer or the path unit): what is left
# of the window is enough for a release that reports.
: > "$SBX/crash_at_restarted"
run_updater --update-now 1.44.0
check "crash at restarted, the window still open: the run died there" "grep -q '^phase=restarted' '$INST/updater/journal' && [ \"\$(live_version)\" = 1.44.0 ]"
rm -f "$CFG/update_request"
run_updater
check "resumed inside the window: committed, not held" "live_is 1.44.0 && [ \"\$(status_of last_version) \$(status_of last_result)\" = '1.44.0 installed' ] && ! grep -qs '^1.44.0 ' '$INST/updater/failed'"
run_updater --update-now 1.44.2
: > "$SBX/crash_at_rolling_back"
request 1.44.3
run_updater
check "crash at rolling_back: the run died there, one agent" "grep -q '^phase=rolling_back' '$INST/updater/journal' && case \"\$(running_version)\" in 1.44.2 | 1.44.3) true ;; *) false ;; esac"
rm -f "$CFG/update_request"
run_updater
check "crash at rolling_back: the rollback finished, one agent on 1.44.2" "live_is 1.44.2 && [ \"\$(status_of last_result)\" = rolled_back ] && grep -q '^1.44.3 ' '$INST/updater/failed'"
: > "$SBX/crash_at_rolled_back"
request 1.44.4
run_updater
check "crash at rolled_back: the run died there, one agent on 1.44.2" "grep -q '^phase=rolled_back' '$INST/updater/journal' && live_is 1.44.2"
rm -f "$CFG/update_request"
run_updater
check "crash at rolled_back: its record is written" "live_is 1.44.2 && [ \"\$(status_of last_version)\" = 1.44.4 ] && [ \"\$(status_of last_result)\" = rolled_back ]"
: > "$SBX/crash_at_committed"
request 1.44.5
run_updater
check "crash at committed: the run died there, one agent on 1.44.5" "grep -q '^phase=committed' '$INST/updater/journal' && live_is 1.44.5"
run_updater
check "crash at committed: finished, high-water raised" "live_is 1.44.5 && [ \"\$(status_of high_water)\" = 1.44.5 ] && [ \"\$(status_of last_result)\" = installed ]"

echo "=== stop.sh never stops the updater ==="
# 1.45.5 ticks every 10 s: its health window is still open when stop.sh runs.
request 1.45.5
timeout 180 sh "$INST/fivenines_updater.sh" --once > "$SBX/bg.log" 2>&1 < /dev/null &
BG=$!
bg_i=0
while [ "$bg_i" -lt 60 ] && [ "$(live_version)" != 1.45.5 ]; do
    sleep 0.5
    bg_i=$((bg_i + 1))
done
sleep 2
sh "$INST/stop.sh" > /dev/null 2>&1
check "stop.sh stopped the agent, not the updater" "[ -z \"\$(agent_pids)\" ] && kill -0 '$BG' 2> /dev/null"
wait "$BG"
cp "$SBX/bg.log" "$SBX/last.log"
check "the agent gone: rolled back as a crash loop, one agent on 1.44.5" "live_is 1.44.5 && [ \"\$(status_of last_version)\" = 1.45.5 ] && [ \"\$(status_of last_reason)\" = crash_loop ]"
# Run directly, as cron's @reboot line and the user do: no bash on Alpine.
before=$(agent_pids)
"$INST/stop.sh" > /dev/null 2>&1
direct_rc=$?
bg_i=0
while [ "$bg_i" -lt 20 ] && [ -n "$(agent_pids)" ]; do
    sleep 0.5
    bg_i=$((bg_i + 1))
done
check "stop.sh, run by its own first line, stopped the agent" "[ -n '$before' ] && [ $direct_rc -eq 0 ] && [ -z \"\$(agent_pids)\" ]"
"$INST/start.sh" > /dev/null 2>&1
direct_rc=$?
check "start.sh, run by its own first line, started another" "[ $direct_rc -eq 0 ] && live_is 1.44.5 && [ \"\$(agent_pids)\" != '$before' ]"

echo "=== a user who restarts the agent while a release is judged (#517) ==="
# Three processes of the release, each restarted once the updater saw its
# record, then a fourth left alone (a tick every 10 s, two needed). A window
# wide enough for them, in this updater alone: the release brings its own.
sed -i -e 's|^HEALTH_MIN=.*|HEALTH_MIN=60|' -e 's|^HEALTH_MAX=.*|HEALTH_MAX=60|' "$INST/fivenines_updater.sh"
request 1.44.6
timeout 180 sh "$INST/fivenines_updater.sh" --once > "$SBX/bg.log" 2>&1 < /dev/null &
BG=$!
bg_i=0
restarts=0
restarted_pid=""
while [ "$restarts" -lt 3 ] && [ "$bg_i" -lt 120 ]; do
    new_pid=$(sed -n 's/^pid=//p' "$CFG/progress" 2> /dev/null)
    if grep -qx 'version=1.44.6' "$CFG/progress" 2> /dev/null && [ "$new_pid" != "$restarted_pid" ]; then
        restarted_pid=$new_pid
        sleep 2.5
        sh "$INST/stop.sh" > /dev/null 2>&1
        sh "$INST/start.sh" > /dev/null 2>&1
        restarts=$((restarts + 1))
    fi
    sleep 0.5
    bg_i=$((bg_i + 1))
done
wait "$BG"
cp "$SBX/bg.log" "$SBX/last.log"
check "restarted three times by the user, each process having reported: installed, one agent" "[ $restarts -eq 3 ] && live_is 1.44.6 && [ \"\$(status_of last_result)\" = installed ]"

echo "=== a signal during the switch ==="
# A TERM (an installer's Ctrl-C reaches its whole process group) between
# the agent's stop and its start is ignored: the run goes on, starts the
# new version and judges it. The stop.sh and the agent it starts get the
# default actions back: the agent still stops on TERM.
cp "$INST/stop.sh" "$SBX/stop.sh.saved"
{ printf 'sleep 3\n'; cat "$SBX/stop.sh.saved"; } > "$INST/stop.sh"
request 1.45.0
timeout 180 sh "$INST/fivenines_updater.sh" --once > "$SBX/bg.log" 2>&1 < /dev/null &
BG=$!
bg_i=0
while [ "$bg_i" -lt 120 ] && ! grep -q '^phase=switching' "$INST/updater/journal" 2> /dev/null; do
    sleep 0.25
    bg_i=$((bg_i + 1))
done
sleep 1
kill -TERM "$BG" 2> /dev/null
wait "$BG"
rc=$?
cp "$SBX/stop.sh.saved" "$INST/stop.sh"
cp "$SBX/bg.log" "$SBX/last.log"
check "TERM during the switch: ignored, the run commits 1.45.0, one agent" "[ $rc -eq 0 ] && live_is 1.45.0 && [ \"\$(status_of last_result)\" = installed ] && [ \"\$(status_of high_water)\" = 1.45.0 ]"
sig_pid=$(agent_pids)
check "the agent the switch started does not ignore TERM" "[ -n '$sig_pid' ] && ! ignores_term '$sig_pid'"

echo "=== an installer gone during the health window ==="
# An installer runs the updater with --lock-held, then dies (its EXIT trap
# releases the lock) while the run judges the new version: the run takes
# the lock itself, so no automatic run starts beside it, and goes on (a
# slow release: its health window outlasts the installer).
cat > "$SBX/holder.sh" << 'EOF'
ln -s "$$:$(sed 's/.*) //' "/proc/$$/stat" | cut -d' ' -f20)" "$1/updater.lock" || exit 1
sh "$1/fivenines_updater.sh" --install-tarball "$2" --lock-held --version 1.45.2 > "$3" 2>&1 < /dev/null &
printf '%s\n' "$!" > "$4"
h_i=0
while [ "$h_i" -lt 240 ] && ! grep -q '^phase=restarted' "$1/updater/journal" 2> /dev/null; do
    sleep 0.25
    h_i=$((h_i + 1))
done
rm -f "$1/updater.lock"
EOF
rm -f "$CFG/update_request"
timeout 120 sh "$SBX/holder.sh" "$INST" "$MIRROR/r2/v1.45.2/$BIN.tar.gz" "$SBX/orphan.log" "$SBX/orphan.pid"
ORPHAN=$(cat "$SBX/orphan.pid")
sleep 3
check "the orphaned run holds the installation's lock" "[ \"\$(readlink '$INST/updater.lock' | cut -d: -f1)\" = '$ORPHAN' ]"
run_updater
rc=$?
check "an automatic run meanwhile leaves the installation alone" "[ $rc -eq 0 ] && kill -0 '$ORPHAN' 2> /dev/null"
o_i=0
while [ "$o_i" -lt 120 ] && kill -0 "$ORPHAN" 2> /dev/null; do
    sleep 0.5
    o_i=$((o_i + 1))
done
cp "$SBX/orphan.log" "$SBX/last.log"
check "the orphaned run commits 1.45.2 and releases the lock, one agent" "grep -q 'this run holds it now' '$SBX/last.log' && live_is 1.45.2 && [ \"\$(status_of last_result)\" = installed ] && [ ! -L '$INST/updater.lock' ]"

echo "=== an installer gone during the switch's stop, the lock taken meanwhile ==="
# The installer dies while the run stops the agent (a slow stop.sh), and
# another run takes the lock: the orphaned run moves nothing and starts
# nothing (the holder owns the installation), and the next run reconciles.
cp "$INST/stop.sh" "$SBX/stop.sh.saved"
rm -f "$SBX/stop.entered"
{ printf ': > "%s"\nsleep 4\n' "$SBX/stop.entered"; cat "$SBX/stop.sh.saved"; } > "$INST/stop.sh"
cat > "$SBX/holder2.sh" << 'EOF'
ln -s "$$:$(sed 's/.*) //' "/proc/$$/stat" | cut -d' ' -f20)" "$1/updater.lock" || exit 1
sh "$1/fivenines_updater.sh" --install-tarball "$2" --lock-held --version 1.45.3 > "$3" 2>&1 < /dev/null &
printf '%s\n' "$!" > "$4"
h_i=0
# Inside stop.sh's 4 seconds, which the run does not interrupt.
while [ "$h_i" -lt 240 ] && [ ! -e "$6" ]; do
    sleep 0.25
    h_i=$((h_i + 1))
done
rm -f "$1/updater.lock"
# Another run's lock, at once.
sleep 120 < /dev/null > /dev/null 2>&1 &
ln -s "$!:$(sed 's/.*) //' "/proc/$!/stat" | cut -d' ' -f20)" "$1/updater.lock"
printf '%s\n' "$!" > "$5"
EOF
timeout 120 sh "$SBX/holder2.sh" "$INST" "$MIRROR/r2/v1.45.3/$BIN.tar.gz" "$SBX/orphan.log" "$SBX/orphan.pid" "$SBX/other.pid" "$SBX/stop.entered"
ORPHAN=$(cat "$SBX/orphan.pid")
OTHER=$(cat "$SBX/other.pid")
# Gone, or a zombie: in a container the orphan is reparented to this
# script, PID 1, which reaps nothing it did not start.
run_gone() {
    ! kill -0 "$1" 2> /dev/null || [ "$(sed 's/.*) //' "/proc/$1/stat" 2> /dev/null | cut -c1)" = Z ]
}
o_i=0
while [ "$o_i" -lt 120 ] && ! run_gone "$ORPHAN"; do
    sleep 0.5
    o_i=$((o_i + 1))
done
cp "$SBX/stop.sh.saved" "$INST/stop.sh"
cp "$SBX/orphan.log" "$SBX/last.log"
check "the orphaned run ends without moving current or starting an agent" "run_gone '$ORPHAN' && grep -q 'another run holds the installation' '$SBX/last.log' && [ \"\$(live_version)\" = 1.45.2 ] && [ -z \"\$(agent_pids)\" ] && grep -q '^phase=switching' '$INST/updater/journal'"
check "the other run's lock is untouched" "[ \"\$(readlink '$INST/updater.lock' | cut -d: -f1)\" = '$OTHER' ]"
kill "$OTHER" 2> /dev/null
rm -f "$INST/updater.lock"
run_updater
rc=$?
check "the next run closes the switch as interrupted and starts 1.45.2, one agent" "[ $rc -eq 0 ] && live_is 1.45.2 && [ \"\$(status_of last_reason)\" = interrupted ] && ! grep -q '^finished=0' '$INST/updater/journal'"

echo "=== a manual update through the installer ==="
publish_latest 1.46.0
run_installer fivenines_update_user.sh
rc=$?
check "fivenines_update_user.sh installs 1.46.0 through the updater, one agent" "[ $rc -eq 0 ] && live_is 1.46.0 && [ \"\$(status_of last_result)\" = installed ]"
check "it keeps the config directory start.sh exports" "grep -qxF 'export CONFIG_DIR=\"$CFG\"' '$INST/start.sh'"
publish_latest 1.30.1
run_installer fivenines_update_user.sh
rc=$?
check "an older signed release is refused by the installer, nothing changed" "[ $rc -ne 0 ] && grep -q 'older release' '$SBX/last.log' && live_is 1.46.0"
publish_latest 1.46.0
run_installer fivenines_update_user.sh --no-auto-update
check "--no-auto-update turns the updater off" "grep -qx 'enabled=0' '$INST/updater.conf' && live_is 1.46.0"

echo "=== the oldest accepted version (MIN_VERSION, #497) ==="
# The same floor as a system installation's, in the user's own updater/.
floor_is() {
    printf 'version=%s\n' "$1" | cmp -s - "$INST/updater/min_version"
}
last_is() {
    [ "$(status_of last_version)" = "$1" ] && [ "$(status_of last_result)" = "$2" ] && [ "$(status_of last_reason)" = "${3:-}" ]
}
for spec in "1.48.0 healthy 1.10.0" "1.49.0 healthy 1.48.1" "1.49.1 healthy 1.49" "1.49.2 healthy 1.49.3" \
    "1.50.0 answer 1.50.0" "1.51.0 healthy 1.50.0"; do
    STATED_MIN=${spec##* }
    # shellcheck disable=SC2086 # two words
    make_release ${spec% *}
done
STATED_MIN=""
sh "$INST/fivenines_updater.sh" --enable > /dev/null 2>&1
check "--features names the floor" "[ \"\$(sh '$INST/fivenines_updater.sh' --features)\" = min_version=1 ]"
check "the first runs wrote it, 0.0.0, the user's 0600" "floor_is 0.0.0 && [ \"\$(stat -c '%u %a' '$INST/updater/min_version')\" = \"\$(id -u) 600\" ]"
request 1.48.0
run_updater
check "a release raises it" "live_is 1.48.0 && floor_is 1.10.0 && [ \"\$(status_of min_version)\" = 1.10.0 ]"
request 1.49.0
run_updater
check "the next one too; the committed 1.48.0 is no longer offered" "live_is 1.49.0 && floor_is 1.48.1 && [ \"\$(status_of on_disk)\" = 1.49.0 ]"
check "no MIN_VERSION among the user's own files" "[ ! -e '$INST/MIN_VERSION' ]"
request 1.48.0
run_updater
check "the committed 1.48.0 is refused, not held as failed" "live_is 1.49.0 && last_is 1.48.0 refused below_min_version && ! grep -q '^1.48.0 ' '$INST/updater/failed'"
for spec in 1.49.1 1.49.2; do
    request "$spec"
    run_updater
    check "a MIN_VERSION malformed or above VERSION ($spec): refused, the floor stays" "live_is 1.49.0 && last_is $spec refused version_mismatch && floor_is 1.48.1"
done
request 1.50.0
run_updater
check "a release that states itself and fails: rolled back below the floor, one agent" "live_is 1.49.0 && last_is 1.50.0 rolled_back api_error && floor_is 1.50.0 && [ -z \"\$(status_of on_disk)\" ]"
request 1.51.0
run_updater
check "an update above the floor follows" "live_is 1.51.0 && last_is 1.51.0 installed"
rm -f "$CFG/update_request"
run_updater --min-version-refresh on
rc=$?
check "the daily read is a system installation's" "[ $rc -ne 0 ] && [ ! -e '$INST/updater/min_version_refresh' ]"
publish_latest 1.49.0
export FIVENINES_ALLOW_DOWNGRADE=1
run_installer fivenines_update_user.sh
rc=$?
unset FIVENINES_ALLOW_DOWNGRADE
check "the user's own downgrade below it: installed with a warning, the floor stays" "[ $rc -eq 0 ] && live_is 1.49.0 && grep -q 'older than 1.50.0' '$SBX/last.log' && floor_is 1.50.0"

echo "=== a full disk while a release is judged ==="
# The whole installation is on the home's file system: the updater's records,
# the agent's and the release trees.
tries_of() {
    sed -n "s/^$1 //p" "$INST/updater/disk_tries" 2> /dev/null
}
small_home() {
    [ "$(stat -c '%d' "$HOME")" != "$(stat -c '%d' /)" ] && [ "$(df -Pk "$HOME" | awk 'NR == 2 { print $2 }')" -le 1048576 ]
}
no_way_back() {
    [ ! -L "$INST/current.fivenines-back" ]
}
# A tick every 10 s, two needed: the first one alone is there when the disk
# fills.
make_release 1.52.0 slow
if ! small_home; then
    fail "$HOME is not a small file system of its own: nothing here fills another one"
else
    RUN_LOG=$(mktemp)
    : > "$SBX/full_at_restarted"
    request 1.52.0
    run_updater
    check "the disk was full: not a block, not an inode" "[ \"\$(grep -c 'No space left on device' '$FULL_PROOF')\" = 2 ]"
    check "a healthy release that could not report: put back, one agent" "live_is 1.49.0 && no_way_back"
    check "the server reads failed (disk_space), never rolled_back" "last_is 1.52.0 failed disk_space"
    check "the release is not held: not in the failed set, one try counted" "! grep -q '^1.52.0 ' '$INST/updater/failed' && [ \"\$(tries_of 1.52.0)\" = '1 -' ]"
    run_updater
    check "it is not tried again before its backoff" "last_is 1.52.0 failed disk_space && [ \"\$(tries_of 1.52.0)\" = '1 -' ] && ! grep -q 'rolled back' '$RUN_LOG'"
    rm -f "$INST/updater/backoff"
    PID_BEFORE=$(agent_pids)
    run_updater
    check "nor after it while the disk is full: the agent is left alone" "last_is 1.52.0 failed disk_space && [ \"\$(tries_of 1.52.0)\" = '1 -' ] && grep -q 'not enough room' '$RUN_LOG' && [ \"\$(agent_pids)\" = '$PID_BEFORE' ]"
    rm -rf "$SBX/filler" "$INST/updater/backoff"
    printf '1.52.0 4 -\n' > "$INST/updater/disk_tries"
    # Full before the switch itself this time: its journal cannot be written.
    : > "$SBX/full_at_switching"
    run_updater
    check "the fifth try on a full disk: said plainly, still the host's" "live_is 1.49.0 && last_is 1.52.0 failed disk_space && grep -q '1.52.0 is set aside: 5 tries, the disk full each time' '$RUN_LOG' && ! grep -q '^1.52.0 ' '$INST/updater/failed'"
    rm -rf "$SBX/filler" "$INST/updater/backoff"
    run_updater
    check "with room again it is not tried by itself, the record left as it was" "live_is 1.49.0 && last_is 1.52.0 failed disk_space && grep -q 'is set aside' '$RUN_LOG' && [ \"\$(tries_of 1.52.0)\" = '5 -' ]"
    request 1.52.0 after-the-disk
    run_updater
    check "a new retry nonce brings it back, its count gone" "live_is 1.52.0 && last_is 1.52.0 installed && [ -z \"\$(tries_of 1.52.0)\" ] && no_way_back"
    # The journal first, with the count it replaces: a run cut there has not
    # spent the last try.
    make_release 1.52.1 healthy
    printf '1.52.1 4 -\n' > "$INST/updater/disk_tries"
    : > "$SBX/crash_at_staged"
    request 1.52.1
    run_updater
    check "a run cut before its try is counted: not counted" "grep -q '^phase=staged' '$INST/updater/journal' && [ \"\$(tries_of 1.52.1)\" = '4 -' ]"
    rm -f "$CFG/update_request"
    run_updater
    check "nor once the next run closes it" "live_is 1.52.0 && last_is 1.52.1 failed interrupted && [ \"\$(tries_of 1.52.1)\" = '4 -' ]"
    # Room for a few small files alone: whichever of the manifest, its
    # signature and the key does not fit, the release is not blamed.
    request 1.52.1
    BLAMED=""
    for blocks in 2 3 4 5; do
        rm -f "$INST/updater/backoff"
        mkdir "$SBX/filler"
        dd if=/dev/zero of="$SBX/filler/spare" bs=4096 count="$blocks" 2> /dev/null
        dd if=/dev/zero of="$SBX/filler/blocks" bs=1048576 2> /dev/null
        dd if=/dev/zero bs=4096 >> "$SBX/filler/blocks" 2> /dev/null
        rm -f "$SBX/filler/spare"
        run_updater
        last_is 1.52.1 failed disk_space || BLAMED="$BLAMED $blocks:$(status_of last_result)/$(status_of last_reason)"
        rm -rf "$SBX/filler"
    done
    check "a few blocks left: the disk's, never the signature's (${BLAMED:-none})" "[ -z '$BLAMED' ] && live_is 1.52.0"
    rm -rf "$SBX/filler" "$SBX"/full_at_* "$INST/updater/backoff"
    rm -f "$RUN_LOG" "$FULL_PROOF" "$CFG/update_request"
    RUN_LOG="$SBX/last.log"
fi

echo "=== the health window opened again for a run that resumes too late ==="
# A tick every 10 s, two needed: right after its restart an agent has made
# one report at most, which a single look would hold against the release.
for spec in "1.53.0 slow" "1.53.1 slow" "1.53.2 slow" "1.53.7 hang" "1.53.3 crash" "1.53.4 healthy" "1.53.5 crash" "1.53.6 crash"; do
    # shellcheck disable=SC2086 # two words
    make_release $spec
done
resumed_late() {
    # The window ended long ago, on this boot, and no run watched.
    sed -i 's/^deadline_uptime=.*/deadline_uptime=1/' "$INST/updater/journal"
}
rebooted() {
    # The window belongs to another boot, whose clock was far ahead.
    sed -i -e 's/^boot_id=.*/boot_id=another/' -e 's/^deadline_uptime=.*/deadline_uptime=99999999/' "$INST/updater/journal"
}
# cut_at_restarted VERSION: the run that switches to it dies in its window.
cut_at_restarted() {
    : > "$SBX/crash_at_restarted"
    request "$1"
    run_updater
    rm -f "$CFG/update_request"
}
reopened() {
    grep -q 'opened again' "$SBX/last.log"
}
# On one boot that is noted: once per switch.
reopened_once() {
    reopened && grep -qx 'reopened=1' "$INST/updater/journal"
}
cut_at_restarted 1.53.0
resumed_late
sh "$INST/stop.sh" > /dev/null 2>&1
sh "$INST/start.sh" > /dev/null 2>&1
run_updater
check "resumed after the window, the agent just started: opened again, once, installed" "live_is 1.53.0 && reopened_once && [ \"\$(status_of last_result)\" = installed ]"
cut_at_restarted 1.53.1
rebooted
sh "$INST/stop.sh" > /dev/null 2>&1
sh "$INST/start.sh" > /dev/null 2>&1
run_updater
check "a reboot in the window: opened again, installed" "live_is 1.53.1 && reopened && ! reopened_once && [ \"\$(status_of last_result)\" = installed ]"
# Cut in its second window too, then rebooted again: a third one.
cut_at_restarted 1.53.2
rebooted
: > "$SBX/crash_at_restarted"
run_updater
check "the second window is noted before it is waited for" "live_is 1.53.2 && grep -q '^phase=restarted' '$INST/updater/journal' && ! grep -qx 'boot_id=another' '$INST/updater/journal'"
rebooted
sh "$INST/stop.sh" > /dev/null 2>&1
sh "$INST/start.sh" > /dev/null 2>&1
run_updater
check "a second reboot: opened again, installed" "live_is 1.53.2 && reopened && [ \"\$(status_of last_version) \$(status_of last_result)\" = '1.53.2 installed' ]"
# One that never reports is put back at the end of it.
cut_at_restarted 1.53.7
rebooted
: > "$SBX/crash_at_restarted"
run_updater
rebooted
sh "$INST/stop.sh" > /dev/null 2>&1
sh "$INST/start.sh" > /dev/null 2>&1
run_updater
check "a second reboot, no report in that window: rolled back" "live_is 1.53.2 && reopened && [ \"\$(status_of last_version) \$(status_of last_result) \$(status_of last_reason)\" = '1.53.7 rolled_back health_timeout' ] && grep -q '^1.53.7 ' '$INST/updater/failed'"
# A release that dies at every start gets the second window, and its end.
cut_at_restarted 1.53.3
resumed_late
run_updater
check "a release that keeps dying: rolled back at the end of the second window at the latest" "live_is 1.53.2 && [ \"\$(status_of last_version) \$(status_of last_result)\" = '1.53.3 rolled_back' ] && grep -q '^1.53.3 ' '$INST/updater/failed'"
cut_at_restarted 1.53.4
resumed_late
sh "$INST/stop.sh" > /dev/null 2>&1
run_updater
check "no agent runs: no second window, rolled back" "live_is 1.53.2 && ! grep -q 'opened again' '$SBX/last.log' && [ \"\$(status_of last_version) \$(status_of last_result) \$(status_of last_reason)\" = '1.53.4 rolled_back health_timeout' ]"
# A reboot, then a full disk: the window opened again cannot be noted, and the
# run watches it to its end all the same.
# Not a block left on the sandbox's file system (without an inode the run
# could not take the installation's lock, a link in it).
fill_disk() {
    if ! small_home; then
        fail "$HOME is not a small file system of its own: nothing here fills another one"
        return 0
    fi
    mkdir "$SBX/filler"
    dd if=/dev/zero of="$SBX/filler/blocks" bs=1048576 2> /dev/null
    dd if=/dev/zero bs=4096 >> "$SBX/filler/blocks" 2> /dev/null
}
cut_at_restarted 1.53.5
rebooted
fill_disk
RUN_LOG=$(mktemp)
run_updater
check "the second window cannot be noted: a release that dies is judged, put back, one agent" "live_is 1.53.2 && no_way_back && last_is 1.53.5 rolled_back crash_loop && grep -q 'could not write the journal: 1.53.5 is judged all the same' '$RUN_LOG' && grep -q 'opened again' '$RUN_LOG'"
rm -rf "$SBX/filler"
rm -f "$RUN_LOG" "$INST/updater/backoff"
RUN_LOG="$SBX/last.log"
cut_at_restarted 1.53.6
rebooted
: > "$SBX/crash_at_restarted"
run_updater
rebooted
fill_disk
RUN_LOG=$(mktemp)
run_updater
check "nor the one after a second reboot: judged all the same" "live_is 1.53.2 && no_way_back && last_is 1.53.6 rolled_back crash_loop && grep -q 'could not write the journal: 1.53.6 is judged all the same' '$RUN_LOG' && grep -q 'opened again' '$RUN_LOG'"
rm -rf "$SBX/filler"
rm -f "$RUN_LOG" "$INST/updater/backoff"
RUN_LOG="$SBX/last.log"

echo "=== the uninstaller ==="
# What a switch cut short can leave beside current goes too.
ln -s /nowhere "$INST/current.fivenines-back"
# An updater run by hand from the install directory (its command line
# names the script without a directory) holds the lock: the uninstaller
# ends it as the updater, never mistaking it for an installer.
mkdir -p "$SBX/by_hand"
printf 'sleep 600\n' > "$SBX/by_hand/fivenines_updater.sh"
(cd "$SBX/by_hand" && exec setsid sh fivenines_updater.sh --once) < /dev/null > /dev/null 2>&1 &
BY_HAND=$!
sleep 1
ln -s "$BY_HAND:$(sed 's/.*) //' "/proc/$BY_HAND/stat" | cut -d' ' -f20)" "$INST/updater.lock"
printf 'y\n' > "$SBX/yes"
un=$(installer fivenines_uninstall_user.sh)
timeout 120 sh "$un" < "$SBX/yes" > "$SBX/last.log" 2>&1
check "the uninstaller ends an updater run by hand" "! kill -0 '$BY_HAND' 2> /dev/null && grep -q 'Stopping the automatic updater' '$SBX/last.log'"
check "the uninstaller stops the agent and removes the installation" "[ -z \"\$(agent_pids)\" ] && [ ! -e '$INST' ] && [ ! -e '$CFG' ]"

echo "=== an existing user installation, moved to the releases layout ==="
# The layout before the user updater, as fivenines_setup_user.sh made it.
mkdir -p "$INST" "$CFG"
printf 'test-token-0123456789' > "$CFG/TOKEN"
tar -xzf "$MIRROR/r2/v1.30.0/$BIN.tar.gz" -C "$INST"
printf '1.30.0\n' > "$INST/release_version"
cat > "$INST/start.sh" << EOF
#!/bin/bash
# Start the Fivenines agent
export CONFIG_DIR="$CFG"
cd "$INST"
nohup "$INST/$BIN/$BIN" >> "$INST/agent.log" 2>&1 &
echo \$! > "$INST/agent.pid"
echo "Agent started (PID: \$(cat "$INST/agent.pid"))"
EOF
chmod +x "$INST/start.sh"
sh "$INST/start.sh" > /dev/null 2>&1
check "the old layout's agent runs" "[ \"\$(running_version)\" = 1.30.0 ]"
publish_latest 1.31.0
# A regular file at current (the name start.sh runs since the user updater)
# is refused by both installers before anything changes.
printf 'not the agent\n' > "$INST/current"
cp "$INST/start.sh" "$SBX/start.sh.before"
PIDS_BEFORE=$(agent_pids)
run_installer fivenines_setup_user.sh test-token-0123456789
rc=$?
check "the setup refuses a current that is not a link, start.sh and the agent untouched" \
    "[ $rc -ne 0 ] && grep -q 'current is not a link' '$SBX/last.log' && cmp -s '$SBX/start.sh.before' '$INST/start.sh' && [ -n '$PIDS_BEFORE' ] && [ \"\$(agent_pids)\" = '$PIDS_BEFORE' ]"
run_installer fivenines_update_user.sh
rc=$?
check "the update refuses it too, the agent still running" \
    "[ $rc -ne 0 ] && grep -q 'current is not a link' '$SBX/last.log' && cmp -s '$SBX/start.sh.before' '$INST/start.sh' && [ -n '$PIDS_BEFORE' ] && [ \"\$(agent_pids)\" = '$PIDS_BEFORE' ]"
rm -f "$INST/current"
run_installer fivenines_update_user.sh
rc=$?
check "the update moves it to releases/ + current, one agent on 1.31.0" "[ $rc -eq 0 ] && live_is 1.31.0 && [ \"\$(status_of last_from)\" = 1.30.0 ]"
check "start.sh runs current now, with the same config directory" "grep -qF 'nohup \"$INST/current\"' '$INST/start.sh' && grep -qxF 'export CONFIG_DIR=\"$CFG\"' '$INST/start.sh'"
check "the old tree is removed once the release is committed" "[ ! -e '$INST/$BIN' ]"
check "the updater is on by default after the move" "grep -qx 'enabled=1' '$INST/updater.conf'"
request 1.32.0
run_updater
check "the moved installation updates itself" "live_is 1.32.0"

echo "=== a release without the updater ==="
publish_latest 1.47.0
run_installer fivenines_update_user.sh
rc=$?
check "installed as before, current pointing at its tree, one agent" "[ $rc -eq 0 ] && [ \"\$(readlink '$INST/current')\" = '$INST/$BIN/$BIN' ] && [ \"\$(running_version)\" = 1.47.0 ]"

echo "=== a first install with --no-auto-update ==="
timeout 120 sh "$(installer fivenines_uninstall_user.sh)" < "$SBX/yes" > "$SBX/last.log" 2>&1
publish_latest 1.30.0
run_installer fivenines_setup_user.sh --no-auto-update test-token-0123456789
rc=$?
check "installed with automatic updates off" "[ $rc -eq 0 ] && live_is 1.30.0 && grep -qx 'enabled=0' '$INST/updater.conf'"
request 1.30.1
run_updater
check "a request waits" "live_is 1.30.0"
timeout 120 sh "$(installer fivenines_uninstall_user.sh)" < "$SBX/yes" > "$SBX/last.log" 2>&1

echo "=== the installers read a journal as the agent does ==="
# This image's own sed, tr and wc (BusyBox on Alpine) against the agent's
# rule: over 4096 bytes or not ASCII is open, a NUL is a character.
sed -n '/^updater_left_work()/,/^}/p' "$SRC/fivenines_update_user.sh" > "$SBX/ulw.sh"
mkdir -p "$SBX/ulw/updater"
ln -sfn /nowhere "$SBX/ulw/current"
ulw_case() {
    printf '%b' "$1" > "$SBX/ulw/updater/journal"
    (
        INSTALL_DIR="$SBX/ulw"
        # shellcheck source=/dev/null
        . "$SBX/ulw.sh"
        if updater_left_work /nowhere; then echo open; else echo closed; fi
    )
}
# The checks are eval'd: their $ are expanded there.
# shellcheck disable=SC2016
{
    check "a finished journal is closed" '[ "$(ulw_case "phase=committed\nfinished=1\n")" = closed ]'
    check "a journal over 4096 bytes is open" '[ "$(ulw_case "phase=closed\n$(printf %04100d 0)\n")" = open ]'
    check "a journal holding a byte past ASCII is open" '[ "$(ulw_case "phase=closed\nreason=\0351\n")" = open ]'
    check "finished=1 followed by a NUL is open" '[ "$(ulw_case "phase=committed\nfinished=1\0000\n")" = open ]'
    check "a NUL in another line leaves it closed" '[ "$(ulw_case "reason=a\0000b\nphase=committed\nfinished=1\n")" = closed ]'
    check "a NUL never ends a line" '[ "$(ulw_case "phase=committed\nreason=a\0000finished=1\nfinished=0\n")" = open ]'
    check "a carriage return ends a line" '[ "$(ulw_case "phase=committed\rfinished=1\n")" = closed ]'
}

echo ""
echo "passed: $PASS, failed: $FAIL"
[ "$FAIL" -eq 0 ]
