#!/bin/sh
# Fivenines agent updater: Linux system installations (systemd and OpenRC).
#
# Design: docs/designs/agent-auto-upgrade.md in the server repository, step 2.
# Runs as root. The agent account relays a version string (update_request in
# its config directory) and reports on itself (progress, acked); this script
# decides, downloads, verifies, installs and rolls back. Everything it reads
# from the agent account, and everything a mirror serves, is hostile input:
#
#   - the agent's files are read AS the agent account (as_agent), never by
#     root through a path that account controls, and only once a stat that
#     opens nothing says they are what the agent writes;
#   - one signed SHA256SUMS per transaction, fetched from the release's
#     versioned prefix (never latest/), checked against the key embedded
#     here; VERSION must equal the target; every artifact is checked against
#     that one manifest; no override of any of it exists here;
#   - a version above the high-water mark (the highest ever committed here) is
#     accepted once verified; one at or below it only when it was committed
#     healthy here and is still on disk; a version that failed here is refused
#     until the server sends a new retry nonce, honoured at most once an hour;
#   - a full disk is the host's failure, never the release's: room is measured
#     before a switch, one it ends is rolled back and tried again later, and
#     after DISK_TRIES_MAX of them the version is tried after a day, then
#     two, then four, up to DISK_RETRY_MAX;
#   - a release states the oldest version the updaters still accept
#     (MIN_VERSION, under the same signature); the highest one read here is
#     kept in the state directory (min_version) and never goes down. A request
#     below it is refused, whatever was committed here; only the rollback of
#     a transaction in progress goes below it;
#   - root never writes, renames or deletes by name in a directory the agent
#     account can write: releases live in /opt/fivenines/releases (root's),
#     the state in /var/lib/fivenines-updater (root:fivenines 0750).
#
# A transaction is journalled (fsync'd before each step): staged, switching,
# restarted, committed / rolling_back, rolled_back. Every run reconciles the
# journal first, whatever /etc/fivenines_updater.conf says (the local veto
# stops new updates, never the recovery of one in progress).
#
# Usage (root):
#   fivenines_updater.sh                  one run (the systemd units start this)
#   fivenines_updater.sh --loop           OpenRC: a run every 60 seconds
#   fivenines_updater.sh --update-now [X] update now to X, or to the latest release
#   fivenines_updater.sh --enable | --disable
#                                         turn automatic updates on or off (the local veto)
#   fivenines_updater.sh --status         print the status the agent reports, with
#                                         what --enable or --disable decided since
#   fivenines_updater.sh --features       what this updater keeps, one name=value per line
#   fivenines_updater.sh --min-version-refresh on | off
#                                         read the latest release's MIN_VERSION once a day
#                                         (off by default), whatever the local veto says
#   fivenines_updater.sh --install-tarball FILE [--version X] [--no-service] [--lock-held]
#                                         install a tarball an installer verified
#
# User mode. The same script, installed by fivenines_setup_user.sh as
# <install dir>/fivenines_updater.sh beside the installation's start.sh,
# runs as the user who owns that installation (detect_user_mode: the
# directory it runs from holds a start.sh, and is that user's). There is no
# privilege boundary there (agent, files and updater are the user's), so
# the rules that keep root away from the agent account's files have nothing
# to guard; everything else is the same: one signed manifest, the
# high-water mark, the failed set, the journal and its reconcile, the
# health window and the rollback. Releases unpack to <install
# dir>/releases/<X.Y.Z>-<sha12>/, <install dir>/current is the launcher
# start.sh runs, the state is in <install dir>/updater (0700), the local
# veto in <install dir>/updater.conf, the lock is <install
# dir>/updater.lock. Nothing restarts a user agent and no timer starts this
# script: the agent starts it (detached, in a session of its own) when the
# server's request changes and at its start when a journal is open; the
# agent is stopped with stop.sh, its processes waited for by /proc (then
# killed), and started with start.sh. --loop does not run in user mode.

# Constants. Nothing here is read from the environment: a test changes them
# in a copy of this file, as it does the embedded key.
INSTALL_DIR=/opt/fivenines
RELEASES_DIR=/opt/fivenines/releases
LAUNCHER=/opt/fivenines/fivenines_agent
# Where the installers move the single binary of the oldest releases.
LEGACY_LAUNCHER=/opt/fivenines/fivenines_agent.legacy
ACTIVE_DIR=/usr/local/libexec/fivenines
ACTIVE_UPDATER=/usr/local/libexec/fivenines/fivenines_updater.sh
UPDATER_CONF=/etc/fivenines_updater.conf
STATE_DIR=/var/lib/fivenines-updater
AGENT_CONFIG_DIR=/etc/fivenines_agent
AGENT_USER=fivenines
# Ceph on Proxmox VE: the cluster's configuration, root:www-data 0640 in
# pmxcfs, of which the agent reads a copy (refresh_pve_ceph_conf).
PVE_CEPH_CONF=/etc/pve/ceph.conf
SYSTEMD_DIR=/etc/systemd/system
OPENRC_DIR=/etc/init.d
# Where OpenRC keeps a service's values: supervise-daemon writes the PID of
# the process it started last there (child_pid), and removes it when it stops.
OPENRC_VALUES=/run/openrc/options/fivenines-agent
R2_URL="https://releases.fivenines.io"
GITHUB_URL="https://github.com/Five-Nines-io/fivenines_agent/releases/download"
# Set by read_release_source alone, never by the environment.
SOURCE_READ=0
SERVER_REFUSED=0
SAFE_PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
# Health (open question 4): REQUIRED_TICKS completed ticks of the new
# version, then an acked metrics payload, within max(HEALTH_MIN, 3 intervals)
# of the new version's interval.
REQUIRED_TICKS=2
HEALTH_MIN=300
# The window's ceiling: a host collecting every 20 minutes or more is judged
# within an hour, on one tick and its send when two do not fit in it.
HEALTH_MAX=3600
# Room after the first tick for the second: two ticks fit the window when one
# interval and this margin (the start, the config fetch, a collection) do.
TICK_MARGIN=120
HEALTH_POLL=5
# Two looks further apart than HEALTH_GAP, the pause between them included: the
# machine was suspended, or restored from a snapshot, and the agent did not run
# meanwhile. The window ends later by that time without the pause,
# HEALTH_GAPS_MAX times at most.
HEALTH_GAP=60
HEALTH_GAPS_MAX=3
# Answer-class failures with no success that roll back before the timeout.
ANSWER_FAILURES_MAX=3
# Processes of the new version that ended by themselves: a crash loop.
CRASH_PIDS_MAX=3
# A process of the service that ended before it reported anything crashed
# only when it did not last this long: one that waits for agent.lock
# (LOCK_WAIT, 120 s) or that systemd ends at its start timeout (300 s, 90 s
# under a unit that sets none) is slow.
CRASH_LIFE_MAX=60
# The longest start systemd leaves the agent: its unit's TimeoutStartSec, and
# RestartSec before it. A health window ends that much later at most when
# systemd was still starting the agent in it.
START_MAX=305
# The status of a run whose own release is installed, the last steps of its
# update alone unfinished (the installers say so).
INSTALLED_UNFINISHED=4
# A whole transaction's download budget (TimeoutStartSec=30min).
TXN_DEADLINE=1500
TARBALL_CAP=524288000
# Free space (KB) a download needs where it lands, checked before it starts;
# the download itself is capped at what is free there less DOWNLOAD_SPARE_KB.
DOWNLOAD_ROOM_KB=307200
DOWNLOAD_SPARE_KB=51200
# Free space (KB) and inodes a switch needs in each directory it writes in
# (room_for_switch), read before anything live changes: what the agent writes
# while it is judged (progress and acked, its log or the journal's next 8 MB
# or two), and what a rollback writes (this script's journal and records).
SWITCH_ROOM_KB=20480
SWITCH_ROOM_INODES=100
# Below these, a record that could not be written is the full disk's doing.
RECORD_ROOM_KB=64
RECORD_ROOM_INODES=8
# Switches to one version that each ended on a full disk, although the room
# was there before: the version is then set aside (set_aside_for_disk), so a
# release that fills the disk itself is tried after DISK_RETRY (a day), then
# twice as long each time, up to DISK_RETRY_MAX (16 days).
DISK_TRIES_MAX=5
DISK_RETRY=86400
DISK_RETRY_MAX=1382400
SMALL_CAP=65536
# A new retry nonce does not wait, at most once an hour; a signature, hash or
# VERSION refusal is retried after an hour; a failed download after a
# doubling backoff from 5 minutes, at most 6 hours.
RETRY_INTERVAL=3600
REFUSAL_BACKOFF=3600
DOWNLOAD_BACKOFF_MIN=300
DOWNLOAD_BACKOFF_MAX=21600
# A services directory that takes no file can stay so for months, and each try
# downloads the release: tried after an hour, then twice as long each time, up
# to this.
UNIT_BACKOFF_MAX=86400
# How long a service that is stopping is waited for: systemd kills it after 90
# seconds, unless its unit says otherwise.
STOP_WAIT=120
# The daily read of the latest release's MIN_VERSION (--min-version-refresh
# on): once a day, a failed one tried again after an hour, each of its two
# steps (the latest version, then that release's manifest) cut at a minute.
MIN_VERSION_PERIOD=86400
MIN_VERSION_RETRY=3600
MIN_VERSION_DEADLINE=60
LOOP_SLEEP=60
LOOP_PERIOD=3600
# After a boot, the loop's first run waits this long, as the systemd timer's
# does (OnBootSec=5min): a request left on disk is then no longer run before
# the agent, started at the same time, had the server's answer about it.
LOOP_BOOT_WAIT=300
SMOKE_TIMEOUT=120
# User mode: how long a stopped agent may take to exit before it is killed,
# and how long a health window waits once no agent of the installation runs
# (nothing restarts one: it crashed).
USER_STOP_WAIT=60
USER_GONE_GRACE=20
# The marker file of the directories the user updater makes (claim_user_dir).
USER_DIR_MARKER=".fivenines-updater"

# The PATH the caller ran this with: in user mode, start.sh starts the agent
# with it (the user's own tools: the agent finds docker, smartctl... as
# before the update). Root's runs never use it.
INHERITED_PATH="${PATH:-}"
# And its TMPDIR, set or not: a user run points TMPDIR at its state
# directory (prepare_user), which the agent start.sh starts must not inherit
# (its temporary files would land where this script sweeps old tmp.*).
INHERITED_TMPDIR="${TMPDIR:-}"
INHERITED_TMPDIR_SET="${TMPDIR+set}"
PATH="$SAFE_PATH"
export PATH
umask 022
USER_MODE=0
OWNER_UID=0
# Set once this run's own switch restarted the service (await_health).
SW_RESTARTED=""
# When this run opened a health window (start_health_window), until it is waited
# for.
HW_LOOK=""
# Set while the services directory takes no file, on a disk that has room
# (prepare_way_back).
SW_UNIT_REFUSED=""
# The records this run already said it could not write (say_not_written).
NOT_WRITTEN=""

# ---------------------------------------------------------------------------
# Output. The shared helpers below print through print_*.

log() {
    printf '%s fivenines-updater: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1"
}

print_success() {
    log "$1"
}

print_warning() {
    log "warning: $1"
}

print_error() {
    log "error: $1"
}

# ---------------------------------------------------------------------------
# Shared with the installers (fivenines_common.sh), kept identical by
# ci/build-scripts.sh.

detect_libc() {
    # Check ldd first - if it explicitly reports glibc or musl, trust that
    LDD_OUTPUT=$(ldd --version 2>&1 || true)
    if printf '%s' "$LDD_OUTPUT" | grep -qi glibc; then
        echo "glibc"
    elif printf '%s' "$LDD_OUTPUT" | grep -qi musl; then
        echo "musl"
    elif [ -f "/lib/ld-musl-x86_64.so.1" ] || [ -f "/lib/ld-musl-aarch64.so.1" ]; then
        echo "musl"
    else
        echo "glibc"
    fi
}

select_agent_binary() {
    CURRENT_ARCH=$(uname -m)
    LIBC_TYPE=$(detect_libc)
    BINARY_NAME=""
    case "$CURRENT_ARCH" in
        x86_64)
            agent_arch="amd64"
            ;;
        aarch64)
            agent_arch="arm64"
            ;;
        *)
            print_error "Unsupported architecture: $CURRENT_ARCH"
            print_error "Agent binaries are published for x86_64 and aarch64 (64-bit ARM) only."
            return 1
            ;;
    esac
    # uname -m names the KERNEL, not the userland the agent has to run in.
    # 32-bit Raspberry Pi OS on a Pi 4 or 5 boots a 64-bit kernel by default,
    # so it reports aarch64 and would be handed a build it has no loader for.
    # getconf LONG_BIT is the userland's word size. Only an explicit 32
    # refuses: a host with no getconf is not guessed at.
    if [ "$(getconf LONG_BIT 2>/dev/null)" = "32" ]; then
        print_error "Unsupported system: 32-bit userland on a 64-bit $CURRENT_ARCH kernel"
        print_error "Agent binaries are published for 64-bit x86_64 and aarch64 systems only."
        return 1
    fi
    if [ "$LIBC_TYPE" = "musl" ]; then
        BINARY_NAME="fivenines-agent-alpine-${agent_arch}"
    else
        BINARY_NAME="fivenines-agent-linux-${agent_arch}"
    fi
    print_success "Detected architecture: $CURRENT_ARCH, libc: $LIBC_TYPE ($BINARY_NAME)"
    # Explicit: the status is the verdict on the host, never whether that line
    # could be written (a closed or full stdout would otherwise refuse here).
    return 0
}

make_work_dir() {
    dir=$(mktemp -d 2>/dev/null) || return 1
    [ -d "$dir" ] || return 1
    chmod 700 "$dir" 2>/dev/null || true
    printf '%s' "$dir"
}

compute_sha256() {
    file="$1"

    if command -v sha256sum > /dev/null 2>&1; then
        sha256sum "$file" 2>/dev/null | cut -d' ' -f1
    elif command -v shasum > /dev/null 2>&1; then
        shasum -a 256 "$file" 2>/dev/null | cut -d' ' -f1
    elif command -v openssl > /dev/null 2>&1; then
        # "SHA256(file)= <hex>" on every OpenSSL back to 1.0.2 (CentOS 7).
        openssl dgst -sha256 "$file" 2>/dev/null | sed 's/^.*= *//'
    fi
}

sha256_from_sums() {
    sums_file="$1"
    wanted="$2"

    awk -v want="$wanted" '
        $2 == want || $2 == "*" want { print $1; found = 1; exit }
        END { exit !found }
    ' "$sums_file" 2>/dev/null
}

verify_sha256() {
    file="$1"
    expected=$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')
    label="$3"

    actual=$(compute_sha256 "$file" | tr '[:upper:]' '[:lower:]')

    if [ -z "$actual" ]; then
        print_error "Cannot verify ${label}: this host has no sha256sum, shasum or openssl."
        print_error "Install coreutils and re-run, or see the README to override deliberately."
        return 1
    fi

    if [ "$actual" != "$expected" ]; then
        print_error "Checksum mismatch for ${label}"
        print_error "  expected: ${expected}"
        print_error "  actual:   ${actual}"
        return 1
    fi

    print_success "Verified ${label} (sha256 ${actual})"
    return 0
}

release_signing_pubkey() {
    cat <<'PUBKEY'
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEYEeNw0yIcXeLpQifrLGT7iU02K9R
36O9k+TrWYiVYF2xyCrykF3qFkwOOAl+gbFmi6c/9oFsMFcuinr8p9UJtw==
-----END PUBLIC KEY-----
PUBKEY
}

verify_sums_signature() {
    sums_file="$1"
    sig_file="$2"

    pubkey=$(release_signing_pubkey)
    if [ -z "$pubkey" ]; then
        return 2
    fi

    if ! command -v openssl > /dev/null 2>&1; then
        print_warning "No openssl on this host: the release signature cannot be checked."
        return 3
    fi

    if [ ! -s "$sig_file" ]; then
        print_error "SHA256SUMS.sig is missing or empty: this release should carry a signature."
        return 1
    fi

    pubkey_file="${sums_file}.pub"
    printf '%s\n' "$pubkey" > "$pubkey_file"

    if openssl dgst -sha256 -verify "$pubkey_file" -signature "$sig_file" "$sums_file" > /dev/null 2>&1; then
        rm -f "$pubkey_file"
        print_success "Release signature verified against the embedded public key."
        return 0
    fi

    rm -f "$pubkey_file"
    print_error "Release signature does NOT verify against the embedded public key."
    print_error "Someone may be serving you artifacts that fivenines.io did not publish."
    return 1
}

is_release_version() {
    case "$1" in
        "" | *[!0-9.]* | .* | *. | *..*) return 1 ;;
    esac
    [ "$(printf '%s' "$1" | tr -cd '.' | wc -c | tr -d ' ')" -eq 2 ]
}

release_version_older() {
    rvo_a="$1"
    rvo_b="$2"
    for rvo_i in 1 2 3; do
        rvo_x=$(printf '%s' "$rvo_a" | cut -d. -f"$rvo_i")
        rvo_y=$(printf '%s' "$rvo_b" | cut -d. -f"$rvo_i")
        # Leading zeros are decimal here, never octal.
        rvo_x=$(printf '%s' "$rvo_x" | sed 's/^0*//')
        rvo_y=$(printf '%s' "$rvo_y" | sed 's/^0*//')
        if [ "${rvo_x:-0}" -lt "${rvo_y:-0}" ]; then
            return 0
        fi
        if [ "${rvo_x:-0}" -gt "${rvo_y:-0}" ]; then
            return 1
        fi
    done
    return 1
}

# ---------------------------------------------------------------------------
# A server of your own (--server, --ca-file): an agent that reports to a
# Fivenines on the customer's own machine. Everything then comes from that
# server and nothing from fivenines.io nor GitHub. Without --server, and on a
# host none was ever recorded for, SERVER_URL is empty and none of this runs.

# The address $1 as https://host[:port] (http:// for this machine only), or 1
# when it is not one. What it accepts is a strict part of what the agent
# reads in API_URL (parse_address in server_address.py; a test compares the
# two), so no installer writes an address the agent refuses: a name, an IPv4
# address, an IPv6 one (in brackets before a port), a port. An international
# name goes in its xn-- form.
server_url() {
    printf '%s\n' "$1" | LC_ALL=C awk '
        function fail() { failed = 1; exit 1 }
        function ipv4(h,    part, n, i) {
            n = split(h, part, ".")
            if (n != 4) return 0
            for (i = 1; i <= 4; i++)
                if (part[i] !~ /^(0|[1-9][0-9]?[0-9]?)$/ || part[i] + 0 > 255) return 0
            return 1
        }
        function groups(s,    part, n, i) {
            if (s == "") return 0
            n = split(s, part, ":")
            for (i = 1; i <= n; i++)
                if (part[i] !~ /^[0-9a-f][0-9a-f]?[0-9a-f]?[0-9a-f]?$/) return 99
            return n
        }
        function ipv6(h,    i) {
            i = index(h, "::")
            if (i == 0) return groups(h) == 8
            return groups(substr(h, 1, i - 1)) + groups(substr(h, i + 2)) <= 7
        }
        function name(h,    part, n, i) {
            if (h == "" || length(h) > 253) return 0
            n = split(h, part, ".")
            for (i = 1; i <= n; i++)
                if (length(part[i]) > 63 || part[i] !~ /^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?$/) return 0
            return part[n] !~ /^([0-9]+|0x[0-9a-f]*)$/
        }
        NR > 1 { fail() }
        {
            rest = tolower($0)
            if (length(rest) > 300) fail()
            scheme = ""
            if (index(rest, "https://") == 1) { scheme = "https"; rest = substr(rest, 9) }
            else if (index(rest, "http://") == 1) { scheme = "http"; rest = substr(rest, 8) }
            sub(/\/$/, "", rest)
            port = ""; has_port = 0; six = 0
            if (substr(rest, 1, 1) == "[") {
                i = index(rest, "]")
                if (i == 0) fail()
                host = substr(rest, 2, i - 2)
                rest = substr(rest, i + 1)
                if (rest != "") {
                    if (substr(rest, 1, 1) != ":") fail()
                    port = substr(rest, 2); has_port = 1
                }
                six = 1
            } else {
                host = rest
                i = index(rest, ":")
                if (i > 0 && index(substr(rest, i + 1), ":") > 0) six = 1
                else if (i > 0) { host = substr(rest, 1, i - 1); port = substr(rest, i + 1); has_port = 1 }
            }
            loopback = 0
            if (six) {
                if (!ipv6(host)) fail()
                loopback = (host == "::1")
            } else if (ipv4(host)) loopback = (host ~ /^127\./)
            else {
                sub(/\.$/, "", host)
                if (!name(host)) fail()
                loopback = (host == "localhost")
            }
            if (scheme == "") scheme = (host == "localhost") ? "http" : "https"
            if (scheme == "http" && !loopback) fail()
            if (has_port) {
                if (port !~ /^[0-9][0-9]?[0-9]?[0-9]?[0-9]?$/ || port + 0 < 1 || port + 0 > 65535) fail()
                port += 0
            }
            if (six) host = "[" host "]"
            if (has_port && port != (scheme == "https" ? 443 : 80)) host = host ":" port
            answer = scheme "://" host
        }
        END { if (failed || answer == "") exit 1; print answer }'
}

# What the downloads check the server's certificate against with a
# certificate file ($1): the system's list and that file, in $2. curl
# replaces the system's list by the file it is given, so it gets both.
make_server_bundle() {
    # Not ": >": where that write fails, dash ends the whole script.
    true > "$2" || return 1
    for msb_list in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt \
        /etc/ssl/ca-bundle.pem /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem /etc/ssl/cert.pem; do
        if [ -f "$msb_list" ] && [ -r "$msb_list" ]; then
            cat "$msb_list" >> "$2" && echo "" >> "$2" || return 1
            break
        fi
    done
    cat "$1" >> "$2"
}

# What the server answers to a GET of $1, on stdout, checked against
# SERVER_BUNDLE when a certificate file was given. Straight to it: no proxy
# (the agent uses none), and a redirect is a failure, never the file. One
# exception: BusyBox's wget (Alpine with neither GNU wget nor curl) follows a
# redirect wherever it leads and has no option against it; what it brings back
# is checked against the release's signature all the same. There is no way to
# ask for less than a checked certificate: BusyBox's wget is used only with
# its helper that checks one (ssl_client, Alpine's).
# SERVER_GET_SECONDS, when set, bounds the whole request.
server_get() {
    # GNU Wget 1 alone: Wget2 (Fedora's wget) ends a refused redirect with
    # success and nothing on stdout.
    if command -v wget > /dev/null 2>&1 && wget --version 2> /dev/null | grep -q '^GNU Wget 1'; then
        set -- --check-certificate --no-proxy --max-redirect=0 -O - "$1"
        if [ -n "${SERVER_BUNDLE:-}" ]; then
            set -- --ca-certificate="$SERVER_BUNDLE" "$@"
        fi
        set -- wget -nv -T 15 -t 2 "$@"
    elif command -v curl > /dev/null 2>&1; then
        # -q first: no ~/.curlrc, which could hold "insecure". -L with no
        # redirect allowed: without it, curl gives the page of a redirect as
        # if it were the file, and succeeds.
        set -- --noproxy '*' "$1"
        if [ -n "${SERVER_BUNDLE:-}" ]; then
            set -- --cacert "$SERVER_BUNDLE" "$@"
        fi
        set -- curl -q -fsS -L --max-redirs 0 --connect-timeout 15 --speed-limit 1 --speed-time 30 "$@"
    elif command -v wget > /dev/null 2>&1 && command -v ssl_client > /dev/null 2>&1; then
        set -- wget -q -T 15 -Y off -O - "$1"
        if [ -n "${SERVER_BUNDLE:-}" ]; then
            set -- env SSL_CERT_FILE="$SERVER_BUNDLE" "$@"
        fi
    else
        echo "neither GNU wget (1.x) nor curl is installed here" >&2
        return 1
    fi
    if [ -n "${SERVER_GET_SECONDS:-}" ]; then
        set -- timeout "$SERVER_GET_SECONDS" "$@"
    fi
    "$@"
}

# The server recorded in the updater's configuration $1, for the runs that
# get no --server (an update, a move, the updater): sets SERVER_URL and
# SERVER_CA_SOURCE. 1: none is, this host uses fivenines.io. 2: one is that
# cannot be used, or nothing tells (the file is there and cannot be read), and
# the run must stop: never fivenines.io's mirrors in its place. $2: the only account that may have written the file (0 for a system
# installation), or any for UNRAID's flash drive, which has no owners.
read_server_record() {
    if [ ! -e "$1" ] && [ ! -L "$1" ]; then
        return 1
    fi
    [ -f "$1" ] && [ -r "$1" ] || return 2
    rsr_rc=0
    grep -q '^server=' "$1" 2> /dev/null || rsr_rc=$?
    case "$rsr_rc" in
        0) ;;
        1) return 1 ;;
        *) return 2 ;;
    esac
    if [ "$2" != "any" ]; then
        # stat, not find: some minimal images have no findutils. A link
        # reads as mode 777.
        case "$(stat -c '%u %a' "$1" 2> /dev/null)" in
            "$2 "*[2367]? | "$2 "*[2367]) return 2 ;;
            "$2 "*) ;;
            *) return 2 ;;
        esac
    fi
    rsr_url=$(sed -n 's/^server=//p' "$1" | head -n 1)
    rsr_ca=$(sed -n 's/^ca_file=//p' "$1" | head -n 1)
    [ -n "$rsr_url" ] && [ "$(server_url "$rsr_url")" = "$rsr_url" ] || return 2
    case "$rsr_ca" in
        "") ;;
        /*) [ -f "$rsr_ca" ] && [ -r "$rsr_ca" ] || return 2 ;;
        *) return 2 ;;
    esac
    SERVER_URL="$rsr_url"
    SERVER_CA_SOURCE="$rsr_ca"
}

# End of the shared functions of a server of your own.

root_only_path() {
    [ -n "$(find "$1" -prune -user 0 ! -perm -020 ! -perm -002 2>/dev/null)" ]
}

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

# Can only root change the release of the program $1? Its directory and all above,
# every link on the way to it, then each file beside it: root's program loads them.
release_is_roots() {
    root_only_chain "$1" || return 1
    rir_program=$(readlink -f "$1") && [ -f "$rir_program" ] || return 1
    rir_other=$(find "${rir_program%/*}" \( ! -user 0 -o ! -type l \( -perm -020 -o -perm -002 \) \) -print 2> /dev/null) \
        && [ -z "$rir_other" ]
}

setup_lock_script() {
    # Quoted, never a here-document: bash before 5.1 writes one to a file
    # first, and prints nothing on a full disk.
    # shellcheck disable=SC2016
    printf '%s\n' 'lock_path=/etc/fivenines_setup.lock
if [ -d /run ]; then
    lock_path=/run/fivenines_setup.lock
fi
# A directory there would take the link inside it (ln -s DIR), and every run
# would believe it held the lock.
if [ -d "$lock_path" ] && [ ! -L "$lock_path" ]; then
    printf "unknown %s\n" "$lock_path"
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
    printf "%s %s\n" "${lock_pid:-unknown}" "$lock_path"
    exit 1
done
# Made by this run, not inside a directory that appeared meanwhile.
if [ "$(readlink "$lock_path" 2> /dev/null)" != "$1" ]; then
    if [ -L "$lock_path/$1" ]; then
        rm -f "$lock_path/$1"
    fi
    printf "unknown %s\n" "$lock_path"
    exit 1
fi
printf "%s\n" "$lock_path"'
}

# Ceph on Proxmox VE (fivenines_server#3011): the copy of the cluster's
# client settings the agent reads, written as root into its config directory.
# Identical to fivenines_common.sh's (ci/build-scripts.sh), which the two
# system installers carry too; called by refresh_pve_ceph_conf only.

write_pve_ceph_conf() {
    pcc_src="$1"
    pcc_dir="$2"
    pcc_owner="$3"
    pcc_dest="${pcc_dir}/pve_ceph.conf"
    pcc_marker="# fivenines agent: the Ceph client settings of /etc/pve/ceph.conf, rewritten by every install and update."
    pcc_tmp="${pcc_dir}/.pve_ceph.conf.new"
    pcc_srcdir=$(dirname "$pcc_src")
    # Listed by its parent even where a stat of it fails (ENOTCONN): a
    # directory read of /etc, never of pmxcfs.
    pcc_listed=0
    for pcc_entry in "$(dirname "$pcc_srcdir")"/* "$(dirname "$pcc_srcdir")"/.*; do
        if [ "$pcc_entry" = "$pcc_srcdir" ]; then
            pcc_listed=1
        fi
    done
    # A pmxcfs that is up but deadlocked never answers a stat or a read, and
    # the update calls this with the agent stopped: asked first in a child
    # that marks its answer (an error is one, a command a signal ended is
    # not) in a directory of root's, abandoned when it has
    # not answered in 10 seconds (a lookup queued behind the deadlock sleeps
    # uninterruptibly, which no signal ends, so neither would a wait). It is
    # neither killed nor waited for then, and its directory stays: removed,
    # another account could put a link where the probe writes as root. No
    # directory for the probe (a full disk) is no answer either: a read
    # without it could wait forever.
    if [ "$pcc_listed" = "1" ]; then
        if ! pcc_flag=$(mktemp -d 2> /dev/null); then
            print_warning "No directory could be made to ask ${pcc_srcdir} in: the copy of the Proxmox VE Ceph configuration was left as it is."
            return 0
        fi
        sh -c 'ls -a "$1" > /dev/null 2>&1; [ "$?" -lt 128 ] || exit 1; if [ -f "$2" ]; then cat -- "$2" > /dev/null 2>&1; [ "$?" -lt 128 ] || exit 1; fi; : > "$3/done"' \
            sh "$pcc_srcdir" "$pcc_src" "$pcc_flag" > /dev/null 2>&1 &
        pcc_probe=$!
        pcc_tenths=0
        while [ ! -e "${pcc_flag}/done" ]; do
            if [ "$pcc_tenths" -ge 100 ]; then
                print_warning "${pcc_srcdir} did not answer in 10 seconds (is pve-cluster hung?): the copy of the Proxmox VE Ceph configuration was left as it is."
                return 0
            fi
            if sleep 0.2 2> /dev/null; then
                pcc_tenths=$((pcc_tenths + 2))
            else
                sleep 1
                pcc_tenths=$((pcc_tenths + 10))
            fi
        done
        wait "$pcc_probe" 2> /dev/null
        rm -rf "$pcc_flag"
    fi
    if [ ! -e "$pcc_src" ] && [ ! -e "$pcc_dest" ] && [ ! -L "$pcc_dest" ]; then
        return 0
    fi
    if [ -L "$pcc_dir" ] || [ ! -d "$pcc_dir" ]; then
        print_warning "${pcc_dir} is not a directory: no copy of the Proxmox VE Ceph configuration was written."
        return 0
    fi
    # The source is read before the directory is made root's: a read that
    # hangs on pmxcfs, then an interrupt, would otherwise leave the agent's
    # directory root-only.
    pcc_body=""
    if [ -e "$pcc_src" ]; then
        pcc_state="write"
    elif [ -e "${pcc_srcdir}/.version" ] || [ "$pcc_listed" = "0" ]; then
        # pmxcfs serves .version: the cluster file system is up and has no
        # ceph.conf, or the directory itself is gone (no longer a PVE node).
        pcc_state="gone"
    else
        # The empty mount point (pve-cluster stopped), or a stat that fails
        # with ENOTCONN after a crash: nothing tells whether Ceph is still
        # configured.
        pcc_state="unmounted"
    fi
    if [ "$pcc_state" = "write" ]; then
        if [ ! -f "$pcc_src" ] || [ ! -r "$pcc_src" ]; then
            pcc_state="unreadable"
        elif pcc_body=$(awk '
            function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t\r]+$/, "", s); return s }
            # A quoted value is kept with its quotes; an unquoted one ends at a
            # comment (# or ;), as ceph reads it.
            function value_of(v,   q, c) {
                v = trim(v)
                q = substr(v, 1, 1)
                if (q == "\"" || q == "\047") {
                    c = index(substr(v, 2), q)
                    return c ? substr(v, 1, c + 1) : ""
                }
                c = match(v, /[#;]/)
                if (c) v = substr(v, 1, c - 1)
                return trim(v)
            }
            BEGIN {
                n = split("fsid mon_host mon_dns_srv_name auth_client_required auth_cluster_required auth_service_required auth_supported ms_bind_ipv4 ms_bind_ipv6 ms_bind_msgr1 ms_bind_msgr2 ms_client_mode ms_cluster_mode ms_service_mode ms_mon_client_mode ms_mon_cluster_mode ms_mon_service_mode", w, " ")
                for (i = 1; i <= n; i++) keep[w[i]] = 1
            }
            {
                line = $0
                while (line ~ /\\$/ && (getline more) > 0) line = substr(line, 1, length(line) - 1) more
                line = trim(line)
                if (line == "" || line ~ /^[#;]/) next
                if (substr(line, 1, 1) == "[") {
                    c = index(line, "]")
                    sec = c ? trim(substr(line, 2, c - 2)) : ""
                    next
                }
                c = index(line, "=")
                if (!c) next
                # ceph reads a space in a key as an underscore (PVE 5 wrote
                # "mon addr"), and a dash too.
                key = trim(substr(line, 1, c - 1))
                gsub(/[ \t-]+/, "_", key)
                val = value_of(substr(line, c + 1))
                if (val == "" || val == "\"\"" || val == "\047\047") next
                if (sec == "global" && (key in keep)) {
                    g[++ng] = key " = " val
                    if (key == "mon_host" || key == "mon_dns_srv_name") mons = 1
                } else if (sec ~ /^mon\.[A-Za-z0-9_.-]+$/ && key == "mon_addr") {
                    if (!(sec in seen)) { seen[sec] = 1; order[++nm] = sec }
                    addr[sec] = val
                    mons = 1
                }
            }
            END {
                if (!mons) exit 3
                print "# Written as root from /etc/pve/ceph.conf, which only root and www-data"
                print "# can read: what a client needs (no keyring path, no other setting)."
                print "# After a change of monitors, run the agent update again."
                print "[global]"
                for (i = 1; i <= ng; i++) print "\t" g[i]
                for (i = 1; i <= nm; i++) printf "[%s]\n\tmon_addr = %s\n", order[i], addr[order[i]]
            }' "$pcc_src"); then
            :
        elif [ "$?" = "3" ]; then
            pcc_state="nomon"
        else
            # A read that failed half-way (EIO on pmxcfs).
            pcc_state="unreadable"
        fi
    fi
    # From here the directory is root's until it is given back: in a subshell
    # that ignores INT, TERM and HUP, so an interrupt (the installer's trap
    # runs once the subshell has returned) never leaves it root-only, and
    # PIPE, so a closed output does not either.
    (
        trap '' INT TERM HUP PIPE
        if ! chown 0:0 "$pcc_dir" || ! chmod 700 "$pcc_dir"; then
            print_warning "Could not make ${pcc_dir} root-only: no copy of the Proxmox VE Ceph configuration was written."
            if ! chown "${pcc_owner}:${pcc_owner}" "$pcc_dir" || ! chmod 750 "$pcc_dir"; then
                print_error "Could not give ${pcc_dir} back to the ${pcc_owner} account."
                exit 1
            fi
            exit 0
        fi
        pcc_ours=1
        if [ -L "$pcc_dest" ] || { [ -e "$pcc_dest" ] && [ ! -f "$pcc_dest" ]; }; then
            pcc_ours=0
        elif [ -f "$pcc_dest" ] && [ "$(head -c 200 "$pcc_dest" | head -n 1)" != "$pcc_marker" ]; then
            pcc_ours=0
        fi
        if [ "$pcc_ours" = "0" ]; then
            print_warning "${pcc_dest} was not written by this installer: left as it is."
        elif [ "$pcc_state" = "gone" ]; then
            if rm -f "$pcc_dest"; then
                print_success "Removed ${pcc_dest}: this node has no Ceph configuration any more."
            fi
        elif [ "$pcc_state" = "unmounted" ]; then
            print_warning "${pcc_srcdir} is not mounted (is pve-cluster running?): ${pcc_dest} was left as it is."
        elif [ "$pcc_state" = "unreadable" ]; then
            print_warning "${pcc_src} cannot be read: no copy of the Proxmox VE Ceph configuration was written."
        elif [ "$pcc_state" = "nomon" ]; then
            print_warning "${pcc_src} names no monitor: no copy of the Proxmox VE Ceph configuration was written."
        elif ! rm -f "$pcc_tmp" \
            || ! (set -C && umask 077 && printf '%s\n%s\n' "$pcc_marker" "$pcc_body" > "$pcc_tmp") \
            || ! chown "${pcc_owner}:${pcc_owner}" "$pcc_tmp" || ! chmod 600 "$pcc_tmp" \
            || ! mv -f "$pcc_tmp" "$pcc_dest"; then
            # The last copy, if any, stays: it is replaced only by a finished one.
            rm -f "$pcc_tmp"
            print_warning "Could not write ${pcc_dest}: the Proxmox VE Ceph configuration was not refreshed."
        else
            print_success "Wrote ${pcc_dest}: the Ceph monitors of this Proxmox VE node, for the agent."
        fi
        if ! chown "${pcc_owner}:${pcc_owner}" "$pcc_dir" || ! chmod 750 "$pcc_dir"; then
            print_error "Could not give ${pcc_dir} back to the ${pcc_owner} account."
            exit 1
        fi
        exit 0
    )
}

# ---------------------------------------------------------------------------
# Grammars. Every value read from a file the agent writes, from a mirror or
# from the command line is checked against one of these before use.

valid_version() {
    case "$1" in
        "" | *[!0-9.]*) return 1 ;;
    esac
    printf '%s\n' "$1" | grep -Eqx '(0|[1-9][0-9]{0,3})(\.(0|[1-9][0-9]{0,3})){2}'
}

valid_nonce() {
    case "$1" in
        "" | *[!A-Za-z0-9:._-]*) return 1 ;;
    esac
    [ "${#1}" -le 64 ]
}

# At most 15 digits: more room, in KB, than any file system has free, and no
# overflow once in bytes.
valid_uint() {
    case "$1" in
        "" | *[!0-9]*) return 1 ;;
    esac
    [ "${#1}" -le 15 ]
}

# A release directory: <version>-<first 12 hex digits of the tarball's
# SHA-256>, so a second build of one version (a pre-release, a re-run of the
# installer) never lands on the live tree.
valid_release_dir() {
    case "$1" in
        *-*) ;;
        *) return 1 ;;
    esac
    vrd_hash=${1#*-}
    case "$vrd_hash" in
        "" | *[!0-9a-f]*) return 1 ;;
    esac
    [ "${#vrd_hash}" -eq 12 ] && valid_version "${1%%-*}"
}

version_of_dir() {
    printf '%s' "${1%%-*}"
}

# Is $1 newer than $2? (both valid_version)
version_newer() {
    release_version_older "$2" "$1"
}

now() {
    date +%s
}

# ---------------------------------------------------------------------------
# State. Files in STATE_DIR, root's: each replaced through a temp file of its
# own in the same directory, fsync'd (sync: the portable spelling) before and
# after the rename, so a crash leaves the old content or the new, never half.

state_write() {
    sw_tmp=$(mktemp "${STATE_DIR}/.${1}.XXXXXX") || {
        say_not_written "$1"
        return 1
    }
    if ! printf '%s' "$3" > "$sw_tmp" || ! chmod "$2" "$sw_tmp"; then
        rm -f "$sw_tmp"
        say_not_written "$1"
        return 1
    fi
    if [ "${4:-}" = "group" ] && [ "$USER_MODE" != "1" ]; then
        chgrp "$AGENT_GID" "$sw_tmp" 2> /dev/null || true
    fi
    sync
    if ! mv -f "$sw_tmp" "${STATE_DIR}/${1}"; then
        rm -f "$sw_tmp"
        say_not_written "$1"
        return 1
    fi
    sync
}

# Say why record $1 could not be written, once per run for each: no room left,
# or something about that file alone, which the messages of the commands above
# it name.
say_not_written() {
    case " $NOT_WRITTEN " in
        *" $1 "*) return 0 ;;
    esac
    NOT_WRITTEN="${NOT_WRITTEN} ${1}"
    snw_free=$(df -Pk "$STATE_DIR" 2> /dev/null | awk 'NR == 2 { print $4 }')
    snw_nodes=$(LC_ALL=C stat -f -c '%c %d' "$STATE_DIR" 2> /dev/null)
    if valid_uint "$snw_free" && [ "$snw_free" -lt "$RECORD_ROOM_KB" ]; then
        log "could not write ${STATE_DIR}/${1}: the disk is full (${snw_free} KB free). Make room there"
    elif valid_uint "${snw_nodes%% *}" && [ "${snw_nodes%% *}" -gt 0 ] \
        && valid_uint "${snw_nodes##* }" && [ "${snw_nodes##* }" -lt "$RECORD_ROOM_INODES" ]; then
        log "could not write ${STATE_DIR}/${1}: the disk has no inode left (${snw_nodes##* } free). Remove files there"
    else
        log "could not write ${STATE_DIR}/${1}, with ${snw_free:-an unknown number of} KB free: something else holds this file (see above)"
    fi
}

# The value of KEY in a key=value file of root's (the first one).
kv() {
    sed -n "s/^${2}=//p" "$1" 2> /dev/null | head -n 1
}

# The value of KEY in key=value text (the first one).
kv_text() {
    printf '%s\n' "$1" | sed -n "s/^${2}=//p" | head -n 1
}

journal_load() {
    jf="${STATE_DIR}/journal"
    J_PHASE=$(kv "$jf" phase)
    J_TARGET=$(kv "$jf" target)
    J_DIR=$(kv "$jf" dir)
    J_FROM=$(kv "$jf" from)
    J_FROM_LINK=$(kv "$jf" from_link)
    J_UNIT_SAVED=$(kv "$jf" unit_saved)
    J_RETRY=$(kv "$jf" retry)
    J_MODE=$(kv "$jf" mode)
    J_BOOT=$(kv "$jf" boot_id)
    J_DEADLINE=$(kv "$jf" deadline_uptime)
    J_TIMEOUT=$(kv "$jf" timeout)
    J_FINISHED=$(kv "$jf" finished)
    J_RESULT=$(kv "$jf" result)
    J_REASON=$(kv "$jf" reason)
    J_SIGNED=$(kv "$jf" signed)
    J_TRIES=$(kv "$jf" tries)
    J_REOPENED=$(kv "$jf" reopened)
}

journal_save() {
    state_write journal 600 "phase=${J_PHASE}
target=${J_TARGET}
dir=${J_DIR}
from=${J_FROM}
from_link=${J_FROM_LINK}
unit_saved=${J_UNIT_SAVED}
retry=${J_RETRY}
mode=${J_MODE}
boot_id=${J_BOOT}
deadline_uptime=${J_DEADLINE}
timeout=${J_TIMEOUT}
finished=${J_FINISHED}
result=${J_RESULT}
reason=${J_REASON}
signed=${J_SIGNED}
tries=${J_TRIES}
reopened=${J_REOPENED}
"
}

# The last attempt, as the status file reports it.
last_record() {
    state_write last 600 "version=${1}
from=${2}
result=${3}
reason=${4}
at=$(now)
"
}

high_water() {
    hw=$(kv "${STATE_DIR}/high_water" version)
    if valid_version "$hw"; then
        printf '%s' "$hw"
    fi
}

raise_high_water() {
    rhw_now=$(high_water)
    if [ -z "$rhw_now" ] || version_newer "$1" "$rhw_now"; then
        state_write high_water 600 "version=${1}
"
    fi
}

# The oldest version the updaters still accept, as the releases read here
# stated it: the highest value seen, empty when none was recorded yet. Other
# programs read the file: its path, owner, mode and content are a contract
# (tests/fixtures/min_version_contract.json).
min_version() {
    mv_now=$(kv "${STATE_DIR}/min_version" version)
    if valid_version "$mv_now"; then
        printf '%s' "$mv_now"
    fi
}

raise_min_version() {
    rmv_now=$(min_version)
    if [ -z "$rmv_now" ] && [ -s "${STATE_DIR}/min_version" ]; then
        log "the record of the oldest accepted version cannot be read: it starts again at ${1}"
    fi
    if [ -z "$rmv_now" ] || version_newer "$1" "$rmv_now"; then
        state_write min_version 600 "version=${1}
"
    fi
}

below_min_version() {
    bmv_floor=$(min_version)
    [ -n "$bmv_floor" ] && version_newer "$bmv_floor" "$1"
}

# The floors set aside with records that were not root's alone
# (set_aside_foreign_state) and not answered yet, one path a line. The live
# release may state less than they did.
set_aside_floors() {
    find "$STATE_DIR" -mindepth 2 -path "${STATE_DIR}/set-aside.*" -name min_version -print 2> /dev/null
}

# Could one of them be above version $1? What it says proves nothing: a value
# above $1, or one that cannot be read, only asks for the latest release's
# (prove_floor). One in a directory that was set aside is not opened, and
# counts as one that cannot be read.
floor_unproven() {
    for fu_dir in "${STATE_DIR}/set-aside."*; do
        if [ -n "$(find "$fu_dir" -mindepth 2 -name min_version -print 2> /dev/null)" ]; then
            return 0
        fi
        fu_file="${fu_dir}/min_version"
        if [ ! -e "$fu_file" ] && [ ! -L "$fu_file" ]; then
            continue
        fi
        fu_value=""
        if [ ! -L "$fu_file" ] && [ -f "$fu_file" ]; then
            fu_size=$(wc -c < "$fu_file" 2> /dev/null | tr -d ' ')
            if valid_uint "$fu_size" && [ "$fu_size" -le 64 ]; then
                fu_value=$(kv "$fu_file" version)
            fi
        fi
        if ! valid_version "$fu_value" || version_newer "$fu_value" "$1"; then
            return 0
        fi
    done
    return 1
}

# The latest release's signed MIN_VERSION was read since: they ask nothing
# more: the directory root made for them is renamed, nothing in it is.
answer_set_aside_floors() {
    for asf_dir in "${STATE_DIR}/set-aside."*; do
        if [ -n "$(find "$asf_dir" -mindepth 1 -name min_version -print 2> /dev/null)" ]; then
            mv -f "$asf_dir" "${STATE_DIR}/set-aside-read.${asf_dir##*.}" 2> /dev/null || true
        fi
    done
}

# Raise the recorded floor to what the packages installed here state: the
# MIN_VERSION beside the active updater (the installers and finish_commit put
# it there), and the live release's own (an updater from before MIN_VERSION
# that installed this release placed the script alone; a user installation
# has only this one). Writes the file on the first run, 0.0.0 included. One
# that cannot be used changes nothing, and is said once, not at every run.
seed_min_version() {
    raise_min_version 0.0.0 || return 1
    smv_ignored=""
    smv_dir=$(release_dir_of "$(live_target)")
    if [ -n "$smv_dir" ]; then
        seed_min_version_from "${RELEASES_DIR}/${smv_dir}/${BINARY_NAME}/updater/MIN_VERSION" || return 1
    fi
    if [ "$USER_MODE" != "1" ]; then
        seed_min_version_from "${ACTIVE_DIR}/MIN_VERSION" || return 1
    fi
    if [ "$smv_ignored" = "$(cat "${STATE_DIR}/min_version_ignored" 2> /dev/null)" ]; then
        return 0
    fi
    if [ -z "$smv_ignored" ]; then
        rm -f "${STATE_DIR}/min_version_ignored"
        return 0
    fi
    log "ignored, not a MIN_VERSION file of this installation's (path, inode, time, size): ${smv_ignored}"
    state_write min_version_ignored 600 "$smv_ignored"
}

# Raise the floor to MIN_VERSION file $1's value, when there is one: a
# regular file, root's alone (the user's in user mode), holding one version.
seed_min_version_from() {
    if [ ! -e "$1" ] && [ ! -L "$1" ]; then
        return 0
    fi
    smf_value=""
    if [ ! -L "$1" ] && [ -f "$1" ]; then
        if [ "$USER_MODE" = "1" ]; then
            owner_only_path "$1" && smf_value=$(read_min_version_file "$1")
        else
            root_only_chain "$1" && smf_value=$(read_min_version_file "$1")
        fi
    fi
    if valid_version "$smf_value"; then
        raise_min_version "$smf_value"
        return
    fi
    smv_ignored="${smv_ignored:+$smv_ignored, }${1} $(LC_ALL=C stat -c '%i %Y %s' "$1" 2> /dev/null)"
}

# The content of a MIN_VERSION file of at most 64 bytes: one version and
# nothing else (a second line stays in the value, which valid_version then
# refuses). A larger one reads empty.
read_min_version_file() {
    rmf_size=$(wc -c < "$1" 2> /dev/null | tr -d ' ')
    if valid_uint "$rmf_size" && [ "$rmf_size" -le 64 ]; then
        tr -d '\r' < "$1" 2> /dev/null
    fi
}

# Release directories committed healthy here, oldest first.
committed_dirs() {
    if [ -f "${STATE_DIR}/committed" ]; then
        while IFS= read -r cd_line; do
            if valid_release_dir "$cd_line"; then
                printf '%s\n' "$cd_line"
            fi
        done < "${STATE_DIR}/committed"
    fi
}

# Was release dir $1 committed here? The list is read whole: a grep -q would
# end at the name, and the shell then write that its output failed.
is_committed() {
    for ic_dir in $(committed_dirs); do
        if [ "$ic_dir" = "$1" ]; then
            return 0
        fi
    done
    return 1
}

mark_committed() {
    mc_list=$(committed_dirs | grep -vxF -- "$1")
    state_write committed 600 "$(printf '%s\n%s\n' "$mc_list" "$1" | sed '/^$/d')
"
}

# The newest committed directory of version $1 still on disk.
committed_dir_of() {
    committed_dirs | while IFS= read -r cdo; do
        if [ "$(version_of_dir "$cdo")" = "$1" ] && [ -d "${RELEASES_DIR}/${cdo}" ] \
            && [ ! -L "${RELEASES_DIR}/${cdo}" ] \
            && [ -z "$(find "${RELEASES_DIR}/${cdo}" ! -user "$OWNER_UID" -print 2> /dev/null | head -n 1)" ]; then
            printf '%s\n' "$cdo"
        fi
    done | tail -n 1
}

# Lines "<version> <fields...>" of a state file, matched on the first field
# as a string (a version's dots are no regex here).
field_of() {
    awk -v v="$2" -v f="$3" '$1 == v { print $f; exit }' "${STATE_DIR}/${1}" 2> /dev/null
}

# The state file $1 without the line of version $2, then $3 appended.
replace_line() {
    rl_list=$(awk -v v="$2" '$1 != v && $0 != ""' "${STATE_DIR}/${1}" 2> /dev/null)
    if [ -n "$3" ]; then
        rl_list=$(printf '%s\n%s\n' "$rl_list" "$3" | sed '/^$/d')
    fi
    state_write "$1" 600 "${rl_list:+${rl_list}
}"
}

is_failed() {
    [ -n "$(field_of failed "$1" 1)" ]
}

# Failed here, and no retry taken up since (take_up_retry).
is_held() {
    is_failed "$1" && [ -z "$(field_of failed "$1" 3)" ]
}

failed_nonce() {
    field_of failed "$1" 2
}

# A version that failed here, with the retry nonce current when it did, else
# the last one seen ("-" for none): refused until another nonce arrives.
mark_failed() {
    mf_nonce=${2:-$(kv "${STATE_DIR}/retry_seen" nonce)}
    replace_line failed "$1" "$1 ${mf_nonce:--}"
}

clear_failed() {
    replace_line failed "$1" ""
}

# A retry of version $1 is taken up: tried as often as it takes to reach its
# switch, and still failed here until that switch is committed.
take_up_retry() {
    if is_failed "$1"; then
        replace_line failed "$1" "$1 $(failed_nonce "$1") retried"
    fi
}

# The retries of any version but $1, no longer asked for: held again, until
# another nonce arrives.
end_retries() {
    er_versions=$(awk -v v="$1" '$1 != v && $3 != "" { print $1 }' "${STATE_DIR}/failed" 2> /dev/null)
    for er_version in $er_versions; do
        mark_failed "$er_version" "" || true
    done
}

# Retry backoff per version: "<version> <until> <count>".
backoff_until() {
    field_of backoff "$1" 2
}

backoff_count() {
    field_of backoff "$1" 3
}

set_backoff() {
    replace_line backoff "$1" "$1 $(($(now) + $2)) $3"
}

clear_backoff() {
    replace_line backoff "$1" ""
}

# The switches to version $1 that ended on a full disk, per version:
# "<version> <count> <retry nonce>". Counted BEFORE each switch
# (count_switch), since a full disk may refuse it after, and once the journal
# holds the count it replaces: put back when something else ended the switch
# (forget_switch), gone once the version is committed.
disk_tries() {
    dt_count=$(field_of disk_tries "$1" 2)
    if valid_uint "$dt_count"; then
        printf '%s' "$dt_count"
    else
        printf '0'
    fi
}

clear_disk_tries() {
    if [ "$(disk_tries "$1")" -gt 0 ]; then
        replace_line disk_tries "$1" ""
    fi
}

# A switch an installer asked for is the operator's: never counted.
counted_switch() {
    [ "$J_MODE" = "update" ] || [ "$J_MODE" = "switch" ]
}

# J_TRIES: the count before this switch, already in its journal.
count_switch() {
    counted_switch || return 0
    replace_line disk_tries "$TARGET" "$TARGET $((J_TRIES + 1)) ${REQ_RETRY:--}"
}

# The count as it was before this switch, however often a run comes back here,
# and J_TRIES empty: nothing left to put back. Refused, it keeps its value,
# which the closing journal records: the transaction ends all the same, and
# the next run puts the count back before anything else (reconcile), unless
# an installer's switch replaced that journal first.
forget_switch() {
    valid_uint "$J_TRIES" || return 0
    if [ "$(disk_tries "$J_TARGET")" -gt "$J_TRIES" ]; then
        if [ "$J_TRIES" -gt 0 ]; then
            replace_line disk_tries "$J_TARGET" "$J_TARGET $J_TRIES $(field_of disk_tries "$J_TARGET" 3)"
        else
            clear_disk_tries "$J_TARGET"
        fi || {
            log "could not write ${STATE_DIR}/disk_tries: ${J_TARGET} may keep tries it should not, which at worst makes it wait longer"
            return 0
        }
    fi
    J_TRIES=""
}

# DISK_TRIES_MAX switches to version $1 ended on a full disk: not tried again
# before its wait is over, unless the operator asks
# (--update-now, or a new retry nonce, its count then at zero). Never for good:
# a count left too high (its record refused or unreadable at the wrong moment)
# costs a wait, not the version. Not in the failed set, and never reported as
# `failed_before`: the server counts that against the release, and this is the
# host's disk.
set_aside_for_disk() {
    [ "$(disk_tries "$1")" -ge "$DISK_TRIES_MAX" ] || return 1
    sad_until=$(backoff_until "$1")
    valid_uint "$sad_until" || sad_until=0
    # A wait over before the last full disk on record is an older one: the new
    # one could not be written.
    sad_at=$(kv "${STATE_DIR}/last" at)
    if [ "$(kv "${STATE_DIR}/last" version) $(kv "${STATE_DIR}/last" reason)" = "$1 disk_space" ] \
        && valid_uint "$sad_at" && [ "$sad_until" -le "$sad_at" ]; then
        sad_until=$((sad_at + DISK_RETRY))
    fi
    [ "$(now)" -lt "$sad_until" ]
}

say_set_aside() {
    log "${1} is set aside: $(disk_tries "$1") tries, the disk full each time. Make room: it is tried again by itself once its wait is over, or at once when asked for (Retry on the host's page, or --update-now)"
}

# A failed switch backs its version off, unless an installer asked for it
# (the operator's install must not hold back the server's request). $1: the
# longest wait, when it is not the usual one.
switch_back_off() {
    if [ "$MODE" != "install" ]; then
        back_off_doubling "$J_TARGET" "$REFUSAL_BACKOFF" "$@" || true
    fi
}

# $1 seconds, doubled $2 times, never over $3.
doubled() {
    db_delay=$1
    db_i=0
    while [ "$db_i" -lt "$2" ] && [ "$db_delay" -lt "$3" ]; do
        db_delay=$((db_delay * 2))
        db_i=$((db_i + 1))
    done
    if [ "$db_delay" -gt "$3" ]; then
        db_delay=$3
    fi
    echo "$db_delay"
}

# Back off version $1 from $2 seconds, doubling at each failure in a row, at
# most $3 (DOWNLOAD_BACKOFF_MAX).
back_off_doubling() {
    bod_count=$(backoff_count "$1")
    valid_uint "$bod_count" || bod_count=0
    set_backoff "$1" "$(doubled "$2" "$bod_count" "${3:-$DOWNLOAD_BACKOFF_MAX}")" "$((bod_count + 1))"
}

# Version $1 is set aside for the disk: a day at the DISK_TRIES_MAX-th try,
# then twice as long at each one after it.
back_off_disk() {
    bd_tries=$(disk_tries "$1")
    set_backoff "$1" \
        "$(doubled "$DISK_RETRY" "$((bd_tries - DISK_TRIES_MAX))" "$DISK_RETRY_MAX")" "$bd_tries"
}

# ---------------------------------------------------------------------------
# What is live: the launcher link, which root wrote, never what the agent says.

live_target() {
    readlink "$LAUNCHER" 2> /dev/null
}

# No launcher yet, but the installer moved the single binary of the oldest
# releases aside (install_updater_files): there is something to roll back to.
legacy_launcher() {
    [ "$USER_MODE" != "1" ] && [ ! -e "$LAUNCHER" ] && [ ! -L "$LAUNCHER" ] \
        && [ -f "$LEGACY_LAUNCHER" ] && [ ! -L "$LEGACY_LAUNCHER" ]
}

# The release directory a launcher target names, or nothing for a target
# outside releases/ (the layout before the updater).
release_dir_of() {
    case "$1" in
        "${RELEASES_DIR}"/*/*/*)
            rdo=${1#"${RELEASES_DIR}"/}
            rdo=${rdo%%/*}
            if valid_release_dir "$rdo"; then
                printf '%s' "$rdo"
            fi
            ;;
    esac
}

# The running version: its release directory's, else the installers'
# release_version record (root's only), else nothing.
live_version() {
    lv_dir=$(release_dir_of "$(live_target)")
    if [ -n "$lv_dir" ]; then
        version_of_dir "$lv_dir"
        return 0
    fi
    lv_rec="${INSTALL_DIR}/release_version"
    if [ -f "$lv_rec" ] && [ ! -L "$lv_rec" ] && owner_only_path "$lv_rec"; then
        lv_v=$(head -n 1 "$lv_rec" 2> /dev/null | tr -d '\r')
        if valid_version "$lv_v"; then
            printf '%s' "$lv_v"
        fi
    fi
}

# A file the installation's owner alone can change: root's alone (the
# system), or in user mode the user's, writable by no other account (a
# group write is the user's own group's on the distributions whose umask
# makes it so, as it already is for the agent binary).
owner_only_path() {
    if [ "$USER_MODE" = "1" ]; then
        [ -n "$(find "$1" -prune -user "$OWNER_UID" ! -perm -002 2> /dev/null)" ]
    else
        root_only_path "$1"
    fi
}

boot_id() {
    cat /proc/sys/kernel/random/boot_id 2> /dev/null | tr -cd '0-9a-f-'
}

uptime_s() {
    cut -d. -f1 /proc/uptime 2> /dev/null | tr -cd '0-9'
}

# ---------------------------------------------------------------------------
# The agent account. Its files are read as that account: a link, a FIFO or a
# device it put there then reaches only what the agent may open itself, and a
# read that blocks is cut by timeout. setpriv and chroot --userspec drop to
# it without a PAM session (no auth-log line per read); su where neither is
# there (BusyBox). Each one in a session of its own (setsid) with its input
# from /dev/null: run from an installer at a root terminal, a process of the
# agent account must not have that terminal as its controlling one (TIOCSTI
# would push keystrokes into root's shell). The updater's commands are never
# process group leaders (no job control), so setsid execs in place.

as_agent() {
    case "${AS_AGENT_WITH:-}" in
        "") pick_as_agent ;;
    esac
    case "$AS_AGENT_WITH" in
        user)
            # User mode: already the agent's account. The environment the
            # agent's own checks need only (its config directory: the
            # import check loads its .env).
            # shellcheck disable=SC2086 # setsid, or nothing
            env -i PATH="$SAFE_PATH" HOME="${HOME:-$INSTALL_DIR}" CONFIG_DIR="$AGENT_CONFIG_DIR" LC_ALL=C \
                $AS_AGENT_SETSID "$@" < /dev/null
            ;;
        setpriv)
            # shellcheck disable=SC2086 # setsid, or nothing
            env -i PATH="$SAFE_PATH" HOME="$INSTALL_DIR" LC_ALL=C $AS_AGENT_SETSID \
                setpriv --reuid="$AGENT_UID" --regid="$AGENT_GID" --clear-groups -- "$@" < /dev/null
            ;;
        chroot)
            # shellcheck disable=SC2086 # setsid, or nothing
            env -i PATH="$SAFE_PATH" HOME="$INSTALL_DIR" LC_ALL=C $AS_AGENT_SETSID \
                chroot --userspec="${AGENT_UID}:${AGENT_GID}" --groups="$AGENT_GID" / "$@" < /dev/null
            ;;
        *)
            # "--" first: su's getopt permutes, so an option in the command
            # (sh -c) would otherwise be read as su's own -c.
            # shellcheck disable=SC2016,SC2086 # expanded by the agent's shell; setsid, or nothing
            env -i PATH="$SAFE_PATH" HOME="$INSTALL_DIR" LC_ALL=C $AS_AGENT_SETSID \
                su -s /bin/sh -c 'exec "$0" "$@"' -- "$AGENT_USER" "$@" < /dev/null
            ;;
    esac
}

# util-linux's setpriv and coreutils' chroot, not BusyBox's applets of the
# same names, which take none of these options.
pick_as_agent() {
    AS_AGENT_SETSID=""
    if command -v setsid > /dev/null 2>&1; then
        AS_AGENT_SETSID=setsid
    fi
    if [ "$USER_MODE" = "1" ]; then
        AS_AGENT_WITH=user
    elif setpriv --help 2>&1 | grep -q -- --reuid; then
        AS_AGENT_WITH=setpriv
    elif chroot --help 2>&1 | grep -q -- --userspec; then
        AS_AGENT_WITH=chroot
    else
        AS_AGENT_WITH=su
    fi
}

# Is $1 (in the agent's config directory) what the agent writes: a regular
# file of the agent account, one link, under $2 bytes? Asked with stat, which
# opens nothing.
agent_file_ok() {
    afo=$(LC_ALL=C stat -c '%u %h %s %F' "$1" 2> /dev/null) || return 1
    case "$afo" in
        "${AGENT_UID} 1 "*" regular file" | "${AGENT_UID} 1 "*" regular empty file") ;;
        *) return 1 ;;
    esac
    afo_size=${afo#* * }
    afo_size=${afo_size%% *}
    valid_uint "$afo_size" && [ "$afo_size" -lt "$2" ]
}

# Print an agent file's content (at most $2 bytes), read as the agent.
agent_read() {
    agent_file_ok "$1" "$2" || return 1
    # shellcheck disable=SC2016 # expanded by the agent's shell
    as_agent timeout 10 sh -c \
        'if [ -f "$1" ] && [ ! -L "$1" ]; then exec head -c "$2" -- "$1"; fi; exit 3' \
        sh "$1" "$2" 2> /dev/null
}

# Does process $1 run the agent from release directory $2, as the agent?
agent_process_of() {
    valid_uint "$1" || return 1
    [ "$(LC_ALL=C stat -c '%u' "/proc/$1" 2> /dev/null)" = "$AGENT_UID" ] || return 1
    apo_exe=$(readlink "/proc/$1/exe" 2> /dev/null) || return 1
    # The kernel writes the path resolved: through an install directory
    # that is a link to another volume (#399), the release directory's own.
    apo_dir=$(cd "${RELEASES_DIR}/${2}" 2> /dev/null && pwd -P) || return 1
    case "$apo_exe" in
        "${apo_dir}/"*) return 0 ;;
    esac
    return 1
}

# Does process $1 run the agent from the launcher target $2 (a layout before
# the updater)?
agent_process_at() {
    valid_uint "$1" || return 1
    [ "$(LC_ALL=C stat -c '%u' "/proc/$1" 2> /dev/null)" = "$AGENT_UID" ] || return 1
    apa_exe=$(readlink "/proc/$1/exe" 2> /dev/null)
    [ -n "$apa_exe" ] && [ "$apa_exe" = "$(readlink -f "$2" 2> /dev/null)" ]
}

# The agent's progress record, into P_* (empty when none can be read).
read_progress() {
    P_PID=""
    P_VERSION=""
    P_BOOT=""
    P_TICKS=0
    P_IDLE=0
    P_INTERVAL=60
    rp=$(agent_read "${AGENT_CONFIG_DIR}/progress" 1024) || return 1
    P_PID=$(kv_text "$rp" pid)
    P_VERSION=$(kv_text "$rp" version)
    P_BOOT=$(kv_text "$rp" boot_id | tr -cd '0-9a-f-')
    rp_ticks=$(kv_text "$rp" ticks)
    rp_idle=$(kv_text "$rp" idle_ticks)
    rp_interval=$(kv_text "$rp" interval)
    valid_uint "$P_PID" || P_PID=""
    valid_version "$P_VERSION" || P_VERSION=""
    if valid_uint "$rp_ticks"; then P_TICKS=$rp_ticks; fi
    if valid_uint "$rp_idle"; then P_IDLE=$rp_idle; fi
    # 08 compares as a number, and is an error in $((...)): it ends the shell.
    case "$rp_interval" in
        0*) rp_interval="" ;;
    esac
    if valid_uint "$rp_interval" && [ "$rp_interval" -ge 1 ] && [ "$rp_interval" -le 86400 ]; then
        P_INTERVAL=$rp_interval
    fi
    [ -n "$P_PID" ]
}

# The agent's acked record, into A_*.
read_acked() {
    A_PID=""
    A_VERSION=""
    A_BOOT=""
    A_OK=0
    A_NETWORK=0
    A_ANSWER=0
    ra=$(agent_read "${AGENT_CONFIG_DIR}/acked" 1024) || return 1
    A_PID=$(kv_text "$ra" pid)
    valid_uint "$A_PID" || A_PID=""
    A_VERSION=$(kv_text "$ra" version)
    valid_version "$A_VERSION" || A_VERSION=""
    A_BOOT=$(kv_text "$ra" boot_id | tr -cd '0-9a-f-')
    for ra_key in ok network answer; do
        ra_v=$(kv_text "$ra" "$ra_key")
        if valid_uint "$ra_v"; then
            case "$ra_key" in
                ok) A_OK=$ra_v ;;
                network) A_NETWORK=$ra_v ;;
                answer) A_ANSWER=$ra_v ;;
            esac
        fi
    done
    [ -n "$A_PID" ]
}

# The request, into REQ_VERSION and REQ_RETRY. Refused unread unless the
# stat says it is the agent's regular file under 256 bytes; then read as the
# agent and held to the grammars. 1: there is none; 2: there is one that could
# not be read (a busy host cuts the read) or is refused, which says nothing of
# what the server asks for.
read_request() {
    REQ_VERSION=""
    REQ_RETRY=""
    rr_path="${AGENT_CONFIG_DIR}/update_request"
    if [ ! -e "$rr_path" ] && [ ! -L "$rr_path" ]; then
        return 1
    fi
    if ! rr=$(agent_read "$rr_path" 256); then
        log "refusing ${rr_path}: not a regular file of ${AGENT_USER} under 256 bytes"
        return 2
    fi
    REQ_VERSION=$(kv_text "$rr" version)
    REQ_RETRY=$(kv_text "$rr" retry)
    if ! valid_version "$REQ_VERSION"; then
        log "refusing ${rr_path}: no valid version"
        REQ_VERSION=""
        return 2
    fi
    if [ -n "$REQ_RETRY" ] && ! valid_nonce "$REQ_RETRY"; then
        REQ_RETRY=""
    fi
    return 0
}

# Is TARGET still what the agent asks for? Its file goes, or names another
# version, once the server withdraws or changes the update (1); 2: it could not
# be read. Its retry nonce is then the newest one too.
request_stands() {
    read_request || return "$?"
    [ "$REQ_VERSION" = "$TARGET" ]
}

# ---------------------------------------------------------------------------
# The init system.

detect_init() {
    if [ "$USER_MODE" = "1" ]; then
        # start.sh and stop.sh, nothing else (no unit, no service).
        INIT=user
        AGENT_UNIT=""
        RELEASE_UNIT=""
    elif [ -d /run/systemd/system ] && command -v systemctl > /dev/null 2>&1; then
        INIT=systemd
        AGENT_UNIT="${SYSTEMD_DIR}/fivenines-agent.service"
        RELEASE_UNIT=fivenines-agent.service
    elif command -v rc-service > /dev/null 2>&1 && [ -d "$OPENRC_DIR" ]; then
        INIT=openrc
        AGENT_UNIT="${OPENRC_DIR}/fivenines-agent"
        RELEASE_UNIT=fivenines-agent.openrc
    else
        INIT=none
        AGENT_UNIT=""
        RELEASE_UNIT=""
    fi
}

# (Re)start the agent's service on the live release: stopped, the copy of
# the Proxmox VE Ceph configuration refreshed (refresh_pve_ceph_conf), then
# started, so every release switch and every rollback brings a change of
# monitors to the agent, as the installers do. 0: started; 1: the service
# did not start; 2: the agent's config directory is no longer the agent
# account's, so no agent can run, whether the service started or not
# (callers treat it as a failure: the transaction stays open, retried at
# each run, never held against a release; a 1 there would let the health
# window blame the release). A service that does not stop is restarted as
# before, the copy left as it is: it is never refreshed under a running
# agent, whose state writes would fail while the directory is root's. A signal is held until
# the agent is started again: the run then ends, its journal resumed later.
restart_agent() {
    case "$INIT" in
        systemd) systemctl daemon-reload ;;
        openrc | user) ;;
        *) return 0 ;;
    esac
    ra_rc=0
    ra_signal=""
    ra_held=""
    if [ "$INIT" = "user" ]; then
        # Ignored, not caught (hold_user_signals), unless a caller already
        # holds them.
        if hold_user_signals; then
            ra_held=1
        fi
    else
        # PIPE too: a closed output (an installer's pipe) must not end the
        # run with the agent stopped.
        trap 'ra_signal=1' INT TERM HUP PIPE
    fi
    if stop_agent; then
        if [ "$INIT" != "user" ]; then
            refresh_pve_ceph_conf || ra_rc=2
        fi
        if ! start_agent && [ "$ra_rc" = "0" ]; then
            ra_rc=1
        fi
    elif [ "$INIT" = "user" ]; then
        # Killed and still there (stuck in the kernel): started all the
        # same, the new agent waits for its agent.lock (LOCK_WAIT) and runs
        # once the old one is gone, never beside it.
        log "the agent did not exit, even killed: started, it waits for the old one"
        start_agent || ra_rc=1
    else
        log "the agent service did not stop: restarted, the copy of the Proxmox VE Ceph configuration left as it is"
        case "$INIT" in
            systemd) systemctl restart fivenines-agent.service || ra_rc=1 ;;
            openrc)
                rc-service fivenines-agent restart > /dev/null 2>&1 \
                    || rc-service fivenines-agent start > /dev/null 2>&1 || ra_rc=1
                ;;
        esac
    fi
    if [ "$INIT" = "user" ]; then
        if [ -n "$ra_held" ]; then
            release_user_signals
        fi
        return "$ra_rc"
    fi
    trap 'exit 1' INT TERM HUP
    trap - PIPE
    if [ -n "$ra_signal" ]; then
        exit 1
    fi
    return "$ra_rc"
}

# User mode: nothing restarts a user's agent, so a signal between its stop
# and its start (an installer's Ctrl-C or hangup reaches this run, in its
# process group) must not end the run with none running, and nothing would
# then run the updater again to reconcile. A trap is not enough: the
# subshells and commands doing the stop and the start ($(...), stop.sh,
# start.sh) take the default action, and die. So the signals are IGNORED,
# which they inherit, from before the stop until an agent runs again (0:
# held by this call, 1: already held or not user mode). Nothing is
# re-raised: a run whose installer is gone meanwhile takes the
# installation's lock itself (keep_lock). stop.sh and start.sh get the
# default actions back (stop_user_agent, start_user_agent), so neither
# timeout's TERM nor the agent's own stop is ever ignored.
hold_user_signals() {
    if [ "$INIT" = "user" ] && [ -z "${USER_SIGNALS_HELD:-}" ]; then
        trap '' INT TERM HUP PIPE
        USER_SIGNALS_HELD=1
        return 0
    fi
    return 1
}

release_user_signals() {
    trap 'exit 1' INT TERM HUP
    trap - PIPE
    USER_SIGNALS_HELD=""
}

# --lock-held: the installer holding the lock for this run (LOCK_CALLER, at
# CALLER_LOCK) may die meanwhile (an interrupt, a closed terminal), and its
# exit releases the lock, which the next updater would take beside this run. 0 while the caller still holds it, or once this run took it itself;
# 1 when another run holds it (this one must then end).
keep_lock() {
    if [ "${LOCK_HELD:-0}" != "1" ]; then
        return 0
    fi
    if [ "$(readlink "$CALLER_LOCK" 2> /dev/null)" = "$LOCK_CALLER" ] && kill -0 "${LOCK_CALLER%%:*}" 2> /dev/null \
        && { [ "$USER_MODE" != "1" ] || [ "${LOCK_CALLER%%:*}:$(proc_start "${LOCK_CALLER%%:*}")" = "$LOCK_CALLER" ]; }; then
        return 0
    fi
    if [ "$USER_MODE" = "1" ]; then
        LOCK_ME="$$:$(proc_start "$$")"
        kl_out=$(sh -c "$(user_lock_script)" sh "$INSTALL_DIR" "$$") || return 1
    else
        LOCK_ME=$$
        kl_out=$(sh -c "$(setup_lock_script)" sh "$$") || return 1
    fi
    SETUP_LOCK="$kl_out"
    LOCK_HELD=0
    # Free, the lock may have been another run's meanwhile (it took over the
    # dead installer's, resumed the transaction, ended): the journal must
    # still be the one this run wrote, or this run's view is stale.
    kl_journal="${STATE_DIR}/journal"
    # And current must still name what this run last pointed it at: an
    # installer's install-as-before (a release without the updater) moves it
    # without touching the journal.
    if [ "$(kv "$kl_journal" phase)" != "$J_PHASE" ] || [ "$(kv "$kl_journal" target)" != "$J_TARGET" ] \
        || [ "$(kv "$kl_journal" dir)" != "$J_DIR" ] || [ "$(kv "$kl_journal" finished)" != "$J_FINISHED" ] \
        || { [ -n "${LAST_LAUNCHER:-}" ] && [ "$(live_target)" != "$LAST_LAUNCHER" ]; }; then
        if [ "$(readlink "$kl_out" 2> /dev/null)" = "$LOCK_ME" ]; then
            rm -f "$kl_out"
        fi
        SETUP_LOCK=""
        return 1
    fi
    log "the installer that held the installation's lock is gone: this run holds it now"
    return 0
}

# 0 once the agent's service is stopped: systemd and OpenRC wait for its
# process to end. OpenRC may fail the stop of a service already stopped:
# its status (3) says so.
stop_agent() {
    case "$INIT" in
        user) stop_user_agent ;;
        systemd) systemctl stop fivenines-agent.service ;;
        openrc)
            rc-service fivenines-agent stop > /dev/null 2>&1 && return 0
            rc-service fivenines-agent status > /dev/null 2>&1
            [ "$?" = "3" ]
            ;;
        *) return 1 ;;
    esac
}

# Did somebody stop the agent's service? A switch would start it again. One
# the init system is starting again after a failure is not stopped (a new
# version may be its cure), nor is one whose state cannot be read, unless it
# was seen stopping just before. A user agent is what starts this script.
agent_stopped_by_hand() {
    # One that is stopping is waited for: a stop, a restart and a crash are
    # told apart by what comes next.
    asb_left=$STOP_WAIT
    while :; do
        asb=0
        case "$INIT" in
            systemd)
                asb=$(timeout 10 systemctl show -p LoadState -p ActiveState -p Restart -p Result fivenines-agent.service 2> /dev/null)
                # No answer once it was seen stopping: that stop stands.
                [ -n "$asb" ] || [ "$asb_left" = "$STOP_WAIT" ] || return 0
                [ "$(kv_text "$asb" ActiveState)" = "deactivating" ] || break
                ;;
            openrc)
                timeout 10 rc-service fivenines-agent status > /dev/null 2>&1 || asb=$?
                # The same, for a code that is none of OpenRC's states.
                case "$asb" in 0 | 3 | 4 | 8 | 16 | 32 | 64) ;; *) [ "$asb_left" = "$STOP_WAIT" ] || return 0 ;; esac
                [ "$asb" = "4" ] || break
                ;;
            *) return 1 ;;
        esac
        [ "$asb_left" -gt 0 ] || return 0
        sleep 2
        asb_left=$((asb_left - 2))
    done
    case "$INIT" in
        systemd)
            case "$(kv_text "$asb" LoadState) $(kv_text "$asb" ActiveState)" in
                "loaded inactive" | "masked inactive" | "masked failed") return 0 ;;
                "loaded failed")
                    # Stopped, but its agent did not end in time: systemd's
                    # own KILL leaves "failed", Result=timeout. An agent that
                    # ends by itself is started again (Restart=always, the
                    # unit's) until the start limit, which keeps its own result
                    # (exit-code, signal). So does a KILL sent by hand while a
                    # stop waits (signal): read as ended by itself.
                    [ "$(kv_text "$asb" Restart) $(kv_text "$asb" Result)" = "always timeout" ]
                    return
                    ;;
            esac
            return 1
            ;;
        openrc)
            # OpenRC calls a start that failed stopped too: not counted as
            # one when there is no agent to run.
            [ "$asb" = "3" ] && [ -x "$LAUNCHER" ]
            ;;
    esac
}

start_agent() {
    case "$INIT" in
        user) start_user_agent ;;
        systemd)
            log "starting the agent: systemd waits until it is ready, 5 minutes at most"
            systemctl start fivenines-agent.service
            ;;
        openrc) rc-service fivenines-agent start > /dev/null 2>&1 ;;
        *) return 1 ;;
    esac
}

# The PIDs of this user's processes that run an agent binary of the
# installation in $1: <install>/releases/<dir>/<binary>/<binary>, or the
# layout before the user updater, <install>/<binary>/<binary> (an update's
# <binary>.old included), each one directory deep, by /proc/PID/exe as the
# kernel writes it (no link in it, " (deleted)" once replaced) under $1
# resolved. Never by a command line, which any process can make look like
# the agent's. A process started under another group (newgrp, sg) hides its
# exe link from its own user: for one named like the agent (comm: the
# binary's name, or current, the link start.sh runs) its command line's
# first word stands in, resolved, its owner checked again after the read.
# Identical in the user installers and the updater (ci/build-scripts.sh).
# test -O: dash, bash and BusyBox ash all have it.
# shellcheck disable=SC3067
installation_agents() {
    ia_home=$(cd "$1" 2> /dev/null && pwd -P) || return 0
    for ia_proc in /proc/[0-9]*; do
        [ -O "$ia_proc" ] || continue
        if ! ia_exe=$(readlink "${ia_proc}/exe" 2> /dev/null); then
            case "$(cat "${ia_proc}/comm" 2> /dev/null)" in
                fivenines-agent | current) ;;
                *) continue ;;
            esac
            ia_arg0=$(tr '\000' '\n' 2> /dev/null < "${ia_proc}/cmdline" | head -n 1)
            case "$ia_arg0" in
                /*/*) ;;
                *) continue ;;
            esac
            ia_exe=$(readlink -f "$ia_arg0" 2> /dev/null) || continue
            [ -O "$ia_proc" ] || continue
        fi
        is_installation_exe "$ia_home" "${ia_exe% (deleted)}" || continue
        printf '%s\n' "${ia_proc#/proc/}"
    done
}

# Whether $2, a binary's resolved path, is an agent binary of the
# installation in $1 (resolved): <install>/releases/<dir>/<binary>/<binary>
# or <install>/<binary>/<binary>, each one directory deep, so an
# installation nested in this one, or a sibling sharing its prefix, is not.
# A live tree an installer's re-install renamed to
# releases/.replaced-*/tree still runs its agent until the restart.
is_installation_exe() {
    iie_rel=${2#"$1"/}
    [ -n "$1" ] && [ "$iie_rel" != "$2" ] || return 1
    case "$iie_rel" in
        # A case * matches a slash too: the depth is checked first.
        releases/*/*/*/*/*) return 1 ;;
        releases/.replaced-*/tree/fivenines-agent-*/fivenines-agent-*) return 0 ;;
        releases/*/*/*/*) return 1 ;;
        releases/*/fivenines-agent-*/fivenines-agent-*) return 0 ;;
        */*/*) return 1 ;;
        fivenines-agent-*/fivenines-agent-*) return 0 ;;
    esac
    return 1
}

# User mode: the agent processes of this installation (installation_agents).
own_agent_pids() {
    installation_agents "$INSTALL_DIR"
}

# --lock-held: the installer gone, another run may take the lock; this run
# takes it first (keep_lock) or, when another holds it, ends at once and
# changes nothing more: that run owns the installation now, starting its
# agent included.
hold_lock_or_end() {
    if ! keep_lock; then
        log "another run holds the installation's lock: this one ends, the next run resumes the transaction"
        exit 1
    fi
}

# User mode: stop the installation's agent with its stop.sh (and a TERM to
# each agent process found, should stop.sh not know the layout), wait for
# every one to EXIT (USER_STOP_WAIT seconds: an agent holds agent.lock for
# its whole life, and may first finish a synchronous send), then kill what
# is left, as systemd does after its stop timeout. 0 once none runs.
# keep-lock (the switch's stop): the lock checked before stop.sh, after it
# and every second of the waits (hold_lock_or_end), so an installer gone
# during that minute leaves the lock to this run, not to another one.
stop_user_agent() {
    sua_keep=${1:-}
    if [ -n "$sua_keep" ]; then
        hold_lock_or_end
    fi
    if [ -f "${INSTALL_DIR}/stop.sh" ]; then
        # The signals this run holds ignored (hold_user_signals) stay
        # ignored here: put back, a signal to the run's process group ended
        # this subshell while timeout (GNU's in a process group of its own)
        # went on running stop.sh, which then stopped the agent this run had
        # started meanwhile. KILL, since stop.sh may inherit TERM ignored
        # (BusyBox's timeout keeps the caller's process group and signals).
        (
            cd "$INSTALL_DIR" && timeout -s KILL 30 sh "${INSTALL_DIR}/stop.sh"
        ) < /dev/null > /dev/null 2>&1 || true
    fi
    if [ -n "$sua_keep" ]; then
        hold_lock_or_end
    fi
    # Found after stop.sh (which may take its 30 seconds): a PID found
    # before could be another process's by now.
    for sua_pid in $(own_agent_pids); do
        kill -TERM "$sua_pid" 2> /dev/null || true
    done
    sua_i=0
    while [ -n "$(own_agent_pids)" ] && [ "$sua_i" -lt "$USER_STOP_WAIT" ]; do
        sleep 1
        sua_i=$((sua_i + 1))
        if [ -n "$sua_keep" ]; then
            hold_lock_or_end
        fi
    done
    sua_left=$(own_agent_pids | tr '\n' ' ')
    if [ -n "$sua_left" ]; then
        log "the agent did not exit within ${USER_STOP_WAIT} seconds: killed"
        for sua_pid in $sua_left; do
            kill -KILL "$sua_pid" 2> /dev/null || true
        done
        sua_i=0
        while [ -n "$(own_agent_pids)" ] && [ "$sua_i" -lt 10 ]; do
            sleep 1
            sua_i=$((sua_i + 1))
            if [ -n "$sua_keep" ]; then
                hold_lock_or_end
            fi
        done
    fi
    if [ -n "$sua_keep" ]; then
        hold_lock_or_end
    fi
    [ -z "$(own_agent_pids)" ]
}

# User mode: start.sh, with the caller's PATH and TMPDIR (the agent's own,
# when the agent started this run), in no terminal of the caller's. 0 once an
# agent of the installation runs.
start_user_agent() {
    sua_bin=${1:-}
    if [ -z "$sua_bin" ] && [ ! -f "${INSTALL_DIR}/start.sh" ]; then
        return 1
    fi
    (
        cd "$INSTALL_DIR" || exit 1
        if [ -n "$INHERITED_TMPDIR_SET" ]; then
            TMPDIR="$INHERITED_TMPDIR"
            export TMPDIR
        else
            unset TMPDIR
        fi
        # The agent never inherits the signals this run holds ignored; put
        # back only now, so a signal to the run's process group has the
        # shortest window to end this subshell before setsid leaves it.
        trap - INT TERM HUP PIPE
        if [ -n "$sua_bin" ]; then
            # BINARY, which current does not name (a rollback that could
            # not move current back): what start.sh does, for it.
            CONFIG_DIR="$AGENT_CONFIG_DIR"
            export CONFIG_DIR
            # shellcheck disable=SC2086 # setsid, or nothing
            env PATH="${INHERITED_PATH:-$SAFE_PATH}" $AS_AGENT_SETSID \
                nohup "$sua_bin" >> "${INSTALL_DIR}/agent.log" 2>&1 &
            echo "$!" > "${INSTALL_DIR}/agent.pid" || true
            exit 0
        fi
        # shellcheck disable=SC2086 # setsid, or nothing
        exec env PATH="${INHERITED_PATH:-$SAFE_PATH}" $AS_AGENT_SETSID \
            sh "${INSTALL_DIR}/start.sh"
    ) < /dev/null > /dev/null 2>&1 || return 1
    sua_i=0
    while [ "$sua_i" -lt 5 ]; do
        if [ -n "$(own_agent_pids)" ]; then
            return 0
        fi
        sleep 1
        sua_i=$((sua_i + 1))
    done
    return 1
}

# The copy of the Proxmox VE Ceph client settings (write_pve_ceph_conf),
# called with the agent stopped. A host without Ceph is not touched, a
# pmxcfs that does not answer leaves everything as it is, a copy that
# cannot be written keeps the last one: each is logged, none fails. Then
# the config directory's owner is read back, whatever the write said: a
# directory left root's (a give-back that failed, or a run killed between
# the claim and the give-back, which a later write that has nothing to do,
# the source gone or pmxcfs hung, would never see) is given back. 1 only
# when it is still not the agent account's: the agent can then read
# neither its TOKEN nor write its state, whichever release runs. A
# give-back refused on a directory the claim never changed (an immutable or
# read-only /etc) is no such case.
refresh_pve_ceph_conf() {
    write_pve_ceph_conf "$PVE_CEPH_CONF" "$AGENT_CONFIG_DIR" "$AGENT_USER" || true
    if [ -L "$AGENT_CONFIG_DIR" ] || [ ! -d "$AGENT_CONFIG_DIR" ]; then
        return 0
    fi
    rp_owner=$(stat -c '%u' "$AGENT_CONFIG_DIR" 2> /dev/null)
    if [ "$rp_owner" = "0" ]; then
        # /etc is root's: no other account can swap the name meanwhile.
        if (
            trap '' INT TERM HUP PIPE
            chown "${AGENT_USER}:${AGENT_USER}" "$AGENT_CONFIG_DIR" && chmod 750 "$AGENT_CONFIG_DIR"
        ); then
            log "${AGENT_CONFIG_DIR} was root's: given back to the ${AGENT_USER} account"
        fi
        rp_owner=$(stat -c '%u' "$AGENT_CONFIG_DIR" 2> /dev/null)
    fi
    if [ "$rp_owner" = "$AGENT_UID" ]; then
        return 0
    fi
    print_error "${AGENT_CONFIG_DIR} is not the ${AGENT_USER} account's: no agent can run until it is (chown ${AGENT_USER}:${AGENT_USER} ${AGENT_CONFIG_DIR}; chmod 750 ${AGENT_CONFIG_DIR}). The update is not held against the release."
    return 1
}

# Do two files hold the same bytes? (No cmp: diffutils is not in every
# minimal image.)
same_content() {
    sc_a=$(compute_sha256 "$1")
    [ -n "$sc_a" ] && [ "$sc_a" = "$(compute_sha256 "$2")" ]
}

# Put SRC in place at DEST (root's directory) when it differs: a temp file
# beside it, mode and label set, then an atomic rename.
place_file() {
    if [ -f "$2" ] && [ ! -L "$2" ] && same_content "$1" "$2"; then
        return 0
    fi
    pf_tmp="${2}.fivenines-new"
    copy_file "$1" "$pf_tmp" "$3" || return 1
    if ! mv -f "$pf_tmp" "$2"; then
        rm -f "$pf_tmp"
        return 1
    fi
}

# A copy of $1 at the temporary name $2, mode $3 and label set; none is left
# when it fails.
copy_file() {
    rm -f "$2"
    if ! cp "$1" "$2" || ! chmod "$3" "$2" \
        || { [ "$USER_MODE" != "1" ] && ! chown 0:0 "$2"; }; then
        rm -f "$2"
        return 1
    fi
    if [ "$USER_MODE" != "1" ] && command -v restorecon > /dev/null 2>&1; then
        restorecon "$2" > /dev/null 2>&1 || true
    fi
}

# Point the launcher at $1, atomically: a link at a temp name, renamed over.
swap_launcher() {
    make_link "$1" "${LAUNCHER}.fivenines-new" && land_launcher "$1" "${LAUNCHER}.fivenines-new"
}

# A link to $1 at name $2, its label set.
make_link() {
    rm -f "$2"
    if ! ln -s "$1" "$2"; then
        return 1
    fi
    if [ "$USER_MODE" != "1" ] && command -v restorecon > /dev/null 2>&1; then
        restorecon "$2" > /dev/null 2>&1 || true
    fi
}

# Rename link $2, which names $1, over the launcher.
land_launcher() {
    sl_tmp=$2
    if mv -T "$sl_tmp" "$LAUNCHER" 2> /dev/null; then
        LAST_LAUNCHER="$1"
        return 0
    fi
    # BusyBox mv has no -T. LAUNCHER is a link (or absent): mv -f replaces a
    # link itself, it never moves into the directory one names... unless it
    # names a directory, which the launcher must not.
    if [ -d "$LAUNCHER" ] && [ ! -L "$LAUNCHER" ]; then
        rm -f "$sl_tmp"
        return 1
    fi
    if [ -L "$LAUNCHER" ] && [ -d "$LAUNCHER" ]; then
        rm -f "$LAUNCHER"
    fi
    mv -f "$sl_tmp" "$LAUNCHER" || return 1
    # What this run last pointed the launcher at (keep_lock).
    LAST_LAUNCHER="$1"
}

# The way back of a switch, prepared before anything live changes: the
# previous launcher link and the saved startup definition, each beside the
# file it replaces (one file system, root's directory), so that a rollback
# on a full disk is two renames, which need much less room than new files.
# Nothing here says that there is something to roll back (the journal alone
# does), and each is used only while it holds what this switch saved
# (restore_launcher, restore_unit): what an earlier switch left is not
# taken for it, and goes at the next one.
prepare_way_back() {
    drop_way_back
    # What is no link there is not the updater's: left alone, the switch does
    # without (restore_launcher).
    if [ -n "$J_FROM_LINK" ] && [ ! -e "${LAUNCHER}.fivenines-back" ]; then
        make_link "$J_FROM_LINK" "${LAUNCHER}.fivenines-back" || return 1
    fi
    # The definition, when the release brings another one: a directory that
    # takes no file (immutable, read-only) refuses no other switch. Never
    # readable by more accounts than the live one, whose mode an operator may
    # have restricted: root's alone until it is in place (restore_unit).
    # A directory of that name is not the updater's: done without it too.
    pwb_unit="${RELEASES_DIR}/${J_DIR}/${BINARY_NAME}/updater/${RELEASE_UNIT}"
    if [ "$J_UNIT_SAVED" = "1" ] && [ -f "$pwb_unit" ] && ! same_content "$pwb_unit" "$AGENT_UNIT" \
        && [ ! -d "${AGENT_UNIT}.fivenines-back" ]; then
        # Nor executable: OpenRC takes any executable file in its directory
        # for a service.
        if ! pwb_said=$(
            LC_ALL=C
            export LC_ALL
            umask 177
            copy_file "${STATE_DIR}/previous-unit" "${AGENT_UNIT}.fivenines-back" 600 2>&1
        ); then
            log "could not write in ${AGENT_UNIT%/*}: ${pwb_said:-no reason given}"
            # Its words tell a full disk (blocks, inodes, a quota) from a
            # directory that takes no file: an empty file tried there would
            # not, a disk with no inode left refuses it too. (A read-only file
            # system that states no free room, squashfs, never gets here:
            # room_for_switch reads it as full.)
            case "$pwb_said" in
                *"No space left on device"* | *"uota exceeded"*) ;;
                *) SW_UNIT_REFUSED=1 ;;
            esac
            return 1
        fi
    fi
}

drop_way_back() {
    if [ -L "${LAUNCHER}.fivenines-back" ]; then
        rm -f "${LAUNCHER}.fivenines-back"
    fi
    if [ -n "$AGENT_UNIT" ] && [ ! -d "${AGENT_UNIT}.fivenines-back" ]; then
        rm -f "${AGENT_UNIT}.fivenines-back"
    fi
}

# The launcher names $1 again: by the prepared link, else a new one.
restore_launcher() {
    if [ "$(readlink "${LAUNCHER}.fivenines-back" 2> /dev/null)" = "$1" ] \
        && land_launcher "$1" "${LAUNCHER}.fivenines-back"; then
        return 0
    fi
    swap_launcher "$1"
}

# The saved startup definition in place again, with mode $1: the prepared
# copy, else a new one.
restore_unit() {
    ru_saved="${STATE_DIR}/previous-unit"
    ru_back="${AGENT_UNIT}.fivenines-back"
    if [ -f "$AGENT_UNIT" ] && [ ! -L "$AGENT_UNIT" ] && same_content "$ru_saved" "$AGENT_UNIT"; then
        return 0
    fi
    if [ -f "$ru_back" ] && [ ! -L "$ru_back" ] && same_content "$ru_saved" "$ru_back" \
        && chmod "$1" "$ru_back" && mv -f "$ru_back" "$AGENT_UNIT"; then
        return 0
    fi
    place_file "$ru_saved" "$AGENT_UNIT" "$1"
}

# ---------------------------------------------------------------------------
# Downloads: each one capped in bytes and cut at the transaction's deadline
# (wget -T bounds a single read only).

remaining() {
    rem=$((TXN_END - $(now)))
    if [ "$rem" -lt 1 ]; then
        rem=0
    fi
    printf '%s' "$rem"
}

fetch_url() {
    fu_left=$(remaining)
    [ "$fu_left" -gt 0 ] || return 1
    rm -f "$2"
    rm -f "${2}.rc"
    # The fetcher's own status, past the pipe: a cut transfer is a failed
    # download, not a file that fails its hash.
    if [ -n "${SERVER_URL:-}" ]; then
        SERVER_GET_SECONDS="$fu_left"
        {
            server_get "$1" 2> "${2}.err"
            echo "$?" > "${2}.rc"
        } | head -c "$(($3 + 1))" > "$2"
        if [ "$(cat "${2}.rc" 2> /dev/null)" != "0" ]; then
            # On stderr: latest_version_hint's stdout is its answer.
            log "$1: $(tail -n 1 "${2}.err" | LC_ALL=C tr -c ' -~\n' '?' | cut -c 1-300)" >&2
        fi
        rm -f "${2}.err"
    elif command -v wget > /dev/null 2>&1; then
        {
            timeout "$fu_left" wget -q -T 15 -O - "$1" 2> /dev/null
            echo "$?" > "${2}.rc"
        } | head -c "$(($3 + 1))" > "$2"
    elif command -v curl > /dev/null 2>&1; then
        {
            timeout "$fu_left" curl -fsSL --connect-timeout 15 "$1" 2> /dev/null
            echo "$?" > "${2}.rc"
        } | head -c "$(($3 + 1))" > "$2"
    else
        return 1
    fi
    fu_rc=$(cat "${2}.rc" 2> /dev/null)
    rm -f "${2}.rc"
    fu_size=$(wc -c < "$2" 2> /dev/null | tr -d ' ')
    [ "$fu_rc" = "0" ] && valid_uint "$fu_size" && [ "$fu_size" -gt 0 ] && [ "$fu_size" -le "$3" ]
}

# Where releases come from, for every read: the URLs of file $2 of release
# $1 (v<X.Y.Z>, or latest), in the order to try them. The server of your own
# recorded in the updater's configuration alone when there is one, else R2,
# then GitHub (R2 is the only IPv6 mirror). None when the recorded server
# cannot be used, or before the record was read (read_release_source): never
# fivenines.io's in its place. It prints its answer, and nothing else.
release_urls() {
    if [ "$SOURCE_READ" != "1" ] || [ "$SERVER_REFUSED" = "1" ]; then
        return 0
    elif [ -n "${SERVER_URL:-}" ]; then
        echo "${SERVER_URL}/agent/${1}/${2}"
    elif [ "$1" = "latest" ]; then
        echo "${R2_URL}/latest/${2}"
        echo "https://github.com/Five-Nines-io/fivenines_agent/releases/latest/download/${2}"
    else
        echo "${R2_URL}/${1}/${2}"
        echo "${GITHUB_URL}/${1}/${2}"
    fi
}

# File $2 of release $1 into $3, at most $4 bytes, from the first that
# serves it. Can be called outside of an update.
fetch_from_release() {
    [ "$SOURCE_READ" = "1" ] || read_release_source
    for ffr_url in $(release_urls "$1" "$2"); do
        if fetch_url "$ffr_url" "$3" "$4"; then
            return 0
        fi
    done
    return 1
}

# The server recorded in the updater's configuration, if any (release_urls),
# read under the lock, before anything is fetched (fetch_from_release).
read_release_source() {
    SERVER_URL=""
    SERVER_CA_SOURCE=""
    SERVER_BUNDLE=""
    SERVER_REFUSED=0
    SOURCE_READ=1
    rrs_rc=0
    read_server_record "$UPDATER_CONF" "$OWNER_UID" || rrs_rc=$?
    if [ "$rrs_rc" -eq 0 ] && [ -n "$SERVER_CA_SOURCE" ]; then
        SERVER_BUNDLE="${STATE_DIR}/server_bundle.crt"
        make_server_bundle "$SERVER_CA_SOURCE" "$SERVER_BUNDLE" || rrs_rc=2
    fi
    if [ "$rrs_rc" -eq 2 ]; then
        log "the server recorded in ${UPDATER_CONF} (server=, ca_file=) cannot be used, or another account could have written it: no release is downloaded" >&2
        SERVER_URL=""
        SERVER_REFUSED=1
    fi
}

# A file of release $TARGET. Never latest/.
fetch_release_file() {
    fetch_from_release "v${TARGET}" "$1" "$2" "$3"
}

# The transaction's one manifest: SHA256SUMS, its signature checked with the
# key embedded here (no key, no openssl, no signature: refused), and VERSION,
# which must be the target. Sets MANIFEST.
load_manifest() {
    MANIFEST="${WORK}/SHA256SUMS"
    if ! fetch_release_file SHA256SUMS "$MANIFEST" "$SMALL_CAP"; then
        FAIL_RESULT=failed
        FAIL_REASON=download
        return 1
    fi
    # A signature the mirrors did not serve, or a host with no openssl, is no
    # verdict on the release: the host or the mirrors (download), never
    # `signature`, which pauses a rollout.
    if ! fetch_release_file SHA256SUMS.sig "${WORK}/SHA256SUMS.sig" 4096; then
        FAIL_RESULT=failed
        FAIL_REASON=download
        return 1
    fi
    lm_rc=0
    verify_sums_signature "$MANIFEST" "${WORK}/SHA256SUMS.sig" || lm_rc=$?
    if [ "$lm_rc" -eq 3 ]; then
        log "no openssl on this host: no release can be verified here"
        FAIL_RESULT=failed
        FAIL_REASON=download
        return 1
    fi
    if [ "$lm_rc" -ne 0 ]; then
        FAIL_RESULT=refused
        FAIL_REASON=signature
        return 1
    fi
    if ! check_artifact VERSION "${WORK}/VERSION" "$SMALL_CAP"; then
        return 1
    fi
    if [ "$(head -n 1 "${WORK}/VERSION" | tr -d '\r')" != "$TARGET" ]; then
        log "the signed VERSION is not ${TARGET}"
        FAIL_RESULT=refused
        FAIL_REASON=version_mismatch
        return 1
    fi
    read_signed_min_version
}

# The release's MIN_VERSION, under the manifest load_manifest has just
# checked: recorded here, before anything else of the release is fetched. A
# release from before MIN_VERSION lists none and leaves the floor as it is.
read_signed_min_version() {
    rsm_value=""
    if [ -z "$(sha256_from_sums "$MANIFEST" MIN_VERSION || true)" ]; then
        return 0
    fi
    check_artifact MIN_VERSION "${WORK}/MIN_VERSION" "$SMALL_CAP" || return 1
    rsm_value=$(read_min_version_file "${WORK}/MIN_VERSION")
    if ! valid_version "$rsm_value" || version_newer "$rsm_value" "$TARGET"; then
        log "the signed MIN_VERSION is no version, or is above ${TARGET}"
        FAIL_RESULT=refused
        FAIL_REASON=version_mismatch
        return 1
    fi
    if ! raise_min_version "$rsm_value"; then
        FAIL_RESULT=failed
        FAIL_REASON=disk_space
        return 1
    fi
}

# Fetch artifact $1 into $2 and check it against the transaction's manifest.
check_artifact() {
    ca_sha=$(sha256_from_sums "$MANIFEST" "$1" || true)
    if [ -z "$ca_sha" ]; then
        log "${1} is not in the signed manifest"
        FAIL_RESULT=refused
        FAIL_REASON="hash"
        return 1
    fi
    if ! fetch_release_file "$1" "$2" "$3"; then
        FAIL_RESULT=failed
        FAIL_REASON=download
        return 1
    fi
    if ! verify_sha256 "$2" "$ca_sha" "$1"; then
        FAIL_RESULT=refused
        FAIL_REASON="hash"
        return 1
    fi
    return 0
}

# Runs the new binary ($2 and its arguments) as the agent account, at most
# SMOKE_TIMEOUT seconds; what it prints goes to the file $1. CHECK_ENDED is its
# exit status, empty when it gave none: our timer cut it, or it never ran (a
# change of account that fails). The shell around the binary says that status
# itself, on an output the binary does not have: no clock, and not the status
# of `timeout`, which a command can exit with too. A binary that is cut gets a
# KILL, whatever it does with a TERM; neither check starts another process.
run_check() {
    rc_output="$1"
    shift
    # shellcheck disable=SC2016 # expanded by the shell around the binary
    CHECK_ENDED=$(as_agent timeout "$SMOKE_TIMEOUT" sh -c '
        trap "kill -KILL \"\$p\" 2> /dev/null; exit 1" TERM
        "$@" >&2 2> /dev/null &
        p=$!
        wait "$p"
        echo "ended $?"
    ' sh "$@" 2> "$rc_output" | sed -n 's/^ended \([0-9]*\)$/\1/p')
}

# The new binary's check $1 gave no exit status: the host's doing (too busy, or
# no change of account), not the release's. Tried again after a doubling wait.
check_timed_out() {
    log "the new binary's ${1} gave no answer (${SMOKE_TIMEOUT} seconds allowed)"
    FAIL_RESULT=refused
    FAIL_REASON=check_timeout
}

# ---------------------------------------------------------------------------
# Staging: a fresh root-owned tree, extracted with --no-same-owner, every
# member under the agent's directory and no "..", modes normalised, labelled,
# then renamed into place. Sets STAGED_DIR and STAGED_VERSION.

stage_tarball() {
    st_tarball="$1"
    FAIL_BINARY=0
    FAIL_NO_VERSION=0
    # What a killed stage left goes first: its room may be what this one
    # needs.
    remove_leftover_trees
    st_sha=$(compute_sha256 "$st_tarball" | cut -c1-12)
    case "$st_sha" in
        "" | *[!0-9a-f]*)
            FAIL_RESULT=failed
            FAIL_REASON="hash"
            return 1
            ;;
    esac
    if [ "${#st_sha}" -ne 12 ]; then
        FAIL_RESULT=failed
        FAIL_REASON="hash"
        return 1
    fi
    # Room for the extracted tree, and a margin, where it lands.
    st_need=$(gzip -dc "$st_tarball" 2> /dev/null | wc -c | tr -d ' ')
    st_free=$(df -Pk "$RELEASES_DIR" 2> /dev/null | awk 'NR == 2 { print $4 }')
    if ! valid_uint "$st_need" || ! valid_uint "$st_free" \
        || [ "$((st_need / 1024 + 51200))" -gt "$st_free" ]; then
        log "not enough room in ${RELEASES_DIR} for the extracted release"
        FAIL_RESULT=failed
        FAIL_REASON=disk_space
        return 1
    fi
    if ! tar -tzf "$st_tarball" > "${WORK}/members" 2> /dev/null; then
        FAIL_RESULT=refused
        FAIL_REASON="hash"
        return 1
    fi
    if grep -v -e "^${BINARY_NAME}/" -e "^${BINARY_NAME}\$" "${WORK}/members" | grep -q . \
        || grep -q -e '^/' -e '\.\./' -e '/\.\.$' -e '^\.\.$' "${WORK}/members"; then
        log "the tarball holds a member outside ${BINARY_NAME}/"
        FAIL_RESULT=refused
        FAIL_REASON="hash"
        return 1
    fi
    # A name root makes now (mktemp): one another account left in releases/
    # is never root's rm -rf.
    if ! st_staging=$(mktemp -d "${RELEASES_DIR}/.staging-XXXXXXXX") || ! chmod 700 "$st_staging"; then
        FAIL_RESULT=failed
        FAIL_REASON=disk_space
        return 1
    fi
    if ! tar -xzf "$st_tarball" -C "$st_staging" --no-same-owner 2> /dev/null \
        && ! tar -xzf "$st_tarball" -C "$st_staging" -o 2> /dev/null; then
        rm -rf "${st_staging:?}"
        FAIL_RESULT=failed
        FAIL_REASON=disk_space
        return 1
    fi
    st_bin="${st_staging}/${BINARY_NAME}/${BINARY_NAME}"
    if [ ! -f "$st_bin" ] || [ -L "$st_bin" ] || [ -L "${st_staging}/${BINARY_NAME}" ]; then
        rm -rf "${st_staging:?}"
        log "the tarball holds no ${BINARY_NAME}/${BINARY_NAME}"
        FAIL_RESULT=refused
        FAIL_REASON="hash"
        return 1
    fi
    if { [ "$USER_MODE" != "1" ] && ! chown -R 0:0 "$st_staging"; } \
        || ! chmod -R u+rwX,go+rX,go-w "$st_staging" \
        || ! chmod 755 "$st_staging" "$st_bin"; then
        rm -rf "${st_staging:?}"
        FAIL_RESULT=failed
        FAIL_REASON=disk_space
        return 1
    fi
    if [ "$USER_MODE" != "1" ] && command -v restorecon > /dev/null 2>&1; then
        restorecon -R "$st_staging" > /dev/null 2>&1 || true
    fi
    # The version the binary itself prints, as the agent account: it binds
    # the release to the binary (D5).
    run_check "${st_staging}/.output" "$st_bin" --version
    if [ -z "$CHECK_ENDED" ]; then
        rm -rf "${st_staging:?}"
        check_timed_out --version
        return 1
    fi
    st_version=""
    if [ "$CHECK_ENDED" = "0" ]; then
        st_version=$(sed -n 's/^fivenines-agent \([0-9.]*\)$/\1/p' "${st_staging}/.output" | head -n 1)
    fi
    rm -f "${st_staging}/.output"
    # A binary that does not print the target's version is the release's
    # fault (FAIL_BINARY: into the failed set), unlike a mirror's VERSION.
    if ! valid_version "$st_version"; then
        # No version at all may be the host (no memory left): retried after
        # the backoff, not held against the release.
        rm -rf "${st_staging:?}"
        log "the new binary does not print its version"
        FAIL_RESULT=refused
        FAIL_REASON=version_mismatch
        FAIL_NO_VERSION=1
        return 1
    fi
    if [ -n "${2:-}" ] && [ "$st_version" != "$2" ]; then
        rm -rf "${st_staging:?}"
        log "the new binary prints ${st_version}, not ${2}"
        FAIL_RESULT=refused
        FAIL_REASON=version_mismatch
        FAIL_BINARY=1
        return 1
    fi
    # The optional modules this build bundles, as its own smoke check names
    # them; a release without the list is refused (every release that ships
    # this updater carries one).
    st_list="${st_staging}/${BINARY_NAME}/CHECK_IMPORTS"
    if [ ! -f "$st_list" ] || [ -L "$st_list" ]; then
        rm -rf "${st_staging:?}"
        log "the release carries no CHECK_IMPORTS"
        FAIL_RESULT=refused
        FAIL_REASON=check_imports
        return 1
    fi
    st_modules=$(tr ' ' '\n' < "$st_list" | grep -Ex '[A-Za-z_][A-Za-z0-9_.]{0,99}' | head -n 32 | tr '\n' ' ')
    # shellcheck disable=SC2086 # a list of module names, checked above
    run_check /dev/null "$st_bin" --check-imports $st_modules
    if [ -z "$CHECK_ENDED" ]; then
        rm -rf "${st_staging:?}"
        check_timed_out --check-imports
        return 1
    fi
    if [ "$CHECK_ENDED" != "0" ]; then
        rm -rf "${st_staging:?}"
        log "the new binary fails --check-imports"
        FAIL_RESULT=refused
        FAIL_REASON=check_imports
        return 1
    fi
    STAGED_DIR="${st_version}-${st_sha}"
    STAGED_VERSION="$st_version"
    if [ "$(release_dir_of "$(live_target)")" = "$STAGED_DIR" ]; then
        if [ "$MODE" != "install" ]; then
            # The same build is live: kept, not replaced under it.
            rm -rf "${st_staging:?}"
            return 0
        fi
        # An installer re-installs the live build: the tree just checked
        # replaces it (a damaged copy is repaired), the old one renamed out
        # of the way first, then removed.
        # 0700 whatever releases/ passes down (a setgid bit): the mode
        # replaced_name checks.
        if ! st_aside=$(mktemp -d "${RELEASES_DIR}/.replaced-XXXXXXXX") || ! chmod 0700 "$st_aside"; then
            rmdir "$st_aside" 2> /dev/null
            rm -rf "${st_staging:?}"
            FAIL_RESULT=failed
            FAIL_REASON=disk_space
            return 1
        fi
        st_old="${st_aside}/tree"
        # The name it came from, for recover_replaced should this run die
        # between the two renames.
        if ! printf '%s\n' "$STAGED_DIR" > "${st_aside}/name" \
            || ! mv "${RELEASES_DIR}/${STAGED_DIR}" "$st_old"; then
            rm -f "${st_aside}/name"
            rmdir "$st_aside" 2> /dev/null
            rm -rf "${st_staging:?}"
            log "could not replace ${RELEASES_DIR}/${STAGED_DIR}"
            FAIL_RESULT=failed
            FAIL_REASON=disk_space
            return 1
        fi
        if ! mv "$st_staging" "${RELEASES_DIR}/${STAGED_DIR}" \
            || ! chmod 755 "${RELEASES_DIR}/${STAGED_DIR}"; then
            mv "$st_old" "${RELEASES_DIR}/${STAGED_DIR}" 2> /dev/null || true
            rmdir "$st_aside" 2> /dev/null
            rm -rf "${st_staging:?}"
            FAIL_RESULT=failed
            FAIL_REASON=disk_space
            return 1
        fi
        remove_tree "$st_aside"
        return 0
    fi
    if [ -e "${RELEASES_DIR}/${STAGED_DIR}" ] || [ -L "${RELEASES_DIR}/${STAGED_DIR}" ]; then
        # Whatever stands at the name goes, the tree just checked takes its
        # place: a copy damaged since, or one another account put there
        # (releases before the updater gave /opt/fivenines to the agent
        # account), is never run.
        remove_tree "${RELEASES_DIR}/${STAGED_DIR}"
        if [ -e "${RELEASES_DIR}/${STAGED_DIR}" ] || [ -L "${RELEASES_DIR}/${STAGED_DIR}" ]; then
            rm -rf "${st_staging:?}"
            log "could not replace ${RELEASES_DIR}/${STAGED_DIR}"
            FAIL_RESULT=failed
            FAIL_REASON=disk_space
            return 1
        fi
    fi
    if ! mv "$st_staging" "${RELEASES_DIR}/${STAGED_DIR}" \
        || ! chmod 755 "${RELEASES_DIR}/${STAGED_DIR}"; then
        rm -rf "${st_staging:?}"
        FAIL_RESULT=failed
        FAIL_REASON=disk_space
        return 1
    fi
    return 0
}

# Under SELinux Enforcing, where the installer loaded the agent's policy
# module, the release's own module is built and loaded before the switch: a
# release that needs a new permission would otherwise run under the old
# policy. Built in a work directory of root's (the devel Makefile runs m4 on
# every .te there); a module already loaded from the same sources is not
# rebuilt. A build or a load that fails is logged and the switch goes on:
# the health check judges the release as it runs.
load_release_policy() {
    # A user installation loads no policy module (root's alone).
    if [ "$USER_MODE" = "1" ]; then
        return 0
    fi
    lrp_src="${RELEASES_DIR}/${1}/${BINARY_NAME}/selinux"
    if [ ! -f "${lrp_src}/fivenines_agent.te" ] || [ ! -f /usr/share/selinux/devel/Makefile ] \
        || ! command -v semodule > /dev/null 2>&1 \
        || [ "$(getenforce 2> /dev/null)" != "Enforcing" ] \
        || ! semodule -l 2> /dev/null | grep -q '^fivenines_agent\([[:space:]]\|$\)'; then
        return 0
    fi
    lrp_sum=$(cat "${lrp_src}"/*.te "${lrp_src}"/*.fc 2> /dev/null | compute_sha256_stdin)
    if [ -n "$lrp_sum" ] && [ "$(kv "${STATE_DIR}/policy" sha256)" = "$lrp_sum" ]; then
        return 0
    fi
    lrp_work=$(make_work_dir) || return 0
    for lrp_f in fivenines_agent.te fivenines_agent.fc; do
        cp "${lrp_src}/${lrp_f}" "${lrp_work}/${lrp_f}" || {
            rm -rf "$lrp_work"
            return 0
        }
    done
    for lrp_opt in fivenines_agent_docker fivenines_agent_libvirt; do
        if [ -f "${lrp_src}/${lrp_opt}.te" ] && semodule -l 2> /dev/null | grep -q "^${lrp_opt}\([[:space:]]\|\$\)"; then
            cp "${lrp_src}/${lrp_opt}.te" "${lrp_work}/${lrp_opt}.te"
        fi
    done
    if ! (cd "$lrp_work" && make -f /usr/share/selinux/devel/Makefile > /dev/null 2>&1) \
        || [ ! -f "${lrp_work}/fivenines_agent.pp" ]; then
        log "the release's SELinux policy module did not build: the loaded one stays"
        rm -rf "$lrp_work"
        return 0
    fi
    # The record first goes: a run that dies mid-load leaves no record that
    # says the previous module is still the loaded one.
    if ! state_write policy 600 ""; then
        log "could not write the policy record: the loaded module stays"
        rm -rf "$lrp_work"
        return 0
    fi
    lrp_ok=1
    for lrp_pp in "${lrp_work}"/*.pp; do
        semodule -i "$lrp_pp" -X 100 > /dev/null 2>&1 || lrp_ok=0
    done
    rm -rf "$lrp_work"
    if [ "$lrp_ok" = "1" ]; then
        state_write policy 600 "sha256=${lrp_sum}
"
        # A module that brings new types labels what it names only once
        # loaded (the status file's directory, the release trees). Only the
        # trees root made (uid 0: the agent account cannot make one; whatever
        # it left in releases/ is no tree of root's and goes unlabelled,
        # never given the agent's executable label).
        if command -v restorecon > /dev/null 2>&1; then
            restorecon -R "$STATE_DIR" > /dev/null 2>&1 || true
            restorecon "$RELEASES_DIR" > /dev/null 2>&1 || true
            for lrp_tree in "$RELEASES_DIR"/*; do
                if [ ! -L "$lrp_tree" ] && [ -d "$lrp_tree" ] \
                    && [ "$(stat -c '%u' "$lrp_tree" 2> /dev/null)" = "0" ]; then
                    restorecon -R "$lrp_tree" > /dev/null 2>&1 || true
                fi
            done
        fi
        log "loaded the release's SELinux policy module"
    else
        log "the release's SELinux policy module did not load: the loaded one stays"
    fi
    return 0
}

compute_sha256_stdin() {
    if command -v sha256sum > /dev/null 2>&1; then
        sha256sum | cut -d' ' -f1
    elif command -v openssl > /dev/null 2>&1; then
        openssl dgst -sha256 | sed 's/^.*= *//'
    fi
}

# A release that needs a migration ships it as its updater's --migrate; the
# installed updater runs it before switching, and a failure refuses it.
# Remove the release directory just staged (a release refused after its
# smoke tests), unless it is live or committed (a re-run of a build on disk).
discard_staged() {
    if [ -z "${STAGED_DIR:-}" ] || ! valid_release_dir "$STAGED_DIR" \
        || [ "$(release_dir_of "$(live_target)")" = "$STAGED_DIR" ] \
        || is_committed "$STAGED_DIR"; then
        return 0
    fi
    rm -rf "${RELEASES_DIR:?}/${STAGED_DIR:?}"
}

run_migration_hook() {
    rmh="${RELEASES_DIR}/${1}/${BINARY_NAME}/updater/fivenines_updater.sh"
    if [ ! -f "$rmh" ]; then
        return 0
    fi
    # The installation's kind third (user or system): a later release's
    # hook may migrate the two differently.
    rmh_kind=system
    if [ "$USER_MODE" = "1" ]; then
        rmh_kind=user
    fi
    if ! timeout 600 sh "$rmh" --migrate "${2:-}" "$rmh_kind" > /dev/null 2>&1; then
        log "the release's migration hook failed"
        return 1
    fi
    return 0
}

# ---------------------------------------------------------------------------
# Health (see the design's Health section). Sets H_RESULT (installed,
# kept_unconfirmed, rolled back reasons) for the release directory J_DIR.

health_timeout() {
    ht=$((P_INTERVAL * 3))
    if [ "$ht" -lt "$HEALTH_MIN" ]; then
        ht=$HEALTH_MIN
    fi
    if [ "$ht" -gt "$HEALTH_MAX" ]; then
        ht=$HEALTH_MAX
    fi
    printf '%s' "$ht"
}

# Is there room for a switch (SWITCH_ROOM_KB, SWITCH_ROOM_INODES), as the
# agent's account counts it (df's Available leaves out the blocks root alone
# may use), in each directory it writes in (ACTIVE_DIR: the release's updater
# once it is committed)? A free space that cannot be read is none (the
# downloads' rule); a file system that counts no inodes (btrfs) is read on its
# space alone.
room_for_switch() {
    for rfs_dir in "$AGENT_CONFIG_DIR" "$STATE_DIR" "$INSTALL_DIR" "$ACTIVE_DIR" "${AGENT_UNIT%/*}"; do
        if [ -z "$rfs_dir" ]; then
            continue
        fi
        rfs_free=$(df -Pk "$rfs_dir" 2> /dev/null | awk 'NR == 2 { print $4 }')
        if ! valid_uint "$rfs_free" || [ "$rfs_free" -lt "$SWITCH_ROOM_KB" ]; then
            log "not enough room in ${rfs_dir} to change the release: ${rfs_free:-unknown} KB free, ${SWITCH_ROOM_KB} needed"
            return 1
        fi
        rfs_nodes=$(LC_ALL=C stat -f -c '%c %d' "$rfs_dir" 2> /dev/null)
        if valid_uint "${rfs_nodes%% *}" && [ "${rfs_nodes%% *}" -gt 0 ] \
            && valid_uint "${rfs_nodes##* }" && [ "${rfs_nodes##* }" -lt "$SWITCH_ROOM_INODES" ]; then
            log "not enough inodes in ${rfs_dir} to change the release: ${rfs_nodes##* } free, ${SWITCH_ROOM_INODES} needed"
            return 1
        fi
    done
    # A quota of that account's own, which the figures above do not show.
    if agent_out_of_room; then
        log "the agent's account has no room to write in ${AGENT_CONFIG_DIR}, although the disk has (a quota?): the release is not changed"
        return 1
    fi
}

# Does the agent's account find no room (blocks, inodes or quota) where the
# agent writes its records? Proved by a write made there as that account,
# never by the agent's silence; what else could refuse it (a read-only file
# system, permissions) proves nothing. The file has the name of a temporary
# one of the agent's, which the uninstallers know; it is made here (noclobber),
# never one already there or what a link of that name points to.
agent_out_of_room() {
    # shellcheck disable=SC2016 # expanded by the agent's shell
    aor=$(as_agent timeout 10 sh -c \
        'umask 077; f="$1/.progress.fivenines-tmp.$2"; rm -f "$f"; set -C; dd if=/dev/zero bs=4096 count=1 > "$f"; rm -f "$f"' \
        sh "$AGENT_CONFIG_DIR" "$(printf '%08x' "$$")" 2>&1)
    case "$aor" in
        *"No space left on device"* | *"uota exceeded"*) return 0 ;;
    esac
    return 1
}

# Wait for release dir $1 (or, with $2 = at, the launcher target $1) to
# report: H_VERDICT healthy / unconfirmed / answer / timeout / crash_loop.
# $3 = local: progress alone, one tick (a rollback's wait: the version that
# ran before; an API outage never stalls it). Records are read at least once,
# even past the deadline: a run that resumes a transaction late (the timer,
# an hour on) judges what the agent wrote meanwhile.
# The service's processes that end by themselves are counted meanwhile
# (watch_main_process): those that never reported in a window this run opened
# only (SW_RESTARTED), not in a transaction a later run resumes; none in a
# rollback's wait, which one report ends.
# AH_NO_ROOM: the agent's account had no room for its records at some point
# of the window (agent_out_of_room). Kept once seen: the window is the time a
# version gets to report, and this one did not have all of it.
# A start that systemd still waits for is not that time: the window does not
# end before J_TIMEOUT seconds without one, or START_MAX seconds more.
await_health() {
    AH_NO_ROOM=""
    ah_seen=""
    ah_count=0
    ah_ends=0
    ah_main=""
    ah_main_since=""
    ah_main_ended=""
    ah_watch=""
    if [ "${3:-}" != "local" ]; then
        ah_watch=reported
        if [ -n "${SW_RESTARTED:-}" ]; then
            ah_watch=all
        fi
    fi
    ah_want=""
    if [ "${2:-}" != "at" ]; then
        ah_want=$(version_of_dir "$1")
    fi
    AH_PID=""
    AH_VERSION=""
    AH_TICKS=0
    AH_IDLE=0
    AH_INTERVAL=60
    ah_gone=""
    # From the start of a window this run opened, not from here: the machine can
    # be suspended in between.
    ah_look=${HW_LOOK:-$(uptime_s)}
    HW_LOOK=""
    ah_first=$ah_look
    ah_starting=""
    ah_gaps=0
    while :; do
        # The lock, before a pass (which may write the journal: a wider
        # window) and after it (which may decide).
        if ! keep_lock; then
            log "another run holds the installation's lock: this one ends, the next run resumes the transaction"
            exit 1
        fi
        ah_decided=""
        if await_health_once "$@"; then
            ah_decided=1
        elif [ -n "$ah_watch" ] && watch_main_process; then
            H_VERDICT=crash_loop
            ah_decided=1
        fi
        # Before the lock's last check: a rollback's wait asks here, and this
        # write may take seconds.
        if [ -z "$ah_decided" ] && [ -z "$ah_watch" ]; then
            service_main_process
        fi
        if [ -z "$ah_decided" ] && [ -n "$ah_watch" ] && [ -z "$AH_NO_ROOM" ] && agent_out_of_room; then
            AH_NO_ROOM=1
            log "the agent's account has no room to write in ${AGENT_CONFIG_DIR}"
        fi
        # Checked after the pass too when it decided: a commit or a rollback
        # is never made without the lock.
        if ! keep_lock; then
            log "another run holds the installation's lock: this one ends, the next run resumes the transaction"
            exit 1
        fi
        if [ -n "$ah_decided" ]; then
            return 0
        fi
        ah_up=$(uptime_s)
        if valid_uint "$ah_up" && valid_uint "$ah_look" && valid_uint "$J_DEADLINE" \
            && [ "$((ah_up - ah_look))" -gt "$HEALTH_GAP" ] && [ "$ah_gaps" -lt "$HEALTH_GAPS_MAX" ]; then
            ah_gaps=$((ah_gaps + 1))
            ah_gap=$((ah_up - ah_look - HEALTH_POLL))
            log "nothing ran here for ${ah_gap} seconds: the health window ends that much later"
            J_DEADLINE=$((J_DEADLINE + ah_gap))
            if [ -n "$ah_gone" ]; then
                ah_gone=$((ah_gone + ah_gap))
            fi
            if [ -n "$ah_starting" ]; then
                ah_starting=$((ah_starting + ah_gap))
            fi
            if [ -n "$ah_watch" ]; then
                journal_save || true
            fi
        fi
        ah_look=$ah_up
        if [ "$INIT" = "user" ] && valid_uint "$ah_up"; then
            # Nothing restarts a user agent: once none of the installation
            # has run for USER_GONE_GRACE seconds, the one started crashed.
            if [ -n "$(own_agent_pids)" ]; then
                ah_gone=""
            elif [ -z "$ah_gone" ]; then
                ah_gone=$ah_up
            elif [ "$((ah_up - ah_gone))" -ge "$USER_GONE_GRACE" ]; then
                log "no agent of the installation runs any more: it exited"
                H_VERDICT=crash_loop
                return 0
            fi
        fi
        # Or it is about to start the agent again after one that lasted.
        if [ -n "${SM_STARTING:-}" ] || [ "${SM_LIFE:-0}" -ge "$CRASH_LIFE_MAX" ]; then
            ah_starting=$ah_up
        fi
        if ! valid_uint "$ah_up" || ! valid_uint "$J_DEADLINE" \
            || { [ "$ah_up" -ge "$J_DEADLINE" ] && ! start_ended_late; }; then
            break
        fi
        sleep "$HEALTH_POLL"
    done
    # Timed out: what the last records of the new process say.
    log "health window over: progress pid=${AH_PID:-none} ticks=${AH_TICKS} idle=${AH_IDLE}, agent processes seen ${ah_count}, ended by themselves ${ah_ends}"
    H_VERDICT="timeout"
    if [ "$ah_count" -lt 1 ] || ! agent_process_running "$AH_PID" "$1" "${2:-}"; then
        return 0
    fi
    if [ "$AH_TICKS" -ge "$(required_ticks "$AH_INTERVAL")" ]; then
        if read_acked && acked_matches; then
            if [ "$A_OK" -ge 1 ]; then
                H_VERDICT=healthy
            elif [ "$A_ANSWER" -ge 1 ]; then
                H_VERDICT=answer
            elif [ "$A_NETWORK" -ge 1 ]; then
                # Network-class failures only: the network is the suspect,
                # not the release.
                H_VERDICT=unconfirmed
            fi
        fi
        # No send outcome at all after its ticks: the sender is broken.
        return 0
    fi
    if [ "$AH_IDLE" -ge "$REQUIRED_TICKS" ]; then
        # The server switched this host off (its loop passes every 25
        # seconds, whatever the interval): nothing to judge.
        H_VERDICT=unconfirmed
    fi
}

# Past the window's end (await_health): did the agent have less than the
# window's length since systemd last waited for its start, and is there less
# than START_MAX since the window's end, or since the first look of a run that
# came after it?
start_ended_late() {
    valid_uint "$ah_starting" && [ "$ah_up" -lt "$((ah_starting + J_TIMEOUT))" ] || return 1
    sel_end=$J_DEADLINE
    if valid_uint "$ah_first" && [ "$ah_first" -gt "$sel_end" ]; then
        sel_end=$ah_first
    fi
    [ "$ah_up" -lt "$((sel_end + START_MAX))" ]
}

# The service's main process, the last one started when none runs now: its
# PID in SM_PID (empty when it cannot be read, or for an installation with no
# service), and in SM_ENDED whether it ended by itself, the init system about
# to start another. systemd keeps the PID (ExecMainPID) and says auto-restart
# meanwhile, in every version since CentOS 7's 219 (which has no NRestarts);
# supervise-daemon keeps child_pid. An operator's stop or restart, and the
# updater's own, never read as ended: systemd's unit is then inactive or runs
# a new process, and supervise-daemon removed child_pid. systemd also says
# that it still waits for the agent to be ready (SM_STARTING), and how many
# seconds the process that ended had lasted (SM_LIFE, empty when not known).
service_main_process() {
    SM_PID=""
    SM_ENDED=""
    SM_STARTING=""
    SM_LIFE=""
    case "$INIT" in
        systemd)
            smp_said=$(timeout 10 systemctl show -p ExecMainPID -p SubState -p ExecMainStartTimestampMonotonic \
                -p ExecMainExitTimestampMonotonic fivenines-agent.service 2> /dev/null)
            case "$(kv_text "$smp_said" SubState)" in
                auto-restart*)
                    SM_ENDED=1
                    smp_start=$(kv_text "$smp_said" ExecMainStartTimestampMonotonic)
                    smp_end=$(kv_text "$smp_said" ExecMainExitTimestampMonotonic)
                    if valid_uint "$smp_start" && valid_uint "$smp_end" \
                        && [ "$smp_start" -gt 0 ] && [ "$smp_end" -ge "$smp_start" ]; then
                        SM_LIFE=$(((smp_end - smp_start) / 1000000))
                    fi
                    ;;
                start*) SM_STARTING=1 ;;
            esac
            smp=$(kv_text "$smp_said" ExecMainPID)
            ;;
        openrc) smp=$(head -c 32 "${OPENRC_VALUES}/child_pid" 2> /dev/null) ;;
        *) return 0 ;;
    esac
    if ! valid_uint "$smp" || [ "$smp" -le 1 ]; then
        return 0
    fi
    SM_PID=$smp
    if [ "$INIT" = "openrc" ] && [ ! -d "/proc/${SM_PID}" ]; then
        SM_ENDED=1
    fi
}

# Did process $1 report as the version judged? Its own record says so (PID,
# version, boot), read while it ran (ah_seen) or left behind: the service's
# PID alone could be a process of before.
process_reported() {
    case " $ah_seen " in
        *" $1 "*) return 0 ;;
    esac
    read_progress && [ "$P_PID" = "$1" ] && [ "$P_BOOT" = "$(boot_id)" ] || return 1
    [ -z "$ah_want" ] || [ "$P_VERSION" = "$ah_want" ]
}

# One look at the service's main process (await_health): 0 once
# CRASH_PIDS_MAX distinct ones ended by themselves. The init system starts
# such an agent again 5 seconds later; an operator's restart is never one
# (#517), whether the process had reported or not. One that stays alive is a
# slow start, whatever crashed before it. One that never reported counts only
# in the run that restarted the service, and not once it lasted
# CRASH_LIFE_MAX seconds (as systemd dates it, else since the first look at
# it): it is slow then, no crash. An end that falls
# between two looks is missed: the rollback then comes later, never wrongly.
watch_main_process() {
    service_main_process
    wmp_now=$(uptime_s)
    if [ -z "$SM_PID" ] || ! valid_uint "$wmp_now"; then
        return 1
    fi
    if [ "$SM_PID" != "$ah_main" ]; then
        ah_main=$SM_PID
        ah_main_since=$wmp_now
        ah_main_ended=""
    fi
    if [ -z "$SM_ENDED" ] || [ -n "$ah_main_ended" ]; then
        return 1
    fi
    ah_main_ended=1
    if process_reported "$SM_PID"; then
        wmp_when="after it reported"
    elif [ "$ah_watch" = "all" ] && [ "${SM_LIFE:-$((wmp_now - ah_main_since))}" -lt "$CRASH_LIFE_MAX" ]; then
        wmp_when="before its first report"
    else
        return 1
    fi
    ah_ends=$((ah_ends + 1))
    log "agent process ${SM_PID} ended ${wmp_when} (${ah_ends} of ${CRASH_PIDS_MAX})"
    [ "$ah_ends" -ge "$CRASH_PIDS_MAX" ]
}

# One look at the records (await_health): 0 with H_VERDICT set once decided.
await_health_once() {
    read_progress || return 1
    [ "$P_BOOT" = "$(boot_id)" ] || return 1
    if [ -n "$ah_want" ] && [ "$P_VERSION" != "$ah_want" ]; then
        return 1
    fi
    agent_process_running "$P_PID" "$1" "${2:-}" || return 1
    case " $ah_seen " in
        *" $P_PID "*) ;;
        *)
            ah_seen="$ah_seen $P_PID"
            ah_count=$((ah_count + 1))
            ;;
    esac
    AH_PID=$P_PID
    AH_TICKS=$P_TICKS
    AH_IDLE=$P_IDLE
    AH_VERSION=$P_VERSION
    AH_INTERVAL=$P_INTERVAL
    if [ "${3:-}" = "local" ]; then
        if [ "$P_TICKS" -ge 1 ] || [ "$P_IDLE" -ge 1 ]; then
            H_VERDICT=healthy
            return 0
        fi
        return 1
    fi
    # The new version's own interval sizes the window (the previous
    # version's did when it opened).
    widen_health_window
    if [ "$P_TICKS" -ge "$(required_ticks "$P_INTERVAL")" ] && read_acked && acked_matches; then
        if [ "$A_OK" -ge 1 ]; then
            H_VERDICT=healthy
            return 0
        fi
        if [ "$A_ANSWER" -ge "$ANSWER_FAILURES_MAX" ]; then
            H_VERDICT=answer
            return 0
        fi
    fi
    return 1
}

# Is the acked record the new process's own: its pid, its version, this boot
# (a pid reused after a reboot is another process)?
acked_matches() {
    [ "$A_PID" = "$AH_PID" ] && [ "$A_BOOT" = "$(boot_id)" ] && [ "$A_VERSION" = "$AH_VERSION" ]
}

# Two ticks, unless the interval leaves room for one only within the
# window's ceiling (a host collecting about hourly or less often): then one,
# with its send. The first tick comes at the start, the second an interval on.
required_ticks() {
    if [ $(($1 + TICK_MARGIN)) -gt "$HEALTH_MAX" ]; then
        printf '1'
    else
        printf '%s' "$REQUIRED_TICKS"
    fi
}

# Widen the window to the new version's interval (never narrow it).
widen_health_window() {
    wh_timeout=$(health_timeout)
    if valid_uint "$J_TIMEOUT" && valid_uint "$J_DEADLINE" && [ "$wh_timeout" -gt "$J_TIMEOUT" ]; then
        J_DEADLINE=$((J_DEADLINE - J_TIMEOUT + wh_timeout))
        J_TIMEOUT=$wh_timeout
        journal_save || true
    fi
}

# Does process $1 run release dir $2 (or, with $3 = at, launcher target $2)?
agent_process_running() {
    if [ "${3:-}" = "at" ]; then
        agent_process_at "$1" "$2"
    else
        agent_process_of "$1" "$2"
    fi
}

# ---------------------------------------------------------------------------
# The transaction.

# Begin the health window now: deadline on the uptime clock (an NTP step does
# not move it; a reboot opens it again: window_to_reopen). $1: its
# length (default: health_timeout).
start_health_window() {
    J_BOOT=$(boot_id)
    J_TIMEOUT=${1:-$(health_timeout)}
    HW_LOOK=$(uptime_s)
    J_DEADLINE=$((HW_LOOK + J_TIMEOUT))
}

# Does the run that resumes a switch open the health window again? After a
# reboot always: the deadline is on another boot's clock. On the same boot
# once per switch (J_REOPENED, kept in the journal), while an agent of the
# release runs: nobody watched it, and what is left of the window, or nothing,
# says little of the time it had (the machine may have been suspended
# meanwhile). An agent the init system is starting again gets a few seconds to
# appear.
window_to_reopen() {
    [ "$J_BOOT" = "$(boot_id)" ] || return 0
    [ -z "$J_REOPENED" ] || return 1
    wtr_looks=0
    service_main_process
    while [ -n "$SM_ENDED" ] && [ "$wtr_looks" -lt 3 ]; do
        sleep "$HEALTH_POLL"
        wtr_looks=$((wtr_looks + 1))
        service_main_process
    done
    # A user agent has no service: the installation's own processes.
    for wtr_pid in ${SM_PID:-$(own_agent_pids)}; do
        if agent_process_of "$wtr_pid" "$J_DIR"; then
            J_REOPENED=1
            return 0
        fi
    done
    return 1
}

# Switch the live installation to release directory J_DIR: journal first.
# 2: it failed before anything live changed; 1: after; 3 (user mode): the
# running agent did not stop, so nothing was switched.
switch_to_target() {
    # The interval the running agent reports sizes the health window.
    read_progress || true
    J_FROM_LINK=$(live_target)
    # What current names when the switch starts: an installer's install as
    # before moves it without touching the journal (keep_lock).
    LAST_LAUNCHER="$J_FROM_LINK"
    if [ -z "$J_FROM_LINK" ] && legacy_launcher; then
        # The single binary of the oldest releases, moved aside by the
        # installer: what a rollback puts back.
        J_FROM_LINK="$LEGACY_LAUNCHER"
    fi
    J_UNIT_SAVED=""
    SW_UNIT_REFUSED=""
    if [ -n "$AGENT_UNIT" ] && [ -f "$AGENT_UNIT" ]; then
        if cp "$AGENT_UNIT" "${STATE_DIR}/previous-unit" && sync; then
            J_UNIT_SAVED=1
        else
            return 2
        fi
    fi
    prepare_way_back || return 2
    J_PHASE=switching
    journal_save || return 2
    if [ "$INIT" = "user" ] && [ "$J_MODE" != "no-service" ]; then
        # Nothing restarts a user agent: the running one is stopped (and
        # waited for) before the launcher moves, so the version started
        # below is the only one. One that cannot be stopped leaves the
        # switch undone (3): nothing live changed.
        # The stop can take a minute: the lock is held through it (an
        # installer gone meanwhile leaves it to this run), and checked last
        # after it, a stop that failed included, before anything moves.
        if ! stop_user_agent keep-lock; then
            return 3
        fi
    fi
    if ! swap_launcher "${RELEASES_DIR}/${J_DIR}/${BINARY_NAME}/${BINARY_NAME}"; then
        return 1
    fi
    sw_unit="${RELEASES_DIR}/${J_DIR}/${BINARY_NAME}/updater/${RELEASE_UNIT}"
    if [ -n "$AGENT_UNIT" ] && [ -f "$sw_unit" ]; then
        case "$INIT" in
            systemd) place_file "$sw_unit" "$AGENT_UNIT" 644 || return 1 ;;
            openrc) place_file "$sw_unit" "$AGENT_UNIT" 755 || return 1 ;;
        esac
    fi
    if [ "$INIT" = "user" ] && [ "$J_MODE" != "no-service" ]; then
        start_user_agent || log "the agent did not start"
    elif [ "$J_MODE" != "no-service" ]; then
        sw_rc=0
        restart_agent || sw_rc=$?
        if [ "$sw_rc" = "2" ]; then
            # The host's config directory, not the release: no version can
            # run, so the switch fails (rolled back, not held against it).
            return 1
        fi
        if [ "$sw_rc" != "0" ]; then
            log "the agent service did not restart cleanly"
        fi
        # Every process from here on is the new release's (await_health).
        SW_RESTARTED=1
    fi
    # The start may have taken minutes.
    hold_lock_or_end
    start_health_window
    J_PHASE=restarted
    journal_save
}

# Put the previous installation back: launcher, unit (and its SELinux module),
# restart, wait for its progress (bounded, local only: an API outage never
# stalls a rollback). The transaction stays open (1) until the previous
# installation is back in place: the next run tries again. An interrupted
# switch, or one the host's full disk ended, is `failed`, the release not
# held against; anything else is `rolled_back`, the release in the failed
# set.
roll_back() {
    case "$J_REASON" in
        interrupted | disk_space) J_RESULT=failed ;;
        *) J_RESULT=rolled_back ;;
    esac
    J_PHASE=rolling_back
    J_FINISHED=0
    # The previous installation goes back even when the journal cannot be
    # written (a full disk): left at restarted, a later run finds the live
    # release changed and closes the transaction.
    journal_save || log "could not write the journal: rolling back all the same"
    rb_ok=1
    if [ -n "$J_FROM_LINK" ] && [ "$(live_target)" != "$J_FROM_LINK" ]; then
        restore_launcher "$J_FROM_LINK" || {
            log "could not restore the launcher"
            rb_ok=0
        }
    fi
    if [ "$J_UNIT_SAVED" = "1" ] && [ -f "${STATE_DIR}/previous-unit" ] && [ -n "$AGENT_UNIT" ]; then
        case "$INIT" in
            systemd) restore_unit 644 || rb_ok=0 ;;
            openrc) restore_unit 755 || rb_ok=0 ;;
        esac
        if [ "$rb_ok" != "1" ]; then
            log "could not restore the agent's startup definition"
        fi
    fi
    if [ "$rb_ok" != "1" ]; then
        log "the previous installation is not back in place: the next run tries again"
        if [ "$INIT" = "user" ] && [ "$J_MODE" != "no-service" ] && [ -z "$(own_agent_pids)" ]; then
            # Nothing else would start one: the previous binary, which
            # current should name again, runs until the next run (which the
            # agent starts) puts current back; else what current names.
            if [ -n "$J_FROM_LINK" ] && [ -x "$J_FROM_LINK" ]; then
                start_user_agent "$J_FROM_LINK" || log "the agent did not start"
            else
                start_user_agent || log "the agent did not start"
            fi
        fi
        return 1
    fi
    rb_dir=$(release_dir_of "$J_FROM_LINK")
    if [ -n "$rb_dir" ]; then
        # The previous release's own policy module, should the target's
        # have replaced it.
        load_release_policy "$rb_dir"
    fi
    rb_restarted=""
    if [ "$J_MODE" != "no-service" ] && [ "${RB_NO_RESTART:-0}" != "1" ]; then
        if ! restart_agent; then
            log "the previous version's service did not restart: the next run tries again"
            return 1
        fi
        rb_restarted=1
        # The restart may take a minute or two, and what follows deletes.
        hold_lock_or_end
    fi
    # The rejected tree goes (neither live nor committed) once nothing runs
    # from it, and before what follows writes: on a full disk, the room it
    # frees lets the previous agent report and the records be written.
    STAGED_DIR="$J_DIR"
    discard_staged
    if [ -n "$rb_restarted" ] && [ -n "$J_FROM_LINK" ]; then
        start_health_window "$HEALTH_MIN"
        if [ -n "$rb_dir" ]; then
            await_health "$rb_dir" "" local
        else
            await_health "$J_FROM_LINK" at local
        fi
        if [ "$H_VERDICT" != "healthy" ]; then
            log "the previous version did not report progress after the rollback"
        fi
    fi
    # The records last: the previous installation already runs.
    if [ -n "$J_TARGET" ] && [ "$J_RESULT" = "rolled_back" ]; then
        mark_failed "$J_TARGET" "$J_RETRY" || return 1
    fi
    J_PHASE=rolled_back
    journal_save || return 1
    finish_rolled_back
}

finish_rolled_back() {
    drop_way_back
    last_record "$J_TARGET" "$J_FROM" "${J_RESULT:-rolled_back}" "$J_REASON" || return 1
    if [ "$J_REASON" = "disk_space" ] && counted_switch; then
        # Tried again by itself, less and less often, once there is room
        # (room_for_switch), and after days from DISK_TRIES_MAX on: this one
        # counts.
        J_TRIES=""
        if [ "$(disk_tries "$J_TARGET")" -ge "$DISK_TRIES_MAX" ]; then
            back_off_disk "$J_TARGET" || true
            say_set_aside "$J_TARGET"
        else
            back_off_doubling "$J_TARGET" "$REFUSAL_BACKOFF" || true
        fi
    else
        forget_switch
    fi
    J_FINISHED=1
    if ! journal_save; then
        J_FINISHED=0
        return 1
    fi
    log "rolled back from ${J_TARGET} (${J_REASON}) to ${J_FROM:-the previous installation}"
}

# X healthy: the high-water mark moves, X's updater and its units become the
# active ones (never an older updater than the active one), old releases go.
# Every record is written before the transaction is finished: one that fails
# leaves it open, and the next run finishes it.
commit_target() {
    J_PHASE=committed
    J_FINISHED=0
    journal_save || return 1
    finish_commit
}

finish_commit() {
    FC_STEP="the updater's records"
    if ! finish_commit_steps; then
        log "${J_TARGET} is installed, but the end of its update did not finish (${FC_STEP}): the next run goes on with it"
        return "$INSTALLED_UNFINISHED"
    fi
}

# FC_STEP: the step under way, for the line above.
finish_commit_steps() {
    mark_committed "$J_DIR" || return 1
    raise_high_water "$J_TARGET" || return 1
    clear_failed "$J_TARGET" || return 1
    clear_backoff "$J_TARGET" || return 1
    J_TRIES=0
    forget_switch
    drop_way_back
    fc_rel="${RELEASES_DIR}/${J_DIR}/${BINARY_NAME}/updater"
    if [ -f "${fc_rel}/fivenines_updater.sh" ] && ! older_than_updater "$J_TARGET"; then
        FC_STEP="the updater's own files"
        place_file "${fc_rel}/fivenines_updater.sh" "$ACTIVE_UPDATER" 755 || return 1
        if [ "$USER_MODE" != "1" ] && [ -f "${fc_rel}/MIN_VERSION" ]; then
            place_file "${fc_rel}/MIN_VERSION" "${ACTIVE_DIR}/MIN_VERSION" 644 || return 1
        fi
        state_write updater_version 600 "version=${J_TARGET}
" || return 1
        refresh_shell_units "$J_DIR"
        FC_STEP="the updater's units"
        install_updater_units "$fc_rel" || return 1
        FC_STEP="the updater's records"
    fi
    # A tarball an installer handed over: no manifest was read here.
    seed_min_version || return 1
    write_release_record \
        || print_warning "Could not record the installed release in ${INSTALL_DIR}/release_version."
    # An installer's switch (--no-service) leaves the previous agent running
    # until the installer restarts the service: its tree stays until the
    # next commit.
    if [ "$J_MODE" != "no-service" ]; then
        prune_releases
    fi
    last_record "$J_TARGET" "$J_FROM" "$J_RESULT" "$J_REASON" || return 1
    J_FINISHED=1
    if ! journal_save; then
        J_FINISHED=0
        return 1
    fi
    log "committed ${J_TARGET} (${J_RESULT})"
}

# Does the active updater come from a newer release than X? X's files then
# never replace those that came with it.
older_than_updater() {
    otu_active=$(kv "${STATE_DIR}/updater_version" version)
    valid_version "$otu_active" && version_newer "$otu_active" "$1"
}

# The remote shell's units: those of the release directory $1, on a machine that
# has the shell, which is when the file of its socket is there. `shell on` puts it
# there, an update never does, nor does it enable or start a unit. Every unit that
# the release has under that name, the session's service after those it can name and
# the socket last; one that cannot be written ends it, so no unit names another that
# is not there. A unit that this release no longer has stays.
# Called at the commit only: while a release is judged the machine keeps the units it
# had, and a rollback has none to put back. Nothing here fails or holds the update:
# the agent's own is whole, and an installer's re-run repairs the units.
refresh_shell_units() {
    if [ "$INIT" != systemd ] || [ ! -e "${SYSTEMD_DIR}/fivenines-shell.socket" ]; then
        return 0
    fi
    rsu_tree="${RELEASES_DIR}/${1}/${BINARY_NAME}"
    if [ ! -d "${rsu_tree}/shell" ]; then
        return 0
    fi
    # These units run its program as root.
    if ! release_is_roots "${rsu_tree}/${BINARY_NAME}"; then
        log "others than root can change ${rsu_tree}: the remote shell keeps the units it has"
        return 0
    fi
    rsu_reload=""
    rsu_restart=""
    for rsu_new in "${rsu_tree}/shell/"fivenines-shell[!@]*.service \
        "${rsu_tree}/shell/"fivenines-shell@.service "${rsu_tree}/shell/"fivenines-shell*.socket; do
        rsu_unit="${SYSTEMD_DIR}/${rsu_new##*/}"
        # One that the operator masked (a link to /dev/null) stays masked.
        if [ ! -f "$rsu_new" ] || [ "$(readlink "$rsu_unit" 2> /dev/null)" = /dev/null ] \
            || same_content "$rsu_new" "$rsu_unit"; then
            continue
        fi
        if ! place_file "$rsu_new" "$rsu_unit" 644; then
            log "could not write ${rsu_unit}: the remote shell keeps the one it has, and the ones after it were left too"
            break
        fi
        rsu_reload=1
        if [ "${rsu_unit##*/}" = fivenines-shell.socket ]; then
            rsu_restart=1
        fi
    done
    # After a run that was killed halfway the files can be the release's, and systemd
    # not know them yet: it says so itself. Killed between the reload and the restart
    # below, the socket is as its file says at the next boot.
    rsu_unread=$(timeout 30 systemctl show -p Id -p NeedDaemonReload 'fivenines-shell*' 2> /dev/null \
        | awk 'BEGIN { RS = "" } /NeedDaemonReload=yes/ && match($0, /Id=[^\n]*/) { print substr($0, RSTART + 3, RLENGTH - 3) }')
    if [ -n "$rsu_unread" ]; then
        rsu_reload=1
        if printf '%s\n' "$rsu_unread" | grep -qx 'fivenines-shell\.socket' \
            && [ "$(readlink "${SYSTEMD_DIR}/fivenines-shell.socket" 2> /dev/null)" != /dev/null ]; then
            rsu_restart=1
        fi
    fi
    if [ -n "$rsu_reload" ]; then
        timeout 30 systemctl daemon-reload > /dev/null 2>&1 \
            || log "systemd did not read the remote shell's new units"
    fi
    # The socket is as its file says only once it starts again. The others are read
    # as they are at the next session, and a restart would close the door for nothing.
    # An open session goes on, and a socket that is stopped stays so. Only
    # fivenines-shell.socket is started again, should a release have another one.
    if [ -n "$rsu_restart" ]; then
        timeout 30 systemctl try-restart fivenines-shell.socket > /dev/null 2>&1 \
            || log "fivenines-shell.socket was not started again: see systemctl status fivenines-shell.socket"
    fi
}

install_updater_units() {
    case "$INIT" in
        systemd)
            for iuu in fivenines-agent-updater.service fivenines-agent-updater.path fivenines-agent-updater.timer; do
                # A unit the operator masked (a link to /dev/null) stays masked.
                if [ "$(readlink "${SYSTEMD_DIR}/${iuu}" 2> /dev/null)" = /dev/null ]; then
                    continue
                fi
                if [ -f "${1}/${iuu}" ] && ! same_content "${1}/${iuu}" "${SYSTEMD_DIR}/${iuu}"; then
                    place_file "${1}/${iuu}" "${SYSTEMD_DIR}/${iuu}" 644 || return 1
                fi
            done
            # Every time, not only after a change: a reload that failed once
            # is retried when the next run finishes the commit.
            FC_STEP="systemctl daemon-reload"
            systemctl daemon-reload > /dev/null 2>&1 || return 1
            ;;
        openrc)
            if [ -f "${1}/fivenines-agent-updater.openrc" ]; then
                place_file "${1}/fivenines-agent-updater.openrc" "${OPENRC_DIR}/fivenines-agent-updater" 755 || return 1
            fi
            ;;
    esac
}

# Keep the live release and the two newest other committed ones; everything
# else in releases/ goes, and a tree of the layout before the updater.
prune_releases() {
    pr_live=$(release_dir_of "$(live_target)")
    pr_keep=$(committed_dirs | grep -vxF -- "$pr_live" | tail -n 2 | tr '\n' ' ')
    for pr_path in "$RELEASES_DIR"/* "$RELEASES_DIR"/.staging-* "$RELEASES_DIR"/.replaced-*; do
        [ -e "$pr_path" ] || continue
        pr_name=$(basename "$pr_path")
        if [ "$pr_name" = "$pr_live" ]; then
            continue
        fi
        case "$pr_name" in
            .staging-* | .replaced-*) ;;
            *)
                # Only the names the updater gives its trees.
                valid_release_dir "$pr_name" || continue
                ;;
        esac
        case " $pr_keep " in
            *" $pr_name "*) continue ;;
        esac
        if [ "$J_DIR" = "$pr_name" ] && [ "$J_PHASE" != "committed" ]; then
            continue
        fi
        remove_tree "$pr_path"
    done
    if [ -n "$pr_live" ]; then
        remove_legacy_trees
    fi
}

# The agent trees of the layout before the updater, /opt/fivenines/<binary>:
# releases before 1.24 gave them to the agent account. A tree that is not
# root's alone is removed AS the agent, which can then only remove its own
# files; root removes what is left only once nothing in it is another's.
remove_legacy_trees() {
    for rlt in "$INSTALL_DIR"/fivenines-agent-* "$INSTALL_DIR"/fivenines-agent; do
        if [ ! -e "$rlt" ] || [ -L "$rlt" ] || [ ! -d "$rlt" ]; then
            continue
        fi
        remove_tree "$rlt"
    done
}

# A re-install of the live build renames the live tree aside before the new
# one takes its name (stage_tarball): a run that died between the two leaves
# the launcher's target missing. The tree goes back. Only root makes these
# (mktemp -d in releases/, root's alone), and a name is used only when it is
# a release directory's.
recover_replaced() {
    for rr_aside in "$RELEASES_DIR"/.replaced-*; do
        rr_name=$(replaced_name "$rr_aside") || continue
        if [ -d "${rr_aside}/tree" ] && [ ! -L "${rr_aside}/tree" ] \
            && [ ! -e "${RELEASES_DIR}/${rr_name}" ] && [ ! -L "${RELEASES_DIR}/${rr_name}" ]; then
            if mv "${rr_aside}/tree" "${RELEASES_DIR}/${rr_name}"; then
                log "put ${rr_name} back from an interrupted re-install"
            fi
        fi
    done
}

# The release name a .replaced-* directory root made holds, or 1. Only a
# directory of root's alone, mode 0700 (mktemp -d), is one: nothing in it
# can be another account's, so its name file is read (a regular file, 64
# bytes at most). Anything else at such a name (releases before the updater
# gave /opt/fivenines to the agent account) is never read.
replaced_name() {
    [ -d "$1" ] && [ ! -L "$1" ] || return 1
    [ "$(LC_ALL=C stat -c '%u %a' "$1" 2> /dev/null)" = "${OWNER_UID} 700" ] || return 1
    [ -f "${1}/name" ] && [ ! -L "${1}/name" ] || return 1
    rn=$(head -c 64 "${1}/name" 2> /dev/null | head -n 1)
    valid_release_dir "$rn" || return 1
    printf '%s' "$rn"
}

# What a run killed mid-stage left (one tree per attempt under mktemp
# names), removed before the next stage (the setup lock is held). A renamed
# live tree goes only once its name is back in place (recover_replaced);
# anything else at such a name goes unread (remove_tree).
remove_leftover_trees() {
    for rlt_path in "$RELEASES_DIR"/.staging-* "$RELEASES_DIR"/.replaced-*; do
        [ -e "$rlt_path" ] || [ -L "$rlt_path" ] || continue
        case "$rlt_path" in
            */.replaced-*)
                if rlt_name=$(replaced_name "$rlt_path") && [ -d "${rlt_path}/tree" ] \
                    && [ ! -d "${RELEASES_DIR}/${rlt_name}" ]; then
                    continue
                fi
                ;;
        esac
        remove_tree "$rlt_path"
    done
}

# Remove $1, a name in a directory of root's alone, the installers' way
# (remove_as_owner): a link goes itself; root removes only what no other
# account can change while it runs (a root rm -rf of such a tree, BusyBox's
# above all, could be led elsewhere), and what another account owns goes AS
# that account, which can then only remove its own files.
remove_tree() {
    if [ "$USER_MODE" = "1" ]; then
        # The user's own files, in the user's own directory.
        rm -rf -- "$1" 2> /dev/null
        if [ -e "$1" ] || [ -L "$1" ]; then
            log "leaving ${1}: not empty"
        fi
        return 0
    fi
    remove_as_owner "$1" > /dev/null 2>&1 || log "leaving ${1}: not empty"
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


# Health of the restarted target, then commit or roll back.
judge_target() {
    if [ "$J_MODE" = "no-service" ] || [ "$J_MODE" = "first" ]; then
        J_RESULT=installed
        J_REASON=""
        commit_target
        return $?
    fi
    await_health "$J_DIR"
    # Its last reading of the agent's records can take seconds.
    hold_lock_or_end
    case "$H_VERDICT" in
        healthy)
            J_RESULT=installed
            J_REASON=""
            commit_target
            return $?
            ;;
        unconfirmed)
            J_RESULT=kept_unconfirmed
            J_REASON=""
            commit_target
            return $?
            ;;
        answer) J_REASON=api_error ;;
        crash_loop) J_REASON=crash_loop ;;
        *)
            J_REASON=health_timeout
            if [ -n "$AH_NO_ROOM" ]; then
                # It could not report: the host's disk, not the release.
                J_REASON=disk_space
            fi
            ;;
    esac
    roll_back || true
    return 1
}

# Why a switch never reached its judgement: the host's full disk when the
# agent's account has no room now, else an interruption.
switch_cut_short() {
    J_REASON=interrupted
    if agent_out_of_room; then
        J_REASON=disk_space
    fi
    # That write may take seconds, and a rollback follows.
    hold_lock_or_end
}

# A rollback reconcile resumes. Under an installer (which stopped the agent,
# and starts or judges what it installs) it restarts nothing: a previous
# version that cannot start must never keep the documented repair, a re-run
# of the installer, from closing the transaction.
reconcile_roll_back() {
    if [ "$MODE" = "install" ]; then
        RB_NO_RESTART=1
        RECONCILE_LEFT_STOPPED=1
    fi
    rrb_rc=0
    roll_back || rrb_rc=$?
    RB_NO_RESTART=0
    return "$rrb_rc"
}

# Reconcile whatever a crash or a reboot left in the journal, before anything
# else and whatever `enabled` says. 1: the transaction is still open (a
# rollback that could not put the previous installation back, a record that
# could not be written): nothing new starts until a later run closes it.
reconcile() {
    recover_replaced
    journal_load
    if valid_uint "$J_TRIES" && { [ "$J_PHASE" = "closed" ] || [ "$J_FINISHED" = "1" ]; }; then
        # The try an ended switch could not take back.
        forget_switch
        [ -n "$J_TRIES" ] || journal_save || true
    fi
    case "$J_PHASE" in
        "" | closed) return 0 ;;
        staged)
            # Nothing live changed: the staged tree goes unless committed.
            if [ -n "$J_DIR" ] && valid_release_dir "$J_DIR" \
                && ! is_committed "$J_DIR" \
                && [ "$(release_dir_of "$(live_target)")" != "$J_DIR" ]; then
                remove_tree "${RELEASES_DIR}/${J_DIR}"
            fi
            # The target's policy module may have been loaded: the live
            # release's again.
            rc_live=$(release_dir_of "$(live_target)")
            if [ -n "$rc_live" ] && [ "$rc_live" != "$J_DIR" ]; then
                load_release_policy "$rc_live"
            fi
            # The single binary the installer moved aside, when nothing took
            # its place: back behind the launcher.
            if legacy_launcher && ! swap_launcher "$LEGACY_LAUNCHER"; then
                log "could not put the launcher back: the next run tries again"
                return 1
            fi
            # An installer's update stops the agent first: started again
            # (by this installer when it is one: RECONCILE_LEFT_STOPPED).
            if [ "$J_MODE" = "install" ] && [ "$MODE" = "install" ]; then
                RECONCILE_LEFT_STOPPED=1
            fi
            if [ "$J_MODE" = "install" ] && [ "$MODE" != "install" ]; then
                if ! restart_agent; then
                    log "the agent service did not start: the next run tries again"
                    return 1
                fi
            fi
            drop_way_back
            forget_switch
            last_record "$J_TARGET" "$J_FROM" failed interrupted
            J_PHASE=closed
            journal_save || return 1
            ;;
        switching)
            log "an update to ${J_TARGET} was interrupted while switching: rolling back"
            switch_cut_short
            reconcile_roll_back || return 1
            ;;
        restarted)
            if [ "$MODE" = "install" ] && [ -n "$J_FROM_LINK" ] \
                && [ "$(release_dir_of "$(live_target)")" = "$J_DIR" ]; then
                # An installer replaces an unjudged switch (its agent
                # stopped: nothing to judge): the previous installation is
                # put back first, never held against the release, and left to
                # the installer to start.
                log "an update to ${J_TARGET} was never judged: rolling back before the install"
                J_REASON=interrupted
                reconcile_roll_back
                return $?
            fi
            if [ -n "$J_FROM_LINK" ] && [ "$(live_target)" = "$J_FROM_LINK" ]; then
                # A rollback that could not write its journal (a full disk)
                # put the previous installation back: finished now (its
                # restart included), never held against the release.
                log "an update to ${J_TARGET} was rolled back without its journal: finishing the rollback"
                J_REASON=disk_space
                reconcile_roll_back
                return $?
            fi
            if [ "$(release_dir_of "$(live_target)")" != "$J_DIR" ] || [ "$MODE" = "install" ]; then
                # Someone else changed the installation since, or an installer
                # replaces a first install now: left alone, never held
                # against the release.
                drop_way_back
                forget_switch
                last_record "$J_TARGET" "$J_FROM" failed interrupted
                J_PHASE=closed
                journal_save || return 1
                return 0
            fi
            if window_to_reopen; then
                log "no run watched ${J_TARGET} meanwhile: its health window is opened again"
                read_progress || true
                # Never shorter than the window it had on this boot: without
                # its record, a slow agent reads as one that reports each
                # minute.
                rw_length=$(health_timeout)
                if [ "$J_BOOT" = "$(boot_id)" ] && valid_uint "$J_TIMEOUT" \
                    && [ "$J_TIMEOUT" -gt "$rw_length" ] && [ "$J_TIMEOUT" -le "$HEALTH_MAX" ]; then
                    rw_length=$J_TIMEOUT
                fi
                start_health_window "$rw_length"
                # Watched to its end even when that cannot be noted (a full
                # disk): this run decides then. Ending it here, as every
                # later run would, never judged an agent that crashes in a
                # loop.
                journal_save || log "could not write the journal: ${J_TARGET} is judged all the same"
            fi
            judge_target || true
            ;;
        rolling_back)
            reconcile_roll_back || return 1
            ;;
        committed)
            if [ "$J_FINISHED" != "1" ]; then
                finish_commit || return 1
            fi
            ;;
        rolled_back)
            if [ "$J_FINISHED" != "1" ]; then
                finish_rolled_back || return 1
            fi
            ;;
    esac
    case "$J_PHASE" in
        "" | closed) return 0 ;;
        committed | rolled_back) [ "$J_FINISHED" = "1" ] ;;
        *) return 1 ;;
    esac
}

# No room to switch to TARGET, and nothing live changed. Whoever asked:
# --update-now skips the backoff, never this.
refuse_for_disk() {
    discard_staged
    back_off_doubling "$TARGET" "$DOWNLOAD_BACKOFF_MIN" || true
    log "update to ${TARGET}: failed (disk_space)"
    last_record "$TARGET" "$(live_version)" failed disk_space
}

# Move to version TARGET (release dir STAGED_DIR, staged or committed).
run_switch() {
    # A try of an earlier switch still to take back: once more now, else this
    # one could not be counted either.
    forget_switch
    if counted_switch && { ! room_for_switch || valid_uint "$J_TRIES"; }; then
        refuse_for_disk
        return 1
    fi
    # Since the run started: a download takes minutes.
    rs_wait=""
    if [ "$MODE" = "auto" ]; then
        # The service first: one that is stopping is waited for.
        rs_asked=0
        if agent_stopped_by_hand; then
            rs_wait="the agent's service was stopped meanwhile: ${TARGET} waits until it runs again"
        elif request_stands || rs_asked=$?; [ "$rs_asked" = "2" ]; then
            rs_wait="the request for ${TARGET} could not be read again: nothing was changed"
        elif [ "$rs_asked" != "0" ]; then
            rs_wait="${TARGET} is no longer asked for: nothing was changed"
            end_retries ""
        elif ! updater_enabled; then
            rs_wait="automatic updates were turned off meanwhile: nothing was changed"
        fi
    fi
    if [ -n "$rs_wait" ]; then
        log "$rs_wait"
        discard_staged
        last_record "$TARGET" "$(live_version)" failed interrupted
        return 0
    fi
    # The request read again above may carry a newer one.
    note_retry
    J_TARGET="$TARGET"
    J_DIR="$STAGED_DIR"
    J_FROM=$(live_version)
    J_RETRY="$REQ_RETRY"
    J_RESULT=""
    J_REASON=""
    J_REOPENED=""
    J_FINISHED=0
    if [ -z "$(live_target)" ] && ! legacy_launcher && [ "$J_MODE" != "no-service" ]; then
        # Nothing ran before: nothing to roll back to.
        J_MODE=first
    fi
    J_TRIES=""
    if counted_switch; then
        J_TRIES=$(disk_tries "$TARGET")
    fi
    J_PHASE=staged
    if ! journal_save; then
        discard_staged
        switch_back_off
        return 1
    fi
    if ! count_switch; then
        refuse_for_disk
        J_PHASE=closed
        journal_save || true
        return 1
    fi
    last_record "$J_TARGET" "$J_FROM" in_progress ""
    write_status
    load_release_policy "$J_DIR"
    rs_rc=0
    rs_held=""
    if [ "$J_MODE" != "no-service" ] && hold_user_signals; then
        rs_held=1
    fi
    switch_to_target || rs_rc=$?
    if [ "$rs_rc" -eq 2 ]; then
        # Nothing live changed (the host's disk, or its services directory):
        # closed, the release not held against.
        log "switching to ${J_TARGET} failed before anything changed"
        drop_way_back
        discard_staged
        # Once that made room.
        forget_switch
        rs_live=$(release_dir_of "$J_FROM_LINK")
        if [ -n "$rs_live" ]; then
            load_release_policy "$rs_live"
        fi
        if [ -n "$SW_UNIT_REFUSED" ]; then
            last_record "$J_TARGET" "$J_FROM" failed interrupted
            switch_back_off "$UNIT_BACKOFF_MAX"
        else
            last_record "$J_TARGET" "$J_FROM" failed disk_space
            switch_back_off
        fi
        J_PHASE=closed
        journal_save || true
        end_switch_hold
        return 1
    fi
    if [ "$rs_rc" -eq 3 ]; then
        # User mode: the running agent would not exit, even killed (stuck in
        # the kernel). Nothing moved: the same version is started again
        # (it waits for agent.lock), the release not held against.
        log "switching to ${J_TARGET} failed: the running agent did not exit"
        start_user_agent || log "the agent did not start"
        forget_switch
        drop_way_back
        discard_staged
        last_record "$J_TARGET" "$J_FROM" failed interrupted
        switch_back_off
        J_PHASE=closed
        journal_save || true
        end_switch_hold
        return 1
    fi
    if [ "$rs_rc" -ne 0 ]; then
        # Not the release's fault, nor retried at every run: a switch that
        # keeps failing (an immutable unit, a full /etc) would download and
        # restart hourly otherwise.
        log "switching to ${J_TARGET} failed"
        switch_cut_short
        if [ "$J_REASON" != "disk_space" ] || ! counted_switch; then
            # Else backed off once rolled back (finish_rolled_back).
            switch_back_off
        fi
        roll_back || true
        end_switch_hold
        return 1
    fi
    # Held through the whole judgement: an agent seen running may still
    # crash in its first seconds, and a closed output pipe or a hangup must
    # not end the run before its rollback starts the previous one.
    rs_rc=0
    judge_target || rs_rc=$?
    end_switch_hold
    return "$rs_rc"
}

# The end of run_switch's hold (hold_user_signals): an agent runs again (or
# the rollback's restart ran).
end_switch_hold() {
    if [ -n "$rs_held" ]; then
        release_user_signals
        rs_held=""
    fi
}

# Download, verify and stage release TARGET into STAGED_DIR.
fetch_and_stage() {
    WORK=$(make_work_dir) || {
        FAIL_RESULT=failed
        FAIL_REASON=disk_space
        return 1
    }
    TXN_END=$(($(now) + TXN_DEADLINE))
    # What a killed stage left goes first. Room before the manifest: with
    # some for it but none for the key beside it, a sound signature would not
    # verify, and `signature` is held against the release.
    remove_leftover_trees
    if ! room_for_switch; then
        FAIL_RESULT=failed
        FAIL_REASON=disk_space
        return 1
    fi
    load_manifest || return 1
    # Room for the download right before it starts: a request must never make
    # root fill the disk (and its reserved blocks) with a tarball.
    fs_free=$(df -Pk "$STATE_DIR" 2> /dev/null | awk 'NR == 2 { print $4 }')
    if ! valid_uint "$fs_free" || [ "$fs_free" -lt "$DOWNLOAD_ROOM_KB" ]; then
        log "not enough room in ${STATE_DIR} for the download"
        FAIL_RESULT=failed
        FAIL_REASON=disk_space
        return 1
    fi
    fs_cap=$(((fs_free - DOWNLOAD_SPARE_KB) * 1024))
    if [ "$fs_cap" -gt "$TARBALL_CAP" ]; then
        fs_cap="$TARBALL_CAP"
    fi
    fs_tarball="${WORK}/${BINARY_NAME}.tar.gz"
    check_artifact "${BINARY_NAME}.tar.gz" "$fs_tarball" "$fs_cap" || return 1
    stage_tarball "$fs_tarball" "$TARGET" || return 1
    rm -f "$fs_tarball"
    if ! run_migration_hook "$STAGED_DIR" "$(live_version)"; then
        discard_staged
        FAIL_RESULT=refused
        FAIL_REASON=migration_hook
        return 1
    fi
    return 0
}

# True when the request carries another retry nonce than $1, at most once an
# hour, and noted: one that cannot be would be honoured again at every run.
retry_asked() {
    if [ -z "$REQ_RETRY" ] || [ "$REQ_RETRY" = "$1" ]; then
        return 1
    fi
    ra_seen=$(kv "${STATE_DIR}/retry_seen" at)
    if valid_uint "$ra_seen" && [ "$(($(now) - ra_seen))" -lt "$RETRY_INTERVAL" ]; then
        return 1
    fi
    state_write retry_seen 600 "nonce=${REQ_RETRY}
at=$(now)
"
}

# A try made under a retry nonce is the one it asks for, whether it ended a
# wait or not: noted, so that it does not end the wait of that try too.
note_retry() {
    if [ -n "$REQ_RETRY" ] && [ "$REQ_RETRY" != "$(kv "${STATE_DIR}/retry_seen" nonce)" ]; then
        state_write retry_seen 600 "nonce=${REQ_RETRY}
at=$(kv "${STATE_DIR}/retry_seen" at)
" || true
    fi
}

# The decision for a requested version: refused, nothing to do, or a switch
# (downloading first when the version is new here).
handle_request() {
    hr_live=$(live_version)
    if [ "$TARGET" = "$hr_live" ] && [ -n "$(release_dir_of "$(live_target)")" ]; then
        return 0
    fi
    if [ "$MODE" = "auto" ] && agent_stopped_by_hand; then
        log "the agent's service is stopped: ${TARGET} waits until it runs again"
        return 0
    fi
    # Below the oldest version the updaters accept: refused before the failed
    # set and the backoffs, committed here or not, asked by the server or by
    # root.
    if below_min_version "$TARGET"; then
        refuse "$TARGET" "$hr_live" below_min_version
        return 1
    fi
    if [ "$MODE" = "update-now" ]; then
        # The operator asks for it: the failed mark goes, and the count of
        # the switches a full disk ended.
        if is_failed "$TARGET"; then
            clear_failed "$TARGET"
            clear_backoff "$TARGET"
        fi
        clear_disk_tries "$TARGET"
    fi
    if is_held "$TARGET" || set_aside_for_disk "$TARGET"; then
        if is_held "$TARGET"; then
            hr_nonce=$(failed_nonce "$TARGET")
        else
            hr_nonce=$(field_of disk_tries "$TARGET" 3)
            # Its try may have ended before a switch, which counts it.
            if [ "$REQ_RETRY" = "$(kv "${STATE_DIR}/retry_seen" nonce)" ]; then
                hr_nonce=$REQ_RETRY
            fi
        fi
        if retry_asked "$hr_nonce"; then
            take_up_retry "$TARGET"
            clear_backoff "$TARGET"
            clear_disk_tries "$TARGET"
            log "retrying ${TARGET} (new retry nonce)"
        elif ! is_held "$TARGET"; then
            case "$(kv "${STATE_DIR}/last" version) $(kv "${STATE_DIR}/last" result) $(kv "${STATE_DIR}/last" reason)" in
                "$TARGET failed disk_space") ;;
                "$TARGET failed "* | "$TARGET refused "*)
                    # Its last try met something else, which the record says:
                    # only its wait holds it.
                    return 0
                    ;;
            esac
            say_set_aside "$TARGET"
            if [ "$(kv "${STATE_DIR}/last" version) $(kv "${STATE_DIR}/last" reason)" != "$TARGET disk_space" ]; then
                last_record "$TARGET" "$hr_live" failed disk_space
            fi
            return 1
        else
            if failure_recorded "$TARGET"; then
                # The agent may not have reported it yet: kept whole, its
                # time included (#512).
                log "refusing ${TARGET}: failed_before"
            else
                refuse "$TARGET" "$hr_live" failed_before
            fi
            return 1
        fi
    fi
    hr_until=$(backoff_until "$TARGET")
    if valid_uint "$hr_until" && [ "$(now)" -lt "$hr_until" ] && [ "$MODE" != "update-now" ]; then
        # Whatever failed: a nonce not honoured yet does not wait. The line
        # stays, so that the next wait goes on doubling from this one, and a
        # run cut short is not started again by the same nonce.
        if ! retry_asked "$(kv "${STATE_DIR}/retry_seen" nonce)"; then
            return 0
        fi
        log "retrying ${TARGET} (new retry nonce)"
    fi
    # A floor above TARGET may have been set aside: read again first. Said as
    # a download that failed, never as this release's fault.
    if floor_unproven "$TARGET"; then
        if ! prove_floor; then
            back_off_doubling "$TARGET" "$DOWNLOAD_BACKOFF_MIN" || true
            note_retry
            log "update to ${TARGET}: failed (download)"
            last_record "$TARGET" "$hr_live" failed download
            return 1
        fi
        if below_min_version "$TARGET"; then
            refuse "$TARGET" "$hr_live" below_min_version
            return 1
        fi
    fi
    note_retry
    # No high-water mark yet (a first switch that never committed): the live
    # version is the floor.
    hr_hw=$(high_water)
    if [ -z "$hr_hw" ]; then
        hr_hw=$hr_live
    fi
    if [ -n "$hr_hw" ] && ! version_newer "$TARGET" "$hr_hw"; then
        # At or below the high-water mark: committed healthy here and still
        # on disk, or refused (A1).
        STAGED_DIR=$(committed_dir_of "$TARGET")
        if [ -z "$STAGED_DIR" ]; then
            refuse "$TARGET" "$hr_live" below_high_water
            return 1
        fi
        J_MODE=switch
        J_SIGNED=1
        run_switch
        return $?
    fi
    FAIL_RESULT=""
    FAIL_REASON=""
    # An earlier request of this run's (updater_main) may have set them.
    FAIL_BINARY=0
    FAIL_NO_VERSION=0
    last_record "$TARGET" "$hr_live" in_progress ""
    write_status
    if ! fetch_and_stage; then
        if [ "$FAIL_REASON" = "download" ] || [ "$FAIL_REASON" = "disk_space" ]; then
            back_off_doubling "$TARGET" "$DOWNLOAD_BACKOFF_MIN"
        elif [ "$FAIL_REASON" = "check_timeout" ] || [ "${FAIL_NO_VERSION:-0}" = "1" ]; then
            # A check that ran out of time: the host. No version printed: the
            # host or the release (a binary this host cannot run). Retried,
            # but less and less often.
            back_off_doubling "$TARGET" "$REFUSAL_BACKOFF"
        else
            set_backoff "$TARGET" "$REFUSAL_BACKOFF" 0
            # The release itself is broken (its binary's version, imports or
            # migration hook): refused until a new retry nonce, not retried
            # hourly. A manifest or a digest that does not match is the
            # mirror's doing: retried after the backoff.
            if [ "${FAIL_BINARY:-0}" = "1" ]; then
                mark_failed "$TARGET" "$REQ_RETRY"
            fi
            case "$FAIL_REASON" in
                check_imports | migration_hook) mark_failed "$TARGET" "$REQ_RETRY" ;;
            esac
        fi
        log "update to ${TARGET}: ${FAIL_RESULT} (${FAIL_REASON})"
        last_record "$TARGET" "$hr_live" "${FAIL_RESULT:-failed}" "${FAIL_REASON:-download}"
        return 1
    fi
    J_MODE=update
    J_SIGNED=1
    run_switch
}

# Does the last record already say how version $1, in the failed set, failed
# here? The refusals named are those that put a release in it before a switch.
# Never a `failed` one: that is a later try an installer made of it, which
# something else ended (a full disk, an interruption), or one closed by the
# next run (close_last_record).
failure_recorded() {
    [ "$(kv "${STATE_DIR}/last" version)" = "$1" ] || return 1
    case "$(kv "${STATE_DIR}/last" result) $(kv "${STATE_DIR}/last" reason)" in
        rolled_back\ * | "refused check_imports" | "refused migration_hook" | "refused version_mismatch") return 0 ;;
    esac
    return 1
}

refuse() {
    log "refusing ${1}: ${3}"
    last_record "$1" "$2" refused "$3"
}

# ---------------------------------------------------------------------------
# The status file the agent reads (root:fivenines 0640, key=value lines).

write_status() {
    ws_enabled=1
    if ! updater_enabled; then
        ws_enabled=0
    fi
    ws_on_disk=""
    for ws_dir in $(committed_dirs); do
        if [ -d "${RELEASES_DIR}/${ws_dir}" ]; then
            ws_v=$(version_of_dir "$ws_dir")
            if below_min_version "$ws_v"; then
                # Never accepted again: not offered.
                continue
            fi
            case " $ws_on_disk " in
                *" $ws_v "*) ;;
                *) ws_on_disk="${ws_on_disk:+$ws_on_disk }$ws_v" ;;
            esac
        fi
    done
    ws_uv=$(kv "${STATE_DIR}/updater_version" version)
    valid_version "$ws_uv" || ws_uv=""
    lf="${STATE_DIR}/last"
    state_write status 640 "updater=${INIT}
updater_version=${ws_uv}
enabled=${ws_enabled}
last_run=$(now)
high_water=$(high_water)
min_version=$(min_version)
on_disk=${ws_on_disk}
last_version=$(kv "$lf" version)
last_from=$(kv "$lf" from)
last_result=$(kv "$lf" result)
last_reason=$(kv "$lf" reason)
last_at=$(kv "$lf" at)
" group
}

# The local veto (I5): enabled=0 in a configuration only root can change.
# A configuration others could change is not one the operator wrote: off.
updater_enabled() {
    if [ ! -e "$UPDATER_CONF" ] && [ ! -L "$UPDATER_CONF" ]; then
        return 0
    fi
    if [ "$USER_MODE" = "1" ]; then
        # The user's own file, which no other account can change (its
        # group's members included: the installers write it 0644).
        if [ -L "$UPDATER_CONF" ] || [ ! -f "$UPDATER_CONF" ] || ! owner_only_path "$UPDATER_CONF" \
            || [ -n "$(find "$UPDATER_CONF" -prune -perm -020 2> /dev/null)" ]; then
            return 1
        fi
    elif [ -L "$UPDATER_CONF" ] || ! root_only_chain "$UPDATER_CONF"; then
        return 1
    fi
    [ "$(kv "$UPDATER_CONF" enabled)" != "0" ]
}

set_enabled() {
    if [ -L "$UPDATER_CONF" ] || { [ -e "$UPDATER_CONF" ] && [ ! -f "$UPDATER_CONF" ]; }; then
        print_error "${UPDATER_CONF} is not a regular file."
        return 1
    fi
    se_tmp="${UPDATER_CONF}.fivenines-new"
    rm -f "$se_tmp"
    # Where releases come from stays as it is (read_server_record): a file
    # that cannot be read (2) is never replaced by one without it.
    se_server=""
    if [ -e "$UPDATER_CONF" ] && ! se_server=$(grep -E '^(server|ca_file)=' "$UPDATER_CONF" || [ "$?" -eq 1 ]); then
        print_error "Could not read ${UPDATER_CONF}."
        return 1
    fi
    if ! { printf '# Automatic agent updates: enabled=1 on, enabled=0 off (the server never overrides off).\nenabled=%s\n' "$1" && { [ -z "$se_server" ] || printf '%s\n' "$se_server"; }; } > "$se_tmp" \
        || { [ "$USER_MODE" != "1" ] && ! chown 0:0 "$se_tmp"; } \
        || ! chmod 644 "$se_tmp" || ! mv -f "$se_tmp" "$UPDATER_CONF"; then
        rm -f "$se_tmp"
        return 1
    fi
}

# User mode: the status the agent reports says at once what --enable or
# --disable decided (no timer runs the updater: the agent starts it only
# when there is work, so the next run could be far off). Only its enabled
# line changes; last_run stays the last run's. A status that is not a
# regular file of this installation's (in an updater/ the updater made, its
# marker there) is left to the next run, and so is the status while a live
# process holds the installation's lock: that run writes it (it reads the
# veto as it writes), and taking the lock here could make a --lock-held run
# whose installer is gone take this for a run resuming its transaction and
# end. A run starting between the check and the write is the window left.
refresh_status_enabled() {
    [ "$USER_MODE" = "1" ] || return 0
    rse_file="${STATE_DIR}/status"
    if [ -L "$rse_file" ] || [ ! -f "$rse_file" ] || [ -L "$STATE_DIR" ] \
        || [ -L "${STATE_DIR}/${USER_DIR_MARKER}" ] || [ ! -f "${STATE_DIR}/${USER_DIR_MARKER}" ]; then
        return 0
    fi
    # Before prepare_user: the owner updater_enabled checks the file for.
    OWNER_UID=$(id -u) || return 0
    rse_holder=$(readlink "${INSTALL_DIR}/updater.lock" 2> /dev/null)
    if [ -n "$rse_holder" ] \
        && [ "${rse_holder%%:*}:$(proc_start "${rse_holder%%:*}")" = "$rse_holder" ]; then
        return 0
    fi
    rse_on=1
    updater_enabled || rse_on=0
    if rse_new=$(sed "s/^enabled=.*/enabled=${rse_on}/" "$rse_file" 2> /dev/null); then
        state_write status 640 "${rse_new}
" || true
    fi
}

# For --status: the file as the last run wrote it, but for its enabled line,
# which says what --enable or --disable decided since. The agent goes on reading
# the file, which the next run writes.
print_status() {
    if [ "$USER_MODE" = "1" ]; then
        # As in refresh_status_enabled.
        OWNER_UID=$(id -u) || return 0
    fi
    ps_on=1
    updater_enabled || ps_on=0
    sed "s/^enabled=.*/enabled=${ps_on}/" "${STATE_DIR}/status" 2> /dev/null || true
}

# ---------------------------------------------------------------------------
# Preconditions: the paths this script runs from and writes to are root's
# alone, up to /.

# User mode, when this script runs from a directory holding a start.sh (a
# user installation, fivenines_setup_user.sh): every path is that
# directory's. A system copy runs from directories of root's alone, where
# no start.sh is.
detect_user_mode() {
    case "$0" in
        */*) dum_dir=${0%/*} ;;
        *) dum_dir=. ;;
    esac
    dum_dir=$(cd "$dum_dir" 2> /dev/null && pwd -P) || return 0
    if [ ! -f "${dum_dir}/start.sh" ] || [ -L "${dum_dir}/start.sh" ]; then
        return 0
    fi
    USER_MODE=1
    INSTALL_DIR=$dum_dir
    RELEASES_DIR="${dum_dir}/releases"
    LAUNCHER="${dum_dir}/current"
    LEGACY_LAUNCHER=""
    ACTIVE_DIR=$dum_dir
    ACTIVE_UPDATER="${dum_dir}/fivenines_updater.sh"
    UPDATER_CONF="${dum_dir}/updater.conf"
    STATE_DIR="${dum_dir}/updater"
    AGENT_CONFIG_DIR=""
    AGENT_USER=""
}

# The start time of process $1 (clock ticks since boot, /proc/PID/stat's
# 22nd field, read after the command name, which may hold spaces): with its
# PID, what names a lock's holder (a PID alone is reused).
proc_start() {
    ps_stat=$(sed 's/.*) //' "/proc/${1}/stat" 2> /dev/null) || return 0
    # A zombie (killed, not reaped yet) is no holder, as user_lock_script
    # reads it.
    case "$ps_stat" in
        Z*) return 0 ;;
    esac
    printf '%s\n' "$ps_stat" | cut -d' ' -f20
}

# The lock a user installation's updater and its installers share: a link
# at $1/updater.lock whose target is the holder's PID and start time, made
# in one step by ln. One whose holder is gone (another process, or none,
# has that PID now) is taken over once, under a second link made the same
# way (.takeover), only while the lock still names that holder. Prints the
# lock's path (exit 0), or its holder's PID and the path (exit 1). Identical
# in the updater and the user installers (ci/build-scripts.sh).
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

# User mode: releases/ and updater/ hold a marker file (USER_DIR_MARKER)
# written when the updater made them. The uninstallers remove the two
# whole, so only with it: a directory of the user's own that shares the
# name (an install directory of $HOME/bin) is refused here and left alone
# there.
claim_user_dir() {
    if [ -L "$1" ] || { [ -e "$1" ] && [ ! -d "$1" ]; }; then
        print_error "${1} is not a directory."
        return 1
    fi
    if [ ! -d "$1" ]; then
        mkdir "$1" || return 1
        if ! printf 'Made by the fivenines agent updater: its uninstaller removes this directory whole.\n' > "${1}/${USER_DIR_MARKER}"; then
            rm -f "${1}/${USER_DIR_MARKER}"
            rmdir "$1" 2> /dev/null
            return 1
        fi
        return 0
    fi
    if [ -L "${1}/${USER_DIR_MARKER}" ] || [ ! -f "${1}/${USER_DIR_MARKER}" ]; then
        print_error "${1} was not made by the updater: refusing to act there."
        return 1
    fi
}

# User mode: the installation is this user's, its config directory the one
# its start.sh exports (what the agent runs with).
prepare_user() {
    for pp_tool in timeout sed grep awk tar gzip find stat readlink cut; do
        if ! command -v "$pp_tool" > /dev/null 2>&1; then
            print_error "The updater needs ${pp_tool}."
            return 1
        fi
    done
    AGENT_UID=$(id -u) && AGENT_GID=$(id -g) || return 1
    OWNER_UID=$AGENT_UID
    AGENT_USER=$(id -un 2> /dev/null) || AGENT_USER=$AGENT_UID
    if [ "$(LC_ALL=C stat -c '%u' "$INSTALL_DIR" 2> /dev/null)" != "$OWNER_UID" ] \
        || ! owner_only_path "$INSTALL_DIR"; then
        print_error "${INSTALL_DIR} is not this user's alone: refusing to act there."
        return 1
    fi
    AGENT_CONFIG_DIR=$(sed -n 's/^export CONFIG_DIR="\(.*\)"$/\1/p' "${INSTALL_DIR}/start.sh" 2> /dev/null | head -n 1)
    case "$AGENT_CONFIG_DIR" in
        "")
            print_error "${INSTALL_DIR}/start.sh exports no CONFIG_DIR."
            return 1
            ;;
        /*) ;;
        *) AGENT_CONFIG_DIR="${INSTALL_DIR}/${AGENT_CONFIG_DIR}" ;;
    esac
    if [ ! -d "$AGENT_CONFIG_DIR" ]; then
        print_error "The agent's config directory (${AGENT_CONFIG_DIR}) is not a directory."
        return 1
    fi
    claim_user_dir "$STATE_DIR" || return 1
    chmod 700 "$STATE_DIR" || return 1
    TMPDIR="$STATE_DIR"
    export TMPDIR
    find "$STATE_DIR" -maxdepth 1 -type d -name 'tmp.*' -mmin +120 -exec rm -rf {} \; 2> /dev/null || true
    claim_user_dir "$RELEASES_DIR" || return 1
    chmod 755 "$RELEASES_DIR" && chmod g-s "$RELEASES_DIR" || return 1
    if [ ! -L "$LAUNCHER" ] && [ -e "$LAUNCHER" ]; then
        print_error "${LAUNCHER} is not a link."
        return 1
    fi
    detect_init
    pick_as_agent
    prepare_binary_name
}

# The agent binary's name: the live one's, else this host's.
prepare_binary_name() {
    BINARY_NAME=""
    pp_live=$(live_target)
    case "$pp_live" in
        */fivenines-agent-linux-amd64 | */fivenines-agent-linux-arm64 | \
            */fivenines-agent-alpine-amd64 | */fivenines-agent-alpine-arm64)
            BINARY_NAME=$(basename "$pp_live")
            ;;
    esac
    if [ -z "$BINARY_NAME" ]; then
        select_agent_binary > /dev/null || return 1
    fi
    return 0
}

prepare() {
    if [ "$USER_MODE" = "1" ]; then
        prepare_user
        return
    fi
    if [ "$(id -u)" -ne 0 ]; then
        print_error "The updater runs as root."
        return 1
    fi
    for pp_tool in timeout sed grep awk tar gzip find stat readlink; do
        if ! command -v "$pp_tool" > /dev/null 2>&1; then
            print_error "The updater needs ${pp_tool}."
            return 1
        fi
    done
    if ! AGENT_UID=$(id -u "$AGENT_USER" 2> /dev/null) || ! AGENT_GID=$(id -g "$AGENT_USER" 2> /dev/null); then
        print_error "There is no ${AGENT_USER} account."
        return 1
    fi
    if [ "$AGENT_UID" = "0" ]; then
        print_error "The ${AGENT_USER} account must not be root."
        return 1
    fi
    if [ ! -d "$STATE_DIR" ] && [ ! -L "$STATE_DIR" ]; then
        mkdir -p "$STATE_DIR" || return 1
    fi
    if [ -L "$STATE_DIR" ] || [ ! -d "$STATE_DIR" ]; then
        print_error "${STATE_DIR} is not a directory."
        return 1
    fi
    chown "0:${AGENT_GID}" "$STATE_DIR" && chmod 750 "$STATE_DIR" || return 1
    # Work directories (a tarball of ~100 MB) on disk, not in a tmpfs /tmp;
    # each one 0700 root inside this root-owned directory.
    TMPDIR="$STATE_DIR"
    export TMPDIR
    if command -v restorecon > /dev/null 2>&1; then
        restorecon -R "$STATE_DIR" > /dev/null 2>&1 || true
    fi
    for pp_path in "$STATE_DIR" "$INSTALL_DIR"; do
        if ! root_only_chain "$pp_path"; then
            print_error "${pp_path} is not root's alone: refusing to act there."
            return 1
        fi
    done
    if [ -L "$RELEASES_DIR" ] || { [ -e "$RELEASES_DIR" ] && [ ! -d "$RELEASES_DIR" ]; }; then
        print_error "${RELEASES_DIR} is not a directory."
        return 1
    fi
    if [ ! -d "$RELEASES_DIR" ]; then
        mkdir "$RELEASES_DIR" || return 1
    fi
    # g-s: an older release's agent account could set it, and a setgid
    # releases/ would make root's mktemp directories 2700.
    chown 0:0 "$RELEASES_DIR" && chmod 755 "$RELEASES_DIR" && chmod g-s "$RELEASES_DIR" || return 1
    if [ -L "$ACTIVE_DIR" ] || { [ -e "$ACTIVE_DIR" ] && [ ! -d "$ACTIVE_DIR" ]; }; then
        print_error "${ACTIVE_DIR} is not a directory."
        return 1
    fi
    mkdir -p "$ACTIVE_DIR" && chown 0:0 "$ACTIVE_DIR" && chmod 755 "$ACTIVE_DIR" || return 1
    if ! root_only_chain "$ACTIVE_DIR"; then
        print_error "${ACTIVE_DIR} is not root's alone: refusing to act there."
        return 1
    fi
    if [ -L "$LAUNCHER" ] || [ ! -e "$LAUNCHER" ]; then
        :
    else
        print_error "${LAUNCHER} is not a link."
        return 1
    fi
    detect_init
    prepare_binary_name
}

# The records state_write makes (tests/test_updater_state.py keeps the list
# whole): what a killed run left of one is named .<record>.XXXXXX.
STATE_RECORDS="backoff committed disk_tries failed high_water journal last min_version min_version_checked min_version_ignored min_version_refresh min_version_tried policy retry_seen status updater_version"

# The state directory holds what this script alone wrote. Called under the
# lock, before anything in it is read.
clean_state_dir() {
    if [ "$USER_MODE" != "1" ]; then
        set_aside_foreign_state || return 1
        # Old work directories (make_work_dir): a run that was killed leaves
        # its own.
        for csd_tmp in "$STATE_DIR"/tmp.*; do
            if [ -n "$(find "$csd_tmp" -maxdepth 0 -type d -mmin +120 -print 2> /dev/null)" ]; then
                remove_tree "$csd_tmp"
            fi
        done
    fi
    # A write cut before its rename (state_write); no other run writes now,
    # but --min-version-refresh, which takes no lock, may.
    for csd_name in $STATE_RECORDS; do
        if [ "$csd_name" = min_version_refresh ]; then
            continue
        fi
        for csd_tmp in "${STATE_DIR}/.${csd_name}."??????; do
            if [ -f "$csd_tmp" ] && [ ! -L "$csd_tmp" ]; then
                rm -f "$csd_tmp"
            fi
        done
    done
}

# What is not root's alone in the state directory (another owner, group or
# others may write it, a link, neither a file nor a directory): a restored
# backup, a chown -R. A second name (a backup made of hard links) gives
# nobody the right to write the file: such a record counts, or the floor and
# an open journal would be lost with it.
foreign_state() {
    find "$STATE_DIR" -mindepth 1 -maxdepth 1 \( ! -user 0 -o -type l -o -perm -020 -o -perm -002 \
        -o ! \( -type f -o -type d -o -type l \) \) "$@" 2> /dev/null
}

# Moved unread into a directory of root's own, and said: each record then
# reads as on a host where nothing ran yet, and the next run finds nothing to
# say. The local veto is not here (UPDATER_CONF), and the oldest accepted
# version is read again from the live release (seed_min_version), then from
# the latest one before a version it could refuse (floor_unproven).
set_aside_foreign_state() {
    if ! sfs_names=$(foreign_state -print); then
        print_error "Could not check who owns the records in ${STATE_DIR}."
        return 1
    fi
    if [ -z "$sfs_names" ]; then
        return 0
    fi
    if ! sfs_dir=$(mktemp -d "${STATE_DIR}/set-aside.XXXXXXXX") \
        || ! foreign_state -exec mv -f {} "${sfs_dir}/" \; \
        || ! sfs_left=$(foreign_state -print) || [ -n "$sfs_left" ]; then
        print_error "Records in ${STATE_DIR} are not root's alone and could not be set aside: refusing to act on them."
        return 1
    fi
    log "not root's alone in ${STATE_DIR}, set aside unread in ${sfs_dir##*/}: $(printf '%s' "$sfs_names" | sed 's|.*/||' | tr '\n' ' ' | tr -c '[:alnum:]._ -' '?' | cut -c1-300)"
}

# The lock the installers share (setup_lock_script): a manual update and an
# automatic one never overlap. --lock-held: an installer that holds it runs
# this script itself, which is checked, not believed.
take_lock() {
    if [ "$USER_MODE" = "1" ]; then
        if [ "${LOCK_HELD:-0}" = "1" ]; then
            LOCK_CALLER="${PPID}:$(proc_start "$PPID")"
            CALLER_LOCK="${INSTALL_DIR}/updater.lock"
            if [ "$(readlink "$CALLER_LOCK" 2> /dev/null)" = "$LOCK_CALLER" ]; then
                SETUP_LOCK=""
                return 0
            fi
            print_error "--lock-held, but the installation's lock is not held by the caller."
            return 1
        fi
        LOCK_ME="$$:$(proc_start "$$")"
        tl_rc=0
        tl_out=$(sh -c "$(user_lock_script)" sh "$INSTALL_DIR" "$$") || tl_rc=$?
        if [ "$tl_rc" -ne 0 ]; then
            return 1
        fi
        SETUP_LOCK="$tl_out"
        return 0
    fi
    if [ "${LOCK_HELD:-0}" = "1" ]; then
        for tl_path in /run/fivenines_setup.lock /etc/fivenines_setup.lock; do
            if [ "$(readlink "$tl_path" 2> /dev/null)" = "$PPID" ]; then
                LOCK_CALLER=$PPID
                CALLER_LOCK=$tl_path
                SETUP_LOCK=""
                return 0
            fi
        done
        print_error "--lock-held, but the setup lock is not held by the caller."
        return 1
    fi
    tl_rc=0
    tl_out=$(sh -c "$(setup_lock_script)" sh "$$") || tl_rc=$?
    if [ "$tl_rc" -ne 0 ]; then
        return 1
    fi
    SETUP_LOCK="$tl_out"
    return 0
}

release_lock() {
    if [ -n "${SETUP_LOCK:-}" ]; then
        rl_holder=$(readlink "$SETUP_LOCK" 2> /dev/null)
        if [ "$rl_holder" = "$$" ] || { [ "$USER_MODE" = "1" ] && [ "$rl_holder" = "${LOCK_ME:-}" ]; }; then
            rm -f "$SETUP_LOCK"
        fi
    fi
    if [ -n "${WORK:-}" ] && [ -d "$WORK" ]; then
        rm -rf "$WORK"
    fi
}

# The latest release's version, as a hint for --update-now: an untrusted
# word, which then goes through the whole transaction like a request.
latest_version_hint() {
    TXN_END=$(($(now) + 60))
    lvh=$(mktemp) || return 1
    if fetch_from_release latest VERSION "$lvh" 64; then
        lvh_v=$(head -n 1 "$lvh" | tr -d '\r')
        rm -f "$lvh"
        if valid_version "$lvh_v"; then
            printf '%s' "$lvh_v"
            return 0
        fi
        return 1
    fi
    rm -f "$lvh"
    return 1
}

# No transaction is open: an attempt still recorded in progress ended without
# its word (a kill during the download, a disk that refused it). Else a server
# would read it as running for as long as nothing new is asked for.
close_last_record() {
    clr_file="${STATE_DIR}/last"
    [ "$(kv "$clr_file" result)" = "in_progress" ] || return 0
    last_record "$(kv "$clr_file" version)" "$(kv "$clr_file" from)" failed interrupted || true
}

run_once() {
    if ! reconcile; then
        log "an earlier update is not closed yet (see above): nothing new starts"
        write_status
        return 1
    fi
    close_last_record
    # After the reconcile, which downloads nothing: whatever is wrong with the
    # record, an update cut short is closed and the agent runs again.
    read_release_source
    if ! updater_enabled && [ "$MODE" = "auto" ]; then
        write_status
        return 0
    fi
    case "$MODE" in
        auto)
            ro_asked=0
            read_request || ro_asked=$?
            if [ "$ro_asked" != "0" ]; then
                # Withdrawn, never one that could not be read: a retry goes on.
                if [ "$ro_asked" = "1" ]; then
                    end_retries ""
                fi
                write_status
                return 0
            fi
            TARGET="$REQ_VERSION"
            end_retries "$TARGET"
            ;;
        update-now)
            TARGET="$UPDATE_TO"
            REQ_RETRY=""
            if [ -z "$TARGET" ]; then
                if ! TARGET=$(latest_version_hint); then
                    print_error "Could not learn the latest release's version."
                    write_status
                    return 1
                fi
                # An unsigned hint: never a way back to an older release.
                ro_live=$(live_version)
                if [ -n "$ro_live" ] && ! version_newer "$TARGET" "$ro_live"; then
                    print_success "Release ${ro_live} runs; the latest release is ${TARGET}: nothing to do."
                    write_status
                    return 0
                fi
            fi
            print_success "Updating to release ${TARGET}."
            ;;
    esac
    hr_rc=0
    handle_request || hr_rc=$?
    write_status
    return "$hr_rc"
}

# ---------------------------------------------------------------------------
# The daily read of the latest release's MIN_VERSION: off unless root turned
# it on (--min-version-refresh on). Nothing is installed, and the local veto
# does not stop it. Its files in STATE_DIR: min_version_refresh (enabled=,
# written by the option alone), min_version_tried (at= the last try, version=
# the last release read) and min_version_checked (at= the last read that
# succeeded).

set_min_version_refresh() {
    state_write min_version_refresh 600 "enabled=${1}
"
}

# Is the time $1 less than $2 seconds ago? (One in the future is not: a
# clock that went back never holds the read off.)
within() {
    valid_uint "$1" || return 1
    wi_age=$(($(now) - $1))
    [ "$wi_age" -ge 0 ] && [ "$wi_age" -lt "$2" ]
}

min_version_read_due() {
    [ "$(kv "${STATE_DIR}/min_version_refresh" enabled)" = "1" ] || return 1
    # A floor set aside since the last read does not wait for the day to pass.
    { [ -n "$(set_aside_floors)" ] || ! within "$(kv "${STATE_DIR}/min_version_checked" at)" "$MIN_VERSION_PERIOD"; } \
        && ! within "$(kv "${STATE_DIR}/min_version_tried" at)" "$MIN_VERSION_RETRY"
}

# One read, when it is due (min_version_read_due): at the end of an automatic
# run, whose request is dealt with by then. One small request
# (latest/VERSION); only a release not read yet, or a floor set aside since,
# costs its manifest, signature, VERSION and MIN_VERSION, checked as an update
# checks them.
refresh_min_version() {
    rfm_seen=$(kv "${STATE_DIR}/min_version_tried" version)
    valid_version "$rfm_seen" || rfm_seen=""
    # Before the read: one cut short is a try too.
    state_write min_version_tried 600 "at=$(now)
version=${rfm_seen}
" || return 1
    read_latest_min_version "$rfm_seen" || return 1
    if [ "$TARGET" != "$rfm_seen" ]; then
        state_write min_version_tried 600 "at=$(now)
version=${TARGET}
" || return 1
    fi
    state_write min_version_checked 600 "at=$(now)
" || return 1
    write_status
}

# Raise the floor to what the latest release states. $1: the last one the
# daily read found, if any. TARGET is the release read.
read_latest_min_version() {
    if ! TARGET=$(latest_version_hint); then
        log "could not read the latest release's version: tried again later"
        return 1
    fi
    rlm_seen=$1
    if [ -n "$(set_aside_floors)" ]; then
        # Nor does a release older than the live one or the highest version
        # committed here answer for a floor.
        for rlm_ran in "$(live_version)" "$(high_water)"; do
            if valid_version "$rlm_ran" && { [ -z "$rlm_seen" ] || version_newer "$rlm_ran" "$rlm_seen"; }; then
                rlm_seen=$rlm_ran
            fi
        done
    fi
    if [ -n "$rlm_seen" ] && version_newer "$rlm_seen" "$TARGET"; then
        log "the latest release reads ${TARGET}, after ${rlm_seen}: tried again later"
        return 1
    fi
    if [ "$TARGET" = "$1" ] && [ -z "$(set_aside_floors)" ]; then
        return 0
    fi
    drop_work_dir
    WORK=$(make_work_dir) || return 1
    TXN_END=$(($(now) + MIN_VERSION_DEADLINE))
    FAIL_RESULT=""
    FAIL_REASON=""
    rlm_ok=1
    load_manifest || rlm_ok=0
    drop_work_dir
    if [ "$rlm_ok" = "0" ]; then
        log "could not read release ${TARGET}'s MIN_VERSION: ${FAIL_RESULT} (${FAIL_REASON}), tried again later"
        return 1
    fi
    if [ -z "$rsm_value" ] && [ -n "$(set_aside_floors)" ]; then
        log "the latest release reads ${TARGET}, which states no MIN_VERSION: tried again later"
        return 1
    fi
    answer_set_aside_floors
}

# A floor set aside could be above the version asked for (floor_unproven):
# the latest release's, signed, answers it. Until it can be read, no request
# and no --update-now installs anything below it (--install-tarball, root's own
# choice, does not look at it).
prove_floor() {
    pf_target=$TARGET
    pf_rc=0
    pf_seen=$(kv "${STATE_DIR}/min_version_tried" version)
    valid_version "$pf_seen" || pf_seen=""
    log "the record of the oldest accepted version was set aside: read again from the latest release before ${TARGET}"
    read_latest_min_version "$pf_seen" || pf_rc=1
    TARGET=$pf_target
    return "$pf_rc"
}

drop_work_dir() {
    if [ -n "$WORK" ]; then
        rm -rf "$WORK"
    fi
    WORK=""
}

# What tells one request of the agent's from the next, unread.
request_stat() {
    LC_ALL=C stat -c '%i %Y %s' "${AGENT_CONFIG_DIR}/update_request" 2> /dev/null || echo none
}

# Did the host boot less than LOOP_BOOT_WAIT ago? No when its uptime cannot
# be read.
just_booted() {
    jb_up=$(uptime_s)
    [ "${jb_up:-$LOOP_BOOT_WAIT}" -lt "$LOOP_BOOT_WAIT" ]
}

install_tarball() {
    if ! reconcile; then
        print_error "An earlier update could not be closed (see above): nothing was installed."
        write_status
        return 1
    fi
    if ! WORK=$(make_work_dir); then
        start_left_stopped
        return 1
    fi
    TXN_END=$(($(now) + TXN_DEADLINE))
    FAIL_REASON=""
    REQ_RETRY=""
    J_MODE=install
    if [ "$NO_SERVICE" = "1" ]; then
        J_MODE=no-service
    fi
    # Its version checked against the signed manifest by the installer
    # (--version), or not (finish_commit's release record).
    J_SIGNED=1
    if [ -z "$INSTALL_VERSION" ]; then
        J_SIGNED=0
    fi
    # The installer stopped the agent: journalled before anything else, so a
    # run that dies before its switch is journalled leaves staged/install,
    # which the next run reconciles by starting the agent again.
    J_PHASE=staged
    J_TARGET="$INSTALL_VERSION"
    J_DIR=""
    J_FROM=$(live_version)
    J_FROM_LINK=""
    J_UNIT_SAVED=""
    J_RETRY=""
    J_RESULT=""
    J_REASON=""
    J_TRIES=""
    J_REOPENED=""
    J_FINISHED=0
    if ! journal_save; then
        start_left_stopped
        print_error "Could not write the journal: nothing was installed."
        write_status
        return 1
    fi
    if ! stage_tarball "$INSTALL_TARBALL" "$INSTALL_VERSION"; then
        close_install_journal failed
        print_error "The agent tarball could not be staged (${FAIL_REASON})."
        write_status
        return 1
    fi
    TARGET="$STAGED_VERSION"
    if below_min_version "$TARGET"; then
        # Root's own choice; automatic updates keep their floor.
        print_warning "Release ${TARGET} is older than $(min_version), the oldest version automatic updates accept on this host: installed as asked, and that limit stays."
    fi
    if [ "$(release_dir_of "$(live_target)")" = "$STAGED_DIR" ]; then
        # This very build is live: a re-run puts the release's own startup
        # definition back (the installers repair a damaged one: they put
        # the previous one back before handing the tarball over), then
        # restarts it. An operator's mask (a link to /dev/null) stays.
        it_unit="${RELEASES_DIR}/${STAGED_DIR}/${BINARY_NAME}/updater/${RELEASE_UNIT}"
        if [ -n "$AGENT_UNIT" ] && [ -n "$RELEASE_UNIT" ] && [ -f "$it_unit" ] \
            && [ "$(readlink "$AGENT_UNIT" 2> /dev/null)" != /dev/null ]; then
            it_unit_mode=644
            if [ "$INIT" = openrc ]; then
                it_unit_mode=755
            fi
            if ! place_file "$it_unit" "$AGENT_UNIT" "$it_unit_mode"; then
                close_install_journal failed
                print_error "Could not install the agent's startup definition."
                write_status
                return 1
            fi
        fi
        if ! older_than_updater "$TARGET"; then
            refresh_shell_units "$STAGED_DIR"
        fi
        if [ "$J_MODE" != "no-service" ] && ! restart_agent; then
            close_install_journal failed
            print_error "The agent service did not restart."
            write_status
            return 1
        fi
        # What an earlier failure left of this version goes, as when a switch
        # to it is committed (finish_commit).
        if ! mark_committed "$STAGED_DIR" || ! raise_high_water "$TARGET" || ! clear_failed "$TARGET" \
            || ! clear_backoff "$TARGET" || ! clear_disk_tries "$TARGET"; then
            close_install_journal failed
            print_error "Could not record the release as committed."
            write_status
            return 1
        fi
        # The installers' record too: a re-run repairs a damaged one.
        write_release_record \
            || print_warning "Could not record the installed release in ${INSTALL_DIR}/release_version."
        close_install_journal
        write_status
        return 0
    fi
    if ! run_migration_hook "$STAGED_DIR" "$(live_version)"; then
        discard_staged
        close_install_journal failed
        print_error "The release's migration hook failed."
        write_status
        return 1
    fi
    it_rc=0
    run_switch || it_rc=$?
    if [ "$it_rc" -ne 0 ]; then
        start_left_stopped
    fi
    write_status
    return "$it_rc"
}

# The installers' record of the release (refuse_older_release), written as
# their record_release_version writes it, only for a release checked
# against the signed manifest: a tarball an installer handed over without
# its version (a pinned digest, a custom URL) names its version itself, and
# the record is removed. A write that fails keeps the previous record; a
# directory at its name is refused, never moved into.
write_release_record() {
    if [ "$J_SIGNED" = "0" ]; then
        rm -f "${INSTALL_DIR}/release_version"
        return
    fi
    wrr_tmp="${INSTALL_DIR}/release_version.fivenines-new"
    rm -f "$wrr_tmp" || return 1
    if [ -d "${INSTALL_DIR}/release_version" ]; then
        return 1
    fi
    if (umask 022 && set -C && printf '%s\n' "$J_TARGET" > "$wrr_tmp") 2> /dev/null \
        && mv -f "$wrr_tmp" "${INSTALL_DIR}/release_version"; then
        return 0
    fi
    rm -f "$wrr_tmp"
    return 1
}

# The installer's own journal entry, closed. fivenines_update.sh starts the
# agent itself when the updater fails; setup (--no-service) does not, so an
# agent an earlier, interrupted install left stopped (RECONCILE_LEFT_STOPPED)
# is started here when this install fails ($1 = failed).
close_install_journal() {
    J_PHASE=closed
    journal_save || log "could not write the journal"
    if [ "${1:-}" = failed ]; then
        start_left_stopped
    fi
}

# A setup (--no-service) that fails after its reconcile left an interrupted
# install's agent stopped starts it.
start_left_stopped() {
    if [ "$NO_SERVICE" = "1" ] && [ "${RECONCILE_LEFT_STOPPED:-0}" = "1" ]; then
        restart_agent || log "the agent service did not start"
    fi
}

updater_main() {
    detect_user_mode
    LOCK_ME=""
    LOCK_CALLER=""
    CALLER_LOCK=""
    LAST_LAUNCHER=""
    USER_SIGNALS_HELD=""
    MODE=auto
    UPDATE_TO=""
    LOCK_HELD=0
    INSTALL_TARBALL=""
    INSTALL_VERSION=""
    J_MODE=""
    NO_SERVICE=0
    P_INTERVAL=60
    WORK=""
    SETUP_LOCK=""
    AS_AGENT_WITH=""
    AS_AGENT_SETSID=""
    RB_NO_RESTART=0
    RECONCILE_LEFT_STOPPED=0
    FAIL_NO_VERSION=0
    J_SIGNED=1
    J_TRIES=""
    J_REOPENED=""
    case "${1:-}" in
        "" | --once) ;;
        --loop)
            if [ "$USER_MODE" = "1" ]; then
                print_error "--loop is for OpenRC: a user installation's agent starts this script itself."
                return 1
            fi
            # OpenRC's supervised loop (D7), the systemd path and timer in
            # one: a run when the request's stat changes, and every hour.
            # Each run is the ACTIVE updater started afresh, so a committed
            # release's updater takes over at the next one.
            # Stopped (supervise-daemon's TERM: an uninstall, a restart), the
            # loop ends its run too, which the journal resumes later.
            lp_seen="start"
            lp_boot=$(request_stat)
            lp_last=0
            lp_child=""
            # Each run in a process group of its own (setsid: a background
            # child is no group leader, so setsid runs in place and $! leads
            # the group), all of which a stop ends: a shell defers its own
            # TERM trap until its foreground command (a download, the
            # migration hook) has ended.
            lp_setsid=""
            if command -v setsid > /dev/null 2>&1; then
                lp_setsid=setsid
            fi
            trap 'if [ -n "$lp_child" ]; then kill -TERM "-$lp_child" 2> /dev/null || kill "$lp_child" 2> /dev/null; fi; exit 0' TERM INT HUP
            while :; do
                lp_sig=$(request_stat)
                if [ "$lp_seen" = "start" ] && [ "$lp_sig" = "$lp_boot" ] && just_booted; then
                    : # A request that changes meanwhile is run at once.
                elif [ "$lp_sig" != "$lp_seen" ] || [ "$(($(now) - lp_last))" -ge "$LOOP_PERIOD" ]; then
                    # shellcheck disable=SC2086 # setsid, or nothing
                    $lp_setsid sh "$ACTIVE_UPDATER" --once &
                    lp_child=$!
                    wait "$lp_child" || true
                    lp_child=""
                    lp_seen="$lp_sig"
                    lp_last=$(now)
                fi
                sleep "$LOOP_SLEEP"
            done
            ;;
        --migrate)
            # The hook the previous updater runs before switching to this
            # release. Nothing to migrate yet.
            return 0
            ;;
        --status)
            print_status
            return 0
            ;;
        --features)
            # What other programs may rely on here. No lock, no state, no
            # download. An updater from before this option prints "Unknown
            # option." and returns 1.
            echo "min_version=1"
            return 0
            ;;
        --min-version-refresh)
            if [ "$USER_MODE" = "1" ]; then
                print_error "--min-version-refresh is for system installations: nothing runs a user installation's updater every day."
                return 1
            fi
            case "${2:-}" in
                on) MV_REFRESH=1 ;;
                off) MV_REFRESH=0 ;;
                *)
                    print_error "Use --min-version-refresh on or --min-version-refresh off."
                    return 1
                    ;;
            esac
            # prepare makes the state directory on a host where nothing ran
            # yet. No lock: a run never writes this file.
            prepare || return 1
            set_min_version_refresh "$MV_REFRESH" || return 1
            if [ "$MV_REFRESH" = "1" ]; then
                print_success "The latest release's MIN_VERSION is read once a day."
            else
                print_success "The latest release's MIN_VERSION is no longer read daily."
            fi
            return 0
            ;;
        --enable | --disable)
            if [ "$USER_MODE" != "1" ] && [ "$(id -u)" -ne 0 ]; then
                print_error "Run as root."
                return 1
            fi
            if [ "$1" = "--enable" ]; then
                set_enabled 1 || return 1
                print_success "Automatic agent updates are on."
            else
                set_enabled 0 || return 1
                print_success "Automatic agent updates are off: the server can no longer start one."
            fi
            refresh_status_enabled
            return 0
            ;;
        --update-now)
            MODE=update-now
            if [ -n "${2:-}" ]; then
                if ! valid_version "$2"; then
                    print_error "Not a release version: use X.Y.Z."
                    return 1
                fi
                UPDATE_TO="$2"
            fi
            ;;
        --install-tarball)
            MODE=install
            INSTALL_TARBALL="${2:-}"
            if [ $# -ge 2 ]; then shift 2; else shift $#; fi
            while [ $# -gt 0 ]; do
                case "$1" in
                    --version)
                        INSTALL_VERSION="${2:-}"
                        valid_version "$INSTALL_VERSION" || return 1
                        shift 2
                        ;;
                    --no-service)
                        NO_SERVICE=1
                        shift
                        ;;
                    --lock-held)
                        LOCK_HELD=1
                        shift
                        ;;
                    *) return 1 ;;
                esac
            done
            if [ ! -f "$INSTALL_TARBALL" ]; then
                print_error "No tarball to install."
                return 1
            fi
            ;;
        *)
            print_error "Unknown option."
            return 1
            ;;
    esac
    prepare || return 1
    if [ "$INIT" = "none" ] && [ "$NO_SERVICE" != "1" ]; then
        # (A user installation's INIT is user.)
        print_error "Neither systemd nor OpenRC runs this host: nothing to update."
        return 1
    fi
    if ! take_lock; then
        if [ "$MODE" = "auto" ]; then
            # An installer runs: the next run picks the request up.
            return 0
        fi
        print_error "Another fivenines installer runs: try again once it ended."
        return 1
    fi
    trap release_lock EXIT
    trap 'exit 1' INT TERM HUP
    clean_state_dir || return 1
    mr=0
    mr_seen=$(request_stat)
    seed_min_version || log "could not record the oldest accepted version in ${STATE_DIR}"
    if [ "$MODE" = "install" ]; then
        install_tarball || mr=$?
    else
        run_once || mr=$?
    fi
    if [ "$MODE" = "auto" ]; then
        if min_version_read_due; then
            # After the request, and its outcome is its own, never the run's.
            drop_work_dir
            refresh_min_version || true
        fi
        # A request the agent wrote meanwhile is dealt with now: the systemd
        # path unit does not see a change made while the service runs. Once: a
        # request changed again waits for the next run. One removed asks nothing,
        # and what failed before stays the run's result.
        mr_now=$(request_stat)
        if [ "$mr_now" != "$mr_seen" ] && [ "$mr_now" != "none" ]; then
            drop_work_dir
            run_once || mr=$?
        fi
    fi
    return "$mr"
}

updater_main "$@"
