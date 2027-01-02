#!/bin/sh
# A published release, updated by the updater it was published with, under a
# real init system (systemd or OpenRC), with the published installer:
#
#   sudo sh ci/test-updater-over-published.sh PUBLISHED_DIR AGENT_TARBALL
#   sudo sh ci/test-updater-over-published.sh PUBLISHED_DIR --take VERSION
#
# PUBLISHED_DIR holds the files of one release as they were downloaded
# (.github/workflows/updater-over-published.yml): their signature is checked
# first, with the key of this repository's installer.
#
# With AGENT_TARBALL, a build of the CI:
#   1. the published installer installs the published agent;
#   2. the mock API asks for this build and refuses every payload of it: the
#      published updater goes back to the published agent;
#   3. the API asks for this build again, one version lower, and takes its
#      payloads: installed;
#   4. the service stops and starts: one agent, the new one, at work;
#   5. this repository's fivenines_uninstall.sh removes everything.
# The published updater only takes a release signed with our key from our
# mirrors: the key and the addresses in its copy, and in the installer's, are
# this test's. Nothing else of the published files changes, and the agent is
# the published one, byte for byte. Agents are counted every second: two that
# meet for less than that are not seen.
#
# With --take, step 2 is left out, and the updater is the published one, byte
# for byte too: it takes the published VERSION from our mirrors, by our
# signature. Only the installer's two addresses are this test's, since
# "latest" is not the release to start from.
#
# Runs as root on a throwaway host (a CI runner, a container booted with
# OpenRC).
set -u

SRC=$(cd "$(dirname "$0")/.." && pwd)
USAGE="usage: test-updater-over-published.sh PUBLISHED_DIR AGENT_TARBALL | PUBLISHED_DIR --take VERSION"
PUBLISHED=$(cd "${1:?$USAGE}" && pwd) || exit 2
BUILD=""
TAKE=""
case "${2:?$USAGE}" in
    --take)
        TAKE="${3:?$USAGE}"
        STEPS_EXPECTED="1 3 4 5"
        # A version as the agent and its updater read one. A second line fails it.
        if [ "$(printf '%s\n' "$TAKE" | wc -l)" -ne 1 ] ||
            ! printf '%s\n' "$TAKE" | grep -Eqx '(0|[1-9][0-9]{0,3})(\.(0|[1-9][0-9]{0,3})){2}'; then
            echo "$USAGE"
            exit 2
        fi
        ;;
    *) BUILD="$2"; STEPS_EXPECTED="1 2 3 4 5" ;;
esac
STEPS_RUN=""
PASS=0
FAIL=0
if [ "$(id -u)" -ne 0 ]; then
    echo "run as root, on a throwaway host"
    exit 2
fi
if [ -e /opt/fivenines ] || [ -e /etc/fivenines_agent ]; then
    echo "FAIL: this host has an agent: this test installs and removes one, so it runs only on a throwaway host"
    exit 1
fi
T=$(mktemp -d /var/tmp/fivenines-published.XXXXXX) || exit 1
chmod 755 "$T"
MIRROR="$T/mirror"
API="$T/api"
PORT_MIRROR=18601
PORT_API=8008
PY=$(command -v python3)

# The updater acts only under directories root alone can write; a CI image
# may ship /opt (or /) writable by others, which no real host should.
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

stop() {
    echo "FAIL: $1"
    exit 1
}

check() {
    if eval "$2"; then
        PASS=$((PASS + 1))
        echo "PASS: $1"
    else
        FAIL=$((FAIL + 1))
        echo "FAIL: $1"
        show_state
    fi
}

if [ -d /run/systemd/system ]; then
    INIT=systemd
else
    INIT=openrc
fi
echo "init: $INIT"

agent_log() {
    if [ "$INIT" = systemd ]; then
        journalctl -u fivenines-agent -o cat --no-pager 2> /dev/null
    else
        cat /var/log/fivenines-agent.log 2> /dev/null
    fi
}

updater_log() {
    if [ "$INIT" = systemd ]; then
        journalctl -u fivenines-agent-updater --no-pager 2> /dev/null
    else
        cat /var/log/fivenines-agent-updater.log 2> /dev/null
    fi
}

service() {
    if [ "$INIT" = systemd ]; then
        systemctl "$1" fivenines-agent.service
    else
        rc-service fivenines-agent "$1" > /dev/null 2>&1
    fi
}

show_state() {
    for ss_f in status journal failed; do
        echo "    --- $ss_f"
        sed 's/^/    | /' "/var/lib/fivenines-updater/$ss_f" 2> /dev/null
    done
    echo "    --- launcher: $(readlink /opt/fivenines/fivenines_agent 2> /dev/null)"
    echo "    --- agents: $(agents | tr '\n' ' ')"
    echo "    --- updater log"
    updater_log | tail -n 60 | sed 's/^/    | /'
    echo "    --- agent log"
    agent_log | tail -n 20 | sed 's/^/    | /'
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

status_of() {
    sed -n "s/^${1}=//p" /var/lib/fivenines-updater/status 2> /dev/null | head -n 1
}

live_version() {
    readlink /opt/fivenines/fivenines_agent 2> /dev/null | sed 's|^/opt/fivenines/releases/||; s|-.*||'
}

# The version in the agent's progress record, which every round writes.
reported_version() {
    sed -n 's/^version=//p' /etc/fivenines_agent/progress 2> /dev/null
}

# at_work VERSION: one agent runs, and the last round is its own: the record
# outlives the agent that wrote it.
at_work() {
    aw_pid=$(agents)
    [ -n "$aw_pid" ] && [ "$(reported_version)" = "$1" ] \
        && [ "$(sed -n 's/^pid=//p' /etc/fivenines_agent/progress)" = "$aw_pid" ]
}

# The last update ended, its last records included.
update_ended() {
    grep -sqx finished=1 /var/lib/fivenines-updater/journal
}

# No request waits and no updater runs: systemd does not look at the request
# while the updater runs, and one written then can wait for the hourly timer.
# A run that went back to the release before ends with 1: its unit is "failed".
updater_rests() {
    for ur_look in 1 2 3; do
        [ ! -e /etc/fivenines_agent/update_request ] || return 1
        if [ "$INIT" = systemd ]; then
            case "$(systemctl show -p ActiveState fivenines-agent-updater.service)" in
                ActiveState=inactive | ActiveState=failed) ;;
                *) return 1 ;;
            esac
        fi
        [ "$ur_look" -eq 3 ] || sleep 1
    done
}

# What a host keeps through an update: its token, its identity and its
# settings, by their hash and rights.
KEPT_FILES="/etc/fivenines_agent/TOKEN /etc/fivenines_agent/MACHINE_ID /etc/fivenines_agent/.env"
kept() {
    for k_f in $KEPT_FILES /etc/fivenines_updater.conf; do
        sha256sum "$k_f" && stat -c '%a %U:%G' "$k_f"
    done 2>&1
}

all_there() {
    for at_f in $KEPT_FILES; do
        [ -s "$at_f" ] || return 1
    done
}

# The agents that run, one "PID" per line: a process of a release's binary
# with no argument, as the service starts it (the updater's own checks of a
# new binary have one), and not the child an agent forks for a command.
agents() {
    a_all=" "
    for a_p in /proc/[0-9]*; do
        case "$(readlink "$a_p/exe" 2> /dev/null)" in
            /opt/fivenines/releases/*/fivenines-agent-*/fivenines-agent-*) ;;
            *) continue ;;
        esac
        if [ "$(tr -dc '\000' < "$a_p/cmdline" 2> /dev/null | wc -c)" -eq 1 ]; then
            a_all="$a_all${a_p#/proc/} "
        fi
    done
    for a_p in $a_all; do
        # Gone since the first look: a child that lived for an instant.
        a_parent=$(sed -n 's/^PPid:[[:space:]]*//p' "/proc/$a_p/status" 2> /dev/null)
        [ -n "$a_parent" ] || continue
        case "$a_all" in
            *" $a_parent "*) ;;
            *) echo "$a_p" ;;
        esac
    done
}

# Looks every second for two agents at once, until the end of the test.
watch_agents() {
    while :; do
        wa_now=$(agents | tr '\n' ' ')
        case "$wa_now" in
            *" "*[0-9]*) echo "$(date +%T) $wa_now" >> "$T/two-agents" ;;
        esac
        # Never an empty file for never_two.
        date +%s > "$T/look" && mv "$T/look" "$T/last-look"
        sleep 1
    done
}

never_two() {
    if [ -s "$T/two-agents" ]; then
        sed 's/^/    | /' "$T/two-agents"
        return 1
    fi
    # The watcher still looks.
    [ "$(($(date +%s) - $(cat "$T/last-look" 2> /dev/null || echo 0)))" -le 30 ]
}

# ---------------------------------------------------------------------------
# The published files.

BIN=""
for f in "$PUBLISHED"/fivenines-agent-*-amd64.tar.gz; do
    [ -f "$f" ] && BIN=$(basename "$f" .tar.gz)
done
[ -n "$BIN" ] || stop "$PUBLISHED holds no agent tarball"
RELEASE_FILES="VERSION MIN_VERSION fivenines-agent.service fivenines-agent.openrc fivenines_script.sh fivenines_uninstall.sh"
sed -n '/^-----BEGIN PUBLIC KEY-----$/,/^-----END PUBLIC KEY-----$/p' "$SRC/fivenines_setup.sh" > "$T/ours.pub"
openssl dgst -sha256 -verify "$T/ours.pub" -signature "$PUBLISHED/SHA256SUMS.sig" "$PUBLISHED/SHA256SUMS" \
    || stop "the published manifest is not signed with our key"
for f in "$BIN.tar.gz" fivenines_setup.sh $RELEASE_FILES; do
    awk -v f="$f" '$2 == f' "$PUBLISHED/SHA256SUMS" > "$T/one-sum"
    if [ "$(wc -l < "$T/one-sum")" -ne 1 ] || ! (cd "$PUBLISHED" && sha256sum -c "$T/one-sum"); then
        stop "$f is not the one of the published manifest"
    fi
done
FROM=$(cat "$PUBLISHED/VERSION")
echo "$FROM" | grep -Eqx '(0|[1-9][0-9]{0,3})(\.(0|[1-9][0-9]{0,3})){2}' || stop "not a version: $FROM"

# after VERSION: the version right after it. The agent and its updater read
# numbers of four digits at most: after 1.26.9999 comes 1.27.0. In the shell's
# own arithmetic, which dash and busybox read alike.
after() {
    a_major=${1%%.*}
    a_minor=${1#*.}
    a_minor=${a_minor%.*}
    a_patch=$((${1##*.} + 1))
    if [ "$a_patch" -gt 9999 ]; then
        a_patch=0
        a_minor=$((a_minor + 1))
    fi
    if [ "$a_minor" -gt 9999 ]; then
        a_minor=0
        a_major=$((a_major + 1))
    fi
    echo "$a_major.$a_minor.$a_patch"
}

# newer A B: is A a higher version than B?
newer() {
    [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)" = "$1" ]
}

# ---------------------------------------------------------------------------
# The mirror.

openssl ecparam -name prime256v1 -genkey -noout -out "$T/test.key" 2> /dev/null
openssl ec -in "$T/test.key" -pubout -out "$T/test.pub" 2> /dev/null

# to_mirror FILE OUT: the addresses of our mirrors replaced by this test's.
to_mirror() {
    sed -e "s|https://releases.fivenines.io/latest|http://127.0.0.1:$PORT_MIRROR/latest|g" \
        -e "s|https://github.com/Five-Nines-io/fivenines_agent/releases/latest/download|http://127.0.0.1:$PORT_MIRROR/latest|g" \
        -e "s|^R2_URL=.*|R2_URL=\"http://127.0.0.1:$PORT_MIRROR\"|" \
        -e "s|^GITHUB_URL=.*|GITHUB_URL=\"http://127.0.0.1:$PORT_MIRROR/gh\"|" \
        "$1" > "$2"
}

# to_test FILE OUT: the embedded key too.
to_test() {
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
    ' "$1" > "$T/with-key"
    to_mirror "$T/with-key" "$2"
    if ! grep -qxF "$(sed -n 2p "$T/test.pub")" "$2" || grep -qxF "$(sed -n 2p "$T/ours.pub")" "$2"; then
        stop "the key of $1 was not replaced"
    fi
}

# one_line FILE FROM TO: the line FROM, which the file must hold once, is TO.
one_line() {
    [ "$(grep -cxF "$2" "$1")" -eq 1 ] || stop "$1 does not hold the line $2 once"
    sed -i "s/^$2\$/$3/" "$1"
}

# make_release TARBALL VERSION DIR: the agent of TARBALL as the release VERSION
# of the mirror, with the startup definitions of DIR, its updater with this
# test's key and addresses. Under OpenRC the loop of that updater looks at the
# request every 5 seconds instead of every minute, and does not wait for a host
# up for 5 minutes. Every other delay is the product's.
make_release() {
    mr_tree="$T/tree"
    rm -rf "$mr_tree"
    mkdir -p "$mr_tree" "$MIRROR/v$2"
    tar -xzf "$1" -C "$mr_tree" || stop "$1 cannot be read"
    mr_dir="$mr_tree/$BIN"
    if [ "$(version_in "$mr_dir")" != "$2" ]; then
        sed -i "s/^Version: .*/Version: $2/" "$mr_dir"/_internal/fivenines_agent-*.dist-info/METADATA
    fi
    [ "$(version_in "$mr_dir")" = "$2" ] || stop "the release $2 does not say its version"
    to_test "$mr_dir/updater/fivenines_updater.sh" "$T/updater"
    one_line "$T/updater" LOOP_SLEEP=60 LOOP_SLEEP=5
    one_line "$T/updater" LOOP_BOOT_WAIT=300 LOOP_BOOT_WAIT=0
    # Three updaters, so that one in the place of another is seen: a line after
    # the last one of the two made from the same build.
    if [ "$2" = "$FROM" ]; then
        cp "$T/updater" "$T/updater-of-from"
    else
        echo "# $2" >> "$T/updater"
    fi
    cat "$T/updater" > "$mr_dir/updater/fivenines_updater.sh"
    (cd "$mr_tree" && tar -cf - "$BIN") | gzip -1 > "$MIRROR/v$2/$BIN.tar.gz"
    cp "$mr_dir/updater/MIN_VERSION" "$MIRROR/v$2/MIN_VERSION"
    printf '%s\n' "$2" > "$MIRROR/v$2/VERSION"
    for mr_f in fivenines-agent.service fivenines-agent.openrc fivenines_script.sh fivenines_uninstall.sh; do
        cp "$3/$mr_f" "$MIRROR/v$2/$mr_f"
    done
    # shellcheck disable=SC2086 # a list of file names
    (cd "$MIRROR/v$2" && sha256sum "$BIN.tar.gz" $RELEASE_FILES > SHA256SUMS)
    openssl dgst -sha256 -sign "$T/test.key" -out "$MIRROR/v$2/SHA256SUMS.sig" "$MIRROR/v$2/SHA256SUMS"
    rm -rf "$mr_tree"
}

version_in() {
    sed -n 's/^Version: //p' "$1"/_internal/fivenines_agent-*.dist-info/METADATA
}

mkdir -p "$MIRROR/gh"
if [ -n "$TAKE" ]; then
    newer "$TAKE" "$FROM" || stop "$TAKE is not newer than $FROM"
    NEXT="$TAKE"
    # The updater's own limits: 1500 s of download, two starts of 300 s.
    LIMIT=2400
    cp -R "$PUBLISHED" "$MIRROR/latest"
    to_mirror "$PUBLISHED/fivenines_setup.sh" "$T/run-setup.sh"
else
    mkdir "$T/build"
    tar -xzf "$BUILD" -C "$T/build" || stop "$BUILD cannot be read"
    [ -d "$T/build/$BIN" ] || stop "$BUILD is not a build of $BIN"
    NEXT=$(version_in "$T/build/$BIN")
    rm -rf "$T/build"
    # main keeps the number of a release until the next one is prepared.
    newer "$NEXT" "$FROM" || NEXT=$(after "$FROM")
    # Nothing to download here: two starts of 300 s, and a round of each agent.
    LIMIT=1200
    BAD=$(after "$NEXT")
    # The versions the server asks for: the updater never answers for one that
    # it does not read as a version.
    for asked in "NEXT $NEXT" "BAD $BAD"; do
        echo "${asked#* }" | grep -Eqx '(0|[1-9][0-9]{0,3})(\.(0|[1-9][0-9]{0,3})){2}' \
            || stop "not a version: ${asked%% *} is '${asked#* }'"
    done
    make_release "$PUBLISHED/$BIN.tar.gz" "$FROM" "$PUBLISHED"
    make_release "$BUILD" "$NEXT" "$SRC"
    make_release "$BUILD" "$BAD" "$SRC"
    cp -R "$MIRROR/v$FROM" "$MIRROR/latest"
    cp -R "$MIRROR/v$FROM" "$MIRROR/v$NEXT" "$MIRROR/v$BAD" "$MIRROR/gh/"
    to_test "$PUBLISHED/fivenines_setup.sh" "$T/run-setup.sh"
fi
echo "from $FROM (published) to $NEXT${TAKE:+ (published)}${BAD:+, $BAD refused before}"

mkdir -p "$API" "$T/bin"
: > "$API/target"
: > "$API/refuse"
(cd "$MIRROR" && exec "$PY" -m http.server "$PORT_MIRROR" --bind 127.0.0.1 > /dev/null 2>&1) &
MIRROR_PID=$!
"$PY" "$SRC/ci/mock_update_api.py" "$PORT_API" "$API" > /dev/null 2>&1 &
API_PID=$!
watch_agents &
WATCH_PID=$!
trap 'kill "$MIRROR_PID" "$API_PID" "$WATCH_PID" 2> /dev/null' EXIT
# A slow machine starts each of them in more than ten seconds.
answers() {
    "$PY" -c 'import socket, sys
socket.create_connection(("127.0.0.1", int(sys.argv[1])), 5).close()' "$1" 2> /dev/null
}
for asked in "$PORT_MIRROR" "$PORT_API"; do
    wait_for 120 "answers $asked" || stop "nothing of the trial answers on port $asked"
done
# The setup's connectivity check pings the API hosts: answered here.
printf '#!/bin/sh\nexit 0\n' > "$T/bin/ping"
chmod 755 "$T/bin/ping"

# ---------------------------------------------------------------------------
step 1 "the published installer installs $FROM"
mkdir -p /etc/fivenines_agent
printf 'API_URL=localhost:%s\n' "$PORT_API" > /etc/fivenines_agent/.env
(cd "$T" && PATH="$T/bin:$PATH" sh ./run-setup.sh test-token-real > "$T/setup.log" 2>&1)
rc=$?
[ "$rc" -eq 0 ] || sed 's/^/    | /' "$T/setup.log"
check "fivenines_setup.sh succeeds" "[ $rc -eq 0 ]"
[ "$(live_version)" = "$FROM" ] || stop "$FROM is not installed"
check "the agent reports $FROM" "wait_for 90 '[ \"\$(reported_version)\" = $FROM ]'"
check "the updater writes its status" "wait_for 400 '[ -n \"\$(status_of last_run)\" ]'"
check "the agent reports the updater's status to the API" "wait_for 90 'grep -q \"\\\"updater\\\": \\\"$INIT\\\"\" \"$API/agent_update\"'"
if [ -n "$TAKE" ]; then
    tar -xzOf "$PUBLISHED/$BIN.tar.gz" "$BIN/updater/fivenines_updater.sh" > "$T/published-updater"
    check "the updater is the published one, byte for byte" \
        "cmp '$T/published-updater' /usr/local/libexec/fivenines/fivenines_updater.sh"
fi
tar -xzOf "$PUBLISHED/$BIN.tar.gz" "$BIN/$BIN" > "$T/published-agent"
check "the agent is the published one, byte for byte" \
    "cmp '$T/published-agent' \"\$(readlink -f /opt/fivenines/fivenines_agent)\""
check "one agent runs" "wait_for 90 'at_work $FROM'"
check "the host has its token, its identity and its settings" "wait_for 60 all_there"
KEPT=$(kept)

if [ -z "$TAKE" ]; then
    step 2 "the server asks for $BAD and refuses it: back to $FROM"
    printf '%s\n' "$BAD" > "$API/refuse"
    printf '%s\n' "$BAD" > "$API/target"
    started=$(date +%s)
    check "$BAD is rolled back" "wait_for $LIMIT '[ \"\$(status_of last_version)\" = $BAD ] && [ \"\$(status_of last_result)\" = rolled_back ]'"
    echo "    $(($(date +%s) - started)) s after the server asked"
    check "the reason is the API's answer" "[ \"\$(status_of last_reason)\" = api_error ] && grep -qx $BAD '$API/seen'"
    check "the launcher points at $FROM again" "[ \"\$(live_version)\" = $FROM ]"
    check "the update is over in the updater's journal" "wait_for 60 update_ended"
    check "$FROM runs again, alone, and reports" "wait_for 90 'at_work $FROM'"
    check "the updater is the one of $FROM still" \
        "cmp '$T/updater-of-from' /usr/local/libexec/fivenines/fivenines_updater.sh"
    check "the token, the identity and the settings are the same" "[ \"\$(kept)\" = \"\$KEPT\" ]"
    : > "$API/refuse"
    : > "$API/target"
    check "the agent takes its request back, and the updater rests" "wait_for 300 updater_rests"
fi

step 3 "the server asks for $NEXT"
printf '%s\n' "$NEXT" > "$API/target"
started=$(date +%s)
check "$NEXT is installed and committed" "wait_for $LIMIT '[ \"\$(status_of last_version)\" = $NEXT ] && [ \"\$(status_of last_result)\" = installed ]'"
echo "    $(($(date +%s) - started)) s after the server asked"
check "the update is over in the updater's journal" "wait_for 60 update_ended"
check "the launcher points at $NEXT" "[ \"\$(live_version)\" = $NEXT ]"
check "$NEXT runs, alone, and reports" "wait_for 90 'at_work $NEXT'"
check "the agent reports the commit to the API" "wait_for 90 'grep -q \"\\\"result\\\": \\\"installed\\\"\" \"$API/agent_update\" && grep -q \"\\\"version\\\": \\\"$NEXT\\\"\" \"$API/agent_update\"'"
check "the agent removed its request" "wait_for 60 '[ ! -e /etc/fivenines_agent/update_request ]'"
check "the updater of $NEXT took the place of the one before" \
    "cmp \"\$(dirname \"\$(readlink /opt/fivenines/fivenines_agent)\")/updater/fivenines_updater.sh\" /usr/local/libexec/fivenines/fivenines_updater.sh"
check "no version is set aside but the one the server refused" \
    "[ \"\$(cut -d' ' -f1 /var/lib/fivenines-updater/failed 2> /dev/null | tr '\n' ' ')\" = \"${BAD:+$BAD }\" ]"
check "the token, the identity and the settings are the same" "[ \"\$(kept)\" = \"\$KEPT\" ]"

step 4 "the service stops and starts"
before=$(agents)
check "the service stops" "service stop"
check "no agent is left" "wait_for 30 '[ -z \"\$(agents)\" ]'"
# What the API receives from here on is the restarted agent's.
rm -f "$API/agent_update"
check "the service starts" "service start"
check "another agent runs, $NEXT, alone, and reports" \
    "wait_for 90 'at_work $NEXT' && [ \"\$(agents)\" != \"$before\" ]"
check "the API receives its rounds" "wait_for 90 'grep -sq \"\\\"version\\\": \\\"$NEXT\\\"\" \"$API/agent_update\"'"
check "never two agents at once since the start" never_two
echo "    the lines of the agents' log that name an error:"
agent_log | grep -iE 'error|traceback' | sort | uniq -c | sed 's/^/    | /'

step 5 "uninstall"
kill "$WATCH_PID"
cp "$SRC/fivenines_uninstall.sh" "$T/run-uninstall.sh"
(cd "$T" && sh ./run-uninstall.sh > "$T/uninstall.log" 2>&1)
rc=$?
[ "$rc" -eq 0 ] || sed 's/^/    | /' "$T/uninstall.log"
check "fivenines_uninstall.sh succeeds" "[ $rc -eq 0 ]"
check "no agent runs" "[ -z \"\$(agents)\" ]"
left=""
for f in /opt/fivenines /etc/fivenines_agent /etc/fivenines_updater.conf /var/lib/fivenines-updater \
    /usr/local/libexec/fivenines /etc/systemd/system/fivenines-agent.service \
    /etc/systemd/system/fivenines-agent-updater.path /etc/systemd/system/fivenines-agent-updater.timer \
    /etc/systemd/system/fivenines-agent-updater.service /var/log/fivenines-agent-updater.log \
    /etc/init.d/fivenines-agent /etc/init.d/fivenines-agent-updater; do
    if [ -e "$f" ] || [ -L "$f" ]; then
        left="$left $f"
    fi
done
check "nothing is left${left:+, but$left}" "[ -z '$left' ] && ! id fivenines > /dev/null 2>&1"

echo ""
echo "steps expected: $STEPS_EXPECTED"
echo "steps run:      $STEPS_RUN"
if [ "$STEPS_RUN" != "$STEPS_EXPECTED" ]; then
    echo "FAIL: the steps run are not the steps expected"
    FAIL=$((FAIL + 1))
fi
echo "PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
