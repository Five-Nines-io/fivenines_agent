#!/bin/sh
# The installers and the updaters, with a server of your own (--server) and
# without one, against a network that logs every request and every lookup
# (ci/own_server_lab.py). As root in a throwaway container with no network
# (job test-own-server of build-release.yml):
#
#   sh test-own-server.sh tools                  installs what the rest needs
#   sh test-own-server.sh server FAKE [PARTS]    FAKE: ci/fake-agent.c, built
#   sh test-own-server.sh hosted FAKE TREE DIR [PARTS]
#   sh test-own-server.sh same DIR DIR           anywhere
#
# server: install, update (by hand and by the updater), move both ways and
# uninstall with --server and an authority of its own. Nothing but that
# server may be asked anything, no agent may start before its .env names it,
# and what it serves is checked against the release key all the same.
# hosted: the same without --server, with the scripts of a checkout, the
# requests, output, exit codes and files of each step kept in a directory;
# same: two of those, from an earlier checkout and from this one, are equal.
#
# The scripts under test are copies whose release key is a throwaway one, and
# whose updater has shorter health timings. Everything else is the real
# thing: the real names (in /etc/hosts), port 443, the system's certificate
# list and root's own paths. The service manager is Alpine's own OpenRC
# there, and a stand-in for systemd, which no container runs, elsewhere.
# The updater's own service or units are not started: each step runs the
# updater itself (ci/test-updater-real.sh runs them). LAB_SANDBOX=DIR runs it as any user, outside a
# container, with those paths moved under DIR and root's tools stubbed: for
# working on it, not a proof. LAB_NO_WGET=1 there: downloads go through curl.
# LAB_TREE=DIR: server, with the scripts of another checkout, to see a check
# fail on them.
set -u

SRC=$(cd "$(dirname "$0")/.." && pwd)
MODE="${1:?usage: test-own-server.sh tools|server|hosted|same ...}"
OWN_NAME=monitor.example.test
PASS=0
FAIL=0

if [ "$MODE" = "tools" ]; then
    # Four ways to download, one per family: BusyBox's wget on Alpine, GNU
    # wget on Debian and Ubuntu, curl alone on Rocky (no_wget), curl beside
    # Wget2 (its wget) on Fedora.
    if command -v apk > /dev/null 2>&1; then
        apk add --no-cache openrc openssl python3 sudo > /dev/null
        # A container has no network service: the runlevel gets a "net".
        sed -i 's/^#\?rc_sys=.*/rc_sys="docker"/' /etc/rc.conf
        printf '#!/sbin/openrc-run\ndepend() {\n    provide net\n}\nstart() {\n    return 0\n}\n' > /etc/init.d/fakenet
        chmod 755 /etc/init.d/fakenet
        rc-update add fakenet default > /dev/null
    elif command -v apt-get > /dev/null 2>&1; then
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq > /dev/null \
            && apt-get install -y -qq openssl python3 wget procps ca-certificates sudo > /dev/null
    else
        dnf install -y -q openssl python3 procps-ng findutils util-linux diffutils sudo ca-certificates wget > /dev/null
        [ ! -f /etc/fedora-release ] || dnf install -y -q curl > /dev/null
    fi
    exit
fi

# Times, PIDs, temporary names and digests differ from one run to the next.
same_words() {
    # And the digest of its own boot script: what that holds is compared below.
    sw_script=$(sha256sum < "$(dirname "$1")/fivenines_script.sh" | cut -d' ' -f1)
    sed -E -e "s/fivenines_script\.sh \(sha256 $sw_script\)/fivenines_script.sh (THE RELEASE'S)/" -e 's/20[0-9-]{8}[T ][0-9:]{8}(Z|)/TIME/g' -e 's/(PID:?|agent process) [0-9]+/\1 N/g' \
        -e 's/tmp\.[A-Za-z0-9]+/tmp.X/g' -e 's/-[0-9a-f]{12}(\/|$)/-SHA\1/g' \
        -e 's/(gz|uninstall\.sh) \(sha256 [0-9a-f]{64}/\1 (sha256 DIGEST/' \
        -e 's/fivenines-state\.[A-Za-z0-9]+/fivenines-state.X/g' "$1" 2> /dev/null \
        | case "$1" in *.out) sed -E 's/^[0-9]+(\)|)$/N\1/' ;; *) cat ;; esac
}

# UNRAID's boot script $1, less the one block for a server of your own: its
# comment, then an if on the recorded server= with nothing beside it.
without_server_block() {
    awk '
        /^# A server of your own \(fivenines_setup\.sh --server\)/ { block = 1 }
        block == 1 && !/^#/ {
            if ($0 != "if grep -q \047^server=\047 \"$FLASH_DIR/updater.conf\" 2> /dev/null; then") { print "NOT THE EXPECTED BLOCK"; block = 0 }
            else block = 2
        }
        !block { print }
        block == 2 && ($0 == "fi" || /^(else|elif)/) { if ($0 != "fi") print "NOT THE EXPECTED BLOCK"; block = 0 }' "$1"
}

if [ "$MODE" = "same" ]; then
    # What a host without --server has of another release: UNRAID keeps the
    # boot script itself on its flash drive. Its one difference may be lines
    # that only run where an install recorded a server.
    less="${TMPDIR:-/tmp}/own-server-script.$$"
    if [ -s "$2/fivenines_script.sh" ] && without_server_block "$3/fivenines_script.sh" > "$less" \
        && { cmp -s "$2/fivenines_script.sh" "$less" || cmp -s "$2/fivenines_script.sh" "$3/fivenines_script.sh"; }; then
        PASS=$((PASS + 1))
        echo "PASS: UNRAID's boot script: the same, but for what only a recorded server runs"
    else
        FAIL=$((FAIL + 1))
        echo "FAIL: UNRAID's boot script differs elsewhere"
        diff "$2/fivenines_script.sh" "$less" | head -n 40 | sed 's/^/    /'
    fi
    rm -f "$less"
    for rc in "${2:?}"/*.rc; do
        name=$(basename "$rc" .rc)
        # Two plays that fail alike say nothing: each step ends as it should.
        case "$name" in
            setup-no-token | setup-user-no-token | update-no-mirror | *-rollback) code=1 ;;
            *) code=0 ;;
        esac
        case "$name" in setup | setup-user | update | to-user | to-system | unraid-setup) starts=1 ;; *) starts=0 ;; esac
        if [ "$(cat "$rc")" = "$code" ] && { [ "$starts" = 0 ] || grep -q 'start token=lab-token' "$2/$name.starts"; }; then
            PASS=$((PASS + 1))
            echo "PASS: $name: it ends as it should (exit $code)"
        else
            FAIL=$((FAIL + 1))
            echo "FAIL: $name: exit $(cat "$rc") where $code was expected, or no agent started"
            tail -n 20 "$2/$name.out" | sed 's/^/    | /'
        fi
        for what in rc req out files starts; do
            one=$(same_words "$2/$name.$what")
            two=$(same_words "${3:?}/$name.$what")
            case "$name.$what" in
                setup-no-token.out | setup-user-no-token.out)
                    # The usage names the new options, in a line of their own.
                    case "$one" in
                        *"--server HOST"*) ;;
                        *) two=$(printf '%s\n' "$two" | grep -v -e '--server HOST') ;;
                    esac
                    ;;
            esac
            if [ -f "$3/$name.$what" ] && [ "$one" = "$two" ]; then
                PASS=$((PASS + 1))
                echo "PASS: $name: the same $what (exit $(cat "$rc"))"
            else
                FAIL=$((FAIL + 1))
                echo "FAIL: $name: $what differs"
                same_words "$2/$name.$what" > "${TMPDIR:-/tmp}/own-server.$$"
                same_words "$3/$name.$what" | diff "${TMPDIR:-/tmp}/own-server.$$" - | head -n 40 | sed 's/^/    /'
            fi
        done
    done
    rm -f "${TMPDIR:-/tmp}/own-server.$$"
    echo "passed: $PASS, failed: $FAIL"
    [ "$FAIL" -eq 0 ] && [ "$PASS" -ge "${4:-145}" ]
    exit
fi

pass() {
    PASS=$((PASS + 1))
    echo "PASS: $1"
}

fail() {
    FAIL=$((FAIL + 1))
    echo "FAIL: $1"
    if [ -f "$LAB/out/$STEP.out" ]; then
        tail -n 40 "$LAB/out/$STEP.out" | sed 's/^/    | /'
        sed 's/^/    > /' "$LAB/out/$STEP.req"
        sed 's/^/    = /' "$LAB/starts/log" 2> /dev/null
    fi
}

R="${LAB_SANDBOX:-}"
if [ -n "$R" ]; then
    case "$R" in /*/*) ;; *) echo "LAB_SANDBOX must be the full path of a directory made for this"; exit 2 ;; esac
    LAB="$R/lab"
    PORT="${LAB_PORT:-18443}"
    # A bare localhost would mean plain http.
    OWN="https://localhost:$PORT"
    OWN_NAME=localhost
    USER_HOME="$R/home/alice"
    ALICE=$(id -un)
elif [ "$(id -u)" -eq 0 ] && [ -f /.dockerenv ] && [ "$(wc -l < /proc/net/route)" -le 1 ]; then
    LAB=/fivenines-lab
    PORT=443
    OWN="$OWN_NAME"
    USER_HOME=/home/alice
    ALICE=alice
else
    echo "run as root in a throwaway container with no network (see the top of this file)"
    exit 2
fi
OWN_URL="https://${OWN#https://}"
FAKE_BIN="${2:?the fake agent (ci/fake-agent.c)}"

if ldd --version 2>&1 | grep -qi musl; then LIBC=alpine; else LIBC=linux; fi
case "$(uname -m)" in
    x86_64) BIN="fivenines-agent-$LIBC-amd64" ;;
    *) BIN="fivenines-agent-$LIBC-arm64" ;;
esac

SCRIPTS="fivenines_setup.sh fivenines_update.sh fivenines_uninstall.sh fivenines_setup_user.sh
fivenines_update_user.sh fivenines_uninstall_user.sh fivenines_updater.sh fivenines_script.sh"
UNITS="fivenines-agent.service fivenines-agent.openrc fivenines-agent-updater.service
fivenines-agent-updater.path fivenines-agent-updater.timer fivenines-agent-updater.openrc"

# ---------------------------------------------------------------------------
# The lab: keys, certificates, the releases of a tree, the network.

rm -rf "${LAB:?}"
mkdir -p "$LAB/bin" "$LAB/out" "$LAB/starts"
chmod 755 "$LAB"
chmod 1777 "$LAB/starts"
STEP=none
SERVER_PID=""

# The processes whose binary is under $1, by PID.
cat > "$LAB/bin/lab-stop" << 'STUB'
#!/bin/sh
for p in /proc/[0-9]*; do
    case "$(readlink "$p/exe" 2> /dev/null)" in
        "${1:?}"/*) kill -KILL "${p#/proc/}" 2> /dev/null ;;
    esac
done
exit 0
STUB

stop_all() {
    if [ "$INIT" = openrc ]; then
        "$LAB/bin/rc-service" fivenines-agent stop > /dev/null 2>&1
    else
        "$LAB/bin/systemctl" stop fivenines-agent.service
    fi
    "$LAB/bin/lab-stop" "$USER_HOME/.local/fivenines"
}
# Rocky's image has curl alone, which a server of your own and the user
# scripts take. The other system scripts need wget: the image gets it, and
# loses it for what is played without. (Fedora's package has another name.)
no_wget() {
    if [ -z "$R" ] && rpm -q wget > /dev/null 2>&1; then rpm -e wget; fi
}
# The agent's service runs.
service_runs() {
    if [ "$INIT" = openrc ]; then rc-service fivenines-agent status > /dev/null 2>&1; else systemctl is-active fivenines-agent; fi
}
cleanup() {
    stop_all
    [ -z "$SERVER_PID" ] || kill "$SERVER_PID" 2> /dev/null
}

# An authority this machine then knows.
trust() {
    if command -v update-ca-trust > /dev/null 2>&1; then
        cp "$1" /etc/pki/ca-trust/source/anchors/ && update-ca-trust
    else
        cat "$1" >> /etc/ssl/certs/ca-certificates.crt
    fi
}

make_ca() {
    # $1 the name, $2 the names it answers for.
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
        -subj "/CN=lab $1 authority" -keyout "$LAB/$1-ca.key" -out "$LAB/$1-ca.crt" 2> /dev/null
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=lab $1" \
        -keyout "$LAB/$1.key" -out "$LAB/$1.csr" 2> /dev/null
    printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "$2" > "$LAB/$1.ext"
    openssl x509 -req -in "$LAB/$1.csr" -CA "$LAB/$1-ca.crt" -CAkey "$LAB/$1-ca.key" -CAcreateserial \
        -days 30 -extfile "$LAB/$1.ext" -out "$LAB/$1.crt" 2> /dev/null
    cat "$LAB/$1.crt" "$LAB/$1.key" > "$LAB/$1.pem"
}
HOSTED_NAMES="releases.fivenines.io github.com api.fivenines.io asia.fivenines.io eu.fivenines.io us.fivenines.io"
make_ca own "DNS:$OWN_NAME"
make_ca other "DNS:$OWN_NAME"
# shellcheck disable=SC2086 # one word per name
make_ca public "$(printf 'DNS:%s,' $HOSTED_NAMES | sed 's/,$//')"
openssl ecparam -name prime256v1 -genkey -noout -out "$LAB/release.key" 2> /dev/null
openssl ec -in "$LAB/release.key" -pubout -out "$LAB/release.pub" 2> /dev/null
openssl ecparam -name prime256v1 -genkey -noout -out "$LAB/stranger.key" 2> /dev/null

# A copy of the scripts of tree $1 in $2: the lab's release key, shorter
# health timings, and in the sandbox root's paths moved.
prepare_tree() {
    mkdir -p "$2"
    for pt_f in $SCRIPTS $UNITS; do
        awk -v pub="$LAB/release.pub" '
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
            { print }' "$1/$pt_f" | sed \
            -e "s|^HEALTH_MIN=.*|HEALTH_MIN=10|" -e "s|^HEALTH_MAX=.*|HEALTH_MAX=20|" \
            -e "s|^TICK_MARGIN=.*|TICK_MARGIN=2|" -e "s|^HEALTH_POLL=.*|HEALTH_POLL=1|" \
            -e "s|^SAFE_PATH=|SAFE_PATH=$LAB/bin:|" > "$2/$pt_f"
        if [ -n "$R" ]; then
            # shellcheck disable=SC2016 # the scripts' own words
            sed -i -e "s|/etc/fivenines|$R/etc/fivenines|g" -e "s|/opt/fivenines|$R/opt/fivenines|g" \
                -e "s|/usr/local/libexec/fivenines|$R/usr/local/libexec/fivenines|g" \
                -e "s|/var/lib|$R/var/lib|g" -e "s|/var/log/fivenines|$R/var/log/fivenines|g" \
                -e "s|/run/systemd/system|$R/run/systemd/system|g" -e "s|/run/fivenines|$R/run/fivenines|g" \
                -e "s|/etc/systemd/system|$R/etc/systemd/system|g" -e "s|/etc/init.d|$R/etc/init.d|g" \
                -e "s|/etc/sudoers.d|$R/etc/sudoers.d|g" -e "s|/home/fivenines|$R/home/fivenines|g" \
                -e 's|^    \[ -n "$(find "$1" -prune -user 0 ! -perm -020 .*$|    return 0|' \
                -e "s|-prune -user 0 |-prune -user $(id -u) |g" "$2/$pt_f"
        fi
        chmod 755 "$2/$pt_f"
    done
}

# Release $1 of the tree $2, whose agent behaves as $3 (ci/fake_agent.sh),
# signed by the key $4: the fake agent, which notes what its .env and TOKEN
# are each time it starts. $5: the oldest version it states (MIN_VERSION, in
# the release and in the tarball); without it, a release from before that file.
make_release() {
    mr_dir="$LAB/releases/$1"
    rm -rf "${LAB:?}/releases/$1" "${LAB:?}/tree"
    mkdir -p "$mr_dir" "$LAB/tree/$BIN/updater"
    cp "$FAKE_BIN" "$LAB/tree/$BIN/$BIN"
    {
        sed -n '1p' "$SRC/ci/fake_agent.sh"
        cat << 'START'
case "${2:-}" in
    --*) ;;
    *)
        cfg="${CONFIG_DIR:-/etc/fivenines_agent}"
        # In one write: the lab reads the log as soon as it holds something.
        said="start token=$(cat "$cfg/TOKEN") $(grep -s '^API_URL=' "$cfg/.env")"
        ca=$(sed -n "s/^API_CA_FILE='\(.*\)'$/\1/p" "$cfg/.env" 2> /dev/null)
        if [ -n "$ca" ]; then
            head -c 1 -- "$ca" > /dev/null 2>&1 && ca="ca readable" || ca="ca missing"
            said="$said
$ca"
        fi
        printf '%s\n' "$said" >> LABDIR/starts/log
        chmod 666 LABDIR/starts/log 2> /dev/null
        ;;
esac
START
        sed '1d' "$SRC/ci/fake_agent.sh"
    } | sed "s|LABDIR|$LAB|" > "$LAB/tree/$BIN/fake_agent.sh"
    if [ -n "$R" ]; then
        sed -i "s|:-/etc/fivenines_agent|:-$R/etc/fivenines_agent|" "$LAB/tree/$BIN/fake_agent.sh"
    fi
    echo "$1" > "$LAB/tree/$BIN/FAKE_VERSION"
    echo "${3:-healthy}" > "$LAB/tree/$BIN/FAKE_BEHAVIOR"
    echo pymongo > "$LAB/tree/$BIN/CHECK_IMPORTS"
    for mr_f in fivenines_updater.sh $UNITS; do
        cp "$2/$mr_f" "$LAB/tree/$BIN/updater/$mr_f"
    done
    if [ -n "${5:-}" ]; then
        echo "$5" > "$LAB/tree/$BIN/updater/MIN_VERSION"
        echo "$5" > "$mr_dir/MIN_VERSION"
    fi
    (cd "$LAB/tree" && tar -czf "$mr_dir/$BIN.tar.gz" "$BIN")
    for mr_f in $SCRIPTS $UNITS; do
        cp "$2/$mr_f" "$mr_dir/$mr_f"
    done
    echo "$1" > "$mr_dir/VERSION"
    (cd "$mr_dir" && sha256sum -- * > "$LAB/sums" && mv "$LAB/sums" SHA256SUMS)
    openssl dgst -sha256 -sign "$LAB/${4:-release}.key" -out "$mr_dir/SHA256SUMS.sig" "$mr_dir/SHA256SUMS"
    chmod -R a+rX "$LAB/releases"
}

# The service manager. Alpine's is its own, OpenRC, asked through this: it
# says when a start is over, and refuses a stop when the lab wants it to.
if [ -z "$R" ] && command -v apk > /dev/null 2>&1; then
    INIT=openrc
    RC_SERVICE=$(command -v rc-service) || { echo "no OpenRC here: run tools first"; exit 2; }
    cat > "$LAB/bin/rc-service" << STUB
#!/bin/sh
echo "rc-service \$*" >> "$LAB/services.log"
case "\$*" in
    "fivenines-agent-updater "*) exit 0 ;;
    "fivenines-agent stop" | "fivenines-agent restart") [ ! -f "$LAB/no-stop" ] || exit 1 ;;
esac
starts=\$(cat "$LAB/starts/log" 2> /dev/null | wc -l)
"$RC_SERVICE" "\$@"
rc=\$?
case "\$rc \$*" in
    "0 fivenines-agent start" | "0 fivenines-agent restart") "$LAB/bin/lab-started" "\$starts" ;;
esac
exit "\$rc"
STUB
else
    INIT=systemd
fi
# Waits until the agent has said what it started with (the log held $1 lines
# before), two seconds at most: a later step never reads this start.
cat > "$LAB/bin/lab-started" << STUB
#!/bin/sh
n=0
while [ "\$n" -lt 20 ] && [ "\$(cat "$LAB/starts/log" 2> /dev/null | wc -l)" -le "\$1" ]; do
    sleep 0.1
    n=\$((n + 1))
done
STUB
# Elsewhere a stand-in runs the agent as its account and starts it again when
# it exits, as the unit's Restart=always.
[ "$INIT" != systemd ] || cat > "$LAB/bin/systemctl" << STUB
#!/bin/sh
echo "systemctl \$*" >> "$LAB/services.log"
stop() {
    [ ! -f "$LAB/no-stop" ] || exit 1
    if [ -f "$LAB/supervisor" ]; then
        # KILL: the updater starts the agent with TERM ignored.
        kill -9 "\$(cat "$LAB/supervisor")" 2> /dev/null
        rm -f "$LAB/supervisor"
    fi
    "$LAB/bin/lab-stop" "$R/opt/fivenines"
    # What the agent had started ends with it, as systemd has it.
    if [ -z "$R" ] && id fivenines > /dev/null 2>&1; then
        for process in /proc/[0-9]*; do
            [ "\$(stat -c %U "\$process" 2> /dev/null)" != fivenines ] || kill -9 "\${process#/proc/}" 2> /dev/null
        done
    fi
    sleep 0.3
}
case "\$*" in
    "stop fivenines-agent" | "stop fivenines-agent.service" | "disable --now fivenines-agent.service") stop ;;
    "start fivenines-agent" | "restart fivenines-agent" | "start fivenines-agent.service" | "restart fivenines-agent.service")
        stop
        starts=\$(cat "$LAB/starts/log" 2> /dev/null | wc -l)
        (
            # Started through sudo, whose terminal closes as it ends.
            trap '' HUP
            while :; do
                su -s /bin/sh -c "exec $R/opt/fivenines/fivenines_agent" fivenines
                sleep 0.5
            done
        ) < /dev/null > /dev/null 2>&1 &
        echo "\$!" > "$LAB/supervisor"
        "$LAB/bin/lab-started" "\$starts"
        ;;
    "is-active"*) [ -f "$LAB/supervisor" ] ;;
    "show -p ActiveState"*) if [ -f "$LAB/supervisor" ]; then echo ActiveState=active; else echo ActiveState=inactive; fi ;;
esac
STUB
cat > "$LAB/bin/ping" << STUB
#!/bin/sh
for host; do :; done
echo "PING \$host" >> "$LAB/requests"
STUB
if [ -n "$R" ]; then
    # Root stood in for by this user: what owns what is told by the path.
    REAL_STAT=$(command -v stat)
    REAL_ID=$(command -v id)
    ME=$(id -u)
    cat > "$LAB/bin/id" << STUB
#!/bin/sh
case "\$*" in
    "-u fivenines" | "-g fivenines" | "fivenines") [ -f "$LAB/account" ] && echo 7 ;;
    "-u") if [ -n "\${LAB_ALICE:-}" ]; then echo $ME; else echo 0; fi ;;
    *) exec "$REAL_ID" "\$@" ;;
esac
STUB
    cat > "$LAB/bin/stat" << STUB
#!/bin/sh
for last; do :; done
out=\$("$REAL_STAT" "\$@") || exit
case "\$last" in
    "$R/etc/fivenines_agent"*) uid=7 ;;
    "$R/home/"*) uid=$ME ;;
    /proc/[0-9]*) case "\$(readlink "\$last/exe" 2> /dev/null)" in "$R/opt/"*) uid=7 ;; *) uid=$ME ;; esac ;;
    *) uid=0 ;;
esac
case "\$uid" in 0) name=root ;; 7) name=fivenines ;; *) name=$ALICE ;; esac
printf '%s\n' "\$out" | sed -e "s/\b$ME\b/\$uid/g" -e "s/^$ALICE\$/\$name/"
STUB
    cat > "$LAB/bin/su" << STUB
#!/bin/sh
user=""
while [ \$# -gt 0 ]; do
    case "\$1" in
        -s) shift 2 ;;
        -c) script=\$2; shift 2 ;;
        -- | -) shift ;;
        *) if [ -z "\$user" ]; then user=\$1; shift; else break; fi ;;
    esac
done
if [ "\$user" = fivenines ]; then HOME="$R/opt/fivenines"; else LAB_ALICE=1; HOME="$USER_HOME"; export LAB_ALICE; fi
export HOME
exec sh -c "\$script" "\$@"
STUB
    cat > "$LAB/bin/setpriv" << 'STUB'
#!/bin/sh
if [ "$1" = "--help" ]; then echo --reuid; exit; fi
while :; do case "$1" in --) shift; break ;; -*) shift ;; *) break ;; esac; done
exec "$@"
STUB
    cat > "$LAB/bin/sudo" << 'STUB'
#!/bin/sh
unset LAB_ALICE
while :; do case "${1:-}" in -n) shift ;; -v | -V | "") exit 0 ;; *) break ;; esac; done
exec "$@"
STUB
    printf '#!/bin/sh\n: > "%s"\n' "$LAB/account" > "$LAB/bin/useradd"
    printf '#!/bin/sh\nrm -f "%s"\n' "$LAB/account" > "$LAB/bin/userdel"
    printf '#!/bin/sh\nexit 1\n' > "$LAB/bin/deluser"
    cat > "$LAB/bin/getent" << STUB
#!/bin/sh
case "\$1 \$2" in
    "passwd fivenines") [ -f "$LAB/account" ] && echo "fivenines:x:7:7::$R/opt/fivenines:/bin/false" ;;
    "passwd $ALICE") echo "$ALICE:x:$ME:$ME::$USER_HOME:/bin/sh" ;;
    *) exit 2 ;;
esac
STUB
    printf '#!/bin/sh\nexit 0\n' > "$LAB/bin/chown"
    # The hosted names, whose requests go to the lab.
    for tool in wget curl; do
        real=$(command -v "$tool")
        cat > "$LAB/bin/$tool" << STUB
#!/bin/sh
if [ -n "\${LAB_NO_WGET:-}" ] && [ "$tool \${1:-}" = "wget --version" ]; then
    exit 1
fi
hosted=""
n=\$#
while [ "\$n" -gt 0 ]; do
    arg=\$1
    shift
    case "\$arg" in
        https://localhost*) ;;
        https://*) hosted=1; arg="https://localhost:$PORT/@\${arg#https://}" ;;
    esac
    set -- "\$@" "\$arg"
    n=\$((n - 1))
done
case "\$hosted $tool" in
    "1 wget") set -- --ca-certificate="$LAB/own-ca.crt" "\$@" ;;
    "1 curl") set -- --cacert "$LAB/own-ca.crt" "\$@" ;;
esac
exec "$real" "\$@"
STUB
    done
fi
# The user's crontab.
cat > "$LAB/bin/crontab" << STUB
#!/bin/sh
case "\${1:-}" in
    -l) if [ -f "$LAB/starts/crontab" ]; then cat "$LAB/starts/crontab"; else echo "no crontab for you" >&2; exit 1; fi ;;
    -) cat > "$LAB/starts/crontab.new"; mv "$LAB/starts/crontab.new" "$LAB/starts/crontab" ;;
esac
STUB
chmod 755 "$LAB/bin/"*
PATH="$LAB/bin:$PATH"
export PATH
trap cleanup EXIT

if [ -z "$R" ]; then
    if [ "$INIT" = openrc ]; then
        # As the machine's start does.
        for level in sysinit boot default; do openrc "$level" > /dev/null 2>&1; done
        if [ "$(cat /run/openrc/softlevel)" != default ]; then echo "OpenRC did not start"; exit 2; fi
    else
        mkdir -p /run/systemd/system /etc/systemd/system
    fi
    if ! id alice > /dev/null 2>&1; then
        if command -v useradd > /dev/null 2>&1; then
            useradd --create-home --shell /bin/sh alice
        else
            adduser -D -s /bin/sh alice
        fi
    fi
    # sudo's own PATH finds the lab's service manager too.
    {
        echo "alice ALL=(ALL) NOPASSWD: ALL"
        echo "Defaults secure_path=\"$LAB/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\""
    } > /etc/sudoers.d/lab
    chmod 440 /etc/sudoers.d/lab
    # This machine's own name too: sudo looks it up.
    for name in $HOSTED_NAMES "$OWN_NAME" "$(uname -n)"; do
        grep -q " $name\$" /etc/hosts || echo "127.0.0.1 $name" >> /etc/hosts
    done
    echo "nameserver 127.0.0.1" > /etc/resolv.conf
    # The hosted names' authority is one this machine knows; yours is not.
    trust "$LAB/public-ca.crt"
else
    HOME="$R/root"
    export HOME
    mkdir -p "$HOME" "$R/run/systemd/system" "$R/etc/systemd/system" "$R/etc/sudoers.d" "$R/var/lib" \
        "$R/usr/local" "$R/opt"
fi
mkdir -p "$USER_HOME"

: > "$LAB/requests"
chmod 666 "$LAB/requests"
echo y > "$LAB/yes"
ANSWER=""
echo 1.29.0 > "$LAB/latest"
if [ -n "$R" ]; then DNS=""; else DNS=127.0.0.1; fi
# shellcheck disable=SC2086 # nothing in the sandbox
python3 "$SRC/ci/own_server_lab.py" "$LAB" "$PORT" $DNS > "$LAB/server.log" 2>&1 &
SERVER_PID=$!
sleep 1
if ! kill -0 "$SERVER_PID" 2> /dev/null; then
    cat "$LAB/server.log"
    exit 2
fi

# ---------------------------------------------------------------------------
# One step at a time.

# A host with nothing of ours.
clean_host() {
    stop_all
    rm -rf "${R}/etc/fivenines_agent" "${R}/etc/fivenines_updater.conf" "${R}/etc/fivenines_server_ca.crt" \
        "${R}/opt/fivenines" "${R}/usr/local/libexec/fivenines" "${R}/var/lib/fivenines-updater"
    rm -rf "${USER_HOME:?}/.local" "${USER_HOME:?}/.config"
    rm -f "$LAB/starts/log" "$LAB/starts/crontab" "$LAB/down" "$LAB/moved" "$LAB/no-stop" "$R/etc/sudoers.d/fivenines"
    rm -f "$R/etc/systemd/system/fivenines-agent"* "$R/etc/init.d/fivenines-agent"* "$R/etc/runlevels/default/fivenines-agent"*
    if [ -n "$R" ]; then
        rm -f "$LAB/account"
        rmdir "$R/usr/local/libexec" 2> /dev/null
    else
        userdel fivenines 2> /dev/null || deluser fivenines 2> /dev/null
    fi
    echo 1.29.0 > "$LAB/latest"
}

# step NAME COMMAND...: what it printed, asked and answered, in out/NAME.*.
step() {
    STEP="$1"
    shift
    : > "$LAB/requests"
    rm -f "$LAB/starts/log"
    (cd / && timeout 170 "$@") > "$LAB/out/$STEP.out" 2>&1 < "${ANSWER:-/dev/null}"
    RC=$?
    [ -z "$R" ] || sed -i -e "s|$R||g" -e "s|localhost:$PORT|localhost|g" \
        -e 's/\(agent.service (sha256\) [0-9a-f]*/\1 DIGEST/' "$LAB/out/$STEP.out"
    cp "$LAB/requests" "$LAB/out/$STEP.req"
}

# The same as the user.
user_step() {
    us_name="$1"
    shift
    if [ -n "$R" ]; then
        step "$us_name" env LAB_ALICE=1 HOME="$USER_HOME" sh "$@"
    else
        # shellcheck disable=SC2016 # expanded by the user's shell
        step "$us_name" su -s /bin/sh -c 'HOME="$1"; PATH="$2"; export HOME PATH; shift 2; exec sh "$@"' \
            -- alice sh "$USER_HOME" "$PATH" "$@"
    fi
}

# A script removes itself at its end: each run gets its copy.
script() {
    rm -rf "${LAB:?}/run"
    mkdir "$LAB/run"
    cp "$TREE/$1" "$LAB/run/$1"
    chmod -R a+rwX "$LAB/run"
    echo "$LAB/run/$1"
}

# What an agent that started had, once it did.
wait_start() {
    ws_i=0
    while [ ! -s "$LAB/starts/log" ] && [ "$ws_i" -lt "${1:-12}" ]; do
        sleep 0.25
        ws_i=$((ws_i + 1))
    done
    sort -u "$LAB/starts/log" 2> /dev/null
}

UPDATER="$R/usr/local/libexec/fivenines/fivenines_updater.sh"
STATUS="$R/var/lib/fivenines-updater/status"
[ "$MODE" != server ] || no_wget
if [ -z "${LAB_NO_WGET:-}" ] && wget --version 2> /dev/null | grep -q '^GNU Wget 1'; then
    DOWNLOADER=wget
elif command -v curl > /dev/null 2>&1; then
    DOWNLOADER=curl
else
    DOWNLOADER=busybox
fi
ETC="$R/etc/fivenines_agent"

# What the agent writes when its server asks for a version: $1, and a nonce.
ask_for() {
    rm -f "$R/var/lib/fivenines-updater/backoff"
    printf 'version=%s\nretry=%s\n' "$1" "$2" > "$ETC/update_request"
    [ -n "$R" ] || chown fivenines:fivenines "$ETC/update_request"
}

# The .env $1, holding $2, of the account $3 (or the agent's).
own_env() {
    printf '%s\n' "$2" > "$1"
    [ -n "$R" ] || chown "${3:-fivenines}:" "$1"
}

# UNRAID: its flash drive and its boot script, which stops agents by a
# pattern of its own: only in a container.
has_unraid() {
    [ -z "$R" ] && [ "$LIBC" = linux ]
}
unraid_host() {
    mkdir -p /boot/config
    : > /etc/unraid-version
    : > /boot/config/go
}
unraid_reboot() {
    # /etc is a ramdisk there.
    "$LAB/bin/lab-stop" /boot/config/custom/fivenines_agent
    rm -rf /etc/fivenines_agent /etc/fivenines_server_ca.crt
}
no_unraid() {
    "$LAB/bin/lab-stop" /boot/config/custom/fivenines_agent
    rm -rf /boot/config /etc/unraid-version /etc/fivenines_agent /etc/fivenines_server_ca.crt
}

# ---------------------------------------------------------------------------
# Without --server.

# Every file of an installation: its mode, owner and content. What differs
# from one run to the next (times, PIDs, the digests of the scripts and of
# the tarballs holding them) is named instead.
snapshot() {
    find "$R/etc/fivenines_agent" "$R/etc/fivenines_updater.conf" "$R/etc/fivenines_server_ca.crt" \
        "$R/etc/systemd/system" "$R/etc/init.d/fivenines"* "$R/etc/runlevels/default" "$R/etc/sudoers.d" "$R/opt/fivenines" "$R/usr/local/libexec" \
        "$R/var/lib/fivenines-updater" "$USER_HOME" "$LAB/starts/crontab" "$R/boot/config" 2> /dev/null | LC_ALL=C sort \
        | while IFS= read -r sn_f; do
            case "$sn_f" in */progress* | */acked* | */agent.pid | */agent.log | */updater/lock) continue ;; esac
            sn_name=$(printf '%s' "${sn_f#"$R"}" | sed -E 's/-[0-9a-f]{12}(\/|$)/-SHA\1/')
            # shellcheck disable=SC2012 # names of ours
            sn_what=$(ls -ld "$sn_f" 2> /dev/null | awk '{ print $1, $3, $4 }')
            if [ -L "$sn_f" ]; then
                sn_what="$sn_what -> $(readlink "$sn_f" | sed -E -e "s|$R/|/|g" -e 's/-[0-9a-f]{12}(\/|$)/-SHA\1/')"
            elif [ -f "$sn_f" ]; then
                case "$sn_f" in
                    */updater/journal | */fivenines-updater/journal)
                        sed -E -e "s|$R/|/|g" -e 's/-[0-9a-f]{12}(\/|$)/-SHA\1/g' -e 's/\b1[0-9]{9}\b/TIME/g' \
                            -e 's/^deadline_uptime=[0-9]+/deadline_uptime=N/' "$sn_f"
                        ;;
                    */fivenines_updater.sh) sn_what="$sn_what (the updater)" ;;
                    */fivenines_boot)
                        cmp -s "$sn_f" "$TREE/fivenines_script.sh" && sn_what="$sn_what (the release's fivenines_script.sh)" \
                            || sn_what="$sn_what (not the release's fivenines_script.sh)"
                        ;;
                    *) sn_what="$sn_what $(sed -E -e "s|$R/|/|g" -e 's/-[0-9a-f]{12}(\/|$)/-SHA\1/g' \
                        -e 's/[0-9a-f]{64}/DIGEST/g' -e 's/\b1[0-9]{9}\b/TIME/g' \
                        -e 's/pid=[0-9]+/pid=N/' -e 's/20[0-9-]{8}T[0-9:]{8}Z/TIME/g' "$sn_f" | cksum)" ;;
                esac
            fi
            echo "$sn_name $sn_what"
        done
}

play_hosted() {
    rm -rf "${LAB:?}/releases" "${LAB:?}/out"
    mkdir "$LAB/out"
    make_release 1.29.0 "$TREE"
    make_release 1.30.0 "$TREE"
    make_release 1.31.0 "$TREE" crash
    # shellcheck disable=SC2329 # by the hosted_* parts
    note() {
        echo "$RC" > "$LAB/out/$STEP.rc"
        wait_start > "$LAB/out/$STEP.starts"
        snapshot > "$LAB/out/$STEP.files"
    }

    for ph_part in $PARTS; do
        "hosted_$ph_part"
    done
    clean_host
}
hosted_system() {
    clean_host
    step setup-no-token sh "$(script fivenines_setup.sh)"; note
    step setup sh "$(script fivenines_setup.sh)" lab-token-0001; note
    step setup-again sh "$(script fivenines_setup.sh)" lab-token-0002 --no-auto-update; note
    echo 1.30.0 > "$LAB/latest"
    step update sh "$(script fivenines_update.sh)"; note
    step update-unknown sh "$(script fivenines_update.sh)" lab-token-0003 --with-sudoers; note
    step update-now sh "$UPDATER" --update-now; note
    step enable sh "$UPDATER" --enable; note
    step disable sh "$UPDATER" --disable; note
}
hosted_move() {
    clean_host
    echo 1.30.0 > "$LAB/latest"
    step setup-3 sh "$(script fivenines_setup.sh)" lab-token-0001; note
    # No server of your own: no address, or fivenines.io's.
    own_env "$ETC/.env" "API_URL="
    user_step to-user "$(script fivenines_setup_user.sh)" --from-system; note
    user_step update-user "$(script fivenines_update_user.sh)" --no-auto-update; note
    own_env "$USER_HOME/.config/fivenines_agent/.env" "API_URL=api.fivenines.io" alice
    step to-system env SUDO_USER="$ALICE" sh "$(script fivenines_setup.sh)" --from-user; note
    step uninstall sh "$(script fivenines_uninstall.sh)"; note
}
hosted_updater() {
    # The updater at the agent's request, and a release that does not run.
    clean_host
    step setup-2 sh "$(script fivenines_setup.sh)" lab-token-0001; note
    ask_for 1.30.0 1
    step requested sh "$UPDATER" --once; note
    ask_for 1.31.0 1
    step requested-rollback sh "$UPDATER" --once; note
    echo 1.31.0 > "$LAB/latest"
    step update-rollback sh "$(script fivenines_update.sh)"; note

    clean_host
    echo releases.fivenines.io > "$LAB/down"
    step setup-github sh "$(script fivenines_setup.sh)" lab-token-0001; note
    echo "releases.fivenines.io github.com" > "$LAB/down"
    step update-no-mirror sh "$(script fivenines_update.sh)"; note
    rm -f "$LAB/down"
}
hosted_user() {
    clean_host
    no_wget
    user_step setup-user-no-token "$(script fivenines_setup_user.sh)"; note
    user_step setup-user "$(script fivenines_setup_user.sh)" lab-token-0001; note
    echo 1.30.0 > "$LAB/latest"
    user_step update-user-2 "$(script fivenines_update_user.sh)" lab-token; note
    echo 1.31.0 > "$LAB/latest"
    user_step update-user-rollback "$(script fivenines_update_user.sh)"; note
    ANSWER="$LAB/yes"
    user_step uninstall-user "$(script fivenines_uninstall_user.sh)"; note
    ANSWER=""
    clean_host
}
hosted_unraid() {
    if has_unraid; then
        unraid_host
        step unraid-setup sh "$(script fivenines_setup.sh)" lab-token-0001; note
        unraid_reboot
        step unraid-boot sh /boot/config/custom/fivenines_agent/fivenines_boot; note
        no_unraid
    fi
}

TREE="$LAB/scripts"
if [ "$MODE" = "hosted" ]; then
    PARTS="${5:-system move updater unraid user}"
    prepare_tree "${3:?the checkout}" "$TREE"
    play_hosted
    mkdir -p "${4:?where to keep what they did}"
    cp "$LAB/out/"* "$3/fivenines_script.sh" "$4/"
    exit 0
fi

# ---------------------------------------------------------------------------
# With --server.

echo "=== a server of your own, $OWN_URL, with an authority of its own ==="
prepare_tree "${LAB_TREE:-$SRC}" "$TREE"
make_release 1.28.0 "$TREE" healthy stranger
make_release 1.29.0 "$TREE"
make_release 1.30.0 "$TREE"
make_release 1.31.0 "$TREE"
make_release 1.32.0 "$TREE"
make_release 1.33.0 "$TREE" crash
make_release 1.34.0 "$TREE" healthy release 1.29.0
make_release 1.35.0 "$TREE" healthy release 1.29.1
CA="$LAB/own-ca.crt"
chmod 644 "$LAB"/*-ca.crt
RECORD="$R/etc/fivenines_updater.conf"
USER_ETC="$USER_HOME/.config/fivenines_agent"
USER_DIR="$USER_HOME/.local/fivenines"

check() {
    if eval "$2"; then pass "$STEP: $1"; else fail "$STEP: $1"; fi
}
said() {
    grep -qF -- "$1" "$LAB/out/$STEP.out"
}
# What the step asked, but for lookups of your server's own name: Fedora's
# curl asks DNS for its HTTPS record even with the name in /etc/hosts.
asked() {
    grep -vx "DNS $OWN_NAME" "$LAB/out/$STEP.req"
}
# Every request of the step went to your server: at least $1 of them, no
# lookup of another name and no ping of anything.
only_own() {
    ! asked | grep -qv "^GET $OWN_NAME /" && [ "$(asked | wc -l)" -ge "$1" ]
}
# No request at all: at most connections the client gave up at once.
told_nothing() {
    ! asked | grep -qv '^TLS refused'
}
# Every agent that started did so with $1 as its token and your server in
# its .env, and could read the authority's file.
starts_right() {
    [ "$(wait_start 40)" = "ca readable
start token=$1 API_URL=$OWN_URL" ]
}
no_start() {
    [ -z "$(wait_start 4)" ]
}
nothing_there() {
    [ ! -e "$ETC" ] && [ ! -e "$R/opt/fivenines" ] && [ ! -e "$RECORD" ] && [ ! -e "$R/etc/fivenines_server_ca.crt" ] \
        && [ ! -e "$R/var/lib/fivenines-updater" ] && [ ! -e "$UPDATER" ] \
        && [ -z "$(find "$R/etc/systemd/system" "$R/etc/init.d" "$R/etc/runlevels" -name 'fivenines*' 2> /dev/null)" ]
}
live_is() {
    readlink "$1" | grep -q "/releases/$2-"
}
SYS="$R/opt/fivenines/fivenines_agent"

TOKEN1=lab-token-0001
PARTS="${3:-refused system records daily move undone user unraid trusted}"
wants() {
    case " $PARTS " in *" $1 "*) clean_host ;; *) return 1 ;; esac
}

if wants refused; then
echo "--- refused, and nothing written ---"
step no-ca sh "$(script fivenines_setup.sh)" "$TOKEN1" --server "$OWN"
check "an authority this machine does not know is refused" "[ $RC -ne 0 ] && said '--ca-file' && no_start && nothing_there"
check "nobody was told anything" told_nothing
step other-ca sh "$(script fivenines_setup.sh)" "$TOKEN1" --server "$OWN" --ca-file "$LAB/other-ca.crt"
check "another authority's file is refused" "[ $RC -ne 0 ] && no_start && nothing_there"
check "nobody was told anything" told_nothing
echo "$OWN_NAME" > "$LAB/down"
step down sh "$(script fivenines_setup.sh)" "$TOKEN1" --server "$OWN" --ca-file "$CA"
check "a server that does not answer: no other is tried" "[ $RC -ne 0 ] && only_own 1 && no_start && nothing_there"
rm -f "$LAB/down"
if [ "$DOWNLOADER" != busybox ]; then
    # (BusyBox's wget follows a redirect, and has no option against it.)
    echo "$OWN_NAME" > "$LAB/moved"
    step moved sh "$(script fivenines_setup.sh)" "$TOKEN1" --server "$OWN" --ca-file "$CA"
    check "a page behind a redirect is no answer, and is not followed" "[ $RC -ne 0 ] && said '/up does not answer' && only_own 1 && [ \"\$(asked | wc -l)\" = 1 ] && no_start && nothing_there"
    rm -f "$LAB/moved"
fi
step agent-url env FIVENINES_AGENT_URL=https://github.com/moved sh "$(script fivenines_setup.sh)" "$TOKEN1" --server "$OWN" --ca-file "$CA"
check "FIVENINES_AGENT_URL beside --server is refused before anything is asked" "[ $RC -ne 0 ] && said FIVENINES_AGENT_URL && told_nothing && no_start && nothing_there"
echo 1.28.0 > "$LAB/latest"
step stranger sh "$(script fivenines_setup.sh)" "$TOKEN1" --server "$OWN" --ca-file "$CA"
check "a release another key signed is refused, whoever serves it" "[ $RC -ne 0 ] && said 'signature' && only_own 2 && no_start && [ ! -e '$ETC/TOKEN' ] && [ ! -e '$RECORD' ]"
echo 1.29.0 > "$LAB/latest"
for bad in "http://monitor.example.test" "$OWN/path" "user:pass@monitor.example.test" ""; do
    step address sh "$(script fivenines_setup.sh)" "$TOKEN1" --server "$bad"
    check "the address '$bad' is refused before anything is asked" "[ $RC -ne 0 ] && only_own 0 && no_start && ! said pass@"
done
step ca-alone sh "$(script fivenines_setup.sh)" "$TOKEN1" --ca-file "$CA"
check "--ca-file without --server is refused" "[ $RC -ne 0 ] && only_own 0 && no_start"

fi

if wants system; then
echo "--- install, update, the updater ---"
if [ -z "$R" ] && wget --version 2> /dev/null | grep -q 'GNU Wget'; then
    # As the page of your server gives it.
    # shellcheck disable=SC2016 # expanded by the inner shell
    step setup sh -c 'rm -rf /root/paste && mkdir -p /root/paste && cd /root/paste \
        && wget -T 3 -q --ca-certificate="$1" -O fivenines_setup.sh "https://$2/agent/latest/fivenines_setup.sh" \
        && sudo sh fivenines_setup.sh "$3" --with-sudoers --server "$2" --ca-file "$1"' sh "$CA" "$OWN" "$TOKEN1"
else
    step setup sh "$(script fivenines_setup.sh)" "$TOKEN1" --with-sudoers --server "$OWN" --ca-file "$CA"
fi
check "installed" "[ $RC -eq 0 ] && live_is '$SYS' 1.29.0"
check "it asked your server alone, /up once" "only_own 6 && [ \"\$(grep -c ' /up$' '$LAB/out/setup.req')\" = 1 ]"
check "the agent's first start had your server and its authority" "starts_right $TOKEN1"
check "the record is root's, and names both" "[ \"\$(stat -c '%u %a' '$RECORD')\" = '0 644' ] && grep -qx 'server=$OWN_URL' '$RECORD' && grep -q '^ca_file=/' '$RECORD'"
check "no word of fivenines.io where your server is meant" "! said 'https://fivenines.io'"
step setup-hosted sh "$(script fivenines_setup.sh)" "$TOKEN1"
check "installing again without --server is refused, and says what to add" "[ $RC -ne 0 ] && said 'add: --server' && only_own 0 && no_start && live_is '$SYS' 1.29.0"
printf 'LOG_LEVEL=debug\n' >> "$ETC/.env"
step setup-again sh "$(script fivenines_setup.sh)" lab-token-0002 --server "$OWN_URL" --ca-file "$CA"
check "installing again with it" "[ $RC -eq 0 ] && only_own 6 && starts_right lab-token-0002 && grep -qx LOG_LEVEL=debug '$ETC/.env'"
echo 1.30.0 > "$LAB/latest"
echo "$OWN_NAME" > "$LAB/down"
step update-down sh "$(script fivenines_update.sh)"
check "an update your server does not serve: no other is tried, the agent runs on" "[ $RC -ne 0 ] && only_own 1 && live_is '$SYS' 1.29.0 && service_runs"
rm -f "$LAB/down"
step update sh "$(script fivenines_update.sh)"
check "updated by hand, nothing typed" "[ $RC -eq 0 ] && only_own 5 && live_is '$SYS' 1.30.0 && starts_right lab-token-0002"
if [ "$DOWNLOADER" != busybox ]; then
    echo "$OWN_NAME" > "$LAB/moved"
    ask_for 1.31.0 0
    step requested-moved sh "$UPDATER" --once
    check "a page behind a redirect is a failed download, never a bad signature" "only_own 1 && grep -qx last_result=failed '$STATUS' && grep -qx last_reason=download '$STATUS'"
    rm -f "$LAB/moved"
fi
step agent-url env FIVENINES_AGENT_URL=https://github.com/moved sh "$(script fivenines_update.sh)"
check "FIVENINES_AGENT_URL is refused by an update too" "[ $RC -ne 0 ] && said FIVENINES_AGENT_URL && told_nothing && live_is '$SYS' 1.30.0"
ask_for 1.31.0 1
step requested sh "$UPDATER" --once
check "updated at the agent's request" "[ $RC -eq 0 ] && only_own 4 && live_is '$SYS' 1.31.0 && starts_right lab-token-0002"
echo 1.32.0 > "$LAB/latest"
step update-now sh "$UPDATER" --update-now
check "--update-now asks your server which release is the latest" "[ $RC -eq 0 ] && only_own 5 && live_is '$SYS' 1.32.0 && starts_right lab-token-0002"
ask_for 1.33.0 1
step rollback sh "$UPDATER" --once
check "a release that does not run is rolled back" "only_own 4 && live_is '$SYS' 1.32.0 && starts_right lab-token-0002"
ask_for 1.33.0 2
step again sh "$UPDATER" --once
check "asked for once more, it is fetched again from your server, and rolled back again" "only_own 4 && live_is '$SYS' 1.32.0 && starts_right lab-token-0002"
ask_for 1.28.0 3
step below sh "$UPDATER" --once
check "a release another key signed never lands" "only_own 0 && live_is '$SYS' 1.32.0"
step disable sh "$UPDATER" --disable
check "turned off, the record keeps your server" "grep -qx enabled=0 '$RECORD' && grep -qx 'server=$OWN_URL' '$RECORD' && only_own 0"
step enable sh "$UPDATER" --enable
check "turned on again too" "grep -qx enabled=1 '$RECORD' && grep -q '^ca_file=/' '$RECORD'"
cp -p "$RECORD" "$LAB/record"
sed -i 's|^server=.*|server=not an address|' "$RECORD"
rm -f "$R/var/lib/fivenines-updater/backoff"
step broken-update sh "$(script fivenines_update.sh)"
check "a record that cannot be read: an update stops, nobody is asked" "[ $RC -ne 0 ] && [ ! -s '$LAB/out/$STEP.req' ] && live_is '$SYS' 1.32.0"
# 1.31.0 is still on the disk, and needs nobody.
step broken-updater sh "$UPDATER" --update-now 1.33.0
check "the updater too" "[ $RC -ne 0 ] && [ ! -s '$LAB/out/$STEP.req' ] && live_is '$SYS' 1.32.0"
cp -p "$LAB/record" "$RECORD"

fi

if wants records; then
echo "--- a record that says nothing, or cannot be written ---"
# An earlier veto, in a file that does not end its last line.
printf 'enabled=0' > "$RECORD"
step setup-veto sh "$(script fivenines_setup.sh)" "$TOKEN1" --server "$OWN" --ca-file "$CA"
check "each setting of the record is on its own line" "[ $RC -eq 0 ] && grep -qx enabled=0 '$RECORD' && grep -qx 'server=$OWN_URL' '$RECORD' && starts_right $TOKEN1"
printf 'enabled=1\nserver=%s\nca_file=%s\n' "$OWN_URL" "$R/etc/fivenines_server_ca.crt" > "$RECORD"
cp -p "$RECORD" "$LAB/record"
echo 1.30.0 > "$LAB/latest"
for how in empty directory dangling unreadable; do
    # (Root reads any file.)
    if [ "$how" = unreadable ] && [ -z "$R" ]; then continue; fi
    rm -rf "$RECORD"
    case "$how" in
        empty) sed 's/^server=.*/server=/' "$LAB/record" > "$RECORD" ;;
        directory) mkdir "$RECORD" ;;
        dangling) ln -s "$LAB/nowhere" "$RECORD" ;;
        unreadable) cp "$LAB/record" "$RECORD" && chmod 0 "$RECORD" ;;
    esac
    rm -f "$R/var/lib/fivenines-updater/backoff"
    step "record-$how-setup" sh "$(script fivenines_setup.sh)" lab-token-0009
    check "installing without --server stops, nobody is asked" "[ $RC -ne 0 ] && [ ! -s '$LAB/out/$STEP.req' ] && ! grep -q 0009 '$ETC/TOKEN'"
    step "record-$how-update" sh "$(script fivenines_update.sh)"
    check "an update too" "[ $RC -ne 0 ] && [ ! -s '$LAB/out/$STEP.req' ] && live_is '$SYS' 1.29.0"
    step "record-$how-updater" sh "$UPDATER" --update-now 1.30.0
    check "the updater too" "[ $RC -ne 0 ] && [ ! -s '$LAB/out/$STEP.req' ] && live_is '$SYS' 1.29.0"
    if [ "$how" = dangling ]; then
        for turn in disable enable; do
            step "record-dangling-$turn" sh "$UPDATER" "--$turn"
            check "--$turn replaces no link" "[ $RC -ne 0 ] && [ -L '$RECORD' ] && [ ! -e '$LAB/nowhere' ]"
        done
    fi
done
if [ -n "$R" ]; then
    step record-unreadable-disable sh "$UPDATER" --disable
    check "turning the updates off does not lose the server" "[ $RC -ne 0 ] && chmod 644 '$RECORD' && cmp '$RECORD' '$LAB/record'"
fi
rm -rf "$RECORD"
cp -p "$LAB/record" "$RECORD"
# Its state directory cannot take the certificate list, and the run before
# this one died with the update made: this one must still close it.
ask_for 1.30.0 1
cat > "$LAB/cut-run" << 'STUB'
#!/bin/sh
sh "$1" --once &
pid=$!
i=0
while ! grep -q '^phase=restarted' "$2" 2> /dev/null && [ "$i" -lt 150 ]; do
    sleep 0.1
    i=$((i + 1))
done
kill -KILL "$pid"
STUB
step cut sh "$LAB/cut-run" "$UPDATER" "$R/var/lib/fivenines-updater/journal"
check "an update is cut while it judges the new release" "grep -q '^phase=restarted' '$R/var/lib/fivenines-updater/journal'"
rm -f "$R/var/lib/fivenines-updater/server_bundle.crt"
mkdir "$R/var/lib/fivenines-updater/server_bundle.crt"
rm -f "$ETC/update_request"
step cut-next sh "$UPDATER" --once
check "the next run closes it, whatever it cannot write" "grep -Eq '^phase=(committed|rolled_back)' '$R/var/lib/fivenines-updater/journal' && service_runs"

fi

if wants daily; then
echo "--- the daily read of the latest MIN_VERSION ---"
STATE="$R/var/lib/fivenines-updater"
# What the updater knows of its last read, a day ago; $1: the last release read.
read_due() {
    echo at=1000 > "$STATE/min_version_checked"
    printf 'at=1000\nversion=%s\n' "$1" > "$STATE/min_version_tried"
}
floor_is() {
    [ "$(cat "$STATE/min_version")" = "version=$1" ]
}
read_ok() {
    [ "$(sed -n 's/^at=//p' "$STATE/min_version_checked")" -gt 1000 ]
}
# The files of a release the step asked your server for.
release_files() {
    asked | sed -n 's|^GET [^ ]* /agent/||p' | tr '\n' ' '
}
step setup sh "$(script fivenines_setup.sh)" "$TOKEN1" --server "$OWN" --ca-file "$CA"
check "installed, no release having stated an oldest version" "[ $RC -eq 0 ] && live_is '$SYS' 1.29.0 && starts_right $TOKEN1"
step daily-off sh "$UPDATER" --once
check "off by default: nobody is asked" "[ $RC -eq 0 ] && [ -z \"\$(asked)\" ] && floor_is 0.0.0"
step daily-on sh "$UPDATER" --min-version-refresh on
echo 1.34.0 > "$LAB/latest"
step daily sh "$UPDATER" --once
check "your server alone is asked, for the latest version and that release's MIN_VERSION" \
    "[ $RC -eq 0 ] && only_own 5 && [ \"\$(release_files)\" = 'latest/VERSION v1.34.0/SHA256SUMS v1.34.0/SHA256SUMS.sig v1.34.0/VERSION v1.34.0/MIN_VERSION ' ]"
check "it is recorded, and nothing is installed" "floor_is 1.29.0 && read_ok && live_is '$SYS' 1.29.0"
read_due 1.34.0
step daily-next sh "$UPDATER" --once
check "nothing new: one small request" "[ $RC -eq 0 ] && only_own 1 && [ \"\$(release_files)\" = 'latest/VERSION ' ] && read_ok"
echo 1.35.0 > "$LAB/latest"
echo "$OWN_NAME" > "$LAB/down"
read_due 1.34.0
step daily-down sh "$UPDATER" --once
check "your server does not answer: no other is tried, and the read failed" "[ $RC -eq 0 ] && only_own 1 && said 'tried again later' && ! read_ok && floor_is 1.29.0"
rm -f "$LAB/down"
step daily-soon sh "$UPDATER" --once
check "it is not tried again at once" "[ $RC -eq 0 ] && [ -z \"\$(asked)\" ]"

# A record that cannot be used is no reason to ask anybody else.
cp -p "$RECORD" "$LAB/record"
for how in empty wrong dangling no-authority; do
    rm -rf "$RECORD"
    case "$how" in
        empty) sed 's/^server=.*/server=/' "$LAB/record" > "$RECORD" ;;
        wrong) sed 's/^server=.*/server=not an address/' "$LAB/record" > "$RECORD" ;;
        dangling) ln -s "$LAB/nowhere" "$RECORD" ;;
        no-authority) sed 's|^ca_file=.*|ca_file=/nowhere/ca.crt|' "$LAB/record" > "$RECORD" ;;
    esac
    read_due 1.34.0
    step "daily-record-$how" sh "$UPDATER" --once
    check "nobody is asked, the read failed and the run did not" "[ $RC -eq 0 ] && [ ! -s '$LAB/out/$STEP.req' ] && said 'tried again later' && ! read_ok && floor_is 1.29.0"
done

# An update that cannot be closed: the run stops before it reads the record.
# Its commit cannot put the release's MIN_VERSION beside the updater: a
# directory has the name it writes it under first.
rm -rf "$RECORD"
cp -p "$LAB/record" "$RECORD"
BESIDE="$(dirname "$UPDATER")/MIN_VERSION"
echo 0.0.0 > "$BESIDE"
mkdir "$BESIDE.fivenines-new"
step daily-off-again sh "$UPDATER" --min-version-refresh off
ask_for 1.34.0 1
step open sh "$UPDATER" --once
check "an update stays open" "live_is '$SYS' 1.34.0 && grep -q '^phase=committed' '$STATE/journal' && ! grep -qx finished=1 '$STATE/journal'"
step daily-on-again sh "$UPDATER" --min-version-refresh on
sed 's/^server=.*/server=/' "$LAB/record" > "$RECORD"
read_due 1.34.0
step daily-open-record sh "$UPDATER" --once
check "with a record that cannot be used, nobody is asked" "[ $RC -ne 0 ] && said 'is not closed yet' && [ ! -s '$LAB/out/$STEP.req' ] && said 'tried again later' && ! read_ok && floor_is 1.29.0"
cp -p "$LAB/record" "$RECORD"
read_due 1.34.0
step daily-open sh "$UPDATER" --once
check "with your server's, it alone is asked" "[ $RC -ne 0 ] && said 'is not closed yet' && only_own 5 && read_ok && floor_is 1.29.1 && live_is '$SYS' 1.34.0"
chmod 700 "$BESIDE.fivenines-new"
rm -rf "$BESIDE.fivenines-new"
rm -f "$ETC/update_request"
step daily-closed sh "$UPDATER" --once
check "the update is closed once it can be" "[ $RC -eq 0 ] && grep -qx finished=1 '$STATE/journal' && [ -z \"\$(asked)\" ] && service_runs"

fi

if wants move; then
echo "--- moved both ways ---"
echo 1.32.0 > "$LAB/latest"
step setup sh "$(script fivenines_setup.sh)" "$TOKEN1" --server "$OWN" --ca-file "$CA"
check "installed" "[ $RC -eq 0 ] && starts_right $TOKEN1"
printf 'LOG_LEVEL=debug\n' >> "$ETC/.env"
user_step to-user "$(script fivenines_setup_user.sh)" --from-system
check "the other settings are kept aside, to be copied into .env, not to replace it" "[ \"\$(cat '$USER_ETC/.env.system')\" = LOG_LEVEL=debug ] && said 'copy the lines you need' && ! said 'rename it'"
check "moved to the user, nothing typed" "[ $RC -eq 0 ] && only_own 3 && live_is '$USER_DIR/current' 1.32.0 && starts_right $TOKEN1"
check "nothing of the system installation is left" "nothing_there"
echo 1.33.0 > "$LAB/latest"
user_step user-rollback "$(script fivenines_update_user.sh)"
check "the user's update asks your server, and rolls back" "[ $RC -ne 0 ] && only_own 4 && live_is '$USER_DIR/current' 1.32.0 && starts_right $TOKEN1"
echo 1.32.0 > "$LAB/latest"
step to-system-old env SUDO_USER="$ALICE" sh "$(script fivenines_setup.sh)" --from-user
check "moving back without --server is refused, and names it" "[ $RC -ne 0 ] && said '--server HOST' && only_own 0 && no_start && nothing_there"
step to-system env SUDO_USER="$ALICE" sh "$(script fivenines_setup.sh)" --from-user --with-sudoers --server "$OWN" --ca-file "$CA"
check "moved back with it" "[ $RC -eq 0 ] && only_own 6 && live_is '$SYS' 1.32.0 && starts_right $TOKEN1"
check "the user is left without an agent, a token nor the address" "[ ! -e '$USER_DIR/start.sh' ] && [ ! -e '$USER_ETC/TOKEN' ] && ! grep -qs API_URL '$USER_ETC/.env'"
step uninstall sh "$(script fivenines_uninstall.sh)"
check "uninstalled, the authority's copy too" "[ $RC -eq 0 ] && only_own 0 && nothing_there"

fi

if wants undone; then
echo "--- moves that cannot go on, or are undone ---"
echo 1.32.0 > "$LAB/latest"
step setup sh "$(script fivenines_setup.sh)" "$TOKEN1" --server "$OWN" --ca-file "$CA"
check "installed" "[ $RC -eq 0 ] && starts_right $TOKEN1"
mkdir -p "$USER_ETC"
echo LOG_LEVEL=info > "$USER_ETC/.env"
[ -n "$R" ] || chown -R alice: "$USER_HOME"
# The user as they were: their own .env, and no trace of the move.
user_as_was() {
    [ "$(cat "$USER_ETC/.env")" = LOG_LEVEL=info ] && [ ! -e "$USER_ETC/TOKEN" ] \
        && [ ! -e "$USER_ETC/fivenines_server_ca.crt" ] && ! grep -qs '^server=' "$USER_DIR/updater.conf"
}
: > "$LAB/no-stop"
user_step no-stop "$(script fivenines_setup_user.sh)" --from-system
rm -f "$LAB/no-stop"
check "a system agent that does not stop: nothing moved, nothing left" "[ $RC -ne 0 ] && said 'nothing was moved' && user_as_was && service_runs"
# An uninstaller that dies halfway.
cp -R "$TREE" "$LAB/scripts-cut"
awk '/^# Service management \(skip in test mode\)/ { print "exit 1" } { print }' "$TREE/fivenines_uninstall.sh" > "$LAB/scripts-cut/fivenines_uninstall.sh"
make_release 1.32.1 "$LAB/scripts-cut"
echo 1.32.1 > "$LAB/latest"
user_step uninstall-cut "$(script fivenines_setup_user.sh)" --from-system
check "an uninstaller that dies halfway: the system agent starts again with its server" "[ $RC -ne 0 ] && starts_right $TOKEN1 && grep -qx 'server=$OWN_URL' '$RECORD' && [ -f '$R/etc/fivenines_server_ca.crt' ] && service_runs"
check "and the user is left as they were" user_as_was
echo 1.32.0 > "$LAB/latest"
# A system .env that tells nothing, with no record either.
rm -f "$RECORD"
mv "$ETC/.env" "$LAB/system-env"
chmod 644 "$LAB/system-env"
ln -s "$LAB/system-env" "$ETC/.env"
user_step env-link "$(script fivenines_setup_user.sh)" --from-system
check "a .env that is a link stops the move, nobody is asked" "[ $RC -ne 0 ] && said '--server HOST' && [ ! -s '$LAB/out/$STEP.req' ] && user_as_was && [ -f '$ETC/TOKEN' ]"
if [ -n "$R" ]; then
    rm -f "$ETC/.env"
    cp "$LAB/system-env" "$ETC/.env"
    chmod 0 "$ETC/.env"
    user_step env-unread "$(script fivenines_setup_user.sh)" --from-system
    check "nor one that cannot be read" "[ $RC -ne 0 ] && said '--server HOST' && [ ! -s '$LAB/out/$STEP.req' ] && user_as_was && [ -f '$ETC/TOKEN' ]"
fi

fi

if wants user; then
echo "--- the user's own installation ---"
user_step user-no-ca "$(script fivenines_setup_user.sh)" "$TOKEN1" --server "$OWN"
check "an unknown authority is refused" "[ $RC -ne 0 ] && no_start && [ ! -e '$USER_ETC/TOKEN' ] && [ ! -e '$USER_DIR' ]"
user_step user-setup "$(script fivenines_setup_user.sh)" "$TOKEN1" --server "$OWN" --ca-file "$CA"
check "installed" "[ $RC -eq 0 ] && only_own 5 && live_is '$USER_DIR/current' 1.29.0 && starts_right $TOKEN1"
user_step user-hosted "$(script fivenines_setup_user.sh)" "$TOKEN1"
check "again without --server: refused" "[ $RC -ne 0 ] && said 'add: --server' && only_own 0"
FIVENINES_AGENT_URL=https://github.com/moved
export FIVENINES_AGENT_URL
user_step user-agent-url "$(script fivenines_update_user.sh)"
unset FIVENINES_AGENT_URL
check "FIVENINES_AGENT_URL is refused before anything is asked" "[ $RC -ne 0 ] && said FIVENINES_AGENT_URL && told_nothing"
echo 1.30.0 > "$LAB/latest"
user_step user-update "$(script fivenines_update_user.sh)"
check "updated by hand" "[ $RC -eq 0 ] && only_own 4 && live_is '$USER_DIR/current' 1.30.0 && starts_right $TOKEN1"
printf 'version=1.31.0\nretry=1\n' > "$USER_ETC/update_request"
[ -n "$R" ] || chown alice: "$USER_ETC/update_request"
user_step user-requested "$USER_DIR/fivenines_updater.sh" --once
check "updated by its updater" "[ $RC -eq 0 ] && only_own 4 && live_is '$USER_DIR/current' 1.31.0 && starts_right $TOKEN1"
ANSWER="$LAB/yes"
user_step user-uninstall "$(script fivenines_uninstall_user.sh)"
ANSWER=""
check "uninstalled, the authority's copy too" "[ $RC -eq 0 ] && only_own 0 && [ ! -e '$USER_DIR' ] && [ ! -e '$USER_ETC' ]"
# A first install cut once it has recorded your server, before start.sh.
sed 's/^create_run_script$/exit 1/' "$TREE/fivenines_setup_user.sh" > "$LAB/cut_setup_user.sh"
chmod 644 "$LAB/cut_setup_user.sh"
user_step user-cut "$LAB/cut_setup_user.sh" "$TOKEN1" --server "$OWN" --ca-file "$CA"
check "an install is cut before start.sh" "[ $RC -ne 0 ] && grep -q '^server=' '$USER_DIR/updater.conf' && [ ! -e '$USER_DIR/start.sh' ]"
user_step user-cut-hosted "$(script fivenines_setup_user.sh)" "$TOKEN1"
check "without --server, it names the uninstaller" "[ $RC -ne 0 ] && said fivenines_uninstall_user.sh && only_own 0"
ANSWER="$LAB/yes"
user_step user-cut-uninstall "$(script fivenines_uninstall_user.sh)"
ANSWER=""
check "which removes what was left" "[ $RC -eq 0 ] && [ ! -e '$USER_DIR' ] && [ ! -e '$USER_ETC' ]"
fi

if has_unraid && wants unraid; then
    echo "--- UNRAID ---"
    unraid_host
    step unraid-setup sh "$(script fivenines_setup.sh)" "$TOKEN1" --server "$OWN" --ca-file "$CA"
    check "installed" "[ $RC -eq 0 ] && only_own 5 && starts_right $TOKEN1"
    unraid_reboot
    step unraid-boot sh /boot/config/custom/fivenines_agent/fivenines_boot
    check "a boot gives the agent its server back before it starts" "[ $RC -eq 0 ] && starts_right $TOKEN1"
    unraid_reboot
    mv /boot/config/custom/fivenines_agent/.env "$LAB/flash-env"
    step unraid-no-env sh /boot/config/custom/fivenines_agent/fivenines_boot
    check "without the address on flash no agent starts" "[ $RC -ne 0 ] && no_start"
    no_unraid
fi

if [ -z "$R" ] && wants trusted; then
    echo "--- a certificate this machine already trusts ---"
    trust "$CA"
    step trusted sh "$(script fivenines_setup.sh)" "$TOKEN1" --server "$OWN"
    check "installed without --ca-file" "[ $RC -eq 0 ] && only_own 6 && [ \"\$(wait_start 40)\" = 'start token=$TOKEN1 API_URL=$OWN_URL' ] && ! grep -q ca_file '$RECORD'"
    echo 1.30.0 > "$LAB/latest"
    step trusted-update sh "$(script fivenines_update.sh)"
    check "and updated" "[ $RC -eq 0 ] && only_own 5 && live_is '$SYS' 1.30.0"
fi

echo ""
echo "passed: $PASS, failed: $FAIL"
[ "$FAIL" -eq 0 ]
