#!/bin/sh
# The fake agent's body (ci/fake-agent.c runs it): $1 is the fake binary's
# PID, the rest its arguments. Its behaviour comes from files beside it:
# FAKE_VERSION (the version it prints and reports), FAKE_BEHAVIOR (healthy:
# every send acked; answer: every send refused by the API; network: no send
# reaches the API; idle: the server switched it off; crash: exits at once;
# crashtick: one tick, then exits; hourly: one tick and its send, then the
# next an hour on; slow: every send acked, a tick every 10 s; hang: never reports; slowstart: healthy,
# its first report after 8 s; crashtwice: exits at once twice, then healthy;
# longcrash: exits after 5 s without a report), FAKE_CHECK_FAIL
# (--check-imports fails), FAKE_CHECK_SIGNAL (the signal it names ends it at
# once: KILL, as the kernel's does out of memory) and FAKE_SLOW (the option it names never ends).
parent="$1"
shift
dir=$(dirname "$0")
version=$(cat "$dir/FAKE_VERSION")
if [ -n "${1:-}" ] && [ "$1" = "$(cat "$dir/FAKE_SLOW" 2> /dev/null)" ]; then
    exec sleep 100000
fi
case "${1:-}" in
    --version)
        echo "fivenines-agent $version"
        exit 0
        ;;
    --check-imports)
        if [ -f "$dir/FAKE_CHECK_SIGNAL" ]; then
            kill -s "$(cat "$dir/FAKE_CHECK_SIGNAL")" "$parent"
        fi
        if [ -f "$dir/FAKE_CHECK_FAIL" ]; then
            echo "ImportError: no module named pymongo" >&2
            exit 1
        fi
        exit 0
        ;;
esac
cfg="${CONFIG_DIR:-/etc/fivenines_agent}"
behavior=$(cat "$dir/FAKE_BEHAVIOR" 2> /dev/null || echo healthy)
tick="${FAKE_TICK:-1}"
boot=$(cat /proc/sys/kernel/random/boot_id)
case "$behavior" in
    crash)
        sleep 1
        exit 1
        ;;
    longcrash)
        sleep 5
        exit 1
        ;;
    crashtwice)
        crashes=$(cat "$cfg/fake_crashes" 2> /dev/null || echo 0)
        if [ "$crashes" -lt 2 ]; then
            echo "$((crashes + 1))" > "$cfg/fake_crashes"
            sleep 1
            exit 1
        fi
        ;;
    slowstart) sleep 8 ;;
    hang) exec sleep 100000 ;;
esac
interval="$tick"
case "$behavior" in
    hourly) interval=3600 ;;
    slow) interval=10 ;;
esac
ticks=0
idle=0
ok=0
network=0
answer=0
umask 077
while :; do
    # Never in a dead binary's name (fake-agent.c also kills this script
    # when the binary dies).
    kill -0 "$parent" 2> /dev/null || exit 0
    case "$behavior" in
        idle) idle=$((idle + 1)) ;;
        *) ticks=$((ticks + 1)) ;;
    esac
    case "$behavior" in
        healthy | hourly | slow | slowstart | crashtwice) ok=$((ok + 1)) ;;
        answer) answer=$((answer + 1)) ;;
        network) network=$((network + 1)) ;;
    esac
    printf 'pid=%s\nversion=%s\nboot_id=%s\nuptime=1\ntime=%s\nticks=%s\nidle_ticks=%s\ninterval=%s\n' \
        "$parent" "$version" "$boot" "$(date +%s)" "$ticks" "$idle" "$interval" > "$cfg/progress.tmp" \
        && mv -f "$cfg/progress.tmp" "$cfg/progress"
    if [ "$behavior" = crashtick ]; then
        sleep 1.5
        exit 1
    fi
    if [ "$behavior" != "idle" ]; then
        printf 'pid=%s\nversion=%s\nboot_id=%s\nuptime=1\ntime=%s\nok=%s\nnetwork=%s\nanswer=%s\nlast=x\n' \
            "$parent" "$version" "$boot" "$(date +%s)" "$ok" "$network" "$answer" > "$cfg/acked.tmp" \
            && mv -f "$cfg/acked.tmp" "$cfg/acked"
    fi
    sleep "$interval"
done
