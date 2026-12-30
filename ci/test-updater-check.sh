#!/bin/sh
# run_check of the updater named as $1: the exit status of a check of the new
# binary, by the word of the shell around it, or none. With this machine's own
# sh and timeout (coreutils' or BusyBox's): ci/test-updater.sh runs it on each
# image, and tests/test_updater_reasons.py where the tests run. About 15 seconds.
set -u

UPDATER="${1:?usage: test-updater-check.sh UPDATER}"
WORK=$(mktemp -d) || exit 1
trap 'rm -rf "$WORK"' EXIT
FAILED=0

# The function alone, between its first line and its closing brace.
sed -n '/^run_check() {$/,/^}$/p' "$UPDATER" > "$WORK/run_check.sh"
grep -q '^run_check() {$' "$WORK/run_check.sh" || {
    echo "FAIL: $UPDATER has no run_check"
    exit 1
}
# shellcheck disable=SC1091 # made above
. "$WORK/run_check.sh"

# The change of account: made, refused before anything runs, or so slow that
# the time is over before the shell around the binary begins.
ACCOUNT=ok
# shellcheck disable=SC2317,SC2329 # run_check calls it
as_agent() {
    case "$ACCOUNT" in
        ok) "$@" < /dev/null ;;
        slow) "$1" "$2" sleep 1000 < /dev/null ;;
        *) return 1 ;;
    esac
}

# expect NAME STATUS COMMAND: CHECK_ENDED reads STATUS, and a command that
# writes its PID to $PID_FILE did begin, and runs no more.
PID_FILE="$WORK/pid"
export PID_FILE
expect() {
    ex_name="$1"
    ex_status="$2"
    shift 2
    rm -f "$PID_FILE"
    run_check "$WORK/output" sh -c "$@"
    ex_left=no
    case "$1" in
        *PID_FILE*) [ -s "$PID_FILE" ] || ex_left="no, it never began" ;;
    esac
    if [ -s "$PID_FILE" ]; then
        # KILL is sent, not waited for: a moment. A zombie runs no more.
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            ex_left=no
            ex_state=$(sed -n 's/^State:[[:space:]]*\(.\).*/\1/p' "/proc/$(cat "$PID_FILE")/status" 2> /dev/null)
            case "$ex_state" in
                "" | Z | X) break ;;
            esac
            ex_left=yes
            sleep 0.2
        done
    fi
    if [ "$CHECK_ENDED" = "$ex_status" ] && [ "$ex_left" = no ]; then
        echo "PASS: $ex_name: '$ex_status'"
    else
        echo "FAIL: $ex_name: '$CHECK_ENDED', not '$ex_status' (still running: $ex_left)"
        FAILED=1
    fi
}

# shellcheck disable=SC2016 # expanded by the command's own shell
{
    SMOKE_TIMEOUT=20
    expect "exits 0" 0 'echo $$ > "$PID_FILE"; echo printed; echo not this >&2'
    if [ "$(cat "$WORK/output")" = printed ]; then
        echo "PASS: what it prints is in the file, its errors are not"
    else
        echo "FAIL: the file holds: $(cat "$WORK/output")"
        FAILED=1
    fi
    expect "exits 124 before its time" 124 'exit 124'
    expect "exits 143 before its time" 143 'exit 143'
    expect "a TERM ends it before its time" 143 'kill -TERM $$'
    expect "a KILL ends it before its time" 137 'kill -KILL $$'
    ACCOUNT=refused
    expect "the change of account fails" "" 'exit 0'
    ACCOUNT=ok
    SMOKE_TIMEOUT=2
    ACCOUNT=slow
    expect "the time is over before the shell begins" "" 'exit 0'
    ACCOUNT=ok
    expect "never ends" "" 'echo $$ > "$PID_FILE"; exec sleep 1000'
    expect "never ends, and exits 0 on a TERM" "" \
        'trap "exit 0" TERM; echo $$ > "$PID_FILE"; while :; do sleep 0.1; done'
    expect "never ends, whatever the TERM" "" 'trap "" TERM; echo $$ > "$PID_FILE"; exec sleep 1000'
    expect "never ends, and prints our words" "" \
        'echo "ended 0"; echo "ended 0" >&2; echo $$ > "$PID_FILE"; exec sleep 1000'
}
exit "$FAILED"
