#!/bin/sh
# What the agent's ping (#494) does on this machine, for an unprivileged user:
# the agent's own dry run, which pings 127.0.0.1, read back.
#
# Usage: sh ci/test-ping.sh MODE AGENT
#   AGENT  the agent's executable
#   MODE   passes       the ping must pass
#          unavailable  no ping command, and the kernel's socket refused: the
#                       agent must say so, with the reason, and never report a
#                       target that does not answer
#          command      as the distro's own ping command does for this user: a
#                       reply means it must pass, a refusal unavailable
#
# As root (in a container) the agent runs as nobody: root's ping would say
# nothing of the fivenines account's.

set -u

MODE="${1:?MODE}"
AGENT="${2:?AGENT}"
WORK="$(mktemp -d)" || exit 2
trap 'rm -rf "$WORK"' EXIT
echo test > "$WORK/TOKEN"
chmod 755 "$WORK"
chmod 644 "$WORK/TOKEN"

as_user() {
  if [ "$(id -u)" = 0 ]; then
    su -s /bin/sh nobody -c "$1"
  else
    sh -c "$1"
  fi
}

ping="$(command -v ping)" || ping=none
echo "system: $(sed -n 's/^PRETTY_NAME=//p' /etc/os-release), kernel $(uname -r)"
echo "user: $(as_user id)"
echo "net.ipv4.ping_group_range: $(cat /proc/sys/net/ipv4/ping_group_range)"
echo "ping command: $ping $(readlink -f "$ping" 2> /dev/null)"

expected="the ping command is missing"
if [ "$MODE" = command ]; then
  MODE=unavailable
  expected="the ping command is not allowed to send a ping"
  # By its path, as the agent calls it: the newer ones name themselves so.
  if as_user "'$ping' -n -c 1 127.0.0.1" > "$WORK/ping" 2>&1; then
    MODE=passes
  fi
  cat "$WORK/ping"
fi

as_user "CONFIG_DIR='$WORK' timeout 60 '$AGENT' --dry-run" > "$WORK/out" 2>&1
rc=$?
capability="$(sed -n 's/^ *"icmp_ping": \(true\|false\),*$/\1/p' "$WORK/out" | head -n 1)"
reason="$(sed -n 's/^ *"icmp_ping": "\(.*\)",*$/\1/p' "$WORK/out" | head -n 1)"
result="$(sed -n '/^  "uptime_checks": \[/,/^  \]/p' "$WORK/out")"
echo "dry run: exit $rc, icmp_ping $capability, reason: $reason"
echo "$result"

has() {
  echo "$result" | grep -q "^ *\"$1\": $2,*\$"
}

if [ "$rc" -eq 0 ]; then
  case "$MODE" in
    passes)
      [ "$capability" = true ] && has outcome '"passed"' && has received 3 \
        && { echo "ok: the ping passes"; exit 0; }
      ;;
    unavailable)
      [ "$capability" = false ] \
        && has outcome '"not_checked"' && has error '"ping_unavailable"' \
        && [ "$reason" = "$expected" ] \
        && { echo "ok: this user cannot ping, and the agent says so"; exit 0; }
      ;;
  esac
else
  tail -n 20 "$WORK/out"
fi
echo "FAIL: expected: $MODE"
exit 1
