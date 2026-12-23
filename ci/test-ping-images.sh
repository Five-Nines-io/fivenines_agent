#!/bin/sh
# Runs ci/test-ping.sh in several images at once, each in three containers,
# since the socket the agent pings through belongs to the kernel's
# net.ipv4.ping_group_range, which a container gets from its engine whatever
# its distribution:
#   - the engine's range, open: the socket;
#   - a closed range, no ping command: no ping at all;
#   - a closed range, the distribution's ping command installed.
#
# Usage: sh ci/test-ping-images.sh VARIANT AGENT_DIR IMAGE...

set -u

[ "$#" -ge 3 ] || { echo "usage: $0 VARIANT AGENT_DIR IMAGE..." >&2; exit 2; }
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NAME="fivenines-agent-$1"
AGENT_DIR="$(cd "$2" && pwd)" || exit 2
shift 2
LOGS="$(mktemp -d)" || exit 2
trap 'rm -rf "$LOGS"' EXIT

# shellcheck disable=SC2016 # read by the container's shell
INSTALL='
if command -v apt-get > /dev/null; then
  # Debian 11 is past its end of life, its security packages in the archive
  # (ci/test-distro.sh, use_debian11_security_archive).
  if grep -q "^VERSION_CODENAME=bullseye$" /etc/os-release; then
    sed -i "s#deb.debian.org/debian-security#archive.debian.org/debian-security#" \
      /etc/apt/sources.list
  fi
  apt-get -o Acquire::Check-Valid-Until=false update -qq && apt-get install -y -qq iputils-ping
elif command -v dnf > /dev/null; then
  dnf install -y -q iputils util-linux
elif command -v yum > /dev/null; then
  sed -i -e "s|^mirrorlist=|#|" \
    -e "s|^#*baseurl=http://mirror.centos.org/centos/.releasever/|baseurl=https://vault.centos.org/7.9.2009/|" \
    -e "s|^#*baseurl=http://mirror.centos.org/altarch/.releasever/|baseurl=https://vault.centos.org/altarch/7.9.2009/|" \
    /etc/yum.repos.d/CentOS-*.repo && yum install -y -q iputils
fi > /tmp/install.log 2>&1 || { tail -n 20 /tmp/install.log; exit 1; }
'
# From every directory: Rocky has one in /usr/bin and one in /usr/sbin.
# shellcheck disable=SC2016 # read by the container's shell
REMOVE='for d in $(echo "$PATH" | tr : " "); do rm -f "$d/ping" "$d/ping6"; done;'

# $1 log, $2 image, $3 mode, $4 what to run first, then docker options
run() {
  log=$1 image=$2 mode=$3 first=$4
  shift 4
  name="ping-$$-${log##*/}"
  timeout -s KILL 300 docker run --rm --name "$name" "$@" -v "$AGENT_DIR:/agent:ro" -v "$ROOT/ci:/ci:ro" \
    "$image" sh -c "$first sh /ci/test-ping.sh $mode /agent/$NAME/$NAME" \
    > "$log" 2>&1 < /dev/null
  rc=$?
  echo "$rc" > "$log.rc"
  # Only the client ended: the container is stopped by its name.
  [ "$rc" -ne 137 ] || timeout -s KILL 30 docker kill "$name" > /dev/null 2>&1
}

CLOSED='net.ipv4.ping_group_range=1 0'
i=0
for image in "$@"; do
  i=$((i + 1))
  # Rocky and Fedora images hold no su: util-linux comes with it, not with ping.
  run "$LOGS/$i.1" "$image" passes "$INSTALL" &
  run "$LOGS/$i.2" "$image" unavailable "$INSTALL $REMOVE" --sysctl "$CLOSED" &
  run "$LOGS/$i.3" "$image" command "$INSTALL" --sysctl "$CLOSED" &
done
wait

failed=0
i=0
for image in "$@"; do
  i=$((i + 1))
  for case in "1 range open" "2 range closed, no command" "3 range closed, ping command"; do
    log="$LOGS/$i.${case%% *}"
    echo "=== $image: ${case#* }"
    cat "$log"
    if [ "$(cat "$log.rc")" != 0 ]; then
      failed=$((failed + 1))
      echo "::error title=Ping ($image)::${case#* }: exit $(cat "$log.rc")"
    fi
  done
done
echo "Images: $#, failed cases: $failed"
[ "$failed" -eq 0 ]
