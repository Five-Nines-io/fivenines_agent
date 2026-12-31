#!/bin/sh
# Runs ci/test-ping.sh in several images at once, each in three containers,
# since the socket the agent pings through belongs to the kernel's
# net.ipv4.ping_group_range, which a container gets from its engine whatever
# its distribution:
#   - the engine's range, open: the socket;
#   - a closed range, no ping command: no ping at all;
#   - a closed range, the distribution's ping command installed.
#
# The packages come from the distribution's mirrors, once per image, and are
# asked for again when that fails. Nothing after it gets a second try: what the
# agent does with the ping command, or without it, is looked at once.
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
# Seconds: for the packages of an image (the slowest mirror takes about 60), to
# wait before asking again, for one of the three containers, for docker itself.
INSTALL_TIMEOUT=120
PAUSE=10
CASE_TIMEOUT=90
DOCKER_TIMEOUT=30

# Rocky and Fedora images hold no su: util-linux comes with it, not with ping.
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
fi
'
# From every directory: Rocky has one in /usr/bin and one in /usr/sbin.
# shellcheck disable=SC2016 # read by the container's shell
REMOVE='for d in $(echo "$PATH" | tr : " "); do rm -f "$d/ping" "$d/ping6"; done;'

# $1 container: a client that ran out of time leaves it running.
remove() {
  timeout -s KILL "$DOCKER_TIMEOUT" docker rm -f "$1" > /dev/null 2>&1
}

# $1 image, $2 the image to make of it, its packages installed, $3 log, $4 where
# to say why there is none. Only the packages are asked for again.
install() {
  for try in 1 2 3; do
    [ "$try" -eq 1 ] || sleep "$PAUSE"
    timeout -s KILL "$INSTALL_TIMEOUT" docker run --name "$2-$try" "$1" sh -c "$INSTALL" \
      > "$3.try" 2>&1 < /dev/null
    rc=$?
    [ "$rc" -ne 0 ] || break
    remove "$2-$try"
    { echo "packages, try $try: exit $rc"; tail -n 20 "$3.try"; } >> "$3"
  done
  if [ "$rc" -ne 0 ]; then
    echo "its packages could not be installed, 3 tries" > "$4"
    return 1
  fi
  timeout -s KILL "$DOCKER_TIMEOUT" docker commit "$2-$try" "$2" > "$3.try" 2>&1
  rc=$?
  remove "$2-$try"
  [ "$rc" -ne 0 ] || return 0
  echo "docker commit: exit $rc, $(tail -n 1 "$3.try")" > "$4"
  return 1
}

# $1 log, $2 image, $3 mode, $4 what to run first, then docker options
run() {
  log=$1 image=$2 mode=$3 first=$4
  shift 4
  name="ping-$$-${log##*/}"
  timeout -s KILL "$CASE_TIMEOUT" docker run --rm --name "$name" "$@" \
    -v "$AGENT_DIR:/agent:ro" -v "$ROOT/ci:/ci:ro" \
    "$image" sh -c "$first sh /ci/test-ping.sh $mode /agent/$NAME/$NAME" \
    > "$log" 2>&1 < /dev/null
  echo "$?" > "$log.rc"
  remove "$name"
}

CLOSED='net.ipv4.ping_group_range=1 0'

# $1 number, $2 image
run_image() {
  made="ping-$$-$1"
  if install "$2" "$made" "$LOGS/$1.packages" "$LOGS/$1.without"; then
    run "$LOGS/$1.1" "$made" passes "" &
    run "$LOGS/$1.2" "$made" unavailable "$REMOVE" --sysctl "$CLOSED" &
    run "$LOGS/$1.3" "$made" command "" --sysctl "$CLOSED" &
    wait
    timeout -s KILL "$DOCKER_TIMEOUT" docker rmi "$made" > /dev/null 2>&1
  fi
}

i=0
for image in "$@"; do
  i=$((i + 1))
  run_image "$i" "$image" &
done
wait

failed=0
i=0
for image in "$@"; do
  i=$((i + 1))
  if [ -e "$LOGS/$i.packages" ]; then
    echo "=== $image: packages asked for again"
    cat "$LOGS/$i.packages"
  fi
  if [ -e "$LOGS/$i.without" ]; then
    failed=$((failed + 1))
    echo "::error title=Ping ($image)::$(cat "$LOGS/$i.without")"
    continue
  fi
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
