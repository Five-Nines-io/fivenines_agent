#!/bin/sh
# Distro regression test script for fivenines-agent
# Runs inside a Docker container with the agent binary mounted
#
# Usage: BINARY_VARIANT=linux-amd64 AGENT_DIR=/agent bash ci/test-distro.sh
#
# Environment variables:
#   BINARY_VARIANT  - Binary variant name (e.g., linux-amd64, alpine-arm64)
#   AGENT_DIR       - Directory containing the extracted agent binary
#   SCRIPTS_DIR     - Directory containing install/update/uninstall scripts
#   SKIP_LDD        - Set to "1" to skip ldd check (Alpine)
#   MOCK_API_PORT   - Port for mock API server (default: 8080)
#   TEST_OUTPUT_DIR - Directory for test output files (default: /tmp)

set -u

BINARY_VARIANT="${BINARY_VARIANT:?BINARY_VARIANT must be set}"
AGENT_DIR="${AGENT_DIR:?AGENT_DIR must be set}"
SCRIPTS_DIR="${SCRIPTS_DIR:?SCRIPTS_DIR must be set}"
SKIP_LDD="${SKIP_LDD:-0}"
MOCK_API_PORT="${MOCK_API_PORT:-8080}"
OUTPUT_DIR="${TEST_OUTPUT_DIR:-/tmp}"

BINARY_NAME="fivenines-agent-${BINARY_VARIANT}"
AGENT_EXECUTABLE="${AGENT_DIR}/${BINARY_NAME}/${BINARY_NAME}"
TARBALL_PATH="/tmp/${BINARY_NAME}.tar.gz"

# Install minimal dependencies for testing.
#
# These are TEST prerequisites, not agent dependencies: python3 runs the mock
# API server and wget satisfies the downloader that fivenines_setup_user.sh
# requires. openssl is what verification_preflight looks for -- busybox has no
# openssl applet, so an Alpine image without the package cannot check a release
# signature at all. sudo is what fivenines_setup_user.sh --from-system runs the
# system side through, and its visudo is what --with-sudoers checks rules with. The frozen binary needs none of them -- that is what tests
# 1 to 7 prove.
#
# Best-effort by design, because an EOL image's package metadata rots: when a
# distro release goes end-of-life its last Release file keeps a Valid-Until a
# few days out and then stops being refreshed, after which apt rejects the
# whole repository. Debian 11's bullseye-security expired on 2026-09-07, three
# days after the last green matrix run, and took debian:11 (and, with it, the
# whole "Build and Release" run) red.
#
# What must NOT happen is failing SILENTLY, which is what `|| true` plus
# /dev/null used to do: the missing wget surfaced two tests later as
# "user-install FAIL | exit code 1", which reads like an agent regression and
# is not one. Log the real error; each test that needs what is missing then
# counts as a failure that says so (record_result).
#
# CentOS 7 is end of life and mirrorlist.centos.org is gone, so the image's
# repositories answer nothing and the dry run used to SKIP there (#473): the
# platform the manylinux builds keep glibc 2.17 for never ran a collection
# tick. Its last release, 7.9.2009, stays on vault.centos.org (aarch64 under
# altarch/). Only the base URL changes: gpgcheck and the gpgkey lines stay as
# the image ships them, so every package is still checked against the image's
# own CentOS 7 keys.
use_centos7_vault() {
  grep -q '^CentOS Linux release 7\.' /etc/centos-release 2> /dev/null || return 0
  for repo in /etc/yum.repos.d/CentOS-*.repo; do
    [ -f "$repo" ] || continue
    # The dollar signs are yum's own variables, matched literally.
    # shellcheck disable=SC2016
    sed -i \
      -e 's|^mirrorlist=|#mirrorlist=|' \
      -e 's|^#\{0,1\}baseurl=http://mirror\.centos\.org/centos/\$releasever/|baseurl=https://vault.centos.org/7.9.2009/|' \
      -e 's|^#\{0,1\}baseurl=http://mirror\.centos\.org/altarch/\$releasever/|baseurl=https://vault.centos.org/altarch/7.9.2009/|' \
      "$repo"
  done
  echo "CentOS 7 repositories pointed at vault.centos.org (7.9.2009):"
  grep -h -E '^\[|^baseurl=|^gpgcheck=|^gpgkey=|^enabled=' /etc/yum.repos.d/CentOS-Base.repo || true
}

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

# Debian 11's LTS ended in 2026-08: its security suite's packages left
# deb.debian.org's pool for archive.debian.org (deb.debian.org answers 404 for
# them, with the suite's index still listing them), so nothing could be
# installed there and 7 of the tests skipped. Signatures are still checked.
use_debian11_security_archive() {
  grep -q '^VERSION_CODENAME=bullseye$' /etc/os-release 2> /dev/null || return 0
  for list in /etc/apt/sources.list /etc/apt/sources.list.d/*; do
    [ -f "$list" ] || continue
    sed -i \
      -e 's|deb\.debian\.org/debian-security|archive.debian.org/debian-security|' \
      -e 's|security\.debian\.org/debian-security|archive.debian.org/debian-security|' \
      "$list"
  done
  echo "Debian 11's security suite pointed at archive.debian.org:"
  grep -rh debian-security /etc/apt/sources.list /etc/apt/sources.list.d 2> /dev/null || true
}

# apt waits for a slow mirror as long as it answers: past a minute (a few
# seconds as a rule) the download starts again, on what may be another server,
# then at apt's own pace.
patient_apt() {
  timeout -k 10 60 apt-get "$@" || apt-get "$@"
}

install_test_deps() {
  if command -v apk > /dev/null 2>&1; then
    # Alpine
    apk add --no-cache python3 wget shadow openssl sudo ca-certificates
  elif command -v dnf > /dev/null 2>&1; then
    # Fedora / Rocky
    dnf_install python3 wget util-linux openssl sudo findutils
  elif command -v yum > /dev/null 2>&1; then
    # CentOS 7 (use_centos7_vault ran first)
    yum install -y -q python3 wget openssl sudo
  elif command -v apt-get > /dev/null 2>&1; then
    # Debian / Ubuntu. Check-Valid-Until=false accepts an expired Release file,
    # which is the difference between a usable and an unusable EOL image; it is
    # safe here and nowhere near a real install (throwaway container, packages
    # still signature-checked, nothing from these repos reaches the agent under
    # test). The option is repeated inline rather than held in a variable so
    # that the lint job sees no unquoted word splitting.
    patient_apt -o Acquire::Check-Valid-Until=false update -qq \
      && patient_apt -o Acquire::Check-Valid-Until=false install -y -qq --download-only python3 wget openssl sudo ca-certificates \
      && apt-get -o Acquire::Check-Valid-Until=false install -y -qq python3 wget openssl sudo ca-certificates
  else
    echo "no supported package manager found"
    return 1
  fi
}

use_centos7_vault
use_debian11_security_archive
echo "Installing test dependencies..."
DEPS_LOG="${OUTPUT_DIR}/test_deps.log"
if install_test_deps > "$DEPS_LOG" 2>&1; then
  echo "Test dependencies installed"
else
  echo "WARNING: test dependency install FAILED - tests needing python3, a"
  echo "         downloader or sudo will FAIL as not run (the agent binary"
  echo "         itself needs none of them)"
  echo "--- dependency install output (last 20 lines) ---"
  tail -20 "$DEPS_LOG" 2>/dev/null | sed 's/^/  | /' || true
  echo "--- end output ---"
fi
# Which sudo and which coreutils this image tests: Ubuntu ships sudo-rs and
# the Rust coreutils by default since 25.10.
echo "sudo: $(sudo --version 2>&1 | head -n 1)"
echo "coreutils: $(cat --version 2>&1 | head -n 1)"

# Background process PID (for cleanup)
MOCK_PID=""

PASS_COUNT=0
FAIL_COUNT=0
SKIP_COUNT=0
RESULTS=""

# Test result tracking
# A test that did not run proves nothing, so a SKIP is a failure, but for the
# two that belong to some images only: ldd is glibc's (not on Alpine), and
# tls-handshake is CentOS 7's. Seven tests skipped on debian:11 for as long as
# its mirror served no package, and the job stayed green.
record_result() {
  test_name="$1"
  status="$2"
  detail="${3:-}"
  case "$status:$test_name:$SKIP_LDD" in
    SKIP:ldd:1 | SKIP:tls-handshake:*) ;;
    SKIP:*)
      status=FAIL
      detail="not run: $detail"
      ;;
  esac
  case "$status" in
    PASS) PASS_COUNT=$((PASS_COUNT + 1)) ;;
    FAIL) FAIL_COUNT=$((FAIL_COUNT + 1)) ;;
    SKIP) SKIP_COUNT=$((SKIP_COUNT + 1)) ;;
  esac
  RESULTS="${RESULTS}| ${test_name} | ${status} | ${detail} |\n"
  echo "[${status}] ${test_name} ${detail}"
}

# Digest tool for the fixture pin. Same fallback chain the install scripts
# use, so an image with none of them is an unmet PRECONDITION rather than a
# regression: the scripts would correctly refuse to install there too, and
# the two checksum tests below say they did not run.
test_sha256() {
  if command -v sha256sum > /dev/null 2>&1; then
    sha256sum "$1" 2>/dev/null | cut -d' ' -f1
  elif command -v shasum > /dev/null 2>&1; then
    shasum -a 256 "$1" 2>/dev/null | cut -d' ' -f1
  elif command -v openssl > /dev/null 2>&1; then
    openssl dgst -sha256 "$1" 2>/dev/null | sed 's/^.*= *//'
  fi
}

if [ -n "$(test_sha256 /dev/null)" ]; then
  HAVE_SHA256=1
else
  HAVE_SHA256=0
  echo "WARNING: no sha256sum, shasum or openssl in this image"
  echo "         the checksum tests cannot run (the install scripts refuse to"
  echo "         install without a digest tool, which is correct behaviour)"
fi

# Rebuild the tarball the install scripts consume, and pin its digest via
# FIVENINES_AGENT_SHA256. The pin is what makes the scripts run their real
# verification path here: without it they take the "this source publishes no
# checksum" branch and check nothing, so every distro in the matrix would
# silently skip verification. The agent tree is mounted read-only, so it is
# compressed once and copied into place each time (compressing it for each of
# the 14 calls took about half of this script's run); the digest is taken from
# the copy the scripts read.
TARBALL_MASTER="$(mktemp -d)/${BINARY_NAME}.tar.gz"
make_tarball() {
  rm -f "$TARBALL_PATH"
  # Without this tarball the scripts would download the published release, and
  # every test below would pass on another binary than this build's.
  if ! { [ -f "$TARBALL_MASTER" ] ||
      { ( cd "$AGENT_DIR" && tar -czf "$TARBALL_MASTER.part" "${BINARY_NAME}/" ) &&
        mv "$TARBALL_MASTER.part" "$TARBALL_MASTER"; }; } ||
    ! cp "$TARBALL_MASTER" "$TARBALL_PATH"; then
    echo "[FAIL] the tarball of the agent under test could not be made"
    exit 1
  fi
  FIVENINES_AGENT_SHA256=$(test_sha256 "$TARBALL_PATH")
  export FIVENINES_AGENT_SHA256
}

# ---------------------------------------------------------------
# Test 1: Binary starts (--version)
# ---------------------------------------------------------------
echo ""
echo "=== Test 1: Binary --version ==="
if timeout 60 "$AGENT_EXECUTABLE" --version > "${OUTPUT_DIR}/version_output" 2>&1; then
  VERSION_OUTPUT=$(cat "${OUTPUT_DIR}/version_output")
  record_result "--version" "PASS" "$VERSION_OUTPUT"
else
  record_result "--version" "FAIL" "exit code $?"
fi
# --version exits before the agent is imported, so it no longer proves the
# bundled extension modules (psutil, _ssl over the bundled OpenSSL, _lzma, ...)
# load on this distro's libc. --check-imports does, and unlike the dry-run below
# it needs no python3 in the image. It also imports the optional modules the
# variant's build bundles (the agent imports them under try/except ImportError
# or only inside a collector, so a libvirt, a pymongo or a pymysql that does not load on
# this libc would otherwise just disable the QEMU, MongoDB or MySQL collector): keep each list in step with CHECK_IMPORTS in py2exe.sh and
# py2exe_alpine.sh. stderr stays out of the PASS row: the results table goes
# through printf '%b', where a stray warning line would break the table and a
# literal \c would cut the rest of the report.
case "$BINARY_VARIANT" in
  linux-*) CHECK_IMPORTS="pymongo pymysql cryptography.hazmat.primitives.asymmetric.padding libvirt pynvml proxmoxer.backends.https systemd_watchdog" ;;
  alpine-*) CHECK_IMPORTS="pymongo pymysql cryptography.hazmat.primitives.asymmetric.padding libvirt pynvml proxmoxer.backends.https" ;;
  *) CHECK_IMPORTS="" ;;
esac
# shellcheck disable=SC2086 # CHECK_IMPORTS is a word list
if timeout 60 "$AGENT_EXECUTABLE" --check-imports $CHECK_IMPORTS > "${OUTPUT_DIR}/check_imports_output" 2> "${OUTPUT_DIR}/check_imports_stderr"; then
  record_result "--check-imports" "PASS" "$(head -n 1 "${OUTPUT_DIR}/check_imports_output")"
else
  record_result "--check-imports" "FAIL" "exit code $?"
  cat "${OUTPUT_DIR}/check_imports_output" "${OUTPUT_DIR}/check_imports_stderr"
fi

# ---------------------------------------------------------------
# Test 2: Shared libraries resolve (ldd)
# ---------------------------------------------------------------
echo ""
echo "=== Test 2: Shared library check ==="
if [ "$SKIP_LDD" = "1" ]; then
  record_result "ldd" "SKIP" "Alpine (no reliable ldd)"
else
  if command -v ldd > /dev/null 2>&1; then
    LDD_STATUS=0
    LDD_OUTPUT=$(ldd "$AGENT_EXECUTABLE" 2>&1) || LDD_STATUS=$?
    NOT_FOUND=$(echo "$LDD_OUTPUT" | grep "not found" || true)
    if [ "$LDD_STATUS" != 0 ]; then
      echo "$LDD_OUTPUT"
      record_result "ldd" "FAIL" "ldd exited $LDD_STATUS"
    elif [ -z "$NOT_FOUND" ]; then
      record_result "ldd" "PASS" "all libraries resolved"
    else
      echo "$NOT_FOUND"
      record_result "ldd" "FAIL" "missing libraries detected"
    fi
  else
    record_result "ldd" "SKIP" "ldd not available"
  fi
fi

# ---------------------------------------------------------------
# Test 3: Dry-run with mock API server
# ---------------------------------------------------------------
echo ""
echo "=== Test 3: Dry-run ==="

# What the tick logged (everything above debug) and how long it ran, so the
# job log shows what a passing dry run collected, not only that it exited 0.
show_dry_run_summary() {
  echo "--- dry-run log lines (info and above) ---"
  grep -E '^\[(INFO|WARN|ERROR|CRITICAL)\]' "${OUTPUT_DIR}/dryrun_output" || true
  echo "--- dry-run payload: $(wc -c < "${OUTPUT_DIR}/dryrun_output") bytes, $(grep -c '"duration_ms"' "${OUTPUT_DIR}/dryrun_output") collectors timed ---"
  grep -E '"(running_time|version)":' "${OUTPUT_DIR}/dryrun_output" | head -n 2 || true
  echo "--- end dry-run summary ---"
}

# Start mock API server
if command -v python3 > /dev/null 2>&1; then
  python3 "${SCRIPTS_DIR}/ci/mock_api_server.py" "$MOCK_API_PORT" &
  MOCK_PID=$!
  sleep 1

  # Create fake TOKEN and config dir
  mkdir -p /etc/fivenines_agent
  printf '%s' "test-token-for-ci" > /etc/fivenines_agent/TOKEN
  chmod 600 /etc/fivenines_agent/TOKEN

  # Point agent at mock server (API_URL is how the agent reads the API host)
  export API_URL="localhost:${MOCK_API_PORT}"

  if timeout 60 "$AGENT_EXECUTABLE" --dry-run > "${OUTPUT_DIR}/dryrun_output" 2>&1; then
    record_result "dry-run" "PASS" "completed successfully"
    show_dry_run_summary
  else
    EXIT_CODE=$?
    # Exit code 2 means TOKEN file not found (different config dir)
    # Try with user config dir
    mkdir -p "$HOME/.config/fivenines_agent"
    printf '%s' "test-token-for-ci" > "$HOME/.config/fivenines_agent/TOKEN"
    chmod 600 "$HOME/.config/fivenines_agent/TOKEN"
    if timeout 60 "$AGENT_EXECUTABLE" --dry-run > "${OUTPUT_DIR}/dryrun_output" 2>&1; then
      record_result "dry-run" "PASS" "completed (user config dir)"
      show_dry_run_summary
    else
      record_result "dry-run" "FAIL" "exit code $EXIT_CODE"
      echo "--- dry-run output ---"
      cat "${OUTPUT_DIR}/dryrun_output" 2>/dev/null || true
      echo "--- end output ---"
    fi
  fi

  kill "$MOCK_PID" 2>/dev/null || true
else
  record_result "dry-run" "SKIP" "python3 not available"
fi

# ---------------------------------------------------------------
# Test 3b: TLS handshake (CentOS 7 only)
# ---------------------------------------------------------------
# The dry run never contacts the API, so it resolves no name and makes no TLS
# handshake. On CentOS 7 (glibc 2.17, the floor) run the binary for real for
# a moment against ip.fivenines.io with a dummy TOKEN in a config directory of
# its own: the startup config fetch resolves the name, connects, and runs the
# TLS handshake with the bundled OpenSSL. ip.fivenines.io answers every path,
# so the fetch then reads a status. Required, in order:
#   Trying A (...) / Trying AAAA (...)     the name resolved
#   Connected via A (...) / AAAA (...)     logged only once wrap_socket (the
#                                          handshake) returned
#   Sync time: ... ms                      logged only on a status 200
#   or "failed: HTTP <code>"               any other status
# With API_URL set the agent asks the system's resolver first and trusts the
# image's certificate list too, as for a customer's own server (Test 3c), so
# this run alone would pass with a dnspython or a certifi that does not work
# in the binary. Every fivenines.io agent has only those two, and so has the
# ipv4 collector whatever API_URL says: a run against the mock API of Test 3,
# which asks for that collector, must therefore also report an address.
# One retry, so a network blip does not fail a release.
echo ""
echo "=== Test 3b: TLS handshake ==="

TLS_TOKEN="ci-tls-handshake-dummy-token"

# Prints the three lines, in order, of what log $1 holds; fails when one is
# missing.
tls_handshake_lines() {
  awk '
    step == 0 && /\] Trying (A|AAAA) \(/ { print; step = 1; next }
    step == 1 && /\] Connected via (A|AAAA) \(/ { print; step = 2; next }
    step == 2 && (/\] Sync time: / || /failed: HTTP [0-9][0-9][0-9]/) { print; step = 3; exit }
    END { exit step == 3 ? 0 : 1 }
  ' "$1"
}

# TERM, then KILL after 15 s.
stop_tls_agent() {
  kill -TERM "$tls_pid" 2> /dev/null || true
  tls_waited=0
  while kill -0 "$tls_pid" 2> /dev/null && [ "$tls_waited" -lt 15 ]; do
    sleep 1
    tls_waited=$((tls_waited + 1))
  done
  kill -KILL "$tls_pid" 2> /dev/null || true
  wait "$tls_pid" 2> /dev/null || true
}

# One attempt: start the agent, wait up to 40 s for the three lines, then
# stop it (TERM, then KILL after 15 s) and remove its config directory.
tls_handshake_attempt() {
  tls_dir=$(mktemp -d) || return 1
  printf '%s' "$TLS_TOKEN" > "$tls_dir/TOKEN"
  chmod 600 "$tls_dir/TOKEN"
  env CONFIG_DIR="$tls_dir" API_URL=ip.fivenines.io LOG_LEVEL=debug \
    "$AGENT_EXECUTABLE" > "$tls_dir/agent.log" 2>&1 < /dev/null &
  tls_pid=$!
  tls_found=1
  tls_waited=0
  while [ "$tls_waited" -lt 40 ]; do
    if tls_handshake_lines "$tls_dir/agent.log" > "$tls_dir/found"; then
      tls_found=0
      break
    fi
    kill -0 "$tls_pid" 2> /dev/null || break
    sleep 1
    tls_waited=$((tls_waited + 1))
  done
  stop_tls_agent
  # Never show the token, whatever a line holds.
  if [ "$tls_found" -eq 0 ]; then
    echo "--- lines found ---"
    sed "s/$TLS_TOKEN/[TOKEN]/g" "$tls_dir/found"
  else
    echo "--- agent log (info and above, and the connection lines) ---"
    grep -E '^\[(INFO|WARN|ERROR|CRITICAL)\]|\] (Trying|Connected via|Failed to connect via|Sync time)' \
      "$tls_dir/agent.log" | sed "s/$TLS_TOKEN/[TOKEN]/g" | head -n 60
  fi
  rm -rf "$tls_dir"
  return "$tls_found"
}

# One real run against the mock API of Test 3, whose config asks for the
# host's address: at debug level the payload logged holds it.
bundled_lookup_attempt() {
  tls_dir=$(mktemp -d) || return 1
  printf '%s' "$TLS_TOKEN" > "$tls_dir/TOKEN"
  chmod 600 "$tls_dir/TOKEN"
  python3 "${SCRIPTS_DIR}/ci/mock_api_server.py" "$MOCK_API_PORT" > /dev/null 2>&1 &
  lookup_mock=$!
  sleep 1
  env CONFIG_DIR="$tls_dir" API_URL="localhost:${MOCK_API_PORT}" LOG_LEVEL=debug \
    "$AGENT_EXECUTABLE" > "$tls_dir/agent.log" 2>&1 < /dev/null &
  tls_pid=$!
  tls_found=1
  tls_waited=0
  while [ "$tls_waited" -lt 40 ]; do
    if grep -qE '"ipv4": "[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+"' "$tls_dir/agent.log"; then
      tls_found=0
      break
    fi
    kill -0 "$tls_pid" 2> /dev/null || break
    sleep 1
    tls_waited=$((tls_waited + 1))
  done
  stop_tls_agent
  kill "$lookup_mock" 2> /dev/null || true
  wait "$lookup_mock" 2> /dev/null || true
  if [ "$tls_found" -eq 0 ]; then
    echo "bundled dnspython and certifi: ip.fivenines.io answered"
  else
    echo "--- agent log (info and above) ---"
    grep -E '^\[(INFO|WARN|ERROR|CRITICAL)\]' "$tls_dir/agent.log" |
      sed "s/$TLS_TOKEN/[TOKEN]/g" | head -n 60
  fi
  rm -rf "$tls_dir"
  return "$tls_found"
}

if grep -q '^CentOS Linux release 7\.' /etc/centos-release 2> /dev/null; then
  if tls_handshake_attempt && bundled_lookup_attempt; then
    record_result "tls-handshake" "PASS" "resolved, handshake and HTTP status with ip.fivenines.io"
  else
    echo "First attempt failed, retrying in 10 s"
    sleep 10
    if tls_handshake_attempt && bundled_lookup_attempt; then
      record_result "tls-handshake" "PASS" "resolved, handshake and HTTP status with ip.fivenines.io (second attempt)"
    else
      record_result "tls-handshake" "FAIL" "no handshake with ip.fivenines.io, or none with the bundled lookup and list, after two attempts"
    fi
  fi
else
  record_result "tls-handshake" "SKIP" "CentOS 7 only"
fi

# ---------------------------------------------------------------
# Test 3c: a customer's own server (API_URL, API_CA_FILE)
# ---------------------------------------------------------------
# Against an HTTPS server on this container's loopback: a name only its
# /etc/hosts knows, its authority given by API_CA_FILE and then by the image's
# own certificate list, and the refusals. See the script.
echo ""
echo "=== Test 3c: Customer's own server ==="

if command -v python3 > /dev/null 2>&1 && command -v openssl > /dev/null 2>&1; then
  if FIVENINES_TEST_MODE=1 timeout 400 python3 "${SCRIPTS_DIR}/ci/test-server-address.py" "$AGENT_EXECUTABLE"; then
    record_result "server-address" "PASS" "hosts file, IP address, API_CA_FILE, system list, refusals"
  else
    record_result "server-address" "FAIL" "see the cases above"
  fi
else
  record_result "server-address" "SKIP" "python3 or openssl not available"
fi

# ---------------------------------------------------------------
# Test 4: System install script
# ---------------------------------------------------------------
echo ""
echo "=== Test 4: System install script ==="

# Create a local tarball and pre-place it where install scripts expect it.
# In test mode, scripts skip the download and use the pre-placed tarball directly.
make_tarball

export FIVENINES_TEST_MODE=1

if timeout 120 sh "${SCRIPTS_DIR}/fivenines_setup.sh" "test-token-ci-setup" > "${OUTPUT_DIR}/setup_output" 2>&1; then
  record_result "system-install" "PASS" ""
else
  EXIT_CODE=$?
  record_result "system-install" "FAIL" "exit code $EXIT_CODE"
  echo "--- setup output ---"
  cat "${OUTPUT_DIR}/setup_output" 2>/dev/null || true
  echo "--- end output ---"
fi

# The install must have checked the digest, not just succeeded. Without this
# a regression that skips verification entirely would still pass Test 4.
if [ "$HAVE_SHA256" = "0" ]; then
  record_result "checksum-verified" "SKIP" "no digest tool in image"
elif grep -q "Verified ${BINARY_NAME}.tar.gz" "${OUTPUT_DIR}/setup_output" 2>/dev/null; then
  record_result "checksum-verified" "PASS" "install verified the tarball digest"
else
  record_result "checksum-verified" "FAIL" "install did not verify the tarball digest"
  echo "--- setup output ---"
  cat "${OUTPUT_DIR}/setup_output" 2>/dev/null || true
  echo "--- end output ---"
fi

# ---------------------------------------------------------------
# Test 5: File permissions after install
# ---------------------------------------------------------------
echo ""
echo "=== Test 5: File permissions ==="

INSTALL_DIR="/opt/fivenines"
TOKEN_FILE="/etc/fivenines_agent/TOKEN"

PERMS_OK=true

# Check TOKEN file permissions (600)
if [ -f "$TOKEN_FILE" ]; then
  TOKEN_PERMS=$(stat -c '%a' "$TOKEN_FILE" 2>/dev/null || stat -f '%Lp' "$TOKEN_FILE" 2>/dev/null || echo "unknown")
  if [ "$TOKEN_PERMS" = "600" ]; then
    echo "  TOKEN permissions: $TOKEN_PERMS (OK)"
  else
    echo "  TOKEN permissions: $TOKEN_PERMS (EXPECTED 600)"
    PERMS_OK=false
  fi
else
  echo "  TOKEN file not found at $TOKEN_FILE"
  PERMS_OK=false
fi

# Check binary permissions (755). With the updater (a tarball carrying
# updater/) the launcher names a release directory under releases/; without
# it, the tree the installer unpacked in the install directory.
launcher_target_ok() {
  case "$(readlink "$INSTALL_DIR/fivenines_agent" 2>/dev/null)" in
    "${INSTALL_DIR}/${BINARY_NAME}/${BINARY_NAME}") return 0 ;;
    "${INSTALL_DIR}/releases/"*"/${BINARY_NAME}/${BINARY_NAME}") return 0 ;;
  esac
  return 1
}
if launcher_target_ok; then
  INSTALLED_BINARY=$(readlink "$INSTALL_DIR/fivenines_agent")
else
  INSTALLED_BINARY="${INSTALL_DIR}/${BINARY_NAME}/${BINARY_NAME}"
fi
if [ -f "$INSTALLED_BINARY" ]; then
  BIN_PERMS=$(stat -c '%a' "$INSTALLED_BINARY" 2>/dev/null || stat -f '%Lp' "$INSTALLED_BINARY" 2>/dev/null || echo "unknown")
  if [ "$BIN_PERMS" = "755" ]; then
    echo "  Binary permissions: $BIN_PERMS (OK)"
  else
    echo "  Binary permissions: $BIN_PERMS (EXPECTED 755)"
    PERMS_OK=false
  fi
else
  echo "  Installed binary not found at $INSTALLED_BINARY"
  PERMS_OK=false
fi

# Check install dir ownership: root's alone (claim_install_dir), and so is
# the agent tree (install_agent_tree), which the agent only reads and runs.
for owned in "$INSTALL_DIR" "$INSTALLED_BINARY"; do
  if [ -e "$owned" ]; then
    OWNER=$(stat -c '%u:%g %a' "$owned" 2>/dev/null || echo "unknown")
    if [ "$OWNER" = "0:0 755" ]; then
      echo "  $owned owner and mode: $OWNER (OK)"
    else
      echo "  $owned owner and mode: $OWNER (EXPECTED 0:0 755)"
      PERMS_OK=false
    fi
  fi
done

if [ "$PERMS_OK" = true ]; then
  record_result "file-permissions" "PASS" ""
else
  record_result "file-permissions" "FAIL" "permission mismatch"
fi

# ---------------------------------------------------------------
# Test 6: System update script (TOKEN preservation)
# ---------------------------------------------------------------
echo ""
echo "=== Test 6: System update (TOKEN preservation) ==="

# Save TOKEN content before update
TOKEN_BEFORE=""
if [ -f "$TOKEN_FILE" ]; then
  TOKEN_BEFORE=$(cat "$TOKEN_FILE")
fi

# Re-create tarball (setup script deletes it after extraction)
make_tarball

if timeout 120 sh "${SCRIPTS_DIR}/fivenines_update.sh" > "${OUTPUT_DIR}/update_output" 2>&1; then
  # Verify TOKEN preserved
  if [ -f "$TOKEN_FILE" ]; then
    TOKEN_AFTER=$(cat "$TOKEN_FILE")
    if [ "$TOKEN_BEFORE" = "$TOKEN_AFTER" ]; then
      record_result "system-update" "PASS" "TOKEN preserved"
    else
      record_result "system-update" "FAIL" "TOKEN content changed"
    fi
  else
    record_result "system-update" "FAIL" "TOKEN file missing after update"
  fi
else
  record_result "system-update" "FAIL" "exit code $?"
  echo "--- update output ---"
  cat "${OUTPUT_DIR}/update_output" 2>/dev/null || true
  echo "--- end output ---"
fi

# ---------------------------------------------------------------
# Test 6b: Links the agent account left where root writes
# ---------------------------------------------------------------
# Earlier releases gave /opt/fivenines to the fivenines account, and
# /etc/fivenines_agent is still its own: a process of that account could
# leave a link at a name root writes by. A re-install and an update over
# them must replace the links, never write through them.
echo ""
echo "=== Test 6b: Links left by the agent account ==="

LINK_DECOY_FILE="/root/fivenines-decoy-file"
LINK_DECOY_DIR="/root/fivenines-decoy-dir"
rm -rf "$LINK_DECOY_FILE" "$LINK_DECOY_DIR"
printf 'untouched' > "$LINK_DECOY_FILE"
chmod 644 "$LINK_DECOY_FILE"
mkdir -p "$LINK_DECOY_DIR"
LINKS_OK=true
# An install directory as an earlier release left it, then the links.
chown fivenines:fivenines "$INSTALL_DIR"
if ! su -s /bin/sh fivenines -c "rm -f '$TOKEN_FILE' && ln -s '$LINK_DECOY_FILE' '$TOKEN_FILE' \
    && rm -f '$INSTALL_DIR/fivenines_agent' && ln -s '$LINK_DECOY_DIR' '$INSTALL_DIR/fivenines_agent'" \
    > "${OUTPUT_DIR}/links_plant_output" 2>&1; then
  record_result "planted-links" "FAIL" "could not plant the links as fivenines"
  cat "${OUTPUT_DIR}/links_plant_output" 2>/dev/null || true
else
  make_tarball
  if ! timeout 120 sh "${SCRIPTS_DIR}/fivenines_setup.sh" "test-token-ci-relink" > "${OUTPUT_DIR}/relink_output" 2>&1; then
    echo "  re-install failed"
    cat "${OUTPUT_DIR}/relink_output" 2>/dev/null || true
    LINKS_OK=false
  fi
  if [ "$(cat "$LINK_DECOY_FILE")" != "untouched" ] \
    || [ "$(stat -c '%u %a' "$LINK_DECOY_FILE" 2>/dev/null)" != "0 644" ]; then
    echo "  the file the TOKEN link named was written or handed over: $(stat -c '%u %a' "$LINK_DECOY_FILE" 2>/dev/null)"
    LINKS_OK=false
  fi
  if [ -L "$TOKEN_FILE" ] || [ "$(cat "$TOKEN_FILE" 2>/dev/null)" != "test-token-ci-relink" ] \
    || [ "$(stat -c '%U %a' "$TOKEN_FILE" 2>/dev/null)" != "fivenines 600" ] \
    || [ "$(stat -c '%U %a' /etc/fivenines_agent 2>/dev/null)" != "fivenines 750" ]; then
    echo "  TOKEN or its directory not as expected"
    LINKS_OK=false
  fi
  if [ -n "$(ls -A "$LINK_DECOY_DIR")" ]; then
    echo "  a link was written into the directory the launcher link named: $(ls -A "$LINK_DECOY_DIR")"
    LINKS_OK=false
  fi
  if ! launcher_target_ok || [ "$(stat -c '%u' "$INSTALL_DIR")" != "0" ]; then
    echo "  launcher link or install dir owner not as expected"
    LINKS_OK=false
  fi
  # The same for the update, over an install directory an earlier release
  # left: the directory and the agent tree the account's, a launcher link,
  # and a link inside the tree to a directory of root's holding a file. The
  # previous tree is deleted as the account, so that file stays.
  chown fivenines:fivenines "$INSTALL_DIR"
  if [ -d "$INSTALL_DIR/$BINARY_NAME" ]; then
    chown -R fivenines:fivenines "$INSTALL_DIR/$BINARY_NAME"
  fi
  printf 'untouched' > "$LINK_DECOY_DIR/keep"
  su -s /bin/sh fivenines -c "rm -f '$INSTALL_DIR/fivenines_agent' && ln -s '$LINK_DECOY_DIR' '$INSTALL_DIR/fivenines_agent' \
      && mkdir -p '$INSTALL_DIR/$BINARY_NAME/sub' && ln -s '$LINK_DECOY_DIR' '$INSTALL_DIR/$BINARY_NAME/sub/decoy'" \
    > /dev/null 2>&1 || LINKS_OK=false
  make_tarball
  if ! timeout 120 sh "${SCRIPTS_DIR}/fivenines_update.sh" > "${OUTPUT_DIR}/relink_update_output" 2>&1; then
    echo "  update failed"
    cat "${OUTPUT_DIR}/relink_update_output" 2>/dev/null || true
    LINKS_OK=false
  fi
  if [ "$(ls -A "$LINK_DECOY_DIR")" != "keep" ] \
    || ! launcher_target_ok \
    || [ "$(stat -c '%u' "$INSTALL_DIR")" != "0" ]; then
    echo "  the update followed a link, or left the install dir to the account"
    LINKS_OK=false
  fi
  # The new tree is root's throughout, and nothing of the previous one (or of
  # the stage it was unpacked in) is left beside it.
  for _left in "$INSTALL_DIR"/.fivenines-*; do
    if [ -e "$_left" ]; then
      echo "  left in the install directory: $_left"
      LINKS_OK=false
    fi
  done
  # The tree the launcher names: with the updater, a release directory (the
  # account's legacy tree then stays until a commit outside test mode, which
  # runs the updater with --no-service and so prunes nothing).
  NEW_TREE="$INSTALL_DIR/$BINARY_NAME"
  case "$(readlink "$INSTALL_DIR/fivenines_agent" 2>/dev/null)" in
    "${INSTALL_DIR}/releases/"*)
      NEW_TREE=$(dirname "$(dirname "$(readlink "$INSTALL_DIR/fivenines_agent")")")
      ;;
  esac
  if command -v find > /dev/null 2>&1 && [ -n "$(find "$NEW_TREE" ! -user 0 2>/dev/null)" ]; then
    echo "  the new agent tree holds files that are not root's"
    LINKS_OK=false
  fi
  if [ "$LINKS_OK" = true ]; then
    record_result "planted-links" "PASS" "replaced, never followed"
  else
    record_result "planted-links" "FAIL" "see the output above"
  fi
fi
rm -rf "$LINK_DECOY_FILE" "$LINK_DECOY_DIR"

# ---------------------------------------------------------------
# Test 6c: An install directory moved to another volume (#399), and the
# account's home of the earliest releases (#404)
# ---------------------------------------------------------------
# /opt/fivenines a link to a directory elsewhere, the link the account's as
# an earlier release's chown -R left it: an update takes the directory and
# the link back for root and installs through it. Then, with the account's
# home set back to /home/fivenines, an update installs and leaves that home,
# and what the operator put in it, as they were.
echo ""
echo "=== Test 6c: Linked install directory and the earliest home ==="

VOL_DIR="/srv/fivenines-vol"
VOL_OK=true
if [ -e "$VOL_DIR" ] || [ -L "$VOL_DIR" ]; then
  record_result "linked-install-dir" "SKIP" "$VOL_DIR already exists: left alone"
else
  mkdir -p /srv
  mv "$INSTALL_DIR" "$VOL_DIR"
  ln -s "$VOL_DIR" "$INSTALL_DIR"
  chown -h fivenines:fivenines "$INSTALL_DIR"
  chown fivenines:fivenines "$VOL_DIR"
  # Group-writable, as a volume made with the account's umask may be: the
  # claim makes it 0755.
  chmod 775 "$VOL_DIR"
  make_tarball
  if ! timeout 120 sh "${SCRIPTS_DIR}/fivenines_update.sh" > "${OUTPUT_DIR}/linked_update_output" 2>&1; then
    echo "  update over a linked install directory failed"
    cat "${OUTPUT_DIR}/linked_update_output" 2>/dev/null || true
    VOL_OK=false
  fi
  if [ ! -L "$INSTALL_DIR" ] || [ "$(readlink "$INSTALL_DIR")" != "$VOL_DIR" ] \
    || [ "$(stat -c '%u' "$INSTALL_DIR")" != "0" ] \
    || [ "$(stat -c '%u %a' "$VOL_DIR")" != "0 755" ] \
    || ! launcher_target_ok || [ ! -f "$(readlink "$INSTALL_DIR/fivenines_agent")" ]; then
    echo "  link $(stat -c '%u' "$INSTALL_DIR" 2>/dev/null) -> $(readlink "$INSTALL_DIR" 2>/dev/null), target $(stat -c '%u %a' "$VOL_DIR" 2>/dev/null), launcher $(readlink "$INSTALL_DIR/fivenines_agent" 2>/dev/null)"
    VOL_OK=false
  fi
  # A link whose target's directory another account can change is refused,
  # nothing changed.
  chmod 777 /srv
  VOL_RELEASE_BEFORE=$(cat "$VOL_DIR/release_version" 2>/dev/null || echo none)
  VOL_LAUNCHER_BEFORE=$(readlink "$VOL_DIR/fivenines_agent" 2>/dev/null || echo none)
  make_tarball
  if timeout 120 sh "${SCRIPTS_DIR}/fivenines_update.sh" > "${OUTPUT_DIR}/linked_refused_output" 2>&1 \
    || ! grep -q 'is a symbolic link that root cannot follow safely' "${OUTPUT_DIR}/linked_refused_output"; then
    echo "  a link under a directory others can write was not refused"
    cat "${OUTPUT_DIR}/linked_refused_output" 2>/dev/null || true
    VOL_OK=false
  fi
  # Refused before anything changed: the link, its target and the
  # installed release as they were.
  if [ "$(readlink "$INSTALL_DIR")" != "$VOL_DIR" ] || [ "$(stat -c '%u' "$INSTALL_DIR")" != "0" ] \
    || [ "$(stat -c '%u %a' "$VOL_DIR")" != "0 755" ] \
    || [ "$(cat "$VOL_DIR/release_version" 2>/dev/null || echo none)" != "$VOL_RELEASE_BEFORE" ] \
    || [ "$(readlink "$VOL_DIR/fivenines_agent" 2>/dev/null || echo none)" != "$VOL_LAUNCHER_BEFORE" ]; then
    echo "  the refused update changed the linked installation"
    VOL_OK=false
  fi
  chmod 755 /srv
  rm -f "$INSTALL_DIR"
  mv "$VOL_DIR" "$INSTALL_DIR"
  if [ "$VOL_OK" = true ]; then
    record_result "linked-install-dir" "PASS" "taken back and installed through"
  else
    record_result "linked-install-dir" "FAIL" "see the output above"
  fi
fi

if ! command -v usermod > /dev/null 2>&1 || ! command -v getent > /dev/null 2>&1; then
  record_result "earliest-home" "SKIP" "no usermod or getent in this image"
elif [ -e /home/fivenines ] || [ -L /home/fivenines ]; then
  record_result "earliest-home" "SKIP" "/home/fivenines already exists: left alone"
else
  mkdir -p /home/fivenines/.local/bin
  : > /home/fivenines/.local/bin/fivenines_agent
  printf 'localhost:5432:*:fivenines:secret\n' > /home/fivenines/.pgpass
  chmod 600 /home/fivenines/.pgpass
  chown -R fivenines:fivenines /home/fivenines
  usermod -d /home/fivenines fivenines
  make_tarball
  if ! timeout 120 sh "${SCRIPTS_DIR}/fivenines_update.sh" > "${OUTPUT_DIR}/legacy_home_output" 2>&1; then
    record_result "earliest-home" "FAIL" "update failed"
    cat "${OUTPUT_DIR}/legacy_home_output" 2>/dev/null || true
  elif [ "$(getent passwd fivenines | cut -d: -f6)" != /home/fivenines ] \
    || [ ! -f /home/fivenines/.pgpass ] || [ ! -e /home/fivenines/.local/bin/fivenines_agent ] \
    || [ "$(stat -c '%U' /home/fivenines/.pgpass)" != fivenines ] \
    || ! launcher_target_ok; then
    record_result "earliest-home" "FAIL" "home $(getent passwd fivenines | cut -d: -f6), /home/fivenines $([ -e /home/fivenines ] && echo left || echo removed)"
    cat "${OUTPUT_DIR}/legacy_home_output" 2>/dev/null || true
  else
    record_result "earliest-home" "PASS" "installed, the earlier home and its files left as they were"
  fi
  rm -rf /home/fivenines
  usermod -d "$INSTALL_DIR" fivenines 2> /dev/null || true
fi

# ---------------------------------------------------------------
# Test 7: Checksum mismatch aborts without touching the install
# ---------------------------------------------------------------
echo ""
echo "=== Test 7: Checksum mismatch ==="

make_tarball
# A well-formed digest that cannot match any real tarball.
BAD_SHA256=$(printf '%064d' 0)

if [ "$HAVE_SHA256" = "0" ]; then
  record_result "checksum-mismatch" "SKIP" "no digest tool in image"
elif FIVENINES_AGENT_SHA256="$BAD_SHA256" timeout 120 sh "${SCRIPTS_DIR}/fivenines_update.sh" > "${OUTPUT_DIR}/mismatch_output" 2>&1; then
  record_result "checksum-mismatch" "FAIL" "update installed a tarball with the wrong digest"
  echo "--- mismatch output ---"
  cat "${OUTPUT_DIR}/mismatch_output" 2>/dev/null || true
  echo "--- end output ---"
elif ! launcher_target_ok || [ ! -f "$(readlink "$INSTALL_DIR/fivenines_agent")" ]; then
  record_result "checksum-mismatch" "FAIL" "aborted but destroyed the existing install"
elif ! grep -q "Checksum mismatch" "${OUTPUT_DIR}/mismatch_output" 2>/dev/null; then
  record_result "checksum-mismatch" "FAIL" "aborted for some other reason than the digest"
  echo "--- mismatch output ---"
  cat "${OUTPUT_DIR}/mismatch_output" 2>/dev/null || true
  echo "--- end output ---"
else
  record_result "checksum-mismatch" "PASS" "aborted, existing install intact"
fi

# ---------------------------------------------------------------
# Test 7b: Proxmox VE Ceph configuration copy (fivenines_server#3011)
# ---------------------------------------------------------------
# On a PVE node the agent's account cannot read /etc/pve/ceph.conf: the
# install (as root) copies what a Ceph client reads into the config
# directory, the account's 0600, and an update removes the copy once the
# node has no ceph.conf any more. The content, the rewrite and the refusals
# are checked by ci/test-pve-ceph-conf.sh; this runs the real install and
# update, and the real chown, as root, on each image.
echo ""
echo "=== Test 7b: Proxmox VE Ceph configuration copy ==="

# The test makes /etc/pve and removes it: never where one already exists (a
# real Proxmox VE node, or a container with its /etc/pve mounted).
if [ -e /etc/pve ] || [ -L /etc/pve ]; then
  record_result "pve-ceph-conf" "SKIP" "/etc/pve already exists: left alone"
else
  PVE_COPY="/etc/fivenines_agent/pve_ceph.conf"
  mkdir -p /etc/pve
  cp "${SCRIPTS_DIR}/tests/fixtures/pve_ceph/pve8_ceph.conf" /etc/pve/ceph.conf
  make_tarball
  if ! timeout 120 sh "${SCRIPTS_DIR}/fivenines_setup.sh" "test-token-ci-setup" > "${OUTPUT_DIR}/pve_ceph_output" 2>&1; then
    record_result "pve-ceph-conf" "FAIL" "install failed with /etc/pve/ceph.conf present"
    cat "${OUTPUT_DIR}/pve_ceph_output" 2>/dev/null || true
  else
    COPY_STAT=$(stat -c '%U:%G %a' "$PVE_COPY" 2>/dev/null || echo missing)
    DIR_STAT=$(stat -c '%U:%G %a' /etc/fivenines_agent 2>/dev/null || echo missing)
    if [ "$COPY_STAT" != "fivenines:fivenines 600" ] || [ "$DIR_STAT" != "fivenines:fivenines 750" ]; then
      record_result "pve-ceph-conf" "FAIL" "copy $COPY_STAT, config dir $DIR_STAT"
    elif ! grep -q '^	mon_host = 10.10.10.11 10.10.10.12 10.10.10.13$' "$PVE_COPY" || grep -q '^[[:space:]]*keyring' "$PVE_COPY"; then
      record_result "pve-ceph-conf" "FAIL" "copy content"
      cat "$PVE_COPY"
    else
      rm -rf /etc/pve
      make_tarball
      if ! timeout 120 sh "${SCRIPTS_DIR}/fivenines_update.sh" > "${OUTPUT_DIR}/pve_ceph_output" 2>&1; then
        record_result "pve-ceph-conf" "FAIL" "update failed once /etc/pve/ceph.conf was gone"
        cat "${OUTPUT_DIR}/pve_ceph_output" 2>/dev/null || true
      elif [ -e "$PVE_COPY" ]; then
        record_result "pve-ceph-conf" "FAIL" "copy left once /etc/pve/ceph.conf was gone"
        cat "${OUTPUT_DIR}/pve_ceph_output" 2>/dev/null || true
      else
        record_result "pve-ceph-conf" "PASS" "written fivenines:fivenines 600, removed with the source"
      fi
    fi
  fi
  rm -rf /etc/pve
fi

# ---------------------------------------------------------------
# Test 8: System uninstall script
# ---------------------------------------------------------------
echo ""
echo "=== Test 8: System uninstall ==="

# Run as root with no sudo, as on a minimal image (#302): a sudo that fails
# comes first on PATH. The uninstaller runs as root and needs none, and must
# remove the configuration (its TOKEN) and the account, or say it did not.
# /opt/fivenines is a link to another volume here (#399), also holding a
# dotfile of root's and a directory of the account's that are no part of the
# installation: the installation's entries and the account's own files go,
# root's dotfile and the directory are left, and the link removed.
NO_SUDO_DIR=$(mktemp -d)
printf '#!/bin/sh\necho "sudo: not found" >&2\nexit 127\n' > "$NO_SUDO_DIR/sudo"
chmod 755 "$NO_SUDO_DIR/sudo"
UNINSTALL_VOL=""
if [ -d "$INSTALL_DIR" ] && [ ! -L "$INSTALL_DIR" ] && [ ! -e /srv/fivenines-uninstall-vol ]; then
  UNINSTALL_VOL=/srv/fivenines-uninstall-vol
  mkdir -p /srv
  mv "$INSTALL_DIR" "$UNINSTALL_VOL"
  ln -s "$UNINSTALL_VOL" "$INSTALL_DIR"
  : > "$UNINSTALL_VOL/.hidden"
  mkdir -p "$UNINSTALL_VOL/account-dir/sub"
  : > "$UNINSTALL_VOL/account-dir/sub/file"
  chown -R fivenines:fivenines "$UNINSTALL_VOL/account-dir"
fi
if PATH="$NO_SUDO_DIR:$PATH" timeout 120 sh "${SCRIPTS_DIR}/fivenines_uninstall.sh" > "${OUTPUT_DIR}/uninstall_output" 2>&1; then
  # Verify cleanup
  if [ ! -e "/etc/fivenines_agent" ] && [ ! -e "/opt/fivenines" ] && [ ! -L "/opt/fivenines" ] \
    && ! id fivenines > /dev/null 2>&1 \
    && { [ -z "$UNINSTALL_VOL" ] || { [ -d "$UNINSTALL_VOL" ] \
      && [ "$(find "$UNINSTALL_VOL" -mindepth 1 -maxdepth 1 | sed 's|.*/||' | LC_ALL=C sort | tr '\n' ' ')" = ".hidden " ]; }; }; then
    record_result "system-uninstall" "PASS" "cleaned up, without sudo"
  else
    record_result "system-uninstall" "FAIL" "/etc/fivenines_agent, /opt/fivenines, the fivenines user or the installation in ${UNINSTALL_VOL:-the link} left behind, or the operator's files removed"
    if [ -n "$UNINSTALL_VOL" ]; then ls -lA "$UNINSTALL_VOL" 2>/dev/null || true; fi
    echo "--- uninstall output ---"
    cat "${OUTPUT_DIR}/uninstall_output" 2>/dev/null || true
    echo "--- end output ---"
  fi
else
  record_result "system-uninstall" "FAIL" "exit code $?"
  echo "--- uninstall output ---"
  cat "${OUTPUT_DIR}/uninstall_output" 2>/dev/null || true
  echo "--- end output ---"
fi

if [ -n "$UNINSTALL_VOL" ]; then rm -rf "$UNINSTALL_VOL"; fi

# ---------------------------------------------------------------
# Test 9: User-level install script
# ---------------------------------------------------------------
echo ""
echo "=== Test 9: User-level install ==="

# Create a non-root user for user-level tests (if running as root)
# Re-create tarball for user install tests
make_tarball

if [ "$(id -u)" = "0" ]; then
  # Create test user (handle both glibc and Alpine)
  if command -v adduser > /dev/null 2>&1 && command -v rc-service > /dev/null 2>&1; then
    # Alpine
    addgroup -S testuser 2>/dev/null || true
    adduser -S -G testuser -s /bin/sh -h /home/testuser testuser 2>/dev/null || true
  else
    useradd -m -s /bin/sh testuser 2>/dev/null || true
  fi
fi

# Run user install as testuser (or current user if not root)
USER_INSTALL_DIR="/home/testuser/.local/fivenines"
USER_CONFIG_DIR="/home/testuser/.config/fivenines_agent"

if ! command -v wget > /dev/null 2>&1 && ! command -v curl > /dev/null 2>&1; then
  # fivenines_setup_user.sh needs a downloader (it fetches the agent tarball and
  # talks to the API), so on an image that ships neither -- and where the
  # best-effort prerequisite install above could not add one -- the script's
  # refusal is CORRECT production behaviour. The test did not run all the same,
  # which record_result counts as a failure; why the image has neither is in
  # test_deps.log above.
  record_result "user-install" "SKIP" "no wget/curl in image"
elif [ "$(id -u)" = "0" ] && id testuser > /dev/null 2>&1; then
  # Ensure testuser can access the scripts and tarball
  chmod 644 "$TARBALL_PATH" 2>/dev/null || true
  if timeout 120 su -s /bin/sh testuser -c "
    export FIVENINES_TEST_MODE=1
    export FIVENINES_AGENT_SHA256='${FIVENINES_AGENT_SHA256}'
    export FIVENINES_INSTALL_DIR='${USER_INSTALL_DIR}'
    export FIVENINES_CONFIG_DIR='${USER_CONFIG_DIR}'
    sh '${SCRIPTS_DIR}/fivenines_setup_user.sh' 'test-token-user-ci'
  " > "${OUTPUT_DIR}/user_setup_output" 2>&1; then
    record_result "user-install" "PASS" ""
  else
    record_result "user-install" "FAIL" "exit code $?"
    echo "--- user setup output ---"
    cat "${OUTPUT_DIR}/user_setup_output" 2>/dev/null || true
    echo "--- end output ---"
  fi
else
  record_result "user-install" "SKIP" "cannot create test user"
fi

# ---------------------------------------------------------------
# Test 10: User-level update script (TOKEN preservation)
# ---------------------------------------------------------------
echo ""
echo "=== Test 10: User-level update ==="

# Re-create tarball for user update test
make_tarball

USER_TOKEN_FILE="${USER_CONFIG_DIR}/TOKEN"
USER_TOKEN_BEFORE=""
if [ -f "$USER_TOKEN_FILE" ]; then
  USER_TOKEN_BEFORE=$(cat "$USER_TOKEN_FILE")
fi

if [ "$(id -u)" = "0" ] && id testuser > /dev/null 2>&1 && [ -d "$USER_INSTALL_DIR" ]; then
  # An installation made before the control scripts found the agent by its
  # path: the update must rewrite them, and start.sh to run current (the
  # link the user updater moves), keeping the config directory the
  # installation was made with.
  # Value: protects=the user update rewrites stop/status/refresh with the anchored pattern and start.sh to run current with its config directory;
  #   fails_when=the update stops calling write_control_scripts, or start.sh loses its config directory or runs anything but current; seam=none;
  #   why_new=this test checked only the exit code and the TOKEN; no_claim=that the rewritten stop.sh stops an agent (test mode starts none)
  printf '#!/bin/bash\n# an older status.sh\npgrep -f fivenines-agent | head -1\n' > "$USER_INSTALL_DIR/status.sh"
  if timeout 120 su -s /bin/sh testuser -c "
    export FIVENINES_TEST_MODE=1
    export FIVENINES_AGENT_SHA256='${FIVENINES_AGENT_SHA256}'
    export FIVENINES_INSTALL_DIR='${USER_INSTALL_DIR}'
    export FIVENINES_CONFIG_DIR='${USER_CONFIG_DIR}'
    sh '${SCRIPTS_DIR}/fivenines_update_user.sh'
  " > "${OUTPUT_DIR}/user_update_output" 2>&1; then
    # Verify TOKEN preserved
    if [ -f "$USER_TOKEN_FILE" ]; then
      USER_TOKEN_AFTER=$(cat "$USER_TOKEN_FILE")
      if [ "$USER_TOKEN_BEFORE" = "$USER_TOKEN_AFTER" ]; then
        record_result "user-update" "PASS" "TOKEN preserved"
      else
        record_result "user-update" "FAIL" "TOKEN content changed"
      fi
    else
      record_result "user-update" "FAIL" "TOKEN file missing after update"
    fi
    if grep -qxF "export CONFIG_DIR=\"$USER_CONFIG_DIR\"" "$USER_INSTALL_DIR/start.sh" \
      && grep -qF "nohup \"$USER_INSTALL_DIR/current\"" "$USER_INSTALL_DIR/start.sh" \
      && [ -x "$USER_INSTALL_DIR/current" ] \
      && grep -qF "pgrep -f '^" "$USER_INSTALL_DIR/status.sh" \
      && grep -qF "pgrep -f '^" "$USER_INSTALL_DIR/stop.sh" \
      && grep -qF "pgrep -f '^" "$USER_INSTALL_DIR/refresh.sh"; then
      record_result "user-update-control-scripts" "PASS" "control scripts rewritten, start.sh runs current"
    else
      record_result "user-update-control-scripts" "FAIL" "see the output below"
      echo "--- status.sh after the update ---"
      cat "$USER_INSTALL_DIR/status.sh" 2>&1 || true
      echo "--- start.sh after the update ---"
      cat "$USER_INSTALL_DIR/start.sh" 2>&1 || true
      ls -la "$USER_INSTALL_DIR" 2>&1 || true
    fi
  else
    record_result "user-update" "FAIL" "exit code $?"
    echo "--- user update output ---"
    cat "${OUTPUT_DIR}/user_update_output" 2>/dev/null || true
    echo "--- end output ---"
  fi
else
  record_result "user-update" "SKIP" "user install not completed"
fi

# ---------------------------------------------------------------
# Test 11: User-level uninstall script
# ---------------------------------------------------------------
echo ""
echo "=== Test 11: User-level uninstall ==="

if [ "$(id -u)" = "0" ] && id testuser > /dev/null 2>&1 && [ -d "$USER_INSTALL_DIR" ]; then
  if timeout 120 su -s /bin/sh testuser -c "
    export FIVENINES_TEST_MODE=1
    export FIVENINES_AGENT_SHA256='${FIVENINES_AGENT_SHA256}'
    export FIVENINES_INSTALL_DIR='${USER_INSTALL_DIR}'
    export FIVENINES_CONFIG_DIR='${USER_CONFIG_DIR}'
    sh '${SCRIPTS_DIR}/fivenines_uninstall_user.sh'
  " > "${OUTPUT_DIR}/user_uninstall_output" 2>&1; then
    # Both directories held only the installation: nothing is kept.
    if [ ! -e "$USER_INSTALL_DIR" ] && [ ! -e "$USER_CONFIG_DIR" ]; then
      record_result "user-uninstall" "PASS" ""
    else
      record_result "user-uninstall" "FAIL" "a directory was kept"
      ls -la "$USER_INSTALL_DIR" "$USER_CONFIG_DIR" 2>&1 || true
      cat "${OUTPUT_DIR}/user_uninstall_output" 2>/dev/null || true
    fi
  else
    record_result "user-uninstall" "FAIL" "exit code $?"
    echo "--- user uninstall output ---"
    cat "${OUTPUT_DIR}/user_uninstall_output" 2>/dev/null || true
    echo "--- end output ---"
  fi
else
  record_result "user-uninstall" "SKIP" "user install not completed"
fi

# ---------------------------------------------------------------
# Test 12: user-level -> system (fivenines_setup.sh --from-user)
# ---------------------------------------------------------------
echo ""
echo "=== Test 12: user-level -> system (--from-user) ==="

# The state a running agent leaves behind, carried both ways (Test 13).
MOVE_TOKEN="test-token-move-ci-0001"
MOVE_MACHINE_ID="0b5e2d5c-6f1a-4c3e-9d2b-7a8f1e4c5d6a"
SYSTEM_CONFIG_DIR="/etc/fivenines_agent"
SUDOERS_FILE="/etc/sudoers.d/fivenines"
MOVED_TO_SYSTEM=0

# Root-owned stand-ins for two monitored tools, so --with-sudoers has rules to
# write for this image's real visudo to check. Only where the name is free.
# A rule names the copy the image's own secure_path finds first (#308): on a
# merged /usr, /sbin/smartctl where it starts with /sbin (CentOS 7, Rocky),
# /usr/sbin for both where /usr/sbin is a link to bin (Fedora 42). sudo
# matches the rule to what it runs by inode as well, so any spelling of the
# same file is the tool.
for fake_tool in /usr/sbin/smartctl /usr/bin/wg; do
  if [ ! -e "$fake_tool" ] && [ -d "${fake_tool%/*}" ]; then
    printf '#!/bin/sh\necho "%s $*"\n' "${fake_tool##*/}" > "$fake_tool"
    chmod 755 "$fake_tool"
  fi
done


make_tarball
if [ "$(id -u)" != "0" ] || ! id testuser > /dev/null 2>&1; then
  record_result "user-to-system" "SKIP" "cannot create test user"
elif ! command -v wget > /dev/null 2>&1 && ! command -v curl > /dev/null 2>&1; then
  record_result "user-to-system" "SKIP" "no wget/curl in image"
else
  chmod 644 "$TARBALL_PATH" 2>/dev/null || true
  timeout 120 su -s /bin/sh testuser -c "
    export FIVENINES_TEST_MODE=1
    export FIVENINES_AGENT_SHA256='${FIVENINES_AGENT_SHA256}'
    export FIVENINES_INSTALL_DIR='${USER_INSTALL_DIR}'
    export FIVENINES_CONFIG_DIR='${USER_CONFIG_DIR}'
    sh '${SCRIPTS_DIR}/fivenines_setup_user.sh' '${MOVE_TOKEN}' &&
      printf '%s' '${MOVE_MACHINE_ID}' > '${USER_CONFIG_DIR}/MACHINE_ID' &&
      printf 'nginx\n' > '${USER_CONFIG_DIR}/journal_units.allow'
  " > "${OUTPUT_DIR}/move_user_setup_output" 2>&1

  # No FIVENINES_INSTALL_DIR / FIVENINES_CONFIG_DIR: the defaults under
  # testuser's home, read from the passwd entry, are the paths above. Root
  # moves another user's installation, with no terminal: --yes confirms it.
  make_tarball
  if timeout 120 sh "${SCRIPTS_DIR}/fivenines_setup.sh" --from-user testuser --yes --with-sudoers \
      > "${OUTPUT_DIR}/move_to_system_output" 2>&1 \
    && [ "$(cat "$SYSTEM_CONFIG_DIR/TOKEN" 2>/dev/null)" = "$MOVE_TOKEN" ] \
    && [ "$(cat "$SYSTEM_CONFIG_DIR/MACHINE_ID" 2>/dev/null)" = "$MOVE_MACHINE_ID" ] \
    && [ "$(cat "$SYSTEM_CONFIG_DIR/journal_units.allow" 2>/dev/null)" = "nginx" ] \
    && [ "$(stat -c '%U %a' "$SYSTEM_CONFIG_DIR/TOKEN" 2>/dev/null)" = "fivenines 600" ] \
    && [ "$(stat -c '%U %a' "$SYSTEM_CONFIG_DIR/journal_units.allow" 2>/dev/null)" = "root 644" ] \
    && [ ! -e "$USER_INSTALL_DIR" ] && [ ! -e "$USER_CONFIG_DIR" ]; then
    record_result "user-to-system" "PASS" "token, machine id and allowlist carried, user-level files removed"
    MOVED_TO_SYSTEM=1
  else
    record_result "user-to-system" "FAIL" "see the output below"
    echo "--- user setup output ---"
    cat "${OUTPUT_DIR}/move_user_setup_output" 2>/dev/null || true
    echo "--- --from-user output ---"
    cat "${OUTPUT_DIR}/move_to_system_output" 2>/dev/null || true
    ls -la "$SYSTEM_CONFIG_DIR" "$USER_INSTALL_DIR" "$USER_CONFIG_DIR" 2>&1 || true
    echo "--- end output ---"
  fi
fi

# --with-sudoers, against this image's real visudo.
#
# Under sudo-rs (Ubuntu's default sudo since 25.10) the installer writes no
# `Defaults:fivenines !requiretty` nor `!pam_session` line (sudo-rs has neither
# setting, and its visudo refuses the line), and the wg rule goes without NOLOG_OUTPUT when its
# visudo refuses the tag (sudo-rs has no I/O log). Told apart here by sudo's
# own first line, not by the installer's sudo_is_sudo_rs, which is under test.
if sudo --version 2>/dev/null | head -n 1 | grep -q '^sudo-rs'; then
  SUDO_FLAVOR=sudo-rs
  WG_TAGS='NOPASSWD:(NOLOG_OUTPUT:)?'
  REQUIRETTY_LINES=0
else
  SUDO_FLAVOR=sudo
  WG_TAGS='NOPASSWD:NOLOG_OUTPUT:'
  REQUIRETTY_LINES=1
fi
SUDOERS_WRITTEN=0
if [ "$MOVED_TO_SYSTEM" != "1" ]; then
  record_result "with-sudoers" "SKIP" "user-to-system did not pass"
elif ! command -v visudo > /dev/null 2>&1; then
  record_result "with-sudoers" "SKIP" "no sudo in image"
elif [ "$(head -n 1 "$SUDOERS_FILE" 2>/dev/null)" = "# Managed by the fivenines agent installer (--with-sudoers)" ] \
  && grep -qxE 'fivenines ALL=\(ALL\) NOPASSWD: (/usr)?/s?bin/smartctl' "$SUDOERS_FILE" \
  && grep -qxE "fivenines ALL=\\(root\\) ${WG_TAGS} (/usr)?/s?bin/wg show all dump" "$SUDOERS_FILE" \
  && [ "$(grep -cx 'Defaults:fivenines !requiretty' "$SUDOERS_FILE")" = "$REQUIRETTY_LINES" ] \
  && [ "$(grep -cx 'Defaults:fivenines !pam_session' "$SUDOERS_FILE")" = "$REQUIRETTY_LINES" ] \
  && [ "$(stat -c '%U %a' "$SUDOERS_FILE" 2>/dev/null)" = "root 440" ] \
  && visudo -c > /dev/null 2>&1; then
  record_result "with-sudoers" "PASS" "rules written for ${SUDO_FLAVOR}, visudo -c clean"
  SUDOERS_WRITTEN=1
else
  record_result "with-sudoers" "FAIL" "see the output below"
  echo "--- ${SUDOERS_FILE} ---"
  cat "$SUDOERS_FILE" 2>&1 || true
  ls -l "$SUDOERS_FILE" 2>&1 || true
  visudo -c 2>&1 || true
  grep -i sudoers "${OUTPUT_DIR}/move_to_system_output" 2>/dev/null || true
  echo "--- end output ---"
fi

# ---------------------------------------------------------------
# Test 13: system -> user-level (fivenines_setup_user.sh --from-system)
# ---------------------------------------------------------------
echo ""
echo "=== Test 13: system -> user-level (--from-system) ==="

if [ "$MOVED_TO_SYSTEM" != "1" ]; then
  record_result "system-to-user" "SKIP" "user-to-system did not pass"
elif ! command -v sudo > /dev/null 2>&1; then
  record_result "system-to-user" "SKIP" "no sudo in image"
else
  # testuser may use sudo without a password, the way an operator's account
  # does at a terminal; and without a tty, which CentOS 7 requires by default.
  printf 'testuser ALL=(ALL) NOPASSWD: ALL\nDefaults:testuser !requiretty\n' >> /etc/sudoers
  printf '{"sha256:ci":true}' > "$SYSTEM_CONFIG_DIR/image_inventory_done"
  # In test mode the release's uninstaller is taken from here, like the tarball.
  cp "${SCRIPTS_DIR}/fivenines_uninstall.sh" /tmp/fivenines_uninstall.sh
  chmod 644 /tmp/fivenines_uninstall.sh
  make_tarball
  chmod 644 "$TARBALL_PATH" 2>/dev/null || true
  move_to_user() {
    timeout 120 su -s /bin/sh testuser -c "
      export FIVENINES_TEST_MODE=1
      export FIVENINES_AGENT_SHA256='${FIVENINES_AGENT_SHA256}'
      export FIVENINES_INSTALL_DIR='${USER_INSTALL_DIR}'
      export FIVENINES_CONFIG_DIR='${USER_CONFIG_DIR}'
      sh '${SCRIPTS_DIR}/fivenines_setup_user.sh' --from-system
    " > "${OUTPUT_DIR}/$1" 2>&1
  }
  # Another server, named by hand: the move does not guess, and never takes
  # its token to fivenines.io. Then our own, which is no other server.
  printf 'API_URL=api.example.invalid\n' > "$SYSTEM_CONFIG_DIR/.env"
  if ! move_to_user move_refused_output \
    && grep -q 'name it, with --server' "${OUTPUT_DIR}/move_refused_output" \
    && [ "$(cat "$SYSTEM_CONFIG_DIR/TOKEN" 2>/dev/null)" = "$MOVE_TOKEN" ] \
    && [ ! -e "$USER_CONFIG_DIR" ] && [ ! -e "$USER_INSTALL_DIR" ]; then
    record_result "system-to-user-other-server" "PASS" "refused, nothing changed"
  else
    record_result "system-to-user-other-server" "FAIL" "see the output below"
    cat "${OUTPUT_DIR}/move_refused_output" 2>/dev/null || true
    ls -la "$SYSTEM_CONFIG_DIR" "$USER_CONFIG_DIR" "$USER_INSTALL_DIR" 2>&1 || true
  fi
  printf 'API_URL=api.fivenines.io\n' > "$SYSTEM_CONFIG_DIR/.env"
  if move_to_user move_to_user_output \
    && [ "$(cat "$USER_CONFIG_DIR/TOKEN" 2>/dev/null)" = "$MOVE_TOKEN" ] \
    && [ "$(cat "$USER_CONFIG_DIR/MACHINE_ID" 2>/dev/null)" = "$MOVE_MACHINE_ID" ] \
    && [ "$(cat "$USER_CONFIG_DIR/journal_units.allow" 2>/dev/null)" = "nginx" ] \
    && [ ! -e "$USER_CONFIG_DIR/image_inventory_done" ] && [ ! -e "$USER_CONFIG_DIR/.env" ] \
    && [ "$(cat "$USER_CONFIG_DIR/.env.system" 2>/dev/null)" = "API_URL=api.fivenines.io" ] \
    && [ "$(stat -c '%U %a' "$USER_CONFIG_DIR/TOKEN" 2>/dev/null)" = "testuser 600" ] \
    && [ -x "$USER_INSTALL_DIR/start.sh" ] \
    && [ ! -e "$SYSTEM_CONFIG_DIR" ] && ! id fivenines > /dev/null 2>&1 \
    && { [ "$SUDOERS_WRITTEN" = "0" ] || [ ! -e "$SUDOERS_FILE" ]; }; then
    record_result "system-to-user" "PASS" "state carried (.env only as .env.system), system installation and its sudoers rules removed"
  else
    record_result "system-to-user" "FAIL" "see the output below"
    echo "--- --from-system output ---"
    cat "${OUTPUT_DIR}/move_to_user_output" 2>/dev/null || true
    ls -la "$SYSTEM_CONFIG_DIR" "$USER_CONFIG_DIR" 2>&1 || true
    ls -l "$SUDOERS_FILE" 2>&1 || true
    echo "--- end output ---"
  fi
fi

# ---------------------------------------------------------------
# Cleanup background processes
# ---------------------------------------------------------------
if [ -n "$MOCK_PID" ]; then kill "$MOCK_PID" 2>/dev/null || true; fi

# ---------------------------------------------------------------
# Summary
# ---------------------------------------------------------------
echo ""
echo "========================================"
echo "  TEST SUMMARY"
echo "========================================"
echo "  PASS: $PASS_COUNT"
echo "  FAIL: $FAIL_COUNT"
echo "  SKIP: $SKIP_COUNT"
echo "========================================"
echo ""

# Write structured results for step summary
{
  echo "### Distro Test Results: $(grep ^PRETTY_NAME /etc/os-release 2>/dev/null | cut -d= -f2 | tr -d '"' || echo 'Unknown')"
  echo ""
  echo "| Test | Status | Detail |"
  echo "|------|--------|--------|"
  printf '%b' "$RESULTS"
  echo ""
} > "${OUTPUT_DIR}/test-results.md"

cat "${OUTPUT_DIR}/test-results.md"

# Exit with failure if any test failed
if [ "$FAIL_COUNT" -gt 0 ]; then
  exit 1
fi

exit 0
