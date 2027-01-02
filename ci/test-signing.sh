#!/bin/sh
# Release-signature verification tests.
#
# Checks the ARMED shipped state (a real key is embedded, on the right curve,
# and stripping a signature is fatal), then generates a throwaway ECDSA P-256
# keypair and drives the real verify_sums_signature from fivenines_common.sh
# through the genuine, tampered, wrong-key and missing-signature cases.
# The embedded release key is a hard constant in the install scripts with no
# override hook - deliberately - so the test substitutes the trust anchor by
# redefining release_signing_pubkey after sourcing, rather than by adding an
# env var that would weaken the shipped scripts.
#
# It also lints the download commands an operator is told to paste -- every
# wget in README.md and in the UNRAID hint fivenines_update.sh prints -- so
# the command always runs the file wget just wrote, never a copy left by an
# earlier attempt (issue #160).
#
# And it runs the uname -m -> artifact mapping of the installers and of the
# UNRAID boot script with a faked uname (and getconf), so an architecture or a
# 32-bit userland no release ships for is refused instead of handed a build it
# cannot run (issue #170).
#
# And it runs the helpers that move an installation between the user-level
# and the system installers (--from-user, --from-system) and pick the tools
# --with-sudoers writes rules for, on the cases ci/test-distro.sh and
# ci/test-sudo-mail.sh cannot reach without root, with su, sudo, crontab,
# pgrep and pkill stubbed on PATH.
#
# Usage: sh ci/test-signing.sh

set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
COMMON="$ROOT/fivenines_common.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

print_success() { printf '%s\n' "[+] $1"; }
print_warning() { printf '%s\n' "[!] $1"; }
print_error()   { printf '%s\n' "[-] $1"; }

# Source the verification chain under test: the signature check, the manifest
# policy built on it, and the helper that installs a startup definition only
# once it verified -- plus the uname -m -> artifact mapping
# (select_agent_binary, issue #170).
sed -n '/^release_signing_pubkey()/,/^}/p
        /^verify_sums_signature()/,/^}/p
        /^verification_preflight()/,/^}/p
        /^compute_sha256()/,/^}/p
        /^sha256_from_sums()/,/^}/p
        /^verify_sha256()/,/^}/p
        /^verify_from_manifest()/,/^}/p
        /^load_release_manifest()/,/^}/p
        /^is_release_version()/,/^}/p
        /^release_version_older()/,/^}/p
        /^refuse_older_release()/,/^}/p
        /^record_release_version()/,/^}/p
        /^verify_agent_tarball()/,/^}/p
        /^install_verified_release_file()/,/^}/p
        /^select_agent_binary()/,/^}/p' "$COMMON" > "$WORK/funcs.sh"
# shellcheck source=/dev/null
. "$WORK/funcs.sh"

PASS=0
FAIL=0
# Some checks need something the machine may lack. Such a check runs with its
# group's name in GROUP, and the end of the script holds that every group ran
# whole: in CI a check left out is a failure, elsewhere a line says how many
# were, and why. (36 of them never ran in CI for their first month, in a green
# job: the runner image's sleep does not run under another name.) A number here
# changes with its group's checks only.
check_groups() {
  cat << 'EOF'
stand-in 38 a sleep that runs under another name, pgrep, ps, bash and /proc
not-root 85 an account other than root
base64-setsid 9 base64, setsid and no agent installed here
root-owned 3 / and /bin/sh to be root's, and /tmp root's and anyone's to write in
EOF
}
GROUP=""
: > "$WORK/groups"
# groups_short FILE: a line for each group FILE does not name as many times as
# check_groups says.
groups_short() {
  check_groups | awk '
    FILENAME != "-" { ran[$1]++; next }
    {
      name = $1; want = $2; $1 = ""; $2 = ""; sub(/^ +/, "")
      if (ran[name] < want) print "LEFT OUT: " want - ran[name] " of the " want " checks that need " $0
      if (ran[name] > want) print "MISCOUNTED: check_groups says " want " for " name ", " ran[name] " ran"
      delete ran[name]
    }
    END { for (name in ran) print "MISCOUNTED: check_groups has no group " name }' "$1" - \
    || echo "MISCOUNTED: the record of the groups that ran cannot be read"
}
check() {
  [ -z "$GROUP" ] || echo "$GROUP" >> "$WORK/groups"
  if [ "$2" = "$3" ]; then
    PASS=$((PASS + 1))
    echo "  ok   $1"
  else
    FAIL=$((FAIL + 1))
    echo "  FAIL $1: got '$2' want '$3'"
  fi
}

printf 'deadbeef  fivenines-agent-linux-amd64.tar.gz\n' > "$WORK/SHA256SUMS"
: > "$WORK/SHA256SUMS.sig"

# Signature verification is ARMED: a real key must be embedded. Losing this
# block would silently drop every host back to checksum-only, which is the
# one regression the loud runtime warning cannot catch (nobody reads a
# warning that was always there).
EMBEDDED=$(release_signing_pubkey)
check "a release signing key is embedded" \
  "$(printf '%s' "$EMBEDDED" | grep -c 'BEGIN PUBLIC KEY')" "1"

# ---------------------------------------------------------------------------
# Copy-paste download commands (issue #160). Checked here, ahead of the
# openssl gate below, because it needs nothing but awk and sed.
#
# Without -O, GNU wget never overwrites: a fivenines_setup.sh left in the
# directory by an earlier attempt makes it save the fresh copy as
# fivenines_setup.sh.1 and exit 0, and the `&&` then runs the OLD file as
# root. Every wget an operator is told to paste must pin its output name,
# fetch exactly one URL (-O would concatenate several into one file), and run
# the very file it wrote. That is all this proves. -O does not make a shared
# directory such as /tmp safe -- a file, named pipe or symlink another user
# plants under the name is written into or through, not replaced -- which is
# what the README note under the standard install is for: keep it.
# ---------------------------------------------------------------------------

# Every wget in every logical line (backslash continuations joined), each
# printed from itself to the end of its line, so a second wget chained after a
# first is judged on its own. wget counts as a command wherever it appears as a
# word -- after a `cd ... &&`, behind a `$ ` prompt, inside inline code or a
# `su -c '...'` / `sh -c "..."` string, spelled /usr/bin/wget or \wget -- but
# only when an option, a URL, or a quoted or $-built argument follows it, so
# prose that merely names wget is not one. The file may be - for stdin.
wget_commands() {
  awk '{ sub(/^[ \t]+/, "") }
       /\\$/ { sub(/\\+$/, ""); buf = buf $0 " "; next }
       { line = buf $0; buf = ""
         n = split(line, f, /[ \t]+/)
         for (i = 1; i < n; i++) {
           w = f[i]; sub(/^[`$(\\"\047]+/, "", w); sub(/.*\//, "", w)
           c = substr(f[i + 1], 1, 1)
           if (w == "wget" && (c == "-" || c == "\"" || c == "$" || index(f[i + 1], "://"))) {
             s = w
             for (k = i + 1; k <= n; k++) s = s " " f[k]
             gsub(/[`\047]/, "", s)
             print s
           }
         }
       }' "$1"
}

# Prints every command on stdin that breaks the rule, nothing when all hold.
# Deliberately literal, and closed on anything it does not know:
#   - the only options are -q, -T N, --ca-certificate=/FILE (it adds an
#     authority; the certificate is checked all the same) and -O NAME, NAME a
#     bare file name (no `/`, so neither ./NAME nor a path into /tmp).
#     Anything else is reported, --no-check-certificate first:
#     -qO and --output-document for being spelled differently, -c because it
#     keeps an existing file and exits 0, which is #160 all over again;
#   - every other word before the first separator is the one URL;
#   - the command stops there, or continues with
#     `&& [VAR=value...] [sudo [-opt | VAR=value]...] bash|sh NAME` running
#     that same NAME.
#     A `;`, `||` or `|`, a runner with no file, or any other runner is
#     reported.
unpinned_wgets() {
  awk '{
    out = ""; urls = 0; bad = 0; ran = ""
    for (i = 2; i <= NF; i++) {
      if ($i == "&&" || $i == "||" || $i == ";" || $i == "|") break
      if ($i == "-O") { out = $(i + 1); i++; continue }
      if ($i == "-T") { i++; continue }
      if ($i == "-q" || $i ~ /^--ca-certificate=\/[^ ]+$/) continue
      if (substr($i, 1, 1) == "-") bad = 1; else urls++
    }
    if (i <= NF && $i == "&&") {
      j = i + 1
      while (j < NF && index($j, "=") && substr($j, 1, 1) != "-") j++
      if ($j == "sudo") {
        j++
        while (j < NF && (substr($j, 1, 1) == "-" || index($j, "="))) j++
      }
      if (($j == "bash" || $j == "sh") && j < NF) ran = $(j + 1); else ran = "&& " $j
    } else if (i <= NF) ran = $i
    if (bad || out == "" || index(out, "/") || urls != 1 || (ran != "" && ran != out)) print
  }'
}

# Canaries first. The real checks compare against "", which an awk that
# errors out or never prints would produce too, so every leg of both awk
# programs has to be seen firing on a line that breaks it, and the rule has
# to be seen staying quiet on lines that keep it. Each argument is one line.
flagged() { printf '%s\n' "$@" | wget_commands - | unpinned_wgets | wc -l | tr -d ' '; }
check "the wget lint flags the #160 command (no -O)" \
  "$(flagged 'wget -T 3 -q https://example.invalid/fivenines_setup.sh && sudo bash fivenines_setup.sh TOKEN')" "1"
check "the wget lint flags a certificate left unchecked" \
  "$(flagged 'wget -T 3 -q --no-check-certificate -O fivenines_setup.sh https://example.invalid/fivenines_setup.sh && sudo sh fivenines_setup.sh TOKEN')" "1"
check "the wget lint accepts an authority named by its file" \
  "$(flagged 'wget -T 3 -q --ca-certificate=/etc/ssl/ca.pem -O fivenines_setup.sh https://example.invalid/fivenines_setup.sh && sudo sh fivenines_setup.sh TOKEN')" "0"
check "the wget lint flags a download with no -O and nothing after it" \
  "$(flagged 'wget -q https://example.invalid/SHA256SUMS')" "1"
check "the wget lint sees a wget with no options at all" \
  "$(flagged 'wget https://example.invalid/fivenines_setup.sh && sudo bash fivenines_setup.sh TOKEN')" "1"
check "the wget lint flags a -O name the command does not run" \
  "$(flagged 'wget -T 3 -q -O new.sh https://example.invalid/fivenines_setup.sh && sudo bash fivenines_setup.sh TOKEN')" "1"
check "the wget lint flags one -O over two URLs" \
  "$(flagged 'wget -q -O SHA256SUMS https://example.invalid/SHA256SUMS https://example.invalid/SHA256SUMS.sig')" "1"
check "the wget lint flags an option that keeps an existing file (-c)" \
  "$(flagged 'wget -c -T 3 -q -O fivenines_setup.sh https://example.invalid/fivenines_setup.sh && sudo bash fivenines_setup.sh TOKEN')" "1"
check "the wget lint flags a -O path, even one the command runs" \
  "$(flagged 'wget -T 3 -q -O /tmp/fivenines_setup.sh https://example.invalid/fivenines_setup.sh && sudo bash /tmp/fivenines_setup.sh TOKEN')" "1"
check "the wget lint flags a mismatch behind sudo options" \
  "$(flagged 'wget -T 3 -q -O new.sh https://example.invalid/fivenines_update.sh && sudo -E FIVENINES_ALLOW_UNSIGNED=1 bash fivenines_update.sh')" "1"
check "the wget lint flags a runner it does not know" \
  "$(flagged 'wget -T 3 -q -O fivenines_setup.sh https://example.invalid/fivenines_setup.sh && doas sh fivenines_setup.sh TOKEN')" "1"
check "the wget lint flags a runner with no file" \
  "$(flagged 'wget -T 3 -q -O fivenines_setup.sh https://example.invalid/fivenines_setup.sh && sudo bash')" "1"
check "the wget lint flags a download the next command does not wait for" \
  "$(flagged 'wget -T 3 -q -O fivenines_setup.sh https://example.invalid/fivenines_setup.sh ; sudo bash fivenines_setup.sh TOKEN')" "1"
check "the wget lint sees a second wget chained on the same line" \
  "$(flagged 'wget -T 3 -q -O fivenines_uninstall.sh https://example.invalid/fivenines_uninstall.sh && sudo bash fivenines_uninstall.sh && wget -T 3 -q https://example.invalid/fivenines_setup.sh && sudo bash fivenines_setup.sh TOKEN')" "1"
check "the wget lint flags a mismatch behind an environment prefix" \
  "$(flagged 'wget -T 3 -q -O new.sh https://example.invalid/fivenines_setup.sh && FIVENINES_ALLOW_UNSIGNED=1 sh fivenines_setup.sh TOKEN')" "1"
check "the wget lint sees a wget inside su -c '...'" \
  "$(flagged "su -c 'wget -T 3 -q https://example.invalid/fivenines_setup.sh && bash fivenines_setup.sh TOKEN'")" "1"
check "the wget lint sees a wget inside sh -c \"...\"" \
  "$(flagged 'sudo sh -c "wget -T 3 -q https://example.invalid/fivenines_setup.sh && bash fivenines_setup.sh TOKEN"')" "1"
check "the wget lint sees \\wget" \
  "$(flagged '\wget -q https://example.invalid/fivenines_setup.sh && sudo bash fivenines_setup.sh TOKEN')" "1"
check "the wget lint sees a wget behind a cd prefix" \
  "$(flagged 'cd ~ && wget -T 3 -q https://example.invalid/fivenines_setup.sh && sudo bash fivenines_setup.sh TOKEN')" "1"
# The literal $... and backticks in the checks below are the input under
# test, and so is the backslash that ends the continued line.
# shellcheck disable=SC2016
check "the wget lint sees a wget in inline code" \
  "$(flagged 'Run `wget -T 3 -q https://example.invalid/fivenines_setup.sh && sudo bash fivenines_setup.sh TOKEN` as root.')" "1"
# shellcheck disable=SC2016
check "the wget lint passes a pinned command in inline code" \
  "$(flagged 'Run `wget -T 3 -q -O fivenines_setup.sh https://example.invalid/fivenines_setup.sh && sudo bash fivenines_setup.sh` as root.')" "0"
# shellcheck disable=SC2016
check "the wget lint sees /usr/bin/wget with a quoted \$-built URL" \
  "$(flagged '/usr/bin/wget "$URL" && sudo bash fivenines_setup.sh TOKEN')" "1"
# shellcheck disable=SC2016
check "the wget lint sees a wget with a bare \$-built URL" \
  "$(flagged 'wget $URL && sudo bash fivenines_setup.sh TOKEN')" "1"
# shellcheck disable=SC2016
check "the wget lint sees a wget in a command substitution" \
  "$(flagged '$(wget -q https://example.invalid/SHA256SUMS)')" "1"
# shellcheck disable=SC1003
check "the wget lint joins a continued line before comparing" \
  "$(flagged 'wget -T 3 -q -O new.sh \' '  https://example.invalid/fivenines_setup.sh && sudo bash fivenines_setup.sh TOKEN')" "1"
# shellcheck disable=SC2016
check "the wget lint passes a pinned command" \
  "$(flagged 'cd "$(mktemp -d)" && wget -T 3 -q -O fivenines_setup.sh https://example.invalid/fivenines_setup.sh && sudo FIVENINES_REQUIRE_SIGNATURE=1 bash fivenines_setup.sh TOKEN')" "0"
check "the wget lint passes a pinned command inside su -c '...'" \
  "$(flagged "su -c 'wget -T 3 -q -O fivenines_setup.sh https://example.invalid/fivenines_setup.sh && bash fivenines_setup.sh'")" "0"
check "the wget lint passes a pinned command behind an environment prefix" \
  "$(flagged 'wget -T 3 -q -O fivenines_setup.sh https://example.invalid/fivenines_setup.sh && FIVENINES_ALLOW_UNSIGNED=1 sh fivenines_setup.sh TOKEN')" "0"
check "the wget lint passes a pinned command behind sudo options" \
  "$(flagged 'wget -T 3 -q -O fivenines_update.sh https://example.invalid/fivenines_update.sh && sudo -E FIVENINES_ALLOW_UNSIGNED=1 bash fivenines_update.sh')" "0"
# shellcheck disable=SC2016
check "the wget lint ignores prose that names wget" \
  "$(flagged 'wget is the only prerequisite, and `wget` ships everywhere.')" "0"

check "every README wget pins -O, fetches one URL and runs what it wrote" \
  "$(wget_commands "$ROOT/README.md" | unpinned_wgets)" ""
# A floor, not an exact count: the check above passes vacuously if the
# extraction ever stops matching, while a new README example must not turn
# CI red just for existing.
check "the README still carries its install, update and uninstall commands" \
  "$([ "$(wget_commands "$ROOT/README.md" | grep -c ' && ')" -ge 8 ] && echo yes || echo no)" "yes"

# The UNRAID refusal in fivenines_update.sh prints a paste-able command too.
# Its source text is scanned as written, never executed: the message breaks
# the command with escaped `\\` continuations, which wget_commands joins like
# the README's single ones.
sed -n '/^if \[ -f \/etc\/unraid-version \]/,/^fi$/p' "$ROOT/fivenines_update.sh" \
  > "$WORK/unraid_hint.txt"
check "the UNRAID update hint pins -O and runs what it wrote" \
  "$(wget_commands "$WORK/unraid_hint.txt" | unpinned_wgets)" ""
check "the UNRAID update hint still carries a wget command" \
  "$(wget_commands "$WORK/unraid_hint.txt" | wc -l | tr -d ' ')" "1"

# ---------------------------------------------------------------------------
# Architecture mapping (issue #170). Also ahead of the openssl gate: it needs
# nothing but sh.
#
# The system installers and the UNRAID boot script used to hand every
# architecture but aarch64 the amd64 build, which verified against SHA256SUMS,
# installed, and then failed at exec with "Exec format error" on every
# restart. uname, getconf and detect_libc are the mapping's only inputs, so
# each case fakes all three in a subshell and reads back the status and the
# BINARY_NAME.
# ---------------------------------------------------------------------------

# Prints "<status>:<BINARY_NAME>" for a faked `uname -m` ($1), libc ($2) and
# `getconf LONG_BIT` ($3, 64 unless given; "none" for a host with no getconf).
binary_for() {
  (
    FAKE_UNAME_M="$1"
    FAKE_LIBC="$2"
    FAKE_LONG_BIT="${3-64}"
    # shellcheck disable=SC2317,SC2329
    uname() { [ "$1" = "-m" ] && printf '%s\n' "$FAKE_UNAME_M"; }
    # shellcheck disable=SC2317,SC2329
    detect_libc() { printf '%s\n' "$FAKE_LIBC"; }
    # shellcheck disable=SC2317,SC2329
    getconf() {
      [ "$FAKE_LONG_BIT" = "none" ] && return 127
      [ "$1" = "LONG_BIT" ] && printf '%s\n' "$FAKE_LONG_BIT"
    }
    select_agent_binary > /dev/null 2>&1
    printf '%s:%s\n' "$?" "${BINARY_NAME:-}"
  )
}

check "x86_64 on glibc gets the linux amd64 build" \
  "$(binary_for x86_64 glibc)" "0:fivenines-agent-linux-amd64"
check "aarch64 on glibc gets the linux arm64 build" \
  "$(binary_for aarch64 glibc)" "0:fivenines-agent-linux-arm64"
check "x86_64 on musl gets the alpine amd64 build" \
  "$(binary_for x86_64 musl)" "0:fivenines-agent-alpine-amd64"
check "aarch64 on musl gets the alpine arm64 build" \
  "$(binary_for aarch64 musl)" "0:fivenines-agent-alpine-arm64"

# amd64 and arm64 are what FreeBSD and macOS report, never Linux; aarch64_be
# is big-endian. The empty string (a uname that printed nothing) cannot live
# in a word list, so every loop over this one adds it as a literal word.
UNSUPPORTED_ARCHES="armv7l armv6l i686 i386 ppc64le s390x riscv64 aarch64_be amd64 arm64"
# The list is deliberately word-split into separate architectures.
# shellcheck disable=SC2086
for _arch in $UNSUPPORTED_ARCHES ""; do
  for _libc in glibc musl; do
    check "'${_arch}' on ${_libc} is refused, with no binary chosen" \
      "$(binary_for "$_arch" "$_libc")" "1:"
  done
done

# uname -m names the kernel. 32-bit Raspberry Pi OS on a Pi 4 or 5 boots a
# 64-bit kernel by default, so it reports aarch64 over an armhf userland that
# has no loader for the arm64 build; getconf is what tells the two apart.
for _arch in aarch64 x86_64; do
  for _libc in glibc musl; do
    check "a 32-bit userland on a 64-bit ${_arch} kernel (${_libc}) is refused" \
      "$(binary_for "$_arch" "$_libc" 32)" "1:"
  done
done
check "a host with no getconf is not guessed at" \
  "$(binary_for aarch64 glibc none)" "0:fivenines-agent-linux-arm64"
check "a getconf that prints nothing is not guessed at" \
  "$(binary_for x86_64 musl "")" "0:fivenines-agent-alpine-amd64"
check "the 32-bit userland refusal says what it found and what is needed" \
  "$(
    # shellcheck disable=SC2317,SC2329
    uname() { printf 'aarch64\n'; }
    # shellcheck disable=SC2317,SC2329
    detect_libc() { printf 'glibc\n'; }
    # shellcheck disable=SC2317,SC2329
    getconf() { printf '32\n'; }
    select_agent_binary 2>&1 | grep -c '32-bit userland on a 64-bit aarch64 kernel\|64-bit x86_64 and aarch64 systems'
  )" "2"

check "the refusal names the detected and the supported architectures" \
  "$(
    # shellcheck disable=SC2317,SC2329
    uname() { printf 'armv7l\n'; }
    # shellcheck disable=SC2317,SC2329
    detect_libc() { printf 'glibc\n'; }
    select_agent_binary 2>&1 | grep -c 'armv7l\|x86_64 and aarch64'
  )" "2"

# The exact line, so the success path is seen printing nothing else either.
check "an accepted host is told its architecture, libc and build" \
  "$(
    # shellcheck disable=SC2317,SC2329
    uname() { printf 'aarch64\n'; }
    # shellcheck disable=SC2317,SC2329
    detect_libc() { printf 'musl\n'; }
    # shellcheck disable=SC2317,SC2329
    getconf() { printf '64\n'; }
    select_agent_binary 2>&1
  )" "[+] Detected architecture: aarch64, libc: musl (fivenines-agent-alpine-arm64)"

# The system installers run without set -e, so a success line that cannot be
# written (stdout closed, or a full disk behind a redirect) must not turn a
# supported host into a refusal.
check "a success line that cannot be written is not a refusal" \
  "$(
    # shellcheck disable=SC2317,SC2329
    uname() { printf 'x86_64\n'; }
    # shellcheck disable=SC2317,SC2329
    detect_libc() { printf 'glibc\n'; }
    # shellcheck disable=SC2317,SC2329
    getconf() { printf '64\n'; }
    # shellcheck disable=SC2317,SC2329
    print_success() { return 1; }
    select_agent_binary > /dev/null 2>&1
    printf '%s:%s' "$?" "$BINARY_NAME"
  )" "0:fivenines-agent-linux-amd64"

# binary_for starts from an unset BINARY_NAME, so on its own it cannot tell a
# refusal that clears the name from one that merely never set it.
check "a refusal clears a BINARY_NAME that was set before it ran" \
  "$(
    BINARY_NAME=fivenines-agent-linux-amd64
    # shellcheck disable=SC2317,SC2329
    uname() { printf 'armv7l\n'; }
    # shellcheck disable=SC2317,SC2329
    detect_libc() { printf 'glibc\n'; }
    select_agent_binary > /dev/null 2>&1
    printf '%s' "$BINARY_NAME"
  )" ""

# The call sites. Every installer must choose its binary through the shared
# mapping and nowhere else (ci/build-scripts.sh keeps the copies identical),
# exit when it refuses, and do so before the preflight -- which is itself
# ahead of every download, stop and user or directory creation.
for _script in fivenines_setup.sh fivenines_update.sh fivenines_setup_user.sh fivenines_update_user.sh; do
  check "${_script} chooses its binary through select_agent_binary, and exits on a refusal" \
    "$(grep -c '^select_agent_binary || exit_with_' "$ROOT/${_script}")" "1"
  # Comments may name it; only a line of code that runs it counts.
  check "${_script} reads uname -m nowhere but in the shared mapping" \
    "$(grep -v '^[[:space:]]*#' "$ROOT/${_script}" | grep -c 'uname -m')" "1"
  # Not reading uname is not enough: a BINARY_NAME hard-coded further down
  # would bypass the mapping without reading anything at all.
  check "${_script} sets BINARY_NAME nowhere but in the shared mapping" \
    "$(awk '/^select_agent_binary\(\)/ {inside = 1}
            inside && /^}/ {inside = 0; next}
            !inside && /(^|[^A-Za-z0-9_])BINARY_NAME=/' "$ROOT/${_script}" | wc -l | tr -d ' ')" "0"
  check "${_script} refuses an unsupported architecture before the preflight" \
    "$(awk '/^select_agent_binary / {sab = NR}
            /^verification_preflight / {print (sab && sab < NR) ? "yes" : "no"; exit}' "$ROOT/${_script}")" "yes"
done

# The UNRAID boot script cannot source the shared function (it is a
# standalone startup definition), so its own case is run with the same faked
# uname. Only that block is extracted and run: the script as a whole kills
# every running agent before it gets there. Every $ in the block below is
# meant for the extracted script, not for this one.
# shellcheck disable=SC2016
{
  printf '%s\n' 'uname() { [ "$1" = "-m" ] && printf "%s\n" "$FAKE_UNAME_M"; }'
  sed -n '/^CURRENT_ARCH=\$(uname -m)$/,/^esac$/p' "$ROOT/fivenines_script.sh"
  printf '%s\n' 'printf "%s\n" "$BINARY_NAME"'
} > "$WORK/boot_arch.sh"
check "the UNRAID boot script runs x86_64 on the amd64 build" \
  "$(FAKE_UNAME_M=x86_64 sh "$WORK/boot_arch.sh" 2>/dev/null)" "fivenines-agent-linux-amd64"
check "the UNRAID boot script runs aarch64 on the arm64 build" \
  "$(FAKE_UNAME_M=aarch64 sh "$WORK/boot_arch.sh" 2>/dev/null)" "fivenines-agent-linux-arm64"
for _arch in armv7l i686; do
  FAKE_UNAME_M="$_arch" sh "$WORK/boot_arch.sh" > /dev/null 2>&1
  check "the UNRAID boot script refuses ${_arch}" "$?" "1"
done

# Its case is a second copy of the mapping that ci/build-scripts.sh cannot
# compare, so hold it to the shared one on every architecture above. UNRAID is
# glibc, and the boot script only knows the linux builds.
# Prints "<status>:<BINARY_NAME>" like binary_for, the name only on success.
boot_for() {
  if _name=$(FAKE_UNAME_M="$1" sh "$WORK/boot_arch.sh" 2>/dev/null); then
    printf '0:%s\n' "$_name"
  else
    printf '%s:\n' "$?"
  fi
}
_disagree=""
# shellcheck disable=SC2086
for _arch in x86_64 aarch64 $UNSUPPORTED_ARCHES ""; do
  [ "$(boot_for "$_arch")" = "$(binary_for "$_arch" glibc)" ] || _disagree="${_disagree}'${_arch}' "
done
check "the UNRAID boot script maps every architecture as select_agent_binary does" \
  "$_disagree" ""
check "the UNRAID boot script's refusal names the detected and the supported architectures" \
  "$(FAKE_UNAME_M=armv7l sh "$WORK/boot_arch.sh" 2>&1 | grep -c 'armv7l.*x86_64 and aarch64')" "1"

# The installers' call-site guards, held to the boot script too: a second
# uname read or a BINARY_NAME set after its case would bypass the block the
# checks above run, and bring the amd64 fallback back without failing them.
check "the UNRAID boot script reads uname -m once, in its architecture case" \
  "$(grep -v '^[[:space:]]*#' "$ROOT/fivenines_script.sh" | grep -c 'uname -m')" "1"
check "the UNRAID boot script sets BINARY_NAME nowhere but in its architecture case" \
  "$(awk '/^case "\$CURRENT_ARCH" in$/ {inside = 1}
          inside && /^esac$/ {inside = 0; next}
          !inside && /(^|[^A-Za-z0-9_])BINARY_NAME=/' "$ROOT/fivenines_script.sh" | wc -l | tr -d ' ')" "0"

# The identity check itself: the harness only ever runs the canonical copy in
# fivenines_common.sh, so the four inlined copies are held to it by
# ci/build-scripts.sh -- which checks only the functions it lists.
check "ci/build-scripts.sh holds all five copies of select_agent_binary (four installers, the updater) to the canonical one" \
  "$(sh "$ROOT/ci/build-scripts.sh" 2>/dev/null | grep -c '^OK: select_agent_binary() in ')" "5"

# End to end: every installer, run on a faked armv7l, has to stop at the
# refusal having touched nothing. Each run is a scratch copy, started from a
# scratch working directory (the installers delete themselves on success,
# fivenines_update.sh by name from the working directory), and every command
# that could change the host is on PATH as a stub that records its name and
# fails -- so a regression that lets a script carry on past the refusal is
# reported by name instead of acting. `id -u` answers 0, or
# fivenines_setup.sh would stop at its root check and never reach the
# refusal; `uname -s` answers Linux, which fivenines_setup_user.sh checks
# first.
ARCH_BOX="$WORK/archbox"
mkdir -p "$ARCH_BOX/bin" "$ARCH_BOX/run" "$ARCH_BOX/install" "$ARCH_BOX/config"
printf 'test-token-arch-170' > "$ARCH_BOX/config/TOKEN"
REAL_UNAME=$(command -v uname)
ARCH_STUBS="mkdir useradd adduser addgroup usermod getent chown chmod tee cp mv rm ln tar
wget curl systemctl rc-service rc-update pkill pgrep su sudo ping mktemp
restorecon semodule sleep bash nohup crontab visudo"
for _stub in $ARCH_STUBS; do
  printf '#!/bin/sh\necho %s >> "%s"\nexit 1\n' "$_stub" "$ARCH_BOX/touched" > "$ARCH_BOX/bin/$_stub"
done
# shellcheck disable=SC2016
printf '#!/bin/sh\ncase "$1" in\n  -m) echo armv7l ;;\n  -s) echo Linux ;;\n  *) exec "%s" "$@" ;;\nesac\n' \
  "$REAL_UNAME" > "$ARCH_BOX/bin/uname"
# shellcheck disable=SC2016
printf '#!/bin/sh\n[ "$*" = "-u" ] && { echo 0; exit 0; }\necho id >> "%s"\nexit 1\n' \
  "$ARCH_BOX/touched" > "$ARCH_BOX/bin/id"
# fivenines_update_user.sh stops the agent through the install's own stop.sh
# when there is one, and PATH cannot shadow a path: plant a recording one.
printf '#!/bin/sh\necho stop.sh >> "%s"\nexit 1\n' "$ARCH_BOX/touched" > "$ARCH_BOX/install/stop.sh"
chmod 755 "$ARCH_BOX/bin/"* "$ARCH_BOX/install/stop.sh"

# Canary: the checks below expect an EMPTY record, which a stub box that
# shadows nothing or records nothing would produce too. Every name is only
# looked up through the box's PATH, never run through it, and the one stub
# that is run is called by its absolute path, so a broken box cannot reach a
# real command here, and neither can the planted stop.sh. A name that is a
# shell builtin (kill, echo) cannot be shadowed from PATH at all, which is why
# none is on the list.
: > "$ARCH_BOX/touched"
# The stub list is deliberately word-split into separate arguments, and the
# $ in the inline script is meant for the child shell.
# shellcheck disable=SC2016,SC2086
_unshadowed=$(PATH="$ARCH_BOX/bin:$PATH" sh -c '
  for _stub in "$@"; do
    [ "$(command -v "$_stub")" = "$0/$_stub" ] || printf "%s " "$_stub"
  done' "$ARCH_BOX/bin" $ARCH_STUBS uname id)
"$ARCH_BOX/bin/useradd"
_rc=$?
"$ARCH_BOX/install/stop.sh"
check "the stub box shadows every host-changing command, and a stub records its name" \
  "${_unshadowed}|rc=${_rc}|$(tr '\n' ' ' < "$ARCH_BOX/touched")" "|rc=1|useradd stop.sh "

for _script in fivenines_setup.sh fivenines_update.sh fivenines_setup_user.sh fivenines_update_user.sh; do
  cp "$ROOT/$_script" "$ARCH_BOX/run/$_script"
  : > "$ARCH_BOX/touched"
  (
    cd "$ARCH_BOX/run" || exit 99
    HOME="$ARCH_BOX" FIVENINES_INSTALL_DIR="$ARCH_BOX/install" FIVENINES_CONFIG_DIR="$ARCH_BOX/config" \
      PATH="$ARCH_BOX/bin:$PATH" sh "./$_script" test-token-arch-170 > "$ARCH_BOX/out" 2>&1
  )
  _rc=$?
  check "${_script} on armv7l refuses and touches nothing" \
    "exit=$_rc refused=$(grep -c 'Unsupported architecture: armv7l' "$ARCH_BOX/out") touched=$(tr '\n' ' ' < "$ARCH_BOX/touched")" \
    "exit=1 refused=1 touched="
done

# The same refusal, before any su, sudo, crontab or visudo, when an installer
# is asked to move an installation (--from-user, --from-system) or to write
# sudoers rules (--with-sudoers).
for _run in "fivenines_setup.sh --from-user someone --with-sudoers" \
  "fivenines_update.sh --with-sudoers" \
  "fivenines_setup_user.sh --from-system"; do
  _script=${_run%% *}
  cp "$ROOT/$_script" "$ARCH_BOX/run/$_script"
  : > "$ARCH_BOX/touched"
  (
    cd "$ARCH_BOX/run" || exit 99
    # The arguments after the script name are deliberately word-split.
    # shellcheck disable=SC2086
    HOME="$ARCH_BOX" FIVENINES_INSTALL_DIR="$ARCH_BOX/install" FIVENINES_CONFIG_DIR="$ARCH_BOX/config" \
      PATH="$ARCH_BOX/bin:$PATH" sh "./$_script" ${_run#* } > "$ARCH_BOX/out" 2>&1
  )
  _rc=$?
  check "${_run} on armv7l refuses and touches nothing" \
    "exit=$_rc refused=$(grep -c 'Unsupported architecture: armv7l' "$ARCH_BOX/out") touched=$(tr '\n' ' ' < "$ARCH_BOX/touched")" \
    "exit=1 refused=1 touched="
done

# The argument parsers of the same three scripts, in the same box: each run
# stops at its usage text or at the armv7l refusal, the latter proving the
# parser let it through, and touches nothing either way.
# Value: protects=only the exact option words are options (a token may start with a dash), --from-user takes one word at most, --from-system none;
#   fails_when=a getopts-style parser rejects a dash token, --from-user or --from-system accepts extra words, or the update stops on an argument it does not know;
#   why_new=the loops above pass only well-formed argument lists; seam=none;
#   no_claim=what a script does once past its parser
for _case in "fivenines_setup.sh -token-with-a-dash-170|refused" \
  "fivenines_setup.sh --from-user someone extra|usage" \
  "fivenines_setup.sh --with-sudoers|usage" \
  "fivenines_setup.sh --yes test-token-arch-170|usage" \
  "fivenines_setup.sh --from-user someone --yes --with-sudoers|refused" \
  "fivenines_setup_user.sh -token-with-a-dash-170|refused" \
  "fivenines_setup_user.sh --from-system test-token-arch-170|usage" \
  "fivenines_update.sh --bogus --with-sudoers|ignored"; do
  _run=${_case%|*}
  _script=${_run%% *}
  case ${_case##*|} in
    usage) _want="exit=1 usage=1 refused=0 ignored=0 echoed=0 touched=" ;;
    refused) _want="exit=1 usage=0 refused=1 ignored=0 echoed=0 touched=" ;;
    *) _want="exit=1 usage=0 refused=1 ignored=1 echoed=0 touched=" ;;
  esac
  cp "$ROOT/$_script" "$ARCH_BOX/run/$_script"
  : > "$ARCH_BOX/touched"
  (
    cd "$ARCH_BOX/run" || exit 99
    # The arguments after the script name are deliberately word-split.
    # shellcheck disable=SC2086
    HOME="$ARCH_BOX" FIVENINES_INSTALL_DIR="$ARCH_BOX/install" FIVENINES_CONFIG_DIR="$ARCH_BOX/config" \
      PATH="$ARCH_BOX/bin:$PATH" sh "./$_script" ${_run#* } > "$ARCH_BOX/out" 2>&1
  )
  _rc=$?
  check "${_run}: ${_case##*|}" \
    "exit=$_rc usage=$(grep -c '^Usage:' "$ARCH_BOX/out") refused=$(grep -c 'Unsupported architecture: armv7l' "$ARCH_BOX/out") ignored=$(grep -c "Ignoring an argument this script does not take" "$ARCH_BOX/out") echoed=$(grep -c -e '--bogus' "$ARCH_BOX/out") touched=$(tr '\n' ' ' < "$ARCH_BOX/touched")" \
    "$_want"
done

# Not root: fivenines_setup.sh refuses before the architecture check, the
# lock or anything else (#314). The same box, with an id answering a uid
# that is not 0.
# Value: protects=fivenines_setup.sh run by a user who is not root changes nothing, a move included;
#   fails_when=the root check moves after a step that changes the host, or is dropped;
#   why_new=the armv7l box answers id -u with 0; seam=id stubbed; no_claim=what root's run does
mkdir -p "$ARCH_BOX/notroot"
# shellcheck disable=SC2016
printf '#!/bin/sh\n[ "$*" = "-u" ] && { echo 1000; exit 0; }\necho id >> "%s"\nexit 1\n' \
  "$ARCH_BOX/touched" > "$ARCH_BOX/notroot/id"
chmod 755 "$ARCH_BOX/notroot/id"
for _run in "fivenines_setup.sh --from-user someone --with-sudoers" "fivenines_setup.sh test-token-arch-170"; do
  _script=${_run%% *}
  cp "$ROOT/$_script" "$ARCH_BOX/run/$_script"
  : > "$ARCH_BOX/touched"
  (
    cd "$ARCH_BOX/run" || exit 99
    # The arguments after the script name are deliberately word-split.
    # shellcheck disable=SC2086
    HOME="$ARCH_BOX" PATH="$ARCH_BOX/notroot:$ARCH_BOX/bin:$PATH" sh "./$_script" ${_run#* } > "$ARCH_BOX/out" 2>&1
  )
  _rc=$?
  check "${_run} run by a user who is not root refuses and touches nothing" \
    "exit=$_rc refused=$(grep -c 'This script must be run as root' "$ARCH_BOX/out") touched=$(tr '\n' ' ' < "$ARCH_BOX/touched")" \
    "exit=1 refused=1 touched="
done

# fivenines_update.sh past its parser: --with-sudoers is recognised among
# words it does not know, and write_sudoers_rules runs, its failure noted but
# never fatal. Both blocks are top-level code, run from the script itself
# (found by their first lines; a block that is no longer found runs nothing,
# and every check below fails).
# Value: protects=the update recognises --with-sudoers among unknown words and calls write_sudoers_rules only then, noting a failure without stopping;
#   fails_when=the --with-sudoers case or the call is dropped, the call ignores the flag, or a failed write stops the update;
#   why_new=the parser check above asserts only the --bogus warning; seam=none;
#   no_claim=what write_sudoers_rules writes (test-sudo-mail, test-distro)
UPD_ARGS=$(sed -n '/^WITH_SUDOERS=0$/,/^done$/p' "$ROOT/fivenines_update.sh")
UPD_CALL=$(sed -n '/^SUDOERS_SKIPPED=0$/,/^fi$/p' "$ROOT/fivenines_update.sh")
# Runs the two blocks with ARGS; write_sudoers_rules returns STATUS.
upd_run() {
  _upd_status=$1
  shift
  (
    # Both are called through the evaluated blocks.
    # shellcheck disable=SC2317,SC2329
    print_warning() { echo "warning: $1"; }
    # shellcheck disable=SC2317,SC2329
    write_sudoers_rules() { echo "write_sudoers_rules called"; return "$_upd_status"; }
    eval "$UPD_ARGS"
    eval "$UPD_CALL"
    echo "with=${WITH_SUDOERS:-unset} skipped=${SUDOERS_SKIPPED:-unset}"
  ) 2>&1 | tr '\n' '|'
}
check "fivenines_update.sh --bogus --with-sudoers: one warning, then the rules are written" \
  "$(upd_run 0 --bogus --with-sudoers)" \
  "warning: Ignoring an argument this script does not take (usage: sudo bash fivenines_update.sh [--with-sudoers] [--no-auto-update])|write_sudoers_rules called|with=1 skipped=0|"
check "fivenines_update.sh --with-sudoers: a failed write is noted, not fatal" \
  "$(upd_run 1 --with-sudoers)" "write_sudoers_rules called|with=1 skipped=1|"
check "fivenines_update.sh without --with-sudoers writes no rule" "$(upd_run 0)" "with=0 skipped=0|"

# Where each step sits: test mode, which ci/test-distro.sh runs, skips every
# service start and stop, so only the scripts' own order shows it.
# Value: protects=the rules are written before the agent (re)starts, --from-user stops and reads the user agent only after every check and removes it only once the service started, and the user update rewrites its control scripts before stopping the agent and never writes start.sh;
#   fails_when=a refactor moves one of these steps, or the update writes start.sh; seam=none;
#   why_new=test mode hides the order from every other test; no_claim=what each step does
# Prints yes when every pattern in $2... is found in file $1, each on a later
# line than the one before.
in_order() {
  _in_file=$1
  shift
  _in_line=0
  for _in_pat in "$@"; do
    _in_found=$(awk -v start="$_in_line" -v pat="$_in_pat" 'NR > start && index($0, pat) { print NR; exit }' "$_in_file")
    if [ -z "$_in_found" ]; then
      echo "no (missing after line $_in_line: $_in_pat)"
      return
    fi
    _in_line=$_in_found
  done
  echo yes
}
# --shell-key and --shell-sudo in the same box: what could not be let in at
# the end is refused before the architecture check, so before anything.
# Value: protects=a second key, --shell-sudo alone and a line that `shell allow` would refuse stop the installer before it changes anything, and an install without these options goes on as before;
#   fails_when=a refusal goes, moves after a step that changes the host, or repeats the line, or a good line is refused or taken for the token;
#   why_new=the loop above splits its words, and a key holds a space; seam=none; no_claim=the point of the key, which `shell allow` alone reads
SHELL_KEY_A="p256:BHHIFAR/gxdoNJdH46zxE55SLU90S0ThX/OsfpE2mg+HSongixBFGgV6r+vfuOQsuDTJx/HmVRCR5sKu+WIV4FA= seb"
# setup_says SHELL WORD...: how it stops, and what it touched.
setup_says() {
  _with=$(command -v "$1") # the box has a stub of that name
  shift
  cp "$ROOT/fivenines_setup.sh" "$ARCH_BOX/run/fivenines_setup.sh"
  : > "$ARCH_BOX/touched"
  (
    cd "$ARCH_BOX/run" || exit 99
    HOME="$ARCH_BOX" PATH="$ARCH_BOX/bin:$PATH" "$_with" ./fivenines_setup.sh "$@" > "$ARCH_BOX/out" 2>&1
  )
  echo "$?|$(grep -o 'Unsupported architecture\|^Usage\|--shell-key takes one key\|--shell-sudo needs --shell-key\|--shell-key takes the line' "$ARCH_BOX/out" | tr '\n' ',')|$(grep -c 'p256:B' "$ARCH_BOX/out")|$(cat "$ARCH_BOX/touched")"
}
for _shell in sh bash; do
  check "fivenines_setup.sh takes one key of the remote shell, in both spellings, with or without sudo ($_shell)" \
    "$(setup_says "$_shell" a-token --shell-key "$SHELL_KEY_A") $(setup_says "$_shell" --shell-sudo "--shell-key=$SHELL_KEY_A" a-token) $(setup_says "$_shell" --from-user someone --shell-key "$SHELL_KEY_A")" \
    "1|Unsupported architecture,|0| 1|Unsupported architecture,|0| 1|Unsupported architecture,|0|"
  check "it refuses a second key, --shell-sudo without a key, a key without its line or without a token ($_shell)" \
    "$(setup_says "$_shell" a-token --shell-key "$SHELL_KEY_A" "--shell-key=$SHELL_KEY_A") $(setup_says "$_shell" a-token --shell-sudo) $(setup_says "$_shell" a-token --shell-key) $(setup_says "$_shell" --shell-key "$SHELL_KEY_A")" \
    "1|--shell-key takes one key,|0| 1|--shell-sudo needs --shell-key,|0| 1|Usage,|0| 1|Usage,|0|"
  _taken=""
  for _line in "" "--shell-sudo" "${SHELL_KEY_A% *}" "${SHELL_KEY_A% *}  seb" "${SHELL_KEY_A% *} Seb" "${SHELL_KEY_A% *} seb x" \
    "${SHELL_KEY_A% *} seb'; id; '" "${SHELL_KEY_A% *} abcdefghijklmnopqrstuvwxy" "p256:AAAA seb" "ssh-ed25519 AAAA seb" "$SHELL_KEY_A
$SHELL_KEY_A"; do
    [ "$(setup_says "$_shell" a-token --shell-key "$_line")" = "1|--shell-key takes the line,|0|" ] || _taken="${_taken}<$_line>"
  done
  check "it refuses a line that the shell's page never shows, and does not repeat it ($_shell)" "$_taken" ""
done

# Where there is no shell, still before anything: the lock is the first thing
# that the installer makes.
# Value: protects=the option is refused on UNRAID and OpenRC with nothing changed, and an install without it goes on there;
#   fails_when=the refusal goes, moves after the lock, or stops an install without a key;
#   why_new=the box above stops before the system is read; seam=detect_system stubbed; no_claim=detect_system
# shellcheck disable=SC2016
sed -n '/^SYSTEM_TYPE=\$(detect_system)$/,/^fi$/p' "$ROOT/fivenines_setup.sh" > "$WORK/shell_system.sh"
_system_says=""
for _case in "unraid 1" "openrc 1" "unknown 1" "systemd 1" "unraid 0" "openrc 0"; do
  _system_says="$_system_says$(
    # Called by the block.
    # shellcheck disable=SC2317,SC2329
    detect_system() { echo "${_case% *}"; }
    # shellcheck disable=SC2317,SC2329
    exit_with_contact() { echo "$1" | grep -c 'needs systemd.*Nothing was changed'; exit 1; }
    # shellcheck disable=SC2317,SC2329
    print_success() { :; }
    SHELL_KEY_COUNT=${_case#* }
    # shellcheck source=/dev/null
    . "$WORK/shell_system.sh"
    echo on
  ) "
done
# The patterns are read as they are written.
# shellcheck disable=SC2016
check "a key of the remote shell is refused without systemd, before the lock is taken" \
  "$_system_says|$(in_order "$ROOT/fivenines_setup.sh" 'SYSTEM_TYPE=$(detect_system)' 'The remote shell needs systemd' 'acquire_setup_lock' 'choose_server')" \
  "1 1 1 on on on |yes"

# The key itself, last. A stand-in for the agent says its words, how it finds
# the lock, and leaves with the status it is told.
# Value: protects=the key is given to the release's own command, whole and as one word, once the installer holds nothing any more, never to a release without the shell, and what stays to do is said with an exit 1;
#   fails_when=the lock is still held (the command refuses under it) or is given back under the updater's first run (which takes it), a release without the shell is called (an older binary takes the words for a start), a refusal ends in 0 or without the command to type;
#   why_new=no other test runs an installer to its end with a key; seam=the program's path; no_claim=what `shell allow` does and asks (ci/remote_shell_real.py)
mkdir -p "$WORK/shell-key/agent" "$WORK/shell-key/release/shell" "$WORK/shell-key/older"
: > "$WORK/shell-key/release/shell/fivenines-shell.socket"
cat > "$WORK/shell-key/agent/fivenines_agent" << 'EOF'
#!/bin/sh
printf 'called'
printf ' [%s]' "$@"
[ -L "$LOCK" ] && printf ' locked'
echo
exit "$LEAVES"
#!/bin/sh
printf 'called'
printf ' [%s]' "$@"
[ -L "$LOCK" ] && printf ' locked'
echo
exit "$LEAVES"
EOF
chmod 755 "$WORK/shell-key/agent/fivenines_agent"
# shellcheck disable=SC2016
{
  echo 'print_error() { echo "error: $1"; }'
  # The updater's first run is at work for one look, and must find the lock.
  echo 'systemctl() { [ -e "$LOCK.seen" ] || { echo ActiveState=activating; : > "$LOCK.seen"; }; }'
  echo 'sleep() { [ -L "$LOCK" ] && echo waits; }'
  # The script asks it one thing: whether there is a sudo.
  echo 'command() { [ -z "${NO_SUDO:-}" ]; }'
  sed -n '/^cleanup_on_exit() {$/,/^}$/p;/^allow_shell_key() {$/,/^}$/p' "$ROOT/fivenines_setup.sh"
  echo 'ln -s "$$" "$SETUP_LOCK" && allow_shell_key'
} | sed "s|/opt/fivenines/|$WORK/shell-key/agent/|g;s|/etc/fivenines_shell/|$WORK/shell-key/etc/|g" > "$WORK/shell-key/run.sh"
mkdir "$WORK/shell-key/etc"
# key_goes SHELL RELEASE STATUS SUDO
key_goes() {
  LOCK="$WORK/shell-key/lock" SETUP_LOCK="$WORK/shell-key/lock" WORK_DIR="" LEAVES="$3" SHELL_SUDO="$4" \
    SHELL_KEY="$SHELL_KEY_A" AGENT_DIR="$WORK/shell-key/$2" "$1" "$WORK/shell-key/run.sh" > "$WORK/shell-key/out" 2>&1
  echo "$?|$(grep -v '^$' "$WORK/shell-key/out" | grep -vFx 'The key of the remote shell:' | sed "s|$WORK/shell-key/agent/|/opt/fivenines/|g" | tr '\n' ';')"
  rm -f "$WORK/shell-key/lock" "$WORK/shell-key/lock.seen"
}
_type="  sudo /opt/fivenines/fivenines_agent shell allow '$SHELL_KEY_A'"
for _shell in sh bash; do
  check "the key goes to \`shell allow\` as one word, the updater's first run waited for, then the lock given back ($_shell)" \
    "$(key_goes "$_shell" release 0 0) $(key_goes "$_shell" release 0 1)" \
    "0|waits;called [shell] [allow] [$SHELL_KEY_A]; 0|waits;called [shell] [allow] [$SHELL_KEY_A] [--sudo];"
  check "a key that is not let in leaves the command to type, and 1 ($_shell)" \
    "$(key_goes "$_shell" release 1 0) $(key_goes "$_shell" release 1 1)" \
    "1|waits;called [shell] [allow] [$SHELL_KEY_A];error: The agent is installed, but the key was not added: see above. To add it, run:;$_type; 1|waits;called [shell] [allow] [$SHELL_KEY_A] [--sudo];error: The agent is installed, but the key was not added: see above. To add it, run:;$_type --sudo;"
  check "on a machine without sudo, the command to type has none ($_shell)" \
    "$(NO_SUDO=1 key_goes "$_shell" release 1 0)" \
    "1|waits;called [shell] [allow] [$SHELL_KEY_A];error: The agent is installed, but the key was not added: see above. To add it, run:;  ${_type#*sudo };"
  # Value: protects=whoever reads the installer's end: a key that is on the machine is never said not to have been added when what comes after it failed;
  #   fails_when=the exit status alone is read, or another key of the file, or one that this one begins, is taken for it;
  #   why_new=the start of the shell comes after the key; seam=the path of the keys; no_claim=what `shell allow` writes (tests/test_shell_people.py)
  printf '%s\n%s\n' "p256:AAAA ada" "$SHELL_KEY_A" > "$WORK/shell-key/etc/authorized_keys"
  _there=$(key_goes "$_shell" release 1 0)
  printf '%s\n' "${SHELL_KEY_A}x" > "$WORK/shell-key/etc/authorized_keys"
  check "a key that is there, and a shell that did not start: said, and where to look ($_shell)" \
    "$_there $(key_goes "$_shell" release 1 0 | grep -c 'the key was not added')" \
    "1|waits;called [shell] [allow] [$SHELL_KEY_A];error: The agent is installed and the key is there, but this did not go to its end: see above. To see where the shell stands, run:;  sudo /opt/fivenines/fivenines_agent shell list; 1"
  rm "$WORK/shell-key/etc/authorized_keys"
  check "a release without the remote shell is never called ($_shell)" \
    "$(key_goes "$_shell" older 0 1)" \
    "1|waits;error: The agent is installed, but this release has no remote shell: the key was not added. Once an update brings it, run:;$_type --sudo;"
done
# Value: protects=whoever pastes the command of a machine that has the agent after the token of a new one: the end says that the key was not added, and the command to run;
#   fails_when=words that nothing is done with are not said, one that is not the shell's is printed (it can be a token), or the command is printed without its quotes or its --sudo;
#   why_new=they were ignored without a word; seam=the loop alone; no_claim=where it is said (the check below)
# shellcheck disable=SC2016
{
  echo 'print_warning() { echo "warning: $1"; }'
  echo 'command() { [ -z "${NO_SUDO:-}" ]; }'
  sed -n '/^is_shell_key() {$/,/^}$/p;/^say_unused_words() {$/,/^}$/p;/^TOKEN=""$/,/^done$/p' "$ROOT/fivenines_setup.sh"
  echo 'echo "$TOKEN,$POSITIONAL_COUNT"; [ "$POSITIONAL_COUNT" -lt 2 ] || say_unused_words'
} > "$WORK/unused.sh"
unused() { AGENT_DIR="$WORK/shell-key/${RELEASE:-release}" "$@" 2>&1 | tr '\n' ';'; }
SHELL_KEY_B="${SHELL_KEY_A% *} ada"
_not_run='warning: The command that follows the token was not run: the key was not added. Run it by itself:;'
for _shell in sh bash; do
  check "the installer says which words it did nothing with, and prints none that can be a token ($_shell)" \
    "$(unused "$_shell" "$WORK/unused.sh" TOKEN --yes) $(unused "$_shell" "$WORK/unused.sh" TOKEN secret again)" \
    "TOKEN,1; TOKEN,3;warning: Only the first word that is no option is used, as the token: 2 more were not.;"
  check "the installer says that the shell's own command, after the token, was not run ($_shell)" \
    "$(unused "$_shell" "$WORK/unused.sh" TOKEN sudo /opt/fivenines/fivenines_agent shell allow "$SHELL_KEY_A") $(NO_SUDO=1 unused "$_shell" "$WORK/unused.sh" TOKEN sudo /opt/fivenines/fivenines_agent shell allow "$SHELL_KEY_A" --sudo)" \
    "TOKEN,6;$_not_run$_type; TOKEN,7;$_not_run  ${_type#*sudo } --sudo;"
  check "of two such commands, the --sudo of the first is never given to the key of the second ($_shell)" \
    "$(unused "$_shell" "$WORK/unused.sh" TOKEN shell allow "$SHELL_KEY_B" --sudo shell allow "$SHELL_KEY_A")" \
    "TOKEN,8;$_not_run$_type;"
  check "a release without the remote shell: the command that follows the token is for later ($_shell)" \
    "$(RELEASE=older unused "$_shell" "$WORK/unused.sh" TOKEN "$SHELL_KEY_A")" \
    "TOKEN,2;warning: The command that follows the token was not run: the key was not added, and this release has no remote shell. Once an update brings it, run:;$_type;"
done
# The patterns are read as they are written.
# shellcheck disable=SC2016
check "the words that nothing was done with are said at the end, before the key" \
  "$(in_order "$ROOT/fivenines_setup.sh" 'Happy monitoring!' 'if [ "$POSITIONAL_COUNT" -gt 1 ]; then' '  say_unused_words' '  allow_shell_key || exit 1')" "yes"
# The patterns are read as they are written.
# shellcheck disable=SC2016
check "the key comes once the agent runs, after all else, and only when it was given" \
  "$(in_order "$ROOT/fivenines_setup.sh" '      setup_systemd' '  remove_user_installation' 'Happy monitoring!' 'rm -f "$0"' 'if [ "$SHELL_KEY_COUNT" = "1" ]; then' '  allow_shell_key || exit 1')|$(grep -c '^ *allow_shell_key' "$ROOT/fivenines_setup.sh")" "yes|2"

# Every script prints its messages as they are: through printf %b, a
# backslash sequence in a path a message names (a directory another account
# chose, read by root) became an escape.
# Value: protects=no message of the installers turns a backslash sequence of a path it names into an escape;
#   fails_when=a print_* helper passes its message through %b again;
#   why_new=every other message here holds no backslash; seam=none; no_claim=the colours
_print_raw=""
for _script in fivenines_setup.sh fivenines_setup_user.sh fivenines_update.sh fivenines_update_user.sh \
  fivenines_uninstall_user.sh fivenines_common.sh; do
  sed -n '/^RED=/p;/^GREEN=/p;/^YELLOW=/p;/^NC=/p;/^print_success()/,/^}/p;/^print_warning()/,/^}/p;/^print_error()/,/^}/p' \
    "$ROOT/$_script" > "$WORK/print.sh"
  for _helper in print_success print_warning print_error; do
    grep -q "^$_helper()" "$WORK/print.sh" || continue
    # The $ are for the child shell.
    # shellcheck disable=SC2016
    _printed=$(sh -c '. "$1"; "$2" "$3"' sh "$WORK/print.sh" "$_helper" 'C:\new\x41\033[2J')
    case "$_printed" in
      *' C:\new\x41\033[2J') ;;
      *) _print_raw="$_print_raw$_script:$_helper " ;;
    esac
  done
done
check "every script prints its messages as they are, backslashes included" "$_print_raw" ""
# And no other printf %b in them takes anything but the colour variables.
check "no script passes anything but its colour variables through printf %b" \
  "$(grep -n "printf '%b" "$ROOT"/fivenines_*.sh | grep "printf '%b\\\\n'" \
    | sed -E 's/\$\{(RED|GREEN|YELLOW|BLUE|NC)\}//g' | grep '\$')" ""
check "fivenines_update.sh writes the sudoers rules before it restarts the agent" \
  "$(in_order "$ROOT/fivenines_update.sh" 'write_sudoers_rules || SUDOERS_SKIPPED=1' 'Restarting fivenines-agent service')" "yes"
check "fivenines_setup.sh --from-user: checks, stop, state, sudoers rules, service, then removal" \
  "$(in_order "$ROOT/fivenines_setup.sh" 'Testing connectivity...' '    if ! stop_user_agent; then' '  import_user_state ||' '  write_sudoers_rules || SUDOERS_SKIPPED=1' '      setup_systemd' '  remove_user_installation')" "yes"
# Value: protects=the setup lock is taken after the checks that touch nothing (a refused host leaves no lock) and before the preflight looks at the destination (#322); --from-system runs the extracted agent before the system installation is touched (#315);
#   fails_when=either call moves or is dropped; seam=none; why_new=new steps; no_claim=what each does
check "fivenines_setup.sh takes its lock after the architecture and verification checks, before the move's preflight" \
  "$(in_order "$ROOT/fivenines_setup.sh" 'select_agent_binary || exit_with_contact' 'verification_preflight "with-startup-files" ||' 'acquire_setup_lock' '  preflight_user_takeover')" "yes"
# Value: protects=a host no service can be set up on is refused before the account, the token and the agent's files are on it;
#   fails_when=the refusal moves behind any of them; why_new=it came last; seam=none; no_claim=which system detect_system sees
# The $ is the script's own text.
# shellcheck disable=SC2016
check "fivenines_setup.sh refuses a system type it has no service for before it changes anything" \
  "$(in_order "$ROOT/fivenines_setup.sh" 'SYSTEM_TYPE=$(detect_system)' 'Unsupported system type: ' 'acquire_setup_lock' 'Creating system user fivenines')" "yes"
check "fivenines_setup_user.sh --from-system runs the extracted agent before it takes over the system installation" \
  "$(in_order "$ROOT/fivenines_setup_user.sh" 'download_agent' '    check_agent_runs' '    take_over_system_install')" "yes"
# Value: protects=fivenines_update.sh and --from-system take the setup lock before they change anything (an update stopped and restarted the agent a move had stopped), --from-system once sudo authenticated; the removal of the user-level installation gets its own bound, given back after; the user update reads the agent it started by its PID and binary, never by a pgrep of the path;
#   fails_when=a lock moves after the first change or is dropped, the removal's bound is not restored, or the post-start check goes back to pgrep;
#   why_new=new; seam=none; no_claim=what each step does
check "fivenines_update.sh takes the setup lock after its checks, before it stops the agent" \
  "$(in_order "$ROOT/fivenines_update.sh" 'verification_preflight "with-startup-files" ||' 'acquire_setup_lock' 'Stopping fivenines-agent service')" "yes"
# The $ are the scripts' own text.
# shellcheck disable=SC2016
check "fivenines_setup_user.sh --from-system takes the setup lock once sudo authenticated, before it reads the system installation" \
  "$(in_order "$ROOT/fivenines_setup_user.sh" '    sudo -v ||' '    acquire_setup_lock' '"$SYSTEM_CONFIG_DIR/TOKEN"; then')" "yes"
# The $ are the scripts' own text.
# shellcheck disable=SC2016
check "--from-user removes the user-level installation under its own bound, and gives the usual one back" \
  "$(in_order "$ROOT/fivenines_setup.sh" '  AS_USER_TIMEOUT=$AS_USER_REMOVAL_TIMEOUT' '    for name in $3; do' '  AS_USER_TIMEOUT=$as_user_bound' 'Removed the user-level installation of')" "yes"
# The $ are the scripts' own text.
# shellcheck disable=SC2016
check "fivenines_update_user.sh reads the agent it started by agent.pid and its binary, never by a pgrep of its path" \
  "$(in_order "$ROOT/fivenines_update_user.sh" 'acquire_user_lock' '  if agent_started; then')|$(grep -c 'pgrep -f "$(agent_pattern' "$ROOT/fivenines_update_user.sh")" "yes|0"
# Value: protects=the user update, and the user updater, SIGKILL, after their
#   60s wait, only a process whose resolved binary is one of this
#   installation's, one directory deep in the layout before the updater or
#   in releases/;
#   fails_when=the check goes back to a case pattern whose * also matches a
#   slash, so an installation nested in this one (or a sibling sharing its
#   prefix) has its agent killed; why_new=Codex's fourth-pass finding;
#   seam=the helper extracted from the script; no_claim=the wait loop itself
#   (test mode skips the stop)
sed -n '/^is_installation_exe() {$/,/^}$/p' "$ROOT/fivenines_update_user.sh" > "$WORK/own_exe.sh"
OWN_EXE=$(
  # shellcheck source=/dev/null
  . "$WORK/own_exe.sh"
  for _p in /opt/agent/fivenines-agent-x/fivenines-agent-x \
    /opt/agent/releases/1.25.0-0123456789ab/fivenines-agent-x/fivenines-agent-x \
    /opt/agent/fivenines-agent-s/n/fivenines-agent-x/fivenines-agent-x \
    /opt/agent/releases/1.25.0-0123456789ab/n/fivenines-agent-x/fivenines-agent-x \
    /opt/agentX/fivenines-agent-x/fivenines-agent-x /opt/agent/other/fivenines-agent-x ""; do
    if is_installation_exe /opt/agent "$_p"; then printf y; else printf n; fi
  done
  if is_installation_exe "" /fivenines-agent-x/fivenines-agent-x; then printf y; else printf n; fi
)
check "fivenines_update_user.sh kills only its own installation's agent binaries" "$OWN_EXE" "yynnnnnn"
# Value: protects=a --from-user that fails takes back what it created: the records are made before each piece, the undo is armed from the preflight until the service runs, and a failed stop arms the rollback (#311, #316); a --from-system whose agent did not start ends in an error once its @reboot line is added (#315);
#   fails_when=a record, an arming or a disarming moves or is dropped (test mode, which CI runs, skips the stop and the service);
#   why_new=the functions are unit-tested, their call sites in the main flow are not; seam=none; no_claim=what each step does
check "fivenines_setup.sh --from-user: undo armed after the preflight, records before what they record, rollback on a failed stop, disarmed once the service runs" \
  "$(in_order "$ROOT/fivenines_setup.sh" '  preflight_user_takeover' '  UNDO_SYSTEM_INSTALL=1' '    CREATED_INSTALL_DIR=1' '    CREATED_CONFIG_DIR=1' '    CREATED_ACCOUNT=1' '      CREATED_GROUP=1' '    useradd --system --user-group --key' 'mkdir -p /etc/fivenines_agent' '    if ! stop_user_agent; then' '      TAKEOVER_ROLLBACK=1' '      exit_with_contact "Could not stop the user-level agent' '    CREATED_SUDOERS=1' '  write_sudoers_rules || SUDOERS_SKIPPED=1' '          CREATED_UNIT=/etc/systemd/system/fivenines-agent.service' '  SERVICE_SET_UP=1' '      setup_systemd' '  UNDO_SYSTEM_INSTALL=0' '  remove_user_installation')" "yes"
# The $ are the literal text searched for.
# shellcheck disable=SC2016
check "fivenines_setup_user.sh --from-system: an agent that did not start fails the run, after its @reboot line" \
  "$(in_order "$ROOT/fivenines_setup_user.sh" '  if ! start_agent; then' '      AGENT_START_FAILED=1' 'add_reboot_entry; then' 'if [ "$FROM_SYSTEM" = "1" ] && [ "$AGENT_START_FAILED" = "1" ]; then' '        exit_with_error "The system installation was removed, but this agent did not start' 'print_final_instructions')" "yes"
check "fivenines_update_user.sh rewrites its control scripts before it stops the agent" \
  "$(in_order "$ROOT/fivenines_update_user.sh" 'print_success "Created refresh.sh"' 'write_control_scripts' 'echo "Stopping agent..."')" "yes"
# Value: protects=an update that refuses its release (a tarball or a service definition that does not verify, an older release) leaves the agent running, every failure after the system update's stop that left the previous agent in place starts it again, and a refused install leaves the existing token as it was;
#   fails_when=the stop moves back ahead of verify_agent_tarball, refuse_older_release or the unit install, a failure after the stop goes back to a bare exit_with_error, or the token is written before the release is accepted;
#   why_new=test mode (every CI run of the installers) skips the stop and the service, so no run sees the order; seam=none; no_claim=what each step does
# The $ are the scripts' own text.
# shellcheck disable=SC2016
check "fivenines_update.sh verifies the tarball, its release and the service definition before it stops the agent" \
  "$(in_order "$ROOT/fivenines_update.sh" 'if ! verify_agent_tarball "$TARBALL_PATH"' 'if ! refuse_older_release "${INSTALL_DIR}/release_version" root' 'install_verified_release_file "fivenines-agent.service"' 'restart_agent_and_exit() {' 'Stopping fivenines-agent service')" "yes"
# shellcheck disable=SC2016
check "fivenines_update.sh starts the agent again on every failure after its stop that left the previous agent in place" \
  "$(in_order "$ROOT/fivenines_update.sh" 'Stopping fivenines-agent service' 'claim_install_dir "$INSTALL_DIR" || restart_agent_and_exit' '1) restart_agent_and_exit' '2) restart_agent_and_exit' '3) restart_agent_and_exit' '*) exit_with_error "The new agent could not be put in place')|$(sed -n '/Stopping fivenines-agent service/,$p' "$ROOT/fivenines_update.sh" | grep -c 'exit_with_error "Failed to extract\|exit_with_error "Agent executable not found\|claim_install_dir "$INSTALL_DIR" || exit_with_error')" "yes|0"
# restart_agent_and_exit itself, outside test mode, with the service commands
# recorded.
# Value: protects=a failure after the update's stop starts the agent again (systemd: daemon-reload, since the unit was replaced before the stop, then start; OpenRC: rc-service start) and says whether it runs;
#   fails_when=the restart is dropped, runs before the reload, uses the wrong init system, or reports the agent running when it is not;
#   why_new=only the call sites were checked; seam=none (systemctl, rc-service and the message helpers are shell functions recording their calls);
#   no_claim=a real systemd or OpenRC
sed -n '/^put_back_previous_definition() {$/,/^}$/p;/^restart_agent_and_exit() {$/,/^}$/p' "$ROOT/fivenines_update.sh" > "$WORK/restart_agent.sh"
sed -n '/^agent_is_running() {$/,/^}$/p' "$ROOT/fivenines_update.sh" >> "$WORK/restart_agent.sh"
# $1 = systemd|openrc, $2 = 0 when the agent then runs; prints the commands
# run and the message's last line.
mkdir -p "$WORK/rabin"
for cmd in systemctl rc-service; do
  cat > "$WORK/rabin/$cmd" << EOS
#!/bin/sh
printf '%s %s;' "$cmd" "\$*" >> "$WORK/rabin.log"
case "\$*" in *is-active*|*status*) exit "\$RUNS" ;; esac
exit 0
EOS
  chmod +x "$WORK/rabin/$cmd"
done
# The run happens in a script of its own, whose PATH finds the stubs first.
cat > "$WORK/restart_agent_run.sh" << EOS
PATH="$WORK/rabin:\$PATH"
print_warning() { printf '%s\\n' "\$1"; }
remove_previous_agent_tree() { printf 'remove_previous_agent_tree;' >> "$WORK/rabin.log"; }
exit_with_error() { printf '|%s' "\$(printf '%s\\n' "\$1" | sed -n '\$p')" >> "$WORK/rabin.log"; exit 1; }
print_error() { printf '|%s' "\$(printf '%s\\n' "\$1" | sed -n '\$p')" >> "$WORK/rabin.log"; }
SYSTEM_TYPE=\$1 FIVENINES_TEST_MODE=""
RUNS=\$2
export RUNS
PREVIOUS_DEFINITION=\${3:-}
SERVICE_DEFINITION=\${4:-}
. "$WORK/restart_agent.sh"
# CLOSED_OUTPUT: the reader of stdout is gone by the time the handler runs
# (a tee the Ctrl-C ended, a dropped ssh session).
[ -n "\${CLOSED_OUTPUT:-}" ] && sleep 1
restart_agent_and_exit "boom"
EOS
# Prints the commands run, then the message's last line.
restart_agent_run() {
  rm -f "$WORK/rabin.log"
  sh "$WORK/restart_agent_run.sh" "$@" > /dev/null
  cat "$WORK/rabin.log"
}
check "after a failure past its stop, the update reloads systemd, starts the agent, says it runs, then removes the previous tree" \
  "$(restart_agent_run systemd 0)" \
  "systemctl daemon-reload;systemctl start fivenines-agent.service;systemctl is-active --quiet fivenines-agent.service;|The agent is running again.remove_previous_agent_tree;"
check "after a failure past its stop, the update says the agent is stopped when systemd could not start it" \
  "$(restart_agent_run systemd 3)" \
  "systemctl daemon-reload;systemctl start fivenines-agent.service;systemctl is-active --quiet fivenines-agent.service;|  systemctl start fivenines-agent    (or: rc-service fivenines-agent start)"
# Value: protects=an agent that did not start again keeps the previous tree, the way back by hand, and the message names it;
#   fails_when=the previous tree is removed before the liveness check, or the stopped message does not name the holder;
#   why_new=the handler removed the holder before checking that the agent runs; seam=stubbed systemctl;
#   no_claim=a real holder
check "an agent that did not start again keeps the previous tree, and the update says where" \
  "$(AGENT_TREE_OLD=/opt/fivenines/.fivenines-old.X restart_agent_run systemd 3)" \
  "systemctl daemon-reload;systemctl start fivenines-agent.service;systemctl is-active --quiet fivenines-agent.service;|The previous agent is kept in /opt/fivenines/.fivenines-old.X."
printf 'previous unit\n' > "$WORK/prev-unit"
printf 'new unit\n' > "$WORK/unit"
check "after a failure past its stop, the update puts the previous service definition back before it starts the agent" \
  "$(restart_agent_run systemd 0 "$WORK/prev-unit" "$WORK/unit")|$(cat "$WORK/unit")|$([ -e "$WORK/unit.fivenines-old" ] && echo left || echo 0)" \
  "systemctl daemon-reload;systemctl start fivenines-agent.service;systemctl is-active --quiet fivenines-agent.service;|The agent is running again.remove_previous_agent_tree;|previous unit|0"
check "after a failure past its stop, the update starts the agent with rc-service under OpenRC" \
  "$(restart_agent_run openrc 0)" \
  "rc-service fivenines-agent start;rc-service fivenines-agent status;|The agent is running again.remove_previous_agent_tree;"
# Value: protects=a handler whose output was closed (tee ended by the Ctrl-C, ssh dropped) still starts the agent: SIGPIPE ignored, nothing printed before the start;
#   fails_when=the handler prints before the start or SIGPIPE is not ignored;
#   why_new=every run above had a live stdout; seam=a pipe whose reader exits at once;
#   no_claim=a real tee or ssh session
check "with its output closed, the update's handler still starts the agent again (systemd)" \
  "$(rm -f "$WORK/rabin.log"; CLOSED_OUTPUT=1 sh "$WORK/restart_agent_run.sh" systemd 0 | true; cat "$WORK/rabin.log")" \
  "systemctl daemon-reload;systemctl start fivenines-agent.service;systemctl is-active --quiet fivenines-agent.service;|The agent is running again.remove_previous_agent_tree;"
check "with its output closed, the update's handler still starts the agent again (OpenRC)" \
  "$(rm -f "$WORK/rabin.log"; CLOSED_OUTPUT=1 sh "$WORK/restart_agent_run.sh" openrc 0 | true; cat "$WORK/rabin.log")" \
  "rc-service fivenines-agent start;rc-service fivenines-agent status;|The agent is running again.remove_previous_agent_tree;"
check "a failed definition restore is said, after the start" \
  "$(rm -f "$WORK/rabin.log"; sh "$WORK/restart_agent_run.sh" systemd 0 "$WORK/missing-prev-unit" "$WORK/unit" 2>/dev/null | sed -n 1p)|$(cat "$WORK/rabin.log")" \
  "Could not put the previous service definition back: the previous agent was started under this release's.|systemctl daemon-reload;systemctl start fivenines-agent.service;systemctl is-active --quiet fivenines-agent.service;|The agent is running again.remove_previous_agent_tree;"
# The account's home of the earliest releases (#404) is left as it is: the
# update never changes it, moves it or removes /home/fivenines.
# Value: protects=an update on a host whose account still has /home/fivenines touches neither the account's home nor its files (a ~/.pgpass the agent reads), so a failure after the stop starts the previous agent from where its definition names it;
#   fails_when=the update runs usermod on the account, moves or removes /home/fivenines, or refuses a host where /opt/fivenines already exists;
#   why_new=#404: the update moved the home before anything was installed; seam=the script's text;
#   no_claim=a real earlier-layout host (ci/test-distro.sh earliest-home)
check "the update never changes, moves or removes the account's earlier home" \
  "$(grep -v '^ *#' "$ROOT/fivenines_update.sh" | grep -c 'usermod -[dm]\|usermod .*-[dm] \|/home/fivenines\|/opt/fivenines already exists')" "0"
# Value: protects=an update interrupted after the stop starts the agent again, a previous service definition it cannot keep stops the update before anything changed, and no signal cuts the tree swap short in the update or the setup;
#   fails_when=the interrupt trap is armed after the stop or never, the release record is written once signals are live again, the definition copy failure is ignored, or the setup's install_agent_tree runs with signals live;
#   why_new=the ordering checks above cover only the failure paths; seam=the scripts' text, in order;
#   no_claim=a delivered signal
# shellcheck disable=SC2016
check "the update keeps a copy of the previous service definition, or stops, before it stops the agent" \
  "$(in_order "$ROOT/fivenines_update.sh" 'cp -P -p "$SERVICE_DEFINITION" "${WORK_DIR}/previous-definition"' '|| exit_with_error "Could not keep a copy of $SERVICE_DEFINITION' 'install_verified_release_file "fivenines-agent.service"' 'Stopping fivenines-agent service')" "yes"
# shellcheck disable=SC2016
check "from before the stop on, an interrupted update starts the agent again; the swap and its release record ignore signals" \
  "$(in_order "$ROOT/fivenines_update.sh" "trap 'restart_agent_and_exit \"The update was interrupted: the previous agent was left in place.\"' INT TERM HUP" 'Stopping fivenines-agent service' 'print_success "Agent stopped"' 'claim_install_dir "$INSTALL_DIR" || restart_agent_and_exit' "trap '' INT TERM HUP" 'install_agent_tree "$TARBALL_PATH"' '  record_release_version "${INSTALL_DIR}/release_version"' '  PREVIOUS_DEFINITION=""' "trap 'restart_agent_and_exit \"The update was interrupted: the new agent is in place.\"' INT TERM HUP" 'print_success "Agent restarted"' 'trap - INT TERM HUP' 'Update Complete')" "yes"
# shellcheck disable=SC2016
check "restart_agent_and_exit runs to the end once a signal called it, SIGPIPE included" \
  "$(sed -n '/^restart_agent_and_exit() {/,/^}/p' "$ROOT/fivenines_update.sh" | sed -n 2,6p | grep -c "trap '' INT TERM HUP PIPE")" "1"
# shellcheck disable=SC2016
check "the update ignores SIGPIPE from before its stop, and starts OpenRC services with it at its default" \
  "$(in_order "$ROOT/fivenines_update.sh" "trap '' PIPE" "trap 'restart_agent_and_exit \"The update was interrupted: the previous agent was left in place.\"' INT TERM HUP" 'Stopping fivenines-agent service')|$(grep -c '(trap - PIPE; exec rc-service fivenines-agent' "$ROOT/fivenines_update.sh")" "yes|3"
# shellcheck disable=SC2016
check "--from-user ignores SIGPIPE for the whole move, and as_user and the OpenRC start give the default back" \
  "$(in_order "$ROOT/fivenines_setup.sh" '  preflight_user_takeover' "  trap 'exit_with_contact \"Interrupted.\"' INT TERM HUP" "  trap '' PIPE")|$(sed -n '/^as_user() {/,/^}/p' "$ROOT/fivenines_setup.sh" | grep -c 'trap - INT TERM HUP PIPE')|$(sed -n '/^setup_openrc() {/,/^}/p' "$ROOT/fivenines_setup.sh" | grep -c '(trap - PIPE; rc-service fivenines-agent restart > /dev/null 2>&1 || exec rc-service fivenines-agent start)')" "yes|1|1"
# Value: protects=the update's path through the updater (#384) keeps #398's rules: the previous definition put back before the updater saves it for a rollback, the updater run with SIGPIPE at its default and the tarball's own version, a failure or an interrupt that starts the agent again, the new agent's trap once it runs;
#   fails_when=the updater is run before the definition is put back, with SIGPIPE ignored, with the manifest's version, or a failure ends the update without starting the agent;
#   why_new=the merge of #398 into #384; seam=the script's text, in order;
#   no_claim=a delivered signal or a real updater (ci/test-distro.sh, ci/test-updater-real.sh)
# shellcheck disable=SC2016
check "the update runs the updater after putting the previous definition back, with SIGPIPE at its default and the tarball's version" \
  "$(in_order "$ROOT/fivenines_update.sh" 'Stopping fivenines-agent service' 'claim_install_dir "$INSTALL_DIR" || restart_agent_and_exit' 'install_updater_files "$TARBALL_PATH"' '  undo_updater_handoff "Could not install the updater' '    put_back_previous_definition' '  if [ -n "${AGENT_RELEASE_VERSION:-}" ]; then' '    set -- "$@" --version "$AGENT_RELEASE_VERSION"' "  trap 'updater_interrupted' INT TERM HUP" '  (trap - PIPE; exec sh /usr/local/libexec/fivenines/fivenines_updater.sh "$@") || UPDATER_END=$?' '    restart_agent_and_exit "The new version was not installed' '  PREVIOUS_DEFINITION=""' "  trap 'restart_agent_and_exit \"The update was interrupted: the new agent is in place.\"' INT TERM HUP" "  trap - INT TERM HUP" '  exit 0')|$(grep -c 'fivenines_updater.sh "$@"' "$ROOT/fivenines_update.sh")|$(grep -c -- '--version "$RELEASE_VERSION"' "$ROOT/fivenines_update.sh" "$ROOT/fivenines_setup.sh" | cut -d: -f2 | tr '\n' ' ')" \
  "yes|1|0 0 "
# shellcheck disable=SC2016
check "the setup runs the updater with SIGPIPE at its default and the tarball's version" \
  "$(in_order "$ROOT/fivenines_setup.sh" '      if [ -n "${AGENT_RELEASE_VERSION:-}" ]; then' '        set -- "$@" --version "$AGENT_RELEASE_VERSION"' '      (trap - PIPE; exec sh /usr/local/libexec/fivenines/fivenines_updater.sh "$@") || updater_end=$?' '        restore_updater_files')|$(grep -c 'fivenines_updater.sh "$@"' "$ROOT/fivenines_setup.sh")" "yes|1"
# Value: protects=an update interrupted while the updater runs starts the updater's units and the agent again, puts no definition back (the updater's to put back) and says how to follow the transaction;
#   fails_when=the handler puts the previous definition back under an open transaction, starts nothing, or prints before starting;
#   why_new=the interrupt trap #398 arms would put the definition back under the updater; seam=systemctl/rc-service stubs as above;
#   no_claim=a real init
sed -n '/^updater_interrupted() {$/,/^}$/p;/^agent_is_running() {$/,/^}$/p' "$ROOT/fivenines_update.sh" > "$WORK/updater_interrupted.sh"
cat > "$WORK/updater_interrupted_run.sh" << EOS
PATH="$WORK/rabin:\$PATH"
start_updater_units() { printf 'start_updater_units;' >> "$WORK/rabin.log"; }
put_back_previous_definition() { printf 'put_back;' >> "$WORK/rabin.log"; }
exit_with_error() { printf '|%s' "\$(printf '%s\\n' "\$1" | sed -n '1p')" >> "$WORK/rabin.log"; exit 1; }
SYSTEM_TYPE=\$1 FIVENINES_TEST_MODE=""
RUNS=\$2
export RUNS
. "$WORK/updater_interrupted.sh"
updater_interrupted
EOS
check "an update interrupted while the updater runs starts the updater's units and the agent, and puts no definition back" \
  "$(rm -f "$WORK/rabin.log"; sh "$WORK/updater_interrupted_run.sh" systemd 3 > /dev/null; cat "$WORK/rabin.log")#$(rm -f "$WORK/rabin.log"; sh "$WORK/updater_interrupted_run.sh" openrc 3 > /dev/null; cat "$WORK/rabin.log")#$(rm -f "$WORK/rabin.log"; sh "$WORK/updater_interrupted_run.sh" systemd 0 > /dev/null; cat "$WORK/rabin.log")" \
  "start_updater_units;systemctl is-active --quiet fivenines-agent.service;systemctl daemon-reload;systemctl start fivenines-agent.service;|The update was interrupted while the updater ran: its next run finishes or rolls back the switch.#start_updater_units;rc-service fivenines-agent status;rc-service fivenines-agent start;|The update was interrupted while the updater ran: its next run finishes or rolls back the switch.#start_updater_units;systemctl is-active --quiet fivenines-agent.service;|The update was interrupted while the updater ran: its next run finishes or rolls back the switch."
# Value: protects=a failure or an interrupt after install_updater_files and before the updater ran puts the replaced updater and the moved single-binary launcher back before the agent is started again (the service would otherwise start no agent);
#   fails_when=the pre-handoff trap or failures go straight to restart_agent_and_exit, or the fallback path keeps the handoff trap;
#   why_new=Codex's merge fix-check (a put-back failure or an interrupt left a single-binary host stopped); seam=the script's text, and the function with its callees stubbed;
#   no_claim=a delivered signal
sed -n '/^undo_updater_handoff() {$/,/^}$/p' "$ROOT/fivenines_update.sh" > "$WORK/undo_handoff.sh"
cat > "$WORK/undo_handoff_run.sh" << EOS
restore_updater_files() { printf 'restore_updater_files;'; }
restore_legacy_launcher() { printf 'restore_legacy_launcher;'; }
restart_agent_and_exit() { printf 'restart:%s' "\$1"; }
. "$WORK/undo_handoff.sh"
undo_updater_handoff boom
EOS
# shellcheck disable=SC2016
check "before the updater runs, a failure or an interrupt puts the updater files and the single binary back first" \
  "$(in_order "$ROOT/fivenines_update.sh" "trap 'undo_updater_handoff \"The update was interrupted: the previous agent was left in place.\"' INT TERM HUP" 'install_updater_files "$TARBALL_PATH"' '  undo_updater_handoff "Could not install the updater' 'if [ "$UPDATER_RC" != "0" ]; then' "  trap 'restart_agent_and_exit \"The update was interrupted: the previous agent was left in place.\"' INT TERM HUP" '      || undo_updater_handoff "Could not put the previous service definition back' "  trap 'updater_interrupted' INT TERM HUP")|$(sh "$WORK/undo_handoff_run.sh")" \
  "yes|restore_updater_files;restore_legacy_launcher;restart:boom"
# Value: protects=the updater's own removals and labels follow #398's rules: remove_tree goes through remove_as_owner (no root rm -rf of a tree another account can change, nor without find; its one rm -rf is the user mode's, the user's own files), restorecon -R only on trees root made, the uninstaller removes no tree by root rm -rf, the updater's OpenRC units start with SIGPIPE at its default;
#   fails_when=remove_tree gets its own root rm -rf back, restorecon -R covers releases/ whole, the uninstaller's rm -rf of /opt/fivenines or the updater's paths comes back;
#   why_new=the merge of #398 into #384; seam=the scripts' text;
#   no_claim=the removals themselves (ci/test-updater.sh, the remove_as_owner checks below)
# shellcheck disable=SC2016
check "the updater removes trees and labels them by #398's rules, and the uninstaller removes no tree by root rm -rf" \
  "$(sed -n '/^remove_tree() {/,/^}/p' "$ROOT/fivenines_updater.sh" | grep -c 'remove_as_owner "$1"')|$(sed -n '/^remove_tree() {/,/^    fi$/p' "$ROOT/fivenines_updater.sh" | sed -n '/USER_MODE" = "1"/,$p' | grep -c 'rm -rf')$(sed -n '/^remove_tree() {/,/^}/p' "$ROOT/fivenines_updater.sh" | grep -c 'rm -rf')|$(grep -c 'restorecon -R "$STATE_DIR" "$RELEASES_DIR"' "$ROOT/fivenines_updater.sh")|$(grep -c 'rm -rf /opt/fivenines\|rm -rf "$updater_path"' "$ROOT/fivenines_uninstall.sh")|$(sed -n '/^start_updater_units() {/,/^}/p' "$COMMON" | grep -c 'trap - PIPE')|$(sed -n '/^restore_agent_labels() {/,/^}/p' "$ROOT/fivenines_setup.sh" | grep -c 'restorecon -Rv "$INSTALL_DIR"')" \
  "1|11|0|0|1|0"
# shellcheck disable=SC2016
check "the update restores the new tree's SELinux labels before an interrupt can start it, and removes the previous tree only after the restart, its interrupt trap gone" \
  "$(in_order "$ROOT/fivenines_update.sh" 'install_agent_tree "$TARBALL_PATH"' '    restorecon -Rv "$AGENT_DIR"' "  trap 'restart_agent_and_exit \"The update was interrupted: the new agent is in place.\"' INT TERM HUP" 'systemctl restart fivenines-agent.service' 'trap - INT TERM HUP' 'remove_previous_agent_tree' 'Update Complete')|$(sed -n '/^install_agent_tree() {/,/^}/p' "$ROOT/fivenines_update.sh" | grep -v '^ *#' | grep -c remove_as_owner)" "yes|0"
# shellcheck disable=SC2016
check "the setup's tree swap and its release record ignore signals, the move's interrupt trap armed again after it" \
  "$(in_order "$ROOT/fivenines_setup.sh" '  ln -sf "$AGENT_EXECUTABLE" /usr/local/bin/fivenines_agent' '  record_release_version "${INSTALL_DIR}/release_version"' 'print_warning "Extracting agent to $INSTALL_DIR..."' "  trap '' INT TERM HUP" '  install_agent_tree "$TARBALL_PATH"' '    record_release_version "${INSTALL_DIR}/release_version"' "    trap 'exit_with_contact \"Interrupted.\"' INT TERM HUP" '    trap - INT TERM HUP' '  case "$tree_rc" in')" "yes"
# The two moves compare the release with the installation they replace too,
# before anything of it is changed.
# shellcheck disable=SC2016
check "--from-user refuses a release older than the user-level installation's, read as the user, before the token is written" \
  "$(in_order "$ROOT/fivenines_setup.sh" 'if ! refuse_older_release "${INSTALL_DIR}/release_version" root' 'if ! USER_RELEASE_OUT=$(as_user '"'"'printf "\\nfivenines-release-begin\\n"' 'exit_with_contact "Could not read the release of the user-level installation' 'release_version_older "$AGENT_RELEASE_VERSION" "$USER_RELEASE"' 'write_system_token "$TOKEN" || exit_with_contact')" "yes"
# Value: protects=the --from-user release read survives what a PAM session module prints to stdout first, and fails closed without both markers;
#   fails_when=the whole output is read as the release again (the downgrade check then skipped), or a missing marker reads as no record;
#   why_new=the ordering check above reads the text only; seam=marked_release on prepared output;
#   no_claim=a real PAM module
sed -n '/^marked_release() {$/,/^}$/p' "$ROOT/fivenines_setup.sh" > "$WORK/marked_release.sh"
# shellcheck source=/dev/null
. "$WORK/marked_release.sh"
_pam="Last failed login: Thu Dec 17 09:00:00 UTC 2026 from 10.0.0.1 on ssh:notty"
check "the user installation's release is read past PAM output, between its markers" \
  "$(marked_release "$(printf '%s\n\nfivenines-release-begin\n1.24.7\r\nfivenines-release-end\n' "$_pam")")" "1.24.7"
check "PAM output without a newline does not hide the begin marker (the script prints one first)" \
  "$(marked_release "$(printf 'There were 3 failed login attempts\nfivenines-release-begin\n1.24.7\nfivenines-release-end\n')")" "1.24.7"
check "no record between the markers reads as none" \
  "$(marked_release "$(printf '%s\nfivenines-release-begin\nfivenines-release-end\n' "$_pam")"; echo "rc=$?")" "rc=0"
check "output without the end marker is refused, never read as no record" \
  "$(marked_release "$(printf 'fivenines-release-begin\n1.24.7\n')" > /dev/null; echo "rc=$?")" "rc=1"
check "output without the begin marker on a line of its own is refused" \
  "$(marked_release "$(printf 'noisefivenines-release-begin\n1.24.7\nfivenines-release-end\n')" > /dev/null; echo "rc=$?")" "rc=1"
check "a second marker block (one printed before the run's own) is refused, never read for the run's" \
  "$(marked_release "$(printf 'fivenines-release-begin\n1.0.0\nfivenines-release-end\n\nfivenines-release-begin\n2.0.0\nfivenines-release-end\n')" > /dev/null; echo "rc=$?")" "rc=1"
check "an end marker before the begin marker is refused" \
  "$(marked_release "$(printf 'fivenines-release-end\nfivenines-release-begin\n2.0.0\n')" > /dev/null; echo "rc=$?")" "rc=1"
# The read as the user, through as_user's control-character filter: a CRLF
# record is still read (the carriage return dropped on the user's side,
# before the filter turns it into ?).
# shellcheck disable=SC2016
sed -n '/USER_RELEASE_OUT=\$(as_user /,/fivenines-release-end/p' "$ROOT/fivenines_setup.sh" \
  | sed "1s/^.*as_user '//;\$s/'.*\$//" > "$WORK/user_release.sh"
mkdir -p "$WORK/user-release"
printf '2.0.0\r\n' > "$WORK/user-release/release_version"
check "a CRLF release record of the user-level installation reads as its release" \
  "$(marked_release "$(sh "$WORK/user_release.sh" "$WORK/user-release" | LC_ALL=C tr '\000-\010\013-\037\177-\377' '?')")" "2.0.0"
# shellcheck disable=SC2016
check "--from-system refuses a release older than the system installation's, before it stops anything" \
  "$(in_order "$ROOT/fivenines_setup_user.sh" 'if [ "$FROM_SYSTEM" = "1" ] && ! refuse_older_release /opt/fivenines/release_version root; then' '    # Remove the old installation only once' 'download_agent' '    save_token "$TOKEN"' '    take_over_system_install')" "yes"
# shellcheck disable=SC2016
check "fivenines_update_user.sh verifies the tarball and its release before it stops the agent" \
  "$(in_order "$ROOT/fivenines_update_user.sh" 'if ! verify_agent_tarball "$TARBALL_PATH"' 'if ! refuse_older_release "$INSTALL_DIR/release_version"' 'echo "Stopping agent..."' '# Backup old version')" "yes"
# shellcheck disable=SC2016
check "fivenines_setup.sh writes the token only once the tarball and its release are accepted" \
  "$(in_order "$ROOT/fivenines_setup.sh" 'if ! verify_agent_tarball "$TARBALL_PATH"' 'if ! refuse_older_release "${INSTALL_DIR}/release_version" root' 'write_system_token "$TOKEN" || exit_with_contact' 'install_agent_tree "$TARBALL_PATH"')|$(grep -c 'write_system_token "\$TOKEN"' "$ROOT/fivenines_setup.sh")" "yes|1"
# In an AND-OR list (|| exit_with_error, || true) set -e would no longer stop
# the update at a control script it failed to write.
check "fivenines_update_user.sh calls write_control_scripts as a plain command, under set -e" \
  "$(grep -cx 'write_control_scripts' "$ROOT/fivenines_update_user.sh")" "1"
# The $INSTALL_DIR in the pattern is the literal text of a redirection.
# shellcheck disable=SC2016
check "fivenines_update_user.sh never writes start.sh" \
  "$(grep -c '> "\$INSTALL_DIR/start.sh"' "$ROOT/fivenines_update_user.sh")" "0"

# ---------------------------------------------------------------------------
# Moving an installation (--from-user, --from-system) and --with-sudoers.
# Also ahead of the openssl gate: they need nothing but sh and base64, plus
# bash, pgrep and ps for the control scripts.
#
# ci/test-distro.sh plays both moves for real but in test mode, which skips
# every agent start and stop, with nothing unusual in either config
# directory; ci/test-sudo-mail.sh runs write_sudoers_rules with root-owned
# tools only. The helpers are run here, from the scripts themselves, on what
# those cannot reach without root: what a move reads, carries and removes,
# which processes the control scripts signal, and which tool paths may get a
# sudoers rule. su, sudo, crontab, pgrep and pkill are stubs on PATH (none is
# a shell builtin), and nothing runs unless each is the one found: the real
# crontab would rewrite this user's own, and the pgrep and pkill stubs pass
# on only a pattern anchored inside this run's scratch directory, so a broken
# pattern can never reach another process.
# ---------------------------------------------------------------------------
MOVE_NAME="move$$x"
MOVE="$WORK/$MOVE_NAME"
MOVE_BIN="$MOVE/bin"
mkdir -p "$MOVE_BIN"
: > "$MOVE/refused"
REAL_PGREP=$(command -v pgrep 2>/dev/null || true)
REAL_PKILL=$(command -v pkill 2>/dev/null || true)
# Every $ below is meant for the stubs, except the paths baked into them.
for _tool in pgrep pkill; do
  if [ "$_tool" = pgrep ]; then _real=$REAL_PGREP; else _real=$REAL_PKILL; fi
  cat > "$MOVE_BIN/$_tool" << EOF
#!/bin/sh
for _last; do :; done
case "\$_last" in
  "^/"*"/${MOVE_NAME}/"*) [ -n "$_real" ] && exec "$_real" "\$@" ;;
esac
echo "$_tool \$_last" >> "$MOVE/refused"
exit 3
EOF
done
# su -s SHELL -c COMMAND USER [ARG...], the way as_user calls it: COMMAND runs
# with sh, as this user, the ARGs as its \$0, \$1... A PAM session module may
# print first (RHEL's pam_lastlog showfailed), so this one does.
cat > "$MOVE_BIN/su" << 'EOF'
#!/bin/sh
while [ $# -gt 0 ]; do
  case "$1" in
    -s) shift 2 ;;
    -c) _cmd=$2; shift 2 ;;
    *) shift; break ;;
  esac
done
echo "There was 1 failed login attempt since the last successful login."
exec /bin/sh -c "$_cmd" "$@"
EOF
# What the command prints goes to the caller AND to sudo-io.log, as sudo's
# I/O log keeps it under "Defaults log_output" (#318). -n is taken, -v
# authenticates, and every command's arguments go to sudo-args.log.
cat > "$MOVE_BIN/sudo" << EOF
#!/bin/sh
while [ "\${1:-}" = -n ]; do shift; done
[ "\${1:-}" = -v ] && exit 0
printf '%s\n' "\$*" >> "$MOVE/sudo-args.log"
echo "We trust you have received the usual lecture from the local System Administrator."
_out=\$(mktemp)
"\$@" > "\$_out"
_rc=\$?
cat "\$_out" >> "$MOVE/sudo-io.log"
cat "\$_out"
rm -f "\$_out"
exit "\$_rc"
EOF
# crontab -l with no crontab fails as BusyBox's does ("No such file or
# directory"), or as cronie's and Vixie cron's with MOVE_CRONTAB_VIXIE set,
# and with MOVE_CRONTAB_FAIL set as a user cron.deny refuses.
cat > "$MOVE_BIN/crontab" << EOF
#!/bin/sh
case "\$1" in
  -l)
    if [ -n "\${MOVE_CRONTAB_FAIL:-}" ]; then
      echo "You (someone) are not allowed to use this program (crontab)" >&2
      exit 1
    fi
    if [ ! -f "$MOVE/crontab" ] && [ -n "\${MOVE_CRONTAB_VIXIE:-}" ]; then
      echo "no crontab for someone" >&2
      exit 1
    fi
    [ -f "$MOVE/crontab" ] || { echo "crontab: can't open 'someone': No such file or directory" >&2; exit 1; }
    cat "$MOVE/crontab"
    ;;
  -) cat > "$MOVE/crontab" ;;
  *) exit 1 ;;
esac
EOF
chmod 755 "$MOVE_BIN/"*
# The stub list is deliberately word-split, and the $ in the inline script is
# meant for the child shell.
# shellcheck disable=SC2016
MOVE_UNSHADOWED=$(PATH="$MOVE_BIN:$PATH" sh -c '
  for _stub in su sudo crontab pgrep pkill; do
    [ "$(command -v "$_stub")" = "$0/$_stub" ] || printf "%s " "$_stub"
  done' "$MOVE_BIN")
PATH="$MOVE_BIN:$PATH" pgrep -f "" > /dev/null 2>&1
_rc=$?
PATH="$MOVE_BIN:$PATH" pkill -f "$MOVE/" > /dev/null 2>&1
_rc="$_rc $?"
check "the move stubs shadow su, sudo, crontab, pgrep and pkill, which refuse an empty or unanchored pattern" \
  "${MOVE_UNSHADOWED}|rc=${_rc}|$(tr '\n' ' ' < "$MOVE/refused")" "|rc=3 3|pgrep  pkill $MOVE/ "
: > "$MOVE/refused"

if [ -n "$MOVE_UNSHADOWED" ]; then
  echo "  (the move helpers are not run: a stub is not the command found)"
else
MOVE_SAVED_PATH=$PATH
PATH="$MOVE_BIN:$PATH"

# Fake agents: a copy of sleep run from <dir>/fivenines-agent-linux-amd64/,
# so its command line starts with that path, as start.sh runs the real agent,
# and /proc/PID/exe resolves into that directory, as the control scripts and
# the moves read it. Not every sleep runs under another name: BusyBox's and
# uutils' (Ubuntu 26.04) are one program that reads its own name. Ubuntu keeps
# GNU's as gnusleep. MOVE_SLEEP stays empty where none does.
MOVE_SLEEP=""
if [ -n "$REAL_PGREP" ] && command -v ps > /dev/null 2>&1 && [ -r /proc/self/exe ]; then
  for _sleep in sleep gnusleep; do
    _sleep=$(command -v "$_sleep" 2> /dev/null) || continue
    rm -f "$MOVE/sleep-copy"
    if cp "$_sleep" "$MOVE/sleep-copy" 2> /dev/null && "$MOVE/sleep-copy" 0 2> /dev/null; then
      MOVE_SLEEP="$MOVE/sleep-copy"
      echo "  (stand-in agent: a copy of $_sleep)"
      break
    fi
  done
fi
# The processes started here, in a file: move_start runs in a $(...), where a
# variable would be lost, and a tail -f left behind never ends.
: > "$MOVE/pids"
# Ends those still running, told by their command line: a PID may be another
# process's by now.
move_stop_all() {
  while read -r _pid; do
    case "$(ps -ww -o args= -p "$_pid" 2> /dev/null)" in
      *"$MOVE/"*) kill "$_pid" 2> /dev/null ;;
    esac
  done < "$MOVE/pids"
}
trap 'move_stop_all; rm -rf "$WORK"' EXIT
# move_start agent DIR [VAR=VALUE]: starts DIR's fake agent, with VAR=VALUE
# in its environment; move_start tail FILE: a tail -f of FILE. Detached (so
# a stopped one is reaped at once); prints its PID once its command line is in
# place. The agent ignores SIGHUP, which refresh.sh sends.
move_start() {
  # The $ in the single-quoted scripts are meant for the child shells.
  # shellcheck disable=SC2016
  if [ "$1" = agent ]; then
    _cmd="$2/fivenines-agent-linux-amd64/fivenines-agent-linux-amd64"
    mkdir -p "$2/fivenines-agent-linux-amd64"
    rm -f "$_cmd"
    cp "$MOVE_SLEEP" "$_cmd"
    chmod 755 "$_cmd"
    _pid=$(env ${3:+"$3"} sh -c 'trap "" HUP; "$0" 300 > /dev/null 2>&1 & echo $!' "$_cmd")
    _cmd="$_cmd 300"
  else
    : > "$2"
    _pid=$(sh -c 'tail -f "$0" > /dev/null 2>&1 & echo $!' "$2")
    _cmd="tail -f $2"
  fi
  _tries=0
  while [ "$(ps -ww -o args= -p "$_pid" 2>/dev/null)" != "$_cmd" ] && [ "$_tries" -lt 10 ]; do
    sleep 1
    _tries=$((_tries + 1))
  done
  echo "$_pid" >> "$MOVE/pids"
  printf '%s' "$_pid"
}
# A PID still running, not a zombie waiting to be reaped.
move_alive() {
  kill -0 "$1" 2> /dev/null && [ "$(ps -o stat= -p "$1" 2>/dev/null | cut -c1)" != "Z" ]
}
# Waits up to 5s for PID $1 to be gone.
move_gone() {
  _tries=0
  while move_alive "$1" && [ "$_tries" -lt 5 ]; do
    sleep 1
    _tries=$((_tries + 1))
  done
  ! move_alive "$1"
}

# --from-system: copy_system_state, as fivenines_setup_user.sh runs it, with
# its own lists of what to carry.
# Value: protects=--from-system carries TOKEN, MACHINE_ID and the journal allowlist byte-exact, owner-only, .env only as the unread .env.system, and nothing else, without any of it crossing sudo's output (#318);
#   fails_when=a carried list changes, the state goes back to sudo's stdout, the root-side read follows a symlink or skips it as absent, an oversized file or an empty TOKEN passes;
#   why_new=test-distro Test 13 copies plain files through a sudo that prints nothing, and never meets a link or an empty TOKEN; seam=none;
#   no_claim=that the reads run as root, or that the system agent was stopped first
sed -n '/^STATE_FILES=/p;/^SYSTEM_ENV_COPY=/p;/^COPIED_STATE_FILES=/p;/^STATE_FILE_MAX=/p
        /^as_root()/,/^}/p;/^copy_system_state()/,/^}/p;/^copy_system_state_files()/,/^}/p' \
  "$ROOT/fivenines_setup_user.sh" | sed "s|/tmp/fivenines-state\.|$MOVE/rs/fivenines-state.|g" > "$MOVE/from_system.sh"
mkdir -p "$MOVE/rs"
# The names in a directory, dot files included, in byte order.
move_names() {
  for _n in "$1"/.[!.]* "$1"/*; do
    if [ -e "$_n" ] || [ -L "$_n" ]; then printf '%s\n' "${_n##*/}"; fi
  done | LC_ALL=C sort | tr '\n' ' '
}
# GNU stat first, BSD stat second.
move_mode() { stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1" 2>/dev/null; }
# A readlink that cannot read another process's exe link, as the kernel
# answers for a process of the user's started under another group (newgrp,
# sg): it shows the link only to a reader with the process's gid too. Its
# own (/proc/self/exe) stays readable, and so does the link of any process
# that runs nothing of this run's: a real agent of this user's on the machine,
# or another run of this script, is read for what it is, so it never changes
# a check's answer.
MOVE_REAL=$(cd "$MOVE" && pwd -P)
mkdir -p "$MOVE/noexebin"
cat > "$MOVE/noexebin/readlink" << EOF
#!/bin/sh
for _arg; do
  case "\$_arg" in
    /proc/self/exe) ;;
    /proc/*/exe)
      case "\$($(command -v readlink) "\$_arg" 2> /dev/null)" in
        "$MOVE_REAL"/*) exit 1 ;;
      esac ;;
  esac
done
exec $(command -v readlink) "\$@"
EOF
chmod 755 "$MOVE/noexebin/readlink"
# And a tr that cannot read another process's environment, as the kernel
# answers for such a process too: this run's processes only, as above.
mkdir -p "$MOVE/noenvbin"
cat > "$MOVE/noenvbin/tr" << EOF
#!/bin/sh
_in=\$($(command -v readlink) /proc/\$\$/fd/0 2> /dev/null)
case "\$_in" in
  /proc/self/*) ;;
  /proc/*/environ)
    case "\$($(command -v readlink) "\${_in%/environ}/exe" 2> /dev/null)" in
      "$MOVE_REAL"/*) exit 1 ;;
    esac ;;
esac
exec $(command -v tr) "\$@"
EOF
chmod 755 "$MOVE/noenvbin/tr"
mkdir -p "$MOVE/growbin"
# A wc that reads the user's MACHINE_ID, and the system's, as 1 byte long: a
# file that grew past STATE_FILE_MAX once its size was read. Every other
# file, a copy included, is counted for real.
cat > "$MOVE/growbin/wc" << EOF
#!/bin/sh
case "\$(readlink /proc/\$\$/fd/0)" in
  "$MOVE/iuc/MACHINE_ID" | "$MOVE/sys/MACHINE_ID") echo 1; exit 0 ;;
esac
exec $(command -v wc) "\$@"
EOF
chmod 755 "$MOVE/growbin/wc"
# Runs copy_system_state from $MOVE/sys into an empty $MOVE/cfg, with
# STATE_FILE_MAX $1 when given (and with $2 grown, MACHINE_ID growing once
# its size was read), and prints its status.
from_system_copy() {
  rm -rf "$MOVE/cfg" "$MOVE/stage"
  mkdir -p "$MOVE/cfg" "$MOVE/stage"
  : > "$MOVE/sudo-io.log"
  : > "$MOVE/sudo-args.log"
  (
    # shellcheck source=/dev/null
    . "$MOVE/from_system.sh"
    SYSTEM_CONFIG_DIR="$MOVE/sys"
    CONFIG_DIR="$MOVE/cfg"
    WORK_DIR="$MOVE/stage"
    if [ -n "${1:-}" ]; then STATE_FILE_MAX=$1; fi
    # The growing wc, for this run only.
    # shellcheck disable=SC2030,SC2031
    if [ "${2:-}" = grown ]; then PATH="$MOVE/growbin:$PATH"; fi
    copy_system_state > "$MOVE/out" 2>&1
  )
  echo "$?"
}
mkdir -p "$MOVE/sys"
printf 'per-host-token-0001' > "$MOVE/sys/TOKEN"
printf '0b5e2d5c-6f1a-4c3e-9d2b-7a8f1e4c5d6a\n' > "$MOVE/sys/MACHINE_ID"
printf 'nginx\n*.timer\n' > "$MOVE/sys/journal_units.allow"
printf 'API_URL=https://api.example.invalid\n' > "$MOVE/sys/.env"
printf '{"sha256:ab":true}' > "$MOVE/sys/image_inventory_done"
printf '{}' > "$MOVE/sys/sudo_refusals"
_rc=$(from_system_copy)
_differ=""
_modes=""
for _f in TOKEN MACHINE_ID journal_units.allow .env:.env.system; do
  cmp -s "$MOVE/sys/${_f%%:*}" "$MOVE/cfg/${_f##*:}" || _differ="${_differ}${_f} "
  _modes="${_modes}$(move_mode "$MOVE/cfg/${_f##*:}") "
done
check "--from-system carries the identity and the allowlist, .env only as .env.system, and nothing else" \
  "rc=$_rc|$(move_names "$MOVE/cfg")" \
  "rc=0|.env.system MACHINE_ID TOKEN journal_units.allow "
check "--from-system carries each file byte for byte, whatever sudo printed" "$_differ" ""
check "--from-system writes each file owner-only" "$_modes" "600 600 600 600 "
check "--from-system says why .env was not carried as .env" "$(grep -c 'which the agent does not read' "$MOVE/out")" "1"
# Root writes, and hands over, each copy in a directory it made itself, never
# by name in this user's work directory, where a link planted between two of
# root's steps (by any process of the user's) chose what root wrote or
# chowned; that directory is gone once the copy is done.
# Value: protects=no root write or chown of --from-system names a path in the user's directories, and root's own directory for the copies is removed;
#   fails_when=root copies straight into the user's work directory again, or the stage is left behind;
#   why_new=the checks above look only at what lands; seam=sudo logs every command it runs (the stub runs it as this user);
#   no_claim=that root made the directory (mktemp -d as root, 0711)
check "--from-system makes root copy into a directory of its own, never into the user's, and removes it" \
  "$(grep -c "$MOVE/stage" "$MOVE/sudo-args.log")|$(grep -c "$MOVE/rs/fivenines-state" "$MOVE/sudo-args.log" | grep -c '^[1-9]')|$(move_names "$MOVE/rs")" "0|1|"
check "--from-system carries no state through sudo's output, which sudo's I/O log keeps (#318)" \
  "$(grep -c -e 'per-host-token-0001' -e "$(printf 'per-host-token-0001' | base64)" -e 'API_URL' "$MOVE/sudo-io.log")" "0"
# A file larger than any state file stops the move before it is copied.
check "--from-system stops at a state file larger than STATE_FILE_MAX, and carries nothing" \
  "$(from_system_copy 30)|$(grep -c 'MACHINE_ID is larger than any agent state file' "$MOVE/out")|$(move_names "$MOVE/cfg")" \
  "1|1|"
# Value: protects=root refuses a system state file grown past STATE_FILE_MAX since its size was read, as too large, and keeps no copy of it;
#   fails_when=root's copy loses its check after head -c (an unbounded cp reads the whole file, and the copy is then refused only as unreadable), or keeps the copy;
#   why_new=the check above refuses a file at its size check; seam=a wc on PATH that reads the system's MACHINE_ID as 1 byte;
#   no_claim=a real concurrent writer
check "--from-system stops at a state file grown past STATE_FILE_MAX since its size was read, and copies none of it" \
  "$(from_system_copy 30 grown)|$(grep -c 'MACHINE_ID is larger than any agent state file' "$MOVE/out")|$(move_names "$MOVE/cfg")|$([ -e "$MOVE/stage/system_state/MACHINE_ID" ] && echo copied)|$(move_names "$MOVE/rs")" \
  "1|1|||"

mv "$MOVE/sys/journal_units.allow" "$MOVE/allow.real"
printf 'not the allowlist\n' > "$MOVE/elsewhere"
ln -s "$MOVE/elsewhere" "$MOVE/sys/journal_units.allow"
check "--from-system stops at a symlinked allowlist, and carries nothing" \
  "$(from_system_copy)|$(grep -c 'journal_units.allow is not a regular file' "$MOVE/out")|$(move_names "$MOVE/cfg")" \
  "1|1|"
rm -f "$MOVE/sys/journal_units.allow"
mv "$MOVE/allow.real" "$MOVE/sys/journal_units.allow"

: > "$MOVE/sys/TOKEN"
check "--from-system stops at an empty TOKEN, and carries nothing" \
  "$(from_system_copy)|$(grep -c 'TOKEN is empty' "$MOVE/out")|$(move_names "$MOVE/cfg")" \
  "1|1|"

# A transfer cut short (su killed mid-way, or a read that failed) has no end
# marker: it must not decode as a shorter file. decode_state is
# fivenines_setup.sh's (--from-user, through su).
sed -n '/^decode_state()/,/^}/p' "$ROOT/fivenines_setup.sh" > "$MOVE/decode.sh"
printf 'fivenines-state-begin\n%s\n' "$(printf 'per-host-token-0001' | base64)" > "$MOVE/cut.b64"
(
  # shellcheck source=/dev/null
  . "$MOVE/decode.sh"
  decode_state "$MOVE/cut.b64" "$MOVE/cut.out"
)
check "decode_state refuses a transfer with no end marker" "$?" "1"
# Output printed before the data with no newline: the begin marker is not on
# a line of its own, and the file must not decode as an empty one.
printf 'Last login: somewhere%s\n%s\nfivenines-state-end\n' 'fivenines-state-begin' \
  "$(printf 'per-host-token-0001' | base64)" > "$MOVE/nobegin.b64"
(
  # shellcheck source=/dev/null
  . "$MOVE/decode.sh"
  decode_state "$MOVE/nobegin.b64" "$MOVE/nobegin.out"
)
check "decode_state refuses a transfer whose begin marker is not on a line of its own" "$?" "1"

# --from-system: take_over_system_install, when the release's uninstaller
# leaves the system TOKEN behind (it failed half-way), and when it removes it.
# Value: protects=a --from-system whose uninstaller leaves the system TOKEN takes back every file it copied, so one identity never lives in two places;
#   fails_when=the TOKEN-gone check after the uninstaller is dropped, or abort_system_takeover stops removing what was copied;
#   why_new=test-distro Test 13 only runs the real uninstaller, which removes the TOKEN; seam=none;
#   no_claim=the stop and restart of the system agent (skipped in test mode), or an interrupted move
sed -n '/^STATE_FILES=/p;/^SYSTEM_ENV_COPY=/p;/^COPIED_STATE_FILES=/p;/^STATE_FILE_MAX=/p
        /^exit_with_error()/,/^}/p;/^as_root()/,/^}/p;/^shell_quote()/,/^}/p;/^reboot_line()/,/^}/p;/^reboot_advice()/,/^}/p
        /^copy_system_state()/,/^}/p;/^copy_system_state_files()/,/^}/p;/^restart_system_agent()/,/^}/p
        /^abort_system_takeover()/,/^}/p;/^take_over_system_install()/,/^}/p;/^remote_shell_is_open()/,/^}/p' \
  "$ROOT/fivenines_setup_user.sh" | sed "s|/tmp/fivenines-state\.|$MOVE/rs/fivenines-state.|g;s|/run/systemd/system|$MOVE/ts-booted|g" > "$MOVE/takeover.sh"
# Runs take_over_system_install, in test mode, with $1 as the body of the
# release's uninstaller, and prints its status.
from_system_takeover() {
  rm -rf "$MOVE/cfg" "$MOVE/stage"
  mkdir -p "$MOVE/cfg" "$MOVE/stage"
  printf '%s\n' "$1" > "$MOVE/stage/fivenines_uninstall.sh"
  (
    # shellcheck source=/dev/null
    . "$MOVE/takeover.sh"
    FIVENINES_TEST_MODE=1
    SYSTEM_CONFIG_DIR="$MOVE/sys"
    CONFIG_DIR="$MOVE/cfg"
    WORK_DIR="$MOVE/stage"
    INSTALL_DIR="$MOVE/inst"
    # This subshell's PID, for an uninstaller that interrupts the move.
    MOVE_RUNNER=$(sh -c 'echo "$PPID"')
    export MOVE_RUNNER
    take_over_system_install > "$MOVE/out" 2>&1
  )
  echo "$?"
}
printf 'per-host-token-0001' > "$MOVE/sys/TOKEN"
check "--from-system takes back what it copied when the uninstaller leaves the system TOKEN" \
  "$(from_system_takeover 'echo pretend uninstall')|$(grep -c 'did not remove the system installation' "$MOVE/out")|$(move_names "$MOVE/cfg")|$(cat "$MOVE/sys/TOKEN")|$(grep -c 'put back as it was' "$MOVE/out")" \
  "1|1||per-host-token-0001|1"
# What --from-system tells the user to add to the crontab when it cannot: the
# @reboot line, or, for a path a crontab line cannot carry (a %), to start it
# from a script of their own.
# Value: protects=the advice --from-system prints ends every failure message with a line that works, or says why there is none;
#   fails_when=reboot_advice prints a line for a path cron would cut at its %, or loses its fallback;
#   why_new=no test read the advice; seam=none; no_claim=the messages built around it
reboot_advice_for() {
  (
    # shellcheck source=/dev/null
    . "$MOVE/takeover.sh"
    INSTALL_DIR=$1
    reboot_advice
  )
}
check "--from-system advises the @reboot line, or a script of the user's own for a path with a %" \
  "$(reboot_advice_for /home/u/agent)#$(reboot_advice_for '/home/u/50%agent')" \
  "add this line to your crontab (crontab -e): @reboot /home/u/agent/start.sh#start /home/u/50%agent/start.sh at boot from a script of your own (its path holds a % or a new line, which a crontab line cannot carry)"
check "--from-system keeps what it copied once the uninstaller removed the system TOKEN" \
  "$(from_system_takeover "rm -f '$MOVE/sys/TOKEN'")|$(cat "$MOVE/cfg/TOKEN" 2>/dev/null)" \
  "0|per-host-token-0001"
# Interrupted once the uninstaller removed the system TOKEN: the copy is then
# the agent's only identity, and must stay (it was deleted before).
# Value: protects=an interrupted --from-system never deletes the copy once the system TOKEN is gone, and says how to start the agent;
#   fails_when=abort_system_takeover takes the copy back without checking that the system TOKEN still exists;
#   why_new=the checks above end without a signal; seam=none; no_claim=a signal during the system agent's stop (ignored there)
printf 'per-host-token-0001' > "$MOVE/sys/TOKEN"
# The $ are for the uninstaller's shell.
# shellcheck disable=SC2016
check "--from-system interrupted after the uninstaller keeps the only identity, and says how to start it" \
  "$(from_system_takeover "rm -f '$MOVE/sys/TOKEN'; kill -INT \"\$MOVE_RUNNER\"")|$(cat "$MOVE/cfg/TOKEN" 2>/dev/null)|$(grep -c "the agent's identity is now in" "$MOVE/out")" \
  "1|per-host-token-0001|1"

# A systemctl that logs each call, fails a stop when MOVE_STOP_FAILS is set,
# and interrupts the move during a stop when MOVE_STOP_SIGNAL is set. A stop
# logs whether $MOVE/etc still holds a TOKEN. is-enabled and is-active answer
# no when MOVE_DISABLED and MOVE_INACTIVE are set, and is-active too once a
# stop succeeded (svc.stopped, removed by each run), printing the state as
# systemctl does without --quiet; show -p ActiveState prints it as
# ActiveState=... With MOVE_ISACTIVE_BROKEN set (a systemctl that cannot
# reach systemd) both print nothing and fail -- except is-active under
# MOVE_SYSTEMD219, which says "unknown" for a bus error as for a unit it no
# longer has loaded, as systemd 219 does; their calls are not logged. rc-service logs its calls too; a stop fails with
# MOVE_STOP_FAILS, and status answers 3 once a stop succeeded.
# An id that answers MOVE_FIVENINES_UID for the fivenines account, which this
# host need not have.
mkdir -p "$MOVE/svcbin"
cat > "$MOVE/svcbin/systemctl" << EOF
#!/bin/sh
case "\$1" in
  list-units)
    case "\${MOVE_SESSION:-}" in
      silent) exit 1 ;;
      after) [ -e "$MOVE/svc.stopped" ] || exit 0 ;;
      before) ;;
      *) exit 0 ;;
    esac
    echo "fivenines-shell@0-12-0.service loaded active running A session"
    exit ;;
  is-enabled) [ -z "\${MOVE_DISABLED:-}" ]; exit ;;
  is-active)
    if [ -n "\${MOVE_ISACTIVE_BROKEN:-}" ]; then
      [ -n "\${MOVE_SYSTEMD219:-}" ] && [ "\$2" != --quiet ] && echo unknown
      exit 1
    fi
    if [ -z "\${MOVE_INACTIVE:-}" ] && [ ! -e "$MOVE/svc.stopped" ]; then
      [ "\$2" = --quiet ] || echo active
      exit 0
    fi
    if [ "\$2" != --quiet ]; then
      if [ -n "\${MOVE_SYSTEMD219:-}" ]; then echo unknown; else echo inactive; fi
    fi
    exit 3
    ;;
  show)
    [ -n "\${MOVE_ISACTIVE_BROKEN:-}" ] && exit 1
    if [ -z "\${MOVE_INACTIVE:-}" ] && [ ! -e "$MOVE/svc.stopped" ]; then
      echo ActiveState=active
    else
      echo ActiveState=inactive
    fi
    exit 0
    ;;
esac
_t=""
[ -e "$MOVE/etc/TOKEN" ] && _t=" with TOKEN"
echo "systemctl \$*\$_t" >> "$MOVE/svc.log"
if [ "\$1" = stop ]; then
  [ -n "\${MOVE_STOP_SIGNAL:-}" ] && kill -INT "\$MOVE_RUNNER"
  [ -z "\${MOVE_STOP_FAILS:-}" ] || exit 1
  : > "$MOVE/svc.stopped"
fi
EOF
cat > "$MOVE/svcbin/rc-service" << EOF
#!/bin/sh
echo "rc-service \$*" >> "$MOVE/svc.log"
case "\$2" in
  stop)
    [ -z "\${MOVE_STOP_FAILS:-}" ] || exit 1
    : > "$MOVE/svc.stopped"
    ;;
  status) [ -e "$MOVE/svc.stopped" ] && exit 3 ;;
esac
exit 0
EOF
printf '#!/bin/sh\necho "rc-update $*" >> "%s"\n' "$MOVE/svc.log" > "$MOVE/svcbin/rc-update"
chmod 755 "$MOVE/svcbin/rc-service" "$MOVE/svcbin/rc-update"
cat > "$MOVE/svcbin/id" << EOF
#!/bin/sh
if [ "\$*" = "-u fivenines" ]; then
  [ -n "\${MOVE_FIVENINES_UID:-}" ] || exit 1
  echo "\$MOVE_FIVENINES_UID"
  exit 0
fi
exec $(command -v id) "\$@"
EOF
chmod 755 "$MOVE/svcbin/systemctl" "$MOVE/svcbin/id"

# --from-system outside test mode: the system agent's stop, with the unit and
# the agent's path moved into the scratch directory.
# Value: protects=a --from-system whose system agent stop fails moves nothing, and a signal during that stop neither cuts the move nor leaves the agent stopped with nothing armed;
#   fails_when=a failed stop goes on to copy the identity, or take_over_system_install stops ignoring INT/TERM/HUP during the stop;
#   why_new=every other run of the move is in test mode, which skips the stop; seam=/etc/systemd/system and ^/opt/fivenines/ are rewritten to the scratch directory;
#   no_claim=the OpenRC branch, a real systemd, or the restart after an abort
sed "s|/etc/systemd/system/|$MOVE/units/|g;s|\"^/opt/fivenines/\"|\"^$MOVE/opt/\"|g" \
  "$MOVE/takeover.sh" > "$MOVE/takeover_stop.sh"
# Runs take_over_system_install outside test mode; $1 is fail, signal or
# nothing, for the stop, or after, for a TERM once it returned, or disabled
# or inactive, for the service's state before the move; $2 is the
# uninstaller's body (default: it removes the TOKEN and the unit); $3 the uid
# id answers for the fivenines account (default: none). Prints its status.
from_system_stop() {
  rm -rf "$MOVE/cfg" "$MOVE/stage" "$MOVE/units" "$MOVE/ts-booted"
  mkdir -p "$MOVE/cfg" "$MOVE/stage" "$MOVE/units"
  : > "$MOVE/svc.log"
  rm -f "$MOVE/svc.stopped"
  : > "$MOVE/units/fivenines-agent.service"
  printf 'per-host-token-0001' > "$MOVE/sys/TOKEN"
  _uninstaller="rm -f '$MOVE/sys/TOKEN' '$MOVE/units/fivenines-agent.service'"
  if [ -n "${2:-}" ]; then _uninstaller=$2; fi
  printf '%s\n' "$_uninstaller" > "$MOVE/stage/fivenines_uninstall.sh"
  (
    # shellcheck source=/dev/null
    . "$MOVE/takeover_stop.sh"
    unset FIVENINES_TEST_MODE
    case "$1" in
      fail) MOVE_STOP_FAILS=1 && export MOVE_STOP_FAILS ;;
      signal) MOVE_STOP_SIGNAL=1 && export MOVE_STOP_SIGNAL ;;
      disabled) MOVE_DISABLED=1 && export MOVE_DISABLED ;;
      inactive) MOVE_INACTIVE=1 && export MOVE_INACTIVE ;;
      session-*) MOVE_SESSION=${1#session-} && export MOVE_SESSION && mkdir "$MOVE/ts-booted" && : > "$MOVE/units/fivenines-shell@.service" ;;
      no-shell) MOVE_SESSION=silent && export MOVE_SESSION && mkdir "$MOVE/ts-booted" ;;
    esac
    MOVE_FIVENINES_UID=${3:-}
    export MOVE_FIVENINES_UID
    SYSTEM_CONFIG_DIR="$MOVE/sys"
    CONFIG_DIR="$MOVE/cfg"
    WORK_DIR="$MOVE/stage"
    INSTALL_DIR="$MOVE/inst"
    # The systemctl stub, for this run only.
    # shellcheck disable=SC2030,SC2031
    PATH="$MOVE/svcbin:$PATH"
    MOVE_RUNNER=$(sh -c 'echo "$PPID"')
    export MOVE_RUNNER
    take_over_system_install > "$MOVE/out" 2>&1
    if [ "$1" = after ]; then
      kill -TERM "$MOVE_RUNNER"
      echo "survived" >> "$MOVE/out"
    fi
  )
  echo "$?"
}
check "--from-system moves nothing when the system agent's stop fails" \
  "$(from_system_stop fail)|$(grep -c 'Could not stop the system agent: nothing was moved' "$MOVE/out")|$(move_names "$MOVE/cfg")|$(cat "$MOVE/sys/TOKEN" 2>/dev/null)|$(tr '\n' '|' < "$MOVE/svc.log")" \
  "1|1||per-host-token-0001|systemctl stop fivenines-agent.service|"
# Value: protects=a session of the remote shell that opened while --from-system downloaded is never ended by the move, nor one that opened right before the agent stopped, nor any when systemd does not answer;
#   fails_when=the check is made at the start alone, comes after the uninstaller, or takes no answer for no session;
#   why_new=the check was made once, before the download; seam=systemctl stubbed; no_claim=a real session
check "--from-system stops nothing when a session of the remote shell opened during the download" \
  "$(from_system_stop session-before)|$(grep -c 'A session of the remote shell is open' "$MOVE/out")|$(move_names "$MOVE/cfg")|$(cat "$MOVE/sys/TOKEN" 2>/dev/null)|$(tr '\n' '|' < "$MOVE/svc.log")" \
  "1|1||per-host-token-0001|"
check "--from-system stops nothing when systemd does not say whether a session is open" \
  "$(from_system_stop session-silent)|$(grep -c 'or systemd does not say' "$MOVE/out")|$(move_names "$MOVE/cfg")|$(cat "$MOVE/sys/TOKEN" 2>/dev/null)|$(tr '\n' '|' < "$MOVE/svc.log")" \
  "1|1||per-host-token-0001|"
check "--from-system puts the system agent back when a session opened right before it stopped" \
  "$(from_system_stop session-after)|$(grep -c 'A session of the remote shell opened meanwhile' "$MOVE/out")|$(move_names "$MOVE/cfg")|$(cat "$MOVE/sys/TOKEN" 2>/dev/null)|$(tr '\n' '|' < "$MOVE/svc.log")" \
  "1|1||per-host-token-0001|systemctl stop fivenines-agent.service|systemctl enable fivenines-agent.service|systemctl start fivenines-agent.service|"
# Value: protects=a machine that never had the shell moves as before when systemd does not answer, without a word of the shell;
#   fails_when=no answer counts for a session without the shell's units; why_new=the shell's own check asks systemd; seam=systemctl stubbed; no_claim=a real systemd
check "--from-system moves a machine that never had the shell when systemd does not answer" \
  "$(from_system_stop no-shell)|$(cat "$MOVE/cfg/TOKEN" 2>/dev/null)|$(test -e "$MOVE/sys/TOKEN" && echo kept)|$(grep -ci 'remote shell' "$MOVE/out")|$(tr '\n' '|' < "$MOVE/svc.log")" \
  "0|per-host-token-0001||0|systemctl stop fivenines-agent.service|"
check "--from-system ignores a signal during the system agent's stop, and completes the move" \
  "$(from_system_stop signal)|$(cat "$MOVE/cfg/TOKEN" 2>/dev/null)|$(test -e "$MOVE/sys/TOKEN" && echo kept)|$(tr '\n' '|' < "$MOVE/svc.log")" \
  "0|per-host-token-0001||systemctl stop fivenines-agent.service|"
# Value: protects=once the system installation is gone, a signal cannot cut the start of the moved agent or its @reboot line, nor print a message saying to start it a second time;
#   fails_when=take_over_system_install returns with the abort trap still armed;
#   why_new=the checks above signal before the uninstaller ran; seam=none; no_claim=start_agent itself (skipped here)
check "--from-system ignores a signal once the system installation is gone" \
  "$(from_system_stop after)|$(grep -c '^survived$' "$MOVE/out")|$(grep -c 'Stopped after' "$MOVE/out")" "0|1|0"
# Value: protects=an uninstaller that removed the unit but not the TOKEN leaves the copy taken back and a warning that the system agent was not started again, which says to re-run the move, never to remove the system installation (it holds the only TOKEN left);
#   fails_when=restart_system_agent goes back to an if/elif that succeeds when neither service definition exists, or its advice names the uninstaller;
#   why_new=the other checks keep the unit or remove both; seam=as above; no_claim=the OpenRC branch
# Value: protects=an undone --from-system enables the system agent again before starting it (the uninstaller disables it before it removes the TOKEN);
#   fails_when=restart_system_agent only starts the service;
#   why_new=the other checks run in test mode, or stop before the restart; seam=as above; no_claim=the OpenRC branch
check "--from-system enables and starts the system agent again when its TOKEN stays" \
  "$(from_system_stop "" "echo pretend uninstall")|$(grep -c 'did not remove the system installation' "$MOVE/out")|$(tr '\n' '|' < "$MOVE/svc.log")" \
  "1|1|systemctl stop fivenines-agent.service|systemctl enable fivenines-agent.service|systemctl start fivenines-agent.service|"
# Value: protects=an undone --from-system enables the system agent again only if it was enabled, and starts it only if it ran (#325);
#   fails_when=restart_system_agent enables or starts unconditionally again, or the state is no longer read before the stop;
#   why_new=the check above has the service enabled and running; seam=as above; no_claim=the OpenRC branch
check "--from-system leaves a system agent the operator had disabled disabled when the move is undone" \
  "$(from_system_stop disabled "echo pretend uninstall")|$(tr '\n' '|' < "$MOVE/svc.log")" \
  "1|systemctl stop fivenines-agent.service|systemctl start fivenines-agent.service|"
check "--from-system leaves a system agent that was not running stopped when the move is undone, and says so" \
  "$(from_system_stop inactive "echo pretend uninstall")|$(tr '\n' '|' < "$MOVE/svc.log")|$(grep -c 'was not running before the move' "$MOVE/out")" \
  "1|systemctl stop fivenines-agent.service|systemctl enable fivenines-agent.service||1"
check "--from-system says the system agent is not started again once its unit is gone" \
  "$(from_system_stop "" "rm -f '$MOVE/units/fivenines-agent.service'")|$(grep 'its service definition is gone' "$MOVE/out" | grep -c 'Re-run --from-system')|$(grep 'its service definition is gone' "$MOVE/out" | grep -c 'uninstall')|$(move_names "$MOVE/cfg")|$(cat "$MOVE/sys/TOKEN")" \
  "1|1|0||per-host-token-0001"
# A process left under /opt/fivenines/ once the system installation is gone:
# the system agent's (its account's uid, recorded before the uninstaller)
# keeps this one from starting; any other user's is not the system agent
# (#306). A test cannot start a process of another uid, so id answers this
# user's uid, or another, for the fivenines account.
# Value: protects=--from-system takes only a process of the fivenines account under /opt/fivenines/ for a surviving system agent;
#   fails_when=the check goes back to any process whose command line starts with the path;
#   why_new=no other check leaves a process there; seam=id stubbed for the fivenines account, /opt/fivenines rewritten;
#   no_claim=a real second user, or that the uninstaller kills the system agent
if [ -n "$MOVE_SLEEP" ]; then
  GROUP=stand-in
  MOVE_LEFT=$(move_start agent "$MOVE/opt")
  check "--from-system completes beside a process under /opt/fivenines/ that is not the system agent's account's" \
    "$(from_system_stop "" "" 4242424)|$(grep -c 'The system agent still runs' "$MOVE/out")" "0|0"
  check "--from-system does not start beside a process of the system agent's account under /opt/fivenines/" \
    "$(from_system_stop "" "" "$(id -u)")|$(grep -c 'The system agent still runs' "$MOVE/out")" "1|1"
  kill "$MOVE_LEFT" 2> /dev/null
  GROUP=""
fi
rm -rf "$MOVE/units"

# --from-system: the extracted agent must run as this user before anything of
# the system installation is touched (#315), and the agent start.sh started
# is the one recorded in agent.pid running this installation's binary.
# Value: protects=--from-system never removes the system installation for an agent that cannot run here (a noexec home), and a run whose agent did not start is not reported as a success;
#   fails_when=check_agent_runs is dropped or stops failing on an exec error, or agent_started goes back to a pgrep of the path;
#   why_new=test-distro runs the move in test mode, which never starts the agent; seam=a script and a copy of sleep stand for the binary;
#   no_claim=a real noexec mount
sed -n '/^USER_INSTALL_FILES=/p;/^exit_with_error()/,/^}/p;/^first_missing_dir()/,/^}/p;/^remove_made_dirs()/,/^}/p
        /^check_agent_runs()/,/^}/p;/^agent_started()/,/^}/p;/^release_user_lock()/,/^}/p;/^updater_made()/,/^}/p' \
  "$ROOT/fivenines_setup_user.sh" > "$MOVE/agent_runs.sh"
AR_DIR="$MOVE/arinst"
mkdir -p "$AR_DIR/fivenines-agent-linux-amd64"
# start.sh runs current, the link to the release (here the layout before
# the user updater's).
ln -s "$AR_DIR/fivenines-agent-linux-amd64/fivenines-agent-linux-amd64" "$AR_DIR/current"
# Prints check_agent_runs's status and whether it said why, for the
# installation in $1 (default AR_DIR) and its config directory ($AR_CFG, or
# $1.cfg); $2 and $3, when given, are the topmost directories this run made
# for each.
agent_runs() {
  (
    # shellcheck source=/dev/null
    . "$MOVE/agent_runs.sh"
    INSTALL_DIR="${1:-$AR_DIR}"
    CONFIG_DIR="${AR_CFG:-${1:-$AR_DIR}.cfg}"
    CREATED_USER_INSTALL_TOP=${2:-}
    CREATED_USER_CONFIG_TOP=${3:-}
    BINARY_NAME=fivenines-agent-linux-amd64
    check_agent_runs > "$MOVE/out" 2>&1
  )
  printf '%s|%s' "$?" "$(grep -c 'does not run as' "$MOVE/out")"
}
printf '#!/bin/sh\nexit 0\n' > "$AR_DIR/fivenines-agent-linux-amd64/fivenines-agent-linux-amd64"
chmod 755 "$AR_DIR/fivenines-agent-linux-amd64/fivenines-agent-linux-amd64"
check "--from-system goes on when the extracted agent runs" "$(agent_runs)" "0|0"
chmod 644 "$AR_DIR/fivenines-agent-linux-amd64/fivenines-agent-linux-amd64"
check "--from-system stops, before the system installation, when the extracted agent cannot run" "$(agent_runs)" "1|1"
# And takes back what it wrote of an installation that cannot run here: the
# agent and the control scripts, and the directories it made, once empty;
# a file of the user's stays, and so does its directory.
# Value: protects=a --from-system stopped by an agent that cannot run leaves no installation behind that cannot run;
#   fails_when=check_agent_runs stops removing the agent or the control scripts, or removes a directory it did not make or a file it did not write;
#   why_new=the check above looks only at the refusal; seam=a non-executable script stands for the binary;
#   no_claim=a real noexec mount
rm -rf "$MOVE/arbase" "$MOVE/armade-cfg" "$MOVE/arkeep" "$MOVE/arkeep.cfg" "$MOVE/arshared"
# Made under an empty directory that was there before (arbase): the chain
# stops at the topmost one this run made. Its config directory elsewhere,
# made before: only the install chain can take armade away.
mkdir -p "$MOVE/arbase" "$MOVE/armade-cfg" "$MOVE/arkeep.cfg" "$MOVE/arshared/cfg"
for _ar in "$MOVE/arbase/armade/sub/inst" "$MOVE/arkeep" "$MOVE/arshared/inst"; do
  mkdir -p "$_ar/fivenines-agent-linux-amd64"
  : > "$_ar/fivenines-agent-linux-amd64/fivenines-agent-linux-amd64"
  ln -s "$_ar/fivenines-agent-linux-amd64/fivenines-agent-linux-amd64" "$_ar/current"
  mkdir -p "$_ar/releases/1.25.0-0123456789ab" "$_ar/updater"
  : > "$_ar/releases/.fivenines-updater"
  : > "$_ar/updater/.fivenines-updater"
  for _f in start.sh stop.sh status.sh logs.sh refresh.sh fivenines_updater.sh updater.conf; do : > "$_ar/$_f"; done
  ln -s /nowhere "$_ar/current.fivenines-back"
done
# Only a link of that name is the updater's.
rm "$MOVE/arkeep/current.fivenines-back"
: > "$MOVE/arkeep/current.fivenines-back"
: > "$MOVE/arkeep/notes.txt"
: > "$MOVE/arkeep/agent.log"
check "--from-system takes back the installation it wrote when its agent cannot run, and only that" \
  "$(AR_CFG="$MOVE/armade-cfg" agent_runs "$MOVE/arbase/armade/sub/inst" "$MOVE/arbase/armade")|$([ -e "$MOVE/arbase/armade" ] && echo made)$([ -d "$MOVE/arbase" ] && echo base)$([ -d "$MOVE/armade-cfg" ] && echo cfg)|$(agent_runs "$MOVE/arkeep")|$(move_names "$MOVE/arkeep")|$([ -d "$MOVE/arkeep.cfg" ] && echo cfg)" \
  "1|1|basecfg|1|1|agent.log current.fivenines-back notes.txt |cfg"
# Both directories made under one parent this run made too: it goes once
# both are gone, whichever is removed first.
check "--from-system takes back a parent it made for both directories" \
  "$(AR_CFG="$MOVE/arshared/cfg" agent_runs "$MOVE/arshared/inst" "$MOVE/arshared" "$MOVE/arshared/cfg")|$([ -e "$MOVE/arshared" ] && echo shared)" \
  "1|1|"
if [ -n "$MOVE_SLEEP" ]; then
  GROUP=stand-in
  # Prints agent_started's status.
  agent_started_status() {
    (
      # shellcheck source=/dev/null
      . "$MOVE/agent_runs.sh"
      INSTALL_DIR="$AR_DIR"
      BINARY_NAME=fivenines-agent-linux-amd64
      agent_started
    )
    echo "$?"
  }
  MOVE_AR=$(move_start agent "$AR_DIR")
  # The refusal above took back what the run wrote, current included.
  ln -sf "$AR_DIR/fivenines-agent-linux-amd64/fivenines-agent-linux-amd64" "$AR_DIR/current"
  printf '%s\n' "$MOVE_AR" > "$AR_DIR/agent.pid"
  check "the agent start.sh recorded counts as started while it runs this installation's binary" "$(agent_started_status)" "0"
  MOVE_AR_TAIL=$(move_start tail "$MOVE/ar.log")
  printf '%s\n' "$MOVE_AR_TAIL" > "$AR_DIR/agent.pid"
  check "a recorded PID that runs another binary is no agent started" "$(agent_started_status)" "1"
  kill "$MOVE_AR" "$MOVE_AR_TAIL" 2> /dev/null
  move_gone "$MOVE_AR"
  printf '%s\n' "$MOVE_AR" > "$AR_DIR/agent.pid"
  check "an agent that exited is no agent started" "$(agent_started_status)" "1"
  GROUP=""
fi

# fivenines_setup.sh's lock (#322), with /run and /etc rewritten to scratch
# directories.
# Value: protects=two runs of fivenines_setup.sh never overlap: a held lock refuses a second run, a dead run's lock is taken over, and a run releases its own lock (and work directory) on exit;
#   fails_when=the lock stops being atomic, a live holder is overridden, a dead one's lock blocks for good, or the EXIT trap no longer releases it;
#   why_new=new lock; seam=paths rewritten; no_claim=a reused PID (the message says how to remove the lock)
sed -n '/^exit_with_contact()/,/^}/p;/^cleanup_on_exit()/,/^}/p;/^setup_lock_script()/,/^}/p;/^acquire_setup_lock()/,/^}/p' \
  "$ROOT/fivenines_setup.sh" \
  | sed "s|/run|$MOVE/lockrun|g;s|/etc/fivenines_setup.lock|$MOVE/locketc/fivenines_setup.lock|g" > "$MOVE/lock.sh"
mkdir -p "$MOVE/lockrun" "$MOVE/locketc"
MOVE_LOCK="$MOVE/lockrun/fivenines_setup.lock"
# Takes the lock in a subshell with a work directory, and prints its status,
# what the lock pointed to while held, and whether the work directory and the
# lock are left once it exited.
lock_run() {
  mkdir -p "$MOVE/lockwork"
  (
    # shellcheck source=/dev/null
    . "$MOVE/lock.sh"
    WORK_DIR="$MOVE/lockwork"
    acquire_setup_lock > "$MOVE/out" 2>&1
    readlink "$MOVE_LOCK" > "$MOVE/lockheld"
  )
  printf '%s|%s|%s|%s' "$?" "$([ "$(cat "$MOVE/lockheld" 2>/dev/null)" = "$$" ] && echo ours)" \
    "$([ -e "$MOVE/lockwork" ] && echo work)" "$([ -L "$MOVE_LOCK" ] && readlink "$MOVE_LOCK")"
}
rm -f "$MOVE_LOCK" "$MOVE/lockheld"
check "fivenines_setup.sh takes a free lock, and releases it and its work directory on exit" "$(lock_run)" "0|ours||"
rm -f "$MOVE/lockheld"
sh -c 'exit 0' &
_dead=$!
wait "$_dead"
ln -s "$_dead" "$MOVE_LOCK"
check "fivenines_setup.sh takes over a lock its holder left when it died" "$(lock_run)" "0|ours||"
rm -f "$MOVE/lockheld"
# A live holder: this test itself.
ln -s "$$" "$MOVE_LOCK"
_held=$(lock_run)
check "fivenines_setup.sh refuses while another run holds the lock, and leaves it" \
  "$_held|$(grep -c "Another fivenines installer holds $MOVE_LOCK (PID $$)" "$MOVE/out")" "1||work|$$|1"
rm -rf "$MOVE_LOCK" "$MOVE/lockwork"
# Two runs that find the same dead holder: the takeover is made under its own
# link, so while one run holds it the other takes nothing over -- it used to
# remove the lock the first had just taken, and both ran.
# Value: protects=a stale lock is taken over by one run only, and a takeover in progress is never undone by a second run;
#   fails_when=the takeover goes back to a bare rm -f, or ignores the .takeover link;
#   why_new=the checks above have one run at a time; seam=paths rewritten, the other run's takeover link made by hand;
#   no_claim=the interleaving itself (the re-check under the takeover link is read, not raced)
ln -s "$_dead" "$MOVE_LOCK"
ln -s "$$" "$MOVE_LOCK.takeover"
_held=$(lock_run)
check "fivenines_setup.sh takes over no stale lock while another run's takeover is in progress" \
  "$_held|$(readlink "$MOVE_LOCK.takeover")" "1||work|$_dead|$$"
rm -rf "$MOVE_LOCK" "$MOVE_LOCK.takeover" "$MOVE/lockwork"
# A directory at the lock's path would take the link inside it (ln -s DIR),
# and every run believe it held the lock: refused, nothing made inside.
# Value: protects=a directory at the lock's path never lets two runs believe they hold the lock;
#   fails_when=both the directory check before ln and the read-back after it are dropped (either alone refuses it);
#   why_new=the lock's path was a link or nothing in every check above; seam=paths rewritten;
#   no_claim=a directory that appears between the check and ln (the read-back covers it, like the case below)
mkdir -p "$MOVE_LOCK"
_held=$(lock_run)
check "fivenines_setup.sh refuses a directory at the lock's path, and makes nothing inside it" \
  "$_held|$(grep -c "Could not take the setup lock $MOVE_LOCK: it could not be made" "$MOVE/out")|$(move_names "$MOVE_LOCK")" "1||work||1|"
rm -rf "$MOVE_LOCK" "$MOVE/lockwork"
# A symbolic link to a directory there passes the directory check (it is a
# link), and ln makes its link inside the directory: only the read-back
# after ln sees that, removes it, and refuses.
# Value: protects=a link to a directory at the lock's path never lets a run believe it holds the lock, and leaves nothing in that directory;
#   fails_when=the read-back after ln, or its removal of the link made inside, is dropped;
#   why_new=the directory check above refuses a plain directory before ln; seam=paths rewritten;
#   no_claim=the race it also covers
mkdir -p "$MOVE/locktarget"
ln -s "$MOVE/locktarget" "$MOVE_LOCK"
_held=$(lock_run)
check "fivenines_setup.sh refuses a link to a directory at the lock's path, and leaves nothing in that directory" \
  "$_held|$(grep -c "Could not take the setup lock $MOVE_LOCK: it could not be made" "$MOVE/out")|$(move_names "$MOVE/locktarget")" "1||work|$MOVE/locktarget|1|"
rm -rf "$MOVE_LOCK" "$MOVE/locktarget" "$MOVE/lockwork"
# A lock that cannot be made at all (not root, a read-only /run) is said as
# such, not as a run that holds it.
# Value: protects=a lock that cannot be made is never reported as one another installer holds;
#   fails_when=the two refusals share one message again;
#   why_new=the checks above can always make the lock; seam=the lock's directory made read-only;
#   no_claim=a real read-only /run
if [ "$(id -u)" != "0" ]; then
  GROUP=not-root
  chmod 555 "$MOVE/lockrun"
  _held=$(lock_run)
  chmod 755 "$MOVE/lockrun"
  check "fivenines_setup.sh says when it cannot make the lock at all" \
    "$_held|$(grep -c "Could not take the setup lock $MOVE_LOCK: it could not be made" "$MOVE/out")|$(grep -c 'Another fivenines installer holds' "$MOVE/out")" "1||work||1|0"
  rm -rf "$MOVE/lockwork"
  GROUP=""
fi
# fivenines_setup_user.sh --from-system takes the same lock through sudo,
# and releases it through sudo -n on exit, only while it is still its own.
# Value: protects=--from-system and fivenines_setup.sh never run at once, and --from-system releases the lock it took;
#   fails_when=--from-system stops taking the lock, takes it as the user, or leaves it behind;
#   why_new=the lock was fivenines_setup.sh's alone; seam=sudo is the stub (it runs as this user), paths rewritten;
#   no_claim=that sudo runs it as root
sed -n '/^exit_with_error()/,/^}/p;/^as_root()/,/^}/p;/^cleanup_on_exit()/,/^}/p;/^setup_lock_script()/,/^}/p;/^acquire_setup_lock()/,/^}/p;/^release_user_lock()/,/^}/p' \
  "$ROOT/fivenines_setup_user.sh" \
  | sed "s|/run|$MOVE/lockrun|g;s|/etc/fivenines_setup.lock|$MOVE/locketc/fivenines_setup.lock|g" > "$MOVE/lock_user.sh"
lock_user_run() {
  : > "$MOVE/sudo-args.log"
  rm -f "$MOVE/lockheld"
  (
    # shellcheck source=/dev/null
    . "$MOVE/lock_user.sh"
    WORK_DIR=""
    ROOT_STAGE=""
    SETUP_LOCK=""
    # The sudo stub, for this run only.
    # shellcheck disable=SC2030,SC2031
    PATH="$MOVE_BIN:$PATH"
    acquire_setup_lock > "$MOVE/out" 2>&1
    readlink "$MOVE_LOCK" > "$MOVE/lockheld"
  ) 2> "$MOVE/lock_user.err"
  # The $1 is the release command's own text.
  # shellcheck disable=SC2016
  printf '%s|%s|%s|%s' "$?" "$([ -s "$MOVE/lockheld" ] && echo held)" \
    "$([ -L "$MOVE_LOCK" ] && readlink "$MOVE_LOCK")" "$(grep -cF '&& rm -f "$1"' "$MOVE/sudo-args.log")"
}
rm -f "$MOVE_LOCK" "$MOVE/lockheld"
check "fivenines_setup_user.sh takes the setup lock through sudo, and releases it through sudo on exit" "$(lock_user_run)" "0|held||1"
# The run's exit calls release_user_lock too: a function the extraction leaves
# out only wrote "command not found" in the log, and every check passed.
check "fivenines_setup_user.sh exits without a word once the setup lock is released" "$(cat "$MOVE/lock_user.err")" ""
ln -s "$$" "$MOVE_LOCK"
check "fivenines_setup_user.sh refuses while another run holds the setup lock, and leaves it" \
  "$(lock_user_run)|$(grep -c 'Another fivenines installer holds' "$MOVE/out")" "1||$$|0|1"
rm -f "$MOVE_LOCK"
# A sudo that will not run the lock's script: said as such.
mkdir -p "$MOVE/nosudobin"
printf '#!/bin/sh\nexit 1\n' > "$MOVE/nosudobin/sudo"
chmod 755 "$MOVE/nosudobin/sudo"
_held=$(MOVE_BIN="$MOVE/nosudobin" lock_user_run)
check "fivenines_setup_user.sh says when sudo did not run the setup lock" \
  "$_held|$(grep -c 'sudo did not run it' "$MOVE/out")|$(grep -c 'Another fivenines installer holds' "$MOVE/out")" "1|||0|1|0"

# --from-system preflight: an installation, or any state file, already in
# this user's directories is refused before anything changes.
# Value: protects=--from-system never overwrites a user-level start.sh or state file, nor deletes one when it is undone;
#   fails_when=the preflight goes back to checking only CONFIG_DIR/TOKEN, or refuses the start.sh an undone move left for this config directory;
#   why_new=no test ran the preflight's refusals; seam=none; no_claim=the sudo and verification steps after them
sed -n '/^STATE_FILES=/p;/^SYSTEM_ENV_COPY=/p;/^exit_with_error()/,/^}/p;/^preflight_system_takeover()/,/^}/p' \
  "$ROOT/fivenines_setup_user.sh" > "$MOVE/presys.sh"
# Runs the preflight with FILE ($1, under the install or config directory)
# holding the line $2, and prints its status, whether it refused FILE, and
# whether it went on to sudo (a stub that fails).
from_system_preflight() {
  rm -rf "$MOVE/pinst" "$MOVE/pcfg"
  mkdir -p "$MOVE/pinst" "$MOVE/pcfg"
  printf '%s\n' "${2:-}" > "$MOVE/$1"
  (
    # shellcheck source=/dev/null
    . "$MOVE/presys.sh"
    # Called by the preflight once its refusals passed.
    # shellcheck disable=SC2317,SC2329
    sudo() { return 1; }
    INSTALL_DIR="$MOVE/pinst"
    CONFIG_DIR="$MOVE/pcfg"
    preflight_system_takeover > "$MOVE/out" 2>&1
  )
  printf '%s|%s|%s' "$?" "$(grep -c "$MOVE/$1 exists" "$MOVE/out")" "$(grep -c 'sudo did not authenticate' "$MOVE/out")"
}
if [ "$(id -u)" != "0" ]; then
  GROUP=not-root
  check "--from-system refuses a start.sh for another config directory" \
    "$(from_system_preflight pinst/start.sh 'export CONFIG_DIR="/elsewhere"')" "1|1|0"
  check "--from-system goes on over the start.sh an undone move left" \
    "$(from_system_preflight pinst/start.sh "export CONFIG_DIR=\"$MOVE/pcfg\"")" "1|0|1"
  check "--from-system refuses a MACHINE_ID already in its config directory" \
    "$(from_system_preflight pcfg/MACHINE_ID)" "1|1|0"
  check "--from-system refuses a .env.system already in its config directory" \
    "$(from_system_preflight pcfg/.env.system)" "1|1|0"
  GROUP=""
fi

# Value: protects=--from-system, whose uninstaller takes the remote shell off, is refused under an open session with nothing changed, says before it starts that the shell goes, and says not a word on a machine that never had it;
#   fails_when=the check goes on under a session, is dropped from the preflight or comes after the first change;
#   why_new=the shell's removal is new; seam=systemctl stubbed, the system paths rewritten; no_claim=a real session
sed -n '/^RED=/p;/^YELLOW=/p;/^NC=/p;/^exit_with_error()/,/^}/p;/^print_error()/,/^}/p;/^print_warning()/,/^}/p;/^remote_shell_is_open()/,/^}/p;/^check_remote_shell()/,/^}/p' "$ROOT/fivenines_setup_user.sh" \
  | sed "s|/run/systemd/system|$MOVE/fs-booted|g;s|/etc/|$MOVE/fs-etc/|g" > "$MOVE/remoteshell.sh"
from_system_shell() {
  rm -rf "$MOVE/fs-booted" "$MOVE/fs-etc"
  mkdir -p "$MOVE/fs-booted" "$MOVE/fs-etc"
  case "$1" in
    never | never-silent) ;;
    list) mkdir "$MOVE/fs-etc/fivenines_shell" && : > "$MOVE/fs-etc/fivenines_shell/accounts" ;;
    *) mkdir -p "$MOVE/fs-etc/fivenines_shell" "$MOVE/fs-etc/systemd/system" && : > "$MOVE/fs-etc/fivenines_shell/machine_key" && : > "$MOVE/fs-etc/systemd/system/fivenines-shell.socket" ;;
  esac
  (
    # shellcheck source=/dev/null
    . "$MOVE/remoteshell.sh"
    # Called by the check, from the sourced file.
    # shellcheck disable=SC2317,SC2329
    systemctl() { [ "$_shell" != open ] || echo "fivenines-shell@0-12-0.service loaded active running A session"; case "$_shell" in *silent) return 1 ;; esac; }
    _shell=$1
    check_remote_shell > "$MOVE/out" 2>&1
  )
  printf '%s|%s|%s' "$?" "$(grep -c 'A session of the remote shell is open' "$MOVE/out")" "$(grep -c 'has no remote shell' "$MOVE/out")"
}
check "--from-system refuses while a session of the remote shell is open" "$(from_system_shell open)" "1|1|0"
check "--from-system refuses when systemd does not say whether a session is open" "$(from_system_shell silent)" "1|1|0"
check "--from-system says that the remote shell goes with the system installation" "$(from_system_shell closed)" "0|0|1"
check "--from-system says nothing of a remote shell the machine never had" "$(from_system_shell never)|$(cat "$MOVE/out")" "0|0|0|"
check "--from-system goes on when systemd does not say, on a machine that never had the shell" "$(from_system_shell never-silent)|$(cat "$MOVE/out")" "0|0|0|"
check "--from-system says nothing of a remote shell that an uninstall took off, its list left" "$(from_system_shell list)" "0|0|0"
check "--from-system looks for an open session before it changes anything" \
  "$(in_order "$ROOT/fivenines_setup_user.sh" 'preflight_system_takeover() {' '    acquire_setup_lock' '    check_remote_shell' 'take_over_system_install() {')" "yes"

# --from-user: rollback_user_takeover outside test mode, as exit_with_contact
# runs it when the import or the service failed, signalled again during the
# service stop.
# Value: protects=a failed --from-user removes only the files it installed, before it stops and disables the service, then starts the user-level agent again, even when signalled meanwhile;
#   fails_when=the rollback deletes a state file it did not install, stops the service before removing what it installed, stops ignoring INT/TERM/HUP, or no longer restarts the user-level agent;
#   why_new=the harness and test-distro roll back only in test mode, which skips the service and the restart; seam=/etc/fivenines_agent, /opt/fivenines, /etc/sudoers.d/fivenines and /etc/group are rewritten to the scratch directory;
#   no_claim=the OpenRC branch, a real systemd, or that the restart runs as the user (su is a stub)
sed -n '/^STATE_FILES=/p;/^AS_USER_TIMEOUT=/p;/^as_user()/,/^}/p;/^OWN_AGENTS_FN=/,/^'"'"'$/p
        /^undo_system_install()/,/^}/p;/^rollback_user_takeover()/,/^}/p;/^remove_as_owner()/,/^}/p' \
  "$ROOT/fivenines_setup.sh" \
  | sed "s|/etc/fivenines_agent|$MOVE/etc|g;s|/opt/fivenines|$MOVE/rbopt|g;s|/etc/sudoers.d/fivenines|$MOVE/rbsudoers|g;s|/etc/group|$MOVE/rbgroup|g;s|/etc/init.d/fivenines-agent|$MOVE/rbinit|g;s|/run/systemd/system|$MOVE/rbbooted|g
       s|/usr/local/libexec/fivenines|$MOVE/rblibexec|g;s|/var/lib/fivenines-updater|$MOVE/rbstate|g
       s|/etc/fivenines_updater.conf|$MOVE/rbuconf|g;s|/etc/systemd/system/fivenines-agent-updater|$MOVE/rbunits-updater|g" \
  > "$MOVE/rollback.sh"
mkdir -p "$MOVE/rbinst" "$MOVE/acctbin"
printf '#!/bin/sh\necho start.sh >> %s\n' "'$MOVE/svc.log'" > "$MOVE/rbinst/start.sh"
chmod 755 "$MOVE/rbinst/start.sh"
# userdel and groupdel log their calls and succeed; the group file then loses
# its line.
for _tool in userdel groupdel; do
  printf '#!/bin/sh\necho "%s $*" >> "%s"\n' "$_tool" "$MOVE/svc.log" > "$MOVE/acctbin/$_tool"
done
printf 'sed -i "/^fivenines:/d" "%s"\n' "$MOVE/rbgroup" >> "$MOVE/acctbin/groupdel"
# setpriv and chroot as BusyBox's applets (neither offers the option
# remove_as_owner needs): what the account owns is removed through the su
# stub, never by the real setpriv, which this test's user cannot run.
for _tool in setpriv chroot; do
  printf '#!/bin/sh
exit 0
' > "$MOVE/acctbin/$_tool"
done
chmod 755 "$MOVE/acctbin/"*
# Runs rollback_user_takeover outside test mode, signalled during the service
# stop; $1 is how far the move went (imported: state files installed and the
# service set up; created: also what undo_system_install takes back; stopping:
# only the user-level agent stopped).
rollback_run() {
  rm -rf "${MOVE:?}/etc" "$MOVE/rbopt" "$MOVE/rbsudoers" "$MOVE/rbunit"
  mkdir -p "$MOVE/etc" "$MOVE/rbopt"
  for _f in TOKEN MACHINE_ID last_capture_id .env; do
    printf '%s\n' "$_f" > "$MOVE/etc/$_f"
  done
  : > "$MOVE/rbsudoers"
  : > "$MOVE/rbunit"
  printf 'root:x:0:\nfivenines:x:999:\n' > "$MOVE/rbgroup"
  : > "$MOVE/svc.log"
  rm -f "$MOVE/svc.stopped" "$MOVE/rbinit"
  # Booted with systemd, but for notbooted.
  rm -rf "$MOVE/rbbooted"
  [ "$1" = notbooted ] || mkdir -p "$MOVE/rbbooted"
  (
    # shellcheck source=/dev/null
    . "$MOVE/rollback.sh"
    unset FIVENINES_TEST_MODE
    MOVE_STOP_SIGNAL=1
    export MOVE_STOP_SIGNAL
    SYSTEM_TYPE=systemd
    case "$1" in
      openrc-*) SYSTEM_TYPE=openrc ;;
    esac
    # The init script landed, for the OpenRC branch.
    if [ "$1" = openrc-stuck ]; then : > "$MOVE/rbinit"; fi
    FROM_USER_NAME=alice
    USER_INSTALL_DIR="$MOVE/rbinst"
    IMPORTED_STATE_FILES=""
    SERVICE_SET_UP=0
    UNDO_SYSTEM_INSTALL=0
    CREATED_UNIT=""
    CREATED_SUDOERS=0
    CREATED_CONFIG_DIR=0
    CREATED_INSTALL_DIR=0
    CREATED_ACCOUNT=0
    CREATED_GROUP=0
    CREATED_UPDATER=""
    case "$1" in
      imported | created | stuck | broken | unloaded | broken219 | notbooted | openrc-*)
        IMPORTED_STATE_FILES=" TOKEN MACHINE_ID"
        SERVICE_SET_UP=1
        ;;
    esac
    case "$1" in
      stuck | broken | broken219 | notbooted | openrc-*)
        MOVE_STOP_FAILS=1
        export MOVE_STOP_FAILS
        ;;
    esac
    case "$1" in
      unloaded | broken219)
        MOVE_SYSTEMD219=1
        export MOVE_SYSTEMD219
        ;;
    esac
    case "$1" in
      broken | broken219 | notbooted)
        MOVE_ISACTIVE_BROKEN=1
        export MOVE_ISACTIVE_BROKEN
        ;;
    esac
    if [ "$1" = created ] || [ "$1" = stuck ] || [ "$1" = broken ]; then
      UNDO_SYSTEM_INSTALL=1
      CREATED_UNIT="$MOVE/rbunit"
      CREATED_SUDOERS=1
      CREATED_CONFIG_DIR=1
      CREATED_INSTALL_DIR=1
      CREATED_ACCOUNT=1
      CREATED_GROUP=1
      CREATED_UPDATER=" $MOVE/rblibexec $MOVE/rbstate $MOVE/rbuconf"
      mkdir -p "$MOVE/rblibexec" "$MOVE/rbstate"
      : > "$MOVE/rbuconf"
    fi
    # The systemctl, userdel and groupdel stubs, for this run only.
    # shellcheck disable=SC2030,SC2031
    PATH="$MOVE/svcbin:$MOVE/acctbin:$PATH"
    MOVE_RUNNER=$(sh -c 'echo "$PPID"')
    export MOVE_RUNNER
    rollback_user_takeover > "$MOVE/out" 2>&1
  )
  echo "$?"
}
check "--from-user rolls back what it installed, then the service, then restarts the user-level agent, through a second signal" \
  "$(rollback_run imported)|$(move_names "$MOVE/etc")|$(tr '\n' '|' < "$MOVE/svc.log")|$(grep -c 'runs again, unchanged' "$MOVE/out")" \
  "0|.env last_capture_id |systemctl stop fivenines-agent.service|systemctl disable fivenines-agent.service|start.sh||1"
# Value: protects=an undone --from-user leaves no system installation behind: the unit, the sudoers file, the config and install directories, the account and its group it created (#311);
#   fails_when=undo_system_install is not called, or removes a piece the run did not create;
#   why_new=the rollback used to leave them all; seam=as above, userdel and groupdel stubbed;
#   no_claim=the SELinux module (left to the uninstaller), or the OpenRC branch
check "--from-user rolls back what the move created of the system installation, and only that" \
  "$(rollback_run created)|$([ -e "$MOVE/etc" ] && echo etc)$([ -e "$MOVE/rbopt" ] && echo opt)$([ -e "$MOVE/rbsudoers" ] && echo sudoers)$([ -e "$MOVE/rbunit" ] && echo unit)$([ -e "$MOVE/rblibexec" ] && echo libexec)$([ -e "$MOVE/rbstate" ] && echo state)$([ -e "$MOVE/rbuconf" ] && echo conf)|$(tr '\n' '|' < "$MOVE/svc.log")" \
  "0||systemctl stop fivenines-agent.service|systemctl disable fivenines-agent.service|systemctl daemon-reload|userdel fivenines|groupdel fivenines|systemctl daemon-reload|start.sh|"
# A service that does not stop runs with the identity: no user-level agent
# is started beside it, nothing is taken back from under it, and the
# operator is told what to do.
# Value: protects=a rollback never leaves two agents with one identity, nor removes a running service's files;
#   fails_when=the rollback stops checking that the service stopped;
#   why_new=every rollback above stops the service; seam=a systemctl stop that fails;
#   no_claim=the OpenRC branch
check "--from-user restarts nothing and takes nothing back when the service does not stop, and says so" \
  "$(rollback_run stuck)|$([ -e "$MOVE/rbopt" ] && echo opt)$([ -e "$MOVE/rbunit" ] && echo unit)|$(tr '\n' '|' < "$MOVE/svc.log")|$(grep -c 'service did not stop' "$MOVE/out")" \
  "0|optunit|systemctl stop fivenines-agent.service|systemctl disable fivenines-agent.service||1"
# A systemctl that cannot reach systemd fails the stop and the state read
# alike: that is no stopped service.
# Value: protects=an unreadable service state is never read as a stopped service;
#   fails_when=the check goes back to is-active's exit code;
#   why_new=the check above reads a state systemctl reported; seam=an is-active that prints nothing and fails;
#   no_claim=the OpenRC branch (exit 3 alone reads as stopped there)
check "--from-user reads a service whose state systemctl cannot read as one that did not stop" \
  "$(rollback_run broken)|$([ -e "$MOVE/rbopt" ] && echo opt)|$(grep -c 'start.sh' "$MOVE/svc.log")|$(grep -c 'service did not stop' "$MOVE/out")" \
  "0|opt|0|1"
# systemd 219 (CentOS 7) says "unknown" of a unit it no longer has loaded,
# as after the disable: a stopped service, the rollback goes on. OpenRC:
# status 3 alone is stopped, unless the init script never landed.
# Value: protects=the rollback reads a stopped service as stopped on systemd 219 and on an OpenRC host whose init script never landed, and a running one as running;
#   fails_when=unknown or a missing init script reads as a service that did not stop (the user-level agent is then left stopped), or a failed OpenRC stop as a stopped one;
#   why_new=the checks above are systemd's inactive and an unreadable state; seam=systemctl, rc-service and rc-update stubs, the init script's path rewritten;
#   no_claim=a real systemd 219 or OpenRC
check "--from-user reads a unit systemd 219 calls unknown as stopped, and goes on" \
  "$(rollback_run unloaded)|$(grep -c 'start.sh' "$MOVE/svc.log")|$(grep -c 'service did not stop' "$MOVE/out")" "0|1|0"
# systemd 219's is-active says "unknown" for a bus error too: the state is
# read with show, which prints nothing then. A host not booted with systemd
# (a container, a chroot) runs nothing as the service.
# Value: protects=a bus error on systemd 219 never reads as a stopped service, and a host not booted with systemd never as a running one;
#   fails_when=the state goes back to is-active's output, or the booted check is dropped;
#   why_new=the checks above are a reachable systemd; seam=as above, /run/systemd/system rewritten;
#   no_claim=a real systemd 219
check "--from-user reads a systemd 219 bus error as a service that did not stop" \
  "$(rollback_run broken219)|$(grep -c 'start.sh' "$MOVE/svc.log")|$(grep -c 'service did not stop' "$MOVE/out")" "0|0|1"
check "--from-user on a host not booted with systemd reads the service as stopped, and goes on" \
  "$(rollback_run notbooted)|$(grep -c 'start.sh' "$MOVE/svc.log")|$(grep -c 'service did not stop' "$MOVE/out")" "0|1|0"
check "--from-user on OpenRC reads a service whose init script never landed as stopped, and one that does not stop as running" \
  "$(rollback_run openrc-gone)|$(grep -c 'start.sh' "$MOVE/svc.log")|$(grep -c 'service did not stop' "$MOVE/out")#$(rollback_run openrc-stuck)|$(grep -c 'start.sh' "$MOVE/svc.log")|$(grep -c 'service did not stop' "$MOVE/out")" \
  "0|1|0#0|0|1"
check "--from-user keeps what the move did not create, and leaves alone a service it did not set up" \
  "$(rollback_run stopping)|$(move_names "$MOVE/etc")|$([ -e "$MOVE/rbopt" ] && echo opt)$([ -e "$MOVE/rbsudoers" ] && echo sudoers)$([ -e "$MOVE/rbunit" ] && echo unit)|$(tr '\n' '|' < "$MOVE/svc.log")" \
  "0|.env MACHINE_ID TOKEN last_capture_id |optsudoersunit|start.sh|"
# Value: protects=a stop that gave up with an agent still running (stuck in the kernel) never gets a second agent started beside it, and says how to start it once it has exited (#316);
#   fails_when=the rollback starts the user-level agent without checking that none still runs;
#   why_new=the stop's failure used to exit with nothing armed; seam=as above; no_claim=an agent in D state (a sleeping one stands for it)
if [ -n "$MOVE_SLEEP" ]; then
  GROUP=stand-in
  MOVE_STUCK=$(move_start agent "$MOVE/rbinst")
  check "--from-user starts no second user-level agent while one has not exited, and says how to start it" \
    "$(rollback_run stopping)|$(tr '\n' '|' < "$MOVE/svc.log")|$(grep -c 'has not exited' "$MOVE/out")" "0||1"
  kill "$MOVE_STUCK" 2> /dev/null
  GROUP=""
fi

# --from-user preflight: the argument it was given is never printed (a token
# passed out of habit would land in a job log), and the user side must be
# able to read its processes in /proc, which the stop needs to find the agent
# and wait for it.
# Value: protects=--from-user never echoes a token given in place of a user name, and refuses a user who cannot read its processes in /proc before anything stops;
#   fails_when=an error message repeats FROM_USER_NAME, or the /proc check is dropped (the state would be read while the agent may still write it);
#   why_new=the parser checks above stop at the usage line; seam=as_user is a function here;
#   no_claim=the checks after it, or a real /proc mounted with hidepid
sed -n '/^STATE_FILES=/p;/^exit_with_contact()/,/^}/p;/^resolve_takeover_user()/,/^}/p
        /^OWN_AGENTS_FN=/,/^'"'"'$/p;/^preflight_user_takeover()/,/^}/p' "$ROOT/fivenines_setup.sh" > "$MOVE/preuser.sh"
# Runs the preflight for user $1, with as_user failing on a command that
# reads /proc/self/exe when $2 is noproc. Prints its status and output on one
# line.
from_user_preflight() {
  (
    # shellcheck source=/dev/null
    . "$MOVE/preuser.sh"
    # Called by the preflight.
    # shellcheck disable=SC2317,SC2329
    as_user() {
      case "$1" in */proc/self/exe*) [ "$_preuser_proc" != noproc ] ;; *) return 0 ;; esac
    }
    _preuser_proc=${2:-}
    FROM_USER_NAME=$1
    # The user who ran sudo: no confirmation is asked (#312).
    SUDO_USER=$(id -un)
    ASSUME_YES=0
    SYSTEM_TYPE=systemd
    # Test mode skips the stop, and so the check: $3 sets it.
    FIVENINES_TEST_MODE=${3:-}
    preflight_user_takeover
  ) 2>&1 | tr '\n' ' '
}
check "--from-user never repeats an argument that is not a user name" \
  "$(from_user_preflight 'tok:ab12cd34ef56' | grep -c 'ab12cd34ef56')|$(from_user_preflight 'tok-ab12cd34ef56' | grep -c 'ab12cd34ef56')" "0|0"
if [ ! -e /etc/fivenines_agent ] && command -v base64 > /dev/null 2>&1 && command -v setsid > /dev/null 2>&1; then
  GROUP=base64-setsid
  check "--from-user refuses a user who cannot read its processes in /proc, and goes on otherwise, or in test mode" \
    "$(from_user_preflight "$(id -un)" noproc | grep -c 'cannot read .* processes in /proc')|$(from_user_preflight "$(id -un)" | grep -c 'Moving the user-level installation')|$(from_user_preflight "$(id -un)" noproc 1 | grep -c 'Moving the user-level installation')" "1|1|1"
  GROUP=""
fi

# --from-user preflight, its refusals run for real: as_user through the su
# stub, as this user, on an installation in the scratch directory, with
# /etc/fivenines_agent rewritten (#314).
# Value: protects=--from-user refuses, before anything changes, an existing system TOKEN or state file, a start.sh naming another config directory, a user name that is not one, another user's installation unconfirmed (#312), and another agent using the same config directory (#317);
#   fails_when=a refusal is dropped or its test inverted, the confirmation no longer applies to another user than SUDO_USER, or the scan for other agents misses one whose binary is elsewhere;
#   why_new=test-distro runs only the successful move, and the armv7l stub box stops before the preflight; seam=/etc/fivenines_agent rewritten;
#   no_claim=the confirmation prompt at a terminal (no terminal here), or root's su
sed -n '/^STATE_FILES=/p;/^AS_USER_TIMEOUT=/p;/^as_user()/,/^}/p;/^exit_with_contact()/,/^}/p
        /^OWN_AGENTS_FN=/,/^'"'"'$/p;/^resolve_takeover_user()/,/^}/p;/^preflight_user_takeover()/,/^}/p' "$ROOT/fivenines_setup.sh" \
  | sed "s|/etc/fivenines_agent|$MOVE/petc|g" > "$MOVE/preuser_real.sh"
PRE_UI="$MOVE/preinst"
PRE_UC="$MOVE/precfg"
# Runs the preflight for user $1 (default: this one), with SUDO_USER $2
# (unset: this user; empty: none, root's own shell) and ASSUME_YES $3, stdin
# from /dev/null. Prints its status and output on one line.
from_user_preflight_real() {
  (
    # shellcheck source=/dev/null
    . "$MOVE/preuser_real.sh"
    FROM_USER_NAME=${1:-$(id -un)}
    SUDO_USER=${2-$(id -un)}
    ASSUME_YES=${3:-0}
    SYSTEM_TYPE=systemd
    FIVENINES_INSTALL_DIR="$PRE_UI"
    FIVENINES_CONFIG_DIR="$PRE_UC"
    unset FIVENINES_TEST_MODE
    preflight_user_takeover < /dev/null
    echo "rc=$?"
  ) 2>&1 | tr '\n' ' '
}
# A fresh user-level installation, and an empty system config directory.
from_user_preflight_reset() {
  rm -rf "$PRE_UI" "$PRE_UC" "$MOVE/petc"
  mkdir -p "$PRE_UI" "$PRE_UC" "$MOVE/petc"
  printf 'per-host-token-0001' > "$PRE_UC/TOKEN"
  printf '#!/bin/bash\nexport CONFIG_DIR="%s"\n' "$PRE_UC" > "$PRE_UI/start.sh"
}
if command -v base64 > /dev/null 2>&1 && command -v setsid > /dev/null 2>&1; then
  GROUP=base64-setsid
  from_user_preflight_reset
  _out=$(from_user_preflight_real)
  check "--from-user goes on with this user's own installation, and says the system agent keeps its token" \
    "$(printf '%s' "$_out" | grep -c 'Moving the user-level installation')|$(printf '%s' "$_out" | grep -c 'The system agent keeps the token')" "1|1"
  printf 'per-host-token-0002' > "$MOVE/petc/TOKEN"
  check "--from-user refuses when a system installation exists" \
    "$(from_user_preflight_real | grep -c 'A system installation already exists')" "1"
  from_user_preflight_reset
  printf 'x\n' > "$MOVE/petc/MACHINE_ID"
  check "--from-user refuses when an earlier installation left a state file" \
    "$(from_user_preflight_real | grep -c "$MOVE/petc/MACHINE_ID exists")" "1"
  from_user_preflight_reset
  printf '#!/bin/bash\nexport CONFIG_DIR="%s"\n' "$MOVE/elsewhere-cfg" > "$PRE_UI/start.sh"
  check "--from-user refuses a start.sh that names another config directory" \
    "$(from_user_preflight_real | grep -c 'No user-level installation of')" "1"
  from_user_preflight_reset
  check "--from-user refuses a user name of two words" \
    "$(from_user_preflight_real 'alice bob' | grep -c 'No user of the name given')" "1"
  # Another user's installation: a terminal to confirm at, or --yes (#312).
  _out=$(from_user_preflight_real "" "someone-else")
  check "--from-user moving another user's installation with no terminal and no --yes is refused, and names --yes" \
    "$(printf '%s' "$_out" | grep -c 'Re-run with --yes')|$(printf '%s' "$_out" | grep -c 'Moving the user-level installation')" "1|0"
  check "--from-user moving another user's installation goes on with --yes" \
    "$(from_user_preflight_real "" "someone-else" 1 | grep -c 'Moving the user-level installation')" "1"
  check "--from-user run as root itself (no SUDO_USER) is another user's move" \
    "$(from_user_preflight_real "" "" | grep -c 'Re-run with --yes')" "1"
  # Another agent of the user with the same config directory, run from
  # another install directory (#317); one with another config directory is
  # none of the move's business.
  if [ -n "$MOVE_SLEEP" ]; then
    GROUP=stand-in
    MOVE_ELSEWHERE=$(move_start agent "$MOVE/elsewhere-inst" "CONFIG_DIR=$PRE_UC")
    check "--from-user refuses while another installation's agent uses the same config directory" \
      "$(from_user_preflight_real | grep -c "Another agent of $(id -un) uses $PRE_UC")" "1"
    # The same agent, as one started under another group would read: its
    # binary hidden (it is found by its command line), then its environment
    # too (its installation's start.sh tells its config directory). One whose
    # start.sh names another config directory goes on; one with no start.sh
    # counts.
    # Value: protects=--from-user sees another agent of the user's started under another group, and tells its config directory from its start.sh when the kernel hides its environment;
    #   fails_when=the scan drops agent_exe's command-line fallback, counts every agent whose environment it cannot read, or stops counting one it cannot place;
    #   why_new=the check above reads every exe link and environment; seam=a readlink that cannot read /proc/*/exe, and a tr that cannot read /proc/*/environ;
    #   no_claim=a real newgrp (the stub box has no second group to start a process under)
    # The stub hides the stand-in and nothing else: with it readable, the
    # checks below would pass without the fallback they are about.
    # The stubs, for these runs only.
    # shellcheck disable=SC2030,SC2031
    check "the readlink stub hides this run's agent, and still reads a process that is not one" \
      "$( (PATH="$MOVE/noexebin:$PATH"; readlink "/proc/$MOVE_ELSEWHERE/exe" > /dev/null && echo read; readlink "/proc/$$/exe" > /dev/null && echo shell) | tr '\n' ' ')" "shell "
    # shellcheck disable=SC2030,SC2031
    check "--from-user refuses while another agent whose binary cannot be read uses the same config directory" \
      "$( (PATH="$MOVE/noexebin:$PATH"; from_user_preflight_real) | grep -c "Another agent of $(id -un) uses $PRE_UC")" "1"
    printf 'export CONFIG_DIR="%s"\n' "$PRE_UC" > "$MOVE/elsewhere-inst/start.sh"
    # shellcheck disable=SC2030,SC2031
    check "--from-user refuses while an agent it can read neither the binary nor the environment of names the same config in its start.sh" \
      "$( (PATH="$MOVE/noenvbin:$MOVE/noexebin:$PATH"; from_user_preflight_real) | grep -c "Another agent of $(id -un) uses $PRE_UC")" "1"
    printf 'export CONFIG_DIR="%s"\n' "$MOVE/elsewhere-cfg" > "$MOVE/elsewhere-inst/start.sh"
    mkdir -p "$MOVE/elsewhere-cfg"
    # shellcheck disable=SC2030,SC2031
    check "--from-user goes on beside such an agent whose start.sh names another config directory" \
      "$( (PATH="$MOVE/noenvbin:$MOVE/noexebin:$PATH"; from_user_preflight_real) | grep -c 'Moving the user-level installation')" "1"
    rm -f "$MOVE/elsewhere-inst/start.sh"
    # shellcheck disable=SC2030,SC2031
    check "--from-user refuses while such an agent has no start.sh to tell its config directory" \
      "$( (PATH="$MOVE/noenvbin:$MOVE/noexebin:$PATH"; from_user_preflight_real) | grep -c "Another agent of $(id -un) uses $PRE_UC")" "1"
    kill "$MOVE_ELSEWHERE" 2> /dev/null
    move_gone "$MOVE_ELSEWHERE"
    # An agent whose installation was deleted under it: its exe link ends in
    # " (deleted)", which readlink -f fails on.
    # Value: protects=--from-user still sees another agent of the user's whose installation was deleted under it;
    #   fails_when=the scan goes back to readlink -f; why_new=every agent above runs from a directory that exists; seam=none;
    #   no_claim=BusyBox's readlink, which fails on it even with the directory there
    MOVE_ELSEWHERE=$(move_start agent "$MOVE/deleted-inst" "CONFIG_DIR=$PRE_UC")
    rm -rf "$MOVE/deleted-inst"
    check "--from-user refuses while an agent whose installation was deleted uses the same config directory" \
      "$(from_user_preflight_real | grep -c "Another agent of $(id -un) uses $PRE_UC")" "1"
    kill "$MOVE_ELSEWHERE" 2> /dev/null
    move_gone "$MOVE_ELSEWHERE"
    MOVE_ELSEWHERE=$(move_start agent "$MOVE/elsewhere-inst" "CONFIG_DIR=$MOVE/elsewhere-cfg")
    check "--from-user goes on beside another installation's agent with its own config directory" \
      "$(from_user_preflight_real | grep -c 'Moving the user-level installation')" "1"
    kill "$MOVE_ELSEWHERE" 2> /dev/null
    # This installation's own agent, under its own path: stopped by the move,
    # not another installation.
    MOVE_ELSEWHERE=$(move_start agent "$PRE_UI" "CONFIG_DIR=$PRE_UC")
    check "--from-user takes its own installation's running agent for itself" \
      "$(from_user_preflight_real | grep -c 'Moving the user-level installation')" "1"
    kill "$MOVE_ELSEWHERE" 2> /dev/null
    GROUP=base64-setsid
  fi
  GROUP=""
fi

# --from-user: exit_with_contact, the exit of every failure, rolls the move
# back once the user-level agent was stopped.
# Value: protects=a failure after the user-level agent stopped puts it back;
#   fails_when=exit_with_contact stops calling rollback_user_takeover when TAKEOVER_ROLLBACK=1, or calls it before;
#   why_new=the check above calls rollback_user_takeover directly; seam=rollback_user_takeover is a stub here; no_claim=what it does
sed -n '/^exit_with_contact()/,/^}/p' "$ROOT/fivenines_setup.sh" > "$MOVE/ewc.sh"
ewc_run() {
  (
    # shellcheck source=/dev/null
    . "$MOVE/ewc.sh"
    # Called through exit_with_contact.
    # shellcheck disable=SC2317,SC2329
    rollback_user_takeover() { echo "rolled back"; }
    TAKEOVER_ROLLBACK=$1
    exit_with_contact "failed"
  ) 2>&1 | grep -c '^rolled back$'
}
check "a --from-user failure rolls back once the user-level agent was stopped, and only then" \
  "$(ewc_run 1)|$(ewc_run 0)" "1|0"
# Before that stop (a failed download or ping, an interrupt), it takes back
# what the move created instead, with no restart, and a second signal cannot
# cut it short (#311).
# Value: protects=a --from-user failure before the user-level agent stopped undoes the system pieces the move created, once, ignoring a second signal, and says nothing was moved;
#   fails_when=the undo branch is dropped, runs beside the rollback, or keeps the interrupt trap armed;
#   why_new=the check above never arms the undo; seam=rollback_user_takeover and undo_system_install are stubs; no_claim=what the undo removes (checked through the rollback)
ewc_undo() {
  (
    # shellcheck source=/dev/null
    . "$MOVE/ewc.sh"
    # Called through exit_with_contact.
    # shellcheck disable=SC2317,SC2329
    rollback_user_takeover() { echo "rolled back"; }
    # The undo is signalled while it runs: ignored, it completes.
    # shellcheck disable=SC2317,SC2329
    undo_system_install() { kill -INT "$(sh -c 'echo "$PPID"')"; echo "undone"; }
    trap 'echo "interrupted again"' INT
    TAKEOVER_ROLLBACK=$1
    UNDO_SYSTEM_INSTALL=$2
    FROM_USER_NAME=alice
    exit_with_contact "failed"
  ) 2>&1 | grep -e '^rolled back$' -e '^undone$' -e '^interrupted again$' -e 'Nothing was moved' | tr '\n' '|'
}
check "a --from-user failure before the stop undoes what the move created, through a second signal, and restarts nothing" \
  "$(ewc_undo 0 1)#$(ewc_undo 1 1)#$(ewc_undo 0 0)" \
  "undone|[!] Nothing was moved: the user-level agent of alice was not stopped.|#rolled back|#"

# --from-user: import_user_state outside test mode, through the su stub (it
# prints a PAM line first), with /etc/fivenines_agent rewritten to a scratch
# directory and chown stubbed: a test that is not root cannot give a file away.
# Value: protects=--from-user writes the user's state with the directory root's alone, gives it back, records each file before writing it so a rollback takes back a TOKEN whose chown failed, and refuses a symlinked or empty state file;
#   fails_when=IMPORTED_STATE_FILES is appended after the writes again, the directory is not made root-only around them or not given back, or a symlink or an empty TOKEN is carried;
#   why_new=the harness and test-distro import only plain files through a real chown; seam=/etc/fivenines_agent rewritten, chown stubbed;
#   no_claim=that the files end up owned by fivenines, or the ownership semantics a real chown enforces
sed -n '/^STATE_FILES=/p;/^STATE_FILE_MAX=/p;/^AS_USER_TIMEOUT=/p;/^as_user()/,/^}/p
        /^OWN_AGENTS_FN=/,/^'"'"'$/p;/^decode_state()/,/^}/p
        /^import_user_state()/,/^}/p;/^undo_system_install()/,/^}/p;/^rollback_user_takeover()/,/^}/p' \
  "$ROOT/fivenines_setup.sh" | sed "s|/etc/fivenines_agent|$MOVE/etc2|g" > "$MOVE/import.sh"
mkdir -p "$MOVE/chownbin" "$MOVE/iuc" "$MOVE/b64bin"
cat > "$MOVE/chownbin/chown" << EOF
#!/bin/sh
echo "chown \$*" >> "$MOVE/chown.log"
[ "\$2" != "\${MOVE_CHOWN_FAILS:-}" ]
EOF
# A base64 whose read fails part-way: it prints the start of the encoding, then
# fails, as head | base64 hid (#323). Decoding is the real one's.
cat > "$MOVE/b64bin/base64" << EOF
#!/bin/sh
[ "\$1" = "-d" ] && exec $(command -v base64) "\$@"
$(command -v base64) "\$@" | head -c 8
echo "base64: read error: Input/output error" >&2
exit 1
EOF
chmod 755 "$MOVE/chownbin/chown" "$MOVE/b64bin/base64"
# Runs import_user_state from $MOVE/iuc into an empty $MOVE/etc2, and the
# rollback when it fails; a chown of $1 fails, STATE_FILE_MAX is $2 when
# given, with $3 failread every read fails part-way, and with $3 grown
# MACHINE_ID grows once its size was read. Prints its status.
from_user_import() {
  rm -rf "$MOVE/etc2" "$MOVE/istage"
  mkdir -p "$MOVE/etc2" "$MOVE/istage"
  : > "$MOVE/chown.log"
  (
    # shellcheck source=/dev/null
    . "$MOVE/import.sh"
    FIVENINES_TEST_MODE=1
    FROM_USER_NAME=alice
    USER_CONFIG_DIR="$MOVE/iuc"
    USER_INSTALL_DIR="$MOVE/rbinst"
    WORK_DIR="$MOVE/istage"
    IMPORTED_STATE_FILES=""
    SERVICE_SET_UP=0
    UNDO_SYSTEM_INSTALL=0
    MOVE_CHOWN_FAILS="${1:-}"
    export MOVE_CHOWN_FAILS
    if [ -n "${2:-}" ]; then STATE_FILE_MAX=$2; fi
    # The chown stub, and the failing base64, for this run only.
    # shellcheck disable=SC2030,SC2031
    PATH="$MOVE/chownbin:$PATH"
    if [ "${3:-}" = failread ]; then PATH="$MOVE/b64bin:$PATH"; fi
    if [ "${3:-}" = grown ]; then PATH="$MOVE/growbin:$PATH"; fi
    import_user_state > "$MOVE/out" 2>&1 || rollback_user_takeover >> "$MOVE/out" 2>&1
  )
  echo "$?"
}
printf 'per-host-token-0001' > "$MOVE/iuc/TOKEN"
printf '0b5e2d5c-6f1a-4c3e-9d2b-7a8f1e4c5d6a\n' > "$MOVE/iuc/MACHINE_ID"
printf 'nginx\n' > "$MOVE/iuc/journal_units.allow"
_rc=$(from_user_import)
check "--from-user writes the user's state with the directory root's alone, then gives it back" \
  "$_rc|$(move_names "$MOVE/etc2")|$(cat "$MOVE/etc2/TOKEN")|$(head -n 1 "$MOVE/chown.log")|$(tail -n 1 "$MOVE/chown.log")|$(move_mode "$MOVE/etc2")" \
  "0|MACHINE_ID TOKEN journal_units.allow |per-host-token-0001|chown 0:0 $MOVE/etc2|chown fivenines:fivenines $MOVE/etc2|750"
check "--from-user takes back a TOKEN whose chown failed, and gives the directory back" \
  "$(from_user_import "$MOVE/etc2/TOKEN")|$(move_names "$MOVE/etc2")|$(move_mode "$MOVE/etc2")|$(grep -c 'Could not install' "$MOVE/out")" \
  "0||750|1"
# Value: protects=a state file read only part-way is never installed as a whole one, and an oversized one is refused before it is read (#323);
#   fails_when=the read goes back through a pipe whose status is base64's, or the end marker is printed after a failed read;
#   why_new=the checks above read every file whole; seam=a base64 on the user's PATH that fails part-way;
#   no_claim=a real EIO
check "--from-user stops at a state file whose read fails part-way, and carries nothing" \
  "$(from_user_import "" "" failread)|$(move_names "$MOVE/etc2")|$(grep -c 'Could not read' "$MOVE/out")" \
  "0||1"
check "--from-user stops at a state file larger than STATE_FILE_MAX, and carries nothing" \
  "$(from_user_import "" 30)|$(move_names "$MOVE/etc2")|$(grep -c 'MACHINE_ID is larger than any agent state file' "$MOVE/out")" \
  "0||1"
# Value: protects=a state file that grew past STATE_FILE_MAX after its size was read is neither read past the limit nor carried;
#   fails_when=the user's side encodes the file itself again rather than a copy bounded by head -c (root then receives it whole, and refuses it only once decoded);
#   why_new=the check above refuses a file at its size check; seam=a wc on the user's PATH that reads MACHINE_ID as 1 byte;
#   no_claim=a real concurrent writer
check "--from-user stops at a state file grown past STATE_FILE_MAX since its size was read, and none of it reaches root" \
  "$(from_user_import "" 30 grown)|$(move_names "$MOVE/etc2")|$(grep -c 'MACHINE_ID is larger than any agent state file' "$MOVE/out")|$([ -e "$MOVE/istage/user_state/MACHINE_ID" ] && echo received)" \
  "0||1|"
mv "$MOVE/iuc/journal_units.allow" "$MOVE/iuc.allow"
ln -s "$MOVE/iuc.allow" "$MOVE/iuc/journal_units.allow"
check "--from-user stops at a symlinked allowlist, and carries nothing" \
  "$(from_user_import)|$(move_names "$MOVE/etc2")|$(grep -c 'journal_units.allow is not a regular file' "$MOVE/out")" \
  "0||1"
rm -f "$MOVE/iuc/journal_units.allow"
: > "$MOVE/iuc/TOKEN"
check "--from-user stops at an empty TOKEN, and carries nothing" \
  "$(from_user_import)|$(move_names "$MOVE/etc2")|$(grep -c 'TOKEN is empty' "$MOVE/out")" \
  "0||1"

# --from-user: remove_user_installation, as fivenines_setup.sh runs it once
# the service started, on an installation whose directories hold other files.
# Value: protects=--from-user removes only what fivenines_setup_user.sh and the agent created (its temporary files included), keeps .env, .env.system and other files, drops only the crontab lines starting it, and stops an agent a crontab entry started again meanwhile (#310);
#   fails_when=the removal goes back to rm -rf of a directory, removes .env, the crontab filter misses a spelling of start.sh or drops a line naming fivenines, or the second stop is dropped;
#   why_new=test-distro Test 12 removes an installation that holds nothing else, on an image with no crontab, in test mode; seam=none;
#   no_claim=that it runs as the user (su is a stub here), or that the service started first
sed -n '/^STATE_FILES=/p;/^USER_INSTALL_FILES=/p;/^USER_CONFIG_FILES=/p;/^AS_USER_TIMEOUT=/p;/^AS_USER_REMOVAL_TIMEOUT=/p
        /^as_user()/,/^}/p;/^OWN_AGENTS_FN=/,/^'"'"'$/p;/^start_spellings()/,/^}/p
        /^stop_user_agent()/,/^}/p;/^remove_user_installation()/,/^}/p' "$ROOT/fivenines_setup.sh" > "$MOVE/from_user.sh"
MOVE_HOME="$MOVE/home/alice"
MOVE_UI="$MOVE_HOME/.local/fivenines"
MOVE_UC="$MOVE_HOME/.config/fivenines_agent"
mkdir -p "$MOVE_UI/fivenines-agent-linux-amd64" "$MOVE_UC"
for _f in start.sh stop.sh status.sh logs.sh refresh.sh agent.pid agent.log \
  fivenines-agent-linux-amd64/fivenines-agent-linux-amd64; do
  : > "$MOVE_UI/$_f"
done
# The updater's own, beside current: a link (a switch cut short left it).
ln -s /nowhere "$MOVE_UI/current.fivenines-back"
printf 'the operator keeps notes here\n' > "$MOVE_UI/notes.txt"
# A copy the operator made: no temporary file of the agent's.
printf 'mine\n' > "$MOVE_UC/sudo_refusals.backup01"
for _f in TOKEN MACHINE_ID last_capture_id journal_units.allow image_inventory_done \
  image_inventory_done.tmp sudo_refusals sudo_refusals.0a1b2c3d dpkg_log_cursor \
  dpkg_log_cursor.tmp dnf_events_cursor dnf_events_cursor.tmp apk_events_state apk_events_state.tmp \
  log_lines_cursor log_lines_cursor.tmp update_request \
  .update_request.fivenines-tmp.qw12er34 progress \
  .progress.fivenines-tmp.ty34ui56 acked .acked.fivenines-tmp.op56as78 agent.lock .env .env.system \
  .TOKEN.fivenines-tmp.df78gh90 .MACHINE_ID.fivenines-tmp.jk12lm34 .last_capture_id.fivenines-tmp.no56pq78; do
  printf '%s\n' "$_f" > "$MOVE_UC/$_f"
done
# The user-level agent, started again since the move stopped it.
MOVE_RESTARTED=""
if [ -n "$MOVE_SLEEP" ]; then
  MOVE_RESTARTED=$(move_start agent "$MOVE_UI")
fi
# The ~, $HOME and ${HOME} spellings are the literal text of crontab lines.
# shellcheck disable=SC2016
printf '%s\n' '0 * * * * echo other' "@reboot $MOVE_UI/start.sh" \
  '@reboot ~/.local/fivenines/start.sh' '@reboot $HOME/.local/fivenines/start.sh' \
  '@reboot ${HOME}/.local/fivenines/start.sh' '0 3 * * * /usr/local/bin/fivenines-db-backup' \
  > "$MOVE/crontab"
from_user_remove() {
  (
    # shellcheck source=/dev/null
    . "$MOVE/from_user.sh"
    FROM_USER_NAME=alice
    FROM_USER_HOME="$MOVE_HOME"
    USER_INSTALL_DIR="$MOVE_UI"
    USER_CONFIG_DIR="$MOVE_UC"
    remove_user_installation > "$MOVE/out" 2>&1
  )
}
from_user_remove
check "--from-user removes the installer's and the agent's files only, and keeps .env and .env.system" \
  "$(move_names "$MOVE_UI")|$(move_names "$MOVE_UC")|$(grep -c '^Kept ' "$MOVE/out")" \
  "notes.txt |.env .env.system sudo_refusals.backup01 |2"
if [ -n "$MOVE_RESTARTED" ]; then
  GROUP=stand-in
  check "--from-user stops the user-level agent a crontab entry started again, before its files go" \
    "$(grep -c 'was started again since the move stopped it' "$MOVE/out")|$(move_gone "$MOVE_RESTARTED" || echo alive)" "1|"
  GROUP=""
fi
check "--from-user drops the crontab lines that start it, however spelled, and only those" \
  "$(tr '\n' '|' < "$MOVE/crontab")" "0 * * * * echo other|0 3 * * * /usr/local/bin/fivenines-db-backup|"
# Only a link of that name is the updater's.
printf 'the user keeps this\n' > "$MOVE_UI/current.fivenines-back"
from_user_remove
check "--from-user keeps a file of the user's named as the updater's link beside current" \
  "$(move_names "$MOVE_UI")|$(cat "$MOVE_UI/current.fivenines-back")" \
  "current.fivenines-back notes.txt |the user keeps this"
# Value: protects=--from-user removes every file the user-level scripts write in their install directory;
#   fails_when=fivenines_setup_user.sh or fivenines_update_user.sh starts writing another $INSTALL_DIR file and remove_user_installation's list is not updated;
#   why_new=the removal check above creates its files from the same list it checks; seam=none;
#   no_claim=a file named through another variable than $INSTALL_DIR
# $INSTALL_DIR is the literal text searched for.
# shellcheck disable=SC2016
_written=$(grep -ho '\$INSTALL_DIR/[A-Za-z0-9_.-]*' "$ROOT/fivenines_setup_user.sh" "$ROOT/fivenines_update_user.sh" \
  | sed 's|^\$INSTALL_DIR/||;s|\.*$||' | grep . | LC_ALL=C sort -u | tr '\n' ' ')
# The user updater's directories (releases/, updater/) go whole, by name; the
# list also holds what the updater and the agent write there (updater.lock,
# updater.log), which the installers do not name. current.fivenines-back is
# removed apart, when it is a link (checked above).
_unremoved=$(for _w in $_written; do
  case " $(sed -n 's/^USER_INSTALL_FILES="\(.*\)"$/\1/p' "$ROOT/fivenines_setup.sh") releases updater current.fivenines-back " in
    *" $_w "*) ;;
    *) printf '%s ' "$_w" ;;
  esac
done)
# shellcheck disable=SC2016 # the script's own text
check "--from-user removes every file the user-level scripts write in their install directory" "$_unremoved|$(grep -c '"\$1/releases" "\$1/updater"' "$ROOT/fivenines_setup.sh")" "|1"

# --from-system: add_reboot_entry, the @reboot line that starts the moved
# agent at boot, as the system service did.
# Value: protects=--from-system adds one @reboot line for its start.sh after the user's own lines, and none when one (any spelling) is already there;
#   fails_when=the already-there check is dropped (two agents with one identity at boot), or the user's lines are lost or a blank line is added;
#   why_new=no test-distro image has a crontab command, so Test 13 takes the no-crontab branch; seam=none;
#   no_claim=what cron does with the line at boot
sed -n '/^ensure_work_dir()/,/^}/p;/^start_spellings()/,/^}/p;/^shell_quote()/,/^}/p
        /^reboot_line()/,/^}/p;/^add_reboot_entry()/,/^}/p' \
  "$ROOT/fivenines_setup_user.sh" > "$MOVE/reboot.sh"
mkdir -p "$MOVE/rstage"
# Runs add_reboot_entry for an installation in $2 (default ~/.local/fivenines)
# over the crontab $1 (- for none, keep to keep the one there), crontab -l
# failing for another reason with $3 fail, and prints its status and the
# crontab after it.
reboot_entry() {
  if [ "$1" != "keep" ]; then
    rm -f "$MOVE/crontab"
    if [ "$1" != "-" ]; then printf '%s\n' "$1" > "$MOVE/crontab"; fi
  fi
  (
    # shellcheck source=/dev/null
    . "$MOVE/reboot.sh"
    HOME="$MOVE_HOME"
    INSTALL_DIR="${2:-$MOVE_HOME/.local/fivenines}"
    WORK_DIR="$MOVE/rstage"
    if [ "${3:-}" = fail ]; then MOVE_CRONTAB_FAIL=1 && export MOVE_CRONTAB_FAIL; fi
    if [ "${3:-}" = vixie ]; then MOVE_CRONTAB_VIXIE=1 && export MOVE_CRONTAB_VIXIE; fi
    add_reboot_entry > /dev/null 2>&1
  )
  printf '%s|%s' "$?" "$(tr '\n' '|' < "$MOVE/crontab" 2>/dev/null)"
}
check "--from-system starts the agent at boot for a user with no crontab" \
  "$(reboot_entry -)" "0|@reboot $MOVE_HOME/.local/fivenines/start.sh|"
check "--from-system starts the agent at boot for a user with no crontab, in cronie's and Vixie cron's words" \
  "$(reboot_entry - "" vixie)" "0|@reboot $MOVE_HOME/.local/fivenines/start.sh|"
check "--from-system adds its @reboot line after the user's own" \
  "$(reboot_entry '0 * * * * echo other')" "0|0 * * * * echo other|@reboot $MOVE_HOME/.local/fivenines/start.sh|"
# The ${HOME} is the literal text of the crontab line.
# shellcheck disable=SC2016
check "--from-system adds no second line for a start.sh the crontab already runs" \
  "$(reboot_entry '@reboot ${HOME}/.local/fivenines/start.sh')" '0|@reboot ${HOME}/.local/fivenines/start.sh|'
check "--from-system adds its line when the crontab has it only commented out" \
  "$(reboot_entry '#@reboot ~/.local/fivenines/start.sh')" "0|#@reboot ~/.local/fivenines/start.sh|@reboot $MOVE_HOME/.local/fivenines/start.sh|"
# Value: protects=only an @reboot line that runs start.sh, as a word of its own, counts as one that starts the agent at boot (#320);
#   fails_when=any line naming the path counts again (a backup cp, a start.sh.bak);
#   why_new=the checks above use whole @reboot lines; seam=none; no_claim=a line that runs start.sh through a wrapper of its own
check "--from-system adds its line beside a crontab line that only copies start.sh" \
  "$(reboot_entry '0 3 * * * cp ~/.local/fivenines/start.sh /backups/')" "0|0 3 * * * cp ~/.local/fivenines/start.sh /backups/|@reboot $MOVE_HOME/.local/fivenines/start.sh|"
check "--from-system adds its line beside an @reboot line that runs another file" \
  "$(reboot_entry '@reboot ~/.local/fivenines/start.sh.bak')" "0|@reboot ~/.local/fivenines/start.sh.bak|@reboot $MOVE_HOME/.local/fivenines/start.sh|"
check "--from-system adds no line beside an @reboot line that runs start.sh after another command" \
  "$(reboot_entry '@reboot sleep 60 && ~/.local/fivenines/start.sh > /dev/null 2>&1')" "0|@reboot sleep 60 && ~/.local/fivenines/start.sh > /dev/null 2>&1|"
# Value: protects=an install path with a space or a quote gets an @reboot line cron runs whole, found again on the next run; one with a %, which cron reads as a new line, gets none (#319);
#   fails_when=the path goes back unquoted, its quoted spelling is not looked for, or a % path is written;
#   why_new=every path above is plain; seam=none; no_claim=what each cron does with the line (cronie, Vixie cron, BusyBox crond)
_spaced="$MOVE_HOME/mon agent's"
check "--from-system quotes an install path that holds a space and a quote" \
  "$(reboot_entry - "$_spaced")" "0|@reboot '$MOVE_HOME/mon agent'\\''s/start.sh'|"
check "--from-system finds its quoted line again" \
  "$(reboot_entry keep "$_spaced")" "0|@reboot '$MOVE_HOME/mon agent'\\''s/start.sh'|"
check "--from-system adds no @reboot line for an install path with a %, and leaves the crontab" \
  "$(reboot_entry '0 * * * * echo other' "$MOVE_HOME/100%")" "1|0 * * * * echo other|"
# Value: protects=a crontab that cannot be read is never replaced (#321);
#   fails_when=any crontab -l failure reads as an empty crontab again;
#   why_new=the stub used to fail only for "no crontab"; seam=crontab stub refusing as cron.deny does; no_claim=other cron implementations' messages
check "--from-system leaves a crontab it cannot read as it is" \
  "$(reboot_entry '0 * * * * echo other' "" fail)" "1|0 * * * * echo other|"

# fivenines_uninstall_user.sh, run whole from a scratch copy (it deletes
# itself) and confirmed with y, on an installation under a scratch HOME.
# Value: protects=the user uninstaller drops only this installation's crontab lines and signals only an agent run from its own directory;
#   fails_when=it goes back to grep -v fivenines on the crontab, or to pkill -f on the binary name or another unanchored pattern;
#   why_new=test-distro Test 11 runs it in test mode, which skips the stop, on an image with no crontab; seam=none;
#   no_claim=which files it removes (checked below)
MOVE_CAROL="$MOVE/home/carol"
mkdir -p "$MOVE_CAROL/.local/fivenines" "$MOVE_CAROL/.config/fivenines_agent" "$MOVE/run"
printf 'per-host-token-0001' > "$MOVE_CAROL/.config/fivenines_agent/TOKEN"
printf '#!/bin/sh\necho stop.sh >> "%s"\n' "$MOVE/stopped" > "$MOVE_CAROL/.local/fivenines/stop.sh"
printf '#!/bin/bash\nexport CONFIG_DIR="%s"\n' "$MOVE_CAROL/.config/fivenines_agent" > "$MOVE_CAROL/.local/fivenines/start.sh"
chmod 755 "$MOVE_CAROL/.local/fivenines/stop.sh" "$MOVE_CAROL/.local/fivenines/start.sh"
# Without a start.sh where it looks (an installation made with another
# FIVENINES_INSTALL_DIR), it refuses before touching anything.
# Value: protects=the user uninstaller never deletes a config dir (TOKEN) when it cannot find the installation that uses it;
#   fails_when=the start.sh check is dropped; why_new=new refusal; seam=none; no_claim=the message text
cp "$ROOT/fivenines_uninstall_user.sh" "$MOVE/run/fivenines_uninstall_user.sh"
(
  cd "$MOVE/run" || exit 99
  printf 'y\n' | HOME="$MOVE_CAROL" FIVENINES_TEST_MODE="" \
    FIVENINES_INSTALL_DIR="$MOVE_CAROL/elsewhere" FIVENINES_CONFIG_DIR="$MOVE_CAROL/.config/fivenines_agent" \
    sh ./fivenines_uninstall_user.sh > "$MOVE/out" 2>&1
)
check "fivenines_uninstall_user.sh refuses an install dir with no start.sh, and keeps the TOKEN" \
  "$?|$(cat "$MOVE_CAROL/.config/fivenines_agent/TOKEN" 2>/dev/null)" "1|per-host-token-0001"
# shellcheck disable=SC2016
printf '%s\n' '0 * * * * echo other' "@reboot $MOVE_CAROL/.local/fivenines/start.sh" \
  '@reboot ~/.local/fivenines/start.sh' '@reboot $HOME/.local/fivenines/start.sh' \
  '0 3 * * * /usr/local/bin/fivenines-db-backup' > "$MOVE/crontab"
cp "$ROOT/fivenines_uninstall_user.sh" "$MOVE/run/fivenines_uninstall_user.sh"
: > "$MOVE/refused"
(
  cd "$MOVE/run" || exit 99
  printf 'y\n' | HOME="$MOVE_CAROL" FIVENINES_TEST_MODE="" \
    FIVENINES_INSTALL_DIR="$MOVE_CAROL/.local/fivenines" FIVENINES_CONFIG_DIR="$MOVE_CAROL/.config/fivenines_agent" \
    sh ./fivenines_uninstall_user.sh > "$MOVE/out" 2>&1
)
check "fivenines_uninstall_user.sh drops the crontab lines that start it, and only those" \
  "$?|$(tr '\n' '|' < "$MOVE/crontab")" "0|0 * * * * echo other|0 3 * * * /usr/local/bin/fivenines-db-backup|"
check "fivenines_uninstall_user.sh stops its agent with an anchored pattern only" \
  "$(cat "$MOVE/stopped" 2>/dev/null)|$(cat "$MOVE/refused")" "stop.sh|"
check "fivenines_uninstall_user.sh removes both directories when they hold only the installation" \
  "$([ -e "$MOVE_CAROL/.local/fivenines" ] && echo install)$([ -e "$MOVE_CAROL/.config/fivenines_agent" ] && echo config)" ""
# The @reboot line --from-system writes for a path that needs quoting
# (#319): the quoted spelling is the one start_spellings gives fifth.
# Value: protects=the user uninstaller drops the quoted @reboot line --from-system wrote for a path with a quote;
#   fails_when=START_SPELLING_5 is no longer looked for, or its escaping changes on one side only;
#   why_new=every other crontab here names a plain path; seam=none; no_claim=remove_user_installation, which looks for the same five spellings
MOVE_ERIN="$MOVE/home/erin"
MOVE_ERIN_INST="$MOVE_ERIN/mon agent's"
mkdir -p "$MOVE_ERIN_INST" "$MOVE_ERIN/cfg"
printf '#!/bin/bash\nexport CONFIG_DIR="%s"\n' "$MOVE_ERIN/cfg" > "$MOVE_ERIN_INST/start.sh"
chmod 755 "$MOVE_ERIN_INST/start.sh"
printf '%s\n' '0 * * * * echo other' "@reboot '$MOVE_ERIN/mon agent'\\''s/start.sh'" > "$MOVE/crontab"
cp "$ROOT/fivenines_uninstall_user.sh" "$MOVE/run/fivenines_uninstall_user.sh"
(
  cd "$MOVE/run" || exit 99
  printf 'y\n' | HOME="$MOVE_ERIN" FIVENINES_TEST_MODE=1 \
    FIVENINES_INSTALL_DIR="$MOVE_ERIN_INST" FIVENINES_CONFIG_DIR="$MOVE_ERIN/cfg" \
    sh ./fivenines_uninstall_user.sh > "$MOVE/out" 2>&1
)
check "fivenines_uninstall_user.sh drops the quoted @reboot line of a path with a quote" \
  "$?|$(tr '\n' '|' < "$MOVE/crontab")" "0|0 * * * * echo other|"
# Directories FIVENINES_INSTALL_DIR and FIVENINES_CONFIG_DIR named, which
# hold the user's own files too ($HOME/bin, $HOME/.config).
# Value: protects=the user uninstaller removes only the files the installers and the agent write (.env and .env.system included), and keeps a directory that holds anything else (#313);
#   fails_when=it goes back to rm -rf of either directory, or its lists lose a file the agent writes;
#   why_new=the run above uninstalls directories that hold nothing else; seam=none;
#   no_claim=a file the agent may write in a later release (ci/build-scripts.sh holds the two lists equal, not complete)
MOVE_DAVE="$MOVE/home/dave"
mkdir -p "$MOVE_DAVE/bin/fivenines-agent-linux-amd64" "$MOVE_DAVE/bin/fivenines-agent-linux-amd64.old" "$MOVE_DAVE/.config"
for _f in start.sh stop.sh status.sh logs.sh refresh.sh agent.pid agent.log \
  fivenines-agent-linux-amd64/fivenines-agent-linux-amd64 fivenines-agent-linux-amd64.old/fivenines-agent-linux-amd64; do
  : > "$MOVE_DAVE/bin/$_f"
done
printf '#!/bin/bash\nexport CONFIG_DIR="%s"\n' "$MOVE_DAVE/.config" > "$MOVE_DAVE/bin/start.sh"
printf '#!/bin/sh\n' > "$MOVE_DAVE/bin/stop.sh"
chmod 755 "$MOVE_DAVE/bin/start.sh" "$MOVE_DAVE/bin/stop.sh"
printf 'mine\n' > "$MOVE_DAVE/bin/my-tool"
for _f in TOKEN MACHINE_ID last_capture_id journal_units.allow image_inventory_done \
  image_inventory_done.tmp sudo_refusals sudo_refusals.4e5f6a7b dpkg_log_cursor \
  dpkg_log_cursor.tmp dnf_events_cursor dnf_events_cursor.tmp apk_events_state apk_events_state.tmp \
  log_lines_cursor log_lines_cursor.tmp update_request \
  .update_request.fivenines-tmp.qw12er34 progress \
  .progress.fivenines-tmp.ty34ui56 acked .acked.fivenines-tmp.op56as78 agent.lock .env .env.system \
  .TOKEN.fivenines-tmp.df78gh90 .MACHINE_ID.fivenines-tmp.jk12lm34 .last_capture_id.fivenines-tmp.no56pq78; do
  printf '%s\n' "$_f" > "$MOVE_DAVE/.config/$_f"
done
mkdir -p "$MOVE_DAVE/.config/some-app"
# Another program's files that merely start like the agent's state files.
printf 'mine\n' > "$MOVE_DAVE/.config/progress.json"
printf 'mine\n' > "$MOVE_DAVE/.config/sudo_refusals.backup01"
printf 'mine\n' > "$MOVE_DAVE/.config/progress.tmp.20261218"
printf 'mine\n' > "$MOVE_DAVE/.config/acked.tmp.notmine"
printf 'mine\n' > "$MOVE_DAVE/.config/.TOKEN.fivenines-tmp.long-name"
rm -f "$MOVE/crontab"
cp "$ROOT/fivenines_uninstall_user.sh" "$MOVE/run/fivenines_uninstall_user.sh"
(
  cd "$MOVE/run" || exit 99
  printf 'y\n' | HOME="$MOVE_DAVE" FIVENINES_TEST_MODE="" \
    FIVENINES_INSTALL_DIR="$MOVE_DAVE/bin" FIVENINES_CONFIG_DIR="$MOVE_DAVE/.config" \
    sh ./fivenines_uninstall_user.sh > "$MOVE/out" 2>&1
)
check "fivenines_uninstall_user.sh removes only its own files from shared directories, and keeps them" \
  "$?|$(move_names "$MOVE_DAVE/bin")|$(move_names "$MOVE_DAVE/.config")|$(grep -c 'Kept ' "$MOVE/out")" \
  "0|my-tool |.TOKEN.fivenines-tmp.long-name acked.tmp.notmine progress.json progress.tmp.20261218 some-app sudo_refusals.backup01 |2"

# Value: protects=a user-level installation has no remote shell, so its scripts neither install, update nor remove one;
#   fails_when=one of them names a unit, a setting or an account of the shell (fivenines_setup_user.sh only where it looks for an open session, for --from-system);
#   why_new=the shell's removal is new; seam=none, read and not run; no_claim=the updater in user mode (ci/test-updater-user.sh)
check "the user-level scripts have nothing of the remote shell to install or to remove" \
  "$(sed '/^remote_shell_is_open()/,/^}/d;/^        if remote_shell_is_open; then$/,/^        fi$/d;/^check_remote_shell()/,/^}/d;/^    check_remote_shell$/d;/^#/d' "$ROOT/fivenines_setup_user.sh" "$ROOT/fivenines_update_user.sh" "$ROOT/fivenines_uninstall_user.sh" \
    | grep -c -e 'fivenines-shell' -e 'fivenines_shell' -e 'remote shell')" "0"

# fivenines_uninstall.sh, run whole from a scratch copy in test mode (no
# service management), with id answering root and an existing fivenines
# account, su and userdel stubbed, and a sudo that records any call.
# Value: protects=the system uninstaller removes the account as root without sudo, and exits 1 saying what it left when a removal fails (#302);
#   fails_when=the sudo prefixes come back, step_failed stops setting the exit status, or the final check of the account is dropped;
#   why_new=test-distro Test 8 runs only the successful removal; seam=id, su, userdel and sudo stubbed on PATH;
#   no_claim=the systemd and OpenRC branches (test mode skips them), or a real userdel
mkdir -p "$MOVE/uninstbin"
# shellcheck disable=SC2016
printf '#!/bin/sh\n[ "$*" = "-u" ] && { echo 0; exit 0; }\n[ "$*" = "-u fivenines" ] && { [ -e "%s" ] && exit 1; echo 999; exit 0; }\n[ "$1" = -g ] && [ -n "${MOVE_SETPRIV:-}" ] && { echo 999; exit 0; }\n[ "$1" = -u ] && sed -n "s/^$2 //p" "%s" 2>/dev/null | grep .\n' \
  "$MOVE/fivenines-gone" "$MOVE/shell-uids" > "$MOVE/uninstbin/id"
# setpriv offers --reuid only with MOVE_SETPRIV set (else it stands for
# BusyBox's applet, and chroot for one without --userspec), and records the
# path it removes in the su log.
# shellcheck disable=SC2016
printf '#!/bin/sh\nif [ "$1" = --help ]; then [ -n "${MOVE_SETPRIV:-}" ] && echo " --reuid"; exit 0; fi\nprintf "setpriv %%s %%s\\n" "$1" "$9" >> "%s"\nshift 4\nexec "$@"\n' \
  "$MOVE/uninst-su" > "$MOVE/uninstbin/setpriv"
printf '#!/bin/sh\nexit 0\n' > "$MOVE/uninstbin/chroot"
# chown succeeds without changing anything for a link the run accepts
# (MOVE_OPT_ACCEPT: the target made root's), else is the real one.
# shellcheck disable=SC2016
printf '#!/bin/sh\n[ -n "${MOVE_OPT_ACCEPT:-}" ] && exit 0\nexec %s "$@"\n' "$(command -v chown)" > "$MOVE/uninstbin/chown"
# su runs the command it is given (as this test's user), recording the
# account and the path: what the fivenines account owns is removed as it.
# shellcheck disable=SC2016
printf '#!/bin/sh\nprintf "su %%s %%s\\n" "$5" "$7" >> "%s"\n[ -e "%s" ] && case "$7" in *u-opt) exit 1 ;; esac\n[ ! -e "%s" ] || case "$7" in *u-opt) . "%s" ;; esac\nexec /bin/sh -c "$4" "$6" "$7"\n' "$MOVE/uninst-su" "$MOVE/su.fails.uninst" "$MOVE/while-removing" "$MOVE/while-removing" > "$MOVE/uninstbin/su"
printf '#!/bin/sh\necho sudo >> "%s"\necho "sudo: not found" >&2\nexit 127\n' "$MOVE/uninst-sudo" > "$MOVE/uninstbin/sudo"
# userdel removes the account (a marker file) unless MOVE_USERDEL_FAILS is
# set. With /etc/init.d and /etc/systemd/system rewritten below, the
# uninstaller detects neither OpenRC nor systemd and removes the account with
# userdel: deluser and delgroup (its OpenRC branch, not covered here) are
# stubbed alike only so that no rewrite gap reaches a real account.
for _tool in userdel deluser delgroup; do
  # shellcheck disable=SC2016
  printf '#!/bin/sh\necho "%s $*" >> "%s"\n[ -n "${MOVE_USERDEL_FAILS:-}" ] && exit 8\n: > "%s"\n' \
    "$_tool" "$MOVE/uninst-userdel" "$MOVE/fivenines-gone" > "$MOVE/uninstbin/$_tool"
done
# getent: the account's home, an earlier layout's (rewritten below) when
# MOVE_LEGACY_HOME is set, else the install directory. Asked for all of them,
# the accounts of the shell, and one more of the number MOVE_SHARED.
# shellcheck disable=SC2016
printf '#!/bin/sh\nif [ $# = 1 ] && [ -z "${MOVE_NO_GETENT:-}" ]; then sed "s/ /:x:/;s/$/:100::/" "%s"; [ -z "${MOVE_SHARED:-}" ] || echo "bob:x:$MOVE_SHARED:100::"; exit 0; fi\n[ "$1 $2" = "passwd fivenines" ] && [ -z "${MOVE_NO_GETENT:-}" ] || exit 2\nif [ -n "${MOVE_LEGACY_HOME:-}" ]; then echo "fivenines:x:${MOVE_UID:-%s}:999::%s:/sbin/nologin"; else echo "fivenines:x:${MOVE_UID:-%s}:999::%s:/sbin/nologin"; fi\n' \
  "$MOVE/shell-uids" "$(id -u)" "$MOVE/u-home" "$(id -u)" "$MOVE/u-opt" > "$MOVE/uninstbin/getent"
chmod 755 "$MOVE/uninstbin/"*
# SELinux reads as disabled, so no policy module is touched, but where a check
# sets MOVE_SELINUX.
# shellcheck disable=SC2016
printf '#!/bin/sh\necho "${MOVE_SELINUX:-Disabled}"\n' > "$MOVE/uninstbin/getenforce"
for _tool in semanage restorecon; do printf '#!/bin/sh\nexit 0\n' > "$MOVE/uninstbin/$_tool"; done
# useradd says where homes are made: in MOVE_HOMES, else it names no place.
# shellcheck disable=SC2016
printf '#!/bin/sh\necho GROUP=100\n[ -z "${MOVE_HOMES:-}" ] || echo "HOME=$MOVE_HOMES"\n' > "$MOVE/uninstbin/useradd"
chmod 755 "$MOVE/uninstbin/getenforce" "$MOVE/uninstbin/semanage" "$MOVE/uninstbin/restorecon" "$MOVE/uninstbin/useradd"
# Runs the uninstaller ($1 fail: userdel fails), every path it removes
# rewritten into the scratch directory (it believes it is root: on a host with
# an installation it must never reach the real one), and prints its status,
# the sudo calls it made, and its last line.
system_uninstall() {
  rm -f "$MOVE/fivenines-gone" "$MOVE/uninst-sudo" "$MOVE/uninst-su" "$MOVE/uninst-userdel"
  sed "s|/etc/fivenines_agent|$MOVE/u-etc|g;s|/etc/sudoers.d/\(\.*\)fivenines|$MOVE/\1u-sudoers|g;s|/opt/fivenines|$MOVE/u-opt|g;s|/home/fivenines|$MOVE/u-home|g
       s|/var/spool/mail/fivenines|$MOVE/u-spool|g;s|/var/mail/fivenines|$MOVE/u-mail|g;s|/etc/passwd|$MOVE/u-passwd|g
       s|/etc/systemd/system|$MOVE/u-units|g;s|/etc/init.d|$MOVE/u-init|g
       s|/boot/config/custom/fivenines_agent|$MOVE/u-boot|g;s|/var/log/fivenines-agent.log|$MOVE/u-log|g
       s|/usr/local/libexec/fivenines|$MOVE/u-libexec|g;s|/var/lib/fivenines-updater|$MOVE/u-state|g
       s|/etc/fivenines_updater.conf|$MOVE/u-conf|g;s|/etc/fivenines_server_ca.crt|$MOVE/u-ca|g;s|/var/log/fivenines-agent-updater.log|$MOVE/u-ulog|g
       s|/etc/fivenines_setup.lock|$MOVE/u-lock|g;s|/etc/fivenines_shell|$MOVE/u-shell|g;s|/run/fivenines-shell|$MOVE/u-run|g
       s|:-/home}|:-$MOVE/u-homes}|g;s|/run/systemd/system|$MOVE/u-booted|g;s|/var/spool|$MOVE/u-cron|g
       s|/proc/self/cgroup|$MOVE/u-self/cgroup|g;s|/proc/self/sessionid|$MOVE/u-self/sessionid|g;s|/proc/self/loginuid|$MOVE/u-self/loginuid|g;s|/proc/\[0-9\]|$MOVE/u-proc/[0-9]|g
       s|/proc/\$csa_pid|$MOVE/u-proc/\$csa_pid|g" \
    "$ROOT/fivenines_uninstall.sh" > "$MOVE/run/fivenines_uninstall.sh"
  # MOVE_OPT_ACCEPT: the link taken as linked_dir_target would take one of
  # root's (the scratch directories are not root's).
  if [ -n "${MOVE_OPT_ACCEPT:-}" ]; then
    sed -i "s|if OPT_TARGET=\$(linked_dir_target $MOVE/u-opt); then|if OPT_TARGET=$MOVE/u-optvol; then|" "$MOVE/run/fivenines_uninstall.sh"
    grep -q "if OPT_TARGET=$MOVE/u-optvol; then" "$MOVE/run/fivenines_uninstall.sh" || { printf 'no linked_dir_target call to stand in for|'; return; }
  fi
  # MOVE_OPT_MOUNT: the install directory read as a mount point.
  if [ -n "${MOVE_OPT_MOUNT:-}" ]; then
    sed -i 's|\] \&\& opt_is_mount_point; then|] \&\& true; then|' "$MOVE/run/fivenines_uninstall.sh"
    grep -q '] && true; then' "$MOVE/run/fivenines_uninstall.sh" || { printf 'no mount point check to stand in for|'; return; }
  fi
  # MOVE_NO_SEMODULE: a host without semodule, whatever this one has.
  if [ -n "${MOVE_NO_SEMODULE:-}" ]; then
    sed -i 's/semodule/semodule-that-is-missing/g' "$MOVE/run/fivenines_uninstall.sh"
    grep -q 'command -v semodule-that-is-missing ' "$MOVE/run/fivenines_uninstall.sh" || { printf 'no semodule check to stand in for|'; return; }
  fi
  # A path the list above misses would be removed for real, and a process it
  # finds in the real /proc killed: refused instead.
  if grep -nE '/etc/fivenines|/opt/fivenines|/home(/fivenines|/\$|\})|/etc/sudoers|/etc/systemd|/etc/init\.d|/boot/config|/var/log/fivenines|/var/mail|/var/spool/mail|/etc/passwd|/usr/local/libexec|/var/lib/fivenines|/run/fivenines-|/run/systemd|/var/spool|/proc/([^s]|self/(cgroup|sessionid|loginuid))' \
    "$MOVE/run/fivenines_uninstall.sh" > "$MOVE/u-system-paths"; then
    printf 'system path left: %s|' "$(head -n 1 "$MOVE/u-system-paths")"
    return
  fi
  rm -rf "$MOVE/u-opt" "$MOVE/u-optvol"
  if [ -n "${MOVE_OPT_LINK:-}" ]; then
    mkdir -p "$MOVE/u-optvol"
    ln -s "$MOVE/u-optvol" "$MOVE/u-opt"
  fi
  mkdir -p "$MOVE/u-etc" "$MOVE/u-opt/fivenines-agent-linux-amd64"
  if [ -n "${MOVE_OPT_MOUNT:-}" ]; then
    mkdir -p "$MOVE/u-opt/releases/1.24.8-abc" "$MOVE/u-opt/fivenines-agent-linux-amd64.backup" "$MOVE/u-opt/.fivenines-old.AbCdEf"
    : > "$MOVE/u-opt/.operator-notes"
    : > "$MOVE/u-opt/.fivenines-old.backup.tar.gz"
    : > "$MOVE/u-opt/.fivenines-new.XyZ123"
    : > "$MOVE/u-opt/$(printf 'tab\there')"
  fi
  if [ -n "${MOVE_OPT_ACCEPT:-}" ]; then
    mkdir -p "$MOVE/u-optvol/releases/1.24.8-abc/bin" "$MOVE/u-optvol/.fivenines-old.AbCdEf" "$MOVE/u-optvol/keep-dir"
    ln -s "$MOVE/u-optvol/releases/1.24.8-abc/bin" "$MOVE/u-optvol/fivenines_agent"
    printf '1.24.8\n' > "$MOVE/u-optvol/release_version"
    : > "$MOVE/u-optvol/fivenines_agent.legacy"
    : > "$MOVE/u-optvol/.operator-notes"
    : > "$MOVE/u-optvol/$(printf 'x\033[31my')"
  fi
  if [ -n "${MOVE_LEGACY_HOME:-}" ]; then
    mkdir -p "$MOVE/u-home/.cache"
  fi
  # The account's mail spool, and its passwd line for a host without getent.
  printf 'mail\n' > "$MOVE/u-mail"
  printf 'fivenines:x:%s:999::%s:/sbin/nologin\n' "$(id -u)" "$MOVE/u-home" > "$MOVE/u-passwd"
  printf 'per-host-token-0001' > "$MOVE/u-etc/TOKEN"
  : > "$MOVE/u-opt/fivenines-agent-linux-amd64/fivenines-agent-linux-amd64"
  rm -rf "$MOVE/u-shell" "$MOVE/u-run" "$MOVE/u-booted" "$MOVE/u-cron" "$MOVE/u-self" "$MOVE/u-proc" "$MOVE/u-units" "$MOVE/shell-uids" "$MOVE/shell-calls"
  if [ -n "${MOVE_SHELL:-}" ]; then shell_machine; fi
  (
    cd "$MOVE/run" || exit 99
    if [ "${1:-}" = fail ]; then MOVE_USERDEL_FAILS=1 && export MOVE_USERDEL_FAILS; fi
    if [ -n "${MOVE_SETPRIV:-}" ]; then export MOVE_SETPRIV; fi
    if [ -n "${MOVE_SELINUX:-}" ]; then export MOVE_SELINUX; fi
    # The stubs, for this run only.
    # shellcheck disable=SC2031
    FIVENINES_TEST_MODE=1 PATH="$MOVE/uninstbin:$PATH" sh ./fivenines_uninstall.sh > "$MOVE/out" 2>&1
  )
  printf '%s|%s|%s' "$?" "$(cat "$MOVE/uninst-sudo" 2>/dev/null)" "$(tail -n 1 "$MOVE/out")"
}
# Never as root: the uninstaller would then act on whatever its stubs and
# rewritten paths do not cover.
if [ "$(id -u)" != "0" ]; then
  GROUP=not-root
  check "fivenines_uninstall.sh removes the configuration, the install directory and the account as root, with no sudo" \
    "$(system_uninstall)|$([ -e "$MOVE/u-etc" ] && echo kept)|$([ -e "$MOVE/u-opt" ] && echo kept)" \
    "0||fivenines agent uninstallation complete.||"
  check "fivenines_uninstall.sh removes what the account owns as that account" \
    "$(sed "s|$MOVE/||g" "$MOVE/uninst-su" | sort | tr '\n' ' ')" \
    "su $(id -un) u-etc su $(id -un) u-opt "
  # The remote shell. shell_machine makes what a machine that has it holds,
  # as "allow" leaves it: two accounts it made (the second with sudo), a third
  # whose name now belongs to another account, a fourth deleted since, a line
  # cut before its number. MOVE_SHELL: what "shell off" exits with, a word for
  # each time it is asked ("none": the release has no such program). The
  # processes are those of u-proc, never the machine's.
  shell_machine() {
    mkdir -p "$MOVE/u-shell" "$MOVE/u-run/places" "$MOVE/u-units" "$MOVE/u-self" "$MOVE/u-proc" "$MOVE/u-cron/cron/crontabs"
    [ -n "${MOVE_NOT_BOOTED:-}" ] || mkdir "$MOVE/u-booted"
    printf '[shell]\n' | tee "$MOVE/u-shell/config" "$MOVE/u-shell/machine_key" "$MOVE/u-shell/authorized_keys" \
      "$MOVE/u-units/fivenines-shell.socket" "$MOVE/u-units/fivenines-shell@.service" \
      "$MOVE/u-cron/cron/crontabs/shell-seb" "$MOVE/u-cron/cron/crontabs/seb" > /dev/null
    if [ -n "${MOVE_THIRD_UNIT:-}" ]; then
      printf '[shell]\n' | tee "$MOVE/u-units/fivenines-shell-third@.service" \
        "$MOVE/u-units/fivenines-shell-third@.service.fivenines-new" > /dev/null
      mkdir "$MOVE/u-units/fivenines-shell@.service.d"
      printf '[Service]\n' > "$MOVE/u-units/fivenines-shell@.service.d/mine.conf"
    fi
    if [ -n "${MOVE_CUT_SHORT:-}" ]; then
      printf '[shell]\n' | tee "$MOVE/u-units/.fivenines-shell.socket.new" "$MOVE/u-units/.fivenines-mine.new" \
        "$MOVE/.u-sudoers-shell-ann.new" "$MOVE/.u-sudoers-shell-ann.trial" "$MOVE/..u-sudoers-shell-ann.trial.new" > /dev/null
    fi
    if [ -z "${MOVE_NO_ACCOUNTS:-}" ]; then
      printf 'shell-seb 64101\nshell-ann 64102 sudo\nshell-bob 64103\nshell-old 64104\nshell-cut\n' > "$MOVE/u-shell/accounts"
      # shellcheck disable=SC2059 # the lines a check gives instead
      [ -z "${MOVE_ACCOUNTS:-}" ] || printf "$MOVE_ACCOUNTS" > "$MOVE/u-shell/accounts"
      printf 'shell-seb 64101\nshell-ann 64102\nshell-bob 1003\nshell-cut 64105\n' > "$MOVE/shell-uids"
      printf '[shell]\n' > "$MOVE/u-sudoers-shell-ann"
    fi
    printf 'audit 7\n' > "$MOVE/u-run/places/1"
    printf 'audit 4294967295\n' > "$MOVE/u-run/places/2"
    if [ -n "${MOVE_ONLY_LIST:-}" ]; then
      rm -rf "$MOVE/u-run" "$MOVE/u-units" "$MOVE/u-shell"
      mkdir "$MOVE/u-shell" && printf 'shell-seb 64101\n' > "$MOVE/u-shell/accounts"
      [ -z "${MOVE_NOT_CLOSED:-}" ] || mkdir "$MOVE/u-shell/accounts-not-closed"
    fi
    [ -z "${MOVE_UNREADABLE:-}" ] || chmod 000 "$MOVE/u-shell/accounts"
    # PID:sessionid:cgroup, a word each.
    for _stray in ${MOVE_STRAYS:-}; do
      mkdir "$MOVE/u-proc/${_stray%%:*}"
      _stray_said=${_stray#*:}
      printf '%s' "${_stray_said%%:*}" > "$MOVE/u-proc/${_stray%%:*}/sessionid"
      printf '0::%s\n' "${_stray_said#*:}" > "$MOVE/u-proc/${_stray%%:*}/cgroup"
    done
    printf '%s' "${MOVE_AUDIT:-4294967295}" > "$MOVE/u-self/sessionid"
    printf '%s' "${MOVE_LOGIN:-1000}" > "$MOVE/u-self/loginuid"
    printf '0::%s\n' "${MOVE_CGROUP:-/user.slice/user-0.slice/session-7.scope}" > "$MOVE/u-self/cgroup"
    : > "$MOVE/shell-calls"
    printf '%s\n' "$MOVE_SHELL" > "$MOVE/shell-answers"
    printf 'fivenines-shell@0-12-0.service\n' > "$MOVE/shell-sessions"
    echo "${MOVE_CLEANER:-0}" > "$MOVE/shell-cleaner"
    if [ "$MOVE_SHELL" != none ]; then
      # shellcheck disable=SC2016
      printf '#!/bin/sh\nread -r answer rest < "%s"\n[ -z "$rest" ] || printf "%%s\\n" "$rest" > "%s"\necho "agent $*" >> "%s"\necho "the program says $answer"\n[ "$answer" != 0 ] || : > "%s"\nexit "$answer"\n' \
        "$MOVE/shell-answers" "$MOVE/shell-answers" "$MOVE/shell-calls" "$MOVE/shell-sessions" > "$MOVE/u-opt/fivenines-agent-linux-amd64/fivenines-agent-linux-amd64"
      # shellcheck disable=SC2016
      [ -z "${MOVE_REMOVES:-}" ] || sed -i '1a [ "$2" != remove ] || sed -i "/^shell-$3 /d" "'"$MOVE/shell-uids"'"' \
        "$MOVE/u-opt/fivenines-agent-linux-amd64/fivenines-agent-linux-amd64"
      chmod 755 "$MOVE/u-opt/fivenines-agent-linux-amd64/fivenines-agent-linux-amd64"
      ln -s fivenines-agent-linux-amd64/fivenines-agent-linux-amd64 "$MOVE/u-opt/fivenines_agent"
      mkdir "$MOVE/u-opt/fivenines-agent-linux-amd64/_internal"
      : > "$MOVE/u-opt/fivenines-agent-linux-amd64/_internal/library"
      chmod -R go-w "$MOVE/u-opt/fivenines-agent-linux-amd64"
      [ -z "${MOVE_LIBRARY:-}" ] || chmod "$MOVE_LIBRARY" "$MOVE/u-opt/fivenines-agent-linux-amd64/_internal/library"
    fi
    # shellcheck disable=SC2016
    sed -i 's/^root_only_chain() {$/root_only_chain() {\n    [ -z "${MOVE_NOT_ROOTS:-}" ]; return/;/^release_is_roots() {$/,/^}$/s/-user 0/-user '"${MOVE_ROOT:-$(id -u)}"'/' "$MOVE/run/fivenines_uninstall.sh"
  }
  # systemctl keeps the sessions of shell-sessions open until it is told to
  # end them (MOVE_STUCK: whatever it is told), and says whether the mark that
  # refuses a new one was there when the listener was stopped. A cleaner is
  # there for the first MOVE_CLEANER looks.
  # shellcheck disable=SC2016
  printf '#!/bin/sh\ncase "$*" in\n  list-units*reap*) read -r looks < "%s"; [ "$looks" -le 0 ] || { echo "$((looks - 1))" > "%s"; echo "fivenines-shell-reap@9.service loaded activating auto-restart A cleaner"; }; exit 0 ;;\nesac\ncase "$1" in\n  list-units) sed "s/\\$/ loaded active running A session/" "%s"; exit 0 ;;\n  kill) [ -n "${MOVE_STUCK:-}" ] || : > "%s" ;;\n  stop) [ ! -e "%s" ] || set -- "$@" "(mark)" ;;\nesac\necho "systemctl $*" >> "%s"\n' \
    "$MOVE/shell-cleaner" "$MOVE/shell-cleaner" "$MOVE/shell-sessions" "$MOVE/shell-sessions" "$MOVE/u-shell/off" "$MOVE/shell-calls" > "$MOVE/uninstbin/systemctl"
  for _tool in usermod loginctl; do
    # shellcheck disable=SC2016
    printf '#!/bin/sh\necho "%s $*" >> "%s"\n[ -z "${MOVE_NO_LOCK:-}" ]\n' "$_tool" "$MOVE/shell-calls" > "$MOVE/uninstbin/$_tool"
  done
  printf '#!/bin/sh\nexit 0\n' > "$MOVE/uninstbin/sleep"
  chmod 755 "$MOVE/uninstbin/systemctl" "$MOVE/uninstbin/usermod" "$MOVE/uninstbin/loginctl" "$MOVE/uninstbin/sleep"
  shell_calls() { sed "s|$MOVE/||g" "$MOVE/shell-calls" | tr '\n' ';'; }
  # What is left of the shell: its settings, the runtime directory, its units,
  # its sudo rules, the crontabs.
  shell_left() {
    (cd "$MOVE" && find u-shell u-run u-units/fivenines-shell* u-units/.f* u-sudoers-shell* .u-sudoers-shell* ..u-sudoers-shell* u-cron -type f 2>/dev/null | LC_ALL=C sort | tr '\n' ' ')
  }
  _closed='usermod --expiredate 1 --lock shell-seb;loginctl disable-linger shell-seb;loginctl terminate-user shell-seb;usermod --expiredate 1 --lock shell-ann;loginctl disable-linger shell-ann;loginctl terminate-user shell-ann;'
  _closed="$_closed$_closed"
  _units_off='systemctl disable --now fivenines-shell.socket;systemctl daemon-reload;systemctl reset-failed fivenines-shell*;'
  _removed='agent shell remove seb --yes;agent shell remove ann --yes;'
  _by_hand='systemctl stop fivenines-shell.socket (mark);systemctl kill --kill-who=main -s TERM fivenines-shell@0-12-0.service;'
  # Value: protects=a machine that never had the remote shell reads not one line about it and nothing of it is run, asked or locked;
  #   fails_when=the shell's part runs, or says anything, without a trace of the shell;
  #   why_new=the shell's removal is new; seam=the system paths rewritten; no_claim=none
  check "fivenines_uninstall.sh says and does nothing about a remote shell the machine never had" \
    "$(system_uninstall | cut -d'|' -f1)|$(grep -ci 'shell' "$MOVE/out")|$([ -e "$MOVE/shell-calls" ] && echo called)" "0|0|"
  # Value: protects=the uninstall turns the shell off through the program first, then removes the units, what runs, the keys, the settings and the sudo rules, and closes exactly the accounts the shell made (name AND number), and the list alone stays, every number it gave in it, owner-only and without sudo;
  #   fails_when=off is not the first call, a trace is left, an account of another number is closed, a number it gave loses its line, a cut line keeps one, another account's crontab goes, or sudo stays in the list;
  #   why_new=the shell's removal is new; seam=the program, systemctl, usermod, loginctl and id stubbed, root_only_chain answering yes;
  #   no_claim=a program that has "off"; accounts, processes and at jobs for real (ci/remote_shell_removal.py)
  check "fivenines_uninstall.sh turns the remote shell off first, removes it, and closes the accounts it made" \
    "$(MOVE_SHELL=0 system_uninstall | cut -d'|' -f1)|$(shell_calls)|$(shell_left)|$(tr '\n' ';' < "$MOVE/u-shell/accounts")|$(stat -c %a "$MOVE/u-shell/accounts")" \
    "0|agent shell off;${_removed}${_units_off}${_closed}|u-cron/cron/crontabs/seb u-shell/accounts |shell-seb 64101;shell-ann 64102;shell-bob 64103;shell-old 64104;|600"
  # Value: protects=no unit of the shell stays behind the program it runs, whatever a release calls it, nor what a killed update left beside it, and what the operator put beside them is theirs;
  #   fails_when=the units are removed by a list of names, a .fivenines-new file stays, or a drop-in directory goes with them;
  #   why_new=the two names were written in the script; seam=as above; no_claim=none
  check "fivenines_uninstall.sh removes every unit of the remote shell, one it does not know too, not a drop-in" \
    "$(MOVE_THIRD_UNIT=1 MOVE_SHELL=0 system_uninstall | cut -d'|' -f1)|$(shell_left)" \
    "0|u-cron/cron/crontabs/seb u-shell/accounts u-units/fivenines-shell@.service.d/mine.conf "
  # Value: protects=what a command of the shell leaves when it is killed while it writes a unit or a rule goes with the shell;
  #   fails_when=a hidden file of the shell stays in either directory, or one that is not the shell's goes;
  #   why_new=only the final names were removed; seam=as above; no_claim=none
  check "fivenines_uninstall.sh removes the files that a command of the remote shell was still writing" \
    "$(MOVE_CUT_SHORT=1 MOVE_SHELL=0 system_uninstall | cut -d'|' -f1)|$(shell_left)" \
    "0|u-cron/cron/crontabs/seb u-shell/accounts u-units/.fivenines-mine.new "
  rm -f "$MOVE"/.u-sudoers-shell-ann.* "$MOVE"/..u-sudoers-shell-ann.*
  # Value: protects=an account given by a command that was still at work when the shell was turned off is closed too, and its sudo rule goes;
  #   fails_when=the list is read for good, or the rules removed, before the agent's files are gone (its program can still be started until then);
  #   why_new=the list was read once, before "off"; seam=the account is given by the stub that removes the install directory; no_claim=the command itself
  printf 'echo "shell-eve 64106 sudo" >> "%s"\necho "shell-eve 64106" >> "%s"\n: > "%s"\n' \
    "$MOVE/u-shell/accounts" "$MOVE/shell-uids" "$MOVE/u-sudoers-shell-eve" > "$MOVE/while-removing"
  check "fivenines_uninstall.sh closes an account that was given while the shell was turned off" \
    "$(MOVE_SHELL=0 system_uninstall | cut -d'|' -f1)|$(grep -c 'usermod .*--lock shell-eve$' "$MOVE/shell-calls")|$(tr '\n' ';' < "$MOVE/u-shell/accounts")|$([ -e "$MOVE/u-sudoers-shell-eve" ] && echo sudo)" \
    "0|1|shell-seb 64101;shell-ann 64102;shell-bob 64103;shell-old 64104;shell-eve 64106;|"
  rm -f "$MOVE/while-removing" "$MOVE/u-sudoers-shell-eve"
  # Value: protects=an uninstall that stops halfway (killed, the machine restarted) leaves nobody with an account of the shell and a rule of sudo;
  #   fails_when=the rules or the accounts wait for the agent's files to be gone;
  #   why_new=they did; seam=the stub that removes the install directory kills the uninstaller instead; no_claim=a real restart
  # shellcheck disable=SC2016 # the stub's own parent
  printf 'kill -KILL "$PPID"\nexit 0\n' > "$MOVE/while-removing"
  check "fivenines_uninstall.sh, killed while the agent's files are removed, leaves no rule of sudo and no open account" \
    "$(MOVE_SHELL=0 system_uninstall | cut -d'|' -f1)|$([ -d "$MOVE/u-opt/fivenines-agent-linux-amd64" ] && echo halfway)|$([ -e "$MOVE/u-sudoers-shell-ann" ] && echo sudo)|$(sed -n 's/^usermod .*--lock //p' "$MOVE/shell-calls" | tr '\n' ' ')" \
    "137|halfway||shell-seb shell-ann "
  rm -f "$MOVE/while-removing"
  # Value: protects=the operator reads what happens to people's accounts before it happens: each by name, who had sudo, which one is left alone; and at the end what stays of them, with what deletes it;
  #   fails_when=the text comes after "off", leaves out an account or sudo, or the end names an account that is somebody else's;
  #   why_new=the shell's removal is new; seam=as above, the accounts stay since the removal is a stub; no_claim=none
  check "fivenines_uninstall.sh says what happens to the accounts before it does it, and at its end what stays" \
    "$(MOVE_SHELL=0 system_uninstall | cut -d'|' -f1)|$(sed '/the program says/,$d' "$MOVE/out" | grep -c -e 'accounts it made are removed: shell-seb shell-ann\. ' -e 'With sudo until now: shell-ann\. ' -e 'account shell-bob (number 1003) is not known' -e 'account shell-cut (number 64105) is not known')|$(sed '1,/the program says/d' "$MOVE/out" | grep -o 'userdel -r .*' | tr '\n' ';')|$(grep -c shell-old "$MOVE/out")" \
    "0|4|userdel -r shell-seb;userdel -r shell-ann;|0"
  # Value: protects=a label given again has several lines: the account of today is closed by its own, the older ones are no other account and are not said, and a list that names nobody any more goes with the rest;
  #   fails_when=an older line makes the account of today read as somebody else's, or closes it, or a list of removed accounts keeps the directory;
  #   why_new=a number is never given twice, so a name can have more than one; seam=id stubbed; no_claim=none
  check "fivenines_uninstall.sh finds the account of today among the lines of its name" \
    "$(MOVE_ACCOUNTS='shell-seb 64090\nshell-seb 64101\nshell-seb 64095\nshell-seb 64101\nshell-bob 64103\nshell-bob 64107\n' MOVE_SHELL=0 system_uninstall | cut -d'|' -f1)|$(grep usermod "$MOVE/shell-calls")|$(grep -c 'shell-seb (number' "$MOVE/out")|$(grep -c 'shell-bob (number' "$MOVE/out")|$(tr '\n' ';' < "$MOVE/u-shell/accounts")" \
    "0|usermod --expiredate 1 --lock shell-seb
usermod --expiredate 1 --lock shell-seb|0|1|shell-seb 64090;shell-seb 64101;shell-seb 64095;shell-bob 64103;shell-bob 64107;"
  # Value: protects=the operator reads which home directories of removed accounts stay, where useradd makes them on this machine (/home when it names no place), with what deletes each;
  #   fails_when=one is not named, is looked for under /home alone or named by a link, or is touched;
  #   why_new=nothing said that they are left; seam=/home rewritten, useradd stubbed; no_claim=who puts them aside
  mkdir -p "$MOVE/u-homes" "$MOVE/u-srv/our homes"
  ln -s "u-srv/our homes" "$MOVE/u-link"
  for _homes in "u-homes" "u-srv/our homes u-link"; do
    _in=${_homes% u-link}
    mkdir -p "$MOVE/$_in/shell-old.64104" "$MOVE/$_in/shell-seb" "$MOVE/$_in/shell-old.1"
    : > "$MOVE/$_in/shell-old.64104/mine"
    _said_by=""
    case "$_homes" in *u-link) _said_by="$MOVE/u-link" ;; esac
    check "fivenines_uninstall.sh names the home directories of removed accounts, and leaves them: in $_in" \
      "$(MOVE_HOMES="$_said_by" MOVE_ACCOUNTS='shell-old 64104\nshell-old 64108\n' MOVE_SHELL=0 system_uninstall | cut -d'|' -f1)|$(sed "s|$MOVE/||g" "$MOVE/out" | sed -n "s/^The home directory of shell-old stays.*: rm/rm/p")|$(find "$MOVE/$_in" | wc -l | tr -d ' ')|$(tr '\n' ';' < "$MOVE/u-shell/accounts")" \
      "0|rm -r '$_in/shell-old.64104'|5|shell-old 64104;shell-old 64108;"
    rm -rf "${MOVE:?}/$_in"
  done
  rm -rf "$MOVE/u-srv" "$MOVE/u-link"
  # Value: protects=a number the shell gave is never given again, whatever is left of its account, since its files can be anywhere on the disk; the last lines of the uninstall say which file stays, why, and how to delete it;
  #   fails_when=the list goes with its last account, stays without a number, or is taken for a remote shell at the next uninstall;
  #   why_new=the list went once no account and no home of it was left; seam=id stubbed; no_claim=none
  shell_list_said() { sed "s|$MOVE/||g" "$MOVE/out" | tail -n 3 | cut -d: -f1 | tr '\n' ';'; }
  _list_stays='u-shell/accounts stays;It can be deleted by hand if this machine never gets a remote shell again;fivenines agent uninstallation complete.;'
  check "fivenines_uninstall.sh leaves the list as soon as it holds a number, and says why at its end" \
    "$(MOVE_ACCOUNTS='shell-old 64104 sudo\nshell-cut\n' MOVE_SHELL=0 system_uninstall | cut -d'|' -f1)|$(cat "$MOVE/u-shell/accounts")|$(ls -A "$MOVE/u-shell")|$(shell_list_said)" \
    "0|shell-old 64104|accounts|$_list_stays"
  check "fivenines_uninstall.sh does nothing about a remote shell where its list alone is left, and says why it stays" \
    "$(MOVE_ONLY_LIST=1 MOVE_SHELL=0 system_uninstall | cut -d'|' -f1)|$(shell_calls)|$(cat "$MOVE/u-shell/accounts")|$(shell_list_said)|$(grep -c 'taken off' "$MOVE/out")" \
    "0||shell-seb 64101|$_list_stays|0"
  check "fivenines_uninstall.sh removes a list that holds no number" \
    "$(MOVE_ACCOUNTS='shell-cut\n' MOVE_SHELL=0 system_uninstall | cut -d'|' -f1)|$([ -e "$MOVE/u-shell" ] && echo kept)|$(grep -c 'by hand' "$MOVE/out")" "0||0"
  check "fivenines_uninstall.sh leaves nothing of a remote shell that made no account" \
    "$(MOVE_NO_ACCOUNTS=1 MOVE_SHELL=0 system_uninstall | cut -d'|' -f1)|$([ -e "$MOVE/u-shell" ] && echo kept)|$(shell_left)|$(grep -c 'userdel\|The accounts' "$MOVE/out")" \
    "0||u-cron/cron/crontabs/seb u-cron/cron/crontabs/shell-seb |0"
  # Value: protects=a release without "shell off" (2: a rollback left the units above it) or without a program is no error: the mark is written, the listener stopped, the session's program told, the rest as ever; a 1 is asked again once, and a program that keeps failing is said and done by hand;
  #   fails_when=2 is read as a failure or shown, the sessions stay open, the listener stops before the mark, or a 1 is not asked again;
  #   why_new=the shell's removal is new; seam=as above; no_claim=systemd itself (ci/remote_shell_removal.py)
  for _case in "2|agent shell off;${_by_hand}|0" "none|${_by_hand}|0" "1 0|agent shell off;agent shell off;${_removed}|0" "1 1|agent shell off;agent shell off;${_by_hand}|1"; do
    _answers=${_case%%|*}
    _expected=${_case#*|}
    check "fivenines_uninstall.sh ends the remote shell when its program answers: $_answers" \
      "$(MOVE_SHELL="$_answers" system_uninstall | cut -d'|' -f1)|$(shell_calls)|$(shell_left)|$(grep -c 'its own command failed' "$MOVE/out")|$(grep -c 'the program says 2' "$MOVE/out")" \
      "0|${_expected%|*}${_units_off}${_closed}|u-cron/cron/crontabs/seb u-shell/accounts |${_expected##*|}|0"
  done
  # Value: protects=each account the shell made is removed by the program, which knows what it gave, then closed by this script whatever the program answered: one that has no such command (2) or does not end (124) is not asked for the next, any failure is said, a 1 once it was asked again;
  #   fails_when=an account of another number or one deleted since is asked for, the answer spares the closing, it is asked without --yes (then it asks a question, and changes nothing), or one that hangs is waited for at each account;
  #   why_new=this script closed them alone; seam=as above; no_claim=the command itself (ci/remote_shell_removal.py)
  for _case in "0 2|agent shell remove seb --yes;|0" "0 124|agent shell remove seb --yes;|1" "0 3 0|${_removed}|1" "0 1 1 0|agent shell remove seb --yes;${_removed}|1"; do
    _answers=${_case%%|*}
    _expected=${_case#*|}
    check "fivenines_uninstall.sh closes the accounts itself when the program answers, off then each removal: $_answers" \
      "$(MOVE_SHELL="$_answers" system_uninstall | cut -d'|' -f1)|$(shell_calls)|$(shell_left)|$(grep -c 'its own command (exit\|^Its own command did not' "$MOVE/out")" \
      "0|agent shell off;${_expected%|*}${_units_off}${_closed}|u-cron/cron/crontabs/seb u-shell/accounts |${_expected##*|}"
  done
  # Value: protects=the operator reads each answer of the program, the one before it is asked again too, and never that an account was not removed when it is gone, whatever the program answered then;
  #   fails_when=the first answer is lost, an account that is gone is asked for again or said not to be removed, or the next one is not asked for;
  #   why_new=the last answer alone was shown, and the exit status alone read; seam=as above, the program takes the account from id; no_claim=what makes the command answer so
  for _case in "0 1 1 0||agent shell remove seb --yes;${_removed}|2|1|${_closed}" "0 1 0|1|${_removed}|1|0|" "0 124 0|1|${_removed}|0|0|"; do
    IFS='|' read -r _answers _gone _asked _ones _said _shut << EOF
$_case
EOF
    check "fivenines_uninstall.sh shows each answer, and reads whether the account is there: $_answers${_gone:+, gone}" \
      "$(MOVE_REMOVES="$_gone" MOVE_SHELL="$_answers" system_uninstall | cut -d'|' -f1)|$(shell_calls)|$(grep -c 'the program says 1$' "$MOVE/out")|$(grep -c 'its own command (exit\|^Its own command did not' "$MOVE/out")" \
      "0|agent shell off;${_asked}${_units_off}${_shut}|$_ones|$_said"
  done
  # Value: protects=the program that ends what a killed session left has 30 seconds, is stopped before its unit and its release go, and what it had not ended yet is ended here;
  #   fails_when=its unit is removed under it (systemd starts it again every 10 seconds with no program there), it is stopped at once, or what the session left stays;
  #   why_new=nothing looked for that program; seam=as above, sleep stubbed; no_claim=the real one (ci/remote_shell_removal.py)
  for _case in "3|" "31|systemctl stop fivenines-shell-reap@*;"; do
    sleep 60 &
    _stray=$!
    check "fivenines_uninstall.sh waits for the cleaner, 30 seconds at most, and ends what a session left: seen ${_case%%|*} times" \
      "$(MOVE_CLEANER="${_case%%|*}" MOVE_STRAYS="$_stray:7:/user.slice/user-0.slice/session-c3.scope" MOVE_SHELL=0 system_uninstall | cut -d'|' -f1)|$(shell_calls)|$(grep -c 'Waiting for what a session left' "$MOVE/out")|$(cat "/proc/$_stray/status" 2> /dev/null | grep -c '^State:[[:space:]]*[^ZX[:space:]]')" \
      "0|agent shell off;${_removed}${_case#*|}${_units_off}${_closed}|1|0"
    kill "$_stray" 2> /dev/null
    wait "$_stray" 2> /dev/null
  done
  # Value: protects=what sudo moved from a session's unit to the unit of a login is ended by its audit session; what root put in a unit of its own (a virtual machine, a container) goes on, and so does what is in the unit of cron or ssh; 4294967295, which every service of the machine has, ends nothing;
  #   fails_when=a program of the session is left, a virtual machine started in it is killed, one of cron's is, or one without an audit session;
  #   why_new=the shell's removal is new; seam=u-proc for /proc, holding four programs of this test; no_claim=the kernel's own numbers (ci/remote_shell_removal.py)
  _strays=""
  for _place in 7:/user.slice/user-0.slice/session-c3.scope 7:/qemu.slice/100.scope 7:/system.slice/cron.service 4294967295:/user.slice/user-0.slice/session-c3.scope; do
    sleep 60 &
    _strays="$_strays $!:$_place"
  done
  _status=$(MOVE_STRAYS="$_strays" MOVE_SHELL=2 system_uninstall | cut -d'|' -f1)
  _runs=""
  for _stray in $_strays; do
    _pid=${_stray%%:*}
    if kill -0 "$_pid" 2>/dev/null && ! grep -q '^State:.*Z' "/proc/$_pid/status"; then
      _runs="$_runs ${_stray#*:}"
      kill "$_pid"
    fi
    wait "$_pid" 2>/dev/null
  done
  check "fivenines_uninstall.sh ends by hand what sudo moved to another login, not what is in a unit of root's or of cron's" \
    "$_status|$_runs" "0| 7:/qemu.slice/100.scope 7:/system.slice/cron.service 4294967295:/user.slice/user-0.slice/session-c3.scope"
  # Value: protects=two rules, by the whole path of the unit, systemd's own hierarchy first: what ends with a session of the shell, and what ends with a login of an account, where cron, at and ssh count too;
  #   fails_when=the name of a unit is found inside a container's path, a user's manager counts whoever started the program, the unified line wins over systemd's, or cron counts for a session;
  #   why_new=the rules are new; seam=/proc rewritten; no_claim=none
  sed -n '/^unit_of()/,/^}/p;/^ends_with_sessions()/,/^}/p;/^ends_with_logins()/,/^}/p' "$ROOT/fivenines_uninstall.sh" \
    | sed "s|/sys/fs/cgroup/cgroup.controllers|$MOVE/one-tree|" > "$MOVE/ends.sh"
  mkdir -p "$MOVE/place"
  printf 64101 > "$MOVE/place/loginuid"
  # The places on stdin that count for the rule named, as the version of cgroups
  # that has such rows says them.
  # shellcheck disable=SC1091 # made just above
  places() (
    . "$MOVE/ends.sh"
    while read -r _place; do
      printf '%b\n' "$_place" > "$MOVE/place/cgroup"
      case "$_place" in *name=systemd*) rm -f "$MOVE/one-tree" ;; *) : > "$MOVE/one-tree" ;; esac
      if "$1" "$MOVE/place"; then printf '%s\n' "$_place"; fi
    done
  )
  cat > "$MOVE/places.session" << 'EOF'
0::/
0::/system.slice/fivenines-shell@0-12-0.service
0::/system.slice/system-fivenines\\x2dshell.slice/fivenines-shell@0-12-0.service
0::/user.slice/user-0.slice/session-c3.scope
0::/user.slice/user-1000.slice/session-7.scope
0::/user.slice/user-64101.slice/user@64101.service/app.slice/run-1.scope
4:pids:/x\n1:name=systemd:/user.slice/user-0.slice/session-1.scope\n0::/qemu.slice/100.scope
EOF
  cat > "$MOVE/places.login" << 'EOF'
0::/system.slice/cron.service
0::/system.slice/crond.service
0::/system.slice/atd.service
0::/system.slice/ssh.service
0::/system.slice/sshd.service
0::/system.slice/system-ssh.slice/ssh@0-22-1.service
0::/system.slice/system-sshd.slice/sshd@0-22-1.service
EOF
  cat > "$MOVE/places.other" << 'EOF'
0::/qemu.slice/100.scope
0::/machine.slice/libpod-0a1b.scope/container
0::/machine.slice/libpod-0a1b.scope/system.slice/cron.service
0::/lxc/101/ns/system.slice/ssh.service
0::/system.slice/docker-0a1b.scope/user.slice/user-0.slice/session-1.scope
0::/user.slice/user-1000.slice/user@1000.service/app.slice/run-1.scope
0::/user.slice/user-1000.slice/user@64101.service
0::/user.slice/user-64101.slice/run-1.scope
0::/machine.slice/cron.service
0::/system.slice/nginx.service
0::/system.slice/cron.service.d
1:name=systemd:/qemu.slice/100.scope\n0::/user.slice/user-0.slice/session-1.scope
EOF
  for _rule in "ends_with_sessions places.session" "ends_with_logins places.session places.login"; do
    check "fivenines_uninstall.sh, ${_rule%% *}: the units that count, and no other" \
      "$(cat "$MOVE/places.session" "$MOVE/places.login" "$MOVE/places.other" | places "${_rule%% *}")" \
      "$(cd "$MOVE" && for _file in ${_rule#* }; do cat "$_file"; done)"
  done
  # Value: protects=where the machine has one tree of groups, the kernel's row 0:: is the one that is read, and so it is without that tree when no row has systemd's name;
  #   fails_when=a row of another name is read there, or the unit is not known where there is neither;
  #   why_new=which tree is read depends on the machine; seam=as above; no_claim=the kernel's rows
  : > "$MOVE/one-tree"
  printf '1:name=systemd:/\n0::/system.slice/run-r12.scope\n' > "$MOVE/place/cgroup"
  # shellcheck disable=SC1091 # made just above
  _said=$(. "$MOVE/ends.sh"; unit_of "$MOVE/place")
  rm -f "$MOVE/one-tree"
  check "fivenines_uninstall.sh reads the unit of a process in systemd's own tree" \
    "$_said" "/system.slice/run-r12.scope"
  printf '4:memory:/\n0::/system.slice/run-r12.scope\n' > "$MOVE/place/cgroup"
  # shellcheck disable=SC1091 # made just above
  _said=$(. "$MOVE/ends.sh"; unit_of "$MOVE/place")
  check "fivenines_uninstall.sh reads the row of the kernel where systemd names no tree" \
    "$_said" "/system.slice/run-r12.scope"
  # Value: protects=where the machine has several trees of groups, a process whose first thread ended is where its other threads are, and nowhere when none of them says it;
  #   fails_when=the first thread alone is asked;
  #   why_new=version 1 shows such a process at the root (measured on Rocky Linux 8); seam=as above; no_claim=the kernel's rows
  mkdir -p "$MOVE/place/task/5" "$MOVE/place/task/6" "$MOVE/place/task/7"
  printf '7:pids:/\n1:name=systemd:/\n0::/\n' | tee "$MOVE/place/cgroup" > "$MOVE/place/task/5/cgroup"
  # shellcheck disable=SC1091 # made just above
  _said=$(. "$MOVE/ends.sh"; unit_of "$MOVE/place")
  printf 'State:\tZ (zombie)\n' > "$MOVE/place/status"
  # shellcheck disable=SC1091 # made just above
  _said="$_said <$(. "$MOVE/ends.sh"; unit_of "$MOVE/place")>"
  printf '1:name=systemd:/system.slice/run-r13.scope\n0::/\n' > "$MOVE/place/task/6/cgroup"
  # shellcheck disable=SC1091 # made just above
  _said="$_said $(. "$MOVE/ends.sh"; unit_of "$MOVE/place")"
  rm -r "$MOVE/place/task" "$MOVE/place/status"
  check "fivenines_uninstall.sh asks the other threads of a process whose first one ended" \
    "$_said" "/ <> /system.slice/run-r13.scope"
  check "fivenines_uninstall.sh: the unit of cron counts for an account, not for a session" \
    "$(echo '0::/system.slice/cron.service' | places ends_with_logins)|$(echo '0::/system.slice/cron.service' | places ends_with_sessions)" "0::/system.slice/cron.service|"
  # Value: protects=every program of a closed account is found: those of its number wherever they are, those it started under another number by the audit's (sudo, a range of its own), one that a tracer of another account holds (t) included; the dead are not waited for, and what root put in a unit of its own is not touched;
  #   fails_when=a state but Z and X reads as dead, or one of those two as alive, the audit's number is not read, or it is believed for a virtual machine;
  #   why_new=t was read as dead, and a program started with sudo was not seen; seam=/proc rewritten; no_claim=none
  sed -n '/^unit_of()/,/^}/p;/^ends_with_sessions()/,/^}/p;/^ends_with_logins()/,/^}/p;/^runs_for()/,/^}/p;/^account_processes()/,/^}/p' "$ROOT/fivenines_uninstall.sh" | sed "s|/proc/|$MOVE/states/|g" > "$MOVE/states.sh"
  # PID, state, number of the account, the audit's, unit.
  while read -r _pid _state _uid _login _place; do
    mkdir -p "$MOVE/states/$_pid"
    printf 'Name:\tx\nState:\t%s (word)\nUid:\t%s\t%s\t%s\t%s\n' "$_state" "$_uid" "$_uid" "$_uid" "$_uid" > "$MOVE/states/$_pid/status"
    printf '%s' "$_login" > "$MOVE/states/$_pid/loginuid"
    printf '0::%s\n' "$_place" > "$MOVE/states/$_pid/cgroup"
  done << 'EOF'
11 R 64101 64101 /system.slice/fivenines-shell@0-12-0.service
12 S 64101 4294967295 /qemu.slice/100.scope
13 D 64101 4294967295 /
14 T 64101 1000 /user.slice/user-1000.slice/session-7.scope
15 t 64101 64101 /user.slice/user-64101.slice/user@64101.service
16 I 64101 64101 /system.slice/cron.service
17 Z 64101 64101 /user.slice/user-0.slice/session-c3.scope
18 X 64101 64101 /user.slice/user-0.slice/session-c3.scope
21 S 0 64101 /user.slice/user-0.slice/session-c3.scope
22 S 231072 64101 /system.slice/cron.service
23 Z 0 64101 /user.slice/user-0.slice/session-c3.scope
24 S 0 64101 /qemu.slice/100.scope
25 S 0 64101 /machine.slice/libpod-0a1b.scope/container
26 S 0 641010 /user.slice/user-0.slice/session-c3.scope
27 S 0 4294967295 /system.slice/cron.service
EOF
  # shellcheck disable=SC1091 # made just above
  check "fivenines_uninstall.sh finds an account's programs in every state but dead, under another number too" \
    "$(. "$MOVE/states.sh"; account_processes 64101 | sort | tr '\n' ' ')" "11 12 13 14 15 16 21 22 "
  # Value: protects=nothing of another account is ended nor deleted when it has the number of one the shell made: that one is locked, its crontab goes, and what is left to do by hand is said, exit 1; the same where the accounts cannot be listed for sure;
  #   fails_when=a process or an at job is taken by a number that two accounts have, logind (which knows accounts by number) is told to end one, or nothing says it;
  #   why_new=the shell's own command refuses such an account, and this script then closed it; seam=/proc and /var/spool rewritten, every command that acts a function; no_claim=who gave the number twice
  sed -n '/^unit_of()/,/^}/p;/^ends_with_sessions()/,/^}/p;/^ends_with_logins()/,/^}/p;/^runs_for()/,/^}/p;/^account_processes()/,/^}/p;/^number_is_shared()/,/^}/p;/^close_shell_account()/,/^}/p;/^end_what_sessions_left()/,/^}/p' "$ROOT/fivenines_uninstall.sh" \
    | sed "s|/proc/|$MOVE/closed/|g;s|/var/spool|$MOVE/closed-spool|g;s|/run/systemd/system|$MOVE|g;s|/run/fivenines-shell|$MOVE/closed-run|g" > "$MOVE/closed.sh"
  # Two programs of 64101 (one as root) and one of 1003. The first that is killed
  # goes, and the number of the second is then a program of somebody else's.
  # shellcheck disable=SC1091,SC2329 # made just above; called by what is read there
  closes() (
    rm -rf "$MOVE/closed" "$MOVE/closed-spool" "$MOVE/closed-run"
    mkdir -p "$MOVE/closed-spool/at" "$MOVE/closed-spool/cron/crontabs" "$MOVE/closed-run/places"
    printf 'audit 7\n' > "$MOVE/closed-run/places/1"
    : | tee "$MOVE/closed-spool/at/of-64101" "$MOVE/closed-spool/at/of-1003" "$MOVE/closed-spool/cron/crontabs/shell-seb"
    program() {
      mkdir -p "$MOVE/closed/$1"
      printf 'State:\tS (word)\nUid:\t%s\t%s\t%s\t%s\n' "$2" "$2" "$2" "$2" > "$MOVE/closed/$1/status"
      printf '%s' "$3" > "$MOVE/closed/$1/loginuid"
      printf '%s' "$4" > "$MOVE/closed/$1/sessionid"
      printf '0::/user.slice/user-0.slice/session-c3.scope\n' > "$MOVE/closed/$1/cgroup"
    }
    program 11 64101 64101 7
    program 22 0 64101 7
    program 33 1003 1003 9
    . "$MOVE/closed.sh"
    _listed=$1
    shift
    getent() { [ "$_listed" != fails ] && printf '%b' "$_listed"; }
    stat() { echo "${3##*-}"; }
    sleep() { :; }
    usermod() { echo "usermod $*"; }
    loginctl() { echo "loginctl $*" >> "$MOVE/closed/said"; }
    step_failed() { case "$1" in *64101*shell-seb*"ps -fu 64101"*) echo said ;; *) echo "$1" ;; esac; }
    kill() {
      echo "kill $*"
      rm -rf "$MOVE/closed/$2"
      program 22 1003 1003 9
    }
    "$@"
    cat "$MOVE/closed/said" 2> /dev/null
    (cd "$MOVE/closed-spool" && find . -type f | LC_ALL=C sort)
  )
  # Value: protects=a process is ended only when it is still one of the account, or of the session, at the instant of its own kill;
  #   fails_when=all the numbers of a list are killed at once, or one is killed that was given to another program since;
  #   why_new=the list was killed as it was; seam=as above; no_claim=the instant between the look and the kill
  check "fivenines_uninstall.sh looks at a process again before it ends it: what a session left" \
    "$(closes fails end_what_sessions_left | tr '\n' ' ')" "kill -KILL 11 ./at/of-1003 ./at/of-64101 ./cron/crontabs/shell-seb "
  _seb='shell-seb:x:64101:100::\n'
  for _case in "one more, of another number|${_seb}bob:x:641010:100::\n|alone" "one listed twice|$_seb$_seb|alone" \
    "another of that number|${_seb}bob:x:64101:100::\n|shared" "another before it|bob:x:64101:100::\n$_seb|shared" \
    "a list without it|bob:x:1003:100::\n|shared" "no list|fails|shared"; do
    IFS='|' read -r _what _listed _is << EOF
$_case
EOF
    _expected="usermod --expiredate 1 --lock shell-seb said ./at/of-1003 ./at/of-64101 "
    [ "$_is" = shared ] || _expected="usermod --expiredate 1 --lock shell-seb kill -KILL 11 loginctl disable-linger shell-seb loginctl terminate-user shell-seb ./at/of-1003 "
    check "fivenines_uninstall.sh closes an account by its number only when no other has it: $_what" \
      "$(closes "$_listed" close_shell_account shell-seb 64101 | tr '\n' ' ')" "$_expected"
  done
  check "fivenines_uninstall.sh goes on without an account whose number is another's, says it, and exits 1" \
    "$(MOVE_SHARED=64101 MOVE_SHELL=0 system_uninstall | cut -d'|' -f1)|$(shell_calls)|$(shell_left)|$(grep -c 'ERROR: the number 64101 of the account shell-seb is another' "$MOVE/out")|$(grep -c 'ERROR: the number 64102' "$MOVE/out")" \
    "1|agent shell off;${_removed}${_units_off}$(printf '%s' "$_closed" | sed 's/loginctl [a-z-]* shell-seb;//g')|u-cron/cron/crontabs/seb u-shell/accounts |2|0"
  check "fivenines_uninstall.sh kills a session that does not end, says so, removes the rest, and exits 1" \
    "$(MOVE_STUCK=1 MOVE_SHELL=2 system_uninstall | cut -d'|' -f1)|$(shell_calls)|$(shell_left)|$(grep -c 'ERROR: a session of the remote shell did not end: fivenines-shell@0-12-0.service' "$MOVE/out")" \
    "1|agent shell off;${_by_hand}systemctl kill -s KILL fivenines-shell@0-12-0.service;${_units_off}${_closed}|u-cron/cron/crontabs/seb u-shell/accounts |1"
  # Value: protects=root runs no program and closes no account on the word of a file somebody else could have written: said, exit 1, the list left as it is;
  #   fails_when=the program or the list is used without root_only_chain;
  #   why_new=the shell's removal is new; seam=root_only_chain answering no; no_claim=root_only_chain itself
  check "fivenines_uninstall.sh trusts neither a program nor a list that others could write" \
    "$(MOVE_NOT_ROOTS=1 MOVE_SHELL=0 system_uninstall | cut -d'|' -f1)|$(shell_calls)|$(shell_left)|$(wc -l < "$MOVE/u-shell/accounts" | tr -d ' ')|$(grep -c 'not a file only root can change' "$MOVE/out")" \
    "1|${_by_hand}${_units_off}|u-cron/cron/crontabs/seb u-cron/cron/crontabs/shell-seb u-shell/accounts |5|1"
  # Value: protects=a list of the shell's accounts that cannot be read keeps all its numbers: said, exit 1, left as it is;
  #   fails_when=a read that fails counts as an empty list, which is then removed or written again;
  #   why_new=the status of the read was lost in a pipe; seam=as above, the file made unreadable; no_claim=a disk that fails halfway
  check "fivenines_uninstall.sh keeps a list of accounts that it cannot read" \
    "$(MOVE_UNREADABLE=1 MOVE_SHELL=0 system_uninstall | cut -d'|' -f1)|$(chmod 600 "$MOVE/u-shell/accounts" && wc -l < "$MOVE/u-shell/accounts" | tr -d ' ')|$(ls -A "$MOVE/u-shell")|$(grep -c 'usermod\|remove' "$MOVE/shell-calls")|$(grep -c 'accounts cannot be read' "$MOVE/out")|$(grep -c 'deleted by hand' "$MOVE/out")" \
    "1|5|accounts
accounts-not-closed|0|1|0"
  # Value: protects=an uninstall typed again names the list that it still cannot read, and never says that it is complete, nor that the list can be deleted;
  #   fails_when=a list that cannot be used counts for one whose accounts were closed;
  #   why_new=the check above is the first uninstall; seam=as above; no_claim=none
  check "fivenines_uninstall.sh, typed again, still names a list of accounts that it cannot read" \
    "$(MOVE_ONLY_LIST=1 MOVE_UNREADABLE=1 MOVE_SHELL=none system_uninstall | cut -d'|' -f1)|$(chmod 600 "$MOVE/u-shell/accounts" && ls -A "$MOVE/u-shell")|$(grep -c 'accounts cannot be read' "$MOVE/out")|$(grep -c 'deleted by hand\|complete' "$MOVE/out")" \
    "1|accounts
accounts-not-closed|1|0"
  # Value: protects=an uninstall typed again, once root has put the list right, closes the accounts it names, and says that they stay locked only then;
  #   fails_when=what the uninstall before left beside the list is not looked at, or stays after this one;
  #   why_new=the list alone was read as a shell whose accounts were closed; seam=as above; no_claim=none
  check "fivenines_uninstall.sh, typed again, closes the accounts of a list that was put right" \
    "$(MOVE_ONLY_LIST=1 MOVE_NOT_CLOSED=1 MOVE_SHELL=none system_uninstall | cut -d'|' -f1)|$(grep -c 'usermod .*--lock shell-seb$' "$MOVE/shell-calls")|$(ls -A "$MOVE/u-shell")|$(grep -c '^The account shell-seb stays, locked' "$MOVE/out")" \
    "0|2|accounts|1"
  # Value: protects=an account that an uninstall could not lock is never said to be locked, and the next uninstall tries again: nothing says that the list can be deleted;
  #   fails_when=the list alone decides, or what the uninstall before left goes with the rest;
  #   why_new=a list that can be read counted for accounts that are closed; seam=as above, usermod fails; no_claim=why it fails
  check "fivenines_uninstall.sh leaves its trace while an account is not locked, and says so" \
    "$(MOVE_ONLY_LIST=1 MOVE_NOT_CLOSED=1 MOVE_NO_LOCK=1 MOVE_SHELL=none system_uninstall | cut -d'|' -f1)|$(ls -A "$MOVE/u-shell")|$(grep -c '^The account shell-seb stays, and could not be locked' "$MOVE/out")|$(grep -c '^The account shell-seb stays, locked\|deleted by hand' "$MOVE/out")" \
    "1|accounts
accounts-not-closed|1|0"
  # Value: protects=root runs the live release only when every file it loads is root's alone, and says why it does not;
  #   fails_when=the path of the program alone is looked at: one library that others can write, or that another account owns, is code run as root;
  #   why_new=only the path was; seam=root's number replaced by this account's, or by another one; no_claim=root_only_chain itself
  for _case in "775 $(id -u)" "646 $(id -u)" "644 0"; do
    check "fivenines_uninstall.sh does not run a release with a file that is not root's alone: mode ${_case% *}, $([ "${_case#* }" = 0 ] && echo "another owner" || echo "root's")" \
      "$(MOVE_LIBRARY=${_case% *} MOVE_ROOT=${_case#* } MOVE_SHELL=0 system_uninstall | cut -d'|' -f1)|$(shell_calls)|$(shell_left)|$(grep -c 'its program is not run' "$MOVE/out")" \
      "0|${_by_hand}${_units_off}${_closed}|u-cron/cron/crontabs/seb u-shell/accounts |1"
  done
  check "fivenines_uninstall.sh asks nothing of systemd where it does not run, and removes the remote shell all the same" \
    "$(MOVE_NOT_BOOTED=1 MOVE_SHELL=0 system_uninstall | cut -d'|' -f1)|$(shell_calls)|$(shell_left)" \
    "0|usermod --expiredate 1 --lock shell-seb;usermod --expiredate 1 --lock shell-ann;usermod --expiredate 1 --lock shell-seb;usermod --expiredate 1 --lock shell-ann;|u-cron/cron/crontabs/seb u-shell/accounts "
  # Value: protects=an uninstall started inside a session of the remote shell is refused before anything is touched, also under a sudo that left the session's cgroup;
  #   fails_when=only the cgroup, or only the audit session, is read, or the refusal comes after a removal;
  #   why_new=the shell's removal is new; seam=/proc/self rewritten; no_claim=the kernel's own numbers after a sudo that moved, proven nowhere yet (a session's own cgroup: ci/remote_shell_removal.py)
  for _inside in "7|/user.slice/user-0.slice/session-c3.scope" "4294967295|/system.slice/system-shell.slice/fivenines-shell@0-12-0.service"; do
    check "fivenines_uninstall.sh refuses to run in a session of the remote shell (audit ${_inside%%|*})" \
      "$(MOVE_AUDIT="${_inside%%|*}" MOVE_CGROUP="${_inside#*|}" MOVE_SHELL=0 system_uninstall | cut -d'|' -f1)|$(shell_calls)|$(ls "$MOVE/u-etc")|$(find "$MOVE/u-shell" -type f | wc -l | tr -d ' ')|$(grep -c 'Nothing was removed' "$MOVE/out")" \
      "1||TOKEN|4|1"
  done
  # Value: protects=an uninstall started from a login of an account the shell made (ssh, cron), which is no session of the shell, is refused too: closing the account would end it halfway;
  #   fails_when=only the sessions of the shell are looked for, or the number of an account it did not make stops an uninstall;
  #   why_new=an account's programs are found by the audit's number now, this script among them; seam=/proc/self rewritten; no_claim=a real login
  for _login in "64102 1||TOKEN|1" "1003 0" "64104 0" "4294967295 0"; do
    check "fivenines_uninstall.sh in a login of the account ${_login%% *}: exit ${_login#* }" \
      "$(MOVE_LOGIN="${_login%% *}" MOVE_SHELL=0 system_uninstall | cut -d'|' -f1)$([ "${_login#* }" = 0 ] || printf '|%s|%s|%s' "$(shell_calls)" "$(ls "$MOVE/u-etc")" "$(grep -c 'Nothing was removed' "$MOVE/out")")" "${_login#* }"
  done
  check "fivenines_uninstall.sh is not stopped by an audit session that is not one of the remote shell" \
    "$(MOVE_AUDIT=70 MOVE_SHELL=0 system_uninstall | cut -d'|' -f1)" "0"
  rm -f "$MOVE/uninstbin/systemctl" "$MOVE/uninstbin/usermod" "$MOVE/uninstbin/loginctl" "$MOVE/uninstbin/sleep" "$MOVE/shell-cleaner" "$MOVE/shell-uids" "$MOVE/u-sudoers-shell-ann"
  rm -rf "$MOVE/u-shell" "$MOVE/u-run" "$MOVE/u-booted" "$MOVE/u-cron" "$MOVE/u-self" "$MOVE/u-proc" "$MOVE/u-units"
  # Value: protects=with util-linux's setpriv, the uninstaller removes what the account owns as its uid without su, so no PAM session (pam_systemd's user@<uid>.service) keeps the account busy for its userdel (#401);
  #   fails_when=the uninstaller goes back to su where setpriv is there;
  #   why_new=only su was tested; seam=setpriv and id stubbed; no_claim=a real logind session
  check "fivenines_uninstall.sh removes what the account owns through setpriv, without su, where setpriv is there" \
    "$(MOVE_SETPRIV=1 system_uninstall | cut -d'|' -f1)|$(sed "s|$MOVE/||g" "$MOVE/uninst-su" | sort | tr '\n' ' ')|$([ -e "$MOVE/u-etc" ] && echo kept)" \
    "0|setpriv --reuid=$(id -u) u-etc setpriv --reuid=$(id -u) u-opt |"
  # Value: protects=an uninstall under SELinux goes to its end, exit 0, whatever semodule does, and says what it could not do and why (#481);
  #   fails_when=a missing or failing semodule ends the uninstall early, changes its exit status, or is said nowhere;
  #   why_new=the VM and the checks of remove_selinux_modules run a semodule that works; seam=getenforce and semodule stubbed;
  #   no_claim=a real semodule (ci/test-selinux-vm.sh)
  for _semodule in missing list-fails list-fails-mute remove-fails; do
    MOVE_NO_SEMODULE=''
    rm -f "$MOVE/uninstbin/semodule"
    case "$_semodule" in
      list-fails) printf '#!/bin/sh\necho "store is broken" >&2\nexit 1\n' > "$MOVE/uninstbin/semodule" ;;
      list-fails-mute) printf '#!/bin/sh\nexit 3\n' > "$MOVE/uninstbin/semodule" ;;
      remove-fails) printf '#!/bin/sh\ncase "$*" in --list*) echo "400 fivenines_agent pp"; exit 0 ;; esac\necho "store is read-only" >&2\nexit 1\n' > "$MOVE/uninstbin/semodule" ;;
    esac
    [ ! -f "$MOVE/uninstbin/semodule" ] || chmod 755 "$MOVE/uninstbin/semodule"
    case "$_semodule" in
      missing) _said=''; MOVE_NO_SEMODULE=1 ;;
      list-fails) _said='WARNING: the SELinux modules could not be listed, so none was removed (semodule --list-modules=full):,  store is broken,' ;;
      list-fails-mute) _said='WARNING: the SELinux modules could not be listed, so none was removed (semodule --list-modules=full):,  exit status 3,' ;;
      remove-fails) _said='WARNING: the SELinux module fivenines_agent could not be removed (semodule -X 400 -r fivenines_agent):,  store is read-only,' ;;
    esac
    check "fivenines_uninstall.sh goes to its end under SELinux, semodule $_semodule" \
      "$(MOVE_SELINUX=Enforcing system_uninstall)|$([ -e "$MOVE/u-etc" ] && echo kept)$([ -e "$MOVE/u-opt" ] && echo kept)|$(grep -c 'Cleaning up SELinux' "$MOVE/out")|$(sed -n '/^WARNING: the SELinux/,/^  /p' "$MOVE/out" | tr '\n' ',')" \
      "0||fivenines agent uninstallation complete.||1|$_said"
  done
  rm -f "$MOVE/uninstbin/semodule"
  # Value: protects=an /opt/fivenines that is a link root cannot follow safely (its directories not root's alone) goes alone, what it names left and said, never removed by root through it (#399);
  #   fails_when=the uninstaller removes through such a link, or leaves the link;
  #   why_new=a link at /opt/fivenines was never uninstalled here; seam=the scratch directories, which are not root's;
  #   no_claim=the accepted case (claim_run's checks of linked_dir_target)
  check "fivenines_uninstall.sh removes a link at /opt/fivenines it cannot follow safely, and leaves what it names" \
    "$(MOVE_OPT_LINK=1 system_uninstall | cut -d'|' -f1)|$([ -e "$MOVE/u-opt" ] || [ -L "$MOVE/u-opt" ] && echo link-kept)|$(ls -A "$MOVE/u-optvol")|$(grep -c 'only the link is removed' "$MOVE/out")" \
    "0||fivenines-agent-linux-amd64|1"
  # Value: protects=through a link linked_dir_target accepts, the uninstaller removes only the installation's own entries and leaves the directory and what else it holds (#399 review), naming what it left with every control character shown as '?';
  #   fails_when=the uninstaller empties the target again, keeps an entry of the installation, or prints a name another account chose raw (an escape sequence on root's terminal);
  #   why_new=Codex and the adversarial reader (an accepted link to a shared directory was emptied), the security specialist (the listing); seam=the linked_dir_target call replaced by the accepted target, chown a no-op;
  #   no_claim=linked_dir_target's own verdict (claim_run's checks), the account-owned entries (test-distro Test 8)
  check "fivenines_uninstall.sh removes only the installation's entries through an accepted link, and names what it leaves safely" \
    "$(MOVE_OPT_LINK=1 MOVE_OPT_ACCEPT=1 system_uninstall | cut -d'|' -f1)|$([ -L "$MOVE/u-opt" ] && echo link-kept)|$(cd "$MOVE/u-optvol" && find . -mindepth 1 -maxdepth 1 | sed 's|^\./||' | LC_ALL=C sort | LC_ALL=C tr -c '\n -~' '?' | tr '\n' ' ')|$(grep -c "$(printf '\033')" "$MOVE/out")|$(grep -c 'left in place, with what else it holds: .*x?\[31my' "$MOVE/out")" \
    "0||.operator-notes keep-dir x?[31my |0|1"
  rm -rf "$MOVE/u-optvol"
  # Value: protects=an install directory that is a mount point (the bind mount the README offers for a refused link) keeps what the operator holds there, only the installation's exact names going (Codex, #399 review);
  #   fails_when=the uninstaller removes a mount point's whole content, or a name that merely starts like an agent tree;
  #   why_new=only the plain directory and the link were uninstalled here; seam=the mount point check replaced by true, chown a no-op;
  #   no_claim=mountpoint or /proc/self/mountinfo themselves
  check "fivenines_uninstall.sh keeps a mount point's other files and a look-alike name, and removes the installation's" \
    "$(MOVE_OPT_MOUNT=1 MOVE_OPT_ACCEPT=1 system_uninstall | cut -d'|' -f1)|$(cd "$MOVE/u-opt" && find . -mindepth 1 -maxdepth 1 | sed 's|^\./||' | LC_ALL=C sort | LC_ALL=C tr -c '\n -~' '?' | tr '\n' ' ')|$(grep -c 'what else it holds:.* tab?here' "$MOVE/out")" \
    "0|.fivenines-new.XyZ123 .fivenines-old.backup.tar.gz .operator-notes fivenines-agent-linux-amd64.backup tab?here |1"
  rm -rf "$MOVE/u-opt"
  check "fivenines_uninstall.sh exits 1, and says so, when the account cannot be removed" \
    "$(system_uninstall fail)|$(grep -c 'ERROR: could not remove the system user fivenines' "$MOVE/out")" \
    "1||fivenines agent uninstallation finished with errors (see above).|1"
  # Value: protects=the account is removed without -r / --remove-home, which walk its home as root by name, also when the home could not be removed as its owner, and an earlier layout's /home/fivenines is removed as its owner first;
  #   fails_when=-r or --remove-home comes back, or the legacy home is left or removed by root;
  #   why_new=the runs above never looked at userdel's arguments; seam=userdel, su and getent stubbed;
  #   no_claim=a real deluser or userdel
  check "fivenines_uninstall.sh removes the account without -r, its home already removed as its owner" \
    "$(system_uninstall > /dev/null; cat "$MOVE/uninst-userdel")" "userdel fivenines"
  check "fivenines_uninstall.sh removes an earlier layout's home as the account, then the account without -r" \
    "$(MOVE_LEGACY_HOME=1 system_uninstall | cut -d'|' -f1)|$(sed "s|$MOVE/||g" "$MOVE/uninst-su" | sort | tr '\n' ' ')|$([ -e "$MOVE/u-home" ] && echo kept)|$(cat "$MOVE/uninst-userdel")" \
    "0|su $(id -un) u-etc su $(id -un) u-home su $(id -un) u-opt ||userdel fivenines"
  # Value: protects=root never removes a file by name in the mail spool directory, which other accounts may write, and a host without getent still finds an earlier layout's home;
  #   fails_when=the uninstaller removes the spool, or a missing getent skips the legacy home;
  #   why_new=userdel -r used to remove the spool; seam=getent stubbed, /etc/passwd and the spool rewritten;
  #   no_claim=a real mail spool
  check "fivenines_uninstall.sh leaves a mail spool of the account where it is" \
    "$(system_uninstall | cut -d'|' -f1)|$([ -e "$MOVE/u-mail" ] && echo kept)" "0|kept"
  check "fivenines_uninstall.sh reads the account's home from /etc/passwd where there is no getent" \
    "$(MOVE_NO_GETENT=1 MOVE_LEGACY_HOME=1 system_uninstall | cut -d'|' -f1)|$(sed "s|$MOVE/||g" "$MOVE/uninst-su" | sort | tr '\n' ' ')" \
    "0|su $(id -un) u-etc su $(id -un) u-home su $(id -un) u-opt "
  check "fivenines_uninstall.sh still removes the account without -r when its home could not be removed" \
    "$(: > "$MOVE/su.fails.uninst"; system_uninstall | cut -d'|' -f1)|$(grep -c 'could not remove all of' "$MOVE/out")|$(cat "$MOVE/uninst-userdel")|$(rm -f "$MOVE/su.fails.uninst")" \
    "1|1|userdel fivenines|"
  GROUP=""
else
  echo "  (the system uninstaller is not run as root here)"
fi
# userdel, deluser and the service tools live in the sbin directories, which
# a root shell reached through su without -, or a sudo that keeps the
# caller's PATH, may not search: the uninstaller adds them before any of its
# steps. Read, not run: on the test host they are the real tools.
# Value: protects=the system uninstaller finds userdel, deluser, rc-update and systemctl from a PATH with no sbin directory;
#   fails_when=the PATH line is dropped or moved below the first step;
#   why_new=every run above puts its stubs first on PATH; seam=none; no_claim=a host's real sbin tools
# The $ are the uninstaller's own text.
# shellcheck disable=SC2016
check "fivenines_uninstall.sh searches the sbin directories before its first step" \
  "$(in_order "$ROOT/fivenines_uninstall.sh" 'PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"' 'export PATH' 'detect_system() {')" "yes"

# The scripts a user-level installation is driven with, as both installers
# write them.
# Value: protects=start.sh and the control scripts run on a host that has no bash (a stock Alpine), where cron's @reboot line and the user run them directly;
#   fails_when=one of them names another interpreter than /bin/sh, or is no longer accepted by the sh that runs this test;
#   why_new=every other check runs them with sh or bash in front, which passes over their first line; seam=none;
#   no_claim=what they do (the checks below, and ci/test-updater-user.sh, which runs them directly on Alpine)
for _script in fivenines_setup_user.sh fivenines_update_user.sh; do
  sed -n '/^agent_pattern()/,/^}/p;/^write_control_scripts()/,/^}/p;/^write_start_script()/,/^}/p' \
    "$ROOT/$_script" > "$MOVE/scripts.sh"
  (
    # shellcheck source=/dev/null
    . "$MOVE/scripts.sh"
    INSTALL_DIR="$MOVE/scripts-$_script"
    CONFIG_DIR="$INSTALL_DIR/cfg"
    LOG_FILE="$INSTALL_DIR/agent.log"
    mkdir -p "$INSTALL_DIR"
    write_control_scripts > /dev/null
    write_start_script
  )
  check "$_script writes scripts /bin/sh runs" \
    "$(for _f in logs refresh start status stop; do
      _file="$MOVE/scripts-$_script/$_f.sh"
      printf '%s%s ' "$(head -n 1 "$_file")" "$(sh -n "$_file" 2>&1)"
    done)" "#!/bin/sh #!/bin/sh #!/bin/sh #!/bin/sh #!/bin/sh "
done

# The control scripts write_control_scripts generates (fivenines_setup_user.sh,
# and fivenines_update_user.sh over an existing installation), run against a
# fake agent in a directory whose name holds a space, a +, a dot, both quotes
# and a dollar sign, beside what an unanchored or unescaped pattern would also
# have matched: the same agent where the + reads as "a" (+ unescaped) and
# where the dot reads as "x" (. unescaped), and a tail -f of a file in the
# agent's own directory (no anchor).
# Value: protects=stop.sh, status.sh and refresh.sh act only on the agent run from their own install dir, whatever its path holds;
#   fails_when=the scripts match the binary name anywhere again, the pattern loses its anchor or an escape, or its quoting breaks on a space or a quote;
#   why_new=no repo test runs the control scripts: test-distro checks only the update's exit code and the TOKEN; seam=none;
#   no_claim=start.sh, or stop.sh's fallback to agent.pid on a host without pgrep
if [ -z "$MOVE_SLEEP" ] || ! command -v bash > /dev/null 2>&1; then
  echo "  (the control scripts are not run: no pgrep, bash, ps, /proc or runnable copy of sleep here)"
else
  GROUP=stand-in
  sed -n '/^agent_pattern()/,/^}/p;/^write_control_scripts()/,/^}/p' \
    "$ROOT/fivenines_setup_user.sh" > "$MOVE/control.sh"
  CTL_DIR="$MOVE/inst a+b.c o'b\"\$x"
  : > "$MOVE/refused"
  (
    # shellcheck source=/dev/null
    . "$MOVE/control.sh"
    INSTALL_DIR="$CTL_DIR"
    mkdir -p "$INSTALL_DIR"
    write_control_scripts > /dev/null
  )
  MOVE_AGENT=$(move_start agent "$CTL_DIR")
  MOVE_TWIN=$(move_start agent "$MOVE/inst aab.c o'b\"\$x")
  MOVE_ODD=$(move_start agent "$MOVE/inst a+bxc o'b\"\$x")
  MOVE_DECOY=$(move_start tail "$CTL_DIR/fivenines-agent-linux-amd64/agent.log")
  _ctl_pids="$MOVE_AGENT $MOVE_TWIN $MOVE_ODD $MOVE_DECOY"
  check "status.sh finds its own agent" \
    "$(bash "$CTL_DIR/status.sh" 2>&1 | head -n 1)" "Agent is running (PID: $MOVE_AGENT)"
  check "refresh.sh signals its own agent" \
    "$(bash "$CTL_DIR/refresh.sh" 2>&1)" \
    "Sent SIGHUP to agent (PID: $MOVE_AGENT) - capabilities will refresh"
  check "stop.sh stops its own agent" \
    "$(bash "$CTL_DIR/stop.sh" 2>&1)" "Agent stopped (PID: $MOVE_AGENT)"
  _tries=0
  while move_alive "$MOVE_AGENT" && [ "$_tries" -lt 5 ]; do
    sleep 1
    _tries=$((_tries + 1))
  done
  _alive=""
  for _pid in $_ctl_pids; do
    if move_alive "$_pid"; then _alive="${_alive}yes "; else _alive="${_alive}no "; fi
  done
  check "stop.sh spares the other installations and a tail -f of its own directory" \
    "$_alive" "no yes yes yes "
  check "status.sh then reports no agent" \
    "$(bash "$CTL_DIR/status.sh" 2>&1)" "Agent is not running"
  check "the control scripts asked pgrep only for anchored patterns" "$(cat "$MOVE/refused")" ""

  # An agent start.sh started under another spelling of the install dir (a
  # trailing slash here; a symlink does the same): its command line escapes
  # the path pattern, so only the PID start.sh recorded finds it.
  # fivenines_update_user.sh rewrites stop.sh with the spelling it was given,
  # while start.sh keeps its own, and the update then starts the agent again.
  # Value: protects=stop.sh stops the agent start.sh recorded even when it was started under another spelling of the install dir;
  #   fails_when=stop.sh trusts only the path pattern when pgrep exists (the update then starts a second agent with the same identity);
  #   why_new=the checks above start every agent under the dir's own spelling; seam=none;
  #   no_claim=a symlinked dir (same mechanism, not set up here)
  # The PID start.sh recorded is read through /proc (Linux only, like the
  # agent; MOVE_SLEEP is set only where /proc/self/exe reads).
  MOVE_SPELLED=$(move_start agent "$CTL_DIR/")
  printf '%s\n' "$MOVE_SPELLED" > "$CTL_DIR/agent.pid"
  check "stop.sh stops the agent start.sh recorded under another spelling of its directory" \
    "$(bash "$CTL_DIR/stop.sh" 2>&1)" "Agent stopped (PID: $MOVE_SPELLED)"
  check "that agent is gone" "$(move_gone "$MOVE_SPELLED" || echo alive)" ""
  # A recorded PID the system has reused: a tail -f whose last argument reads
  # like an agent binary's path, which only a check of the binary it runs
  # tells apart.
  # Value: protects=stop.sh never signals a recorded PID that does not run an agent binary;
  #   fails_when=the /proc check is dropped or widened to the whole command line;
  #   why_new=the fallback above is new, and a PID file outlives its process; seam=none;
  #   no_claim=a binary copied into the install dir under an agent's name
  mkdir -p "$CTL_DIR/fivenines-agent-decoy"
  MOVE_REUSED=$(move_start tail "$CTL_DIR/fivenines-agent-decoy/fivenines-agent-decoy")
  printf '%s\n' "$MOVE_REUSED" > "$CTL_DIR/agent.pid"
  check "stop.sh spares a reused PID that does not run an agent binary" \
    "$(bash "$CTL_DIR/stop.sh" 2>&1)|$(move_alive "$MOVE_REUSED" && echo alive)" "Agent not running|alive"
  # A recorded PID that is ANOTHER installation's agent under the same
  # account: its argv[0] has an agent binary's shape, which the old check
  # took for this installation's (#324).
  # Value: protects=stop.sh, status.sh and refresh.sh never take another installation's agent for theirs through a stale agent.pid;
  #   fails_when=the agent.pid check goes back to the argv[0] shape, or stops resolving the install dir;
  #   why_new=the checks above record this installation's agent or no agent at all; seam=none;
  #   no_claim=a symlinked install dir (pwd -P resolves it the same way)
  _other_inst="$MOVE/other-installation"
  MOVE_OTHER=$(move_start agent "$_other_inst")
  printf '%s\n' "$MOVE_OTHER" > "$CTL_DIR/agent.pid"
  check "status.sh does not report another installation's agent its agent.pid names" \
    "$(bash "$CTL_DIR/status.sh" 2>&1)" "Agent is not running"
  printf '%s\n' "$MOVE_OTHER" > "$CTL_DIR/agent.pid"
  check "stop.sh spares another installation's agent its agent.pid names" \
    "$(bash "$CTL_DIR/stop.sh" 2>&1)|$(move_alive "$MOVE_OTHER" && echo alive)" "Agent not running|alive"

  # --from-user: stop_user_agent, which must stop every agent run from the
  # installation before its state is read, including one start.sh did not
  # record (there is no stop.sh here at all).
  # Value: protects=--from-user stops every agent run from the user's install dir, spares a tail -f of it, and acts on no installation path that is not absolute;
  #   fails_when=the own_agents/kill loop or its absolute-path guard is dropped;
  #   why_new=test-distro Test 12 runs the move in test mode, which skips this stop; seam=none;
  #   no_claim=the refusal when an agent survives SIGKILL, or that it runs as the user (su is a stub here)
  sed -n '/^AS_USER_TIMEOUT=/p;/^as_user()/,/^}/p;/^OWN_AGENTS_FN=/,/^'"'"'$/p
          /^stop_user_agent()/,/^}/p' \
    "$ROOT/fivenines_setup.sh" > "$MOVE/stop_user.sh"
  STOP_DIR="$MOVE/home/bob/.local/fivenines"
  : > "$MOVE/refused"
  MOVE_STRAY=$(move_start agent "$STOP_DIR")
  MOVE_STRAY_DECOY=$(move_start tail "$STOP_DIR/fivenines-agent-linux-amd64/agent.log")
  # Runs stop_user_agent on the installation $1 and prints its status.
  stop_user() {
    (
      # shellcheck source=/dev/null
      . "$MOVE/stop_user.sh"
      FROM_USER_NAME=bob
      USER_INSTALL_DIR="$1"
      stop_user_agent > /dev/null 2>&1
    )
    echo "$?"
  }
  _rc=$(stop_user "$STOP_DIR")
  _alive=""
  for _pid in $MOVE_STRAY $MOVE_STRAY_DECOY; do
    if move_alive "$_pid"; then _alive="${_alive}yes "; else _alive="${_alive}no "; fi
  done
  check "--from-user stops an agent start.sh did not record, and spares a tail -f of its directory" \
    "rc=$_rc|$_alive|$(cat "$MOVE/refused")" "rc=0|no yes |"
  check "--from-user stops nothing for an installation path that is not absolute" \
    "$(stop_user relative/fivenines)|$(cat "$MOVE/refused")" "1|"
  # The stop goes by the binary a process runs, never by its command line
  # (#306): any local user can start a process whose command line is the
  # agent's path (exec -a), which the stop then waited for, could not signal,
  # and gave up on after stop.sh had stopped the real agent. A test cannot
  # start another user's process, so the decoy here is one of the test's own
  # with that command line and another binary: the stop must spare it. And an
  # agent started under another spelling of the installation's path (here a
  # symlink to it) is found all the same.
  # Value: protects=--from-user waits for and signals only processes running the installation's agent binary, whatever their command line or the spelling of the path they were started by;
  #   fails_when=own_agents goes back to matching command lines (pgrep -f), or stops resolving the installation directory;
  #   why_new=the stub box has no second user, and every agent above is started by the plain path; seam=none;
  #   no_claim=a real second user, whose /proc/PID/exe this account cannot read at all
  _spoof_cmd="$STOP_DIR/fivenines-agent-linux-amd64/fivenines-agent-linux-amd64"
  MOVE_SPOOF=$(bash -c 'exec -a "$0" "$1" 300 > /dev/null 2>&1 & echo $!' "$_spoof_cmd" "$MOVE_SLEEP")
  echo "$MOVE_SPOOF" >> "$MOVE/pids"
  ln -sfn "$STOP_DIR" "$MOVE/home/bob/agent-link"
  MOVE_LINKED=$(move_start agent "$MOVE/home/bob/agent-link")
  _tries=0
  while [ "$(ps -ww -o args= -p "$MOVE_SPOOF" 2>/dev/null)" != "$_spoof_cmd 300" ] && [ "$_tries" -lt 10 ]; do
    sleep 1
    _tries=$((_tries + 1))
  done
  check "--from-user spares a process with the agent's command line but another binary, and stops an agent started through a symlink" \
    "$(stop_user "$STOP_DIR")|$(move_alive "$MOVE_SPOOF" && echo alive)|$(move_alive "$MOVE_LINKED" && echo alive)" "0|alive|"
  kill "$MOVE_SPOOF" "$MOVE_LINKED" 2> /dev/null
  # An agent of the user's started under another group (newgrp docker, then
  # start.sh): the kernel hides its exe link from a reader of the user's
  # primary group, so the stop goes by its command line, the user's own --
  # only for a process named like the agent (comm): another process of the
  # user's whose exe link is hidden too, with the agent's path as its
  # command line, is left alone, its command line not even read.
  # Value: protects=--from-user waits for and stops an agent of the user's whose exe link it cannot read, and takes no other such process for one;
  #   fails_when=agent_exe loses its command-line fallback (the stop then reads no agent, waits for nothing, and the rollback's check reads it stopped), or the fallback stops requiring the agent's comm;
  #   why_new=every agent above has a readable exe link; seam=a readlink on PATH that cannot read /proc/*/exe;
  #   no_claim=a real newgrp, or a process exiting mid-scan
  MOVE_OTHERGID=$(move_start agent "$STOP_DIR")
  MOVE_NOTAGENT=$(bash -c 'exec -a "$0" "$1" 300 > /dev/null 2>&1 & echo $!' "$_spoof_cmd" "$MOVE_SLEEP")
  echo "$MOVE_NOTAGENT" >> "$MOVE/pids"
  _tries=0
  while [ "$(ps -ww -o args= -p "$MOVE_NOTAGENT" 2>/dev/null)" != "$_spoof_cmd 300" ] && [ "$_tries" -lt 10 ]; do
    sleep 1
    _tries=$((_tries + 1))
  done
  _rc=$( (
    # shellcheck source=/dev/null
    . "$MOVE/stop_user.sh"
    FROM_USER_NAME=bob
    USER_INSTALL_DIR="$STOP_DIR"
    # The stub, for this run only.
    # shellcheck disable=SC2030,SC2031
    PATH="$MOVE/noexebin:$PATH"
    stop_user_agent > /dev/null 2>&1
    echo "$?"
  ) )
  check "--from-user stops an agent of the user's whose binary it cannot read, by its command line, and spares another process with that command line" \
    "$_rc|$(move_alive "$MOVE_OTHERGID" && echo alive)|$(move_alive "$MOVE_NOTAGENT" && echo alive)" "0||alive"
  kill "$MOVE_OTHERGID" "$MOVE_NOTAGENT" 2> /dev/null
  # Started through another spelling of the directory (a symlink) as well:
  # its command line names that spelling, resolved before it is compared.
  # Value: protects=the command-line fallback finds an agent started under another spelling of the installation's directory;
  #   fails_when=agent_exe stops resolving the command line's directory;
  #   why_new=the agent above was started by the directory's own spelling; seam=as above;
  #   no_claim=a real newgrp
  MOVE_OTHERGID=$(move_start agent "$MOVE/home/bob/agent-link")
  _rc=$( (
    # shellcheck source=/dev/null
    . "$MOVE/stop_user.sh"
    FROM_USER_NAME=bob
    USER_INSTALL_DIR="$STOP_DIR"
    # The stub, for this run only.
    # shellcheck disable=SC2030,SC2031
    PATH="$MOVE/noexebin:$PATH"
    stop_user_agent > /dev/null 2>&1
    echo "$?"
  ) )
  check "--from-user stops an agent whose binary it cannot read, started through a symlink to its directory" \
    "$_rc|$(move_alive "$MOVE_OTHERGID" && echo alive)" "0|"
  kill "$MOVE_OTHERGID" 2> /dev/null

  # as_user ends what it runs after AS_USER_TIMEOUT, its whole process group,
  # and fails with 124 (#307): the stop runs with INT, TERM and HUP ignored,
  # and the user controls stop.sh.
  # Value: protects=a user's command that never ends cannot hold the root installer, and what runs in su's process group goes with it;
  #   fails_when=as_user goes back to waiting with no bound, or kills only su where su keeps the shell in its group (BusyBox, this stub);
  #   why_new=new bound; seam=AS_USER_TIMEOUT lowered to 2s; no_claim=util-linux su, which moves the command to a session of its own: there su ends the shell, and what the shell started may survive
  # The length of its sleeps is this run's own (its PID after the point), here
  # and in the checks below, so another run of this script on the machine is
  # neither read nor killed. Under an hour, since a run cut short may leave one.
  _own_sleep=$(printf '3017.%07d' $$)
  _t0=$(date +%s)
  _rc=$( (
    # shellcheck source=/dev/null
    . "$MOVE/stop_user.sh"
    FROM_USER_NAME=bob
    AS_USER_TIMEOUT=2
    trap '' INT TERM HUP
    # shellcheck disable=SC2016
    as_user 'trap "" TERM; sleep "$1" & sleep "$1"' "$_own_sleep" > /dev/null 2>&1
    echo "$?"
  ) )
  _took=$(( $(date +%s) - _t0 ))
  sleep 1
  # Its exact command line: pgrep is a stub here, which refuses a pattern
  # that is not anchored in the scratch directory.
  # shellcheck disable=SC2009
  check "as_user stops what it runs after AS_USER_TIMEOUT, and all su's process group holds" \
    "rc=$_rc|fast=$([ "$_took" -lt 15 ] && echo yes)|left=$(ps -eo args | grep -cx "sleep $_own_sleep")" "rc=124|fast=yes|left=0"
  # A Ctrl-C or a hangup at the terminal reaches every process of the
  # installer's group, its watcher included, while the installer ignores it
  # (the stop): a watcher that died of it would leave the call with no bound.
  # Run in a group of its own (setsid), signalled whole, as a terminal would;
  # the user's command is in another session and is not. HUP, not INT: an
  # asynchronous command starts with INT ignored, which no trap can undo, so
  # INT would pass whatever the watcher does.
  # Value: protects=the as_user bound survives the terminal's hangup or Ctrl-C;
  #   fails_when=the watcher stops ignoring HUP, INT and TERM (it then dies, and the call waits for the command: rc 0 after 9s);
  #   why_new=the check above sends no signal; seam=AS_USER_TIMEOUT lowered; no_claim=a real terminal
  rm -f "$MOVE/int.rc"
  # The $ are for the child shell. gstack-timing-ok: the assertion is the exit status, the 9s command only has to outlast the 3s bound.
  # shellcheck disable=SC2016
  setsid sh -c '. "$1"; FROM_USER_NAME=bob; AS_USER_TIMEOUT=3; trap "" INT TERM HUP
    as_user "sleep \"\$1\"" 9 > /dev/null 2>&1; echo "$?" > "$2"' sh "$MOVE/stop_user.sh" "$MOVE/int.rc" &
  _grp=$!
  sleep 1
  kill -HUP "-$_grp" 2> /dev/null
  wait "$_grp"
  check "as_user keeps its bound through a hangup the installer ignores" "$(cat "$MOVE/int.rc" 2>/dev/null)" "124"
  # A run that is gone (killed, or ended through a trap) while a call waits:
  # its watcher signals nothing afterwards, since the group may by then belong
  # to someone else.
  # Value: protects=as_user's watcher never kills a process group once its run is gone;
  #   fails_when=the watcher stops checking that the main shell still runs;
  #   why_new=new; seam=AS_USER_TIMEOUT lowered; no_claim=PID reuse itself (the command is left running instead)
  # The run is killed a second after the command is seen (the watcher starts
  # right after it): a loaded machine has 7 of the bound's 8 seconds for it.
  # The $ are for the child shell. gstack-timing-ok: the check 9s later needs only to come after the 8s bound.
  mkdir -p "$MOVE/gone-work"
  _own_sleep=$(printf '3021.%07d' $$)
  # shellcheck disable=SC2016
  setsid sh -c '. "$1"; FROM_USER_NAME=bob; AS_USER_TIMEOUT=8; WORK_DIR=$2
    as_user "sleep \"\$1\"" "$3" > /dev/null 2>&1' sh "$MOVE/stop_user.sh" "$MOVE/gone-work" "$_own_sleep" &
  _gone=$!
  _tries=0
  _seen=no
  while [ "$_seen" = no ] && [ "$_tries" -lt 35 ]; do
    # shellcheck disable=SC2009
    if ps -eo args | grep -qx "sleep $_own_sleep"; then _seen=yes; else sleep 0.2; fi
    _tries=$((_tries + 1))
  done
  sleep 1
  kill -KILL "$_gone" 2> /dev/null
  wait "$_gone" 2> /dev/null
  sleep 9
  # shellcheck disable=SC2009
  _left=$(ps -eo pid,args | awk -v own="$_own_sleep" '$2 == "sleep" && $3 == own { print $1 }')
  check "as_user's watcher signals nothing once its run is gone" "seen=$_seen|$([ -n "$_left" ] && echo running)" "seen=yes|running"
  # shellcheck disable=SC2086
  [ -n "$_left" ] && kill $_left 2> /dev/null
  # A signal while a call waits: its trap's exit ends that call (its group)
  # before the rollback runs its own, so an interrupted stop.sh, or the
  # stop's loop, never goes on beside the rollback (it could kill the agent
  # the rollback's start.sh started again).
  # Value: protects=an as_user call a signal interrupted is ended before exit_with_contact's rollback runs;
  #   fails_when=exit_with_contact stops ending the pending call, as_user stops recording it, or the command was never seen running;
  #   why_new=new; seam=the rollback is a stub that reports whether the interrupted command still runs; no_claim=util-linux su
  sed -n '/^AS_USER_TIMEOUT=/p;/^exit_with_contact()/,/^}/p;/^as_user()/,/^}/p;/^end_pending_as_user()/,/^}/p' \
    "$ROOT/fivenines_setup.sh" > "$MOVE/pending.sh"
  rm -f "$MOVE/pending.out"
  # The $ are for the child shell. The signal comes once the command runs,
  # however long a loaded machine takes to start it (10s at most).
  _own_sleep=$(printf '3041.%07d' $$)
  # shellcheck disable=SC2016
  setsid sh -c '. "$1"; FROM_USER_NAME=bob; AS_USER_TIMEOUT=30; WORK_DIR=$3; TAKEOVER_ROLLBACK=1; PENDING_OUT=$2; OWN_SLEEP=$4
    print_error() { :; }
    rollback_user_takeover() {
      if ps -eo args | grep -qx "sleep $OWN_SLEEP"; then echo "still running" > "$PENDING_OUT"; else echo "ended" > "$PENDING_OUT"; fi
    }
    trap "exit_with_contact interrupted" HUP
    as_user "sleep \"\$1\"" "$OWN_SLEEP" > /dev/null 2>&1' sh "$MOVE/pending.sh" "$MOVE/pending.out" "$MOVE/gone-work" "$_own_sleep" &
  _pend=$!
  _tries=0
  _seen=no
  while [ "$_seen" = no ] && [ "$_tries" -lt 10 ]; do
    # shellcheck disable=SC2009
    if ps -eo args | grep -qx "sleep $_own_sleep"; then _seen=yes; else sleep 1; fi
    _tries=$((_tries + 1))
  done
  kill -HUP "$_pend" 2> /dev/null
  wait "$_pend" 2> /dev/null
  check "a signal during an as_user call ends that call before the rollback runs" \
    "seen=$_seen|$(cat "$MOVE/pending.out" 2> /dev/null)" "seen=yes|ended"
  # shellcheck disable=SC2009
  _left=$(ps -eo pid,args | awk -v own="$_own_sleep" '$2 == "sleep" && $3 == own { print $1 }')
  # shellcheck disable=SC2086
  [ -n "$_left" ] && kill $_left 2> /dev/null
  # What the user's side prints reaches root's terminal with its control
  # characters (a file name made of escape sequences) and every byte past
  # ASCII (a C1 control, CSI here in UTF-8) as ?: tabs and new lines stay.
  # Value: protects=no escape sequence of the user's, C0 or C1, is played on root's terminal through as_user;
  #   fails_when=as_user prints its captured output or error output unfiltered again;
  #   why_new=every other as_user output here is plain text; seam=none; no_claim=what a given terminal does with a sequence
  _ctl=$(printf 'a\033[2Jb\tc\007de\302\233f')
  # The $ are for the child shell.
  # shellcheck disable=SC2016
  _shown=$( (
    # shellcheck source=/dev/null
    . "$MOVE/stop_user.sh"
    FROM_USER_NAME=bob
    as_user 'printf "%s\n" "$1"; printf "%s\n" "$1" >&2' "$_ctl" 2>&1
  ) | grep '^a' | od -An -c | tr -s ' \n' ' ')
  check "as_user prints what the user's side wrote with its control characters and non-ASCII bytes as ?" \
    "$_shown" " a ? [ 2 J b \t c ? d e ? ? f \n a ? [ 2 J b \t c ? d e ? ? f \n "
  # Value: protects=a person's machine: each run used to leave its tail -f processes behind for good;
  #   fails_when=a process started above is not in the file move_stop_all reads;
  #   why_new=none looked; seam=none; no_claim=a run that is killed
  move_stop_all
  sleep 1
  check "no process started for these checks is left running" \
    "$(ps -ww -eo args | MOVE_DIR="$MOVE/" awk '
      { sub(/^tail -f /, "") } index($0, ENVIRON["MOVE_DIR"]) == 1 { n++ } END { print n + 0 }')" "0"
  GROUP=""
fi

PATH=$MOVE_SAVED_PATH
fi

# --with-sudoers: write_sudoers_rules's exact entries for the md arrays
# /proc/mdstat lists (md0 among them, for sudo-rs), with /proc/mdstat,
# /etc/sudoers and /etc/sudoers.d rewritten to scratch files.
# Value: protects=an md array named with a dash or a dot gets its exact --detail entry, a name with a character a rule cannot carry gets none;
#   fails_when=the name check goes back to [A-Za-z0-9_] only, or lets a comma or a wildcard into a rule;
#   why_new=no test image has an md array; seam=paths rewritten, visudo, chown and sudoers_tool_path overridden;
#   no_claim=that a real visudo accepts the entries (test-sudo-mail checks the md0-md999 patterns on classic sudo)
SUD="$WORK/sudoers-md"
mkdir -p "$SUD/sudoers.d" "$SUD/work" "$SUD/nvme-class/nvme0" "$SUD/nvme-class/nvme12" "$SUD/nvme-class/nvme100"
printf '%s\n' 'Personalities : [raid1]' 'md0 : active raid1 sdb1[1] sda1[0]' \
  'md_data-1 : active raid1 sdd1[1] sdc1[0]' 'md_home.0 : active raid1 sdf1[1] sde1[0]' \
  'md_a,b : active raid1 sdh1[1] sdg1[0]' 'unused devices: <none>' > "$SUD/mdstat"
: > "$SUD/sudoers"
sed -n '/^write_sudoers_rules()/,/^}/p' "$ROOT/fivenines_common.sh" \
  | sed "s|/proc/mdstat|$SUD/mdstat|g; s|/sys/class/nvme|$SUD/nvme-class|g; s|/etc/sudoers.d|$SUD/sudoers.d|g; s|/etc/sudoers|$SUD/sudoers|g" \
  > "$SUD/write.sh"
# Runs the rewritten write_sudoers_rules, mdadm and nvme the only tools found,
# no tool at all with $1 none, or all five with $1 all; under sudo with $2
# empty, sudo-rs with $2 rs; a visudo that accepts everything with $3 empty,
# or, with $3 notag, rejects what sudo-rs's rejects (NOLOG_OUTPUT, requiretty,
# pam_session), or, with $3 old, accepts pam_session with a warning naming it.
md_rules_run() {
  _md_tools=${1:-}
  _md_flavor=${2:-}
  _md_visudo=${3:-}
  (
    # shellcheck source=/dev/null
    . "$SUD/write.sh"
    # Called by write_sudoers_rules.
    # shellcheck disable=SC2317,SC2329
    sudoers_tool_path() {
      [ "$_md_tools" != none ] || return 1
      case "$1" in
        mdadm) echo /sbin/mdadm ;;
        nvme) echo /usr/sbin/nvme ;;
        smartctl) [ "$_md_tools" = all ] && echo /usr/sbin/smartctl ;;
        fail2ban-client) [ "$_md_tools" = all ] && echo /usr/bin/fail2ban-client ;;
        wg) [ "$_md_tools" = all ] && echo /usr/bin/wg ;;
        *) return 1 ;;
      esac
    }
    # shellcheck disable=SC2317,SC2329
    sudo_is_sudo_rs() { [ "$_md_flavor" = rs ]; }
    # visudo -cf FILE.
    # shellcheck disable=SC2317,SC2329
    visudo() {
      if [ "$_md_visudo" = old ]; then
        ! grep -q pam_session "$2" || echo "visudo: unknown defaults entry \`pam_session'" >&2
        echo "$2: parsed OK"
        return 0
      fi
      [ "$_md_visudo" = notag ] || return 0
      ! grep -qe 'NOLOG_OUTPUT' -e 'requiretty' -e 'pam_session' "$2"
    }
    # shellcheck disable=SC2317,SC2329
    chown() { return 0; }
    # Not the host's own sudo -V.
    # shellcheck disable=SC2317,SC2329
    sudo_secure_path() { echo /usr/sbin:/usr/bin:/sbin:/bin; }
    WORK_DIR="$SUD/work"
    write_sudoers_rules > "$SUD/out" 2>&1
  )
}
md_rules_run
check "--with-sudoers gives every command of the account root's HOME, before its rules" \
  "$(grep -v '^#' "$SUD/sudoers.d/fivenines" 2>/dev/null | head -n 1)" "Defaults:fivenines always_set_home"
# Value: protects=the account's sudo commands run with no terminal even where sudoers sets requiretty (early RHEL 7), as the agent's do (#309);
#   fails_when=the !requiretty line is dropped, or written after the rules; seam=as below;
#   why_new=no test image sets requiretty; no_claim=that sudo honours it (ci/test-sudo-mail.sh checks it on real sudo)
check "--with-sudoers lets the account's commands run with no terminal, before its rules" \
  "$(grep -v '^#' "$SUD/sudoers.d/fivenines" 2>/dev/null | sed -n 2p)" "Defaults:fivenines !requiretty"
# Value: protects=a command of the account logs its one line, not a session's start and end beside it;
#   fails_when=the !pam_session line is dropped, or written after the rules; seam=as above;
#   why_new=a new line of the file; no_claim=what sudo and PAM then log (ci/test-sudo-mail.sh runs the commands under it)
check "--with-sudoers opens no PAM session for the account's commands, before its rules" \
  "$(grep -v '^#' "$SUD/sudoers.d/fivenines" 2>/dev/null | sed -n 3p)" "Defaults:fivenines !pam_session"
# Value: protects=no sudo command of the account prints a warning on a host whose sudo has no pam_session, should its visudo accept the line and only warn (sudo 1.8.6's refuses it);
#   fails_when=visudo's exit status alone decides, or the other two lines go with it; seam=as above;
#   why_new=no test image has a sudo without the setting; no_claim=what such a sudo's visudo says
md_rules_run "" "" old
check "--with-sudoers leaves out a setting visudo accepts with a warning, and that one alone" \
  "$(grep '^Defaults' "$SUD/sudoers.d/fivenines" 2>/dev/null | tr '\n' '|')$(grep -c "visudo rejects 'Defaults:fivenines !pam_session'" "$SUD/out")" \
  "Defaults:fivenines always_set_home|Defaults:fivenines !requiretty|1"
md_rules_run
# Value: protects=every listed array gets its exact --detail entry, md0 included, which is all sudo-rs can match (no [0-9] class);
#   fails_when=md0-md999 names are skipped again because the [0-9] patterns cover them on classic sudo;
#   why_new=sudo-rs ignores the patterns; seam=as above; no_claim=what sudo-rs matches (ci/test-sudo-mail.sh)
# Value: protects=nvme gets only the agent's two commands (version, smart-log as JSON on a controller), never format, sanitize or firmware, plus an exact entry per controller the kernel lists, for sudo-rs;
#   fails_when=the nvme rule goes bare or takes a "*", or the exact entries stop following /sys/class/nvme;
#   why_new=no test image has an NVMe controller; seam=as above; no_claim=that sudo-rs accepts the rule (ci/test-sudo-mail.sh)
check "--with-sudoers holds nvme to version and smart-log, with an exact entry per controller listed" \
  "$(grep '/usr/sbin/nvme' "$SUD/sudoers.d/fivenines" 2>/dev/null | tr '\n' '|')" \
  "fivenines ALL=(ALL) NOPASSWD: /usr/sbin/nvme version, /usr/sbin/nvme smart-log /dev/nvme0 -o json, /usr/sbin/nvme smart-log /dev/nvme12 -o json|fivenines ALL=(ALL) NOPASSWD: /usr/sbin/nvme smart-log /dev/nvme[0-9] -o json, /usr/sbin/nvme smart-log /dev/nvme[1-9][0-9] -o json|"
# Value: protects=the exact entries never share a line with a pattern, so a visudo that refuses a pattern in arguments rejects only the pattern line;
#   fails_when=the [0-9] or * entries go back on the line with --version / version;
#   why_new=no image of the matrix refuses a pattern line; seam=as above; no_claim=which sudo refuses it
check "--with-sudoers puts every pattern on a line of its own, apart from the exact entries" \
  "$(grep '^fivenines' "$SUD/sudoers.d/fivenines" | grep -e ' --version' -e ' version' | grep -c '\[\|\*')|$(grep -c '^fivenines ALL=(ALL) NOPASSWD: /sbin/mdadm --detail /dev/md\[0-9\], ' "$SUD/sudoers.d/fivenines")" "0|1"
check "--with-sudoers gives md0 its exact --detail entry too, for sudo-rs" \
  "$(grep '^fivenines' "$SUD/sudoers.d/fivenines" 2>/dev/null | grep -c ', /sbin/mdadm --detail /dev/md0,\|, /sbin/mdadm --detail /dev/md0$')" "1"
check "--with-sudoers gives an md array named with a dash or a dot its exact --detail entry, and none to a name with a comma" \
  "$(grep '^fivenines' "$SUD/sudoers.d/fivenines" 2>/dev/null | grep -o ', /sbin/mdadm --detail /dev/md_[^,]*' | tr '\n' '|')|$(grep -c 'No sudoers entry for /dev/md_a,b' "$SUD/out")" \
  ", /sbin/mdadm --detail /dev/md_data-1|, /sbin/mdadm --detail /dev/md_home.0||1"
# Value: protects=under sudo-rs no [0-9] line is written (0.2.13-0.2.15 accept it and never match it, 0.2.16 refuses it), every listed array and controller keeps its exact entry, fail2ban-client keeps its trailing "status *", no requiretty default is tried, and the wg rule loses NOLOG_OUTPUT only when its visudo refuses the tag;
#   fails_when=the bracket lines come back under sudo-rs, the exact entries or "status *" go with them, the requiretty default is tried (and warned about) again, or the wg rule is not written there;
#   why_new=a customer's sudo-rs 0.2.13 accepted the [0-9] lines and never matched them, and --with-sudoers never wrote its wg rule; seam=as above;
#   no_claim=what sudo-rs itself matches (ci/test-sudo-mail.sh runs ubuntu:26.04's)
md_rules_run all rs notag
check "--with-sudoers under sudo-rs: no [0-9] line, no requiretty, the exact entries, status * and an untagged wg rule" \
  "$(grep -c '\[' "$SUD/sudoers.d/fivenines")|$(grep -c 'requiretty' "$SUD/sudoers.d/fivenines")|$(grep -c 'rejects' "$SUD/out")|$(grep '^fivenines' "$SUD/sudoers.d/fivenines" | grep -e mdadm -e nvme -e fail2ban -e wg | tr '\n' '|')" \
  "0|0|0|fivenines ALL=(ALL) NOPASSWD: /usr/sbin/nvme version, /usr/sbin/nvme smart-log /dev/nvme0 -o json, /usr/sbin/nvme smart-log /dev/nvme12 -o json|fivenines ALL=(ALL) NOPASSWD: /sbin/mdadm --version, /sbin/mdadm --detail /dev/md0, /sbin/mdadm --detail /dev/md_data-1, /sbin/mdadm --detail /dev/md_home.0|fivenines ALL=(ALL) NOPASSWD: /usr/bin/fail2ban-client version, /usr/bin/fail2ban-client status|fivenines ALL=(ALL) NOPASSWD: /usr/bin/fail2ban-client status *|fivenines ALL=(root) NOPASSWD: /usr/bin/wg show all dump|"
md_rules_run all rs
check "--with-sudoers under a sudo-rs whose visudo takes NOLOG_OUTPUT keeps the tag" \
  "$(grep -c '^fivenines ALL=(root) NOPASSWD:NOLOG_OUTPUT: /usr/bin/wg show all dump$' "$SUD/sudoers.d/fivenines")" "1"
# Value: protects=a sudo (not sudo-rs) whose visudo refuses NOLOG_OUTPUT gets no wg rule, never one its I/O log could record the keys of the dump through;
#   fails_when=the untagged fallback runs whatever the sudo;
#   why_new=the fallback is new; seam=as above; no_claim=that any sudo of the matrix refuses the tag (none does)
md_rules_run all "" notag
check "--with-sudoers under sudo never drops NOLOG_OUTPUT: no wg rule when the tag is refused, and the [0-9] lines are kept" \
  "$(grep -c 'wg show all dump' "$SUD/sudoers.d/fivenines")|$(grep -c "visudo rejects 'fivenines ALL=(root) NOPASSWD:NOLOG_OUTPUT: /usr/bin/wg show all dump'" "$SUD/out")|$(grep -c '^fivenines .*\[0-9\]' "$SUD/sudoers.d/fivenines")" \
  "0|1|2"
# Value: protects=a rerun that finds no tool it may grant withdraws the file an earlier run wrote, whose rules may name a tool that is no longer root's alone;
#   fails_when=the no-rule branch leaves /etc/sudoers.d/fivenines in place;
#   why_new=the check above writes a file; seam=as above; no_claim=an operator's file, which the marker check before it already leaves alone
md_rules_run none
check "--with-sudoers removes its earlier file when no tool may be granted any more" \
  "$([ -e "$SUD/sudoers.d/fivenines" ] && echo kept)|$(grep -c 'removed .*which an earlier run wrote' "$SUD/out")" "|1"

# warn_unpinned_sudoers_rules, over a fixed sudo -l -U listing.
# Value: protects=a bare mdadm or fail2ban-client rule sudo lists for the fivenines account is named at every install and update, a pinned one never;
#   fails_when=a bare item at the end of a line, before a comma or right after another bare one is missed, or an item with arguments is named;
#   why_new=new function; seam=sudo and id overridden; no_claim=real sudo's listing format (ci/test-sudo-mail.sh checks it)
# /etc/sudoers and /etc/sudoers.d rewritten to scratch ones, where the rules
# are looked for, and /usr/sbin/visudo and /sbin/visudo to scratch paths, so
# that visudo is found only where a check puts it.
mkdir -p "$SUD/unp/sudoers.d"
# Writes the scratch /etc/sudoers: an includedir of the scratch sudoers.d,
# which --with-sudoers needs, then each argument as a line.
unp_sudoers() {
  printf '%s\n' "#includedir $SUD/unp/sudoers.d" "$@" > "$SUD/unp/sudoers"
}
unp_sudoers
sed -n '/^warn_unpinned_sudoers_rules()/,/^}/p' "$ROOT/fivenines_common.sh" \
  | sed "s|/etc/sudoers.d|$SUD/unp/sudoers.d|g; s|/etc/sudoers|$SUD/unp/sudoers|g
         s|/usr/sbin/visudo|$SUD/unp/usr-sbin-visudo|g; s|/sbin/visudo|$SUD/unp/sbin-visudo|g" > "$SUD/unpinned.sh"
# Prints what warn_unpinned_sudoers_rules says over the listing in $1.
unpinned_run() {
  _listing=$1
  (
    # shellcheck source=/dev/null
    . "$SUD/unpinned.sh"
    # Called by warn_unpinned_sudoers_rules.
    # shellcheck disable=SC2317,SC2329
    sudo() {
      printf '%s\n' 'Matching Defaults entries for fivenines on host:' \
        '    env_reset, mail_badpass, secure_path=/usr/local/sbin\:/usr/sbin\:/sbin' '' \
        'User fivenines may run the following commands on host:'
      cat "$_listing"
    }
    # The account exists, and is in the groups fivenines and adm.
    # shellcheck disable=SC2317,SC2329
    id() { [ "$1" != "-Gn" ] || echo 'fivenines adm'; }
    # timeout runs the sudo above, not a sudo binary.
    # shellcheck disable=SC2317,SC2329
    timeout() { shift; "$@"; }
    # visudo is on PATH unless UNPINNED_NO_VISUDO is set.
    # shellcheck disable=SC2317,SC2329
    [ -n "${UNPINNED_NO_VISUDO:-}" ] || visudo() { :; }
    # With UNPINNED_PATH set, PATH is that one ($SUD/minbin has no find,
    # $SUD/findbin has find), for the call alone.
    if [ -z "${UNPINNED_PATH:-}" ]; then
      warn_unpinned_sudoers_rules
    else
      PATH="$UNPINNED_PATH" warn_unpinned_sudoers_rules
    fi
  ) 2>&1
}
mkdir -p "$SUD/minbin" "$SUD/findbin"
for _tool in awk sed grep sort tr head cat; do
  ln -s "$(command -v "$_tool")" "$SUD/minbin/$_tool"
  ln -s "$(command -v "$_tool")" "$SUD/findbin/$_tool"
done
ln -s "$(command -v find)" "$SUD/findbin/find"
printf '%s\n' '    (ALL) NOPASSWD: /usr/sbin/smartctl' '    (ALL) NOPASSWD: /sbin/mdadm' \
  '    (ALL) NOPASSWD: /usr/sbin/smartctl, /usr/bin/fail2ban-client ' > "$SUD/bare"
printf '%s\n' '    (ALL) NOPASSWD: /sbin/mdadm, /usr/bin/fail2ban-client' > "$SUD/adjacent"
# What the fivenines settings page used to give: a lone "*" is any argument.
printf '%s\n' '    (root) NOPASSWD: /usr/sbin/nvme *' '    (root) NOPASSWD: /usr/sbin/smartctl *' \
  '    (root) NOPASSWD: /usr/sbin/mdadm *' '    (root) NOPASSWD: /usr/bin/fail2ban-client *' > "$SUD/starred"
printf '%s\n' '    (ALL) NOPASSWD: /usr/sbin/smartctl' \
  '    (ALL) NOPASSWD: /sbin/mdadm --version, /sbin/mdadm --detail /dev/md[0-9], /sbin/mdadm --detail /dev/md_data-1' \
  '    (ALL) NOPASSWD: /usr/sbin/nvme version, /usr/sbin/nvme smart-log /dev/nvme[0-9] -o json, /usr/sbin/nvme smart-log /dev/nvme0 -o json' \
  '    (ALL) NOPASSWD: /usr/bin/fail2ban-client version, /usr/bin/fail2ban-client status, /usr/bin/fail2ban-client status *' \
  '    (root) NOPASSWD: NOLOG_OUTPUT: /usr/bin/wg show all dump' > "$SUD/pinned"
# The tools a listing's rules name, one per line of the warning.
unpinned_named() {
  unpinned_run "$1" | sed -n 's|^    - \(/[^,]*\), with any arguments .*|\1|p' | tr '\n' ' '
}
check "the bare mdadm and fail2ban-client rules sudo lists are named, the pinned ones are not" \
  "$(unpinned_named "$SUD/bare")|$(unpinned_named "$SUD/adjacent")|$(unpinned_run "$SUD/pinned")" \
  "/sbin/mdadm /usr/bin/fail2ban-client |/sbin/mdadm /usr/bin/fail2ban-client |"
# Value: protects=the "mdadm *", "fail2ban-client *" and "nvme *" rules the fivenines settings page gave are named too, "smartctl *" (what --with-sudoers grants anyway) is not;
#   fails_when=only a bare path counts as unpinned again, or a pinned "status *" item is named;
#   why_new=those rules carry a trailing "*" the bare-path match missed; seam=as above; no_claim=real sudo's listing (ci/test-sudo-mail.sh)
check "the settings page's starred mdadm, fail2ban-client and nvme rules are named, smartctl's is not" \
  "$(unpinned_named "$SUD/starred")" "/usr/bin/fail2ban-client /usr/sbin/mdadm /usr/sbin/nvme "
# Value: protects=the warning names only the risk of the tools it lists (an nvme rule alone said mdadm and fail2ban-client ran code as root, and read as a failed update), and the local file that holds each rule;
#   fails_when=the risk sentences go back to one line for every tool, a commented-out line or a pinned entry is taken for the rule, or a name sudo skips in sudoers.d is searched;
#   why_new=the warning used to name no file and every tool's risk; seam=sudo, id and the sudoers paths as above; no_claim=sudo's own reading of the files (an alias, an #include)
printf '%s\n' '    (root) NOPASSWD: /usr/sbin/nvme *' '    (root) NOPASSWD: /usr/sbin/smartctl *' > "$SUD/nvme-only"
printf '%s\n' '# Managed by the fivenines agent installer (--with-sudoers)' \
  'fivenines ALL=(root) NOPASSWD: /usr/sbin/smartctl *' 'fivenines ALL=(root) NOPASSWD: /usr/sbin/nvme *' \
  > "$SUD/unp/sudoers.d/fivenines"
unp_sudoers '# fivenines ALL=(root) NOPASSWD: /usr/sbin/nvme *' 'fivenines ALL=(ALL) NOPASSWD: /usr/sbin/nvme version'
printf '%s\n' 'fivenines ALL=(root) NOPASSWD: /usr/sbin/nvme *' > "$SUD/unp/sudoers.d/fivenines.bak"
unpinned_run "$SUD/nvme-only" > "$SUD/unp/out"
check "an nvme rule alone, in the installer's own file, is named with that file and its own risk, and --with-sudoers is offered" \
  "$(grep -c 'mdadm\|fail2ban\|as root' "$SUD/unp/out")|$(grep -c "^    - /usr/sbin/nvme, with any arguments ($SUD/unp/sudoers.d/fivenines)\. .*format, erase or reflash a drive\.\$" "$SUD/unp/out")|$(grep -c '^    To narrow it, remove it and let the installer write the rules the agent needs:$' "$SUD/unp/out")|$(grep -c '^      wget -T 3 -q -O fivenines_update.sh https://releases.fivenines.io/latest/fivenines_update.sh && sudo bash fivenines_update.sh --with-sudoers$' "$SUD/unp/out")" \
  "0|1|1|1"
# Value: protects=--with-sudoers is offered only where it can write its file: never beside an /etc/sudoers.d/fivenines of the operator's that the rule is not in (write_sudoers_rules leaves one alone), and a rule found in no local file says so;
#   fails_when=the command is printed whatever /etc/sudoers.d/fivenines holds, or an unknown source prints an empty file list;
#   why_new=as above; seam=as above; no_claim=LDAP or sssd themselves
printf '%s\n' 'fivenines ALL=(root) NOPASSWD: /usr/bin/wg show all dump' > "$SUD/unp/sudoers.d/fivenines"
printf '%s\n' '    (ALL) NOPASSWD: /sbin/mdadm' '    (root) NOPASSWD: /usr/bin/fail2ban-client *' > "$SUD/two"
unp_sudoers 'fivenines ALL=(ALL) NOPASSWD: /usr/sbin/smartctl, /sbin/mdadm'
unpinned_run "$SUD/two" > "$SUD/unp/out"
check "beside an operator's /etc/sudoers.d/fivenines only the README's rules are offered, and an unknown source is said" \
  "$(grep -c "^    - /sbin/mdadm, with any arguments ($SUD/unp/sudoers)\. " "$SUD/unp/out")|$(grep -c "^    - /usr/bin/fail2ban-client, with any arguments (not found in $SUD/unp/sudoers or $SUD/unp/sudoers.d: an alias, " "$SUD/unp/out")|$(grep -c 'wget\|--with-sudoers' "$SUD/unp/out")|$(grep -c '^    To narrow them, replace them with the rules of the README' "$SUD/unp/out")" \
  "1|1|0|1"
# Value: protects=a bare mdadm or fail2ban-client rule is told with that tool's own commands and root risk, never nvme's drive risk;
#   fails_when=a tool's case pattern stops matching (it falls to nvme's sentence) or two tools' sentences are swapped;
#   why_new=only nvme's sentence is asserted above; seam=as above; no_claim=the wording beyond each tool's commands and risk
check "mdadm and fail2ban-client are each told with their own commands and risk, not nvme's" \
  "$(grep -c '^    - /sbin/mdadm, .* The agent runs only "mdadm --version" and "mdadm --detail"; any arguments also let the account run any program as root (mdadm --monitor --program)\.$' "$SUD/unp/out")|$(grep -c '^    - /usr/bin/fail2ban-client, .* The agent runs only "fail2ban-client version" and "fail2ban-client status"; any arguments also let the account run any command as root (a jail action)\.$' "$SUD/unp/out")|$(grep -c 'nvme\|reflash' "$SUD/unp/out")" \
  "1|1|0"
printf '%s\n' '# Managed by the fivenines agent installer (--with-sudoers)' > "$SUD/unp/sudoers.d/fivenines"
unpinned_run "$SUD/two" > "$SUD/unp/out"
check "with the installer's own /etc/sudoers.d/fivenines, --with-sudoers is offered after removing the rules" \
  "$(grep -c '^    To narrow them, remove them and let the installer' "$SUD/unp/out")|$(grep -c -- '--with-sudoers$' "$SUD/unp/out")" "1|1"
# Value: protects=the settings page's three rules, all in an /etc/sudoers.d/fivenines of the operator's, name that file once each, under the plural header, and the fix is the README's rules: that file is never offered for deletion, whatever it holds;
#   fails_when=a file holding several rules is named once per rule, an editor's "~" backup is searched, the header goes, or a delete (or --with-sudoers, which leaves that file alone) is offered;
#   why_new=every file above holds one such rule; seam=as above; no_claim=which file sudo itself read each rule from
printf '%s\n' 'fivenines ALL=(root) NOPASSWD: /usr/sbin/nvme *' 'fivenines ALL=(root) NOPASSWD: /usr/sbin/smartctl *' \
  'fivenines ALL=(root) NOPASSWD: /usr/sbin/mdadm *' 'fivenines ALL=(root) NOPASSWD: /usr/bin/fail2ban-client *' \
  > "$SUD/unp/sudoers.d/fivenines"
cp "$SUD/unp/sudoers.d/fivenines" "$SUD/unp/sudoers.d/fivenines~"
unp_sudoers
unpinned_run "$SUD/starred" > "$SUD/unp/out"
check "the settings page's three rules, all in an operator's /etc/sudoers.d/fivenines: each names that file alone, and the fix is the README's rules, never a delete" \
  "$(grep -c 'Recommended: narrow the sudo rules .*(the agent works as it is)\.$' "$SUD/unp/out")|$(grep -c "^    - /.*, with any arguments ($SUD/unp/sudoers.d/fivenines)\. " "$SUD/unp/out")|$(grep -c '^    To narrow them, replace them with the rules of the README.*)\.$' "$SUD/unp/out")|$(grep -c 'delete\|wget\|--with-sudoers' "$SUD/unp/out")" \
  "1|3|1|0"
rm -f "$SUD/unp/sudoers.d/fivenines~"
# Value: protects=--with-sudoers is not offered beside a dangling /etc/sudoers.d/fivenines link, which write_sudoers_rules will not write over;
#   fails_when=the link test goes ([ -e ] alone), so the command is printed where write_sudoers_rules refuses, or the singular header goes;
#   why_new=only a regular file of the operator's is checked above; seam=as above; no_claim=a link to a file, which reads as that file
rm -f "$SUD/unp/sudoers.d/fivenines"
ln -s "$SUD/unp/missing" "$SUD/unp/sudoers.d/fivenines"
unpinned_run "$SUD/nvme-only" > "$SUD/unp/out"
check "a dangling /etc/sudoers.d/fivenines link gets only the README's rules, under the singular header" \
  "$(grep -c 'Recommended: narrow a sudo rule .*(the agent works as it is)\.$' "$SUD/unp/out")|$(grep -c '^    To narrow it, replace it with the rules of the README' "$SUD/unp/out")|$(grep -c 'wget\|--with-sudoers' "$SUD/unp/out")" \
  "1|1|0"
rm -f "$SUD/unp/sudoers.d/fivenines"
# Value: protects=a bare rule is traced to every local rule line for fivenines, ALL or a group of the account (a user list with blanks after its commas too) where the path starts a command, after "=", ":" or ",", before ",", ":" (on a continuation line too) or a comment, and to no other account's rule, alias, comment or argument; a rule not for fivenines alone is named with its user list;
#   fails_when=the matcher stops at a line's first mention, drops a separator, takes /usr/sbin/mdadm, an entry with arguments (on a continuation line), a path in a comment or another command's argument for /sbin/mdadm, counts another account's rule, a group the account is not in or an alias, misses "bob, fivenines", "ALL=NOPASSWD:" or a CWD= option after a runas list, drops the user list, or keeps one file;
#   why_new=above, the path is only after a space, at a line's end or before " *"; seam=as above, id -Gn stubbed; no_claim=how sudo itself resolves a group, a host or an alias
unp_sudoers 'fivenines ALL=(ALL) NOPASSWD: /usr/sbin/mdadm *, /sbin/mdadm --detail /dev/md0'
printf '%s\n' 'fivenines ALL=(ALL) NOPASSWD: /sbin/mdadm --version,/sbin/mdadm' > "$SUD/unp/sudoers.d/a"
printf '%s\n' 'fivenines,nagios ALL=/sbin/mdadm, /usr/sbin/smartctl' > "$SUD/unp/sudoers.d/b"
printf '%s \\\n%s\n' 'fivenines ALL=(ALL) NOPASSWD:/sbin/mdadm' '    , /usr/sbin/smartctl' > "$SUD/unp/sudoers.d/c"
printf '%s\n' '%adm ALL=(ALL) NOPASSWD: /sbin/mdadm  # from an earlier README' > "$SUD/unp/sudoers.d/d"
printf '%s \\\n%s\n' 'fivenines ALL=(ALL) NOPASSWD: /sbin/mdadm' '    --detail /dev/md0' > "$SUD/unp/sudoers.d/e"
printf '%s\n' 'fivenines ALL=(root) NOPASSWD: /sbin/mdadm --version # was /sbin/mdadm' > "$SUD/unp/sudoers.d/f"
printf '%s\n' 'fivenines ALL=(root) NOPASSWD: /bin/echo /sbin/mdadm' > "$SUD/unp/sudoers.d/g"
printf '%s\n' 'bob, fivenines ALL=(ALL) NOPASSWD: /sbin/mdadm' > "$SUD/unp/sudoers.d/h"
printf '%s\n' 'fivenines ALL=/sbin/mdadm : otherhost=/bin/true' > "$SUD/unp/sudoers.d/i"
printf '%s\n' 'fivenines ALL=NOPASSWD:/sbin/mdadm' > "$SUD/unp/sudoers.d/j"
printf '%s\n' 'fivenines ALL=(root) CWD=/ /sbin/mdadm' > "$SUD/unp/sudoers.d/k"
printf '%s\n' 'nagios ALL=(root) NOPASSWD: /sbin/mdadm' '%nagios ALL=(root) NOPASSWD: /sbin/mdadm' \
  'Cmnd_Alias RAID = /sbin/mdadm' 'telegraf ALL=(ALL) NOPASSWD: RAID' > "$SUD/unp/sudoers.d/nagios"
printf '%s\n' '    (ALL) NOPASSWD: /sbin/mdadm' > "$SUD/one"
unpinned_run "$SUD/one" > "$SUD/unp/out"
check "a bare rule names each local file that holds it for the account, whatever separates it, and with no /etc/sudoers.d/fivenines the fix removes it" \
  "$(grep -c "^    - /sbin/mdadm, with any arguments ($SUD/unp/sudoers.d/a; $SUD/unp/sudoers.d/b, a rule for fivenines,nagios; $SUD/unp/sudoers.d/c; $SUD/unp/sudoers.d/d, a rule for %adm; $SUD/unp/sudoers.d/h, a rule for bob,fivenines; $SUD/unp/sudoers.d/i; $SUD/unp/sudoers.d/j; $SUD/unp/sudoers.d/k)\. " "$SUD/unp/out")|$(grep -c '^    To narrow it, remove it and let the installer' "$SUD/unp/out")|$(grep -c -- '--with-sudoers$' "$SUD/unp/out")" \
  "1|1|1"
for _f in a b c d e f g h i j k; do rm -f "$SUD/unp/sudoers.d/$_f"; done
rm -f "$SUD/unp/sudoers.d/fivenines" "$SUD/unp/sudoers.d/fivenines.bak"
unp_sudoers
# Value: protects=another account's rule naming the tool in another file is not named, and a rule found in no local file says so;
#   fails_when=another account's file joins the files, or a rule from LDAP, an alias or an include is reported with an empty file list;
#   why_new=the checks above have every rule in local files; seam=as above; no_claim=sudo's own reading of LDAP or sssd
printf '%s\n' 'fivenines ALL=(root) NOPASSWD: /usr/sbin/nvme *' > "$SUD/unp/sudoers.d/fivenines"
printf '%s\n' 'netdata ALL=(root) NOPASSWD: /usr/sbin/nvme' > "$SUD/unp/sudoers.d/netdata"
unpinned_run "$SUD/nvme-only" > "$SUD/unp/out"
_with_other=$(grep -c "^    - /usr/sbin/nvme, with any arguments ($SUD/unp/sudoers.d/fivenines)\. " "$SUD/unp/out")
printf '%s\n' '    (root) NOPASSWD: /usr/sbin/nvme *' '    (ALL) NOPASSWD: /sbin/mdadm' > "$SUD/mixed"
unpinned_run "$SUD/mixed" > "$SUD/unp/out"
check "another account's rule elsewhere is not named, a rule found in no local file is said" \
  "$_with_other|$(grep -c "^    - /sbin/mdadm, with any arguments (not found in " "$SUD/unp/out")|$(grep -c 'delete\|wget' "$SUD/unp/out")|$(grep -c '^    To narrow them, replace them with the rules of the README' "$SUD/unp/out")" \
  "1|1|0|1"
# Value: protects=on UNRAID the fix names the flash file and the /boot/config/go line the README keeps the rules in, never the update script (which refuses UNRAID) nor deleting /etc/sudoers.d/fivenines (which the next boot copies back);
#   fails_when=the UNRAID branch goes, or comes after the --with-sudoers fix;
#   why_new=the setup script warns on UNRAID too; seam=SYSTEM_TYPE as fivenines_setup.sh sets it; no_claim=an UNRAID host itself
_out=$(SYSTEM_TYPE=unraid; unpinned_run "$SUD/nvme-only")
check "on UNRAID the fix is the flash file and the go line, never the update script or a delete" \
  "$(printf '%s\n' "$_out" | grep -c 'fivenines_update.sh\|delete')|$(printf '%s\n' "$_out" | grep -c '^    To narrow it, replace it in /boot/config/fivenines-sudoers (or /boot/config/go, wherever you keep it) with the rules of the README.*, then run the line you added to /boot/config/go once more')" \
  "0|1"
# Value: protects=the --with-sudoers command the warning prints keeps the #160 download rule (-O NAME, one URL, that same NAME run);
#   fails_when=the printed command loses -O or runs another file;
#   why_new=the lint ran over README.md and the UNRAID hint only; seam=the lint's own helpers; no_claim=that the URL resolves
rm -f "$SUD/unp/sudoers.d/fivenines"
unpinned_run "$SUD/nvme-only" > "$SUD/unp/out"
check "the --with-sudoers command the warning prints passes the wget lint" \
  "$(wget_commands - < "$SUD/unp/out" | wc -l | tr -d ' ')|$(wget_commands - < "$SUD/unp/out" | unpinned_wgets)" "1|"
# Value: protects=a sudoers command path with a wildcard is told as sudo lists it, once, with its file, never expanded against this host's files;
#   fails_when=the list of paths is word-split with globbing on;
#   why_new=the paths used to be printed in one string; seam=as above; no_claim=how sudo matches the wildcard
mkdir -p "$SUD/g/a" "$SUD/g/b"
: > "$SUD/g/a/nvme"
: > "$SUD/g/b/nvme"
printf '%s\n' "fivenines ALL=(root) NOPASSWD: $SUD/g/*/nvme" > "$SUD/unp/sudoers.d/fivenines"
printf '%s\n' "    (root) NOPASSWD: $SUD/g/*/nvme" > "$SUD/wild"
unpinned_run "$SUD/wild" > "$SUD/unp/out"
check "a wildcard path is named as sudo lists it, once, with its file" \
  "$(grep -c '^    - ' "$SUD/unp/out")|$(grep -cF -- "- $SUD/g/*/nvme, with any arguments ($SUD/unp/sudoers.d/fivenines). " "$SUD/unp/out")|$(grep -c 'Recommended: narrow a sudo rule' "$SUD/unp/out")" \
  "1|1|1"
rm -f "$SUD/unp/sudoers.d/fivenines" "$SUD/unp/sudoers.d/netdata"
# Value: protects=--with-sudoers is offered only where write_sudoers_rules can write a file sudo reads: a rule found nowhere with no /etc/sudoers.d/fivenines gets it, a directory at that path does not (write_sudoers_rules will not write there), nor a host without find, without visudo (found on PATH or where sudo installs it), without /etc/sudoers.d or whose /etc/sudoers does not include it;
#   fails_when=an unknown source loses the command, a directory gets it, one of the four checks goes, or a visudo outside the caller's PATH is missed;
#   why_new=the delete fix and its reading of the operator's file are gone, these states replace it; seam=as above, PATH and the visudo paths per case; no_claim=write_sudoers_rules itself (ci/test-sudo-mail.sh, ci/test-distro.sh)
unpinned_run "$SUD/one" > "$SUD/unp/out"
_nowhere=$(grep -c "^    - /sbin/mdadm, with any arguments (not found in " "$SUD/unp/out")$(grep -c '^    To narrow it, remove it and let the installer' "$SUD/unp/out")$(grep -c -- '--with-sudoers$' "$SUD/unp/out")
mkdir "$SUD/unp/sudoers.d/fivenines"
unpinned_run "$SUD/nvme-only" > "$SUD/unp/out"
_dir=$(grep -c '^    To narrow it, replace it with the rules of the README.*)\.$' "$SUD/unp/out")$(grep -c 'wget\|--with-sudoers' "$SUD/unp/out")
rmdir "$SUD/unp/sudoers.d/fivenines"
# Prints 1 when the warning over the nvme listing says --with-sudoers cannot
# write here, then the number of lines that print its command.
unpinned_cannot() {
  unpinned_run "$SUD/nvme-only" > "$SUD/unp/out"
  printf '%s%s' "$(grep -c "^    To narrow it, replace it with the rules of the README.* (--with-sudoers cannot write them here: it needs find, visudo and an $SUD/unp/sudoers.d that $SUD/unp/sudoers includes)\\.\$" "$SUD/unp/out")" \
    "$(grep -c 'wget' "$SUD/unp/out")"
}
_nofind=$(UNPINNED_PATH="$SUD/minbin"; unpinned_cannot)
_novisudo=$(UNPINNED_PATH="$SUD/findbin"; UNPINNED_NO_VISUDO=1; unpinned_cannot)
printf '#!/bin/sh\n' > "$SUD/unp/usr-sbin-visudo"
chmod 755 "$SUD/unp/usr-sbin-visudo"
_sbinvisudo=$(UNPINNED_PATH="$SUD/findbin"; UNPINNED_NO_VISUDO=1; unpinned_run "$SUD/nvme-only" | grep -c -- '--with-sudoers$')
mv "$SUD/unp/usr-sbin-visudo" "$SUD/unp/sbin-visudo"
_sbinvisudo=$_sbinvisudo$(UNPINNED_PATH="$SUD/findbin"; UNPINNED_NO_VISUDO=1; unpinned_run "$SUD/nvme-only" | grep -c -- '--with-sudoers$')
rm -f "$SUD/unp/sbin-visudo"
: > "$SUD/unp/sudoers"
_noinclude=$(unpinned_cannot)
unp_sudoers
mv "$SUD/unp/sudoers.d" "$SUD/unp/sudoers.d.away"
_nodir=$(unpinned_cannot)
mv "$SUD/unp/sudoers.d.away" "$SUD/unp/sudoers.d"
check "--with-sudoers only where it can write a file sudo reads: find, visudo, /etc/sudoers.d and its includedir" \
  "$_nowhere|$_dir|$_nofind|$_novisudo|$_sbinvisudo|$_noinclude|$_nodir" \
  "111|10|10|10|11|10|10"
unp_sudoers

# --with-sudoers: the paths a rule may name (fivenines_common.sh, held to its
# copies in fivenines_setup.sh and fivenines_update.sh by ci/build-scripts.sh).
# Value: protects=a sudoers rule never names a tool whose link chain or directories a user other than root can change, nor one found through the caller's PATH;
#   fails_when=root_only_chain resolves links first (readlink -f), root_only_path drops its write-bit tests, or sudoers_tool_path searches the caller's PATH;
#   why_new=test-sudo-mail and test-distro only ever offer it root-owned tools in root-only directories; seam=none;
#   no_claim=either write bit on its own, or a non-root link or file inside root-only directories (each needs root to set up)
sed -n '/^root_only_path()/,/^}/p;/^root_only_chain()/,/^}/p;/^sudo_secure_path()/,/^}/p
        /^sudoers_tool_path()/,/^}/p' \
  "$COMMON" > "$MOVE/sudoers_paths.sh"
# A sudo whose -V reports a secure_path of two scratch directories, the second
# listed first, with an empty and a relative entry between them (sudo -V
# reports secure_path to root only, so a test that is not root needs one).
mkdir -p "$MOVE/spbin" "$MOVE/sp-a" "$MOVE/sp-b"
# The $PATH is the literal text sudo prints.
# shellcheck disable=SC2016
printf '#!/bin/sh\n[ "$1" = "-V" ] || exit 1\necho "Sudo version 1.9.15p5"\necho "Value to override user'"'"'s \\$PATH with: %s::relative:%s"\n' \
  "$MOVE/sp-b" "$MOVE/sp-a" > "$MOVE/spbin/sudo"
for _d in "$MOVE/sp-a" "$MOVE/sp-b"; do
  printf '#!/bin/sh\n' > "$_d/fivenines-sp-tool"
done
chmod 755 "$MOVE/spbin/sudo" "$MOVE/sp-a/fivenines-sp-tool" "$MOVE/sp-b/fivenines-sp-tool"
mkdir -p "$MOVE/userbin"
ln -s /bin/sh "$MOVE/userbin/sh-link"
printf '#!/bin/sh\n' > "$MOVE/userbin/sh"
chmod 755 "$MOVE/userbin/sh"
(
  # shellcheck source=/dev/null
  . "$MOVE/sudoers_paths.sh"
  if [ -n "$(find / -prune -user 0 2>/dev/null)" ] && [ -n "$(find /bin/sh -prune -user 0 2>/dev/null)" ]; then
    GROUP=root-owned
    root_only_chain /bin/sh
    check "a root-owned tool in root-only directories may get a rule" "$?" "0"
    _found=$(PATH="$MOVE/userbin:$PATH" sudoers_tool_path sh 2> /dev/null)
    case "$_found" in
      "$MOVE"/*|"") _found="not found in secure_path: '$_found'" ;;
      /usr/local/sbin/sh|/usr/local/bin/sh|/usr/sbin/sh|/usr/bin/sh|/sbin/sh|/bin/sh) _found=secure_path ;;
    esac
    check "sudoers_tool_path looks in sudo's secure_path, not the caller's PATH" "$_found" "secure_path"
    GROUP=""
  else
    echo "  (the root-owned cases are not run: / or /bin/sh is not owned by root here)"
  fi
  root_only_chain "$MOVE/userbin/sh-link"
  check "a link another user owns gets no rule, though its target is root's" "$?" "1"
  if [ ! -L /tmp ] && [ -n "$(find /tmp -prune -user 0 -perm -002 2>/dev/null)" ]; then
    GROUP=root-owned
    root_only_chain /tmp
    check "a root-owned directory anyone can write to gets no rule" "$?" "1"
    GROUP=""
  else
    echo "  (the world-writable case is not run: /tmp is not a root-owned, world-writable directory here)"
  fi
  _out=$(sudoers_tool_path fivenines-no-such-tool-170 2>&1)
  check "a tool that is not installed gets no rule" "$?|$_out" "1|"
  # Value: protects=a rule names the copy sudo itself would run: the first in this host's secure_path, as sudo -V reports it, not in Debian's order (#308);
  #   fails_when=sudoers_tool_path goes back to its fixed list, or stops skipping an entry that is not an absolute directory;
  #   why_new=every other check runs with sudo reporting no secure_path; seam=a sudo stub on PATH (the scratch tools are not root's, so the refusal names the path that was chosen);
  #   no_claim=a real sudo's -V output (ci/test-sudo-mail.sh)
  _out=$(PATH="$MOVE/spbin:$PATH" sudoers_tool_path fivenines-sp-tool 2>&1)
  check "sudoers_tool_path searches the secure_path sudo reports, in its order" \
    "$?|$(printf '%s' "$_out" | grep -c "No sudoers rule for $MOVE/sp-b/fivenines-sp-tool:")" "1|1"
  check "sudo_secure_path falls back to systemd's default PATH when sudo reports none" \
    "$(PATH=/nonexistent sudo_secure_path 2> /dev/null)" "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
  # A host with no find (rockylinux:8's image ships no findutils): nothing
  # can be checked, so nothing is granted, and the warning says why. PATH is
  # empty only for that call; the lookup tests the files themselves.
  _out=$(PATH=/nonexistent sudoers_tool_path sh 2>&1)
  check "a host with no find gets no rule, and is told find is missing" \
    "$?|$(printf '%s' "$_out" | grep -c 'find (findutils) is not installed')" "1|1"
  # The checks above ran in this subshell: carry their counts out.
  echo "$PASS $FAIL" > "$MOVE/counts"
)
read -r PASS FAIL < "$MOVE/counts"

if ! command -v openssl > /dev/null 2>&1; then
  echo "openssl not available - the signed cases and everything after them are left out"
  groups_short "$WORK/groups"
  echo ""
  echo "PASS=$PASS FAIL=$FAIL"
  [ "$FAIL" -eq 0 ] && [ -z "${CI:-}" ] || exit 1
  exit 0
fi

# The embedded key has to be something OpenSSL will actually load, on the
# right curve: a mangled paste would fail closed on every host in the fleet.
printf '%s\n' "$EMBEDDED" > "$WORK/embedded.pub"
openssl pkey -pubin -in "$WORK/embedded.pub" -noout 2>/dev/null
check "the embedded key parses as a public key" "$?" "0"
check "the embedded key is on the P-256 curve" \
  "$(openssl pkey -pubin -in "$WORK/embedded.pub" -text -noout 2>/dev/null | grep -c prime256v1)" "1"

# With a key armed, a stripped signature must be FATAL. If it degraded to
# "cannot check" an attacker would downgrade the release by deleting one file.
verify_sums_signature "$WORK/SHA256SUMS" "$WORK/SHA256SUMS.sig" > /dev/null 2>&1
check "stripping the signature is fatal, not a downgrade" "$?" "1"

# Emptying the block is the documented rotation escape hatch, and it must
# report "cannot check" (2) rather than "verified" (0).
# Both codes: shellcheck 0.9 (what CI installs from apt) reports SC2317 here,
# newer releases report SC2329. Either way the override IS reached - through
# verify_sums_signature, which shellcheck cannot follow.
# shellcheck disable=SC2317,SC2329
release_signing_pubkey() { :; }
verify_sums_signature "$WORK/SHA256SUMS" "$WORK/SHA256SUMS.sig" > /dev/null 2>&1
check "an empty key reports 'cannot check', never 'ok'" "$?" "2"

openssl ecparam -name prime256v1 -genkey -noout -out "$WORK/test.key" 2>/dev/null
openssl ec -in "$WORK/test.key" -pubout -out "$WORK/test.pub" 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out "$WORK/other.key" 2>/dev/null
openssl ec -in "$WORK/other.key" -pubout -out "$WORK/other.pub" 2>/dev/null

# Arm the trust anchor with the throwaway key.
TEST_PUBKEY=$(cat "$WORK/test.pub")
release_signing_pubkey() { printf '%s\n' "$TEST_PUBKEY"; }

openssl dgst -sha256 -sign "$WORK/test.key" -out "$WORK/SHA256SUMS.sig" "$WORK/SHA256SUMS"

verify_sums_signature "$WORK/SHA256SUMS" "$WORK/SHA256SUMS.sig" > /dev/null 2>&1
check "a genuine signature verifies" "$?" "0"

check "the scratch public key is cleaned up" \
  "$(ls "$WORK/SHA256SUMS.pub" 2>/dev/null || echo gone)" "gone"

# A mirror that rewrote the manifest but cannot re-sign it.
cp "$WORK/SHA256SUMS" "$WORK/SHA256SUMS.orig"
printf 'cafebabe  fivenines-agent-linux-amd64.tar.gz\n' > "$WORK/SHA256SUMS"
verify_sums_signature "$WORK/SHA256SUMS" "$WORK/SHA256SUMS.sig" > /dev/null 2>&1
check "a tampered manifest is rejected" "$?" "1"
cp "$WORK/SHA256SUMS.orig" "$WORK/SHA256SUMS"

# A manifest signed with some other key.
openssl dgst -sha256 -sign "$WORK/other.key" -out "$WORK/SHA256SUMS.sig" "$WORK/SHA256SUMS"
verify_sums_signature "$WORK/SHA256SUMS" "$WORK/SHA256SUMS.sig" > /dev/null 2>&1
check "a signature from another key is rejected" "$?" "1"

# Stripping the signature must not silently downgrade to checksum-only once
# the key is armed.
: > "$WORK/SHA256SUMS.sig"
verify_sums_signature "$WORK/SHA256SUMS" "$WORK/SHA256SUMS.sig" > /dev/null 2>&1
check "an empty signature file is fatal, not a downgrade" "$?" "1"

rm -f "$WORK/SHA256SUMS.sig"
verify_sums_signature "$WORK/SHA256SUMS" "$WORK/SHA256SUMS.sig" > /dev/null 2>&1
check "a missing signature file is fatal, not a downgrade" "$?" "1"

# ---------------------------------------------------------------------------
# A host with no openssl (issue #154)
#
# "I could not check the signature" used to be reported as the same outcome as
# "there is no key to check it against", and both fell back to the checksum.
# The first is now its own status and is fatal by default: a digest read out
# of a manifest nobody authenticated proves only that the mirror agrees with
# itself.
# ---------------------------------------------------------------------------

# `command` is a regular built-in, so a function shadows it. Defined inside a
# subshell per case so the override never leaks into a later check.
no_openssl_command() {
  [ "$1" = "-v" ] || return 127
  [ "$2" = "openssl" ] && return 1
  for dir in $(printf '%s' "$PATH" | tr ':' ' '); do
    if [ -x "$dir/$2" ]; then printf '%s\n' "$dir/$2"; return 0; fi
  done
  return 1
}

openssl dgst -sha256 -sign "$WORK/test.key" -out "$WORK/SHA256SUMS.sig" "$WORK/SHA256SUMS"

(
  # shellcheck disable=SC2317,SC2329
  command() { no_openssl_command "$@"; }
  verify_sums_signature "$WORK/SHA256SUMS" "$WORK/SHA256SUMS.sig" > /dev/null 2>&1
)
check "no openssl is its own status, not 'no key embedded'" "$?" "3"

# ---------------------------------------------------------------------------
# verify_from_manifest: the shared policy both the tarball and the startup
# definitions go through.
# ---------------------------------------------------------------------------

MIRROR="$WORK/mirror"
mkdir -p "$MIRROR"
DOWNLOAD_SOURCE="r2"

# A mirror double: download_with_fallback / download_release_file are the two
# seams every installer fills in with wget or curl.
# shellcheck disable=SC2317,SC2329
download_release_file() { cp "$MIRROR/$1" "$2" 2>/dev/null; }
# shellcheck disable=SC2317,SC2329
download_with_fallback() {
  DOWNLOAD_SOURCE="r2"
  cp "$MIRROR/$1" "$2" 2>/dev/null
}

# Every run fetches the manifest once (load_release_manifest) and keeps it:
# the checks below that change the mirror between two calls stand for two
# runs, each starting with no manifest.
uncached() {
  RELEASE_MANIFEST=""
  RELEASE_VERSION=""
  "$@"
}

publish_mirror() {
  [ -f "$MIRROR/VERSION" ] || printf '1.24.7\n' > "$MIRROR/VERSION"
  ( cd "$MIRROR" && find . -maxdepth 1 -type f ! -name 'SHA256SUMS*' -exec sha256sum {} + \
      | sed 's| \./| |' > SHA256SUMS )
  openssl dgst -sha256 -sign "$WORK/test.key" -out "$MIRROR/SHA256SUMS.sig" "$MIRROR/SHA256SUMS"
}

printf 'ExecStart=/opt/fivenines/fivenines_agent\n' > "$MIRROR/fivenines-agent.service"
printf 'agent bytes\n' > "$MIRROR/fivenines-agent-linux-amd64.tar.gz"
publish_mirror

cp "$MIRROR/fivenines-agent.service" "$WORK/staged.service"
uncached verify_from_manifest "$WORK/staged.service" "fivenines-agent.service" > /dev/null 2>&1
check "a genuine artifact verifies against the signed manifest" "$?" "0"

printf 'ExecStart=/tmp/evil\n' > "$WORK/staged.service"
uncached verify_from_manifest "$WORK/staged.service" "fivenines-agent.service" > /dev/null 2>&1
check "a swapped artifact is rejected" "$?" "1"

cp "$MIRROR/fivenines-agent.service" "$WORK/staged.service"
uncached verify_from_manifest "$WORK/staged.service" "not-in-the-manifest" > /dev/null 2>&1
check "an artifact missing from the manifest is rejected" "$?" "1"

# A mirror that rewrote both the file and the manifest, but cannot re-sign.
cp "$MIRROR/SHA256SUMS.sig" "$WORK/genuine.sig"
printf 'ExecStart=/tmp/evil\n' > "$MIRROR/fivenines-agent.service"
publish_mirror
cp "$WORK/genuine.sig" "$MIRROR/SHA256SUMS.sig"
cp "$MIRROR/fivenines-agent.service" "$WORK/staged.service"
uncached verify_from_manifest "$WORK/staged.service" "fivenines-agent.service" > /dev/null 2>&1
check "a rewritten manifest with a stale signature is rejected" "$?" "1"

# Back to a consistent, genuinely signed mirror.
printf 'ExecStart=/opt/fivenines/fivenines_agent\n' > "$MIRROR/fivenines-agent.service"
publish_mirror

cp "$MIRROR/fivenines-agent.service" "$WORK/staged.service"
(
  # shellcheck disable=SC2317,SC2329
  command() { no_openssl_command "$@"; }
  uncached verify_from_manifest "$WORK/staged.service" "fivenines-agent.service" > /dev/null 2>&1
)
check "without openssl the install fails closed by default" "$?" "1"

cp "$MIRROR/fivenines-agent.service" "$WORK/staged.service"
(
  # shellcheck disable=SC2317,SC2329
  command() { no_openssl_command "$@"; }
  FIVENINES_ALLOW_UNSIGNED=1 uncached verify_from_manifest "$WORK/staged.service" "fivenines-agent.service" > /dev/null 2>&1
)
check "FIVENINES_ALLOW_UNSIGNED=1 is the documented way through" "$?" "0"

# One manifest per run (load_release_manifest), with the release's VERSION.
# Value: protects=every file of a run is checked against ONE signed manifest that names the release's VERSION, and an older release than the recorded one is refused;
#   fails_when=the manifest is fetched again per file (a later file can then be checked against another release's genuinely signed manifest), a manifest without a VERSION or with a VERSION it does not cover is taken, or refuse_older_release lets an older release through, trusts a record that is not root's for the system installers, or ignores FIVENINES_ALLOW_DOWNGRADE;
#   why_new=the manifest used to be read again for every file; seam=the mirror double above, its downloads counted;
#   no_claim=that the two mirrors serve the same manifest (the release pipeline's job)
cp "$MIRROR/fivenines-agent.service" "$WORK/staged.service"
cp "$MIRROR/fivenines-agent-linux-amd64.tar.gz" "$WORK/staged.tgz"
# Two files of one run, the mirror switching to another genuinely signed
# release in between: the second file is checked against the first manifest.
two_files_one_run() {
  (
    rm -f "$WORK/fetches"
    # shellcheck disable=SC2317,SC2329
    download_release_file() { echo "$1" >> "$WORK/fetches"; cp "$MIRROR/$1" "$2" 2>/dev/null; }
    RELEASE_MANIFEST=""
    RELEASE_VERSION=""
    verify_from_manifest "$WORK/staged.tgz" "fivenines-agent-linux-amd64.tar.gz" > /dev/null 2>&1 || exit 1
    # The other release: its own unit, its own manifest, genuinely signed.
    cp -R "$MIRROR" "$WORK/mirror.first"
    printf 'ExecStart=/opt/fivenines/other-release\n' > "$MIRROR/fivenines-agent.service"
    publish_mirror
    cp "$MIRROR/fivenines-agent.service" "$WORK/other.service"
    rc=0
    verify_from_manifest "$WORK/other.service" "fivenines-agent.service" > /dev/null 2>&1 || rc=$?
    rm -rf "$MIRROR"
    mv "$WORK/mirror.first" "$MIRROR"
    printf '%s|%s|%s' "$rc" "$RELEASE_VERSION" "$(tr '\n' ' ' < "$WORK/fetches")"
  )
}
check "a second file of the run is checked against the run's manifest, fetched once" \
  "$(two_files_one_run)" "1|1.24.7|SHA256SUMS SHA256SUMS.sig VERSION "
# The agent tarball's release, the one refuse_older_release compares and
# record_release_version writes: set only when the TARBALL verified against
# the manifest, never by a manifest the run read for another file.
agent_release() {
  (
    RELEASE_MANIFEST=""
    RELEASE_VERSION=""
    AGENT_RELEASE_VERSION=""
    verify_from_manifest "$WORK/staged.service" "fivenines-agent.service" > /dev/null 2>&1 || exit 1
    rc=0
    if [ "$1" = "pinned" ]; then
      FIVENINES_AGENT_SHA256=$(compute_sha256 "$WORK/staged.tgz") \
        verify_agent_tarball "$WORK/staged.tgz" "fivenines-agent-linux-amd64.tar.gz" > /dev/null 2>&1 || rc=$?
    else
      verify_agent_tarball "$WORK/staged.tgz" "fivenines-agent-linux-amd64.tar.gz" > /dev/null 2>&1 || rc=$?
    fi
    printf '%s|%s|%s' "$rc" "$RELEASE_VERSION" "$AGENT_RELEASE_VERSION"
  )
}
check "a tarball checked against the manifest carries the release's version" \
  "$(agent_release manifest)" "0|1.24.7|1.24.7"
check "a pinned tarball has no release version, whatever manifest the run read" \
  "$(agent_release pinned)" "0|1.24.7|"
# Every installer's download_with_fallback: once the run's manifest is loaded,
# a later file comes from that manifest's mirror only, never from the other.
# Value: protects=a later file of a run is fetched from the mirror whose manifest checks it;
#   fails_when=download_with_fallback tries R2 first after the manifest came from GitHub (or the reverse);
#   why_new=the second file of a run used to go through R2 then GitHub again; seam=wget and curl are shell functions logging the URL asked;
#   no_claim=what each mirror serves
fallback_after_manifest() {
  (
    # shellcheck disable=SC2317,SC2329
    wget() { for a in "$@"; do case "$a" in https://*) echo "$a" >> "$WORK/asked" ;; esac; done; return "${WGET_RC:-0}"; }
    # shellcheck disable=SC2317,SC2329
    curl() { wget "$@"; }
    # shellcheck disable=SC2317,SC2329
    print_success() { :; }
    # shellcheck disable=SC2317,SC2329
    print_warning() { :; }
    R2_BASE_URL="https://r2.example/latest"
    GITHUB_RELEASES_URL="https://gh.example/download"
    DOWNLOADER=wget
    sed -n '/^download_file()/,/^}/p;/^download_with_fallback()/,/^}/p;/^download_release_file()/,/^}/p' "$ROOT/$1" > "$WORK/dwf.sh"
    # shellcheck source=/dev/null
    . "$WORK/dwf.sh"
    rm -f "$WORK/asked"
    MANIFEST_SOURCE="$2"
    rc=0
    download_with_fallback "fivenines-agent.service" "$WORK/dl.out" "${GITHUB_RELEASES_URL}/fivenines-agent.service" || rc=$?
    printf '%s|%s|%s' "$rc" "$DOWNLOAD_SOURCE" "$(tr '\n' ' ' < "$WORK/asked")"
  )
}
for _script in fivenines_setup.sh fivenines_update.sh fivenines_setup_user.sh fivenines_update_user.sh; do
  check "$_script: after a GitHub manifest, a later file comes from GitHub only" \
    "$(fallback_after_manifest "$_script" github)" "0|github|https://gh.example/download/fivenines-agent.service "
  check "$_script: after an R2 manifest, a later file that R2 does not serve is not taken from GitHub" \
    "$(WGET_RC=1 fallback_after_manifest "$_script" r2)" "1||https://r2.example/latest/fivenines-agent.service "
  check "$_script: before any manifest, R2 then GitHub" \
    "$(WGET_RC=1 fallback_after_manifest "$_script" "")" "1||https://r2.example/latest/fivenines-agent.service https://gh.example/download/fivenines-agent.service "
done
# The user scripts on a host with curl and no wget: curl as it behaves, an
# error page written to the output with exit 0, unless -f is given.
# Value: protects=a mirror that answers with an error page is passed over for the other one, on a host with curl alone;
#   fails_when=download_file calls curl without -f (the page is then taken as the file, and the other mirror never asked);
#   why_new=every other check downloads through wget or a function that ignores its options; seam=curl is a shell function, command hides wget;
#   no_claim=the real curl, or a transfer that stalls
curl_error_page() {
  (
    # shellcheck disable=SC2317,SC2329
    command() { [ "$*" != "-v wget" ]; }
    # shellcheck disable=SC2317,SC2329
    curl() {
      _fail="" _url="" _out=""
      while [ $# -gt 0 ]; do
        case "$1" in
          -o) _out="$2"; shift ;;
          --*) shift ;;
          -*f*) _fail=1 ;;
          https://*) _url="$1" ;;
        esac
        shift
      done
      case "$_url" in
        https://r2.*)
          [ -z "$_fail" ] || return 22
          echo "404 page not found" > "$_out"
          ;;
        *) echo "the file" > "$_out" ;;
      esac
    }
    # shellcheck disable=SC2317,SC2329
    print_success() { :; }
    # shellcheck disable=SC2317,SC2329
    print_warning() { :; }
    R2_BASE_URL="https://r2.example/latest"
    GITHUB_RELEASES_URL="https://gh.example/download"
    DOWNLOADER=curl
    MANIFEST_SOURCE=""
    sed -n '/^download_file()/,/^}/p;/^download_with_fallback()/,/^}/p' "$ROOT/$1" > "$WORK/dwf.sh"
    # shellcheck source=/dev/null
    . "$WORK/dwf.sh"
    rc=0
    download_with_fallback "agent.tar.gz" "$WORK/dl.out" || rc=$?
    printf '%s|%s|%s' "$rc" "$DOWNLOAD_SOURCE" "$(cat "$WORK/dl.out")"
  )
}
for _script in fivenines_setup_user.sh fivenines_update_user.sh; do
  check "$_script: with curl alone, a mirror's error page is not the file, and GitHub is asked" \
    "$(curl_error_page "$_script")" "0|github|the file"
done
# The run's manifest and versions are never taken from the environment.
for _script in fivenines_setup.sh fivenines_update.sh fivenines_setup_user.sh fivenines_update_user.sh; do
  for _var in RELEASE_MANIFEST RELEASE_VERSION MANIFEST_SOURCE AGENT_RELEASE_VERSION; do
    _rc=1
    grep -qx "${_var}=\"\"" "$ROOT/$_script" && _rc=0
    check "$_script sets $_var empty at the top, never inherited" "$_rc" "0"
  done
done
# A manifest that names no VERSION (an older release's), and one whose
# VERSION is not the file it lists.
publish_without_version() {
  rm -f "$MIRROR/VERSION"
  ( cd "$MIRROR" && find . -maxdepth 1 -type f ! -name 'SHA256SUMS*' -exec sha256sum {} + \
      | sed 's| \./| |' > SHA256SUMS )
  openssl dgst -sha256 -sign "$WORK/test.key" -out "$MIRROR/SHA256SUMS.sig" "$MIRROR/SHA256SUMS"
}
publish_without_version
uncached verify_from_manifest "$WORK/staged.service" "fivenines-agent.service" > /dev/null 2>&1
check "a signed manifest that names no VERSION is refused" "$?" "1"
printf '1.24.7\n' > "$MIRROR/VERSION"
publish_mirror
printf '9.9.9\n' > "$MIRROR/VERSION"
uncached verify_from_manifest "$WORK/staged.service" "fivenines-agent.service" > /dev/null 2>&1
check "a VERSION the manifest does not cover is refused" "$?" "1"
printf 'latest\n' > "$MIRROR/VERSION"
publish_mirror
uncached verify_from_manifest "$WORK/staged.service" "fivenines-agent.service" > /dev/null 2>&1
check "a VERSION that is not a version number is refused" "$?" "1"
printf '1.24.7\n' > "$MIRROR/VERSION"
publish_mirror
for _pair in "1.24.6 1.24.7 0" "1.24.7 1.24.7 1" "1.24.8 1.24.7 1" "1.9.0 1.10.0 0" "2.0.0 1.99.99 1" \
  "1.24.07 1.24.8 0" "0.9.9 1.0.0 0"; do
  # shellcheck disable=SC2086
  set -- $_pair
  _rc=1
  release_version_older "$1" "$2" && _rc=0
  check "release $1 is $( [ "$3" = 0 ] && echo older || echo 'not older') than $2" "$_rc" "$3"
done
for _v in "1.24.7:0" "12.3.456:0" "1.24:1" "1.24.7.1:1" "1..7:1" ".1.2:1" "1.2.:1" "v1.2.3:1" "1.2.3-rc1:1" ":1"; do
  _rc=0
  is_release_version "${_v%:*}" || _rc=1
  check "is_release_version '${_v%:*}'" "$_rc" "${_v#*:}"
done
# refuse_older_release: the record, its owner, the override.
older_run() {
  (
    AGENT_RELEASE_VERSION="$1"
    chmod 755 "$WORK/rec" "$WORK/rec/hidden" 2> /dev/null
    rm -rf "$WORK/rec"
    mkdir -p "$WORK/rec"
    if [ -n "$2" ]; then
      printf '%s\n' "$2" > "$WORK/rec/release_version"
      chmod "${4:-644}" "$WORK/rec/release_version"
    fi
    chmod "${6:-755}" "$WORK/rec"
    # $7: empty (an empty record), dir (a directory at its name), linkdir
    # (the record's directory reached through a link).
    _rec_dir="$WORK/rec"
    case "${7:-}" in
      empty) : > "$WORK/rec/release_version" ;;
      dir) mkdir "$WORK/rec/release_version" ;;
      linkdir) rm -f "$WORK/rec-link" && ln -s "$WORK/rec" "$WORK/rec-link" && _rec_dir="$WORK/rec-link" ;;
      linkrec) printf '1.24.7\n' > "$WORK/rec-target" && ln -s "$WORK/rec-target" "$WORK/rec/release_version" ;;
      dangling) ln -s "$WORK/rec-nowhere" "$WORK/rec/release_version" ;;
      deep) _rec_dir="$WORK/rec/missing/dir" ;;
      linkunreach) mkdir -p "$WORK/rec/hidden/inner" && printf '1.24.7\n' > "$WORK/rec/hidden/inner/release_version" \
        && chmod 000 "$WORK/rec/hidden" && rm -f "$WORK/rec-link" && ln -s "$WORK/rec/hidden/inner" "$WORK/rec-link" && _rec_dir="$WORK/rec-link" ;;
    esac
    # The system installers' owner check, with this test's own uid standing
    # for root's.
    # shellcheck disable=SC2317,SC2329
    stat() { command stat "$@" | sed "s/^$(id -u) /0 /"; }
    rc=0
    FIVENINES_ALLOW_DOWNGRADE="${5:-}" refuse_older_release "$_rec_dir/release_version" "$3" > /dev/null 2>&1 || rc=$?
    chmod 755 "$WORK/rec" "$WORK/rec/hidden" 2> /dev/null
    chmod 644 "$WORK/rec/release_version" 2> /dev/null
    echo "$rc"
  )
}
check "an older release than the recorded one is refused" "$(older_run 1.24.6 1.24.7 root)" "1"
check "the recorded release itself is taken again" "$(older_run 1.24.7 1.24.7 root)" "0"
check "a newer release is taken" "$(older_run 1.25.0 1.24.7 root)" "0"
check "no record, nothing to compare" "$(older_run 1.24.6 "" root)" "0"
check "a tarball not checked against the manifest, nothing to compare" "$(older_run "" 1.24.7 root)" "0"
check "a record others can write is ignored by the system installers" "$(older_run 1.24.6 1.24.7 root 666)" "0"
check "a record its group can write is ignored by the system installers" "$(older_run 1.24.6 1.24.7 root 664)" "0"
check "a record in a directory its group can write is ignored by the system installers" \
  "$(older_run 1.24.6 1.24.7 root 644 "" 775)" "0"
check "a record in a directory others can write is ignored by the system installers" \
  "$(older_run 1.24.6 1.24.7 root 644 "" 757)" "0"
check "the user installers take their own record in a directory its group can write" \
  "$(older_run 1.24.6 1.24.7 "" 644 "" 775)" "1"
# Value: protects=a record that is there but cannot be read (no version in it, a read that fails, not a regular file) is refused like an older release, FIVENINES_ALLOW_DOWNGRADE=1 still installs over it, and the record's directory is asked through a link (an install directory moved to another volume, #399) (#403);
#   fails_when=an unreadable or garbled record reads as no record again, the override no longer passes it, or a link at the install directory makes the system installers ignore the record;
#   why_new=only a missing record and an untrusted one were tested; seam=stat as a shell function naming this test's uid root's, chmod 000 for a read that fails;
#   no_claim=a root-owned 0600 record read by another account for real (--from-system)
check "a record that is not a version is refused" "$(older_run 1.24.6 garbage root)" "1"
check "an empty record is refused" "$(older_run 1.25.0 "" root 644 "" 755 empty)" "1"
check "a record that is not a version, FIVENINES_ALLOW_DOWNGRADE=1: installed over" "$(older_run 1.24.6 garbage root 644 1)" "0"
if [ "$(id -u)" != "0" ]; then
  GROUP=not-root
  check "a record that cannot be read is refused, even for a newer release" "$(older_run 1.25.0 1.24.7 "" 000)" "1"
  check "a record that cannot be read, FIVENINES_ALLOW_DOWNGRADE=1: installed over" "$(older_run 1.25.0 1.24.7 "" 000 1)" "0"
  GROUP=""
fi
# Value: protects=a record whose absence cannot be seen (a directory above it that this account cannot search: --from-system reading a 0750 /opt/fivenines as the user) is refused like an unreadable one, while a record under directories that do not exist yet is none;
#   fails_when=an unsearchable directory reads as no record again, or a fresh install with no install directory is refused;
#   why_new=Codex, review of #403; seam=chmod 000 on the record's directory;
#   no_claim=a real 0750 directory of root's
if [ "$(id -u)" != "0" ]; then
  GROUP=not-root
  check "a record in a directory that cannot be searched is refused, as for the system installers" \
    "$(older_run 1.25.0 1.24.7 "" 644 "" 000)|$(older_run 1.25.0 "" "" 644 "" 000)|$(older_run 1.25.0 "" root 644 "" 000)|$(older_run 1.25.0 "" "" 644 1 000)" "1|1|1|0"
  GROUP=""
fi
if [ "$(id -u)" != "0" ]; then
  GROUP=not-root
  check "a record behind a link into a directory that cannot be searched is refused" \
    "$(older_run 1.25.0 "" "" 644 "" 755 linkunreach)|$(older_run 1.25.0 "" root 644 "" 755 linkunreach)" "1|1"
  GROUP=""
fi
check "a record under directories that do not exist yet is none" "$(older_run 1.24.6 "" "" 644 "" 755 deep)" "0"
check "a directory at the record's name is refused" "$(older_run 1.25.0 "" "" 644 "" 755 dir)" "1"
check "a record in an install directory that is a link is read through it by the system installers" \
  "$(older_run 1.24.6 1.24.7 root 644 "" 755 linkdir)" "1"
check "a link at the record itself is not root's alone: ignored by the system installers" \
  "$(older_run 1.24.6 "" root 644 "" 755 linkrec)|$(older_run 1.24.6 "" root 644 "" 755 dangling)" "0|0"
check "the user installers read their record through a link, and refuse a dangling one" \
  "$(older_run 1.24.6 "" "" 644 "" 755 linkrec)|$(older_run 1.25.0 "" "" 644 "" 755 dangling)" "1|1"
rm -f "$WORK/rec-target"
check "the user installers take their own record" "$(older_run 1.24.6 1.24.7 "")" "1"
check "FIVENINES_ALLOW_DOWNGRADE=1 takes an older release" "$(older_run 1.24.6 1.24.7 root 644 1)" "0"
(
  # shellcheck disable=SC2317,SC2329
  stat() { echo "1000 644"; }
  AGENT_RELEASE_VERSION=1.24.6
  printf '1.24.7\n' > "$WORK/rec/release_version"
  refuse_older_release "$WORK/rec/release_version" root > /dev/null 2>&1
)
check "a record that is not root's is ignored by the system installers" "$?" "0"
rm -rf "$WORK/rec" && mkdir -p "$WORK/rec"
( AGENT_RELEASE_VERSION=1.24.7; record_release_version "$WORK/rec/release_version" )
check "the installed release is recorded" "$(cat "$WORK/rec/release_version")" "1.24.7"
( AGENT_RELEASE_VERSION=""; record_release_version "$WORK/rec/release_version" )
check "an install of an unknown release removes the record" "$(ls -A "$WORK/rec")" ""
# Value: protects=a record write that fails (a full or read-only file system) leaves the previous record whole, never none or an empty one, and the write never goes through a link or into a directory at the names it uses (#403);
#   fails_when=the record is removed or truncated before the new one is written, a failed write reads as success, a link left at the sibling's name is written through, or a directory at the record's name receives the new record;
#   why_new=only successful writes were tested; seam=ulimit -f 0 (SIGXFSZ ignored) for a write that fails;
#   no_claim=a real full file system
printf '1.24.7\n' > "$WORK/rec/release_version"
( ulimit -f 0; trap '' XFSZ; AGENT_RELEASE_VERSION=1.24.8; record_release_version "$WORK/rec/release_version" ) 2> /dev/null
check "a record write that fails keeps the previous record, and fails" \
  "$?|$(cat "$WORK/rec/release_version")|$(ls -A "$WORK/rec")" "1|1.24.7|release_version"
printf 'untouched\n' > "$WORK/rec-victim"
ln -s "$WORK/rec-victim" "$WORK/rec/release_version.fivenines-new"
( AGENT_RELEASE_VERSION=1.24.8; record_release_version "$WORK/rec/release_version" )
check "a link left at the sibling's name is replaced, never written through" \
  "$?|$(cat "$WORK/rec/release_version")|$(cat "$WORK/rec-victim")|$(ls -A "$WORK/rec")" "0|1.24.8|untouched|release_version"
rm -f "$WORK/rec/release_version"
mkdir "$WORK/rec/release_version"
( AGENT_RELEASE_VERSION=1.24.8; record_release_version "$WORK/rec/release_version" ) 2> /dev/null
check "a directory at the record's name fails the write, and receives nothing" \
  "$?|$(ls -A "$WORK/rec/release_version")|$(ls -A "$WORK/rec")" "1||release_version"
rm -rf "$WORK/rec/release_version" "$WORK/rec-victim"

# ---------------------------------------------------------------------------
# verification_preflight: the check that has to fail BEFORE the updater stops
# the agent. "No openssl" is deterministic per host, so without this every
# update on a minimal image would stop the agent and then refuse.
# ---------------------------------------------------------------------------

verification_preflight > /dev/null 2>&1
check "an openssl-capable host passes preflight" "$?" "0"

(
  # shellcheck disable=SC2317,SC2329
  command() { no_openssl_command "$@"; }
  verification_preflight > /dev/null 2>&1
)
check "a host with no openssl is refused before anything is touched" "$?" "1"

(
  # shellcheck disable=SC2317,SC2329
  command() { no_openssl_command "$@"; }
  FIVENINES_ALLOW_UNSIGNED=1 verification_preflight > /dev/null 2>&1
)
check "FIVENINES_ALLOW_UNSIGNED=1 passes preflight without openssl" "$?" "0"

(
  # shellcheck disable=SC2317,SC2329
  command() { no_openssl_command "$@"; }
  FIVENINES_AGENT_SHA256=deadbeef verification_preflight > /dev/null 2>&1
)
check "an operator-pinned digest needs no openssl" "$?" "0"

(
  # shellcheck disable=SC2317,SC2329
  command() { no_openssl_command "$@"; }
  # shellcheck disable=SC2317,SC2329
  release_signing_pubkey() { :; }
  verification_preflight > /dev/null 2>&1
)
check "no embedded key needs no openssl" "$?" "0"

(
  # shellcheck disable=SC2317,SC2329
  command() { no_openssl_command "$@"; }
  FIVENINES_AGENT_SHA256=deadbeef verification_preflight "with-startup-files" > /dev/null 2>&1
)
check "a pinned digest does NOT exempt a host that installs startup files" "$?" "1"

# ...but test mode installs no startup definition at all, so demanding openssl
# there would only turn the release matrix red on images without the CLI.
(
  # shellcheck disable=SC2317,SC2329
  command() { no_openssl_command "$@"; }
  FIVENINES_TEST_MODE=1 FIVENINES_AGENT_SHA256=deadbeef verification_preflight "with-startup-files" > /dev/null 2>&1
)
check "test mode installs no startup files, so a pinned digest is enough" "$?" "0"

(
  # shellcheck disable=SC2317,SC2329
  command() { no_openssl_command "$@"; }
  FIVENINES_TEST_MODE=1 verification_preflight "with-startup-files" > /dev/null 2>&1
)
check "test mode without a pinned digest still needs a verifiable release" "$?" "1"

for _script in fivenines_setup.sh fivenines_update.sh fivenines_setup_user.sh fivenines_update_user.sh; do
  check "${_script} runs the preflight" \
    "$(grep -c '^verification_preflight ' "$ROOT/${_script}")" "1"
done

check "the update script preflights BEFORE it stops the agent" \
  "$(awk '/^verification_preflight / {pf=NR} /Stopping fivenines-agent service/ {if (pf && pf < NR) print "yes"; exit}' "$ROOT/fivenines_update.sh")" "yes"

# ---------------------------------------------------------------------------
# verify_agent_tarball: the tarball's three early returns, which bypass the
# manifest entirely. The last one is deliberately the OPPOSITE of
# install_verified_release_file's answer to the same condition (a tarball from
# an unknown source warns and installs, a startup definition is refused), so
# both sides need pinning or a future edit flips one silently.
# ---------------------------------------------------------------------------

cp "$MIRROR/fivenines-agent-linux-amd64.tar.gz" "$WORK/agent.tgz"
GOOD_SHA=$(sha256sum "$WORK/agent.tgz" | cut -d' ' -f1)

FIVENINES_AGENT_SHA256="$GOOD_SHA" uncached verify_agent_tarball "$WORK/agent.tgz" "x" > /dev/null 2>&1
check "an operator-pinned digest that matches is accepted" "$?" "0"

FIVENINES_AGENT_SHA256=deadbeef uncached verify_agent_tarball "$WORK/agent.tgz" "x" > /dev/null 2>&1
check "an operator-pinned digest that mismatches is fatal" "$?" "1"

FIVENINES_SKIP_VERIFY=1 uncached verify_agent_tarball "$WORK/agent.tgz" "x" > /dev/null 2>&1
check "FIVENINES_SKIP_VERIFY=1 waives the tarball check" "$?" "0"

(
  DOWNLOAD_SOURCE=""
  uncached verify_agent_tarball "$WORK/agent.tgz" "x" > /dev/null 2>&1
)
check "a tarball from no known mirror warns but installs" "$?" "0"

uncached verify_agent_tarball "$WORK/agent.tgz" "fivenines-agent-linux-amd64.tar.gz" > /dev/null 2>&1
check "a mirror-served tarball goes through the manifest" "$?" "0"

# ---------------------------------------------------------------------------
# install_verified_release_file: the systemd unit / OpenRC script / UNRAID
# boot script path. A startup definition runs as root at every boot, so an
# unverified one must never reach its destination (issue #154).
# ---------------------------------------------------------------------------

WORK_DIR="$WORK/stage"
mkdir -p "$WORK_DIR"
GITHUB_RELEASES_URL="https://example.invalid/releases"
DEST="$WORK/dest/fivenines-agent.service"

# A destination directory that does not exist is a clean refusal, not an
# invented /etc/systemd/system on a host that runs no systemd.
uncached install_verified_release_file "fivenines-agent.service" "$DEST" 644 > /dev/null 2>&1
check "a missing destination directory is refused" "$?" "1"

mkdir -p "$WORK/dest"
uncached install_verified_release_file "fivenines-agent.service" "$DEST" 644 > /dev/null 2>&1
check "a verified unit is installed" "$?" "0"
check "the installed unit is the published one" \
  "$(cat "$DEST" 2>/dev/null)" "ExecStart=/opt/fivenines/fivenines_agent"
# GNU stat first, BSD stat second, so the harness runs on either.
file_mode() { stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1" 2>/dev/null; }
check "the installed unit is mode 644" "$(file_mode "$DEST")" "644"

# The mirror now serves a unit the manifest does not cover.
printf 'ExecStart=/tmp/evil\n' > "$MIRROR/fivenines-agent.service"
uncached install_verified_release_file "fivenines-agent.service" "$DEST" 644 > /dev/null 2>&1
check "a tampered unit is refused" "$?" "1"
check "a refused unit leaves the installed one untouched" \
  "$(cat "$DEST" 2>/dev/null)" "ExecStart=/opt/fivenines/fivenines_agent"
check "a refused unit leaves nothing staged but the run's manifest" \
  "$(find "$WORK_DIR" -mindepth 1 ! -name release-SHA256SUMS 2>/dev/null | wc -l | tr -d ' ')" "0"

# ---------------------------------------------------------------------------
# verify_from_manifest: the remaining policy branches.
#
# Every one of these decides whether root installs bytes it could not
# authenticate, so each outcome is pinned rather than inferred from the two
# happy cases above.
# ---------------------------------------------------------------------------

# Back to a clean, consistently signed mirror (the install checks above left
# a tampered unit behind on purpose).
printf 'ExecStart=/opt/fivenines/fivenines_agent\n' > "$MIRROR/fivenines-agent.service"
publish_mirror
cp "$MIRROR/fivenines-agent.service" "$WORK/staged.service"

# A mirror that serves the artifact but not the manifest cannot prove
# anything, so there is nothing to fall back to.
(
  # shellcheck disable=SC2317,SC2329
  download_release_file() { [ "$1" = "SHA256SUMS" ] && return 1; cp "$MIRROR/$1" "$2" 2>/dev/null; }
  uncached verify_from_manifest "$WORK/staged.service" "fivenines-agent.service" > /dev/null 2>&1
)
check "an unreachable manifest is fatal" "$?" "1"

# Deleting one file must not be a downgrade: the signature is fetched
# unconditionally and its absence is fatal, not "cannot check".
mv "$MIRROR/SHA256SUMS.sig" "$WORK/parked.sig"
uncached verify_from_manifest "$WORK/staged.service" "fivenines-agent.service" > /dev/null 2>&1
check "a mirror that drops SHA256SUMS.sig is rejected" "$?" "1"
mv "$WORK/parked.sig" "$MIRROR/SHA256SUMS.sig"

# The rotation escape hatch, at the policy layer: no key embedded degrades to
# checksum-only rather than bricking every install mid-rotation.
cp "$MIRROR/fivenines-agent.service" "$WORK/staged.service"
(
  # shellcheck disable=SC2317,SC2329
  release_signing_pubkey() { :; }
  uncached verify_from_manifest "$WORK/staged.service" "fivenines-agent.service" > /dev/null 2>&1
)
check "no embedded key degrades to checksum-only" "$?" "0"

# ...but an operator who demands a signature gets a refusal instead.
(
  # shellcheck disable=SC2317,SC2329
  release_signing_pubkey() { :; }
  FIVENINES_REQUIRE_SIGNATURE=1 uncached verify_from_manifest "$WORK/staged.service" "fivenines-agent.service" > /dev/null 2>&1
)
check "FIVENINES_REQUIRE_SIGNATURE=1 refuses an unsigned install" "$?" "1"

# The opt-out skips the SIGNATURE, never the checksum. If it returned early
# instead, a host with no openssl would install whatever the mirror served.
printf 'ExecStart=/tmp/evil\n' > "$WORK/staged.service"
(
  # shellcheck disable=SC2317,SC2329
  command() { no_openssl_command "$@"; }
  FIVENINES_ALLOW_UNSIGNED=1 uncached verify_from_manifest "$WORK/staged.service" "fivenines-agent.service" > /dev/null 2>&1
)
check "FIVENINES_ALLOW_UNSIGNED=1 still enforces the checksum" "$?" "1"

# The run's manifest stays in the run's private directory (WORK_DIR), for the
# next file of the run; the signature and VERSION go.
cp "$MIRROR/fivenines-agent.service" "$WORK/staged.service"
rm -rf "$WORK/runwork"
mkdir -p "$WORK/runwork"
(
  # shellcheck disable=SC2030
  WORK_DIR="$WORK/runwork"
  uncached verify_from_manifest "$WORK/staged.service" "fivenines-agent.service" > /dev/null 2>&1
)
check "a verified artifact keeps only the run's manifest, in the run's directory" \
  "$(ls -A "$WORK/runwork")" "release-SHA256SUMS"

# ---------------------------------------------------------------------------
# install_verified_release_file: the remaining branches.
# ---------------------------------------------------------------------------

# Restore the destination to the published unit: the tamper check above left
# it in place, which is exactly what the next checks compare against.
printf 'ExecStart=/opt/fivenines/fivenines_agent\n' > "$MIRROR/fivenines-agent.service"
publish_mirror
uncached install_verified_release_file "fivenines-agent.service" "$DEST" 644 > /dev/null 2>&1

# A mirror that serves nothing at all: no install, and the working unit that
# is already on disk is left alone.
uncached install_verified_release_file "not-published-at-all" "$DEST" 644 > /dev/null 2>&1
check "a failed download installs nothing" "$?" "1"
check "a failed download leaves the installed unit untouched" \
  "$(cat "$DEST" 2>/dev/null)" "ExecStart=/opt/fivenines/fivenines_agent"

# A download that succeeded from no known mirror cannot be verified against
# any manifest, so it must be refused rather than trusted.
(
  # shellcheck disable=SC2317,SC2329
  download_with_fallback() { DOWNLOAD_SOURCE=""; cp "$MIRROR/$1" "$2" 2>/dev/null; }
  uncached install_verified_release_file "fivenines-agent.service" "$DEST" 644 > /dev/null 2>&1
)
check "an artifact from no known mirror is refused" "$?" "1"

# The documented escape hatch installs without a check, and says so.
printf 'ExecStart=/tmp/unverified\n' > "$MIRROR/fivenines-agent.service"
FIVENINES_SKIP_VERIFY=1 uncached install_verified_release_file "fivenines-agent.service" "$DEST" 644 > /dev/null 2>&1
check "FIVENINES_SKIP_VERIFY=1 installs without verifying" "$?" "0"
check "the skipped-verify install really wrote the file" \
  "$(cat "$DEST" 2>/dev/null)" "ExecStart=/tmp/unverified"

# UNRAID's /boot is vfat: chmod there fails, and a verified, correctly
# installed boot script must not be reported as a failed install because of
# a mode the filesystem cannot represent.
printf 'ExecStart=/opt/fivenines/fivenines_agent\n' > "$MIRROR/fivenines-agent.service"
publish_mirror
(
  # shellcheck disable=SC2317,SC2329
  chmod() { return 1; }
  uncached install_verified_release_file "fivenines-agent.service" "$DEST" 644 > /dev/null 2>&1
)
check "a filesystem that cannot chmod is still a successful install" "$?" "0"
check "the un-chmod-able install still wrote the verified bytes" \
  "$(cat "$DEST" 2>/dev/null)" "ExecStart=/opt/fivenines/fivenines_agent"

# ---------------------------------------------------------------------------
# Wiring: the call sites, not just the helper.
#
# ci/test-distro.sh runs the installers with FIVENINES_TEST_MODE=1, which
# skips service setup entirely, so nothing else in CI ever looks at HOW a
# startup definition gets installed. These two checks are the #154 regression
# guard: the fix unwinds silently if a raw-branch URL comes back, or if one
# definition goes back to being written straight to its final path.
# ---------------------------------------------------------------------------

# Nothing signs a moving branch, so a startup definition fetched from raw
# main could never be verified - that URL is gone on purpose.
printf 'ExecStart=/opt/fivenines/fivenines_agent\n' > "$MIRROR/fivenines-agent.service"
publish_mirror
(
  # shellcheck disable=SC2317,SC2329
  mv() { return 1; }
  uncached install_verified_release_file "fivenines-agent.service" "$DEST" 644 > /dev/null 2>&1
)
check "a destination that cannot be written is a failed install" "$?" "1"
# shellcheck disable=SC2031
check "a failed mv leaves nothing staged but the run's manifest" \
  "$(find "$WORK_DIR" -mindepth 1 ! -name release-SHA256SUMS 2>/dev/null | wc -l | tr -d ' ')" "0"

# T9: the release workflow is what puts the three startup definitions under
# SHA256SUMS in the first place. The mirror double above is synthetic, so
# dropping a cp or an upload line would leave this harness at 40/40 while
# every GitHub-fallback install hard-fails on "not listed in the published
# SHA256SUMS". fivenines_uninstall.sh likewise: fivenines_setup_user.sh
# --from-system verifies it before running it as root.
WORKFLOW="$ROOT/.github/workflows/build-release.yml"
for asset in fivenines-agent.service fivenines-agent.openrc fivenines_script.sh fivenines_uninstall.sh; do
  check "${asset} is staged into both release jobs" \
    "$(grep -c "cp ${asset} release/" "$WORKFLOW")" "2"
  check "${asset} is uploaded by the pre-release job" \
    "$(grep -c "release/${asset}\$" "$WORKFLOW")" "1"
done
# The release job uploads every file it staged and signed, whatever its name.
check "the release job uploads every file of its signed set" \
  "$(grep -c '^            release/\*$' "$WORKFLOW")" "1"

check "no installer fetches from the unsigned main-branch URL" \
  "$(grep -l 'GITHUB_RAW_URL' "$ROOT/fivenines_setup.sh" "$ROOT/fivenines_update.sh" \
       "$ROOT/fivenines_setup_user.sh" "$ROOT/fivenines_update_user.sh" 2>/dev/null \
     | wc -l | tr -d ' ')" "0"

# Every startup definition the system installers place must go through the
# verified helper, at the right destination, and be guarded: an unguarded
# call would install nothing and carry on to restart the agent anyway.
verified_installs=0
for spec in \
  "fivenines_setup.sh fivenines-agent.service /etc/systemd/system/fivenines-agent.service" \
  "fivenines_setup.sh fivenines-agent.openrc /etc/init.d/fivenines-agent" \
  "fivenines_setup.sh fivenines_script.sh /boot/config/custom/fivenines_agent/fivenines_boot" \
  "fivenines_update.sh fivenines-agent.service /etc/systemd/system/fivenines-agent.service" \
  "fivenines_update.sh fivenines-agent.openrc /etc/init.d/fivenines-agent"; do
  # The specs are deliberately word-split into script/asset/destination.
  # shellcheck disable=SC2086
  set -- $spec
  block=$(grep -A3 "install_verified_release_file \"$2\"" "$ROOT/$1" 2>/dev/null)
  if printf '%s\n' "$block" | grep -q -- "$3" \
     && printf '%s\n' "$block" | grep -q '||'; then
    verified_installs=$((verified_installs + 1))
  fi
done
check "every startup definition lands through the verified installer" \
  "$verified_installs" "5"

# fivenines_setup_user.sh --from-system runs the release's
# fivenines_uninstall.sh as root: fetch_system_uninstaller must refuse one the
# signed manifest does not cover (#314).
# Value: protects=--from-system never runs an unverified uninstaller as root;
#   fails_when=fetch_system_uninstaller stops calling verify_from_manifest, or ignores its verdict;
#   why_new=test-distro takes a pre-placed copy in test mode; seam=the mirror double above;
#   no_claim=the test-mode pre-placed copy
sed -n '/^fetch_system_uninstaller()/,/^}/p' "$ROOT/fivenines_setup_user.sh" > "$WORK/fetch_uninstaller.sh"
printf '#!/bin/sh\necho genuine uninstaller\n' > "$MIRROR/fivenines_uninstall.sh"
publish_mirror
# shellcheck source=/dev/null
. "$WORK/fetch_uninstaller.sh"
# The last checks of this file, in the work directory the checks above used
# (emptied here): what they set is not restored.
unset FIVENINES_TEST_MODE FIVENINES_SKIP_VERIFY
# Prints fetch_system_uninstaller's status and what it left to run.
# The subshells above that set WORK_DIR do not reach this function.
# shellcheck disable=SC2031
fetch_uninstaller() {
  rm -rf "$WORK_DIR"
  mkdir -p "$WORK_DIR"
  uncached fetch_system_uninstaller > /dev/null 2>&1
  printf '%s|%s' "$?" "$(tail -n 1 "$WORK_DIR/fivenines_uninstall.sh" 2>/dev/null)"
}
check "--from-system takes a release uninstaller the signed manifest covers" "$(fetch_uninstaller)" "0|echo genuine uninstaller"
printf '#!/bin/sh\necho tampered uninstaller\n' > "$MIRROR/fivenines_uninstall.sh"
check "--from-system refuses a release uninstaller the signed manifest does not cover" \
  "$(fetch_uninstaller | cut -d'|' -f1)" "1"
printf '#!/bin/sh\necho genuine uninstaller\n' > "$MIRROR/fivenines_uninstall.sh"
publish_mirror

# Where root writes by name in a directory of the agent account's: the
# install directory (claim_install_dir, install_agent_tree) and the token
# (write_system_token).
# Value: protects=root never follows a link the agent account left at the launcher's name, the agent tree's name or the TOKEN, the new tree is made root's before it is reachable, a previous tree the account owns is deleted as that account, and a failed unpack leaves the previous tree in place;
#   fails_when=install_agent_tree writes through a link to a directory at the launcher's name (ln -sf), keeps an old tree, reports success without an executable, unpacks into the install directory itself or keeping the archive's owners, deletes an account-owned tree as root, or removes the previous tree before the new one is ready; write_system_token writes through a TOKEN link or leaves the directory root's;
#   why_new=test-distro runs both installers as root in a container, but not on a draft pull request; seam=chown and stat are shell functions (not root; stat names the owner a test gives), su and setsid are scripts on PATH recording the account they run as, /etc/fivenines_agent is rewritten to the scratch directory;
#   no_claim=that chown -R or chmod -R themselves never follow a link (coreutils and BusyBox behaviour), or that the real su runs rm as the account
ROOTDIRS="$WORK/rootdirs"
rm -rf "$ROOTDIRS"
mkdir -p "$ROOTDIRS/bin"
sed -n '/^claim_install_dir()/,/^}/p;/^linked_dir_target()/,/^}/p;/^root_only_path()/,/^}/p;/^root_only_chain()/,/^}/p;/^install_agent_tree()/,/^}/p;/^remove_previous_agent_tree()/,/^}/p;/^remove_as_owner()/,/^}/p' "$COMMON" > "$ROOTDIRS/tree.sh"
sed -n '/^write_system_token()/,/^}/p' "$ROOT/fivenines_setup.sh" \
  | sed "s|/etc/fivenines_agent|$ROOTDIRS/etc|g" > "$ROOTDIRS/token.sh"
# su and setsid as remove_as_owner calls them, through env -i PATH="$PATH":
# su records the account and the path, and runs the command (as this test's
# user) unless SU_FAILS is set in the file it reads.
cat > "$ROOTDIRS/bin/setsid" << 'EOS'
#!/bin/sh
exec "$@"
EOS
cat > "$ROOTDIRS/bin/su" << EOS
#!/bin/sh
printf 'su %s %s\n' "\$5" "\$7" | sed "s|$ROOTDIRS/||g" >> "$ROOTDIRS/su.log"
[ -f "$ROOTDIRS/su.fails" ] && exit 1
exec /bin/sh -c "\$4" "\$6" "\$7"
EOS
# setpriv and chroot as remove_as_owner asks them: neither offers the option
# it needs (BusyBox's applets) unless $ROOTDIRS/setpriv.on or chroot.on is
# there, and each records the uid, the gid and the path, and runs the
# command (as this test's user). id answers fivenines' group.
cat > "$ROOTDIRS/bin/setpriv" << EOS
#!/bin/sh
if [ "\$1" = --help ]; then [ -f "$ROOTDIRS/setpriv.on" ] && echo ' --reuid <uid>'; exit 0; fi
printf 'setpriv %s %s %s %s\n' "\$1" "\$2" "\$3" "\$9" | sed "s|$ROOTDIRS/||g" >> "$ROOTDIRS/su.log"
shift 4
exec "\$@"
EOS
cat > "$ROOTDIRS/bin/chroot" << EOS
#!/bin/sh
if [ "\$1" = --help ]; then [ -f "$ROOTDIRS/chroot.on" ] && echo ' --userspec=USER:GROUP'; exit 0; fi
printf 'chroot %s %s %s\n' "\$1" "\$2" "\$8" | sed "s|$ROOTDIRS/||g" >> "$ROOTDIRS/su.log"
shift 3
exec "\$@"
EOS
REAL_ID=$(command -v id)
cat > "$ROOTDIRS/bin/id" << EOS
#!/bin/sh
[ "\$*" = "-g fivenines" ] && { [ -f "$ROOTDIRS/id.fails" ] && exit 1; echo 999; exit 0; }
exec "$REAL_ID" "\$@"
EOS
chmod +x "$ROOTDIRS/bin/setsid" "$ROOTDIRS/bin/su" "$ROOTDIRS/bin/setpriv" "$ROOTDIRS/bin/chroot" "$ROOTDIRS/bin/id"
mkdir -p "$ROOTDIRS/src/fivenines-agent-linux-amd64" "$ROOTDIRS/nox/fivenines-agent-linux-amd64"
printf '#!/bin/sh\n' > "$ROOTDIRS/src/fivenines-agent-linux-amd64/fivenines-agent-linux-amd64"
: > "$ROOTDIRS/nox/fivenines-agent-linux-amd64/other"
( cd "$ROOTDIRS/src" && tar -czf "$ROOTDIRS/agent.tar.gz" fivenines-agent-linux-amd64 )
( cd "$ROOTDIRS/nox" && tar -czf "$ROOTDIRS/noexec.tar.gz" fivenines-agent-linux-amd64 )
printf 'not a tarball' > "$ROOTDIRS/bad.tar.gz"
# Runs install_agent_tree into a fresh install directory whose launcher name
# holds $1 (link-to-dir, dir, file or nothing) and whose agent tree holds a
# file of the previous release, the tree owned by $3 (root by default, as
# stat reports it); prints its status, what the directory the link named
# holds, where the launcher points, whether the old file is gone, the chown
# calls made (the stage's random name as X), what is left of the stage and
# holder directories, and the su calls made.
# shellcheck disable=SC2030,SC2031
tree_run() {
  (
    # shellcheck disable=SC2317,SC2329
    chown() { printf '%s ' "chown $*" >> "$ROOTDIRS/chown.log"; }
    # shellcheck disable=SC2317,SC2329
    stat() {
      case "$*" in
        *%U*opt/.fivenines-old.*/tree) echo "${TREE_OWNER:-root}" ;;
        *%U*) echo root ;;
        *) command stat "$@" ;;
      esac
    }
    PATH="$ROOTDIRS/bin:$PATH"
    TREE_OWNER="${3:-root}"
    rm -rf "${ROOTDIRS:?}/opt" "$ROOTDIRS/decoy" "$ROOTDIRS/chown.log" "$ROOTDIRS/su.log"
    mkdir -p "$ROOTDIRS/opt/fivenines-agent-linux-amd64/sub" "$ROOTDIRS/decoy"
    : > "$ROOTDIRS/opt/fivenines-agent-linux-amd64/old-release-file"
    : > "$ROOTDIRS/opt/fivenines-agent-linux-amd64/sub/nested"
    case "$1" in
      link-to-dir) ln -s "$ROOTDIRS/decoy" "$ROOTDIRS/opt/fivenines_agent" ;;
      dir) mkdir "$ROOTDIRS/opt/fivenines_agent" ;;
      file) : > "$ROOTDIRS/opt/fivenines_agent" ;;
    esac
    # shellcheck source=/dev/null
    . "$ROOTDIRS/tree.sh"
    # TREE_FAILS makes one step fail: the chown of the staged tree, the
    # launcher link, or the move of the staged tree into place.
    # shellcheck disable=SC2317,SC2329
    case "${TREE_FAILS:-}" in
      chown) chown() { printf '%s ' "chown $*" >> "$ROOTDIRS/chown.log"; return 1; } ;;
      ln) ln() { return 1; } ;;
      ln-stuck)
        ln() { return 1; }
        mv() { case "$3" in *.fivenines-new.*) return 1 ;; *) command mv "$@" ;; esac; } ;;
      mv-new) mv() { case "$*" in *.fivenines-new.*) return 1 ;; *) command mv "$@" ;; esac; } ;;
      mv-new-stuck)
        mv() { case "$2" in *.fivenines-new.* | *.fivenines-old.*/tree) return 1 ;; *) command mv "$@" ;; esac; } ;;
    esac
    rc=0
    install_agent_tree "${2:-$ROOTDIRS/agent.tar.gz}" "$ROOTDIRS/opt" fivenines-agent-linux-amd64 > /dev/null 2>&1 || rc=$?
    # TREE_KEEP_OLD: what install_agent_tree alone leaves (the update runs
    # remove_previous_agent_tree only once the agent runs again).
    if [ -z "${TREE_KEEP_OLD:-}" ]; then
      remove_previous_agent_tree > /dev/null 2>&1
    fi
    old="kept"
    [ -e "$ROOTDIRS/opt/fivenines-agent-linux-amd64/old-release-file" ] || old="gone"
    left=""
    for _left in "$ROOTDIRS/opt"/.fivenines-*; do
      [ -e "$_left" ] && left="$left$(basename "$_left" | sed 's/\.[A-Za-z0-9]*$/.X/') "
    done
    printf '%s|%s|%s|%s|%s|%s|%s' "$rc" "$(ls -A "$ROOTDIRS/decoy")" \
      "$(readlink "$ROOTDIRS/opt/fivenines_agent" | sed "s|$ROOTDIRS/||")" "$old" \
      "$(sed "s|$ROOTDIRS/||g; s|\.fivenines-new\.[A-Za-z0-9]*|.fivenines-new.X|g" "$ROOTDIRS/chown.log" 2>/dev/null)" \
      "$left" "$(sed 's|\.fivenines-old\.[A-Za-z0-9]*|.fivenines-old.X|g' "$ROOTDIRS/su.log" 2>/dev/null | tr '\n' ' ')"
  )
}
LAUNCHER="opt/fivenines-agent-linux-amd64/fivenines-agent-linux-amd64"
STAGED_CHOWN="chown -R 0:0 opt/.fivenines-new.X/fivenines-agent-linux-amd64 "
check "the agent tree replaces a launcher link to a directory, never writing into it" \
  "$(tree_run link-to-dir)" "0||$LAUNCHER|gone|$STAGED_CHOWN||"
check "the agent tree replaces a directory at the launcher's name" \
  "$(tree_run dir)" "0||$LAUNCHER|gone|$STAGED_CHOWN||"
check "the agent tree replaces a file at the launcher's name (the old single-binary install)" \
  "$(tree_run file | cut -d'|' -f1,3,6)" "0|$LAUNCHER|"
check "the agent tree is unpacked where nothing stood" "$(tree_run none | cut -d'|' -f1,3,6)" "0|$LAUNCHER|"
check "a previous tree the agent account owns is deleted as that account, never by root" \
  "$(tree_run none "" fivenines | cut -d'|' -f1,4,6,7)" "0|gone||su fivenines opt/.fivenines-old.X/tree "
check "what the account could not delete is left in a hidden holder, the new tree in place" \
  "$(: > "$ROOTDIRS/su.fails"; tree_run none "" fivenines | cut -d'|' -f1,3,6; rm -f "$ROOTDIRS/su.fails")" \
  "0|$LAUNCHER|.fivenines-old.X "
check "a previous tree with an owner of no name is left in the holder, never deleted by root" \
  "$(tree_run none "" UNKNOWN | cut -d'|' -f1,6,7)" "0|.fivenines-old.X |"
# Value: protects=install_agent_tree leaves the previous tree in its holder for remove_previous_agent_tree, so a removal that waits on a stalled file system never runs while the agent is stopped and signals are ignored;
#   fails_when=install_agent_tree removes the holder itself again, or remove_previous_agent_tree leaves it;
#   why_new=the runs above always run both; seam=TREE_KEEP_OLD; no_claim=a stalled file system
check "install_agent_tree alone keeps the previous tree aside, removed by nobody yet" \
  "$(TREE_KEEP_OLD=1 tree_run none "" fivenines | cut -d'|' -f1,3,4,6,7)" "0|$LAUNCHER|gone|.fivenines-old.X |"
check "a tarball that does not unpack is status 1, the previous tree and launcher in place" \
  "$(tree_run link-to-dir "$ROOTDIRS/bad.tar.gz" | cut -d'|' -f1,3,4,6)" "1|decoy|kept|"
check "a tarball without the executable is status 2, the previous tree in place" \
  "$(tree_run none "$ROOTDIRS/noexec.tar.gz" | cut -d'|' -f1,3,4,6)" "2||kept|"
# Value: protects=a new tree that cannot be made root's, moved into place or given its launcher link leaves the previous tree and launcher where they were (status 3, the update then starts that agent again), and status 4 only when that rollback itself fails;
#   fails_when=a status-3 path removes or keeps aside the previous tree or launcher, leaves the stage or holder behind, a failed launcher link reads as success or deletes the previous agent, or the rollback writes through the launcher link;
#   why_new=the checks above fail only the unpack and the executable test, before anything is moved; seam=chown, ln and mv as shell functions failing one step;
#   no_claim=that a real chown, ln or mv fails this way
check "a staged tree that cannot be made root's is status 3, the previous tree and launcher in place, nothing left aside" \
  "$(TREE_FAILS="chown" tree_run link-to-dir)" "3||decoy|kept|$STAGED_CHOWN||"
check "a staged tree that cannot be moved into place is status 3, the previous tree and launcher moved back" \
  "$(TREE_FAILS="mv-new" tree_run link-to-dir)" "3||decoy|kept|$STAGED_CHOWN||"
check "a launcher link that cannot be made is status 3, the previous tree and launcher moved back" \
  "$(TREE_FAILS="ln" tree_run link-to-dir)" "3||decoy|kept|$STAGED_CHOWN||"
check "a launcher link that cannot be made, with the new tree stuck in place, is status 4 and the previous tree kept aside" \
  "$(TREE_FAILS="ln-stuck" tree_run link-to-dir | cut -d'|' -f1,4,6)" "4|gone|.fivenines-new.X .fivenines-old.X "
check "a staged tree that cannot be moved into place, with the previous tree stuck aside, is status 4, never 3" \
  "$(TREE_FAILS="mv-new-stuck" tree_run link-to-dir | cut -d'|' -f1,4,6)" "4|gone|.fivenines-old.X "
_rc=1
# shellcheck disable=SC2016
sed -n '/^install_agent_tree()/,/^}/p' "$COMMON" | grep -q 'tar -xzof "$iat_tarball" -C "$iat_stage"' && _rc=0
check "the tarball is unpacked into the stage without the archive's owners (tar -o)" "$_rc" "0"
# remove_as_owner on a root tree holding a directory the account owns (the
# uninstaller's /opt/fivenines after an update from an earlier release): the
# root parts are removed by root, the account's directory as the account.
# shellcheck disable=SC2030,SC2031
rao_run() {
  (
    # shellcheck disable=SC2317,SC2329
    stat() { case "$*" in *%U*acct*) echo fivenines ;; *%U*) echo root ;; *) command stat "$@" ;; esac; }
    PATH="$ROOTDIRS/bin:$PATH"
    rm -rf "$ROOTDIRS/rao" "$ROOTDIRS/su.log"
    mkdir -p "$ROOTDIRS/rao/tree/deep" "$ROOTDIRS/rao/.acct/x"
    : > "$ROOTDIRS/rao/tree/deep/f"
    : > "$ROOTDIRS/rao/.acct/x/f"
    ln -s / "$ROOTDIRS/rao/.acct/root-link"
    ln -s "$ROOTDIRS/decoy" "$ROOTDIRS/rao/launcher"
    mkdir -p "$ROOTDIRS/decoy" && : > "$ROOTDIRS/decoy/keep"
    # shellcheck source=/dev/null
    . "$ROOTDIRS/tree.sh"
    rc=0
    remove_as_owner "$ROOTDIRS/rao" > /dev/null 2>&1 || rc=$?
    gone="kept"
    [ -e "$ROOTDIRS/rao" ] || gone="gone"
    printf '%s|%s|%s|%s' "$rc" "$gone" "$(ls -A "$ROOTDIRS/decoy")" "$(tr '\n' ' ' < "$ROOTDIRS/su.log")"
  )
}
check "a root tree is removed, its account-owned directory as the account, a link never followed" \
  "$(rao_run)" "0|gone|keep|su fivenines rao/.acct "
# Value: protects=the account's part is removed without a PAM session where util-linux's setpriv or coreutils' chroot --userspec is there (on a systemd host su's session can start user@<uid>.service, which then keeps the account busy for the uninstaller's userdel, #401), as the directory's own uid with the account's group alone, su left for BusyBox;
#   fails_when=su is used although setpriv or chroot offers the option, the uid or gid is not the owner's, supplementary groups are kept, or the link is followed;
#   why_new=only su was tested; seam=setpriv, chroot and id as scripts on PATH recording their arguments;
#   no_claim=that a real su starts user@.service (it depends on PAM and systemd), or the real setpriv's behaviour
check "with setpriv, the account's directory is removed as its uid, without su" \
  "$(: > "$ROOTDIRS/setpriv.on"; rao_run; rm -f "$ROOTDIRS/setpriv.on")" \
  "0|gone|keep|setpriv --reuid=$(id -u) --regid=999 --clear-groups rao/.acct "
check "with chroot --userspec and no setpriv, the account's directory is removed as its uid, without su" \
  "$(: > "$ROOTDIRS/chroot.on"; rao_run; rm -f "$ROOTDIRS/chroot.on")" \
  "0|gone|keep|chroot --userspec=$(id -u):999 --groups=999 rao/.acct "
check "with no group for the account, su is used even where setpriv is there" \
  "$(: > "$ROOTDIRS/setpriv.on"; : > "$ROOTDIRS/id.fails"; rao_run; rm -f "$ROOTDIRS/setpriv.on" "$ROOTDIRS/id.fails")" \
  "0|gone|keep|su fivenines rao/.acct "
# claim_install_dir: prints its status and the chown calls made. With
# ROOT_ONLY (a list of the paths root_only_chain finds root's alone, standing
# for root's own directories, none here being root's), root_only_chain is a
# shell function answering from it.
claim_run() {
  (
    # shellcheck disable=SC2317,SC2329
    chown() { printf '%s ' "chown $*" >> "$ROOTDIRS/chown.log"; [ -z "${CHOWN_FAIL:-}" ]; }
    # shellcheck disable=SC2317,SC2329
    chmod() { printf '%s ' "chmod $*" >> "$ROOTDIRS/chown.log"; command chmod "$@"; }
    rm -rf "$ROOTDIRS/claim" "$ROOTDIRS/claimed" "$ROOTDIRS/chown.log" "$ROOTDIRS/vol" "$ROOTDIRS/claimed-link"
    mkdir -p "$ROOTDIRS/claimed" "$ROOTDIRS/vol/fivenines"
    case "$1" in
      link) ln -s "$ROOTDIRS/claimed" "$ROOTDIRS/claim" ;;
      vol-link) ln -s "$ROOTDIRS/vol/fivenines" "$ROOTDIRS/claim" ;;
      vol-link-slash) ln -s "$ROOTDIRS/vol/fivenines/" "$ROOTDIRS/claim" ;;
      relative-link) ln -s vol/fivenines "$ROOTDIRS/claim" ;;
      link-to-link) ln -s "$ROOTDIRS/claimed" "$ROOTDIRS/claimed-link" && ln -s "$ROOTDIRS/claimed-link" "$ROOTDIRS/claim" ;;
      dangling-link) ln -s "$ROOTDIRS/nowhere" "$ROOTDIRS/claim" ;;
      root-link) ln -s / "$ROOTDIRS/claim" ;;
      dot-link) ln -s . "$ROOTDIRS/claim" ;;
      dotdot-link) ln -s "$ROOTDIRS/vol/.." "$ROOTDIRS/claim" ;;
      parent-link) ln -s .. "$ROOTDIRS/claim" ;;
      dotted-link) ln -s "$ROOTDIRS/vol/./fivenines/../fivenines/" "$ROOTDIRS/claim" ;;
      sticky-link) command chmod 1755 "$ROOTDIRS/vol/fivenines" && ln -s "$ROOTDIRS/vol/fivenines" "$ROOTDIRS/claim" ;;
      open-link) command chmod 777 "$ROOTDIRS/vol/fivenines" && ln -s "$ROOTDIRS/vol/fivenines" "$ROOTDIRS/claim" ;;
      file) : > "$ROOTDIRS/claim" ;;
      dir) mkdir "$ROOTDIRS/claim" ;;
    esac
    # shellcheck source=/dev/null
    . "$ROOTDIRS/tree.sh"
    if [ -n "${ROOT_ONLY+set}" ]; then
      # shellcheck disable=SC2317,SC2329
      root_only_chain() {
        for _ro in $ROOT_ONLY; do
          [ "$1" = "$_ro" ] && return 0
        done
        printf '%s ' "refused:$1" | sed "s|$ROOTDIRS|R|g" >> "$ROOTDIRS/chown.log"
        return 1
      }
    fi
    rc=0
    claim_install_dir "$ROOTDIRS/claim" > /dev/null 2>&1 || rc=$?
    printf '%s|%s' "$rc" "$(sed "s|$ROOTDIRS/||g" "$ROOTDIRS/chown.log" 2>/dev/null)"
  )
}
check "the install directory is taken back by root" "$(claim_run dir)" "0|chown 0:0 claim chmod 755 claim "
check "a missing install directory is created root's" "$(claim_run none)" "0|chown 0:0 claim chmod 755 claim "
check "a link at the install directory's path, in directories that are not root's alone, is refused, untouched" "$(claim_run link)" "1|"
# Value: protects=an install directory that is a link to another volume (/opt/fivenines -> /data/fivenines, as v1.24.6 accepted) is taken back when the link's directories and those above its target are root's alone (#399): the target made root's 0755, the link itself root's (chown -h), and refused, untouched, otherwise (a link to a link, a dangling link, a link to /, a directory chain another account can change);
#   fails_when=claim_install_dir refuses every link again, takes one whose directory or target's parents are not root's alone, chowns before checking, follows a link to a link, or claims / ;
#   why_new=the only link case was the refusal; seam=chown and root_only_chain as shell functions (ROOT_ONLY names the directories that stand for root's);
#   no_claim=root_only_chain itself (its checks above and in test-sudo-mail), or a real volume
check "a link whose directories and target's parents are root's alone is taken: the target and the link made root's" \
  "$(ROOT_ONLY="$ROOTDIRS $ROOTDIRS/vol $ROOTDIRS/claim" claim_run vol-link)" \
  "0|chown -h 0:0 claim chown 0:0 vol/fivenines chmod 755 vol/fivenines "
check "a link's trailing slash is dropped, and a relative link read from the link's directory" \
  "$(ROOT_ONLY="$ROOTDIRS $ROOTDIRS/vol $ROOTDIRS/claim" claim_run vol-link-slash)|$(ROOT_ONLY="$ROOTDIRS $ROOTDIRS/vol $ROOTDIRS/claim" claim_run relative-link)" \
  "0|chown -h 0:0 claim chown 0:0 vol/fivenines chmod 755 vol/fivenines |0|chown -h 0:0 claim chown 0:0 vol/fivenines chmod 755 vol/fivenines "
check "a link in a directory another account can change is refused before any chown" \
  "$(ROOT_ONLY="$ROOTDIRS/vol $ROOTDIRS/claim" claim_run vol-link)" "1|refused:R "
check "a link whose target's parent another account can change is refused before any chown" \
  "$(ROOT_ONLY="$ROOTDIRS $ROOTDIRS/claim" claim_run vol-link)" "1|refused:R/vol "
check "a link to a link, a dangling link and a link to / are refused, untouched" \
  "$(ROOT_ONLY="/ $ROOTDIRS" claim_run link-to-link)|$(ROOT_ONLY="/ $ROOTDIRS" claim_run dangling-link)|$(ROOT_ONLY="/ $ROOTDIRS" claim_run root-link)" \
  "1||1||1|"
# Value: protects=the target is the directory the kernel resolves ("." and ".." gone, #399 review): never the link's own directory or one above it, nor a sticky or world-writable directory (/tmp), which the claim would make root's 0755 and the uninstaller would empty;
#   fails_when=linked_dir_target compares the path as written, so ".", ".." or "/opt/.." pass for a volume, or a sticky or open target is claimed;
#   why_new=Codex and the adversarial reader of the #399 fix; seam=as above;
#   no_claim=a real /tmp
check "a link naming the link's own directory or one above it is refused, untouched" \
  "$(ROOT_ONLY="/ $(dirname "$ROOTDIRS") $ROOTDIRS $ROOTDIRS/vol $ROOTDIRS/claim" claim_run dot-link)|$(ROOT_ONLY="/ $(dirname "$ROOTDIRS") $ROOTDIRS $ROOTDIRS/vol $ROOTDIRS/claim" claim_run dotdot-link)|$(ROOT_ONLY="/ $(dirname "$ROOTDIRS") $ROOTDIRS $ROOTDIRS/vol $ROOTDIRS/claim" claim_run parent-link)" \
  "1||1||1|"
check "a target written with . and .. is claimed as the directory it resolves to" \
  "$(ROOT_ONLY="$ROOTDIRS $ROOTDIRS/vol $ROOTDIRS/vol/./fivenines/.. $ROOTDIRS/claim" claim_run dotted-link)" \
  "0|chown -h 0:0 claim chown 0:0 vol/fivenines chmod 755 vol/fivenines "
check "a sticky or world-writable target is refused, untouched" \
  "$(ROOT_ONLY="$ROOTDIRS $ROOTDIRS/vol $ROOTDIRS/claim" claim_run sticky-link)|$(ROOT_ONLY="$ROOTDIRS $ROOTDIRS/vol $ROOTDIRS/claim" claim_run open-link)" \
  "1||1|"
check "a target that is not root's alone after the claim fails it" \
  "$(ROOT_ONLY="$ROOTDIRS $ROOTDIRS/vol" claim_run vol-link)" \
  "1|chown -h 0:0 claim chown 0:0 vol/fivenines chmod 755 vol/fivenines refused:R/claim "
check "a link whose chown fails fails the claim, nothing else tried" \
  "$(CHOWN_FAIL=1 ROOT_ONLY="$ROOTDIRS $ROOTDIRS/vol $ROOTDIRS/claim" claim_run vol-link)" \
  "1|chown -h 0:0 claim "
check "a file at the install directory's path is refused" "$(claim_run file)" "1|"
# write_system_token: prints its status, the token file's kind and content,
# what the file a link there named holds, and the chown calls made.
token_run() {
  (
    # shellcheck disable=SC2317,SC2329
    chown() { printf '%s ' "chown $*" | sed "s|$ROOTDIRS/||g" >> "$ROOTDIRS/chown.log"; }
    rm -rf "${ROOTDIRS:?}/etc" "$ROOTDIRS/victim" "$ROOTDIRS/chown.log"
    mkdir -p "$ROOTDIRS/etc"
    printf 'untouched' > "$ROOTDIRS/victim"
    case "$1" in
      link) ln -s "$ROOTDIRS/victim" "$ROOTDIRS/etc/TOKEN" ;;
      dir) mkdir "$ROOTDIRS/etc/TOKEN" ;;
      file) printf 'old-token' > "$ROOTDIRS/etc/TOKEN" ;;
    esac
    # shellcheck source=/dev/null
    . "$ROOTDIRS/token.sh"
    rc=0
    write_system_token "new-token" > /dev/null 2>&1 || rc=$?
    kind="file"
    [ -L "$ROOTDIRS/etc/TOKEN" ] && kind="link"
    printf '%s|%s|%s|%s|%s|%s' "$rc" "$kind" "$(cat "$ROOTDIRS/etc/TOKEN" 2>/dev/null)" \
      "$(cat "$ROOTDIRS/victim")" "$(stat -c '%a' "$ROOTDIRS/etc")" "$(cat "$ROOTDIRS/chown.log")"
  )
}
check "the token replaces a link at its name, never writing through it" \
  "$(token_run link)" \
  "0|file|new-token|untouched|750|chown 0:0 etc chown fivenines:fivenines etc/TOKEN chown fivenines:fivenines etc "
check "the token replaces an earlier token" "$(token_run file | cut -d'|' -f1-3,5)" "0|file|new-token|750"
check "a directory at the token's name fails the write, and the directory is given back" \
  "$(token_run dir | cut -d'|' -f1,5)" "1|750"

# fivenines_update_user.sh after its stop: a tarball that does not unpack, or
# holds no agent, puts the previous version back and starts it again.
# Value: protects=a user-level update whose tarball fails to unpack leaves the previous agent installed and running, never a stopped host with no agent;
#   fails_when=the extraction failure exits without moving .old back, leaves a partial new tree in its place, skips start.sh, or a tarball without the executable is taken as a success;
#   why_new=test-distro's user update only runs a good tarball, and test mode skips the stop and the start; seam=start.sh is a script recording the agent it was run for, exit_with_error a function, agent_started one that takes $3 for the content of an agent that ends at once;
#   no_claim=the real stop.sh, or that start.sh starts an agent
sed -n '/^point_current() {$/,/^}$/p;/^start_installation() {$/,/^}$/p;/^fallback_failed() {$/,/^}$/p;/^stays_up() {$/,/^}$/p;/^any_agent_runs() {$/,/^}$/p;/^put_back_previous() {$/,/^}$/p;/^# Backup old version$/,/^set -e$/p' "$ROOT/fivenines_update_user.sh" > "$ROOTDIRS/user_extract.sh"
# Prints the block's status, the installed executable's content, whether a
# .old tree is left, the agents start.sh ran, and the error it ended with. $2:
# what current names before (none: the tree itself). $3: the first line of an
# agent that does not stay up. $4 and $5: the seconds between which the new
# agent runs (0 and 99). $6: no link can be made after the first. $7: the
# previous agent does not run either.
user_extract_run() {
  (
    unset FIVENINES_TEST_MODE
    # shellcheck disable=SC2317,SC2329
    exit_with_error() { printf '%s' "$1" > "$ROOTDIRS/ux/error"; exit 1; }
    # shellcheck disable=SC2317,SC2329
    print_success() { :; }
    # shellcheck disable=SC2317,SC2329
    print_warning() { :; }
    # shellcheck disable=SC2317,SC2329
    record_release_version() { : > "$ROOTDIRS/ux/recorded"; }
    # start.sh is rewritten to run current (point_current, run for real).
    # shellcheck disable=SC2317,SC2329
    write_start_script() { :; }
    clock=0
    # shellcheck disable=SC2317,SC2329
    sleep() { clock=$((clock + $1)); }
    # shellcheck disable=SC2317,SC2329
    stop_installation_agents() { :; }
    previous_dies="${7:-}"
    # shellcheck disable=SC2317,SC2329
    installation_agents() {
      runs=$(head -n 1 "$ROOTDIRS/ux/inst/current")
      # Once start.sh ran it, and not before.
      if [ -z "$previous_dies" ] && [ "$runs" != "$dies" ] && grep -q "$runs" "$ROOTDIRS/ux/started"; then echo 4242; fi
    }
    dies="${3:-}"
    up_from="${4:-0}"
    up_to="${5:-99}"
    no_link="${6:-}"
    # shellcheck disable=SC2317,SC2329
    ln() { if [ -n "$no_link" ] && [ "$clock" -gt 0 ]; then return 1; fi; command ln "$@"; }
    # shellcheck disable=SC2317,SC2329
    agent_started() {
      [ "$(head -n 1 "$ROOTDIRS/ux/inst/current")" != "$dies" ] && [ "$clock" -ge "$up_from" ] && [ "$clock" -lt "$up_to" ]
    }
    rm -rf "$ROOTDIRS/ux"
    INSTALL_DIR="$ROOTDIRS/ux/inst"
    BINARY_NAME=fivenines-agent-linux-amd64
    mkdir -p "$INSTALL_DIR/$BINARY_NAME"
    printf 'previous' > "$INSTALL_DIR/$BINARY_NAME/$BINARY_NAME"
    PREVIOUS_CURRENT="$INSTALL_DIR/$BINARY_NAME/$BINARY_NAME"
    if [ -n "${2:-}" ]; then
      rm -rf "${INSTALL_DIR:?}/$BINARY_NAME"
      mkdir -p "$INSTALL_DIR/releases/r1"
      printf '%s' "$2" > "$INSTALL_DIR/releases/r1/agent"
      PREVIOUS_CURRENT="$INSTALL_DIR/releases/r1/agent"
    fi
    ln -s "$PREVIOUS_CURRENT" "$INSTALL_DIR/current"
    printf '#!/bin/sh\nhead -n 1 "%s" | tr "\\n" " " >> "%s"\n' "$INSTALL_DIR/current" "$ROOTDIRS/ux/started" > "$INSTALL_DIR/start.sh"
    chmod +x "$INSTALL_DIR/start.sh"
    cp "$1" "$ROOTDIRS/ux/agent.tar.gz"
    TARBALL_PATH="$ROOTDIRS/ux/agent.tar.gz"
    rc=0
    # shellcheck source=/dev/null
    ( . "$ROOTDIRS/user_extract.sh" ) > /dev/null 2>&1 || rc=$?
    old=""
    [ -e "$INSTALL_DIR/$BINARY_NAME.old" ] && old="old-left"
    started=""
    [ -e "$ROOTDIRS/ux/started" ] && started="started $(cat "$ROOTDIRS/ux/started")"
    printf '%s|%s|%s|%s|%s' "$rc" "$(head -c 20 "$INSTALL_DIR/$BINARY_NAME/$BINARY_NAME" 2>/dev/null)" \
      "$old" "$started" "$(cat "$ROOTDIRS/ux/error" 2>/dev/null)"
  )
}
check "a user-level tarball that does not unpack puts the previous agent back and starts it" \
  "$(user_extract_run "$ROOTDIRS/bad.tar.gz")" \
  "1|previous||started previous|Extraction failed: the previous agent was put back."
check "a user-level tarball without the agent puts the previous agent back and starts it" \
  "$(user_extract_run "$ROOTDIRS/noexec.tar.gz")" \
  "1|previous||started previous|Extraction failed: the previous agent was put back."
check "a user-level tarball that unpacks replaces the agent, current pointing at it, started, then the previous one removed" \
  "$(user_extract_run "$ROOTDIRS/agent.tar.gz")|$(readlink "$ROOTDIRS/ux/inst/current")|$(ls "$ROOTDIRS/ux/recorded")" \
  "0|#!/bin/sh||started #!/bin/sh ||$ROOTDIRS/ux/inst/fivenines-agent-linux-amd64/fivenines-agent-linux-amd64|$ROOTDIRS/ux/recorded"
check "a user-level agent that does not stay up: the previous one put back and started, its release not recorded, the update failed" \
  "$(user_extract_run "$ROOTDIRS/agent.tar.gz" "" '#!/bin/sh')|$(ls "$ROOTDIRS/ux/recorded" 2>/dev/null)" \
  "1|previous||started #!/bin/sh previous|The new agent did not start (its log: $ROOTDIRS/ux/inst/agent.log): the previous agent was put back.|"
check "a user-level agent that does not stay up: current pointed back at the release it named, that one started and said to run, the rejected tree gone" \
  "$(user_extract_run "$ROOTDIRS/agent.tar.gz" release-one '#!/bin/sh')|$(readlink "$ROOTDIRS/ux/inst/current")" \
  "1|||started #!/bin/sh release-one|The new agent did not start (its log: $ROOTDIRS/ux/inst/agent.log): the previous agent was put back.|$ROOTDIRS/ux/inst/releases/r1/agent"
for previous in "" release-one; do
  check "a user-level update whose previous agent (${previous:-the tree itself}) does not run again either: it says so, and what to type" \
    "$(user_extract_run "$ROOTDIRS/agent.tar.gz" "$previous" '#!/bin/sh' 0 99 "" dies-too | grep -c "the previous agent does not run either: no agent runs\|^  '$ROOTDIRS/ux/inst/start.sh'\$")" "2"
done
check "a user-level agent that does not stay up, on a disk that takes no link: the update says what to type" \
  "$(user_extract_run "$ROOTDIRS/agent.tar.gz" release-one '#!/bin/sh' 0 99 full | grep -c "^  ln -sfn '$ROOTDIRS/ux/inst/releases/r1/agent' '$ROOTDIRS/ux/inst/current' && '$ROOTDIRS/ux/inst/start.sh'\$")" "1"
check "a user-level agent that takes 4 seconds to appear is kept" \
  "$(user_extract_run "$ROOTDIRS/agent.tar.gz" "" "" 4 | cut -d'|' -f1-4)" "0|#!/bin/sh||started #!/bin/sh "
check "a user-level agent that ends after 3 seconds: the previous one is put back" \
  "$(user_extract_run "$ROOTDIRS/agent.tar.gz" "" "" 0 3 | cut -d'|' -f1-4)" "1|previous||started #!/bin/sh previous"

# The UNRAID boot script (fivenines_script.sh): root writes TOKEN and
# MACHINE_ID from flash into /etc/fivenines_agent, which the fivenines
# account owns, and later copies them back to flash.
# Value: protects=at every UNRAID boot, root never writes through a link the fivenines account left at TOKEN or MACHINE_ID, and never copies to flash (then hands the account at the next boot) a file such a link names, or a file over 4096 bytes;
#   fails_when=the restore writes by name into the account's directory again (cp over a link), leaves the directory the account's while it writes, the read-back reads as root, follows a link, or copies an oversized file;
#   why_new=no test ran the boot script beyond its architecture case; seam=chown is a shell function recording its calls (not root), su and setsid are scripts on PATH recording the account and running the command as this test's user, the paths are rewritten to the scratch directory;
#   no_claim=the boot script's start of the agent and its 40-round loop, or UNRAID's own boot sequence
sed -n '/^trap .chown fivenines:fivenines/,/^trap - EXIT/p' "$ROOT/fivenines_script.sh" \
  | sed "s|/etc/fivenines_agent|$ROOTDIRS/ub/etc|g" > "$ROOTDIRS/unraid_restore.sh"
{
  sed -n '/^as_agent() {$/,/^}$/p' "$ROOT/fivenines_script.sh"
  sed -n '/^    for f in MACHINE_ID TOKEN; do$/,/^    done$/p' "$ROOT/fivenines_script.sh"
} | sed "s|/etc/fivenines_agent|$ROOTDIRS/ub/etc|g" > "$ROOTDIRS/unraid_readback.sh"
mkdir -p "$ROOTDIRS/ubbin"
cat > "$ROOTDIRS/ubbin/su" << EOS
#!/bin/sh
printf 'su %s\n' "\$1" >> "$ROOTDIRS/ub-su.log"
exec /bin/sh -c "\$5"
EOS
printf '#!/bin/sh\nexec "$@"\n' > "$ROOTDIRS/ubbin/setsid"
chmod +x "$ROOTDIRS/ubbin/su" "$ROOTDIRS/ubbin/setsid"
# Prints the restore's status, TOKEN's kind and content, MACHINE_ID's
# content, what the files the links named hold, the directory's mode and the
# chown calls made.
unraid_restore_run() {
  (
    # shellcheck disable=SC2317,SC2329
    chown() { printf '%s ' "chown $*" | sed "s|$ROOTDIRS/ub/||g" >> "$ROOTDIRS/ub/chown.log"; }
    # shellcheck disable=SC2317,SC2329
    logger() { printf '%s\n' "$*" >> "$ROOTDIRS/ub/syslog"; }
    rm -rf "$ROOTDIRS/ub"
    mkdir -p "$ROOTDIRS/ub/etc" "$ROOTDIRS/ub/flash"
    FLASH_DIR="$ROOTDIRS/ub/flash"
    printf 'flash-token' > "$FLASH_DIR/TOKEN"
    printf 'flash-machine' > "$FLASH_DIR/MACHINE_ID"
    printf 'untouched' > "$ROOTDIRS/ub/victim"
    printf 'untouched' > "$ROOTDIRS/ub/victim2"
    ln -s "$ROOTDIRS/ub/victim" "$ROOTDIRS/ub/etc/TOKEN"
    ln -s "$ROOTDIRS/ub/victim2" "$ROOTDIRS/ub/etc/MACHINE_ID"
    # No MACHINE_ID on flash yet (a re-run before the read-back copied it):
    # "kept" with the agent's own regular file in place, "link" with the
    # account's link still there.
    case "${1:-}" in
      kept) rm -f "$FLASH_DIR/MACHINE_ID" "$ROOTDIRS/ub/etc/MACHINE_ID"
        printf 'kept-id' > "$ROOTDIRS/ub/etc/MACHINE_ID" ;;
      link) rm -f "$FLASH_DIR/MACHINE_ID" ;;
      # A ramdisk that takes the first bytes of MACHINE_ID, then no more.
      full)
        # shellcheck disable=SC2317,SC2329
        cat() { case "$1" in */flash/MACHINE_ID) printf 'fla'; return 1 ;; *) command cat "$@" ;; esac; } ;;
    esac
    rc=0
    # shellcheck source=/dev/null
    ( . "$ROOTDIRS/unraid_restore.sh" ) > "$ROOTDIRS/ub/said" 2>&1 || rc=$?
    kind="file"
    [ -L "$ROOTDIRS/ub/etc/TOKEN" ] && kind="link"
    printf '%s|%s|%s|%s|%s|%s|%s|%s' "$rc" "$kind" "$(cat "$ROOTDIRS/ub/etc/TOKEN")" \
      "$(if [ -L "$ROOTDIRS/ub/etc/MACHINE_ID" ]; then echo link; else cat "$ROOTDIRS/ub/etc/MACHINE_ID" 2>/dev/null || echo absent; fi)" "$(cat "$ROOTDIRS/ub/victim")" "$(cat "$ROOTDIRS/ub/victim2")" \
      "$(stat -c '%a' "$ROOTDIRS/ub/etc")" "$(cat "$ROOTDIRS/ub/chown.log")"
  )
}
check "the UNRAID boot restores the identity from flash, never writing through a link the account left" \
  "$(unraid_restore_run)" \
  "0|file|flash-token|flash-machine|untouched|untouched|750|chown 0:0 etc chown fivenines:fivenines etc/TOKEN chown fivenines:fivenines etc/MACHINE_ID chown fivenines:fivenines etc "
check "the UNRAID boot keeps the agent's own MACHINE_ID when flash has none yet" \
  "$(unraid_restore_run kept)" \
  "0|file|flash-token|kept-id|untouched|untouched|750|chown 0:0 etc chown fivenines:fivenines etc/TOKEN chown fivenines:fivenines etc "
check "the UNRAID boot removes a MACHINE_ID link when flash has none, never following it" \
  "$(unraid_restore_run link)" \
  "0|file|flash-token|absent|untouched|untouched|750|chown 0:0 etc chown fivenines:fivenines etc/TOKEN chown fivenines:fivenines etc "
# Value: protects=a boot that cannot write the identity says so and starts no agent, which would otherwise make another MACHINE_ID and have it copied over the one on flash;
#   fails_when=a failed write goes unnoticed, a cut file is left in place, or the directory stays root's;
#   why_new=every restore check above runs on a disk with room; seam=cat is a function that fails halfway through MACHINE_ID;
#   no_claim=how a full ramdisk itself fails
check "the UNRAID boot stops when MACHINE_ID cannot be written, leaves no part of it, and gives the directory back" \
  "$(unraid_restore_run full)|$(grep -c 'MACHINE_ID could not be put in' "$ROOTDIRS/ub/said")|$(grep -c '^-t fivenines .*MACHINE_ID could not be put in' "$ROOTDIRS/ub/syslog")" \
  "1|file|flash-token|absent|untouched|untouched|750|chown 0:0 etc chown fivenines:fivenines etc/TOKEN chown fivenines:fivenines etc |1|1"
# Runs one round of the read-back with TOKEN a link to a secret and
# MACHINE_ID the file $1 makes; prints flash's TOKEN and MACHINE_ID and the
# accounts su ran as.
# shellcheck disable=SC2030,SC2031
unraid_readback_run() {
  (
    PATH="$ROOTDIRS/ubbin:$PATH"
    rm -rf "$ROOTDIRS/ub" "$ROOTDIRS/ub-su.log"
    mkdir -p "$ROOTDIRS/ub/etc" "$ROOTDIRS/ub/flash"
    FLASH_DIR="$ROOTDIRS/ub/flash"
    printf 'flash-token' > "$FLASH_DIR/TOKEN"
    printf 'flash-machine' > "$FLASH_DIR/MACHINE_ID"
    printf 'root-secret' > "$ROOTDIRS/ub/secret"
    ln -s "$ROOTDIRS/ub/secret" "$ROOTDIRS/ub/etc/TOKEN"
    case "$1" in
      small) printf 'new-machine' > "$ROOTDIRS/ub/etc/MACHINE_ID" ;;
      big) head -c 4097 /dev/zero | tr '\0' 'a' > "$ROOTDIRS/ub/etc/MACHINE_ID" ;;
    esac
    tmp=$(mktemp)
    # shellcheck source=/dev/null
    . "$ROOTDIRS/unraid_readback.sh" > /dev/null 2>&1
    rm -f "$tmp"
    printf '%s|%s|%s' "$(cat "$FLASH_DIR/TOKEN")" "$(head -c 20 "$FLASH_DIR/MACHINE_ID")" \
      "$(sort -u "$ROOTDIRS/ub-su.log" | tr '\n' ' ')"
  )
}
check "the UNRAID read-back copies a new MACHINE_ID to flash as the account, never what a TOKEN link names" \
  "$(unraid_readback_run small)" "flash-token|new-machine|su fivenines "
check "the UNRAID read-back leaves flash alone for a file over 4096 bytes" \
  "$(unraid_readback_run big)" "flash-token|flash-machine|su fivenines "
# Value: protects=the read-back opens sessions of the account (two lines in syslog each) when a file changed, not at each of its 40 rounds, and still brings every change to flash;
#   fails_when=it reads again what has not changed, misses a replaced file, or gives up on a read that failed once;
#   why_new=the checks above run one round; seam=sleep is a function that changes the files at given rounds, su a script on PATH that counts its calls;
#   no_claim=the 15 seconds between two rounds
sed -n '/^as_agent() {$/,/^}$/p;/^  i=0$/,/^  done$/p' "$ROOT/fivenines_script.sh" \
  | sed "s|/etc/fivenines_agent|$ROOTDIRS/ub/etc|g" > "$ROOTDIRS/unraid_rounds.sh"
cat > "$ROOTDIRS/ubbin/su-once" << EOS
#!/bin/sh
printf 'su %s\n' "\$1" >> "$ROOTDIRS/ub-su.log"
if [ -e "$ROOTDIRS/ub/refuse" ]; then rm -f "$ROOTDIRS/ub/refuse"; exit 1; fi
exec /bin/sh -c "\$5"
EOS
chmod +x "$ROOTDIRS/ubbin/su-once"
# Prints the rounds run, the times su ran, and flash's TOKEN and MACHINE_ID.
# shellcheck disable=SC2030,SC2031
unraid_rounds_run() {
  (
    mkdir -p "$ROOTDIRS/ubonce"
    cp "$ROOTDIRS/ubbin/su-once" "$ROOTDIRS/ubonce/su"
    cp "$ROOTDIRS/ubbin/setsid" "$ROOTDIRS/ubonce/setsid"
    PATH="$ROOTDIRS/ubonce:$PATH"
    rm -rf "$ROOTDIRS/ub" "$ROOTDIRS/ub-su.log"
    mkdir -p "$ROOTDIRS/ub/etc" "$ROOTDIRS/ub/flash"
    FLASH_DIR="$ROOTDIRS/ub/flash"
    printf 'token-1' > "$FLASH_DIR/TOKEN"
    printf 'token-1' > "$ROOTDIRS/ub/etc/TOKEN"
    rounds=0
    # Round 3: the agent's new MACHINE_ID. Round 20: a new token of the same
    # length, renamed into place, and the first read after it refused. Round 30:
    # another, and its size that cannot be counted the first time.
    # shellcheck disable=SC2317,SC2329
    sleep() {
      rounds=$((rounds + 1))
      case "$rounds" in
        3) printf 'machine-1' > "$ROOTDIRS/ub/etc/MACHINE_ID" ;;
        20) printf 'token-2' > "$ROOTDIRS/ub/etc/.new" && mv "$ROOTDIRS/ub/etc/.new" "$ROOTDIRS/ub/etc/TOKEN"
          : > "$ROOTDIRS/ub/refuse" ;;
        30) printf 'token-3' > "$ROOTDIRS/ub/etc/.new" && mv "$ROOTDIRS/ub/etc/.new" "$ROOTDIRS/ub/etc/TOKEN"
          : > "$ROOTDIRS/ub/no-size" ;;
      esac
    }
    # shellcheck disable=SC2317,SC2329
    wc() { if [ -e "$ROOTDIRS/ub/no-size" ]; then rm -f "$ROOTDIRS/ub/no-size"; return 1; fi; command wc "$@"; }
    tmp=$(mktemp)
    # shellcheck source=/dev/null
    . "$ROOTDIRS/unraid_rounds.sh" > /dev/null 2>&1
    rm -f "$tmp"
    printf '%s|%s|%s|%s' "$rounds" "$(grep -c . "$ROOTDIRS/ub-su.log")" "$(cat "$FLASH_DIR/TOKEN")" "$(cat "$FLASH_DIR/MACHINE_ID")"
  )
}
# TOKEN at round 1, both at 3, both at 20 (one refused), both at 21, both at
# 30, both at 31.
check "the UNRAID read-back reads the two files again only once one changed, and a refused read once more" \
  "$(unraid_rounds_run)" "40|11|token-3|machine-1"

# fivenines_setup.sh on UNRAID: the new tree is unpacked beside the installed
# one on the flash drive, and takes its place once it is whole.
# Value: protects=a re-install on UNRAID that finds no room, a tarball that does not unpack or one without the agent leaves the installed agent on the flash drive;
#   fails_when=the installed tree is removed before the new one is there and checked, the room is not looked at, or a failed swap loses the tree;
#   why_new=ci/test-own-server.sh plays UNRAID with a good tarball and room; seam=df is a function (the drive's free room), mv one that fails once;
#   no_claim=a real vfat
sed -n '/^stage_unraid_tree() {$/,/^}$/p;/^swap_unraid_tree() {$/,/^}$/p' "$ROOT/fivenines_setup.sh" > "$ROOTDIRS/unraid_tree.sh"
# $1 the tarball, $2 the drive's free KB, $3 "stuck" for a tree that cannot be
# moved into place ("stuck-both": nor the installed one back), "cut" for a drive a run cut between its two renames left.
# Prints the status of the two steps, the agent then
# installed, what is left beside it, and the error.
unraid_tree_run() {
  (
    df_free="$2"
    # shellcheck disable=SC2317,SC2329
    df() { printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1 1 %s 1%% /boot\n' "$df_free"; }
    # shellcheck disable=SC2317,SC2329
    stat() { echo 4096; }
    case "${3:-}" in
      stuck*)
        stuck="$3"
        # shellcheck disable=SC2317,SC2329
        mv() {
          case "$stuck $2" in
            *" "*/.fivenines-new/* | stuck-both" "*/.fivenines-old) return 1 ;;
            *) command mv "$@" ;;
          esac
        } ;;
    esac
    rm -rf "$ROOTDIRS/flash"
    mkdir -p "$ROOTDIRS/flash/fivenines-agent-linux-amd64"
    printf 'previous' > "$ROOTDIRS/flash/fivenines-agent-linux-amd64/fivenines-agent-linux-amd64"
    if [ "${3:-}" = "cut" ]; then
      mv "$ROOTDIRS/flash/fivenines-agent-linux-amd64" "$ROOTDIRS/flash/.fivenines-old"
      mkdir "$ROOTDIRS/flash/.fivenines-new"
    fi
    # shellcheck source=/dev/null
    . "$ROOTDIRS/unraid_tree.sh"
    UNRAID_STAGE_ERROR=""
    stage=0; swap="-"
    stage_unraid_tree "$1" "$ROOTDIRS/flash" fivenines-agent-linux-amd64 2> /dev/null || stage=$?
    if [ "$stage" = "0" ]; then
      swap=0
      swap_unraid_tree "$ROOTDIRS/flash" fivenines-agent-linux-amd64 2> /dev/null || swap=$?
    fi
    # shellcheck disable=SC2012
    printf '%s|%s|%s|%s|%s' "$stage" "$swap" \
      "$(head -n 1 "$ROOTDIRS/flash/fivenines-agent-linux-amd64/fivenines-agent-linux-amd64" 2> /dev/null)" \
      "$(ls -A "$ROOTDIRS/flash" | tr '\n' ' ')" "$(printf '%s' "$UNRAID_STAGE_ERROR" | sed 's/^\(Not enough room on the flash drive: the new a\).*/\1/')"
  )
}
check "on UNRAID a new tree replaces the installed one, nothing left beside it" \
  "$(unraid_tree_run "$ROOTDIRS/agent.tar.gz" 1000000)" "0|0|#!/bin/sh|fivenines-agent-linux-amd64 |"
check "on UNRAID a flash drive without room for two trees keeps the installed agent, and says so" \
  "$(unraid_tree_run "$ROOTDIRS/agent.tar.gz" 12)" \
  "1|-|previous|fivenines-agent-linux-amd64 |Not enough room on the flash drive: the new a"
check "on UNRAID a tarball that does not unpack keeps the installed agent" \
  "$(unraid_tree_run "$ROOTDIRS/bad.tar.gz" 1000000)" "1|-|previous|fivenines-agent-linux-amd64 |Failed to extract agent."
check "on UNRAID a tarball without the agent keeps the installed one" \
  "$(unraid_tree_run "$ROOTDIRS/noexec.tar.gz" 1000000)" "1|-|previous|fivenines-agent-linux-amd64 |Agent executable not found in the tarball."
check "on UNRAID the room asked for counts the drive's own clusters (4 KB here)" \
  "$(unraid_tree_run "$ROOTDIRS/agent.tar.gz" 40)" "0|0|#!/bin/sh|fivenines-agent-linux-amd64 |"
check "on UNRAID a new tree that cannot be moved into place puts the installed one back" \
  "$(unraid_tree_run "$ROOTDIRS/agent.tar.gz" 1000000 stuck)" \
  "0|1|previous|fivenines-agent-linux-amd64 |Could not put the new agent in place in $ROOTDIRS/flash: any installed one was left there."
check "on UNRAID an installed tree that cannot be put back either is kept aside, and named" \
  "$(unraid_tree_run "$ROOTDIRS/agent.tar.gz" 1000000 stuck-both)" \
  "0|1||.fivenines-old |Could not put the new agent in place in $ROOTDIRS/flash, nor the installed one back: it is in $ROOTDIRS/flash/.fivenines-old. Run the install again."
check "on UNRAID a run after one that was cut between the two renames installs the new tree" \
  "$(unraid_tree_run "$ROOTDIRS/agent.tar.gz" 1000000 cut)" "0|0|#!/bin/sh|fivenines-agent-linux-amd64 |"
check "on UNRAID a run after one that was cut puts the previous tree back, also when it installs nothing" \
  "$(unraid_tree_run "$ROOTDIRS/agent.tar.gz" 12 cut)" \
  "1|-|previous|fivenines-agent-linux-amd64 |Not enough room on the flash drive: the new a"
check "on UNRAID the new tree is unpacked before the token is written, and swapped after" \
  "$(awk '/^  if ! stage_unraid_tree /{printf "stage "} /tee \/boot\/config\/custom\/fivenines_agent\/TOKEN/{printf "token "} /^  swap_unraid_tree /{printf "swap "}' "$ROOT/fivenines_setup.sh")" \
  "stage token swap "

# Value: protects=an UNRAID install whose agent did not start says so, although the boot script's copy back to flash is still running;
#   fails_when=setup_unraid takes the boot script itself, whose path names fivenines_agent, for the agent;
#   why_new=no test ran setup_unraid with the boot script alone alive; seam=pgrep is a function matching a list of command lines, the boot script a stub;
#   no_claim=UNRAID's own pgrep
sed -n '/^setup_unraid() {$/,/^}$/p' "$ROOT/fivenines_setup.sh" \
  | sed "s|/boot/config/go|$ROOTDIRS/go|g;s|bash /boot/config/custom/fivenines_agent/fivenines_boot|return_of_boot|" > "$ROOTDIRS/setup_unraid.sh"
# $1: the command lines running, one a line. $2: the boot script's status.
setup_unraid_run() {
  (
    running="$1"
    boot_rc="${2:-0}"
    # shellcheck disable=SC2317,SC2329
    return_of_boot() { return "$boot_rc"; }
    # shellcheck disable=SC2317,SC2329
    pgrep() { printf '%s\n' "$running" | grep -n -e "$2" | cut -d: -f1; printf '%s\n' "$running" | grep -q -e "$2"; }
    # shellcheck disable=SC2317,SC2329
    sleep() { :; }
    # shellcheck disable=SC2317,SC2329
    install_verified_release_file() { :; }
    # shellcheck disable=SC2317,SC2329
    print_success() { printf '%s|' "$1"; }
    # shellcheck disable=SC2317,SC2329
    print_warning() { :; }
    # shellcheck disable=SC2317,SC2329
    exit_with_contact() { printf '%s' "$1" | cut -c1-33; exit 1; }
    printf 'fivenines_boot\n' > "$ROOTDIRS/go"
    # shellcheck source=/dev/null
    . "$ROOTDIRS/setup_unraid.sh"
    setup_unraid
  )
}
check "an UNRAID install does not take the boot script for the agent" \
  "$(setup_unraid_run "bash /boot/config/custom/fivenines_agent/fivenines_boot")" "Failed to start fivenines agent. "
check "an UNRAID install finds the agent by its binary, not the boot script beside it" \
  "$(setup_unraid_run "bash /boot/config/custom/fivenines_agent/fivenines_boot
./fivenines-agent-linux-amd64")" "Fivenines agent is running (PID: 2)|Fivenines agent is already in go startup|"
check "an UNRAID install whose boot script failed says so, also while the previous agent is ending" \
  "$(setup_unraid_run "./fivenines-agent-linux-amd64" 1)" "The boot script did not start the"

echo ""
echo "=== install_updater_files: the local veto, the active updater kept, a single-binary launcher ==="
# install_updater_files and its two restore helpers, every root path
# rewritten into a scratch directory, chown and root_only_chain stubbed (not
# run as root), FIVENINES_TEST_MODE so the init check passes.
UPD="$WORK/updfiles"
rm -rf "$UPD"
mkdir -p "$UPD/src/fivenines-agent-linux-amd64/updater"
for _f in fivenines_updater.sh fivenines-agent-updater.service fivenines-agent-updater.path \
  fivenines-agent-updater.timer fivenines-agent-updater.openrc; do
  printf 'new %s\n' "$_f" > "$UPD/src/fivenines-agent-linux-amd64/updater/$_f"
done
( cd "$UPD/src" && tar -czf "$UPD/agent-before-min.tar.gz" fivenines-agent-linux-amd64 )
printf '1.20.0\n' > "$UPD/src/fivenines-agent-linux-amd64/updater/MIN_VERSION"
printf 'echo "min_version=1"\n' >> "$UPD/src/fivenines-agent-linux-amd64/updater/fivenines_updater.sh"
( cd "$UPD/src" && tar -czf "$UPD/agent.tar.gz" fivenines-agent-linux-amd64 )
sed -n '/^warn_below_min_version()/,/^}/p;/^install_updater_files()/,/^}/p;/^restore_updater_files()/,/^}/p;/^restore_legacy_launcher()/,/^}/p;/^active_updater_version()/,/^}/p;/^is_release_version()/,/^}/p;/^release_version_older()/,/^}/p' "$COMMON" \
  | sed "s|/usr/local/libexec/fivenines|$UPD/libexec|g;s|/etc/fivenines_updater.conf|$UPD/conf|g
         s|/var/lib/fivenines-updater|$UPD/state|g
         s|/etc/systemd/system|$UPD/units|g;s|/run/systemd/system|$UPD/run-systemd|g" > "$UPD/fns.sh"
# Runs it in a fresh scratch: $1 the setting (0, 1, keep), $2 what was there
# (none, or old: an updater, a unit and enabled=1; floor: the same, the
# updater keeping an oldest accepted version, with its MIN_VERSION), $3 the launcher (link or
# file, or dir); then $4 restore: the restore helpers run, as an installer
# does when the updater installed nothing (rolledback: after the updater's
# rollback left the launcher a link to the moved binary); $5 the active
# updater's recorded version, $6 the release's. Prints its status, the conf's enabled line,
# the active updater's and the .path unit's first line, and the launcher.
upd_run() {
  (
    # shellcheck disable=SC2317,SC2329
    chown() { :; }
    # shellcheck disable=SC2317,SC2329
    root_only_chain() { :; }
    # shellcheck disable=SC2317,SC2329
    print_error() { :; }
    # shellcheck disable=SC2317,SC2329
    print_warning() { :; }
    # shellcheck disable=SC2317,SC2329
    systemctl() { :; }
    # The record is root's (not run as root here).
    # shellcheck disable=SC2317,SC2329
    stat() { echo 0; }
    rm -rf "${UPD:?}/libexec" "${UPD:?}/units" "${UPD:?}/conf" "${UPD:?}/opt" "${UPD:?}/work" "${UPD:?}/run-systemd" "${UPD:?}/state"
    mkdir -p "$UPD/units" "$UPD/opt" "$UPD/work" "$UPD/run-systemd" "$UPD/state"
    if [ -n "${5:-}" ]; then
      printf 'version=%s\n' "$5" > "$UPD/state/updater_version"
    fi
    AGENT_RELEASE_VERSION="${6:-}"
    if [ "$2" = masked ]; then
      ln -s /dev/null "$UPD/units/fivenines-agent-updater.timer"
    fi
    if [ "$2" = nullscript ]; then
      mkdir -p "$UPD/libexec"
      ln -s /dev/null "$UPD/libexec/fivenines_updater.sh"
    fi
    if [ "$2" = old ] || [ "$2" = floor ]; then
      mkdir -p "$UPD/libexec"
      printf 'old updater\n' > "$UPD/libexec/fivenines_updater.sh"
      if [ "$2" = floor ]; then
        printf 'echo "min_version=1"\n' >> "$UPD/libexec/fivenines_updater.sh"
        printf '1.19.0\n' > "$UPD/libexec/MIN_VERSION"
      fi
      printf 'old timer\n' > "$UPD/units/fivenines-agent-updater.timer"
      printf 'enabled=1\n' > "$UPD/conf"
    fi
    if [ "$2" = dangling ]; then
      ln -s "$UPD/nowhere" "$UPD/conf"
    fi
    if [ "$2" = server ]; then
      printf 'enabled=1\nserver=https://mon.example\n' > "$UPD/conf"
    fi
    if [ "$3" = file ]; then
      printf 'single binary\n' > "$UPD/opt/fivenines_agent"
    elif [ "$3" = dir ]; then
      mkdir "$UPD/opt/fivenines_agent"
    else
      ln -s "$UPD/opt/releases/x" "$UPD/opt/fivenines_agent"
    fi
    INSTALL_DIR="$UPD/opt"
    WORK_DIR="$UPD/work"
    FIVENINES_TEST_MODE=1
    # shellcheck source=/dev/null
    . "$UPD/fns.sh"
    rc=0
    install_updater_files "${UPD_TARBALL:-$UPD/agent.tar.gz}" fivenines-agent-linux-amd64 "$1" || rc=$?
    if [ "${4:-}" = rolledback ]; then
      ln -s "$UPD/opt/fivenines_agent.legacy" "$UPD/opt/fivenines_agent"
    fi
    if [ "${4:-}" = committed ]; then
      # The updater finished an earlier commit meanwhile, its own updater
      # recorded.
      printf 'version=9.9.9\n' > "$UPD/state/updater_version"
    fi
    if [ "${4:-}" = restore ] || [ "${4:-}" = rolledback ] || [ "${4:-}" = committed ]; then
      restore_updater_files
      restore_legacy_launcher
    fi
    launcher="link"
    if [ -d "$UPD/opt/fivenines_agent" ] && [ ! -L "$UPD/opt/fivenines_agent" ]; then
      launcher="dir"
    elif [ -f "$UPD/opt/fivenines_agent" ] && [ ! -L "$UPD/opt/fivenines_agent" ]; then
      launcher="file:$(cat "$UPD/opt/fivenines_agent")"
    elif [ ! -e "$UPD/opt/fivenines_agent" ] && [ ! -L "$UPD/opt/fivenines_agent" ]; then
      launcher="none:$(cat "$UPD/opt/fivenines_agent.legacy" 2>/dev/null)"
    fi
    printf '%s|%s|%s|%s|%s' "$rc" "$(grep '^enabled=' "$UPD/conf" 2>/dev/null)" \
      "$(head -n 1 "$UPD/libexec/fivenines_updater.sh" 2>/dev/null)" \
      "$(head -n 1 "$UPD/units/fivenines-agent-updater.path" 2>/dev/null)" "$launcher"
  )
}
check "--no-auto-update writes enabled=0 on a new host" \
  "$(upd_run 0 none link)" "0|enabled=0|new fivenines_updater.sh|new fivenines-agent-updater.path|link"
check "--no-auto-update turns an enabled host off" \
  "$(upd_run 0 old link)" "0|enabled=0|new fivenines_updater.sh|new fivenines-agent-updater.path|link"
check "keep leaves an existing setting as it is" "$(upd_run keep old link | cut -d'|' -f2)" "enabled=1"
check "a configuration that is a dangling link: rc 2, the link left, nothing written" \
  "$(upd_run 0 dangling link)|$(readlink "$UPD/conf")|$(ls "$UPD/nowhere" 2>/dev/null)" "2||||link|$UPD/nowhere|"
check "--no-auto-update keeps the server the configuration names" \
  "$(upd_run 0 server link | cut -d'|' -f1,2)|$(sed -n 's/^server=//p' "$UPD/conf")" "0|enabled=0|https://mon.example"
check "a new host is on by default" "$(upd_run keep none link | cut -d'|' -f2)" "enabled=1"
check "a single-binary launcher is moved aside, not removed" \
  "$(upd_run keep none file | cut -d'|' -f5)" "none:single binary"
check "a release the updater did not install leaves the active updater, its units and the launcher as they were" \
  "$(upd_run keep old file restore)|$(head -n 1 "$UPD/units/fivenines-agent-updater.timer")" \
  "0|enabled=1|old updater||file:single binary|old timer"
check "the single binary comes back over the link the updater's rollback left" \
  "$(upd_run keep old file rolledback | cut -d'|' -f5)" "file:single binary"
check "a unit the operator masked stays masked" \
  "$(upd_run keep masked link >/dev/null; readlink "$UPD/units/fivenines-agent-updater.timer")" "/dev/null"
check "an updater script linked to /dev/null is replaced (only units stay masked)" \
  "$(upd_run keep nullscript link | cut -d'|' -f3)" "new fivenines_updater.sh"
check "a restore keeps an updater the updater itself installed meanwhile" \
  "$(upd_run keep old link committed 1.30.0 1.31.0 | cut -d'|' -f3)" "new fivenines_updater.sh"
check "an older release keeps the active updater and its units" \
  "$(upd_run keep old link "" 1.31.0 1.30.0)" "0|enabled=1|old updater||link"
check "the release compared with the active updater is the tarball's, never a manifest read for another file" \
  "$(RELEASE_VERSION=1.30.0 upd_run keep old link "" 1.31.0 "" | cut -d'|' -f3)" "new fivenines_updater.sh"
check "a newer release replaces the active updater" \
  "$(upd_run keep old link "" 1.30.0 1.31.0 | cut -d'|' -f3)" "new fivenines_updater.sh"
# The oldest version the updaters accept (#497), beside the updater script.
upd_min() {
  upd_run "$@" > /dev/null
  cat "$UPD/libexec/MIN_VERSION" 2>/dev/null || echo none
}
check "the release's MIN_VERSION stands beside its updater" "$(upd_min keep none link)" "1.20.0"
check "a release from before MIN_VERSION installs its updater without one" \
  "$(UPD_TARBALL="$UPD/agent-before-min.tar.gz" upd_run keep none link | cut -d'|' -f1,3)|$(UPD_TARBALL="$UPD/agent-before-min.tar.gz" upd_min keep none link)" \
  "0|new fivenines_updater.sh|none"
check "a release the updater did not install takes its MIN_VERSION back" "$(upd_min keep old link restore)" "none"
check "an older release than the active updater's leaves no MIN_VERSION of its own" \
  "$(upd_min keep old link "" 1.31.0 1.30.0)" "none"
# A pinned digest or a custom URL: the release's version is not known, and its
# updater replaces the active one, unless it is from before MIN_VERSION and
# the active one is not.
check "a release of unknown version from before MIN_VERSION leaves the active updater that keeps one" \
  "$(UPD_TARBALL="$UPD/agent-before-min.tar.gz" upd_run keep floor link "" 1.31.0 "")|$(cat "$UPD/libexec/MIN_VERSION")|$(head -n 1 "$UPD/units/fivenines-agent-updater.timer")" \
  "0|enabled=1|old updater||link|1.19.0|old timer"
check "... and one that keeps it too replaces it" \
  "$(upd_run keep floor link "" 1.31.0 "" | cut -d'|' -f3)|$(cat "$UPD/libexec/MIN_VERSION")" "new fivenines_updater.sh|1.20.0"
check "... as one from before it replaces an updater from before it" \
  "$(UPD_TARBALL="$UPD/agent-before-min.tar.gz" upd_run keep old link "" 1.31.0 "" | cut -d'|' -f3)" "new fivenines_updater.sh"
check "the installers know this repository's updater as one that keeps the oldest accepted version" \
  "$(grep -cF 'min_version=1' "$ROOT/fivenines_updater.sh" | sed 's/^[1-9][0-9]*$/yes/')" "yes"
# warn_below_min_version: $1 the recorded file's content (none: no file, link:
# a link to one), $2 the release's version. Prints its status and what it said.
wbm_run() {
  (
    # shellcheck disable=SC2317,SC2329
    print_warning() { echo "$1"; }
    # shellcheck disable=SC2317,SC2329
    stat() { echo "${WBM_OWNER:-0}"; }
    rm -rf "${UPD:?}/state"
    mkdir -p "$UPD/state"
    case "$1" in
      none) ;;
      link)
        printf 'version=1.30.0\n' > "$UPD/state/elsewhere"
        ln -s "$UPD/state/elsewhere" "$UPD/state/min_version"
        ;;
      *) printf '%s\n' "$1" > "$UPD/state/min_version" ;;
    esac
    AGENT_RELEASE_VERSION="$2"
    # shellcheck source=/dev/null
    . "$UPD/fns.sh"
    rc=0
    said=$(warn_below_min_version) || rc=$?
    case "$said" in
      "") said=nothing ;;
      *"version is not known. That limit stays.") said=unknown ;;
      "Release $2 is older than 1.30.0, "*"that limit stays.") said=older ;;
    esac
    printf '%s|%s' "$rc" "$said"
  )
}
check "a release below the recorded oldest version is said, and installed" "$(wbm_run version=1.30.0 1.29.9)" "0|older"
check "the versions compare as numbers" "$(wbm_run version=1.30.0 1.4.0)" "0|older"
check "one at it is not" "$(wbm_run version=1.30.0 1.30.0)" "0|nothing"
check "a build whose version is not known is said as such" "$(wbm_run version=1.30.0 "")" "0|unknown"
check "0.0.0 and no record say nothing" "$(wbm_run version=0.0.0 "")$(wbm_run none 1.0.0)$(wbm_run version=junk 1.0.0)" "0|nothing0|nothing0|nothing"
check "a record that is a link, or not root's, is not read" "$(wbm_run link 1.0.0)$(WBM_OWNER=1000 wbm_run version=1.30.0 1.0.0)" "0|nothing0|nothing"
check "each installer says it before it unpacks a release the updater does not install" \
  "$(in_order "$ROOT/fivenines_setup.sh" '      warn_below_min_version' '      print_warning "Extracting agent')|$(in_order "$ROOT/fivenines_update.sh" 'exec sh /usr/local/libexec/fivenines/fivenines_updater.sh' 'warn_below_min_version' 'print_warning "Extracting agent')" \
  "yes|yes"
check "a directory at the launcher's name: installed without the updater, the directory left" \
  "$(upd_run keep none dir | cut -d'|' -f1,3,4,5)" "2|||dir"
check "--no-auto-update still turns the installed updater off when the release installs without it" \
  "$(upd_run 0 old dir)" "2|enabled=0|old updater||dir"

echo "=== fivenines_updater.sh: the remote shell's units, refreshed where they are ==="
# refresh_shell_units and what it calls, taken from the script. The machine is
# $SU/etc, the release $SU/releases/new, whose three units are of "new"; the
# machine's are of "old" and one more, of a release before it. chown and
# systemctl are stubs: systemctl is asked for the units it has not read
# (SU_UNREAD), and mv says what lands where, or fails at SU_REFUSED.
SU="$WORK/shell-units"
SU_NAMES="fivenines-shell-reap@.service fivenines-shell@.service fivenines-shell.socket"
mkdir -p "$SU/bin"
sed -n '/^log()/,/^}/p;/^compute_sha256()/,/^}/p;/^same_content()/,/^}/p;/^place_file()/,/^}/p;/^copy_file()/,/^}/p;/^release_is_roots()/,/^}/p;/^refresh_shell_units()/,/^}/p' \
  "$ROOT/fivenines_updater.sh" > "$SU/functions.sh"
# shellcheck disable=SC2016 # the stubs' own
{
  printf '#!/bin/sh\nexit 0\n' > "$SU/bin/chown"
  printf '#!/bin/sh\nfor to in "$@"; do :; done\n[ "${to##*/}" != "${SU_REFUSED:-}" ] || exit 1\necho "write ${to##*/}" >> "%s"\nexec %s "$@"\n' \
    "$SU/told" "$(command -v mv)" > "$SU/bin/mv"
  printf '#!/bin/sh\nif [ "$1" = show ]; then\n  [ -z "${SU_HANGS:-}" ] || exec sleep 20\n  for unit in fivenines-shell.socket fivenines-shell@4-1-0.service; do\n    case " ${SU_UNREAD:-} " in *" $unit "*) said=yes ;; *) said=no ;; esac\n    printf "Id=%%s\\nNeedDaemonReload=%%s\\n\\n" "$unit" "$said"\n  done\n  exit 0\nfi\necho "$*" >> "%s"\n[ -z "${SU_HANGS:-}" ] || exec sleep 20\nexit "${SU_FAILS:-0}"\n' \
    "$SU/told" > "$SU/bin/systemctl"
}
chmod 755 "$SU/bin/"*
units_machine() {
  rm -rf "${SU:?}/etc" "${SU:?}/releases"
  mkdir -p "$SU/etc" "$SU/releases/new/agent/shell" "$SU/releases/new/agent/_internal"
  : > "$SU/releases/new/agent/agent"
  : > "$SU/releases/new/agent/_internal/library"
  for _unit in $SU_NAMES; do
    echo new > "$SU/releases/new/agent/shell/$_unit"
    echo old > "$SU/etc/$_unit"
  done
  echo older > "$SU/etc/fivenines-shell-gone.service"
  chmod -R go-w "$SU/releases"
}
# units_refresh [INIT]: what systemd is told and what lands, in order, then the
# status, then the lines it says.
units_refresh() {
  : > "$SU/told"
  # The PATH is this one command's. shellcheck takes the subshells above for it.
  # shellcheck disable=SC2016,SC2031 # expanded by the inner shell
  PATH="$SU/bin:$PATH" sh -c '. "$1/functions.sh"
    root_only_chain() { :; }
    INIT=$2 USER_MODE=0 RELEASES_DIR=$1/releases BINARY_NAME=agent SYSTEMD_DIR=$1/etc
    refresh_shell_units new' sh "$SU" "${1:-systemd}" > "$SU/said" 2>&1
  _status=$?
  printf '%s|%s|%s' "$(tr '\n' ';' < "$SU/told")" "$_status" \
    "$(sed "s|$SU/||g;s/^.* fivenines-updater: //" "$SU/said" | tr '\n' ';')"
}
# The machine's units: the cleaner, the session's service, the socket, and what
# is left of a write.
units_are() {
  for _unit in $SU_NAMES; do
    if [ -L "$SU/etc/$_unit" ]; then
      printf 'masked '
    else
      printf '%s ' "$(cat "$SU/etc/$_unit" 2> /dev/null || echo none)"
    fi
  done
  find "$SU/etc" -name '*.fivenines-new'
}
sed -i "s/-user 0/-user $(id -u)/;s/timeout 30 /timeout 1 /" "$SU/functions.sh"
_all_written="write fivenines-shell-reap@.service;write fivenines-shell@.service;write fivenines-shell.socket;"
_restart="try-restart fivenines-shell.socket;"
# Value: protects=an update brings the units of its release to a machine that has the shell, the socket's last, a unit the machine never had included, and one the release no longer has stays;
#   fails_when=a unit of the release is left out or named in the script, the order lets a unit name one that is not there, anything is enabled or started, or a unit is removed;
#   why_new=the refresh is new; seam=the functions alone, chown, mv and systemctl stubbed; no_claim=systemd itself (ci/test-updater-real.sh, ci/remote_shell_real.py)
units_machine
rm "$SU/etc/fivenines-shell-reap@.service"
check "an update brings the release's units of the remote shell, the socket's last" \
  "$(units_refresh)|$(units_are)|$(cat "$SU/etc/fivenines-shell-gone.service")|$(stat -c %a "$SU/etc/fivenines-shell-reap@.service")" \
  "${_all_written}daemon-reload;${_restart}|0||new new new |older|644"
check "an update to the same units writes nothing and tells systemd nothing" \
  "$(units_refresh)|$(units_are)" "|0||new new new "
# Value: protects=no update puts the remote shell, or a part of it, on a machine that does not have it, nor asks anything there;
#   fails_when=the socket's file is not what tells, or a system without systemd, a user installation or a release from before the shell is not left alone;
#   why_new=as above; seam=as above; no_claim=none
units_machine
rm "$SU/etc/fivenines-shell.socket"
check "a machine without the remote shell's socket gets none of its units" \
  "$(units_refresh)|$(units_are)" "|0||old old none "
units_machine
for _init in openrc user none; do
  check "no unit of the remote shell is written where systemd does not run the agent: $_init" \
    "$(units_refresh "$_init")|$(units_are)" "|0||old old old "
done
rm -r "${SU:?}/releases/new/agent/shell"
check "a release from before the remote shell leaves its units" \
  "$(units_refresh)|$(units_are)" "|0||old old old "
# Value: protects=what the operator masked stays so, and the rest is still brought up to date;
#   fails_when=a link to /dev/null is replaced, stops the others, or a masked socket is started again;
#   why_new=as above; seam=as above; no_claim=none
units_machine
ln -sf /dev/null "$SU/etc/fivenines-shell@.service"
check "a masked service of the remote shell stays masked, the others are the release's" \
  "$(units_refresh)|$(units_are)" \
  "write fivenines-shell-reap@.service;write fivenines-shell.socket;daemon-reload;${_restart}|0||new masked new "
units_machine
ln -sf /dev/null "$SU/etc/fivenines-shell.socket"
check "a masked socket of the remote shell stays masked, and is not started again" \
  "$(SU_UNREAD=fivenines-shell.socket units_refresh)|$(units_are)" \
  "write fivenines-shell-reap@.service;write fivenines-shell@.service;daemon-reload;|0||new new masked "
# Value: protects=no unit that runs the release as root comes from a release that somebody else can change;
#   fails_when=the release's files are not looked at, or only the program is;
#   why_new=as above; seam=root's number replaced by this account's; no_claim=root_only_chain itself
units_machine
chmod 666 "$SU/releases/new/agent/_internal/library"
check "a release that is not root's alone gives the remote shell no unit, and it is said" \
  "$(units_refresh)|$(units_are)" \
  "|0|others than root can change releases/new/agent: the remote shell keeps the units it has;|old old old "
# Value: protects=a unit that cannot be written never fails the update, and none is there that names another one that is not;
#   fails_when=the status is not 0, nothing is said, a temporary file is left, or the units after it are written;
#   why_new=as above; seam=mv refusing one name; no_claim=the update around it (ci/test-updater.sh)
units_machine
check "a unit of the remote shell that cannot be written is said, the ones after it stay, and nothing fails" \
  "$(SU_REFUSED=fivenines-shell@.service units_refresh)|$(units_are)" \
  "write fivenines-shell-reap@.service;daemon-reload;|0|could not write etc/fivenines-shell@.service: the remote shell keeps the one it has, and the ones after it were left too;|new old old "
# Value: protects=the door of the remote shell closes for an instant only when its own file changed;
#   fails_when=the service or the cleaner alone restarts the socket;
#   why_new=as above; seam=as above; no_claim=what systemd does with it
units_machine
echo new > "$SU/etc/fivenines-shell.socket"
check "the socket of the remote shell does not start again when only the other units changed" \
  "$(units_refresh)|$(units_are)" \
  "write fivenines-shell-reap@.service;write fivenines-shell@.service;daemon-reload;|0||new new new "
units_machine
check "a systemd that refuses is said twice, and nothing fails" \
  "$(SU_FAILS=1 units_refresh | cut -d'|' -f1,2)|$(grep -c 'did not read\|was not started again' "$SU/said")" \
  "${_all_written}daemon-reload;${_restart}|0|2"
# Value: protects=an update killed after a unit was written and before systemd read it is finished by the next run, by what systemd says of it;
#   fails_when=the files alone are compared (they are the release's by then), or the socket is restarted for another unit;
#   why_new=as above; seam=systemctl show stubbed; no_claim=systemd's own answer (ci/remote_shell_real.py)
units_machine
units_refresh > /dev/null
check "after a killed run, a socket that systemd has not read is read and starts again" \
  "$(SU_UNREAD=fivenines-shell.socket units_refresh)" "daemon-reload;${_restart}|0|"
check "after a killed run, a service that systemd has not read is read, and the socket left alone" \
  "$(SU_UNREAD=fivenines-shell@4-1-0.service units_refresh)" "daemon-reload;|0|"
# Value: protects=a systemd that does not answer does not hold the update;
#   fails_when=one of the three calls has no time limit;
#   why_new=as above; seam=systemctl sleeping, the limits cut to a second; no_claim=a systemd that is stuck
units_machine
_since=$(date +%s)
check "a systemd that never answers holds no update" \
  "$(SU_HANGS=1 units_refresh | cut -d'|' -f1,2)|$(units_are)|$([ $(($(date +%s) - _since)) -lt 15 ] && echo "in time")" \
  "${_all_written}daemon-reload;${_restart}|0|new new new |in time"
echo ""

echo ""
echo "=== a release installed, the last steps of its update alone unfinished ==="
# Value: protects=a script that says what became of the release: installed though the updater's last steps failed, or not installed and the agent started again;
#   fails_when=status 4 reads as a failure, or another status, whatever the journal holds, as an installed release;
#   why_new=only 0 meant installed; seam=the scripts' own lines around the updater's run, its path rewritten, what follows a failure replaced;
#   no_claim=when the updater returns 4 (tests/test_updater_state.py)
sed -n "/^  UPDATER_END=0\$/,/^  # The new agent runs: an interrupt/p" "$ROOT/fivenines_update.sh" > "$WORK/end_update.sh"
sed -n "/^      updater_end=0\$/,/^      UPDATER_INSTALLED=1/p" "$ROOT/fivenines_setup.sh" > "$WORK/end_setup.sh"
sed -i "s|/usr/local/libexec/fivenines/fivenines_updater.sh \"|$WORK/end_updater.sh \"|" "$WORK/end_update.sh" "$WORK/end_setup.sh"
# $1 the script, $2 the updater's exit status.
update_end() {
  printf 'exit %s\n' "$2" > "$WORK/end_updater.sh"
  # shellcheck disable=SC2317,SC2329
  (
    TARBALL_PATH="$WORK/no-tarball"
    IUF_LEGACY=""
    print_warning() { case "$1" in *"is installed"*"--once") printf 'said ' ;; *) printf 'other ' ;; esac; }
    print_error() { :; }
    restore_updater_files() { printf 'put back '; }
    restore_legacy_launcher() { :; }
    start_updater_units() { :; }
    restart_agent_and_exit() { echo "agent started"; exit 1; }
    exit_with_contact() { echo "ended"; exit 1; }
    # shellcheck source=/dev/null
    . "$WORK/end_$1.sh"
    echo "went on"
  )
}
check "the update: installed, installed but unfinished, not installed" \
  "$(update_end update 0)|$(update_end update 4)|$(update_end update 1)|$(update_end update 143)" \
  "went on|said went on|put back agent started|put back agent started"
check "the setup: installed, installed but unfinished, not installed" \
  "$(update_end setup 0)|$(update_end setup 4)|$(update_end setup 1)" "went on|said went on|put back ended"

echo ""
echo "=== fivenines_uninstall.sh: the setup lock --from-system already holds ==="
# take_uninstall_lock and setup_lock_script from the uninstaller, the lock's
# paths rewritten into a scratch directory.
ULK="$WORK/uninstlock"
rm -rf "$ULK"
mkdir -p "$ULK/run" "$ULK/etc"
sed -n '/^setup_lock_script()/,/^}/p;/^take_uninstall_lock()/,/^}/p' "$ROOT/fivenines_uninstall.sh" \
  | sed "s|/run|$ULK/run|g;s|/etc/fivenines_setup.lock|$ULK/etc/fivenines_setup.lock|g" > "$ULK/fns.sh"
# $1 the lock's holder (none: no lock), $2 FIVENINES_LOCK_HOLDER. Prints the
# status, what the lock names after, and whether this run took it.
ulk_run() {
  (
    rm -f "$ULK/run/fivenines_setup.lock" "$ULK/run/fivenines_setup.lock.takeover"
    if [ "$1" != none ]; then
      ln -s "$1" "$ULK/run/fivenines_setup.lock"
    fi
    FIVENINES_LOCK_HOLDER="$2"
    # shellcheck source=/dev/null
    . "$ULK/fns.sh"
    rc=0
    take_uninstall_lock || rc=$?
    taken=no
    if [ -n "$lock_out" ] && [ "$rc" -eq 0 ]; then
      taken=yes
    fi
    printf '%s|%s|%s' "$rc" "$(readlink "$ULK/run/fivenines_setup.lock")" "$taken"
  )
}
# A live holder: this shell's own parent stands for the move.
ULK_HOLDER=$$
check "the lock the move holds, named by FIVENINES_LOCK_HOLDER: used, left to the move" \
  "$(ulk_run "$ULK_HOLDER" "$ULK_HOLDER" | sed "s/|$ULK_HOLDER|/|holder|/")" "0|holder|no"
check "a holder FIVENINES_LOCK_HOLDER does not name: refused, the lock left" \
  "$(ulk_run "$ULK_HOLDER" 1 | sed "s/|$ULK_HOLDER|/|holder|/")" "1|holder|no"
check "a live installer's lock, with no holder named: refused" \
  "$(ulk_run "$ULK_HOLDER" "" | cut -d'|' -f1)" "1"
check "no lock and no holder named: the uninstaller takes it" \
  "$(ulk_run none "" | cut -d'|' -f1,3)" "0|yes"
# Value: protects=on a full disk the installers and the updater still take the lock they share;
#   fails_when=a lock's script is printed from a here-document, which bash before 5.1 writes to a file first (nothing is printed then, and an empty script reads as the lock taken);
#   why_new=the lock checks above run with room; seam=ulimit -f 0 refuses every write to a file, and BASH_COMPAT=5.0 writes here-documents as the older bash does (plain sh where there is no bash);
#   no_claim=a real full disk
lock_text() {
  awk -v fn="$2() {" '$0 == fn { on = 1 } on { print } on && /lock_path".$/ && !/^    / { getline; print; exit }
    on && /_LOCK_EOF$/ && !/cat <</ { getline; print; exit }' "$ROOT/$1" > "$ULK/text.sh"
  lt_sh=$(command -v bash || echo sh)
  (
    trap '' XFSZ 2> /dev/null
    ulimit -f 0
    # shellcheck disable=SC2016
    BASH_COMPAT=5.0 "$lt_sh" -c '. "$1"; "$2"' sh "$ULK/text.sh" "$2" 2> /dev/null
  ) | sh -c 'text=$(cat); sh -n -c "$text" && printf "%s" "$text" | tail -n 1'
}
for ulk_of in "fivenines_setup.sh setup" "fivenines_update.sh setup" "fivenines_setup_user.sh setup" \
  "fivenines_uninstall.sh setup" "fivenines_updater.sh setup" "fivenines_setup_user.sh user" \
  "fivenines_update_user.sh user" "fivenines_uninstall_user.sh user" "fivenines_updater.sh user"; do
  # shellcheck disable=SC2016
  check "${ulk_of% *}: the ${ulk_of#* } lock's script is whole where no file can be written" \
    "$(lock_text "${ulk_of% *}" "${ulk_of#* }_lock_script")" 'printf "%s\n" "$lock_path"'
done

echo ""
echo "=== Synology: the token file ==="
# Value: protects=the token given at the package's installation; fails_when=its file is made with the caller's umask;
#   why_new=nothing ran this script; seam=the package's path is rewritten, chmod does nothing; no_claim=a NAS
mkdir -p "$WORK/syno/stub"
sed "s|/var/packages/fivenines-agent/etc|$WORK/syno/etc|" "$ROOT/synology/scripts/postinst" > "$WORK/syno/postinst"
printf '#!/bin/sh\n' > "$WORK/syno/stub/chmod"
cp "$WORK/syno/stub/chmod" "$WORK/syno/stub/chown"
chmod 755 "$WORK/syno/stub/chmod" "$WORK/syno/stub/chown"
# shellcheck disable=SC2031
check "the token file is created readable by its owner alone" \
  "$(umask 000; PATH="$WORK/syno/stub:$PATH" SYNOPKG_WZF_wizard_token=a-token bash "$WORK/syno/postinst"; echo "$? $(stat -c %a "$WORK/syno/etc/TOKEN") $(cat "$WORK/syno/etc/TOKEN")")" \
  "0 600 a-token"


# ---------------------------------------------------------------------------
# The user updater, installer side: install_user_updater_files (identical in
# both user installers, ci/build-scripts.sh) and where each installer runs it.
# Value: protects=the local veto (D1: on by default, --no-auto-update off, an
#   operator's choice kept), the fallback to the layout before the updater
#   when it cannot run here (rc 2, nothing but the veto changed), the
#   migration of an installation of that layout (current pointing at its
#   tree), and an active updater newer than the release kept;
#   fails_when=the veto is written after a refusal or overrides an operator's
#   enabled=0, a refusal changes the installation, or an older release's
#   updater replaces a newer one;
#   why_new=the user updater (step 4); seam=the functions extracted from the
#   script, the tarball built here; no_claim=the updater's run
#   (ci/test-updater-user.sh)
echo ""
echo "=== the user updater: install_user_updater_files ==="
IUU="$WORK/iuu"
mkdir -p "$IUU"
sed -n '/^print_warning()/,/^}/p;/^print_error()/,/^}/p;/^is_release_version()/,/^}/p
        /^release_version_older()/,/^}/p;/^point_current()/,/^}/p;/^active_user_updater_version()/,/^}/p
        /^updater_made()/,/^}/p;/^install_user_updater_files()/,/^}/p;/^restore_user_updater_files()/,/^}/p
        /^updater_left_work()/,/^}/p' \
  "$ROOT/fivenines_setup_user.sh" > "$IUU/fns.sh"
printf 'RED=""; GREEN=""; YELLOW=""; NC=""\n' >> "$IUU/fns.sh"
IUU_BIN=fivenines-agent-linux-amd64
mkdir -p "$IUU/tree/$IUU_BIN/updater" "$IUU/bare/$IUU_BIN"
printf '#!/bin/sh\n# the release updater\n' > "$IUU/tree/$IUU_BIN/updater/fivenines_updater.sh"
printf 'agent\n' > "$IUU/tree/$IUU_BIN/$IUU_BIN"
printf 'agent\n' > "$IUU/bare/$IUU_BIN/$IUU_BIN"
(cd "$IUU/tree" && tar -czf "$IUU/with.tar.gz" "$IUU_BIN")
(cd "$IUU/bare" && tar -czf "$IUU/without.tar.gz" "$IUU_BIN")
# iuu_run SETUP TARBALL AUTO [RELEASE]: SETUP (a shell snippet) prepares the
# installation in $INSTALL_DIR; prints the status, the veto, the updater's
# first comment line and current's target (relative to the installation).
iuu_run() {
  (
    rm -rf "$IUU/inst" "$IUU/work"
    mkdir -p "$IUU/inst" "$IUU/work"
    INSTALL_DIR="$IUU/inst"
    CONFIG_DIR="$IUU/cfg"
    WORK_DIR="$IUU/work"
    BINARY_NAME=$IUU_BIN
    AGENT_RELEASE_VERSION=${4:-}
    # shellcheck source=/dev/null
    . "$IUU/fns.sh"
    eval "$1"
    rc=0
    install_user_updater_files "$2" "$3" > "$IUU/out" 2>&1 || rc=$?
    printf '%s|%s|%s|%s' "$rc" "$(sed -n 's/^enabled=//p' "$INSTALL_DIR/updater.conf" 2> /dev/null)" \
      "$(sed -n 2p "$INSTALL_DIR/fivenines_updater.sh" 2> /dev/null)" \
      "$(readlink "$INSTALL_DIR/current" 2> /dev/null | sed "s|^$INSTALL_DIR/||")"
  )
}
check "a new installation: the updater installed, on by default" \
  "$(iuu_run : "$IUU/with.tar.gz" 1)" "0|1|# the release updater|"
check "--no-auto-update: installed, off" \
  "$(iuu_run : "$IUU/with.tar.gz" 0)" "0|0|# the release updater|"
# shellcheck disable=SC2016 # expanded by iuu_run's eval
check "an operator's enabled=0 is kept by a plain update" \
  "$(iuu_run 'printf "enabled=0\n" > "$INSTALL_DIR/updater.conf"' "$IUU/with.tar.gz" 1)" "0|0|# the release updater|"
# shellcheck disable=SC2016 # expanded by iuu_run's eval
check "--no-auto-update turns an enabled updater off" \
  "$(iuu_run 'printf "enabled=1\n" > "$INSTALL_DIR/updater.conf"' "$IUU/with.tar.gz" 0)" "0|0|# the release updater|"
# shellcheck disable=SC2016 # expanded by iuu_run's eval
check "an installation of the layout before the updater: current points at its tree" \
  "$(iuu_run 'mkdir -p "$INSTALL_DIR/$BINARY_NAME" && : > "$INSTALL_DIR/$BINARY_NAME/$BINARY_NAME"' "$IUU/with.tar.gz" 1)" \
  "0|1|# the release updater|$IUU_BIN/$IUU_BIN"
check "a tarball without the updater: rc 2, nothing but the veto written" \
  "$(iuu_run : "$IUU/without.tar.gz" 1)" "2|1||"
# shellcheck disable=SC2016 # expanded by iuu_run's eval
check "a veto that is a link: rc 2, the link left" \
  "$(iuu_run 'ln -s /dev/null "$INSTALL_DIR/updater.conf"' "$IUU/with.tar.gz" 0)|$(readlink "$IUU/inst/updater.conf")" "2||||/dev/null"
# shellcheck disable=SC2016 # expanded by iuu_run's eval
check "a veto that is a dangling link: rc 2, the link left, nothing written" \
  "$(iuu_run 'ln -s "$IUU/nowhere" "$INSTALL_DIR/updater.conf"' "$IUU/with.tar.gz" 0)|$(readlink "$IUU/inst/updater.conf")|$(ls "$IUU/nowhere" 2>/dev/null)" "2||||$IUU/nowhere|"
# shellcheck disable=SC2016 # expanded by iuu_run's eval
check "--no-auto-update keeps the server the veto's file names" \
  "$(iuu_run 'printf "enabled=1\nserver=https://mon.example\n" > "$INSTALL_DIR/updater.conf"' "$IUU/with.tar.gz" 0)|$(sed -n 's/^server=//p' "$IUU/inst/updater.conf")" "0|0|# the release updater||https://mon.example"
# shellcheck disable=SC2016 # expanded by iuu_run's eval
check "a directory at current: rc 2, nothing installed" \
  "$(iuu_run 'mkdir "$INSTALL_DIR/current"' "$IUU/with.tar.gz" 1)" "2|1||"
# shellcheck disable=SC2016 # expanded by iuu_run's eval
check "a link at releases: rc 2, nothing installed" \
  "$(iuu_run 'ln -s /tmp "$INSTALL_DIR/releases"' "$IUU/with.tar.gz" 1)" "2|1||"
# shellcheck disable=SC2016 # expanded by iuu_run's eval
check "a releases directory the updater did not make (no marker): rc 2, nothing installed" \
  "$(iuu_run 'mkdir "$INSTALL_DIR/releases"' "$IUU/with.tar.gz" 1)" "2|1||"
# shellcheck disable=SC2016 # expanded by iuu_run's eval
check "an updater directory the updater did not make (no marker): rc 2, nothing installed" \
  "$(iuu_run 'mkdir "$INSTALL_DIR/updater"' "$IUU/with.tar.gz" 1)" "2|1||"
# shellcheck disable=SC2016 # expanded by iuu_run's eval
check "directories the updater made (their marker): installed" \
  "$(iuu_run 'mkdir "$INSTALL_DIR/releases" "$INSTALL_DIR/updater"; : > "$INSTALL_DIR/releases/.fivenines-updater"; : > "$INSTALL_DIR/updater/.fivenines-updater"' "$IUU/with.tar.gz" 1)" "0|1|# the release updater|"
# shellcheck disable=SC2016 # expanded by iuu_run's eval
check "an install directory with a quote: rc 2" \
  "$(iuu_run 'INSTALL_DIR="$IUU/inst/a\"b"; mkdir -p "$INSTALL_DIR"' "$IUU/with.tar.gz" 1 | cut -d'|' -f1)" "2"
# shellcheck disable=SC2016 # expanded by iuu_run's eval
check "an active updater newer than the release is kept" \
  "$(iuu_run 'printf "#!/bin/sh\n# the active updater\n" > "$INSTALL_DIR/fivenines_updater.sh"; mkdir "$INSTALL_DIR/updater"; : > "$INSTALL_DIR/updater/.fivenines-updater"; printf "version=1.30.0\n" > "$INSTALL_DIR/updater/updater_version"' "$IUU/with.tar.gz" 1 1.29.0)" \
  "0|1|# the active updater|"
# shellcheck disable=SC2016 # expanded by iuu_run's eval
check "an active updater older than the release is replaced" \
  "$(iuu_run 'printf "#!/bin/sh\n# the active updater\n" > "$INSTALL_DIR/fivenines_updater.sh"; mkdir "$INSTALL_DIR/updater"; : > "$INSTALL_DIR/updater/.fivenines-updater"; printf "version=1.30.0\n" > "$INSTALL_DIR/updater/updater_version"' "$IUU/with.tar.gz" 1 1.31.0)" \
  "0|1|# the release updater|"
# The replaced updater comes back when the updater does not install the release.
IUU_RESTORE=$(
  rm -rf "$IUU/inst" "$IUU/work"
  mkdir -p "$IUU/inst" "$IUU/work"
  INSTALL_DIR="$IUU/inst"
  CONFIG_DIR="$IUU/cfg"
  WORK_DIR="$IUU/work"
  BINARY_NAME=$IUU_BIN
  AGENT_RELEASE_VERSION=""
  # shellcheck source=/dev/null
  . "$IUU/fns.sh"
  printf '#!/bin/sh\n# the active updater\n' > "$INSTALL_DIR/fivenines_updater.sh"
  install_user_updater_files "$IUU/with.tar.gz" 1 > /dev/null 2>&1
  restore_user_updater_files
  sed -n 2p "$INSTALL_DIR/fivenines_updater.sh"
)
check "restore_user_updater_files puts the replaced updater back" "$IUU_RESTORE" "# the active updater"
# updater_left_work: after a failed run, the updater it installed stays
# when the run left a transaction open or moved current.
# Value: protects=an installer whose updater run died mid-switch keeps the updater that must reconcile its journal;
#   fails_when=the installer puts the previous updater back over an open transaction, or keeps the new one after a clean failure;
#   why_new=the pass-2 review of step 4; seam=the function extracted, journals written here; no_claim=the installer flow (ci/test-updater-user.sh)
ulw() {
  (
    rm -rf "$IUU/inst"
    mkdir -p "$IUU/inst/updater"
    INSTALL_DIR="$IUU/inst"
    # shellcheck source=/dev/null
    . "$IUU/fns.sh"
    ln -s "$IUU/inst/releases/a/bin" "$INSTALL_DIR/current"
    if [ -n "$1" ]; then
      printf '%b' "$1" > "$INSTALL_DIR/updater/journal"
    fi
    updater_left_work "${2:-$IUU/inst/releases/a/bin}"
    echo "$?"
  )
}
check "updater_left_work: no journal, current unchanged: nothing left" "$(ulw '')" "1"
check "updater_left_work: closed: nothing left" "$(ulw 'phase=closed\n')" "1"
check "updater_left_work: a phase still open: left" "$(ulw 'phase=switching\nfinished=0\n')" "0"
check "updater_left_work: committed, not finished: left" "$(ulw 'phase=committed\nfinished=0\n')" "0"
check "updater_left_work: rolled back and finished: nothing left" "$(ulw 'phase=rolled_back\nfinished=1\n')" "1"
check "updater_left_work: current moved: left" "$(ulw 'phase=closed\n' "$IUU/inst/releases/b/bin")" "0"
# Read as the agent's user_journal_open reads it: past 4096 bytes or not
# ASCII it is open; a NUL stays a character; \r and \f end a line.
check "updater_left_work: over 4096 bytes: left" "$(ulw "phase=closed\\n$(printf '%04100d' 0)\\n")" "0"
check "updater_left_work: a byte past ASCII: left" "$(ulw 'phase=rolled_back\nfinished=1\nreason=\0351\n')" "0"
check "updater_left_work: finished=1 followed by a NUL: left" "$(ulw 'phase=committed\nfinished=1\0000\n')" "0"
check "updater_left_work: a NUL in another line: nothing left" "$(ulw 'reason=a\0000b\nphase=committed\nfinished=1\n')" "1"
check "updater_left_work: a NUL never ends a line" "$(ulw 'phase=committed\nreason=a\0000finished=1\nfinished=0\n')" "0"
check "updater_left_work: a carriage return ends a line" "$(ulw 'phase=committed\rfinished=1\n')" "1"
check "updater_left_work: a form feed ends a line" "$(ulw 'phase=committed\ffinished=0\n')" "0"

# Where the installers run it: the lock before anything of the installation
# changes, the token only once the release verified, start.sh before the
# updater reads it.
# The $ are the scripts' own text.
# shellcheck disable=SC2016
check "fivenines_setup_user.sh: lock, verification, token, start.sh, then the updater (main flow)" \
  "$(in_order "$ROOT/fivenines_setup_user.sh" '# Main execution' 'acquire_user_lock' 'download_agent' '    save_token "$TOKEN"' 'create_run_script' 'install_agent_files' '    check_agent_runs' '    take_over_system_install')" "yes"
# shellcheck disable=SC2016
check "fivenines_update_user.sh: verification, then the lock, then the updater, start.sh before its run" \
  "$(in_order "$ROOT/fivenines_update_user.sh" 'if ! verify_agent_tarball "$TARBALL_PATH"' 'if ! refuse_older_release' 'acquire_user_lock' 'install_user_updater_files "$TARBALL_PATH" "$AUTO_UPDATE"' '    write_start_script ||' '    if ! run_user_updater "$TARBALL_PATH"')" "yes"
# Only the exact word is an option: a token that is not it stays the token.
# The $ are the scripts' own text.
# shellcheck disable=SC2016
check "--no-auto-update is an option word of both user installers, never the token" \
  "$(grep -c '^        --no-auto-update) AUTO_UPDATE=0 ;;$' "$ROOT/fivenines_setup_user.sh" "$ROOT/fivenines_update_user.sh" | tr '\n' ' ')" \
  "$ROOT/fivenines_setup_user.sh:1 $ROOT/fivenines_update_user.sh:1 "

# ci/test-updater-real.sh runs a copy whose loop sleeps 5 seconds and does not
# wait after a boot: the shipped one is held here.
# The $ is the script's own text.
# shellcheck disable=SC2016
check "fivenines_updater.sh: the OpenRC loop ships with 60 seconds between two looks" \
  "$(grep 'LOOP_SLEEP' "$ROOT/fivenines_updater.sh" | sed 's/^ *//' | tr '\n' '|')" 'LOOP_SLEEP=60|sleep "$LOOP_SLEEP"|'
check "fivenines_updater.sh: its first run after a boot waits as long as the systemd timer's" \
  "$(grep '^LOOP_BOOT_WAIT=' "$ROOT/fivenines_updater.sh") $(grep '^OnBootSec=' "$ROOT/fivenines-agent-updater.timer")" "LOOP_BOOT_WAIT=300 OnBootSec=5min"
echo ""
echo "== the SELinux modules are unloaded whatever is loaded (#481) =="
# remove_selinux_modules against a stand-in for semodule: a store of
# "priority name", one transaction per call, refused when a module left in it
# needs a removed one, as the real one is ("Failed to resolve
# typeattributeset statement"). The real semodule runs in
# ci/test-selinux-vm.sh, Test 6.
SEMOD="$WORK/semod"
export SEMOD
mkdir -p "$SEMOD/bin"
cat > "$SEMOD/bin/semodule" <<'EOF'
#!/bin/sh
store="$SEMOD/store"
case "$1" in
  --list-modules=full)
    [ ! -f "$SEMOD/busy" ] || { echo "semodule: store is locked" >&2; exit 1; }
    sed 's/$/       pp  /' "$store"; exit 0 ;;
esac
echo "$*" >> "$SEMOD/calls"
[ ! -f "$SEMOD/mute" ] || exit 42
if [ -f "$SEMOD/single" ]; then case "$*" in *-r*-r*) exit 1 ;; esac; fi
priority=400
cp "$store" "$store.new"
while [ "$#" -gt 0 ]; do
  case "$1" in
    -X) priority=$2 ;;
    -r)
      grep -qx "$priority $2" "$store.new" || { echo "Unable to remove module $2 at priority $priority."; exit 1; }
      grep -vx "$priority $2" "$store.new" > "$store.tmp"; mv "$store.tmp" "$store.new" ;;
    *) exit 1 ;;
  esac
  shift 2
done
if ! grep -q ' fivenines_agent$' "$store.new" && grep -E ' (fivenines_agent_|operator)' "$store.new" > "$SEMOD/needs"; then
  echo "Failed to resolve typeattributeset statement at $(sed 's/ .*//; q' "$SEMOD/needs")"
  echo "semodule:  Failed!"
  exit 1
fi
mv "$store.new" "$store"
EOF
chmod 755 "$SEMOD/bin/semodule"
sed -n '/^remove_selinux_modules()/,/^}/p' "$ROOT/fivenines_uninstall.sh" > "$SEMOD/fn.sh"

# unload MODULE...: what is left, how many removals ran, and what was said,
# under the set -e the installers run with.
# shellcheck disable=SC2031
unload() {
  printf '%s\n' "$@" | sed '/^$/d' > "$SEMOD/store"
  : > "$SEMOD/calls"
  PATH="$SEMOD/bin:$PATH" sh -ec '. "$1"; remove_selinux_modules; echo "exit 0"' sh "$SEMOD/fn.sh" > "$SEMOD/out" 2>&1 \
    || echo "exit $?" >> "$SEMOD/out"
  printf '%s|%s|%s' "$(tr '\n' ',' < "$SEMOD/store")" "$(grep -c . "$SEMOD/calls")" "$(tr '\n' ',' < "$SEMOD/out")"
}
check "all three modules go in one transaction, without a word" \
  "$(unload "400 fivenines_agent" "400 fivenines_agent_docker" "400 fivenines_agent_libvirt")" "|1|exit 0,"
check "the main module and one optional go" \
  "$(unload "400 fivenines_agent" "400 fivenines_agent_libvirt" "400 other")" "400 other,|1|exit 0,"
check "the main module alone goes" "$(unload "400 fivenines_agent")" "|1|exit 0,"
check "no module loaded: nothing is run nor said" "$(unload "400 other" "400 fivenines_agent_mine")" \
  "400 other,400 fivenines_agent_mine,|0|exit 0,"
check "modules at two priorities go in the same transaction" \
  "$(unload "100 fivenines_agent_docker" "400 fivenines_agent" "100 fivenines_agent" "400 fivenines_agent_libvirt")" "|1|exit 0,"
check "the administrator's own module at another priority stays, without a word" \
  "$(unload "400 fivenines_agent" "400 fivenines_agent_docker" "500 fivenines_agent" "500 fivenines_agent_docker")" \
  "500 fivenines_agent,500 fivenines_agent_docker,|1|exit 0,"
check "a module something else needs stays, said with semodule's reason, the others go" \
  "$(unload "400 fivenines_agent" "400 fivenines_agent_docker" "400 operator")" \
  "400 fivenines_agent,400 operator,|3|WARNING: the SELinux module fivenines_agent could not be removed (semodule -X 400 -r fivenines_agent):,  Failed to resolve typeattributeset statement at 400,  semodule:  Failed!,exit 0,"
: > "$SEMOD/busy"
check "a listing that fails removes nothing, and says so" \
  "$(unload "100 fivenines_agent" "400 fivenines_agent")" \
  "100 fivenines_agent,400 fivenines_agent,|0|WARNING: the SELinux modules could not be listed, so none was removed (semodule --list-modules=full):,  semodule: store is locked,exit 0,"
rm -f "$SEMOD/busy"
: > "$SEMOD/single"
check "one by one, the optional modules go before the main one" \
  "$(unload "400 fivenines_agent" "400 fivenines_agent_docker" "400 fivenines_agent_libvirt")" "|4|exit 0,"
rm -f "$SEMOD/single"
: > "$SEMOD/mute"
check "a semodule that fails without a word has its exit status said" \
  "$(unload "400 fivenines_agent")" \
  "400 fivenines_agent,|2|WARNING: the SELinux module fivenines_agent could not be removed (semodule -X 400 -r fivenines_agent):,  exit status 42,exit 0,"
rm -f "$SEMOD/mute"
check "the setup and the uninstaller remove a module nowhere else" \
  "$(grep -c 'semodule .*-r ' "$ROOT/fivenines_setup.sh")|$(grep -c 'semodule .*-r ' "$ROOT/fivenines_uninstall.sh")|$(grep -c '^ *remove_selinux_modules$' "$ROOT/fivenines_setup.sh")|$(grep -c '^ *remove_selinux_modules$' "$ROOT/fivenines_uninstall.sh")" "0|0|1|1"
echo ""
echo "== no check is left out in silence =="
check_groups | awk '{ for (i = 0; i < $2; i++) print $1 }' > "$WORK/groups.whole"
check "groups that ran whole are not mentioned" "$(groups_short "$WORK/groups.whole")" ""
grep -vx stand-in "$WORK/groups.whole" > "$WORK/groups.part"
echo not-root >> "$WORK/groups.part"
echo no-such-group >> "$WORK/groups.part"
check "a group that did not run, one with a check too many and an unknown one are" \
  "$(groups_short "$WORK/groups.part" | cut -d' ' -f1-4 | tr '\n' '|')" \
  "LEFT OUT: $(grep -cx stand-in "$WORK/groups.whole") of|MISCOUNTED: check_groups says $(grep -cx not-root "$WORK/groups.whole")|MISCOUNTED: check_groups has no|"
check "a record that cannot be read is no whole record" \
  "$(groups_short "$WORK/no-such-record" 2> /dev/null | grep -c 'cannot be read')" "1"
_short=$(groups_short "$WORK/groups")
[ -z "$_short" ] || printf '%s\n' "$_short"
case "${CI:+CI }$_short" in
  *MISCOUNTED:*)
    echo "Checks were added to a group (GROUP=...) or removed from one, by this branch or by main: change its number in check_groups, at the top of this script."
    check "check_groups has each group's number of checks" "wrong" "right"
    ;;
  "CI "?*) check "every check runs in CI" "some left out" "none left out" ;;
esac
echo ""
echo "PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
