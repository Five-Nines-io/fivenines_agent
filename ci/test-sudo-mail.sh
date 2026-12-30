#!/bin/sh
# Real-sudo check that the capability probes do not make sudo mail root.
#
# Debian and Ubuntu ship `Defaults mail_badpass`: every `sudo -n` that sudo
# refuses for a user it knows mails root a "SECURITY information" message. The
# probes repeated each refused call every one to five minutes, up to ~1150
# mails a day per command. The fix (fivenines_agent/sudo_refusals.py) asks
# whether the account may use sudo without a password at all (`sudo -n -v`,
# or `sudo -n -l` for an admin-group member), then `sudo -n -l <command>`
# before running a command, and keeps every refusal, across restarts, until
# the sudo policy changes. What each question costs in mail is sudo
# behaviour, so this checks it against the real sudo of each image (and
# prints the per-question table the choice of question rests on).
#
# Each case runs the agent's own sudo_refusals.run_checked (it imports only the
# standard library, so the image's python3 runs it) as an unprivileged user,
# with a sendmail stub that keeps every mail, and checks:
#   - the premise, where the stock sudoers sets mail_badpass: a refused bare
#     `sudo -n` does mail root, for the README's user (a NOPASSWD rule for
#     smartctl only) and for a member of the admin group;
#   - the README's user: five probes each of smartctl (allowed), fail2ban-client
#     and nvme (no rule) mail nothing, and smartctl still runs every time;
#   - an account sudoers does not know (the default install): every probe is
#     refused and nothing mails;
#   - a member of the admin group with a NOPASSWD rule for smartctl (the
#     README's user installation): smartctl runs, the others are refused, and
#     nothing mails;
#   - root: every tool runs (sudo never authenticates it) and nothing mails;
#   - the admin-group member, whose rules all need a password: two agent runs
#     (a restart) of five probes each of three commands are refused and mail
#     nothing on sudo >= 1.9.16p1 and sudo-rs, at most once on an older sudo
#     (its refused `sudo -n -l` mails, and nothing else asks).
#
# Needs docker. Usage: sh ci/test-sudo-mail.sh [N/M]
# N/M runs the Nth of M parts of the images below, dealt one after the other,
# so that the M parts together always run them all.

set -u

PART="${1:-1/1}"
if ! printf '%s\n' "$PART" | grep -Eq '^[1-9]/[1-9]$' || [ "${PART%/*}" -gt "${PART#*/}" ]; then
  echo "usage: $0 [N/M]" >&2
  exit 2
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

cat > "$WORK/probe.py" <<'EOF'
"""Five run_checked calls per command, as five probes would make them."""
import sys

sys.path.insert(0, "/src")
from fivenines_agent import sudo_refusals  # noqa: E402

ARGVS = {
    "smartctl": ["smartctl", "--version"],
    "fail2ban-client": ["fail2ban-client", "status"],
    "nvme": ["nvme", "version"],
}
failed = False
for spec in sys.argv[1:]:
    name, want = spec.split("=", 1)
    got = []
    reason = None
    for _ in range(5):
        result, refusal = sudo_refusals.run_checked(ARGVS[name], timeout=20)
        if refusal is not None:
            got.append("refused")
            reason = refusal
        else:
            got.append("ran" if result.returncode == 0 else "failed")
    ok = got == [want] * 5
    failed = failed or not ok
    print("    %s %s: %s (want %s) %s" % ("ok  " if ok else "FAIL", name, got, want, reason or ""))
sys.exit(1 if failed else 0)
EOF

cat > "$WORK/case.sh" <<'EOF'
set -u
flavor=$1
fail=0

# Each step that downloads says its seconds, in the log whatever the caller
# does with its output: a slow run then names its cause.
exec 3>&1
timed() {
  label=$1
  shift
  began=$(date +%s)
  "$@"
  timed_rc=$?
  echo "  $(($(date +%s) - began))s $label" >&3
  return "$timed_rc"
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

# apt waits for a slow mirror as long as it answers: past a minute (a few
# seconds as a rule) the download starts again, on what may be another server,
# then at apt's own pace. For downloads alone: nothing a check decides on goes
# through here.
patient_apt() {
  timeout -k 10 60 apt-get "$@" || apt-get "$@"
}

. /etc/os-release
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  # Debian 11's LTS ended in 2026-08: its security suite's packages left
  # deb.debian.org's pool for archive.debian.org (deb.debian.org answers 404
  # for them, with the suite's index still listing them).
  if [ "${VERSION_CODENAME:-}" = bullseye ]; then
    sed -i 's|deb.debian.org/debian-security|archive.debian.org/debian-security|' \
      /etc/apt/sources.list /etc/apt/sources.list.d/* 2>/dev/null
  fi
  timed "apt-get update" patient_apt update -qq >/dev/null
  pkg=sudo
  [ "$flavor" = sudo-rs ] && pkg=sudo-rs
  timed "apt-get install, the download" \
    patient_apt install -y -qq --download-only "$pkg" python3 >/dev/null || exit 2
  timed "apt-get install" apt-get install -y -qq "$pkg" python3 >/dev/null || exit 2
else
  # Rocky 8's python3 is 3.6, which the agent's modules do not run on;
  # python39 takes /usr/bin/python3. findutils (absent from rockylinux:8's
  # image, present on any real host) is what lets the installer check who can
  # change a tool: without it, it rightly grants nothing. The others are in
  # every image so far, named in case one drops them.
  python=python3
  [ "$ID:${VERSION_ID%%.*}" = rocky:8 ] && python=python39
  timed "dnf install" \
    dnf_install sudo "$python" findutils gawk shadow-utils util-linux >/dev/null || exit 2
  # fail2ban is in EPEL on Rocky: its repositories say where it installs.
  if [ "$ID" = rocky ]; then
    timed "dnf install epel-release" dnf_install epel-release >/dev/null 2>&1 || echo "  info EPEL could not be enabled"
  fi
fi
python3 --version 2>&1 | sed 's/^/  /'

# Where this image's own package installs each tool (mdadm is /sbin/mdadm on
# Debian before trixie and on Ubuntu up to 24.04, /usr/sbin/mdadm elsewhere;
# Fedora 42 moved /usr/sbin into /usr/bin), read from the package itself and
# never installed: the stubs below go there, so the installer finds each one
# through this sudo's secure_path as it would find the real tool.
tool_packages() {
  case $1 in
    smartctl) echo smartmontools ;;
    nvme) echo nvme-cli ;;
    mdadm) echo mdadm ;;
    # On Fedora and EPEL, fail2ban is a metapackage: the client is in
    # fail2ban-server.
    fail2ban-client) echo fail2ban fail2ban-server ;;
    wg) echo wireguard-tools ;;
  esac
}

# dnf is asked once for the files of every package, so a slow server is waited
# for once and not at each tool. Each try has a limit of its own: the first
# leaves a mirror under 1 MB/s for the next one, the second takes whatever
# there is, and what a stopped try printed is dropped. With no answer the tests
# go on, and each tool below says that its path was not read from the package.
# What dnf complains of is always printed: it can leave a repository out and
# still end well.
# The answer names no package; no two of these install a tool of the same name.
if ! command -v apt-get >/dev/null 2>&1; then
  packages=$(for tool in smartctl nvme mdadm fail2ban-client wg; do tool_packages "$tool"; done)
  began=$(date +%s)
  # A word for each package. 80 seconds, and 10 more for a dnf that ignores TERM.
  # shellcheck disable=SC2086
  dnf_files=$(timeout -k 10 80 dnf --setopt=timeout=10 --setopt=minrate=1000k \
      repoquery -q -l $packages 2>/tmp/repoquery.1) \
    || dnf_files=$(timeout -k 10 80 dnf repoquery -q -l $packages 2>/tmp/repoquery.2) \
    || {
      dnf_files=
      echo "  info dnf could not list the files of the packages, in two tries of 90s at most"
    }
  cat /tmp/repoquery.1 /tmp/repoquery.2 2>/dev/null | tail -5 | sed 's/^/    dnf: /'
  echo "  $(($(date +%s) - began))s to read the packages' files"
fi

package_files() {
  if command -v apt-get >/dev/null 2>&1; then
    debs=$(mktemp -d)
    chmod 755 "$debs"
    (cd "$debs" && patient_apt download -qq "$1" >/dev/null 2>&1) || return 1
    # Regular files only: field 6 of dpkg-deb -c is the path, as ./usr/...
    dpkg-deb -c "$debs"/*.deb | awk '/^-/ { sub(/^\./, "", $6); print $6 }'
    rm -rf "$debs"
  else
    printf '%s\n' "$dnf_files"
  fi
}
tool_path() {
  pkg=$(tool_packages "$1")
  case $1 in
    fail2ban-client | wg) fallback=/usr/bin/$1 ;;
    *) fallback=/usr/sbin/$1 ;;
  esac
  found=$(for p in $pkg; do package_files "$p"; done | grep -E "^/(usr/)?s?bin/$1\$" | sort -u)
  if [ "$(printf '%s\n' "$found" | grep -c .)" = 1 ]; then
    echo "  $1: $found (from $pkg)" >&2
    printf '%s' "$found"
  else
    echo "  info $1: $pkg give '$(printf '%s' "$found" | tr '\n' ' ')' here, so the stub goes to $fallback, which is not read from the package" >&2
    printf '%s' "$fallback"
  fi
}
SMARTCTL=$(timed "find smartctl" tool_path smartctl)
NVME=$(timed "find nvme" tool_path nvme)
MDADM=$(timed "find mdadm" tool_path mdadm)
F2B=$(timed "find fail2ban-client" tool_path fail2ban-client)
WG=$(timed "find wg" tool_path wg)
if [ "$flavor" = sudo-rs ] && ! sudo --version 2>&1 | grep -qi 'sudo-rs'; then
  for candidate in /usr/bin/sudo-rs /usr/lib/cargo/bin/sudo; do
    if [ -x "$candidate" ]; then
      ln -sf "$candidate" /usr/local/bin/sudo
      break
    fi
  done
fi
mkdir -p /etc/sudoers.d
if [ ! -f /etc/sudoers ]; then
  printf 'root ALL=(ALL:ALL) ALL\n%%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n' > /etc/sudoers
  chmod 440 /etc/sudoers
fi
# The mode sudo installs it with (ubuntu:26.04's sudo-rs image has 0644,
# which visudo -c refuses).
chmod 440 /etc/sudoers
echo "  $(sudo --version 2>&1 | head -1)"

# Every mail sudo sends lands in /var/tmp/mails.
mkdir -p /var/tmp/mails
chmod 1777 /var/tmp/mails
# The $(...) is the stub's own, run for each mail.
# shellcheck disable=SC2016
printf '#!/bin/sh\ncat > "$(mktemp /var/tmp/mails/mail.XXXXXX)"\n' > /usr/sbin/sendmail
chmod 755 /usr/sbin/sendmail
mails() { sleep 2; find /var/tmp/mails -type f | wc -l | tr -d ' '; }
clear_mails() { find /var/tmp/mails -type f -exec rm -f {} +; }

for tool in "$SMARTCTL" "$F2B" "$NVME"; do
  mkdir -p "${tool%/*}"
  printf '#!/bin/sh\necho "%s 1.0"\n' "${tool##*/}" > "$tool"
  chmod 755 "$tool"
done

# The README's user: one NOPASSWD rule, none for the other tools.
useradd -m fivenines
echo "fivenines ALL=(ALL) NOPASSWD: $SMARTCTL" > /etc/sudoers.d/fivenines
chmod 440 /etc/sudoers.d/fivenines
# A member of the admin group, whose rules all need a password.
admin_group=sudo
getent group sudo >/dev/null 2>&1 || admin_group=wheel
useradd -m -G "$admin_group" admin
echo 'admin:Fivenines-ci-1' | chpasswd
# An account sudoers does not know: the default system install.
useradd -m norule
# The README's user installation: an admin-group member with a NOPASSWD rule.
useradd -m -G "$admin_group" alice
echo 'alice:Fivenines-ci-2' | chpasswd
echo "alice ALL=(ALL) NOPASSWD: $SMARTCTL" > /etc/sudoers.d/alice
chmod 440 /etc/sudoers.d/alice
# Each one's config dir, where the agent keeps the refusals across restarts.
for user in fivenines admin norule alice root; do
  mkdir -m 700 "/var/tmp/cfg-$user"
  chown "$user" "/var/tmp/cfg-$user"
done

badpass=0
if [ "$flavor" = sudo ] && grep -Eq '^[[:space:]]*Defaults[[:space:]]+mail_badpass' /etc/sudoers; then
  badpass=1
fi
echo "  stock mail_badpass: $badpass"

# Mails a refused bare `sudo -n -l` may cost: none since 1.9.16p1, nor ever
# under sudo-rs; one (the refusal is then kept) on an older sudo.
gate_mails=0
if [ "$badpass" = 1 ]; then
  version=$(sudo -V 2>/dev/null | sed -n 's/^Sudo version //p' | head -1)
  [ "$(printf '%s\n%s\n' 1.9.16p1 "$version" | sort -V | head -1)" = 1.9.16p1 ] || gate_mails=1
fi

as() {
  user=$1; shift
  runuser -u "$user" -- env PYTHONDONTWRITEBYTECODE=1 CONFIG_DIR="/var/tmp/cfg-$user" "$@"
}

# What each question to sudo costs in mail, per account, each asked once on
# its own (informational: the probes' design rests on this table).
for user in fivenines norule alice admin; do
  costs=""
  for question in "run" "list" "check" "validate"; do
    case $question in
      run) set -- "$F2B" status ;;
      list) set -- -l ;;
      check) set -- -l "$F2B" status ;;
      validate) set -- -v ;;
    esac
    as "$user" sudo -n "$@" >/dev/null 2>&1
    rc=$?
    costs="$costs $question=$(mails)/rc$rc"
    clear_mails
  done
  echo "    info mails per question, $user:$costs"
done

if [ "$badpass" = 1 ]; then
  as fivenines sudo -n "$F2B" status >/dev/null 2>&1
  n=$(mails); clear_mails
  if [ "$n" -ge 1 ]; then echo "    ok   premise: a refused sudo -n mails root ($n)"
  else echo "    FAIL premise: a refused sudo -n mailed nothing"; fail=1; fi
  as admin sudo -n "$SMARTCTL" --version >/dev/null 2>&1
  n=$(mails); clear_mails
  if [ "$n" -ge 1 ]; then echo "    ok   premise: an admin-group sudo -n mails root ($n)"
  else echo "    FAIL premise: an admin-group sudo -n mailed nothing"; fail=1; fi
fi

as fivenines python3 /work/probe.py smartctl=ran fail2ban-client=refused nvme=refused || fail=1
n=$(mails); clear_mails
if [ "$n" -eq 0 ]; then echo "    ok   README user: 15 probes, no mail"
else echo "    FAIL README user: 15 probes, $n mails"; fail=1; fi

as norule python3 /work/probe.py smartctl=refused fail2ban-client=refused nvme=refused || fail=1
n=$(mails); clear_mails
if [ "$n" -eq 0 ]; then echo "    ok   no-rule user: 15 probes, no mail"
else echo "    FAIL no-rule user: 15 probes, $n mails"; fail=1; fi

as root python3 /work/probe.py smartctl=ran fail2ban-client=ran nvme=ran || fail=1
n=$(mails); clear_mails
if [ "$n" -eq 0 ]; then echo "    ok   root: 15 probes, no mail"
else echo "    FAIL root: 15 probes, $n mails"; fail=1; fi

as alice python3 /work/probe.py smartctl=ran fail2ban-client=refused nvme=refused || fail=1
n=$(mails); clear_mails
if [ "$n" -eq 0 ]; then echo "    ok   admin-group user with a NOPASSWD rule: 15 probes, no mail"
else echo "    FAIL admin-group user with a NOPASSWD rule: 15 probes, $n mails"; fail=1; fi

as admin python3 /work/probe.py smartctl=refused fail2ban-client=refused nvme=refused || fail=1
as admin python3 /work/probe.py smartctl=refused fail2ban-client=refused nvme=refused || fail=1
n=$(mails); clear_mails
if [ "$n" -le "$gate_mails" ]; then echo "    ok   admin-group user: 2 runs of 15 probes, $n mail(s) (at most $gate_mails)"
else echo "    FAIL admin-group user: 2 runs of 15 probes, $n mails (at most $gate_mails)"; fail=1; fi

# --with-sudoers: write_sudoers_rules (fivenines_common.sh) against this
# image's real visudo and sudo. What it writes must parse, run exactly the
# commands it names for the fivenines account, and nothing else; a file it
# did not write must be left alone.
for tool in "$SMARTCTL" "$NVME" "$F2B" "$MDADM" "$WG"; do
  mkdir -p "${tool%/*}"
  printf '#!/bin/sh\necho "%s $*"\n' "${tool##*/}" > "$tool"
  chmod 755 "$tool"
done
# as fivenines, sudo -n ARGV: prints what the tool printed (its name and
# arguments), or nothing when sudo refused. stderr is kept for the message:
# sudo can warn there and still run the command.
sudo_as_fivenines() {
  # The argv is deliberately word-split into the command and its arguments.
  # shellcheck disable=SC2086
  as fivenines sudo -n $1 2>/tmp/sudo.err
}
if [ "$flavor" = sudo-rs ] && ! command -v visudo >/dev/null 2>&1; then
  for candidate in /usr/bin/visudo-rs /usr/lib/cargo/bin/visudo; do
    if [ -x "$candidate" ]; then
      ln -sf "$candidate" /usr/local/bin/visudo
      break
    fi
  done
fi
# write_sudoers_rules reads the md arrays and NVMe controllers from a fake
# /proc/mdstat and /sys/class/nvme: the container has none, and their exact
# entries are what sudo-rs (no [0-9] class) runs.
mkdir -p /tmp/fake-nvme/nvme0 /tmp/fake-nvme/nvme12
printf '%s\n' 'Personalities : [raid1]' 'md0 : active raid1 sdb1[1] sda1[0]' \
  'md127 : active raid1 sdd1[1] sdc1[0]' 'unused devices: <none>' > /tmp/fake-mdstat
sed 's|/proc/mdstat|/tmp/fake-mdstat|g; s|/sys/class/nvme|/tmp/fake-nvme|g' \
  /src/fivenines_common.sh > /tmp/fivenines_common.sh
with_sudoers() {
  (
    . /tmp/fivenines_common.sh
    WORK_DIR=$(mktemp -d)
    write_sudoers_rules
  ) > /tmp/with-sudoers.out 2>&1
}
operator_rule=$(cat /etc/sudoers.d/fivenines)
with_sudoers
rc=$?
if [ "$rc" -ne 0 ] && [ "$(cat /etc/sudoers.d/fivenines)" = "$operator_rule" ] \
  && grep -q 'was not written by this installer' /tmp/with-sudoers.out; then
  echo "    ok   --with-sudoers leaves an operator's /etc/sudoers.d/fivenines alone"
elif [ "$rc" -ne 0 ] && [ "$flavor" = sudo-rs ] && grep -q 'no visudo' /tmp/with-sudoers.out \
  && [ "$(cat /etc/sudoers.d/fivenines)" = "$operator_rule" ]; then
  echo "    info --with-sudoers: sudo-rs here has no visudo, so the operator's file is not even looked at"
else
  echo "    FAIL --with-sudoers and an operator's /etc/sudoers.d/fivenines (rc $rc)"; cat /tmp/with-sudoers.out; fail=1
fi
rm -f /etc/sudoers.d/fivenines
with_sudoers
rc=$?
sed 's/^/      | /' /tmp/with-sudoers.out
if [ "$rc" -ne 0 ] && [ "$flavor" = sudo-rs ] && grep -q 'no visudo' /tmp/with-sudoers.out; then
  echo "    info --with-sudoers: sudo-rs here has no visudo, so it writes nothing"
elif [ "$rc" -ne 0 ]; then
  echo "    FAIL --with-sudoers wrote nothing (rc $rc)"; fail=1
else
  if visudo -c >/dev/null 2>&1; then echo "    ok   --with-sudoers: visudo -c is clean"
  else echo "    FAIL --with-sudoers: visudo -c"; visudo -c; fail=1; fi
  # sudo_is_sudo_rs tells the two apart: under sudo-rs no line it would
  # refuse or never match is even tried (requiretty, pam_session, a [0-9] class), so the
  # run warns about nothing.
  if ( . /src/fivenines_common.sh; sudo_is_sudo_rs ); then detected=sudo-rs; else detected=sudo; fi
  if [ "$detected" = "$flavor" ]; then echo "    ok   --with-sudoers: sudo_is_sudo_rs reads this sudo as $detected"
  else echo "    FAIL --with-sudoers: sudo_is_sudo_rs reads this $flavor as $detected"; fail=1; fi
  if [ "$flavor" = sudo-rs ]; then
    if grep -q 'rejects' /tmp/with-sudoers.out; then
      echo "    FAIL --with-sudoers under sudo-rs: a line was rejected"; fail=1
    else echo "    ok   --with-sudoers under sudo-rs: no line rejected"; fi
    if grep -q '\[' /etc/sudoers.d/fivenines; then
      echo "    FAIL --with-sudoers under sudo-rs: a [0-9] line, which sudo-rs never matches, was written"; fail=1
    else echo "    ok   --with-sudoers under sudo-rs: no [0-9] line"; fi
  fi
  if grep -qx 'Defaults:fivenines always_set_home' /etc/sudoers.d/fivenines; then
    echo "    ok   --with-sudoers: the account's commands get root's HOME"
  elif [ "$flavor" = sudo-rs ]; then
    echo "    info --with-sudoers: this sudo's visudo rejects always_set_home (sudo-rs sets the target's HOME anyway)"
  else
    echo "    FAIL --with-sudoers: no always_set_home line"; fail=1
  fi
  # requiretty (early RHEL 7's sudoers) refuses every sudo run with no
  # terminal, the agent's included (#309). This container gives none: with a
  # global "Defaults requiretty", alice (a NOPASSWD rule, no !requiretty) is
  # refused, and fivenines still runs its commands. Set where that sudoers
  # sets it, near the top, before its #includedir: sudo applies Defaults in
  # the order it reads them (measured: one appended after the include wins
  # over the account's !requiretty, on every sudo of the matrix).
  if grep -qx 'Defaults:fivenines !requiretty' /etc/sudoers.d/fivenines; then
    echo "    ok   --with-sudoers: the account's commands run with no terminal"
    if [ "$flavor" = sudo ]; then
      cp /etc/sudoers /tmp/sudoers.saved
      { echo 'Defaults requiretty'; cat /tmp/sudoers.saved; } > /etc/sudoers
      if ! visudo -c > /dev/null 2>&1; then
        echo "    info this sudo does not know requiretty: not checked"
      else
        if [ -n "$(as alice sudo -n smartctl --version 2>/dev/null)" ]; then
          echo "    info premise: requiretty did not refuse alice here (a terminal?)"
        else
          echo "    ok   premise: requiretty refuses an account without !requiretty"
        fi
        out=$(sudo_as_fivenines "smartctl --version")
        if [ "$out" = "smartctl --version" ]; then echo "    ok   --with-sudoers: fivenines runs smartctl under requiretty"
        else echo "    FAIL --with-sudoers: fivenines cannot run smartctl under requiretty: '$out' $(cat /tmp/sudo.err)"; fail=1; fi
      fi
      cp /tmp/sudoers.saved /etc/sudoers
      chmod 440 /etc/sudoers
      clear_mails
    fi
  elif [ "$flavor" = sudo-rs ]; then
    echo "    ok   --with-sudoers: no !requiretty line (sudo-rs has no requiretty, and its visudo refuses the line)"
  else
    echo "    FAIL --with-sudoers: no !requiretty line"; fail=1
  fi
  # No PAM session, so no session line beside each command's own; the
  # commands below run under it.
  if grep -qx 'Defaults:fivenines !pam_session' /etc/sudoers.d/fivenines; then
    echo "    ok   --with-sudoers: the account's commands open no PAM session"
  elif [ "$flavor" = sudo-rs ]; then
    echo "    ok   --with-sudoers: no !pam_session line (sudo-rs has no such setting)"
  else
    echo "    FAIL --with-sudoers: no !pam_session line"; fail=1
  fi
  # Per tool, what the agent runs, by name as the agent runs it: sudo finds
  # it through its secure_path, as on a real host. A tool gets an exact line
  # and, for mdadm, nvme and fail2ban-client, a line of patterns, each written
  # whole or not at all: every sudo must take all five tools. Under sudo-rs
  # the wg rule goes without NOLOG_OUTPUT (its visudo refuses the tag, and it
  # has no I/O log), and only fail2ban-client keeps a pattern line (a
  # trailing "status *"). The path a rule names is the file this image's
  # package installs, or a link to it (/sbin/mdadm through Rocky's
  # /sbin -> usr/sbin, Fedora's /usr/sbin -> bin).
  allowed=""
  for tool in smartctl nvme mdadm fail2ban-client wg; do
    case $tool in
      smartctl) argvs="smartctl -i -A -H -l ssd /dev/sda|smartctl --version" pkg_path=$SMARTCTL ;;
      nvme) argvs="nvme version|nvme smart-log /dev/nvme0 -o json|nvme smart-log /dev/nvme12 -o json" pkg_path=$NVME ;;
      mdadm) argvs="mdadm --version|mdadm --detail /dev/md0|mdadm --detail /dev/md127" pkg_path=$MDADM ;;
      fail2ban-client) argvs="fail2ban-client version|fail2ban-client status|fail2ban-client status sshd" pkg_path=$F2B ;;
      wg) argvs="wg show all dump" pkg_path=$WG ;;
    esac
    rule_path=$(grep -E "NOPASSWD:" /etc/sudoers.d/fivenines | grep -oE " /[^ ,]*/$tool( |,|\$)" | head -n 1 | tr -d ' ,')
    if [ -z "$rule_path" ]; then
      echo "    FAIL --with-sudoers: no $tool rule written"; fail=1
      continue
    fi
    allowed="$allowed|$argvs"
    if [ "$(readlink -f "$rule_path")" = "$(readlink -f "$pkg_path")" ]; then echo "    ok   --with-sudoers: the $tool rule names $rule_path, the package's $pkg_path"
    else echo "    FAIL --with-sudoers: the $tool rule names $rule_path, not the package's $pkg_path"; fail=1; fi
  done
  if [ "$flavor" = sudo ] && ! grep -qxE 'fivenines ALL=\(root\) NOPASSWD:NOLOG_OUTPUT: /[^ ]*/wg show all dump' /etc/sudoers.d/fivenines; then
    echo "    FAIL --with-sudoers: sudo's wg rule lost its NOLOG_OUTPUT tag"; fail=1
  fi
  old_ifs=$IFS
  IFS='|'
  for argv in ${allowed#|}; do
    IFS=$old_ifs
    out=$(sudo_as_fivenines "$argv")
    if [ "$out" = "$argv" ]; then echo "    ok   --with-sudoers: fivenines runs $argv"
    else echo "    FAIL --with-sudoers: fivenines cannot run $argv: '$out' $(cat /tmp/sudo.err)"; fail=1; fi
  done
  IFS=$old_ifs
  # What the rules must never allow: each of these runs a command as root or
  # changes the host. "--detail /dev/md0 --stop /dev/md0" is what a wildcard
  # after --detail would have let through. Each is tried by name and by the
  # package's path.
  denied="$WG set wg0 private-key /dev/null|/bin/sh -c id"
  denied="$denied|$MDADM --monitor --scan --program /bin/sh"
  denied="$denied|$MDADM --detail /dev/md0 --stop /dev/md0"
  denied="$denied|$F2B set sshd banip 192.0.2.1"
  denied="$denied|$NVME format /dev/nvme0|$NVME smart-log /dev/nvme0 -o json /dev/nvme1"
  IFS='|'
  for argv in $denied; do
    IFS=$old_ifs
    cmd=${argv%% *}
    for spelling in "$argv" "${cmd##*/}${argv#"$cmd"}"; do
      out=$(sudo_as_fivenines "$spelling")
      if [ -n "$out" ]; then echo "    FAIL --with-sudoers: fivenines may run $spelling: '$out'"; fail=1
      else echo "    ok   --with-sudoers: fivenines may not run $spelling"; fi
    done
  done
  IFS=$old_ifs
fi
# sudoers_tool_path (fivenines_common.sh) names the copy sudo itself runs: the
# first in this host's secure_path, read from sudo -V (#308). Rocky's
# /sbin:/bin:/usr/sbin:/usr/bin has no /usr/local, so a copy there must not get
# the rule. Expected: the first directory of the secure_path /etc/sudoers sets
# (systemd's default PATH where it sets none) that holds the tool.
for dir in /usr/local/sbin /usr/sbin; do
  printf '#!/bin/sh\n' > "$dir/fivenines-sp-probe"
  chmod 755 "$dir/fivenines-sp-probe"
done
sp=$(sed -n 's/^[[:space:]]*Defaults[[:space:]][[:space:]]*secure_path[[:space:]]*=[[:space:]]*//p' /etc/sudoers | tr -d '"' | head -n 1)
[ -n "$sp" ] || sp=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
want=""
old_ifs=$IFS
IFS=:
for dir in $sp; do
  if [ -z "$want" ] && [ -x "$dir/fivenines-sp-probe" ]; then want="$dir/fivenines-sp-probe"; fi
done
IFS=$old_ifs
got=$( . /src/fivenines_common.sh; sudoers_tool_path fivenines-sp-probe 2>/dev/null )
if [ "$got" = "$want" ]; then echo "    ok   --with-sudoers: a rule names $got, secure_path's first ($sp)"
else echo "    FAIL --with-sudoers: a rule names '$got', secure_path ($sp) runs '$want'"; fail=1; fi
rm -f /usr/local/sbin/fivenines-sp-probe /usr/sbin/fivenines-sp-probe

# warn_unpinned_sudoers_rules (fivenines_common.sh), over this sudo's own
# sudo -l -U listing: the pinned rules above are never named, the bare rules
# an earlier README gave are.
unpinned() {
  ( . /src/fivenines_common.sh; warn_unpinned_sudoers_rules ) 2>&1
}
out=$(unpinned)
if [ -z "$out" ]; then echo "    ok   no bare-rule warning for the pinned rules"
else echo "    FAIL a bare-rule warning for the pinned rules: $out"; fail=1; fi
printf '%s\n' 'fivenines ALL=(ALL) NOPASSWD: /usr/sbin/mdadm' \
  'fivenines ALL=(ALL) NOPASSWD: /usr/sbin/smartctl, /usr/bin/fail2ban-client' \
  'fivenines ALL=(root) NOPASSWD: /usr/sbin/nvme *' > /etc/sudoers.d/fivenines-bare
chmod 440 /etc/sudoers.d/fivenines-bare
out=$(unpinned)
case "$out" in
  *"- /usr/bin/fail2ban-client, with any arguments (/etc/sudoers.d/fivenines-bare)"*"- /usr/sbin/mdadm, with any arguments (/etc/sudoers.d/fivenines-bare)"*"- /usr/sbin/nvme, with any arguments (/etc/sudoers.d/fivenines-bare)"*)
    echo "    ok   the bare mdadm and fail2ban-client rules, and nvme *, are named" ;;
  *)
    if [ "$flavor" = sudo-rs ] && [ -z "$out" ]; then
      echo "    info this sudo lists no other user's rules (sudo -l -U): no bare-rule warning"
    else
      echo "    FAIL the bare rules are not named: '$out'"; fail=1
    fi
    ;;
esac
rm -f /etc/sudoers.d/fivenines-bare
clear_mails

exit "$fail"
EOF

# mktemp -d makes it 0700: the container's users read it under their own uids.
chmod 755 "$WORK"
chmod 644 "$WORK/probe.py" "$WORK/case.sh"

# The images, each with its sudo flavor (sudo or sudo-rs).
CASES="ubuntu:20.04 sudo
ubuntu:22.04 sudo
ubuntu:24.04 sudo
debian:bullseye sudo
debian:bookworm sudo
debian:trixie sudo
rockylinux:8 sudo
rockylinux:9 sudo
rockylinux:10 sudo
fedora:latest sudo
ubuntu:26.04 sudo-rs"
ALL=$(printf '%s\n' "$CASES" | grep -c .)
CASES=$(printf '%s\n' "$CASES" | awk -v n="${PART%/*}" -v m="${PART#*/}" 'NR % m == n % m')
# What each one's sudo was when last run, for the reader (Rocky and Fedora set
# no mail_badpass): ubuntu:20.04 1.8.31, 22.04 1.9.9 (-n tried PAM
# authentication), 24.04 1.9.15p5, bookworm 1.9.13p3, trixie 1.9.16p2 (a bare
# -nl no longer mails), rockylinux:9 1.9.17p2, ubuntu:26.04 sudo-rs 0.2.13
# (Ubuntu's default sudo since 25.10). Each case prints its own.

# The cases run in batches of PARALLEL, each into its own log, printed in order
# once its batch is done: one after the other they took over a minute each.
# A batch, never more: each case counts the mails its own sudo sends after a
# 2s wait, and a host loaded with every image's package installs at once must
# not make a late mail land in the next check.
PARALLEL=6

# Seconds an image may take (1 to 2 minutes, the pull included): one that hangs
# fails alone, and the others of its batch are still printed. KILL for the
# client, which passes a TERM on to a shell that ignores it; the container is
# then stopped by its name.
CASE_TIMEOUT=600

# $1 index, $2 image, $3 sudo flavor
run_case() {
  start=$(date +%s)
  # The newest build of the tag; `run` tries once more when there is none here.
  timeout -s KILL 120 docker pull -q "$2" > /dev/null 2>&1 \
    || echo "  (docker pull failed: this may be an older build of the image)" > "$WORK/log.$1"
  echo "  $(($(date +%s) - start))s docker pull" >> "$WORK/log.$1"
  timeout -s KILL "$CASE_TIMEOUT" docker run --rm --name "sudo-mail-$$-$1" \
    -v "$ROOT:/src:ro" -v "$WORK:/work:ro" "$2" sh /work/case.sh "$3" \
    >> "$WORK/log.$1" 2>&1
  rc=$?
  # GNU's timeout answers 137 after a KILL, Ubuntu 26.04's 124.
  if [ "$rc" -eq 137 ] || [ "$rc" -eq 124 ]; then
    timeout -s KILL 30 docker kill "sudo-mail-$$-$1" > /dev/null 2>&1 \
      && echo "  Stopped after ${CASE_TIMEOUT}s" >> "$WORK/log.$1"
  fi
  echo "$rc" > "$WORK/rc.$1"
  echo "$2: done in $(($(date +%s) - start))s"
}

FAIL=0
total=$(printf '%s\n' "$CASES" | grep -c .)
echo "Part $PART: $total of $ALL images: $(printf '%s\n' "$CASES" | cut -d' ' -f1 | tr '\n' ' ')"
[ "$total" -gt 0 ] || { echo "no image to run"; exit 1; }
first=1
while [ "$first" -le "$total" ]; do
  last=$((first + PARALLEL - 1))
  [ "$last" -le "$total" ] || last=$total
  i=$first
  while [ "$i" -le "$last" ]; do
    # Two words: the image and its flavor.
    # shellcheck disable=SC2046
    set -- $(printf '%s\n' "$CASES" | sed -n "${i}p")
    run_case "$i" "$1" "$2" &
    i=$((i + 1))
  done
  wait
  i=$first
  while [ "$i" -le "$last" ]; do
    # Two words: the image and its flavor.
    # shellcheck disable=SC2046
    set -- $(printf '%s\n' "$CASES" | sed -n "${i}p")
    echo "== $1 ($2)"
    cat "$WORK/log.$i"
    if [ "$(cat "$WORK/rc.$i" 2>/dev/null)" = 0 ]; then
      echo "  ok   $1"
    else
      echo "  FAIL $1 (exit $(cat "$WORK/rc.$i" 2>/dev/null))"
      FAIL=$((FAIL + 1))
    fi
    echo ""
    i=$((i + 1))
  done
  first=$((last + 1))
done

echo "FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
