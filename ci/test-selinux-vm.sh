#!/bin/sh
# SELinux VM integration test for fivenines-agent
# Boots a RockyLinux 9 VM with SELinux Enforcing, installs the agent,
# and verifies no AVC denials occur.
#
# Usage: AGENT_TARBALL=/path/to/fivenines-agent-linux-amd64.tar.gz \
#        SCRIPTS_DIR=/path/to/repo \
#        bash ci/test-selinux-vm.sh [all|policy|updater-system|updater-user|shell]
#
# The CI runs the four parts side by side, each in a VM of its own; "all",
# the default, runs them one after the other in one VM. Test 1 (Enforcing) is
# in every part. The run fails when a test of its part did not run
# (tests/test_release_workflow.py checks that the CI's parts hold every test).
#
# Environment variables:
#   AGENT_TARBALL  - Path to the agent tarball
#   SCRIPTS_DIR    - Path to the repo root (contains fivenines_setup.sh, selinux/)
#   ROCKY_IMAGE    - Path to RockyLinux 9 GenericCloud QCOW2 image
#   SSH_PORT       - Local port for SSH forwarding (default: 2222)
#   VM_MEMORY      - VM memory in MB (default: 2048)
#   VM_TIMEOUT     - Max seconds to wait for VM boot (default: 300)
#   CONSOLE_LOG    - Where to keep the VM's console log (default: not kept)
#   PYTHON_PACKAGES - site-packages of a Python 3.11 with cryptography (Test 9)

set -eu

PART="${1:-all}"
case "$PART" in
  all) TESTS_EXPECTED="1 2 3 4 5 6 7 8 9" ;;
  policy) TESTS_EXPECTED="1 2 3 4 5 6" ;;
  updater-system) TESTS_EXPECTED="1 7" ;;
  updater-user) TESTS_EXPECTED="1 8" ;;
  shell) TESTS_EXPECTED="1 2 3 9" ;;
  *)
    echo "FAIL: unknown part: $PART"
    exit 2
    ;;
esac
TESTS_RUN=""

# expected NUMBER: the test belongs to this part.
expected() {
  case " $TESTS_EXPECTED " in *" $1 "*) return 0 ;; esac
  return 1
}

# begin_test NUMBER TITLE: names the test in the log and records that it ran.
begin_test() {
  echo ""
  echo "=== Test $1: $2 ==="
  TESTS_RUN="${TESTS_RUN:+$TESTS_RUN }$1"
}

AGENT_TARBALL="${AGENT_TARBALL:?AGENT_TARBALL must be set}"
SCRIPTS_DIR="${SCRIPTS_DIR:?SCRIPTS_DIR must be set}"
ROCKY_IMAGE="${ROCKY_IMAGE:?ROCKY_IMAGE must be set}"
SSH_PORT="${SSH_PORT:-2222}"
VM_MEMORY="${VM_MEMORY:-2048}"
VM_TIMEOUT="${VM_TIMEOUT:-300}"

WORK_DIR=$(mktemp -d)
trap 'cleanup' EXIT

QEMU_PID=""

cleanup() {
  echo "Cleaning up..."
  if [ -n "$QEMU_PID" ]; then
    kill "$QEMU_PID" 2>/dev/null || true
    wait "$QEMU_PID" 2>/dev/null || true
  fi
  # The workflow uploads it when the job fails.
  if [ -n "${CONSOLE_LOG:-}" ]; then
    cp "$WORK_DIR/vm-console.log" "$CONSOLE_LOG" 2>/dev/null || true
  fi
  rm -rf "$WORK_DIR"
}

echo "=== SELinux VM Integration Test ==="
echo "Part: $PART (tests $TESTS_EXPECTED)"
echo "Agent tarball: $AGENT_TARBALL"
echo "Scripts dir: $SCRIPTS_DIR"
echo "Rocky image: $ROCKY_IMAGE"

# ---------------------------------------------------------------
# Step 1: Generate SSH key pair for VM access
# ---------------------------------------------------------------
echo ""
echo "--- Generating SSH key ---"
ssh-keygen -t ed25519 -f "$WORK_DIR/vm_key" -N "" -q
VM_PUBKEY=$(cat "$WORK_DIR/vm_key.pub")

# ---------------------------------------------------------------
# Step 2: Create cloud-init configuration
# ---------------------------------------------------------------
echo "--- Creating cloud-init config ---"

cat > "$WORK_DIR/meta-data" << 'METADATA'
instance-id: fivenines-selinux-test
local-hostname: selinux-test
METADATA

# selinux-policy-devel builds the policy module. Installed by runcmd, not by
# cloud-init's own packages list, to leave a mirror under 50 kB/s (4 minutes
# for these packages once); without the limit should that leave none.
VM_PACKAGES="policycoreutils-python-utils selinux-policy-devel wget"
if expected 9; then
  VM_PACKAGES="$VM_PACKAGES python3.11"
  PYTHON_PACKAGES="${PYTHON_PACKAGES:?PYTHON_PACKAGES must be set for Test 9}"
fi

cat > "$WORK_DIR/user-data" << USERDATA
#cloud-config
users:
  - name: testuser
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - ${VM_PUBKEY}

# Ensure SELinux stays enforcing
bootcmd:
  - setenforce 1 || true

# The last command signals that cloud-init is done
runcmd:
  - dnf --setopt=timeout=10 --setopt=minrate=50k install -y ${VM_PACKAGES} || dnf install -y ${VM_PACKAGES}
  - touch /var/tmp/cloud-init-ready

# Ensure SELinux is enforcing in config
write_files:
  - path: /etc/selinux/config
    content: |
      SELINUX=enforcing
      SELINUXTYPE=targeted
USERDATA

# Create cloud-init ISO (NoCloud datasource)
if command -v genisoimage >/dev/null 2>&1; then
  genisoimage -output "$WORK_DIR/cloud-init.iso" -volid cidata -joliet -rock \
    "$WORK_DIR/user-data" "$WORK_DIR/meta-data" 2>/dev/null
elif command -v mkisofs >/dev/null 2>&1; then
  mkisofs -output "$WORK_DIR/cloud-init.iso" -volid cidata -joliet -rock \
    "$WORK_DIR/user-data" "$WORK_DIR/meta-data" 2>/dev/null
elif command -v xorrisofs >/dev/null 2>&1; then
  xorrisofs -output "$WORK_DIR/cloud-init.iso" -volid cidata -joliet -rock \
    "$WORK_DIR/user-data" "$WORK_DIR/meta-data" 2>/dev/null
else
  echo "FAIL: No ISO creation tool found (need genisoimage, mkisofs, or xorrisofs)"
  exit 1
fi

# ---------------------------------------------------------------
# Step 3: Create overlay disk from base image
# ---------------------------------------------------------------
echo "--- Creating VM disk overlay ---"
qemu-img create -f qcow2 -b "$ROCKY_IMAGE" -F qcow2 "$WORK_DIR/disk.qcow2" 20G

# ---------------------------------------------------------------
# Step 4: Boot the VM
# ---------------------------------------------------------------
echo "--- Booting RockyLinux 9 VM (SELinux Enforcing) ---"

# Use KVM if available, fall back to TCG (software emulation) otherwise
KVM_ARGS=""
if [ -w /dev/kvm ] 2>/dev/null; then
  KVM_ARGS="-enable-kvm -cpu host"
  echo "Using KVM acceleration"
else
  KVM_ARGS="-cpu qemu64"
  echo "WARNING: KVM not available, using software emulation (will be slow)"
fi

# shellcheck disable=SC2086
qemu-system-x86_64 \
  $KVM_ARGS \
  -m "$VM_MEMORY" \
  -smp 2 \
  -drive file="$WORK_DIR/disk.qcow2",format=qcow2 \
  -cdrom "$WORK_DIR/cloud-init.iso" \
  -netdev user,id=net0,hostfwd=tcp::"$SSH_PORT"-:22 \
  -device virtio-net-pci,netdev=net0 \
  -nographic \
  -serial mon:stdio \
  > "$WORK_DIR/vm-console.log" 2>&1 &

QEMU_PID=$!

# ---------------------------------------------------------------
# Step 5: Wait for SSH to become available
# ---------------------------------------------------------------
echo "--- Waiting for VM SSH (port $SSH_PORT, timeout ${VM_TIMEOUT}s) ---"

SSH_OPTS="-i $WORK_DIR/vm_key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR -p $SSH_PORT"
SCP_OPTS="-i $WORK_DIR/vm_key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -P $SSH_PORT"
ELAPSED=0

while [ "$ELAPSED" -lt "$VM_TIMEOUT" ]; do
  if nc -z 127.0.0.1 "$SSH_PORT" 2>/dev/null; then
    break
  fi
  # Check if QEMU process is still running
  if ! kill -0 "$QEMU_PID" 2>/dev/null; then
    echo "FAIL: QEMU process died"
    echo "--- VM console log ---"
    tail -50 "$WORK_DIR/vm-console.log" 2>/dev/null || true
    exit 1
  fi
  sleep 2
  ELAPSED=$((ELAPSED + 2))
done

if [ "$ELAPSED" -ge "$VM_TIMEOUT" ]; then
  echo "FAIL: SSH port not available after ${VM_TIMEOUT}s"
  exit 1
fi

echo "SSH port is open. Waiting for cloud-init to finish..."

# Wait for cloud-init completion marker
ELAPSED=0
while [ "$ELAPSED" -lt "$VM_TIMEOUT" ]; do
  # shellcheck disable=SC2086
  if ssh $SSH_OPTS testuser@127.0.0.1 "test -f /var/tmp/cloud-init-ready" 2>/dev/null; then
    break
  fi
  sleep 2
  ELAPSED=$((ELAPSED + 2))
done

if [ "$ELAPSED" -ge "$VM_TIMEOUT" ]; then
  echo "FAIL: cloud-init did not complete within ${VM_TIMEOUT}s"
  exit 1
fi

echo "VM is ready."

# Helper to run commands in the VM
vm_run() {
  # shellcheck disable=SC2029,SC2086
  ssh $SSH_OPTS testuser@127.0.0.1 "$@"
}

vm_sudo() {
  # shellcheck disable=SC2029,SC2086
  ssh $SSH_OPTS testuser@127.0.0.1 "sudo $*"
}

# require_audit: the audit daemon records, or a search for denials would find
# nothing whatever happened. Asked before each window that is searched.
require_audit() {
  if vm_sudo "systemctl is-active auditd" > /dev/null && vm_sudo "auditctl -s" | grep -qx 'enabled 1'; then
    echo "[PASS] The audit daemon records"
  else
    echo "[FAIL] The audit daemon does not record: an AVC search would find nothing"
    exit 1
  fi
}

# ---------------------------------------------------------------
# Step 6: Verify SELinux is Enforcing
# ---------------------------------------------------------------
begin_test 1 "SELinux is Enforcing"
SELINUX_MODE=$(vm_sudo "getenforce")
echo "SELinux mode: $SELINUX_MODE"
if [ "$SELINUX_MODE" = "Enforcing" ]; then
  echo "[PASS] SELinux is Enforcing"
else
  echo "[FAIL] Expected Enforcing, got: $SELINUX_MODE"
  exit 1
fi

# ---------------------------------------------------------------
# Step 7: Copy agent tarball and scripts into VM
# ---------------------------------------------------------------
echo ""
echo "=== Copying agent tarball and setup script to VM ==="
# The tarball already contains selinux/ (bundled by CI build step)
# shellcheck disable=SC2086
scp $SCP_OPTS "$AGENT_TARBALL" testuser@127.0.0.1:/tmp/agent.tar.gz
# shellcheck disable=SC2086
scp $SCP_OPTS "$SCRIPTS_DIR/fivenines_setup.sh" testuser@127.0.0.1:/tmp/fivenines_setup.sh

# The setup's own steps, without its downloads (Test 2).
put_agent_in_vm() {
  # 1. Create fivenines user
  vm_sudo useradd --system --user-group fivenines --shell /bin/false 2>/dev/null || true

  # 2. Create config dir with TOKEN
  vm_sudo "sh -c 'mkdir -p /etc/fivenines_agent && echo -n test-token > /etc/fivenines_agent/TOKEN && chmod 600 /etc/fivenines_agent/TOKEN && chown fivenines:fivenines /etc/fivenines_agent/TOKEN'"

  # 3. Extract agent tarball
  vm_sudo mkdir -p /opt/fivenines
  vm_sudo tar -xzf /tmp/agent.tar.gz -C /opt/fivenines/

  # 4. Set permissions and create symlink (like the setup script does)
  AGENT_SUBDIR=$(vm_sudo "ls /opt/fivenines/ | head -1")
  vm_sudo "sh -c 'ln -sf /opt/fivenines/$AGENT_SUBDIR/$AGENT_SUBDIR /opt/fivenines/fivenines_agent && chown -R 0:0 /opt/fivenines && chmod -R 755 /opt/fivenines/$AGENT_SUBDIR'"
}

if expected 2; then
# ---------------------------------------------------------------
# Step 8: Run the setup script
# ---------------------------------------------------------------
begin_test 2 "Run setup script"
require_audit
SETUP_TS=$(vm_sudo "env LC_ALL=C date '+%x %T'")

# Instead of running the full setup script (which tries to download service files
# and ping external hosts -- both hang without internet), we replicate the key
# steps manually and then source/call setup_selinux_contexts directly.

put_agent_in_vm

# 4b. A directory under the name the policy module used to be built in, made
# beforehand by another account, holding a module of its own whose m4 runs a
# command at build time. The setup builds in a fresh directory of root's
# instead: nothing of this one may be built or loaded.
cat > "$WORK_DIR/fivenines_planted.te" << 'PLANTED'
policy_module(fivenines_planted, 1.0)
syscmd(`touch /tmp/fivenines_planted_ran')
PLANTED
# shellcheck disable=SC2086
scp $SCP_OPTS "$WORK_DIR/fivenines_planted.te" testuser@127.0.0.1:/tmp/fivenines_planted.te
vm_run "mkdir -p /tmp/fivenines_agent_selinux && cp /tmp/fivenines_planted.te /tmp/fivenines_agent_selinux/"

# 5. Create and upload a test wrapper script that calls setup_selinux_contexts
# We use a heredoc to create it locally, then scp it to the VM
cat > "$WORK_DIR/run_selinux_setup.sh" << 'WRAPPER'
#!/bin/sh
# Test wrapper: sets required variables and runs setup_selinux_contexts
# from the setup script
INSTALL_DIR=/opt/fivenines
AGENT_DIR="$1"

# Source helper functions from the setup script (everything before main execution)
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
print_success() { printf '%b\n' "${GREEN}[+]${NC} $1"; }
print_warning() { printf '%b\n' "${YELLOW}[!]${NC} $1"; }

# Source the setup_selinux_contexts function definition from setup script
. /tmp/fivenines_setup_funcs.sh

setup_selinux_contexts
WRAPPER

# Extract setup_selinux_contexts and the functions it calls from the setup
# script: make_work_dir, where it builds, remove_selinux_modules, and
# restore_agent_labels (#419)
sed -n '/^make_work_dir()/,/^}/p;/^remove_selinux_modules()/,/^}/p;/^setup_selinux_contexts()/,/^}/p;/^restore_agent_labels()/,/^}/p' "$SCRIPTS_DIR/fivenines_setup.sh" > "$WORK_DIR/fivenines_setup_funcs.sh"

# shellcheck disable=SC2086
scp $SCP_OPTS "$WORK_DIR/run_selinux_setup.sh" testuser@127.0.0.1:/tmp/run_selinux_setup.sh
# shellcheck disable=SC2086
scp $SCP_OPTS "$WORK_DIR/fivenines_setup_funcs.sh" testuser@127.0.0.1:/tmp/fivenines_setup_funcs.sh

# Run the wrapper with the agent directory path
vm_sudo "sh /tmp/run_selinux_setup.sh /opt/fivenines/$AGENT_SUBDIR" 2>&1

SETUP_OUTPUT=$(vm_sudo "semodule -l 2>/dev/null | grep fivenines" || true)
echo "semodule output: $SETUP_OUTPUT"

if echo "$SETUP_OUTPUT" | grep -q "fivenines_planted" || vm_sudo "test -e /tmp/fivenines_planted_ran"; then
  echo "[FAIL] The module planted under /tmp/fivenines_agent_selinux was built or loaded"
  exit 1
fi
echo "[PASS] The module planted under /tmp/fivenines_agent_selinux was neither built nor loaded"

if echo "$SETUP_OUTPUT" | grep -q "fivenines_agent"; then
  echo "[PASS] SELinux policy module loaded: $SETUP_OUTPUT"
else
  echo "[FAIL] SELinux policy module not loaded"
  echo "  semodule output: $SETUP_OUTPUT"
  echo "  Checking build prerequisites..."
  vm_sudo "rpm -q selinux-policy-devel policycoreutils-python-utils" || true
  exit 1
fi

# ---------------------------------------------------------------
# Step 9: Verify file contexts
# ---------------------------------------------------------------
begin_test 3 "Verify SELinux file contexts"

CONTEXTS_OK=true

# The .fc file uses -- (regular files only) for /opt/fivenines, so the directory
# itself keeps its parent label. Check a regular FILE inside instead.
# Also run restorecon again to be sure (the wrapper may not have had INSTALL_DIR set correctly)
vm_sudo restorecon -Rv /opt/fivenines /etc/fivenines_agent 2>/dev/null || true

# Check file context definitions are registered (this proves the .fc was loaded)
FCONTEXT_CHECK=$(vm_sudo "semanage fcontext -l 2>/dev/null | grep fivenines_agent" || true)
echo "  Registered file contexts:"
echo "  $FCONTEXT_CHECK"

# Path and type together: other paths of the policy carry the same two types.
while read -r fc_path fc_type; do
  if echo "$FCONTEXT_CHECK" | grep -F "$fc_path " | grep -q ":$fc_type:"; then
    echo "  [PASS] $fc_type context registered in policy for $fc_path"
  else
    echo "  [FAIL] $fc_type not registered for $fc_path"
    CONTEXTS_OK=false
  fi
done << 'CONTEXTS'
/opt/fivenines(/.*)? fivenines_agent_exec_t
/etc/fivenines_agent(/.*)? fivenines_agent_config_t
CONTEXTS

# Check a regular file inside /opt/fivenines has the exec_t label
AGENT_BIN_LABEL=$(vm_sudo "ls -Z /opt/fivenines/fivenines_agent 2>/dev/null" || echo "unknown")
echo "  /opt/fivenines/fivenines_agent: $AGENT_BIN_LABEL"
if echo "$AGENT_BIN_LABEL" | grep -q "fivenines_agent_exec_t"; then
  echo "  [PASS] Agent binary has fivenines_agent_exec_t"
else
  echo "  [INFO] Agent symlink may have default label (restorecon resolves through symlinks)"
fi

if [ "$CONTEXTS_OK" = true ]; then
  echo "[PASS] All file contexts correct"
else
  echo "[FAIL] Some file contexts incorrect"
  exit 1
fi

fi

# ---------------------------------------------------------------
# Step 10: Check for AVC denials
# ---------------------------------------------------------------
# The search serves every part, Test 4 itself only one.
# Every AVC search of this test goes through this helper. ausearch reads its
# stdin, not the audit log, when stdin is not a terminal (ssh without -t) and
# --input-logs is not given, so a bare search found nothing whatever the log
# held. The helper also writes a canary audit event and requires the search to
# find it (an empty answer then means no record, never a log not read), takes
# the start as a date and a time (a time alone is today's: a run crossing
# midnight would search the future), and exits 2 when the log cannot be
# searched, which the callers fail on.
cat > "$WORK_DIR/avc_search.sh" << 'AVCSEARCH'
#!/bin/sh
# As root in the VM: avc_search.sh PATTERN START... prints each AVC, USER_AVC
# or SELINUX_ERR event since START (ausearch -ts words) one of whose records
# (its SYSCALL record included, which names pid and ppid) matches the
# extended regex PATTERN. Exit 0 (nothing printed: no such event), or 2 when
# the audit log cannot be searched or read.
# Known and not printed, only counted on stderr: an event whose every AVC is
# restorecon refused relabelto onto one of the module's own types. Those
# types have no file_type (#424), so every restorecon the installers and the
# updater run on the agent's files is refused (its stderr hidden); #424
# removes the module or makes it confine, which ends them either way.
# Only events holding a denial are printed: an AVC an auditallow rule
# grants is no denial.
set -u
pattern=$1
shift
export LC_ALL=C
work=$(mktemp -d) || exit 2
trap 'rm -rf "$work"' EXIT
token="fivenines-avc-search-canary-$$-$(date +%s%N)"
if ! auditctl -m "$token" > /dev/null 2>&1; then
  echo "avc_search: auditctl -m failed" >&2
  exit 2
fi
i=0
until ausearch --input-logs -m USER -ts "$@" 2> /dev/null | grep -qF "$token"; do
  i=$((i + 1))
  if [ "$i" -ge 20 ]; then
    echo "avc_search: the audit log does not show the canary event" >&2
    exit 2
  fi
  sleep 0.5
done
rc=0
ausearch --input-logs -m AVC,USER_AVC,SELINUX_ERR -ts "$@" > "$work/out" 2> "$work/err" || rc=$?
case $rc in
  0)
    # ausearch separates events with ---- lines.
    awk -v pat="$pattern" '
      function flush() {
        if (hit && denial) {
          if (avc > 0 && known == avc && other == 0) ignored++
          else printf "%s", ev
        }
        ev = ""; hit = 0; denial = 0; avc = 0; known = 0; other = 0
      }
      /^----/ { flush(); next }
      {
        ev = ev $0 "\n"
        if ($0 ~ pat) hit = 1
        # The decision is the first avc: of the record (the cmdline of a
        # USER_AVC, after it, can spell anything).
        if ($0 ~ /^(node=[^ ]+ )?type=SELINUX_ERR / || ($0 ~ /^(node=[^ ]+ )?type=(USER_)?AVC / && substr($0, index($0, "avc:")) !~ /^avc: +granted /)) denial = 1
        if ($0 ~ /^(node=[^ ]+ )?type=AVC /) {
          avc++
          # Quoted values (a file name) can spell a field: matched with
          # them blanked, a value holding a space being hex-encoded.
          bare = $0
          gsub(/"[^"]*"/, "\"\"", bare)
          if ($0 ~ / comm="restorecon" / && bare ~ / avc: +denied +[{] relabelto [}] for / && bare ~ / tcontext=[^ :]*:object_r:fivenines_agent_(exec|config|log|updater_state)_t:[^ ]* /) known++
        } else if ($0 ~ /^(node=[^ ]+ )?type=(USER_AVC|SELINUX_ERR) /) {
          other++
        }
      }
      END {
        flush()
        if (ignored) printf "avc_search: %d event(s) of restorecon refused relabelto onto the module'"'"'s types not reported (#424)\n", ignored > "/dev/stderr"
      }
    ' "$work/out" || exit 2
    ;;
  1)
    if ! grep -q '<no matches>' "$work/err"; then
      cat "$work/err" >&2
      exit 2
    fi
    ;;
  *)
    cat "$work/err" >&2
    exit 2
    ;;
esac
AVCSEARCH
# shellcheck disable=SC2086
scp $SCP_OPTS "$WORK_DIR/avc_search.sh" testuser@127.0.0.1:/tmp/avc_search.sh

if expected 4; then
begin_test 4 "Check for AVC denials"

if ! AVC_DENIALS=$(vm_sudo "sh /tmp/avc_search.sh . $SETUP_TS"); then
  echo "[FAIL] The audit log could not be searched"
  exit 1
fi
if [ -z "$AVC_DENIALS" ]; then
  echo "[PASS] No AVC denial since the setup started"
else
  echo "[FAIL] AVC denials found:"
  echo "$AVC_DENIALS"
  exit 1
fi

# ---------------------------------------------------------------
# Step 11: The agent's dry run under Enforcing, as its unit starts it
# ---------------------------------------------------------------
# A dry run started by systemd as the packaged unit is (a dry run through sudo
# would run as unconfined_t and say nothing of what systemd starts). On Rocky 9
# the dry run reads the dnf state (_DRY_RUN_CONFIG carries `dnf`), and that
# read runs dnf, rpm and `systemctl show` (#406): its dnf read must be whole,
# with no AVC logged for the agent's domain. The domain is printed, not
# required: the policy module does not confine the agent today (its types have
# no file_type, so restorecon cannot label the binary, which keeps usr_t, and
# systemd starts it as unconfined_service_t, #424). Should a later module
# confine it, these checks hold it to the same dnf read.
begin_test 5 "The agent's dry run under Enforcing (dnf state)"

cat > "$WORK_DIR/confined_dry_run.sh" << 'CONFINED'
#!/bin/sh
# As root in the VM: one dry run of the agent as a transient service, its
# stdout in $1. Prints the domain the agent ran in and its exit status.
set -u
unit=fivenines-confined-dry-run
out=$1
rm -f "$out"
systemctl reset-failed "$unit" > /dev/null 2>&1 || true
systemd-run --unit="$unit" --wait --collect --quiet \
  -p User=fivenines -p Group=fivenines -p SupplementaryGroups=systemd-journal \
  -p PrivateTmp=true -p ProtectHome=read-only -p UMask=0077 \
  -p Environment=LOG_LEVEL=debug -p Environment=PYTHONUNBUFFERED=1 \
  -p RuntimeMaxSec=300 \
  -p StandardOutput=truncate:"$out" -p StandardError=journal \
  /opt/fivenines/fivenines_agent --dry-run &
run_pid=$!
# The main process is init_t until it executes the agent: read its label
# until it is the agent's, or the run ends.
label=""
i=0
while [ "$i" -lt 600 ] && kill -0 "$run_pid" 2> /dev/null; do
  pid=$(systemctl show -p MainPID --value "$unit" 2> /dev/null || true)
  if [ -n "$pid" ] && [ "$pid" != 0 ]; then
    seen=$(tr -d '\000' < "/proc/$pid/attr/current" 2> /dev/null || true)
    [ -n "$seen" ] && label=$seen
    case "$label" in *:fivenines_agent_t:*) break ;; esac
  fi
  sleep 0.1
  i=$((i + 1))
done
status=0
wait "$run_pid" || status=$?
echo "domain=$label"
echo "exit=$status"
CONFINED

cat > "$WORK_DIR/check_dnf_state.py" << 'CHECKER'
"""Reads the dry run's debug payload dump and checks its dnf state: every
part of it read through dnf, rpm or systemctl must be there."""
import json
import sys

text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
offset = 0
for line in text.splitlines(True):
    if line.startswith("[DEBUG]") and line.rstrip("\n").endswith("] {"):
        offset += len(line.rstrip("\n")) - 1
        break
    offset += len(line)
else:
    sys.exit("PROBLEM: no payload dump in the dry run's output")
# raw_decode stops at the payload's closing brace, whatever a worker thread
# printed right after it.
data = json.JSONDecoder().raw_decode(text, offset)[0]
state = data.get("apt_state")
summary = dict(state or {})
summary.pop("repositories", None)
print("apt_state (repositories left out): " + json.dumps(summary)[:3000])
problems = []
if not isinstance(state, dict) or state.get("status") != "ok":
    problems.append("the dnf read is not ok")
    state = {}
if state.get("manager") != "dnf":
    problems.append("not a dnf read")
repositories = state.get("repositories") or []
print("repositories: " + json.dumps(
    [{k: r.get(k) for k in ("id", "loaded", "has_metadata", "release_package")}
     for r in repositories]))
if not repositories:
    problems.append("no repository (dnf repolist)")
truncated = state.get("truncated") or {}
for part in ("repositories", "repo_errors", "excluded", "reboot_pkgs"):
    if truncated.get(part) is not False:
        # dnf 4 leaves out, without a word, a .repo file it cannot read.
        problems.append("truncated.%s is not false" % part)
for r in repositories:
    if r.get("loaded") is not True or r.get("has_metadata") is not True:
        problems.append("repository %s not loaded from the cache (dnf -C)" % r.get("id"))
    if not r.get("release_package"):
        problems.append("repository %s without its package (rpm -qf)" % r.get("id"))
    if not r.get("releasever"):
        problems.append(
            "repository %s without its releasever (rpm -q --whatprovides)" % r.get("id"))
kernel = (state.get("reboot") or {}).get("kernel") or {}
if not (kernel.get("owner") or {}).get("evr"):
    problems.append("no kernel owner (rpm -qf)")
if not kernel.get("installed"):
    problems.append("no installed kernel (rpm -qa)")
if kernel.get("installed_truncated") is not False:
    problems.append("reboot.kernel.installed_truncated is not false")
periodic = state.get("periodic") or {}
if periodic.get("timer_unit_file_state") is None:
    problems.append("no dnf-makecache.timer state (systemctl show)")
if periodic.get("service_result") is None:
    problems.append("no dnf-makecache.service result (systemctl show)")
# boot_age_s has a /proc fallback, so it does not prove its systemctl show ran;
# the timer and service reads above are the same command.
if periodic.get("boot_age_s") is None:
    problems.append("no boot time")
if state.get("excluded") is None:
    problems.append("excluded null (dnf.conf, versionlock)")
if state.get("repo_errors") is None:
    problems.append("repo_errors null (/var/log/dnf.log)")
for p in problems:
    print("PROBLEM: " + p)
sys.exit(1 if problems else 0)
CHECKER

# shellcheck disable=SC2086
scp $SCP_OPTS "$WORK_DIR/confined_dry_run.sh" "$WORK_DIR/check_dnf_state.py" testuser@127.0.0.1:/tmp/

# An empty audit search proves nothing unless the audit daemon records (the
# search helper also requires its canary event to be found in the log).
if vm_sudo "getenforce" | grep -qx Enforcing; then
  echo "[PASS] SELinux is Enforcing"
else
  echo "[FAIL] SELinux is not Enforcing"
  exit 1
fi
require_audit

CONFINED_TS=$(vm_sudo "env LC_ALL=C date '+%x %T'")
CONFINED_RUN=$(vm_sudo "sh /tmp/confined_dry_run.sh /var/tmp/fivenines-confined.out" 2>&1 || true)
echo "$CONFINED_RUN"
CONFINED_OK=true
AGENT_DOMAIN=$(echo "$CONFINED_RUN" | sed -n 's/^domain=[^:]*:[^:]*:\([^:]*\):.*/\1/p')
if [ -n "$AGENT_DOMAIN" ]; then
  echo "[INFO] The agent ran as $AGENT_DOMAIN (unconfined_service_t while the module does not confine it, #424)"
else
  echo "[FAIL] The agent's domain was not read"
  CONFINED_OK=false
fi
if echo "$CONFINED_RUN" | grep -q '^exit=0$'; then
  echo "[PASS] The dry run exited 0"
else
  echo "[FAIL] The dry run failed"
  vm_sudo "tail -40 /var/tmp/fivenines-confined.out" || true
  CONFINED_OK=false
fi
if vm_sudo "python3 /tmp/check_dnf_state.py /var/tmp/fivenines-confined.out"; then
  echo "[PASS] The dnf state reads whole under Enforcing"
else
  echo "[FAIL] The dnf state does not read whole under Enforcing"
  CONFINED_OK=false
fi
# The ping checks (#494) on a real system: Rocky's own kernel range, the
# fivenines account, the unit's sandbox and Enforcing.
echo "net.ipv4.ping_group_range: $(vm_sudo "cat /proc/sys/net/ipv4/ping_group_range")"
PING_RESULT=$(vm_sudo "sed -n '/^  \"uptime_checks\": \[/,/^  \]/p' /var/tmp/fivenines-confined.out" || true)
echo "$PING_RESULT"
if echo "$PING_RESULT" | grep -q '"outcome": "passed"' && echo "$PING_RESULT" | grep -q '"received": 3'; then
  echo "[PASS] The agent pings as fivenines under Enforcing"
else
  echo "[FAIL] The agent does not ping as fivenines under Enforcing"
  vm_sudo "grep icmp_ping /var/tmp/fivenines-confined.out" || true
  CONFINED_OK=false
fi
# Every denial since the run started, not only those the agent's process
# names: no attribution is complete (a child in another domain behind a
# fork, a denial dbus-broker or systemd reports with its own pid), and the
# VM runs nothing else meanwhile.
if ! AVC_CONFINED=$(vm_sudo "sh /tmp/avc_search.sh . $CONFINED_TS"); then
  echo "[FAIL] The audit log could not be searched"
  CONFINED_OK=false
elif [ -z "$AVC_CONFINED" ]; then
  echo "[PASS] No AVC denial during the dry run"
else
  echo "[FAIL] AVC denials during the dry run:"
  echo "$AVC_CONFINED"
  CONFINED_OK=false
fi
if [ "$CONFINED_OK" != true ]; then
  exit 1
fi

# ---------------------------------------------------------------
# Step 12: Test uninstall SELinux cleanup
# ---------------------------------------------------------------
begin_test 6 "Uninstall SELinux cleanup"

# shellcheck disable=SC2086
scp $SCP_OPTS "$SCRIPTS_DIR/fivenines_uninstall.sh" testuser@127.0.0.1:/tmp/fivenines_uninstall.sh

# agent_modules: the agent's policy modules loaded in the VM, one "PRIORITY
# NAME" a line, at whatever priority (nothing: none). A listing that fails is
# no empty one.
agent_modules() {
  am_all=$(vm_sudo "semodule --list-modules=full") || return 1
  [ -n "$am_all" ] || return 1
  printf '%s\n' "$am_all" | awk '$2 ~ /^fivenines_agent/ { print $1, $2 }'
}

if ! MODULES_BEFORE=$(agent_modules); then
  echo "[FAIL] The SELinux modules could not be listed before the uninstall"
  exit 1
fi
echo "Modules before uninstall:"
echo "$MODULES_BEFORE"
# An optional module needs the main one, so the order of their removal
# matters (#481): the uninstall proves it only while both are loaded.
for m in 'fivenines_agent' 'fivenines_agent_.*'; do
  if ! echo "$MODULES_BEFORE" | grep -q "^[0-9]* $m\$"; then
    echo "[FAIL] The setup left no module $m loaded: the uninstall would prove nothing"
    exit 1
  fi
done

require_audit
UNINSTALL_TS=$(vm_sudo "env LC_ALL=C date '+%x %T'")
UNINSTALL_STATUS=0
UNINSTALL_OUTPUT=$(vm_sudo "sh /tmp/fivenines_uninstall.sh 2>&1") || UNINSTALL_STATUS=$?
echo "$UNINSTALL_OUTPUT"
# Before the verdicts below: a denial says why one of them failed.
if ! AVC_UNINSTALL=$(vm_sudo "sh /tmp/avc_search.sh . $UNINSTALL_TS"); then
  echo "[FAIL] The audit log could not be searched"
  exit 1
fi
if [ -n "$AVC_UNINSTALL" ]; then
  echo "[FAIL] AVC denials during the uninstall:"
  echo "$AVC_UNINSTALL"
  exit 1
fi
echo "[PASS] No AVC denial during the uninstall"
if [ "$UNINSTALL_STATUS" != 0 ]; then
  echo "[FAIL] The uninstaller exited $UNINSTALL_STATUS"
  exit 1
fi
if echo "$UNINSTALL_OUTPUT" | grep -q "^WARNING: the SELinux module"; then
  echo "[FAIL] The uninstaller could not remove a SELinux module"
  exit 1
fi

if ! MODULES_AFTER=$(agent_modules); then
  echo "[FAIL] The SELinux modules could not be listed after the uninstall"
  exit 1
fi
if [ -n "$MODULES_AFTER" ]; then
  echo "[FAIL] SELinux modules left after the uninstall:"
  echo "$MODULES_AFTER"
  exit 1
fi
echo "[PASS] SELinux modules removed by the uninstall: $(echo "$MODULES_BEFORE" | tr '\n' ' ')"

fi

# ---------------------------------------------------------------
# Step 13: The updater under SELinux Enforcing, with the real systemd
# ---------------------------------------------------------------
# ci/test-updater-real.sh in the VM, then no AVC denial for the agent (which
# runs as unconfined_service_t while the policy module does not confine it,
# #424). Test 7, its system steps: the full setup (policy module included),
# an update A->B, a forced rollback, a manual update through the updater and
# the uninstall. Test 8, its user step: a user installation updated by its
# own agent.
send_updater_sources() {
  UPDATER_SRC="$WORK_DIR/updater-src"
  mkdir -p "$UPDATER_SRC/ci"
  cp "$SCRIPTS_DIR/ci/test-updater-real.sh" "$SCRIPTS_DIR/ci/mock_update_api.py" "$UPDATER_SRC/ci/"
  for f in fivenines_setup.sh fivenines_update.sh fivenines_uninstall.sh fivenines_updater.sh \
    fivenines_setup_user.sh fivenines_uninstall_user.sh fivenines-agent.service fivenines-agent.openrc fivenines_script.sh; do
    cp "$SCRIPTS_DIR/$f" "$UPDATER_SRC/$f"
  done
  tar -czf "$WORK_DIR/updater-src.tar.gz" -C "$UPDATER_SRC" .
  # shellcheck disable=SC2086
  scp $SCP_OPTS "$WORK_DIR/updater-src.tar.gz" testuser@127.0.0.1:/tmp/updater-src.tar.gz
  vm_sudo "sh -c 'rm -rf /tmp/updater-src && mkdir /tmp/updater-src && tar -xzf /tmp/updater-src.tar.gz -C /tmp/updater-src'"
}

# run_updater_steps system|user WHAT
run_updater_steps() {
  send_updater_sources
  require_audit
  UPDATER_TS=$(vm_sudo "env LC_ALL=C date '+%x %T'")
  if vm_sudo "sh /tmp/updater-src/ci/test-updater-real.sh /tmp/agent.tar.gz $1"; then
    echo "[PASS] $2 under SELinux Enforcing"
  else
    echo "[FAIL] $2 under SELinux Enforcing"
    vm_sudo "sh /tmp/avc_search.sh . $UPDATER_TS" || true
    exit 1
  fi
  # Every AVC since the updates started, not only those naming the agent: a
  # child of the updater or of an installer can be denied on a file of
  # another type, in another domain. The VM runs nothing else meanwhile (the
  # 1434 AVCs of that window, once it was read, were all the #424 denial the
  # helper counts).
  if ! AVC_UPDATER=$(vm_sudo "sh /tmp/avc_search.sh . $UPDATER_TS"); then
    echo "[FAIL] The audit log could not be searched"
    exit 1
  elif [ -z "$AVC_UPDATER" ]; then
    echo "[PASS] No AVC denial during the updates"
  else
    echo "[FAIL] AVC denials during the updates:"
    echo "$AVC_UPDATER"
    exit 1
  fi
}

if expected 7; then
  begin_test 7 "The updater under SELinux Enforcing"
  run_updater_steps system "The updater"
fi

if expected 8; then
  begin_test 8 "The user installation's updater under SELinux Enforcing"
  run_updater_steps user "The user installation's updater"
fi

# ---------------------------------------------------------------
# Step 14: A session of the remote shell under SELinux Enforcing
# ---------------------------------------------------------------
# With the agent's policy module loaded: the socket starts, the person's
# programs run in the domain of a service of root's, not in the agent's, and
# nothing is denied.
if expected 9; then
  begin_test 9 "A session of the remote shell under SELinux Enforcing"
  if ! vm_sudo "test -x /opt/fivenines/fivenines_agent"; then
    # "all": the tests before removed it.
    put_agent_in_vm
    vm_sudo "sh /tmp/run_selinux_setup.sh /opt/fivenines/$AGENT_SUBDIR" 2>&1
  fi
  if ! vm_sudo "semodule -l" | grep -qx fivenines_agent; then
    echo "[FAIL] The agent's policy module is not loaded"
    exit 1
  fi
  tar -czf "$WORK_DIR/shell-src.tar.gz" --exclude=__pycache__ \
    -C "$SCRIPTS_DIR" ci fivenines_agent fivenines_updater.sh systemd tests \
    -C "$PYTHON_PACKAGES" cryptography "$(cd "$PYTHON_PACKAGES" && ls -d _cffi_backend*.so)"
  # shellcheck disable=SC2086
  scp $SCP_OPTS "$WORK_DIR/shell-src.tar.gz" testuser@127.0.0.1:/tmp/shell-src.tar.gz
  vm_sudo "sh -c 'mkdir -p /root/shell-src && tar -xzof /tmp/shell-src.tar.gz -C /root/shell-src'"

  require_audit
  SHELL_TS=$(vm_sudo "env LC_ALL=C date '+%x %T'")
  SHELL_STATUS=0
  vm_sudo "sh -c 'cd /root/shell-src && python3.11 -m ci.remote_shell_selinux'" || SHELL_STATUS=$?
  # Many connections at once: systemd starts 32 programs side by side.
  if ! vm_sudo "sh -c 'cd /root/shell-src && time python3.11 -m ci.remote_shell_real --again a_burst'"; then
    SHELL_STATUS=1
    vm_sudo "systemctl list-units --all --no-pager 'fivenines-shell@*'" || true
    vm_sudo "journalctl _UID=0 -u 'fivenines-shell@*' --no-pager -n 300" || true
  fi
  # Before the verdict: a denial says why a check failed.
  if ! AVC_SHELL=$(vm_sudo "sh /tmp/avc_search.sh . $SHELL_TS"); then
    echo "[FAIL] The audit log could not be searched"
    exit 1
  elif [ -n "$AVC_SHELL" ]; then
    echo "[FAIL] AVC denials during the session:"
    echo "$AVC_SHELL"
    exit 1
  fi
  echo "[PASS] No AVC denial during the session"
  if [ "$SHELL_STATUS" != 0 ]; then
    echo "[FAIL] The session under SELinux Enforcing"
    exit 1
  fi
  echo "[PASS] A session under SELinux Enforcing"
fi

# ---------------------------------------------------------------
# Summary
# ---------------------------------------------------------------
echo ""
echo "========================================"
echo "  SELINUX VM TEST COMPLETE ($PART)"
echo "========================================"
echo "  VM: RockyLinux 9 (SELinux Enforcing)"
echo "  Tests expected: $TESTS_EXPECTED"
echo "  Tests run:      $TESTS_RUN"
echo "========================================"
if [ "$TESTS_RUN" != "$TESTS_EXPECTED" ]; then
  echo "[FAIL] The tests run are not the tests expected"
  exit 1
fi
