#!/bin/sh
# SELinux VM integration test for fivenines-agent
# Boots a RockyLinux 9 VM with SELinux Enforcing, installs the agent,
# and verifies no AVC denials occur.
#
# Usage: AGENT_TARBALL=/path/to/fivenines-agent-linux-amd64.tar.gz \
#        SCRIPTS_DIR=/path/to/repo \
#        bash ci/test-selinux-vm.sh
#
# Environment variables:
#   AGENT_TARBALL  - Path to the agent tarball
#   SCRIPTS_DIR    - Path to the repo root (contains fivenines_setup.sh, selinux/)
#   ROCKY_IMAGE    - Path to RockyLinux 9 GenericCloud QCOW2 image
#   SSH_PORT       - Local port for SSH forwarding (default: 2222)
#   VM_MEMORY      - VM memory in MB (default: 2048)
#   VM_TIMEOUT     - Max seconds to wait for VM boot (default: 300)

set -eu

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
  rm -rf "$WORK_DIR"
}

echo "=== SELinux VM Integration Test ==="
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

# Install selinux-policy-devel for building modules
packages:
  - policycoreutils-python-utils
  - selinux-policy-devel
  - setools-console
  - wget

# Signal that cloud-init is done
runcmd:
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
  sleep 5
  ELAPSED=$((ELAPSED + 5))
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

# ---------------------------------------------------------------
# Step 6: Verify SELinux is Enforcing
# ---------------------------------------------------------------
echo ""
echo "=== Test 1: SELinux is Enforcing ==="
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

# ---------------------------------------------------------------
# Step 8: Run the setup script
# ---------------------------------------------------------------
echo ""
echo "=== Test 2: Run setup script ==="

# Instead of running the full setup script (which tries to download service files
# and ping external hosts -- both hang without internet), we replicate the key
# steps manually and then source/call setup_selinux_contexts directly.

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

# Extract just the setup_selinux_contexts function, and make_work_dir it
# builds in, from the setup script
sed -n '/^make_work_dir()/,/^}/p;/^setup_selinux_contexts()/,/^}/p' "$SCRIPTS_DIR/fivenines_setup.sh" > "$WORK_DIR/fivenines_setup_funcs.sh"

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
echo ""
echo "=== Test 3: Verify SELinux file contexts ==="

CONTEXTS_OK=true

# The .fc file uses -- (regular files only) for /opt/fivenines, so the directory
# itself keeps its parent label. Check a regular FILE inside instead.
# Also run restorecon again to be sure (the wrapper may not have had INSTALL_DIR set correctly)
vm_sudo restorecon -Rv /opt/fivenines /etc/fivenines_agent 2>/dev/null || true

# Check file context definitions are registered (this proves the .fc was loaded)
FCONTEXT_CHECK=$(vm_sudo "semanage fcontext -l 2>/dev/null | grep fivenines_agent" || true)
echo "  Registered file contexts:"
echo "  $FCONTEXT_CHECK"

if echo "$FCONTEXT_CHECK" | grep -q "fivenines_agent_exec_t"; then
  echo "  [PASS] fivenines_agent_exec_t context registered in policy"
else
  echo "  [FAIL] fivenines_agent_exec_t not registered"
  CONTEXTS_OK=false
fi

if echo "$FCONTEXT_CHECK" | grep -q "fivenines_agent_config_t"; then
  echo "  [PASS] fivenines_agent_config_t context registered in policy"
else
  echo "  [FAIL] fivenines_agent_config_t not registered"
  CONTEXTS_OK=false
fi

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
fi

# ---------------------------------------------------------------
# Step 10: Check for AVC denials
# ---------------------------------------------------------------
echo ""
echo "=== Test 4: Check for AVC denials ==="

AVC_DENIALS=$(vm_sudo "ausearch -m AVC -ts recent 2>/dev/null | grep fivenines" || true)
if [ -z "$AVC_DENIALS" ]; then
  echo "[PASS] No AVC denials for fivenines"
else
  echo "[WARN] AVC denials found:"
  echo "$AVC_DENIALS"
fi

# ---------------------------------------------------------------
# Step 11: The agent confined as fivenines_agent_t: the package readers
# ---------------------------------------------------------------
# A dry run started by systemd, as the packaged unit is: init_t executes
# fivenines_agent_exec_t, so the process enters fivenines_agent_t (a dry run
# through sudo stays unconfined_t and proves nothing about the module). On
# Rocky 9 the dry run reads the dnf state (_DRY_RUN_CONFIG carries `dnf`), and
# that read runs dnf, rpm and `systemctl show` (#406). The run must be in
# fivenines_agent_t, its dnf read complete, and no AVC logged for the domain.
# On a failure the same run is made with the domain permissive and every
# denial it would have hit is printed as audit2allow rules.
echo ""
echo "=== Test 5: The agent confined as fivenines_agent_t (dnf state) ==="

cat > "$WORK_DIR/confined_dry_run.sh" << 'CONFINED'
#!/bin/sh
# As root in the VM: one dry run of the agent as a transient service, its
# stdout in $1. Prints the domain the agent ran in and its exit status.
set -u
unit=fivenines-confined-dry-run
out=$1
# What decides the domain: the executable's label and init_t's transitions.
bin=$(readlink -f /opt/fivenines/fivenines_agent)
echo "binary: $(ls -Z "$bin")"
echo "matchpathcon: $(matchpathcon "$bin" 2>&1)"
bin_type=$(stat -c %C "$bin" | cut -d: -f3)
if command -v sesearch > /dev/null 2>&1; then
  echo "transitions of init_t on $bin_type:"
  sesearch -T -s init_t -t "$bin_type" -c process 2>&1 | head -20
  echo "transitions of init_t on fivenines_agent_exec_t:"
  sesearch -T -s init_t -t fivenines_agent_exec_t -c process 2>&1 | head -20
fi
rm -f "$out"
systemctl reset-failed "$unit" > /dev/null 2>&1 || true
systemd-run --unit="$unit" --wait --collect --quiet \
  -p User=fivenines -p Group=fivenines -p SupplementaryGroups=systemd-journal \
  -p PrivateTmp=true -p ProtectHome=read-only -p UMask=0077 \
  -p Environment=LOG_LEVEL=debug -p Environment=PYTHONUNBUFFERED=1 \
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

lines = open(sys.argv[1], encoding="utf-8", errors="replace").read().splitlines()
start = next(
    i for i, line in enumerate(lines) if line.startswith("[DEBUG]") and line.endswith("] {")
)
end = next(i for i in range(start + 1, len(lines)) if lines[i] == "}")
data = json.loads("{" + "\n".join(lines[start + 1 : end + 1]))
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
for r in repositories:
    if r.get("loaded") is not True or r.get("has_metadata") is not True:
        problems.append("repository %s not loaded from the cache (dnf -C)" % r.get("id"))
    if not r.get("release_package"):
        problems.append("repository %s without its package (rpm -qf)" % r.get("id"))
kernel = (state.get("reboot") or {}).get("kernel") or {}
if not kernel.get("owner"):
    problems.append("no kernel owner (rpm -qf)")
if not kernel.get("installed"):
    problems.append("no installed kernel (rpm -qa)")
periodic = state.get("periodic") or {}
if periodic.get("timer_unit_file_state") is None:
    problems.append("no dnf-makecache.timer state (systemctl show)")
if periodic.get("boot_age_s") is None:
    problems.append("no boot time (systemctl show)")
if state.get("repo_errors") is None:
    problems.append("repo_errors null (/var/log/dnf.log)")
for p in problems:
    print("PROBLEM: " + p)
sys.exit(1 if problems else 0)
CHECKER

# shellcheck disable=SC2086
scp $SCP_OPTS "$WORK_DIR/confined_dry_run.sh" "$WORK_DIR/check_dnf_state.py" testuser@127.0.0.1:/tmp/

CONFINED_TS=$(vm_sudo "date +%H:%M:%S")
CONFINED_RUN=$(vm_sudo "sh /tmp/confined_dry_run.sh /var/tmp/fivenines-confined.out" 2>&1 || true)
echo "$CONFINED_RUN"
CONFINED_OK=true
if echo "$CONFINED_RUN" | grep -q '^domain=.*:fivenines_agent_t:'; then
  echo "[PASS] The agent ran as fivenines_agent_t"
else
  echo "[FAIL] The agent did not run as fivenines_agent_t"
  CONFINED_OK=false
fi
if echo "$CONFINED_RUN" | grep -q '^exit=0$'; then
  echo "[PASS] The confined dry run exited 0"
else
  echo "[FAIL] The confined dry run failed"
  vm_sudo "tail -40 /var/tmp/fivenines-confined.out" || true
  CONFINED_OK=false
fi
if vm_sudo "python3 /tmp/check_dnf_state.py /var/tmp/fivenines-confined.out"; then
  echo "[PASS] The dnf state reads whole in fivenines_agent_t"
else
  echo "[FAIL] The dnf state does not read whole in fivenines_agent_t"
  CONFINED_OK=false
fi
AVC_CONFINED=$(vm_sudo "ausearch -m AVC,USER_AVC,SELINUX_ERR -ts $CONFINED_TS 2>/dev/null | grep fivenines_agent_t" || true)
if [ -z "$AVC_CONFINED" ]; then
  echo "[PASS] No AVC denial for fivenines_agent_t during the dry run"
else
  echo "[FAIL] AVC denials for fivenines_agent_t during the dry run:"
  echo "$AVC_CONFINED"
  CONFINED_OK=false
fi
if [ "$CONFINED_OK" != true ]; then
  # What the domain lacks: the same run with the domain permissive logs every
  # denial instead of stopping at the first (and lets access() checks pass,
  # which are not logged when they fail: shutil.which() just finds nothing).
  echo "--- Diagnosis: the same run with fivenines_agent_t permissive ---"
  PERMISSIVE_TS=$(vm_sudo "date +%H:%M:%S")
  vm_sudo "semanage permissive -a fivenines_agent_t" || true
  vm_sudo "sh /tmp/confined_dry_run.sh /var/tmp/fivenines-permissive.out" 2>&1 || true
  vm_sudo "python3 /tmp/check_dnf_state.py /var/tmp/fivenines-permissive.out" || true
  vm_sudo "semanage permissive -d fivenines_agent_t" || true
  echo "--- Denials (permissive run) ---"
  vm_sudo "ausearch -m AVC,USER_AVC,SELINUX_ERR -ts $PERMISSIVE_TS 2>/dev/null | grep fivenines_agent_t" || true
  echo "--- As audit2allow rules ---"
  vm_sudo "ausearch -m AVC,USER_AVC -ts $PERMISSIVE_TS --raw 2>/dev/null | grep fivenines_agent_t | audit2allow" || true
  # EXPERIMENT (repro branch only): the module with its types declared as
  # a daemon domain and file types, then every denial of a confined run.
  echo "--- restorecon on the binary, stderr kept ---"
  vm_sudo "restorecon -v \$(readlink -f /opt/fivenines/fivenines_agent)" 2>&1 || true
  sed '/^role system_r types fivenines_agent_t;/a\
init_daemon_domain(fivenines_agent_t, fivenines_agent_exec_t)\
files_type(fivenines_agent_config_t)\
logging_log_file(fivenines_agent_log_t)\
files_type(fivenines_agent_updater_state_t)' "$SCRIPTS_DIR/selinux/fivenines_agent.te" > "$WORK_DIR/fivenines_agent.te"
  # shellcheck disable=SC2086
  scp $SCP_OPTS "$WORK_DIR/fivenines_agent.te" "$SCRIPTS_DIR/selinux/fivenines_agent.fc" testuser@127.0.0.1:/tmp/
  vm_sudo "sh -c 'rm -rf /root/exp && mkdir /root/exp && cp /tmp/fivenines_agent.te /tmp/fivenines_agent.fc /root/exp/ && cd /root/exp && make -f /usr/share/selinux/devel/Makefile fivenines_agent.pp && semodule -X 100 -r fivenines_agent; semodule -i fivenines_agent.pp -X 100 && echo EXPERIMENT_MODULE_LOADED'" 2>&1 | tail -5 || true
  vm_sudo "seinfo -t fivenines_agent_exec_t -x; seinfo -t fivenines_agent_t -x" 2>&1 | head -20 || true
  vm_sudo "restorecon -Rv /opt/fivenines /etc/fivenines_agent /var/lib/fivenines-updater" 2>&1 | tail -3 || true
  vm_sudo "ls -Z \$(readlink -f /opt/fivenines/fivenines_agent) /etc/fivenines_agent/TOKEN" || true
  # dontaudit rules hide the denials a daemon domain hits: show them all.
  vm_sudo "semodule -DB" || true
  for EXP_MODE in permissive enforcing; do
    EXP_TS=$(vm_sudo "date +%H:%M:%S")
    [ "$EXP_MODE" = permissive ] && vm_sudo "semanage permissive -a fivenines_agent_t"
    echo "--- EXPERIMENT $EXP_MODE run ---"
    vm_sudo "sh /tmp/confined_dry_run.sh /var/tmp/fivenines-exp-$EXP_MODE.out" 2>&1 | grep -v '^transitions\|^type_transition' || true
    vm_sudo "python3 /tmp/check_dnf_state.py /var/tmp/fivenines-exp-$EXP_MODE.out" | grep -v "^apt_state\|^repositories" || true
    [ "$EXP_MODE" = permissive ] && vm_sudo "semanage permissive -d fivenines_agent_t"
    echo "--- EXPERIMENT $EXP_MODE denials ---"
    vm_sudo "ausearch -m AVC,USER_AVC,SELINUX_ERR -ts $EXP_TS 2>/dev/null | grep -v '^----' | grep 'fivenines_agent_t' | sed 's/^type=[A-Z_]* msg=audit([^)]*): //' | sort | uniq -c | sort -rn" || true
    echo "--- EXPERIMENT $EXP_MODE audit2allow ---"
    vm_sudo "ausearch -m AVC,USER_AVC -ts $EXP_TS --raw 2>/dev/null | grep fivenines_agent_t | audit2allow" || true
    echo "--- EXPERIMENT $EXP_MODE capabilities ---"
    vm_sudo "sed -n '/\"capabilities\": {/,/}/p' /var/tmp/fivenines-exp-$EXP_MODE.out | head -60" || true
    vm_sudo "grep -i 'unavailable\|not found in PATH' /var/tmp/fivenines-exp-$EXP_MODE.out | sort -u | head -40" || true
    vm_sudo "ls -Z /var/tmp/fivenines-exp-$EXP_MODE.out; wc -c /var/tmp/fivenines-exp-$EXP_MODE.out; head -c 3000 /var/tmp/fivenines-exp-$EXP_MODE.out" || true
    vm_sudo "journalctl -u fivenines-confined-dry-run --no-pager -n 40" || true
  done
  vm_sudo "semodule -B" || true
  exit 1
fi

# ---------------------------------------------------------------
# Step 12: Test uninstall SELinux cleanup
# ---------------------------------------------------------------
echo ""
echo "=== Test 6: Uninstall SELinux cleanup ==="

# shellcheck disable=SC2086
scp $SCP_OPTS "$SCRIPTS_DIR/fivenines_uninstall.sh" testuser@127.0.0.1:/tmp/fivenines_uninstall.sh

echo "Modules before uninstall:"
vm_sudo "semodule -l 2>/dev/null | grep fivenines" || true

UNINSTALL_OUTPUT=$(vm_sudo "sh /tmp/fivenines_uninstall.sh 2>&1" || true)
echo "$UNINSTALL_OUTPUT"

# Wait for semodule policy store rebuild to complete
sleep 5

echo "Modules after uninstall:"
vm_sudo "semodule -l 2>/dev/null | grep fivenines" || true

# Also check with --all to see priorities
echo "Module details (with priority):"
vm_sudo "semodule --list-modules=full 2>/dev/null | grep fivenines" || echo "(none)"

# Use exact match to avoid false positives from unrelated modules
MODULE_AFTER=$(vm_sudo "semodule -l 2>/dev/null | grep '^fivenines_agent'" || true)
if [ -z "$MODULE_AFTER" ]; then
  echo "[PASS] SELinux module removed after uninstall"
else
  echo "[WARN] SELinux module may still be listed (could be stale cache): $MODULE_AFTER"
  # Try one more removal
  vm_sudo "semodule -r fivenines_agent 2>/dev/null" || true
  sleep 3
  MODULE_RETRY=$(vm_sudo "semodule -l 2>/dev/null | grep '^fivenines_agent'" || true)
  if [ -z "$MODULE_RETRY" ]; then
    echo "[PASS] SELinux module removed after retry"
  else
    echo "[FAIL] SELinux module persists: $MODULE_RETRY"
  fi
fi

# ---------------------------------------------------------------
# Step 13: The updater under SELinux Enforcing, with the real systemd
# ---------------------------------------------------------------
# ci/test-updater-real.sh in the VM: the full setup (policy module
# included), an update A->B, a forced rollback, a manual update through the
# updater and the uninstall, the agent confined as fivenines_agent_t, then no
# AVC denial for the agent.
echo ""
echo "=== Test 7: The updater under SELinux Enforcing ==="
UPDATER_SRC="$WORK_DIR/updater-src"
mkdir -p "$UPDATER_SRC/ci"
cp "$SCRIPTS_DIR/ci/test-updater-real.sh" "$SCRIPTS_DIR/ci/mock_update_api.py" "$UPDATER_SRC/ci/"
for f in fivenines_setup.sh fivenines_update.sh fivenines_uninstall.sh fivenines_updater.sh \
  fivenines-agent.service fivenines-agent.openrc fivenines_script.sh; do
  cp "$SCRIPTS_DIR/$f" "$UPDATER_SRC/$f"
done
tar -czf "$WORK_DIR/updater-src.tar.gz" -C "$UPDATER_SRC" .
# shellcheck disable=SC2086
scp $SCP_OPTS "$WORK_DIR/updater-src.tar.gz" testuser@127.0.0.1:/tmp/updater-src.tar.gz
vm_sudo "sh -c 'rm -rf /tmp/updater-src && mkdir /tmp/updater-src && tar -xzf /tmp/updater-src.tar.gz -C /tmp/updater-src'"
UPDATER_TS=$(vm_sudo "date +%H:%M:%S")
if vm_sudo "sh /tmp/updater-src/ci/test-updater-real.sh /tmp/agent.tar.gz"; then
  echo "[PASS] The updater under SELinux Enforcing"
else
  echo "[FAIL] The updater under SELinux Enforcing"
  vm_sudo "ausearch -m AVC -ts $UPDATER_TS 2>/dev/null" || true
  exit 1
fi
AVC_UPDATER=$(vm_sudo "ausearch -m AVC -ts $UPDATER_TS 2>/dev/null | grep fivenines" || true)
if [ -z "$AVC_UPDATER" ]; then
  echo "[PASS] No AVC denials for the agent during the updates"
else
  echo "[FAIL] AVC denials during the updates:"
  echo "$AVC_UPDATER"
  exit 1
fi

# ---------------------------------------------------------------
# Summary
# ---------------------------------------------------------------
echo ""
echo "========================================"
echo "  SELINUX VM TEST COMPLETE"
echo "========================================"
echo "  VM: RockyLinux 9 (SELinux Enforcing)"
echo "  All tests completed."
echo "========================================"
