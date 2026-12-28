#!/bin/bash
# ci/test-remote-shell.sh in a virtual machine, under KVM: a system as its makers give it.
#
#   bash ci/test-remote-shell-vm.sh TARBALL IMAGE
#
# At the root of the repository. IMAGE is a cloud image of a Debian or an Ubuntu, which is
# not written to. The `python` of this machine needs pip and tomllib.
set -euo pipefail

tarball=$1 image=$(realpath "$2")
work=$(mktemp -d)
machine=""

leave() {
  status=$?
  if [ "$status" -ne 0 ]; then
    tail -n 60 "$work/console" || true
    inside sudo journalctl --no-pager -n 300 < /dev/null || true
  fi
  if [ -n "$machine" ]; then kill "$machine" || true; fi
  rm -rf "$work"
}
trap leave EXIT

ssh-keygen -q -t ed25519 -N "" -f "$work/key"
printf 'instance-id: shell\nlocal-hostname: shell\n' > "$work/meta-data"
# Its own updates would hold the locks of dpkg that the sessions need.
cat > "$work/user-data" << CONFIG
#cloud-config
users:
  - name: tester
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys: ["$(cat "$work/key.pub")"]
bootcmd:
  - systemctl mask --now apt-daily.timer apt-daily-upgrade.timer
runcmd:
  - apt-get -o Acquire::Retries=3 update -qq
  - apt-get -o Acquire::Retries=3 install -y -qq python3 cron tmux dbus-user-session uidmap btrfs-progs git && touch /var/tmp/ready
CONFIG
genisoimage -quiet -output "$work/seed.iso" -volid cidata -joliet -rock \
  "$work/user-data" "$work/meta-data"
qemu-img create -q -f qcow2 -b "$image" -F qcow2 "$work/disk" 20G

qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 6144 -display none \
  -drive "file=$work/disk,format=qcow2,if=virtio" -cdrom "$work/seed.iso" \
  -netdev user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22 -device virtio-net-pci,netdev=net0 \
  -serial "file:$work/console" &
machine=$!

inside() {
  ssh -q -i "$work/key" -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o ConnectTimeout=5 -o ServerAliveInterval=15 tester@127.0.0.1 "$@"
}

began=$SECONDS
until inside test -e /var/tmp/ready < /dev/null; do
  kill -0 "$machine"
  if [ $((SECONDS - began)) -gt 420 ]; then
    echo "FAIL: the machine is not ready after 7 minutes"
    exit 1
  fi
  sleep 3
done
echo "The machine is ready after $((SECONDS - began)) s"

inside '. /etc/os-release && echo "$PRETTY_NAME, $(uname -rm), $(python3 --version)"' < /dev/null

# The tests' own `cryptography`, that of poetry.lock, for the Python of that machine.
version=$(inside 'python3 -c "import sys; print(*sys.version_info[:2], sep=\".\")"' < /dev/null)
python -c '
import tomllib
for one in tomllib.load(open("poetry.lock", "rb"))["package"]:
    if one["name"] in ("cffi", "cryptography"):
        hashes = ("--hash=" + file["hash"] for file in one["files"])
        print(one["name"] + "==" + one["version"], *hashes)
' > "$work/requirements"
packages=$work/packages
python -m pip install -q --target "$packages" --no-deps --only-binary :all: --require-hashes \
  --python-version "$version" --platform manylinux_2_28_x86_64 --platform manylinux2014_x86_64 \
  -r "$work/requirements"

cp "$tarball" "$work/"
tar -cz --exclude=__pycache__ .git MIN_VERSION ci fivenines_agent releases systemd tests \
  fivenines_setup.sh fivenines_uninstall.sh fivenines_updater.sh \
  -C "$work" "$(basename "$tarball")" \
  -C "$packages" cryptography "$(cd "$packages" && ls -d _cffi_backend*.so)" \
  | inside 'sudo mkdir /root/src && sudo tar -xzo -C /root/src'
inside "sudo sh -c 'cd /root/src && sh ci/test-remote-shell.sh $(basename "$tarball") python3'"
