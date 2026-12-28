#!/bin/sh
# The remote shell on this machine: the built agent where the installers put it, every
# session of ci/remote_shell_real.py, each release of `releases` with this build, both
# ways, then all of it taken away under a session.
#
#   sh ci/test-remote-shell.sh TARBALL PYTHON
#
# As root, at the root of the repository, with its tags. Only on a throwaway machine.
# `releases` holds what ci/remote_shell_releases.py asks for. PYTHON needs `cryptography`.
set -eu

tree=$(basename "$1" .tar.gz)
useradd --system --user-group --no-create-home fivenines
mkdir -m 755 /opt/fivenines
tar -xzof "$1" -C /opt/fivenines
ln -s "$tree/$tree" /opt/fivenines/fivenines_agent

# Each is played, so that one that fails does not hide what the next ones say.
failed=0
"$2" -m ci.remote_shell_real || failed=1
"$2" -m ci.remote_shell_releases releases || failed=1
# Last: the uninstaller takes the agent and the shell off this machine.
"$2" -m ci.remote_shell_removal || failed=1
exit "$failed"
