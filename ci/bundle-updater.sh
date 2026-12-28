#!/bin/sh
# Put the updater, the startup definitions it installs and the remote shell's
# units into an agent release tree, before the tarball is made:
#
#   ci/bundle-updater.sh dist/linux/fivenines-agent-linux-amd64
#
# The updater installs a release's own updater and units only once that
# release is committed healthy (fivenines_updater.sh, finish_commit), and
# the tarball is covered by the release's signed SHA256SUMS, so they come
# with the build they were tested with rather than from a second download.
set -eu

TREE="$1"
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=$(basename "$TREE")

if [ ! -f "${TREE}/${BIN}" ]; then
    echo "ERROR: ${TREE}/${BIN} not found" >&2
    exit 1
fi
if [ ! -s "${TREE}/CHECK_IMPORTS" ]; then
    echo "ERROR: ${TREE}/CHECK_IMPORTS not found (py2exe.sh writes it)" >&2
    exit 1
fi

mkdir -p "${TREE}/updater"
for f in fivenines_updater.sh fivenines-agent.service fivenines-agent.openrc \
    fivenines-agent-updater.service fivenines-agent-updater.path \
    fivenines-agent-updater.timer fivenines-agent-updater.openrc MIN_VERSION; do
    cp "${ROOT}/${f}" "${TREE}/updater/${f}"
done
chmod 755 "${TREE}/updater/fivenines_updater.sh"
chmod 644 "${TREE}/updater/fivenines-agent.service" "${TREE}/updater/MIN_VERSION" \
    "${TREE}/updater/fivenines-agent-updater.service" \
    "${TREE}/updater/fivenines-agent-updater.path" \
    "${TREE}/updater/fivenines-agent-updater.timer"
chmod 755 "${TREE}/updater/fivenines-agent.openrc" \
    "${TREE}/updater/fivenines-agent-updater.openrc"

# The units of the remote shell, in a directory of their own: no updater
# installs what it finds here. They are put on a machine only when it asks for
# the shell, and an update then keeps them the release's.
mkdir -p "${TREE}/shell"
for f in "${ROOT}/systemd/"fivenines-shell*; do
    cp "$f" "${TREE}/shell/"
    chmod 644 "${TREE}/shell/${f##*/}"
done
echo "Bundled the updater into ${TREE}/updater, the remote shell's units into ${TREE}/shell"
