#!/usr/bin/env bash
# Assemble a Synology SPK package from a built binary.
#
# Usage: ./synology/build_spk.sh <version> <arch>
#   version: agent version string, e.g. 1.5.4
#   arch:    x86_64 or aarch64
#
# Prerequisites: run py2exe.sh with SYNOLOGY=1 first to produce the binary.

set -e

VERSION=${1:?"Usage: $0 <version> <arch>"}
ARCH=${2:?"Usage: $0 <version> <arch>"}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${REPO_ROOT:-$(dirname "$SCRIPT_DIR")}"

if [ "$ARCH" = "x86_64" ]; then
    BINARY_ARCH="amd64"
elif [ "$ARCH" = "aarch64" ]; then
    BINARY_ARCH="arm64"
else
    echo "Unsupported arch: $ARCH (use x86_64 or aarch64)"
    exit 1
fi

BINARY_DIR="${REPO_ROOT}/dist/linux/fivenines-agent-synology-${BINARY_ARCH}"
BINARY="${BINARY_DIR}/fivenines-agent"
SPK_NAME="fivenines-agent-${VERSION}-${ARCH}.spk"
BUILD_DIR="/tmp/spkbuild-$$"

if [ ! -f "${BINARY}" ]; then
    echo "Binary not found: ${BINARY}"
    echo "Run SYNOLOGY=1 TARGET_ARCH=amd64 ./py2exe.sh (or arm64) first."
    exit 1
fi

echo "=== Building SPK: ${SPK_NAME} ==="
echo "Version: ${VERSION}  Arch: ${ARCH}  Binary: ${BINARY}"

# Create build workspace
rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}/package/bin"
mkdir -p "${BUILD_DIR}/package/conf"
mkdir -p "${BUILD_DIR}/scripts"
mkdir -p "${BUILD_DIR}/conf"
mkdir -p "${BUILD_DIR}/WIZARD_UIFILES"

# Copy binary payload
cp "${BINARY}" "${BUILD_DIR}/package/bin/fivenines-agent"
chmod +x "${BUILD_DIR}/package/bin/fivenines-agent"

# Copy all files from the binary dist dir (shared libs, etc.)
rsync -a --exclude "fivenines-agent" \
    "${BINARY_DIR}/" "${BUILD_DIR}/package/bin/"

# Copy logrotate config into the package payload so it lands in target/conf/
cp "${SCRIPT_DIR}/conf/logrotate.conf" "${BUILD_DIR}/package/conf/"

# Create package.tgz
echo "Creating package.tgz..."
tar czf "${BUILD_DIR}/package.tgz" -C "${BUILD_DIR}/package" .

# Fill in INFO template
sed \
    -e "s/{{VERSION}}/${VERSION}/g" \
    -e "s/{{ARCH}}/${ARCH}/g" \
    "${SCRIPT_DIR}/INFO.template" > "${BUILD_DIR}/INFO"

# Copy scripts and config
cp "${SCRIPT_DIR}/scripts/start-stop-status" "${BUILD_DIR}/scripts/"
# preinst and postinst read the server's address with the function every other
# installer reads it with, put here in place of their #{{server_url}} line.
SERVER_URL_FUNCTION="${BUILD_DIR}/server_url"
sed -n '/^server_url() {$/,/^}$/p' \
    "$(dirname "${SCRIPT_DIR}")/fivenines_common.sh" > "${SERVER_URL_FUNCTION}"
if [ ! -s "${SERVER_URL_FUNCTION}" ]; then
    echo "server_url not found in fivenines_common.sh"
    exit 1
fi
for script in preinst postinst; do
    sed -e "/^#{{server_url}}\$/r ${SERVER_URL_FUNCTION}" -e '/^#{{server_url}}$/d' \
        "${SCRIPT_DIR}/scripts/${script}" > "${BUILD_DIR}/scripts/${script}"
done
chmod +x "${BUILD_DIR}"/scripts/*
cp "${SCRIPT_DIR}/conf/privilege" "${BUILD_DIR}/conf/"
cp "${SCRIPT_DIR}/WIZARD_UIFILES/install_uifile" "${BUILD_DIR}/WIZARD_UIFILES/"
cp "${SCRIPT_DIR}/PACKAGE_ICON.PNG" "${BUILD_DIR}/"
cp "${SCRIPT_DIR}/PACKAGE_ICON_256.PNG" "${BUILD_DIR}/"

# Assemble SPK (it's a tar archive)
echo "Assembling SPK..."
OUTPUT_DIR="${REPO_ROOT}/dist/synology"
mkdir -p "${OUTPUT_DIR}"
tar cf "${OUTPUT_DIR}/${SPK_NAME}" \
    -C "${BUILD_DIR}" \
    INFO \
    package.tgz \
    scripts \
    conf \
    WIZARD_UIFILES \
    PACKAGE_ICON.PNG \
    PACKAGE_ICON_256.PNG

# Clean up
rm -rf "${BUILD_DIR}"

echo ""
echo "[OK] SPK created: ${OUTPUT_DIR}/${SPK_NAME}"
echo "Install via Synology Package Center > Manual Install."
