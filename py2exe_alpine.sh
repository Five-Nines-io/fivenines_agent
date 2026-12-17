#!/usr/bin/env sh

set -e  # Exit immediately on error

echo "Detected architecture: $TARGET_ARCH"

if [ "$TARGET_ARCH" = "arm64" ]; then
    BINARY_NAME="fivenines-agent-alpine-arm64"
else
    BINARY_NAME="fivenines-agent-alpine-amd64"
fi

# Verify Python environment
echo "=== Python Environment Check ==="
echo "Python executable path: $(which python)"
echo "Python version: $(python --version)"
echo "Pip version: $(python -m pip --version)"

# Verify libvirt
echo "=== Libvirt Environment Check ==="
echo "libvirt version: $(pkg-config --modversion libvirt 2>/dev/null || echo 'not found')"

#
# Create virtual environment and install dependencies
#
echo "=== Setting up virtual environment ==="
python -m venv /workspace/venv --clear
. /workspace/venv/bin/activate

# Install the build tools (pip, setuptools, wheel, poetry and its dependencies)
# from the hash-pinned file: nothing is installed unverified.
echo "=== Installing build tools (hash-pinned) ==="
python -m pip install --require-hashes --no-deps --only-binary :all: -r ci/requirements/build-tools.txt

# Install the libvirt-python matching Alpine's libvirt, also hash-pinned. The
# pin names one version, so fail loudly if the base image's libvirt has moved.
echo "=== Installing libvirt-python ==="
LIBVIRT_VERSION=$(pkg-config --modversion libvirt)
if ! grep -q "^libvirt-python==${LIBVIRT_VERSION} " ci/requirements/libvirt-python-alpine.txt; then
    echo "Alpine's libvirt is ${LIBVIRT_VERSION}, but ci/requirements/libvirt-python-alpine.txt pins another libvirt-python."
    echo "Update ci/requirements/libvirt-python-alpine.in and run ci/requirements/compile.sh."
    exit 1
fi
# Built from sdist without isolation, so it uses the pinned setuptools above.
python -m pip install --require-hashes --no-deps --no-build-isolation -r ci/requirements/libvirt-python-alpine.txt

# Test libvirt-python
python -c "import libvirt; print('libvirt-python imported successfully, version:', libvirt.getVersion())"

#
# Configure Poetry (installed above) and install project dependencies
#
echo "=== Installing project dependencies ==="

# Configure Poetry for current venv
poetry config virtualenvs.create false
poetry cache clear --all . || true
poetry config installer.max-workers 1

# pymongo (the mongodb collector) publishes no musllinux and no pure-Python
# wheel, so the wheels-only `poetry install` below cannot install it. Build it
# here from its sdist, hash-pinned in ci/requirements/pymongo-alpine.txt,
# without build isolation, against the hash-pinned backend in
# ci/requirements/pymongo-build.txt (nothing unpinned is fetched); `poetry
# install` then finds the locked version installed and skips it, as the
# manylinux builders do for libvirt-python. The C extensions build with the
# image's gcc; pymongo falls back to pure Python if they do not (slower BSON,
# fine at one tick a minute).
echo "=== Building pymongo from its sdist ==="
LOCKED=$(awk -v name="pymongo" '$0 == "name = \"" name "\"" {getline; gsub(/"/, "", $3); print $3}' poetry.lock)
if [ -z "$LOCKED" ] || ! grep -q "^pymongo==${LOCKED} " ci/requirements/pymongo-alpine.txt; then
    echo "poetry.lock locks pymongo ${LOCKED:-(not found)}, but ci/requirements/pymongo-alpine.txt pins another version."
    echo "Update ci/requirements/pymongo-alpine.in and run ci/requirements/compile.sh."
    exit 1
fi
python -m pip install --require-hashes --no-deps --only-binary :all: -r ci/requirements/pymongo-build.txt
python -m pip install --require-hashes --no-deps --no-build-isolation --no-binary pymongo -r ci/requirements/pymongo-alpine.txt
python -c "import pymongo, bson; print('pymongo', pymongo.version, '- C extensions:', pymongo.has_c() and bson.has_c())"

# Wheels only (hash-checked against poetry.lock): an sdist poetry would have to
# build fetches its build backend unpinned, so that fails instead.
POETRY_INSTALLER_ONLY_BINARY=":all:" poetry install --no-interaction

# That install skips the optional virtualization group, so the Alpine binary
# shipped with neither proxmoxer nor pynvml (--hidden-import only warns about a
# module that is not installed). `poetry install --with virtualization` would
# rebuild libvirt-python from its sdist at poetry.lock's version, so install the
# group's pure-Python packages from their hash-pinned file, wheels only, after
# checking that each pin is the version poetry.lock locks.
echo "=== Installing proxmoxer and pynvml ==="
for pkg in proxmoxer pynvml nvidia-ml-py; do
    LOCKED=$(awk -v name="$pkg" '$0 == "name = \"" name "\"" {getline; gsub(/"/, "", $3); print $3}' poetry.lock)
    if [ -z "$LOCKED" ] || ! grep -q "^${pkg}==${LOCKED} " ci/requirements/alpine-virtualization.txt; then
        echo "poetry.lock locks ${pkg} ${LOCKED:-(not found)}, but ci/requirements/alpine-virtualization.txt pins another version."
        echo "Update ci/requirements/alpine-virtualization.in and run ci/requirements/compile.sh."
        exit 1
    fi
done
python -m pip install --require-hashes --no-deps --only-binary :all: -r ci/requirements/alpine-virtualization.txt

# Remove systemd-watchdog (not needed on Alpine, may fail to import)
pip uninstall -y systemd-watchdog 2>/dev/null || true

# Final verification
echo "=== Final Verification ==="
python -c "import libvirt; print('libvirt version:', libvirt.getVersion())"

# Export dependencies
echo "Exporting dependencies to requirements.txt"
poetry export --without-hashes -o requirements.txt

#
# Find Python shared library for PyInstaller
#
echo "=== Locating Python shared library ==="
PYTHON_LIB=$(find /usr/local/lib -name "libpython3*.so*" -type f 2>/dev/null | head -1)
if [ -z "$PYTHON_LIB" ]; then
    # Alpine Python may have it elsewhere
    PYTHON_LIB=$(python -c "import sysconfig; import os; lib_dir = sysconfig.get_config_var('LIBDIR'); name = sysconfig.get_config_var('LDLIBRARY'); print(os.path.join(lib_dir, name))" 2>/dev/null)
fi

echo "Python shared library: $PYTHON_LIB"

#
# Build the executable
#
echo "=== Building Executable ==="
echo "Building the executable for $TARGET_ARCH (Alpine/musl)"
mkdir -p build dist/linux

# Verify libvirt module
python -c "import libvirt; print('libvirt module path:', libvirt.__file__); print('libvirt version:', libvirt.getVersion())"

# Build with PyInstaller - no need for libcrypt/libtirpc on musl
PYINSTALLER_ARGS="--strip \
    --optimize=2 \
    --exclude-module tkinter \
    --exclude-module unittest \
    --exclude-module pdb \
    --exclude-module doctest \
    --exclude-module test \
    --exclude-module distutils \
    --exclude-module systemd_watchdog \
    --noconfirm \
    --onedir \
    --name $BINARY_NAME \
    --workpath ./build/tmp \
    --distpath ./build \
    --clean \
    --hidden-import=libvirt \
    --hidden-import=libvirtmod \
    --hidden-import=proxmoxer.backends \
    --hidden-import=proxmoxer.backends.https \
    --hidden-import=pynvml \
    --hidden-import=scramp \
    --hidden-import=dateutil.parser \
    --hidden-import=paho.mqtt.client \
    --hidden-import=pymysql \
    --collect-submodules pymongo \
    --collect-submodules bson \
    --copy-metadata pg8000 \
    --copy-metadata scramp"

if [ -n "$PYTHON_LIB" ] && [ -f "$PYTHON_LIB" ]; then
    echo "Adding Python shared library: $PYTHON_LIB"
    pyinstaller $PYINSTALLER_ARGS \
        --add-binary "$PYTHON_LIB:." \
        --add-binary "/usr/lib/libz.so.1:." \
        ./py2exe_entrypoint.py
else
    echo "No Python shared library found, building without it"
    pyinstaller $PYINSTALLER_ARGS \
        --add-binary "/usr/lib/libz.so.1:." \
        ./py2exe_entrypoint.py
fi

# Verify built binary
echo "=== Binary Verification ==="
echo "Directory contents:"
ls -lh ./build/$BINARY_NAME/
echo "Executable size: $(ls -lh ./build/$BINARY_NAME/$BINARY_NAME | awk '{print $5}')"
echo "Total directory size: $(du -sh ./build/$BINARY_NAME | awk '{print $1}')"
echo "Binary dependencies:"
ldd ./build/$BINARY_NAME/$BINARY_NAME | head -10 || echo "ldd check failed"

# Quick test. --check-imports imports the agent and every collector (incl.
# pg8000, which reads its package metadata at import), plus each optional module
# named below -- the ones the agent imports under try/except ImportError or only
# inside a collector (pymongo, pymysql and the cryptography module its RSA
# authentication imports under try/except), and would otherwise silently go without -- so a
# failure here means a missing
# hidden import, dependency or metadata: fail the build rather than ship it.
# Keep the list in step with the hidden imports above and with the alpine-*
# list in ci/test-distro.sh (systemd_watchdog is excluded on Alpine).
# --version no longer does: it exits before the agent is imported, to stay fast.
CHECK_IMPORTS="pymongo pymysql cryptography.hazmat.primitives.asymmetric.padding libvirt pynvml proxmoxer.backends.https"
echo "=== Testing Built Binary ==="
# shellcheck disable=SC2086 # CHECK_IMPORTS is a word list
if ! ./build/$BINARY_NAME/$BINARY_NAME --check-imports $CHECK_IMPORTS; then
    echo "Smoke check FAILED: built binary cannot import the agent or an optional module in CHECK_IMPORTS (the traceback above names it). Aborting."
    exit 1
fi
if ! ./build/$BINARY_NAME/$BINARY_NAME --version; then
    echo "Smoke check FAILED: built binary cannot run --version. Aborting."
    exit 1
fi

# The modules this smoke check named, shipped beside the binary: the updater
# runs the same --check-imports, as the agent account, before it switches
# to this build (fivenines_updater.sh, stage_tarball).
printf '%s\n' "$CHECK_IMPORTS" > ./build/$BINARY_NAME/CHECK_IMPORTS

# Move to final location
mv ./build/$BINARY_NAME ./dist/linux/

#
# Clean up
#
echo "=== Cleanup ==="
rm -rf ./build/tmp ./build/*.spec

# Reset Poetry
echo "Resetting environment"
poetry config virtualenvs.create true
deactivate

echo "[OK] Alpine build completed successfully!"
echo "Output directory: ./dist/linux/$BINARY_NAME/"
echo "Executable: ./dist/linux/$BINARY_NAME/$BINARY_NAME"
echo ""
echo "The distribution is built with musl libc for Alpine Linux compatibility."
