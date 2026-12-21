#!/usr/bin/env bash

# Build Linux agent binary (glibc, manylinux). Set SYNOLOGY=1 for Synology DSM variant
# (excludes libvirt, systemd-watchdog, proxmoxer). Run inside manylinux Docker.
#
# Usage: TARGET_ARCH=amd64 ./py2exe.sh
#        TARGET_ARCH=arm64 ./py2exe.sh
#        SYNOLOGY=1 TARGET_ARCH=amd64 ./py2exe.sh

set -e  # Exit immediately on error

# Source the profile to get the correct Python in PATH (manylinux setup)
source /etc/profile

# Detect OS for path separator
if [ "$RUNNER_OS" == 'Windows' ]; then
    PATH_SEPARATOR=";"
else
    PATH_SEPARATOR=":"
fi

echo "Detected architecture: $TARGET_ARCH"
[ -n "${SYNOLOGY:-}" ] && echo "Build variant: Synology DSM"

if [[ "$TARGET_ARCH" == "arm64" ]]; then
    export CC=aarch64-redhat-linux-gcc
    export CXX=aarch64-redhat-linux-g++
    ARCH_SUFFIX="arm64"
elif [[ "$TARGET_ARCH" == "arm" ]]; then
    export CC=arm-linux-gnueabi-gcc
    export CXX=arm-linux-gnueabi-g++
    ARCH_SUFFIX="arm"
else
    export CC=gcc
    export CXX=g++
    ARCH_SUFFIX="amd64"
fi

if [ -n "${SYNOLOGY:-}" ]; then
    BINARY_NAME="fivenines-agent"
    DIR_NAME="fivenines-agent-synology-${ARCH_SUFFIX}"
else
    BINARY_NAME="fivenines-agent-linux-${ARCH_SUFFIX}"
fi

# Verify we're using the correct Python from manylinux
echo "=== Python Environment Check ==="
echo "Python executable path: $(which python)"
echo "Python version: $(python --version)"
echo "Pip version: $(python -m pip --version)"

if [ -z "${SYNOLOGY:-}" ]; then
    # Verify libvirt library (should be our custom built libvirt 6.10.0)
    echo "=== Libvirt Environment Check ==="
    echo "Checking for libvirt libraries:"
    ls -la /usr/lib64/libvirt.so* 2>/dev/null || echo "Custom libvirt not found"
    ls -la /usr/lib64/libvirt.so* 2>/dev/null || echo "System libvirt not found"
    echo "PKG_CONFIG_PATH: $PKG_CONFIG_PATH"
    echo "libvirt version: $(pkg-config --modversion libvirt 2>/dev/null || echo 'not found')"
fi

#
# Build environment: prefer the image-baked venv. The builder image
# (Dockerfile / Dockerfile.arm) bakes /opt/venv with poetry + all locked deps,
# keyed on pyproject.toml + poetry.lock, so this no longer runs on every build.
# Here we install ONLY the root project, editable from the mounted source, so the
# frozen binary carries this commit's code + version metadata (deps stay baked).
# Falls back to building the whole environment from scratch for local/non-image
# runs (kept in sync with the Dockerfile bake).
#
if [ -d /opt/venv ]; then
    echo "=== Using pre-baked build venv (/opt/venv) ==="
    # shellcheck disable=SC1091
    source /opt/venv/bin/activate
    if [ -z "$VIRTUAL_ENV" ]; then
        echo "Failed to activate /opt/venv. Exiting."
        exit 1
    fi
    echo "Installing root project (editable, no deps) from the mounted source"
    # No build isolation: the build backend (poetry-core) is already in the
    # venv from the hash-pinned build tools; isolation would fetch it unpinned.
    pip install -e . --no-deps --no-build-isolation || {
        echo "Root project install failed. Exiting."
        exit 1
    }
else
echo "=== No pre-baked venv found; building environment from scratch (fallback) ==="

# Create the virtual environment (the stdlib venv module; nothing to install)
echo "Creating virtual environment"
if ! python -m venv /workspace/venv --clear; then
    echo "Failed to create virtual environment. Reinstalling dependencies and retrying..."
    python -m ensurepip --default-pip || {
        echo "Failed to ensure pip. Exiting."
        exit 1
    }
    python -m venv /workspace/venv --clear || {
        echo "Retry failed. Exiting."
        exit 1
    }
fi

# Verify virtual environment creation
if [ ! -f "/workspace/venv/bin/python" ]; then
    echo "Virtual environment creation failed. Exiting."
    ls -al /workspace/venv  # List directory contents for debugging
    exit 1
fi

# Activate the virtual environment
echo "Activating virtual environment"
source /workspace/venv/bin/activate || {
    echo "Failed to activate virtual environment. Exiting."
    exit 1
}

# Verify activation
if [ -z "$VIRTUAL_ENV" ]; then
    echo "Virtual environment activation failed. Exiting."
    exit 1
fi

# Install the build tools (pip, setuptools, wheel, poetry and its dependencies)
# from the same hash-pinned file the builder images use.
echo "=== Installing build tools (hash-pinned) ==="
python -m pip install --require-hashes --no-deps --only-binary :all: -r ci/requirements/build-tools.txt || {
    echo "Failed to install the build tools. Exiting."
    exit 1
}
poetry config virtualenvs.create false
poetry cache clear --all . || true
poetry config installer.max-workers 1

if [ -n "${SYNOLOGY:-}" ]; then
    # Synology: skip the virtualization group (libvirt, systemd-watchdog, proxmoxer)
    echo "=== Installing without virtualization dependencies (Synology) ==="
    POETRY_INSTALLER_ONLY_BINARY=":all:" poetry install --no-interaction --without virtualization || {
        echo "Poetry installation failed. Exiting."
        exit 1
    }
    if python -c "import libvirt" 2>/dev/null; then
        echo "WARNING: libvirt is still importable (unexpected)"
    else
        echo "Confirmed: libvirt not available (expected)"
    fi
else
    # Full build: install libvirt-python then Poetry
    echo "=== Installing libvirt-python ==="
    pkg-config --exists libvirt || {
        echo "libvirt development headers not found."
        echo "PKG_CONFIG_PATH: $PKG_CONFIG_PATH"
        exit 1
    }
    # Hash-pinned, built without isolation so it uses the pinned setuptools. It
    # must be the version poetry.lock locks, so `poetry install` below skips it.
    LOCKED=$(awk '/^name = "libvirt-python"$/ {getline; gsub(/"/, "", $3); print $3}' poetry.lock)
    if ! grep -q "^libvirt-python==${LOCKED} " ci/requirements/libvirt-python.txt; then
        echo "poetry.lock locks libvirt-python ${LOCKED}, but ci/requirements/libvirt-python.txt pins another version: they must match."
        exit 1
    fi
    if ! python -m pip install --require-hashes --no-deps --no-build-isolation -r ci/requirements/libvirt-python.txt; then
        export CFLAGS="$(pkg-config --cflags libvirt)"
        export LDFLAGS="$(pkg-config --libs libvirt)"
        python -m pip install -v --require-hashes --no-deps --no-build-isolation -r ci/requirements/libvirt-python.txt || {
            echo "libvirt-python installation failed completely. Exiting."
            exit 1
        }
    fi
    python -c "import libvirt; print('libvirt-python imported successfully')"
    POETRY_INSTALLER_ONLY_BINARY=":all:" poetry install --no-interaction --with virtualization || {
        echo "Poetry installation failed. Exiting."
        exit 1
    }
    echo "=== Final Verification ==="
    python -c "import libvirt; print('Final libvirt version check:', libvirt.getVersion())"
fi

# Export dependencies to requirements.txt
echo "Exporting dependencies to requirements.txt"
poetry export --without-hashes -o requirements.txt || {
    echo "Failed to export dependencies. Exiting."
    exit 1
}
fi

#
# Build libpython3.11.so from source for PyInstaller.
# Normally a no-op in CI: the builder Docker image (Dockerfile / Dockerfile.arm)
# pre-bakes this shared library into /opt/python/cp311-cp311/lib, so the guard
# below finds it and skips the multi-minute compile. This block is the fallback
# for local/non-image builds and MUST stay in sync with the Dockerfile step
# (same CPython 3.11.18, same configure flags, same install layout).
#
echo "=== Building libpython3.11.so from source (skipped if pre-baked in image) ==="

PYTHON_LIB_DIR="/opt/python/cp311-cp311/lib"
LIBPYTHON_PATH="$PYTHON_LIB_DIR/libpython3.11.so"

# The library is built from 3.11.18 (here or in the image) and the binary
# pairs it with the standard library and extension modules of the interpreter
# that runs PyInstaller, so that interpreter must be /opt/python/cp311-cp311 at
# 3.11.18 too, whether the library is pre-baked or not (see the Dockerfile
# step): a library of one patch release beside the extension modules of
# another can fail on a module --check-imports never loads.
BUILD_PY=$(python -c 'import platform; print(platform.python_version())')
BUILD_PREFIX=$(python -c 'import os, sys; print(os.path.realpath(sys.base_prefix))')
IMAGE_PREFIX=$(cd -P /opt/python/cp311-cp311 && pwd -P)
if [ "$BUILD_PY" != "3.11.18" ] || [ "$BUILD_PREFIX" != "$IMAGE_PREFIX" ]; then
    echo "ERROR: PyInstaller runs on CPython $BUILD_PY from $BUILD_PREFIX, libpython is built from 3.11.18 for $IMAGE_PREFIX: update the pins (Dockerfile, Dockerfile.arm, py2exe.sh) to the image's CPython"
    exit 1
fi

if [ ! -f "$LIBPYTHON_PATH" ]; then
    echo "Building Python 3.11.18 shared library from source..."

    cd /tmp

    # Download Python 3.11.18 source
    if ! wget -q --timeout=30 --tries=3 "https://www.python.org/ftp/python/3.11.18/Python-3.11.18.tgz"; then
        echo "Failed to download Python source"
        exit 1
    fi
    # Same pinned digest as the Dockerfile step (GPG-verified upstream release).
    echo "5f62711b12470fd435f83f1451c1b1ef4a179aebc715c716874b0967567d814e  Python-3.11.18.tgz" | sha256sum -c - || {
        echo "Python source failed its checksum. Exiting."
        exit 1
    }

    tar xzf Python-3.11.18.tgz
    cd Python-3.11.18

    # Configure for shared library build - minimal configuration
    echo "Configuring Python build for shared library..."
    ./configure \
        --enable-shared \
        --disable-test-modules \
        --prefix=/tmp/python-shared \
        --quiet \
        --without-ensurepip \
        --without-static-libpython \
        --with-system-ffi \
        --enable-loadable-sqlite-extensions \
        ac_cv_working_openssl_hashlib_md5=yes \
        ac_cv_working_openssl_ssl=yes || {
        echo "Python configure failed"
        exit 1
    }

    # Build only the shared library target
    echo "Building shared library (this may take a few minutes)..."
    make libpython3.11.so -j$(nproc) || {
        echo "Failed to build shared library"
        exit 1
    }

    # Verify the shared library was created and check its dependencies
    if [ -f "libpython3.11.so" ]; then
        echo "Successfully built libpython3.11.so"
        echo "Checking shared library dependencies:"
        ldd libpython3.11.so || echo "ldd check failed"

        # Check if it depends on libcrypt.so.2
        if ldd libpython3.11.so | grep -q "libcrypt.so.2"; then
            echo "WARNING: libpython3.11.so depends on libcrypt.so.2"
            echo "Available libcrypt libraries:"
            find /lib64 /usr/lib64 -name "libcrypt*" 2>/dev/null || echo "No libcrypt found"

            # Try to create a compatibility link if libcrypt.so.1 exists
            if [ -f "/lib64/libcrypt.so.1" ]; then
                echo "Creating libcrypt.so.2 compatibility link"
                ln -sf /lib64/libcrypt.so.1 /lib64/libcrypt.so.2
            fi
        fi

        # Copy to the expected location
        cp libpython3.11.so "$LIBPYTHON_PATH"

        # Create versioned symlink
        ln -sf libpython3.11.so "$PYTHON_LIB_DIR/libpython3.11.so.1.0"

        echo "Installed shared library:"
        ls -la "$PYTHON_LIB_DIR"/libpython3.11.so*
        file "$LIBPYTHON_PATH"

    else
        echo "Shared library build failed - file not found"
        exit 1
    fi

    # Clean up
    cd /workspace
    rm -rf /tmp/Python-3.11.18*

    # Update library cache
    echo "$PYTHON_LIB_DIR" > /etc/ld.so.conf.d/python-shared.conf
    ldconfig

    echo "libpython3.11.so ready for PyInstaller"

else
    echo "libpython3.11.so already exists"
fi

#
# Build the executable
#
echo "=== Building Executable ==="
echo "Building the executable for $TARGET_ARCH${SYNOLOGY:+ (Synology variant)}"
mkdir -p build dist/linux

if [ -z "${SYNOLOGY:-}" ]; then
    echo "Checking libvirt module path:"
    python -c "import libvirt; print('libvirt module path:', libvirt.__file__); print('libvirt version:', libvirt.getVersion())"
fi

PYTHON_LIB=$(find /opt/python/cp311-cp311/lib -name "libpython3.11.so*" -type f | head -1)
if [ -z "$PYTHON_LIB" ]; then
    echo "Python shared library not found after build attempt"
    exit 1
fi
echo "Found Python library: $PYTHON_LIB"

# Common PyInstaller args for both main and Synology builds
PYI_BASE=(
    --strip --optimize=2
    --exclude-module tkinter --exclude-module unittest --exclude-module pdb
    --exclude-module doctest --exclude-module test --exclude-module distutils
    --noconfirm --onedir --name "$BINARY_NAME"
    --workpath ./build/tmp --distpath ./build --clean
    --hidden-import=scramp --hidden-import=dateutil.parser
    --hidden-import=paho.mqtt.client
    # PyMySQL (the mysql collector, imported lazily).
    --hidden-import=pymysql
    # pymongo (the mongodb collector, imported lazily) imports some of its own
    # modules only when a feature needs them (auth mechanisms, compression).
    --collect-submodules pymongo --collect-submodules bson
    --copy-metadata fivenines_agent --copy-metadata pg8000 --copy-metadata scramp
    --add-binary "$PYTHON_LIB:."
    --add-binary "/usr/local/lib/libcrypt.so.2:." --add-binary "/usr/local/lib/libcrypt.so.1:."
    --add-binary "/usr/lib64/libz.so.1:."
)
if [ -n "${SYNOLOGY:-}" ]; then
    # Exclude every virtualization-group module. With the image-baked venv these
    # are now installed (unlike the old --without-virtualization install), so
    # they must be excluded explicitly or PyInstaller would bundle them --
    # pynvml included, which the standard build --hidden-imports.
    PYI_EXTRA=(--exclude-module libvirt --exclude-module libvirtmod --exclude-module systemd_watchdog --exclude-module proxmoxer --exclude-module pynvml)
    # pymongo and pymysql are main dependencies the agent imports only inside
    # the mongodb and mysql collectors: every variant bundles them, so every
    # variant proves they load -- and the cryptography module pymysql's RSA
    # authentication imports, whose ImportError pymysql swallows.
    CHECK_IMPORTS=(pymongo pymysql cryptography.hazmat.primitives.asymmetric.padding)
else
    PYI_EXTRA=(--hidden-import=libvirt --hidden-import=libvirtmod --hidden-import=proxmoxer.backends --hidden-import=proxmoxer.backends.https --hidden-import=pynvml --add-binary "/usr/lib64/libtirpc.so.3:.")
    # The optional modules this build bundles, which the agent imports under
    # try/except ImportError or only inside a collector (pymongo, pymysql): the smoke
    # check below must prove they load, or a missing one would ship and the
    # agent silently go without it. Keep in step with PYI_BASE/PYI_EXTRA and
    # with the linux-* list in ci/test-distro.sh.
    CHECK_IMPORTS=(pymongo pymysql cryptography.hazmat.primitives.asymmetric.padding libvirt pynvml proxmoxer.backends.https systemd_watchdog)
fi

LD_LIBRARY_PATH="/opt/python/cp311-cp311/lib:$LD_LIBRARY_PATH" pyinstaller \
    "${PYI_BASE[@]}" "${PYI_EXTRA[@]}" ./py2exe_entrypoint.py || {
    echo "PyInstaller failed. Exiting."
    exit 1
}

# Check built binary (onedir creates a directory with the executable inside)
echo "=== Binary Verification ==="
echo "Directory contents:"
ls -lh ./build/$BINARY_NAME/
echo "Executable size: $(ls -lh ./build/$BINARY_NAME/$BINARY_NAME | awk '{print $5}')"
echo "Total directory size: $(du -sh ./build/$BINARY_NAME | awk '{print $1}')"
echo "Binary dependencies:"
ldd ./build/$BINARY_NAME/$BINARY_NAME | head -10 || echo "ldd check failed (might be expected)"

# Quick test of the binary. --check-imports must succeed: it imports the agent
# and every collector (incl. pg8000, which reads its package metadata at
# import), plus each optional module in CHECK_IMPORTS, so this catches missing
# hidden imports or un-copied metadata before shipping.
# --version no longer does: it exits before the agent is imported, to stay fast.
echo "=== Testing Built Binary ==="
if ! ./build/$BINARY_NAME/$BINARY_NAME --check-imports "${CHECK_IMPORTS[@]}"; then
    echo "Smoke check FAILED: built binary cannot import the agent or an optional module in CHECK_IMPORTS (missing hidden import, dependency or bundled metadata; the traceback above names it). Aborting."
    exit 1
fi
if ! VERSION_OUTPUT="$(./build/$BINARY_NAME/$BINARY_NAME --version)"; then
    echo "Smoke check FAILED: built binary cannot run --version. Aborting."
    exit 1
fi
echo "$VERSION_OUTPUT"
# cli.py derives VERSION from the bundled fivenines_agent metadata; the
# 0.0.0+unknown fallback means --copy-metadata fivenines_agent did not land, so
# refuse to ship a binary that would report the wrong version.
case "$VERSION_OUTPUT" in
    *0.0.0+unknown*)
        echo "Smoke check FAILED: --version reports the metadata-missing fallback (fivenines_agent metadata not bundled). Aborting."
        exit 1
        ;;
esac

# CentOS 7 (glibc 2.17) must keep running every manylinux build: refuse the
# tree when any ELF file in it (the bootloader, libpython, a bundled library or
# extension module) needs a newer glibc symbol version. Here because every
# manylinux variant passes here, the arm64 and Synology ones included, which no
# centos:7 runtime test covers on their own.
echo "=== glibc floor check (CentOS 7: glibc 2.17) ==="
if ! sh ci/check-glibc-floor.sh "./build/$BINARY_NAME" 2.17; then
    echo "glibc floor check FAILED: the build would not run on CentOS 7 (the files are listed above). Aborting."
    exit 1
fi

# The modules this smoke check named, shipped beside the binary: the updater
# runs the same --check-imports, as the agent account, before it switches
# to this build (fivenines_updater.sh, stage_tarball).
printf '%s\n' "${CHECK_IMPORTS[*]}" > ./build/$BINARY_NAME/CHECK_IMPORTS

# Move to final location
if [ -n "${SYNOLOGY:-}" ]; then
    mv ./build/$BINARY_NAME ./dist/linux/$DIR_NAME
else
    mv ./build/$BINARY_NAME ./dist/linux/
fi

#
# Clean up
#
echo "=== Cleanup ==="
rm -rf ./build/tmp ./build/*.spec

# Reset Poetry's configuration
echo "Resetting environment"
poetry config virtualenvs.create true
deactivate

echo "[OK] Build completed successfully!"
if [ -n "${SYNOLOGY:-}" ]; then
    echo "Output directory: ./dist/linux/$DIR_NAME/"
    echo "Executable: ./dist/linux/$DIR_NAME/$BINARY_NAME"
    echo ""
    echo "Next step: run synology/build_spk.sh to assemble the SPK package."
else
    echo "Output directory: ./dist/linux/$BINARY_NAME/"
    echo "Executable: ./dist/linux/$BINARY_NAME/$BINARY_NAME"
    echo ""
    echo "The distribution should be compatible with CentOS 7 and include libvirt 6.10.0 with cgroup V2 and RSS support."
fi
