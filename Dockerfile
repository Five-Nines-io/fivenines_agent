FROM quay.io/pypa/manylinux2014_x86_64

# manylinux2014 is specifically built for CentOS 7 compatibility (glibc 2.17)
# This avoids all the CentOS 7 EOL repository issues

# Install system packages for building libvirt
# Note: We build libtirpc from source (without libnsl dependency) instead of using libtirpc-devel
RUN yum install -y \
    gcc \
    gcc-c++ \
    make \
    pkgconfig \
    wget \
    unzip \
    python3 \
    libxml2-devel \
    gnutls-devel \
    device-mapper-devel \
    libpciaccess-devel \
    yajl-devel \
    libnl3-devel \
    libxslt \
    xz \
    autoconf \
    automake \
    libtool \
    && yum clean all

# Build libtirpc from source WITHOUT libnsl dependency
# This avoids the libnsl runtime dependency that causes issues on newer systems.
# Every source download below is checked against a pinned SHA-256 before use:
# what these images build ends up in the shipped agent. The digests were taken
# from the upstream-signed releases (libvirt: GPG, Jiri Denemark's release key;
# Python 3.11.18: GPG, the 3.11 release manager Pablo Galindo Salgado's key
# A035C8C19219BA821ECEA86B64E628F8D684696D (signing subkey
# CFDCA245B1043CF2A5F97865FFE87404168BD847), and Sigstore, identity
# pablogsal@python.org) and, for libtirpc, which is not signed, cross-checked
# against Fedora's source archive.
RUN cd /tmp && \
    wget --timeout=30 --tries=3 https://downloads.sourceforge.net/libtirpc/libtirpc-1.3.3.tar.bz2 && \
    echo "6474e98851d9f6f33871957ddee9714fdcd9d8a5ee9abb5a98d63ea2e60e12f3  libtirpc-1.3.3.tar.bz2" | sha256sum -c - && \
    tar xf libtirpc-1.3.3.tar.bz2 && \
    cd libtirpc-1.3.3 && \
    ./configure --prefix=/usr --libdir=/usr/lib64 --disable-gssapi --disable-static && \
    make -j$(nproc) && \
    make install && \
    ldconfig && \
    cd / && rm -rf /tmp/libtirpc-* && \
    echo "libtirpc installed:" && pkg-config --modversion libtirpc

# Install libvirt 6.10.0 from source (has cgroup V2 and RSS support, still CentOS 7 compatible)
COPY ci/requirements/libvirt-build.txt /tmp/requirements/
RUN cd /tmp && \
    echo "Building libvirt 6.10.0 with cgroup V2 and RSS support..." && \
    # Use Python 3.11 from manylinux and install Meson and Ninja build system
    # (hash-pinned: ci/requirements/libvirt-build.txt)
    /opt/python/cp311-cp311/bin/python3.11 -m pip install --require-hashes --no-deps --only-binary :all: -r /tmp/requirements/libvirt-build.txt && \
    export PATH="/opt/python/cp311-cp311/bin:$PATH" && \
    wget --timeout=30 --tries=3 https://libvirt.org/sources/libvirt-6.10.0.tar.xz && \
    echo "30cfc1365b7a62bf08c5254103087fac51c4210343aa958a7d38cedd280ed2aa  libvirt-6.10.0.tar.xz" | sha256sum -c - && \
    tar xf libvirt-6.10.0.tar.xz && \
    cd libvirt-6.10.0 && \
    meson setup builddir \
        --prefix=/usr \
        --localstatedir=/var \
        --sysconfdir=/etc \
        -Ddriver_qemu=disabled \
        -Ddriver_lxc=disabled \
        -Ddriver_openvz=disabled \
        -Ddriver_vmware=disabled \
        -Ddriver_vbox=disabled \
        -Ddriver_libxl=disabled \
        -Ddriver_vz=disabled \
        -Ddriver_bhyve=disabled \
        -Ddriver_hyperv=disabled \
        -Dtests=disabled \
        -Dbuildtype=release \
        --default-library=shared && \
    ninja -C builddir && \
    ninja -C builddir install && \
    echo "/usr/lib64" > /etc/ld.so.conf.d/libvirt.conf && \
    echo "/usr/lib" >> /etc/ld.so.conf.d/libvirt.conf && \
    ldconfig && \
    cd / && rm -rf /tmp/libvirt-6.10.0* /tmp/meson* /tmp/ninja*

# Set up manylinux2014's CPython 3.11, the one the shared libpython below is
# built for: any other interpreter would not match it, so none is taken instead.
RUN echo "Setting up Python from manylinux2014..." && \
    PYTHON_PATH="/opt/python/cp311-cp311" && \
    if [ ! -x "$PYTHON_PATH/bin/python" ]; then \
        echo "No CPython 3.11 at $PYTHON_PATH; /opt/python holds:"; \
        ls -la /opt/python/; \
        exit 1; \
    fi && \
    "$PYTHON_PATH/bin/python" --version && \
    echo "PYTHON_PATH=$PYTHON_PATH" > /etc/python_path && \
    echo "export PATH=\"$PYTHON_PATH/bin:\$PATH\"" >> /etc/profile && \
    echo "export PKG_CONFIG_PATH=\"/usr/lib64/pkgconfig:/usr/lib/pkgconfig:\$PKG_CONFIG_PATH\"" >> /etc/profile && \
    ln -sf $PYTHON_PATH/bin/python /usr/local/bin/python && \
    ln -sf $PYTHON_PATH/bin/pip /usr/local/bin/pip

# Configure libcrypt path for PyInstaller compatibility
RUN echo "=== Configuring libcrypt for PyInstaller ===" && \
    # Add /usr/local/lib to library search path
    echo "/usr/local/lib" >> /etc/ld.so.conf.d/libcrypt.conf && \
    # Create symlinks in standard locations for PyInstaller
    ln -sf /usr/local/lib/libcrypt.so.1 /usr/lib64/libcrypt.so.1 && \
    ln -sf /usr/local/lib/libcrypt.so.2 /usr/lib64/libcrypt.so.2 && \
    # Update library cache
    ldconfig && \
    echo "libcrypt configuration complete" && \
    ls -la /usr/lib64/libcrypt.so*

# Pre-build libpython3.11.so (shared) so py2exe.sh's runtime guard skips the
# multi-minute compile on every build job. manylinux2014 ships only a static
# libpython; PyInstaller needs the shared object. Doing it once here (cached in
# the image and the registry buildcache) instead of on each of the 4 Linux
# build jobs (amd64/arm64 x standard/Synology) is the main build-time win.
# Kept in sync with the fallback build block in py2exe.sh: same CPython 3.11.18,
# same configure flags, same install layout (real .so + .so.1.0 symlink) so the
# `find -name "libpython3.11.so*" -type f` in py2exe.sh resolves the real file.
# The frozen binary pairs this library with the image's own CPython 3.11
# standard library and extension modules, so the two must be the same 3.11.x: the
# base image is not pinned and moves to the next 3.11.x on its own, and a
# library of one patch release beside the extension modules of another can
# fail on a module --check-imports never loads, so a different one fails the
# image build until the three pins are updated.
RUN echo "=== Pre-building libpython3.11.so (shared) ===" && \
    PYTHON_LIB_DIR="/opt/python/cp311-cp311/lib" && \
    IMAGE_PY="$(/opt/python/cp311-cp311/bin/python -c 'import platform; print(platform.python_version())')" && \
    if [ "$IMAGE_PY" != "3.11.18" ]; then \
        echo "ERROR: the image's CPython is $IMAGE_PY, libpython is built from 3.11.18: update the pins (Dockerfile, Dockerfile.arm, py2exe.sh) to $IMAGE_PY"; \
        exit 1; \
    fi && \
    cd /tmp && \
    wget -q --timeout=30 --tries=3 "https://www.python.org/ftp/python/3.11.18/Python-3.11.18.tgz" && \
    echo "5f62711b12470fd435f83f1451c1b1ef4a179aebc715c716874b0967567d814e  Python-3.11.18.tgz" | sha256sum -c - && \
    tar xzf Python-3.11.18.tgz && \
    cd Python-3.11.18 && \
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
        ac_cv_working_openssl_ssl=yes && \
    make libpython3.11.so -j"$(nproc)" && \
    cp libpython3.11.so "$PYTHON_LIB_DIR/libpython3.11.so" && \
    ln -sf libpython3.11.so "$PYTHON_LIB_DIR/libpython3.11.so.1.0" && \
    echo "$PYTHON_LIB_DIR" > /etc/ld.so.conf.d/python-shared.conf && \
    ldconfig && \
    ls -la "$PYTHON_LIB_DIR"/libpython3.11.so* && \
    cd / && rm -rf /tmp/Python-3.11.18*

# Set environment variables
ENV BASH_ENV=/etc/profile
ENV PKG_CONFIG_PATH="/usr/lib64/pkgconfig:/usr/lib/pkgconfig:/usr/lib64/pkgconfig"
ENV PATH="/usr/local/bin:$PATH"

# Comprehensive verification
RUN . /etc/profile && \
    echo "=== Build Environment Verification ===" && \
    echo "Base: manylinux2014 (CentOS 7 compatible - glibc 2.17)" && \
    echo "Host glibc: $(ldd --version | head -n1)" && \
    echo "Python version: $(python --version)" && \
    echo "Python path: $(which python)" && \
    echo "libvirt version: $(pkg-config --modversion libvirt)" && \
    echo "libvirt libs: $(pkg-config --libs libvirt)" && \
    echo "Checking for libvirt libraries:" && \
    ls -la /usr/lib64/libvirt.so* 2>/dev/null || echo "libvirt libraries not found" && \
    python -c "import sysconfig; print('Python include path:', sysconfig.get_path('include'))" && \
    PYTHON_PATH=$(cat /etc/python_path | cut -d= -f2) && \
    find $PYTHON_PATH -name "Python.h" | head -1 && \
    echo "manylinux2014 + libvirt 4.5.0 setup complete - should have RSS support and CentOS 7 compatibility!"

# Bake the Python build environment (poetry + all locked deps) into an
# image-resident venv (/opt/venv) so py2exe.sh no longer rebuilds it on every
# job -- installing the poetry tool (~120s) then the deps (~120s) were the bulk
# of each Linux build. Keyed on pyproject.toml + poetry.lock: cached until deps
# change. libvirt-python (C ext) compiles here once against the image's libvirt.
# The root project is intentionally NOT installed (--no-root); py2exe.sh installs
# it editable from the mounted /workspace at runtime, so the frozen binary always
# carries the current commit's code + version metadata while deps stay baked.
# The build tools (pip, setuptools, wheel, poetry and poetry's own dependencies)
# and libvirt-python come from hash-pinned files: ci/requirements/build-tools.txt
# and libvirt-python.txt. The libvirt-python sdist builds WITHOUT isolation so it
# uses the pinned setuptools rather than fetching an unpinned one, and it must be
# the version poetry.lock locks, so that `poetry install` finds it installed and
# skips it -- the guard below fails the build if the two drift. Poetry then
# installs WHEELS ONLY (hash-checked against poetry.lock): an sdist it would have
# to build fetches its build backend unpinned, so that fails instead.
COPY pyproject.toml poetry.lock /build/
COPY ci/requirements/build-tools.txt ci/requirements/libvirt-python.txt /build/requirements/
RUN echo "=== Baking build venv at /opt/venv ===" && \
    export PKG_CONFIG_PATH="/usr/lib64/pkgconfig:/usr/lib/pkgconfig:/usr/lib64/pkgconfig" && \
    /opt/python/cp311-cp311/bin/python3.11 -m venv /opt/venv && \
    . /opt/venv/bin/activate && \
    pip install --require-hashes --no-deps --only-binary :all: -r /build/requirements/build-tools.txt && \
    poetry config virtualenvs.create false && \
    poetry config installer.max-workers 1 && \
    LOCKED=$(awk '/^name = "libvirt-python"$/ {getline; gsub(/"/, "", $3); print $3}' /build/poetry.lock) && \
    { grep -q "^libvirt-python==${LOCKED} " /build/requirements/libvirt-python.txt || { \
        echo "poetry.lock locks libvirt-python ${LOCKED}, but ci/requirements/libvirt-python.txt pins another version: they must match"; \
        exit 1; }; } && \
    pip install --require-hashes --no-deps --no-build-isolation -r /build/requirements/libvirt-python.txt && \
    cd /build && \
    POETRY_INSTALLER_ONLY_BINARY=":all:" poetry install --no-root --with virtualization && \
    python -c "import libvirt, PyInstaller; print('venv ok - libvirt', libvirt.getVersion())" && \
    cd / && rm -rf /build

ENV TARGET_ARCH="amd64"
WORKDIR /workspace
CMD ["bash"]
