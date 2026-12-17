#!/bin/sh
# PID 1 of the Alpine container ci/test-updater-real.sh runs in for OpenRC
# (build-release.yml, test-updater-real-openrc): installs OpenRC and what
# the test needs, gives the runlevel a "net" provider (the agent's and the
# updater's init scripts need net; a container has no network service), then
# boots BusyBox init, which runs OpenRC.
set -eu
apk add --no-cache openrc python3 openssl > /dev/null
sed -i 's/^#\?rc_sys=.*/rc_sys="docker"/' /etc/rc.conf
cat > /etc/init.d/fakenet << 'INIT'
#!/sbin/openrc-run
description="The container's network, already up"
depend() {
    provide net
}
start() {
    return 0
}
INIT
chmod 755 /etc/init.d/fakenet
rc-update add fakenet default > /dev/null
# Marked ready by the default runlevel itself, once OpenRC ran it.
cat > /etc/local.d/ready.start << 'READY'
#!/bin/sh
touch /run/openrc/ready
READY
chmod 755 /etc/local.d/ready.start
rc-update add local default > /dev/null
exec /sbin/init
