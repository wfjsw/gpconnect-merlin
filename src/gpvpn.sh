#!/bin/sh
# gpvpn entry point (runs on the router under busybox sh).
# Keeps bytecode and scratch space off flash/RAM-disk where possible.
D="${GPVPN_CODE:-/jffs/addons/gpvpn}"
export GPVPN_CODE="$D"
export PATH=/opt/sbin:/opt/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PYTHONPATH="$D"
export PYTHONPYCACHEPREFIX=/tmp/gpvpn/pycache
export PYTHONUNBUFFERED=1
# big temporary files must land on the USB disk, /tmp is RAM on this router
mkdir -p /opt/var/gpvpn/tmp /tmp/gpvpn 2>/dev/null
chmod 700 /opt/var/gpvpn 2>/dev/null   # the router umask is 0000: keep the cookie cache and sysroot private
export TMPDIR=/opt/var/gpvpn/tmp
# at boot Entware (USB) may not be mounted yet: wait up to ~5 min
if [ "$1" = boot ]; then
	n=0
	while [ ! -x /opt/bin/python3 ] && [ $n -lt 150 ]; do sleep 2; n=$((n + 1)); done
fi
exec /opt/bin/python3 -m gpvpn "$@"
