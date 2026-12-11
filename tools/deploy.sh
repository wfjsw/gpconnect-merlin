#!/bin/sh
# Push the working tree to the router (dev loop). Usage: tools/deploy.sh [user@host]
# The code lives on the USB disk (/opt/var/gpvpn/code); /jffs/addons/gpvpn is a symlink to it, so
# firmware hooks and paths keep working and flash holds only the link and config.
# A legacy flash copy is migrated (its config.json moves to /jffs/addons/gpvpn.config.json).
# It does NOT edit firmware hook scripts; run `gpvpn install` on the router for that.
set -e
HOST="${1:?usage: tools/deploy.sh user@router-ip}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
cd "$HERE/src"
REMOTE='REAL=/opt/var/gpvpn/code; LINK=/jffs/addons/gpvpn
[ -d /opt/bin ] || { echo "/opt (USB) is not mounted" >&2; exit 1; }
mkdir -p "$REAL" /jffs/addons
if [ -d "$LINK" ] && [ ! -L "$LINK" ]; then
  [ -f "$LINK/config.json" ] && [ ! -f /jffs/addons/gpvpn.config.json ] && { mv "$LINK/config.json" /jffs/addons/gpvpn.config.json || exit 1; }
  rm -rf "$LINK"
fi
[ "$(readlink "$LINK" 2>/dev/null)" = "$REAL" ] || { rm -f "$LINK"; ln -s "$REAL" "$LINK"; }
# stage first, then swap with renames: a tunnel event that fires during a deploy still finds a complete tree
STAGE="$REAL.stage"; rm -rf "$STAGE"; mkdir -p "$STAGE"
cd "$STAGE" && tar -xf - \
  && for f in gpvpn.sh vpnc-script gpauth; do [ -f $f ] && tr -d "\015" < $f > $f.n && mv $f.n $f; done
chmod +x gpvpn.sh vpnc-script gpauth 2>/dev/null
cd "$REAL" && rm -rf gpvpn.old && { [ ! -d gpvpn ] || mv gpvpn gpvpn.old; } && mv "$STAGE/gpvpn" gpvpn
for f in "$STAGE"/*; do mv -f "$f" "$REAL/$(basename "$f")"; done
rm -rf "$STAGE" gpvpn.old
find "$REAL" -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null
ls -ld "$LINK"; du -sh "$REAL"'
tar -cf - gpvpn gpvpn.sh $(ls vpnc-script gpauth gpvpn.asp 2>/dev/null) | ssh -o BatchMode=yes "$HOST" "$REMOTE"
