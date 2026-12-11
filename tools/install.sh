#!/bin/sh
# Install gpvpn on the router from an extracted release (run ON the router, from the extracted directory):
#   tar -xzf gpvpn-X.Y.Z.tar.gz && cd gpvpn-X.Y.Z && sh install.sh
# Code goes to the USB disk (/opt/var/gpvpn/code); /jffs/addons/gpvpn is a symlink to it. It does NOT edit
# firmware hook scripts: afterwards run `/jffs/addons/gpvpn/gpvpn.sh install` for that.
set -e
REAL="${GPVPN_REAL:-/opt/var/gpvpn/code}"
LINK="${GPVPN_LINK:-/jffs/addons/gpvpn}"
HERE=$(cd "$(dirname "$0")" && pwd)
SRC="$HERE"
[ -d "$SRC/gpvpn" ] || SRC="$HERE/../src"          # also works from a source checkout (tools/install.sh)
[ -f "$SRC/gpvpn.sh" ] && [ -d "$SRC/gpvpn" ] || { echo "run this from an extracted gpvpn release" >&2; exit 1; }
[ -d "$(dirname "$REAL")" ] || [ -n "$GPVPN_REAL" ] || [ -d /opt/bin ] || { echo "/opt (Entware on USB) is not mounted" >&2; exit 1; }
mkdir -p "$REAL" "$(dirname "$LINK")"
if [ -d "$LINK" ] && [ ! -L "$LINK" ]; then            # legacy flash copy: keep its config, drop the code
  [ -f "$LINK/config.json" ] && [ ! -f "$LINK.config.json" ] && { mv "$LINK/config.json" "$LINK.config.json" || exit 1; }
  rm -rf "$LINK"
fi
[ "$(readlink "$LINK" 2>/dev/null)" = "$REAL" ] || { rm -f "$LINK"; ln -s "$REAL" "$LINK"; }
# stage, then swap with renames: a tunnel event during the upgrade still finds a complete tree
STAGE="$REAL.stage"; rm -rf "$STAGE"; mkdir -p "$STAGE"
cp -R "$SRC/gpvpn" "$STAGE/gpvpn"
for f in gpvpn.sh vpnc-script gpauth gpvpn.asp; do
  [ -f "$SRC/$f" ] && tr -d '\015' < "$SRC/$f" > "$STAGE/$f"
done
chmod +x "$STAGE/gpvpn.sh" "$STAGE/vpnc-script" "$STAGE/gpauth" 2>/dev/null || true
cd "$REAL" && rm -rf gpvpn.old && { [ ! -d gpvpn ] || mv gpvpn gpvpn.old; } && mv "$STAGE/gpvpn" gpvpn
for f in "$STAGE"/*; do mv -f "$f" "$REAL/$(basename "$f")"; done
rm -rf "$STAGE" gpvpn.old
find "$REAL" -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null || true
echo "installed gpvpn to $REAL (link $LINK)"
echo "next:  $LINK/gpvpn.sh sysroot install && $LINK/gpvpn.sh version install latest && $LINK/gpvpn.sh install"
