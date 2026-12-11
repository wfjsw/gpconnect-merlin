#!/bin/sh
# Build dist/gpvpn-<version>.tar.gz (+ .sha256) from the committed tree. Usage: tools/release.sh
set -e
cd "$(dirname "$0")/.."
V=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' src/gpvpn/__init__.py)
[ -n "$V" ] || { echo "no version" >&2; exit 1; }
[ -z "$(git status --porcelain)" ] || { echo "working tree not clean: commit first" >&2; exit 1; }
mkdir -p dist
git archive --format=tar --prefix="gpvpn-$V/" HEAD | tar -xf - -C dist
# a release directory is flat for the installer: code at top level, tools/install.sh next to it
D="dist/gpvpn-$V"
cp -R "$D/src/." "$D/" && rm -rf "$D/src" && cp "$D/tools/install.sh" "$D/install.sh"
tar -czf "dist/gpvpn-$V.tar.gz" -C dist "gpvpn-$V"
rm -rf "$D"
( cd dist && sha256sum "gpvpn-$V.tar.gz" > "gpvpn-$V.tar.gz.sha256" && cat "gpvpn-$V.tar.gz.sha256" )
