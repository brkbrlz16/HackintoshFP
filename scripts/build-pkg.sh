#!/bin/bash
# build-pkg.sh - package the daemon as an installer (.pkg). Run after `make daemon`.
#
# Installs:
#   /usr/local/hack-touchid/bin/  hfpd hfpctl hfp-pamcheck hfp-sudo hfp-uninstall
#   /usr/local/hack-touchid/lib/  pam_hfp.so, libs/ (OpenCV for hfpd)
#   /Library/LaunchDaemons/org.hackintoshfp.hfpd.plist
# Keeps (never in the package): users/ (fingers), psk.bin, baseline.bin, policy.bin.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION="$(sed -n 's/^#define HFP_VERSION *"\(.*\)"/\1/p' src/daemon/hfp-protocol.h)"
OUT="build/HackintoshFP-daemon-$VERSION.pkg"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT

R="$T/root"
H="$R/usr/local/hack-touchid"
mkdir -p "$H/bin" "$H/lib/libs" "$R/Library/LaunchDaemons"
cp build/hfpd build/hfpctl build/hfp-pamcheck "$H/bin/"
cp scripts/hfp-sudo scripts/hfp-uninstall "$H/bin/"
cp build/pam_hfp.so "$H/lib/"
cp launchd/org.hackintoshfp.hfpd.plist "$R/Library/LaunchDaemons/"

# hfpd links OpenCV dynamically: bundle those dylibs next to it.
dylibbundler -od -b -x "$H/bin/hfpd" -d "$H/lib/libs" -p @executable_path/../lib/libs
for f in "$H"/lib/libs/*.dylib; do codesign --force --sign - "$f"; done
codesign --force --sign - "$H/bin/hfpd"
echo "hfpd links:"; otool -L "$H/bin/hfpd"
if otool -L "$H/bin/hfpd" "$H/lib/libs/"*.dylib | grep -E '^\s*(/usr/local/(opt|Cellar)|/opt/homebrew)'; then
  echo "a Homebrew path is still linked" >&2; exit 1
fi

chmod 755 "$H/bin/"*
chmod 444 "$H/lib/pam_hfp.so"
chmod 644 "$R/Library/LaunchDaemons/org.hackintoshfp.hfpd.plist"

S="$T/scripts"
mkdir -p "$S"
cp pkg/preinstall pkg/postinstall "$S/"
chmod 755 "$S/"*

pkgbuild --root "$R" --scripts "$S" --identifier org.hackintoshfp.daemon \
         --version "$VERSION" --install-location / --ownership recommended "$OUT"
echo "built $OUT"
