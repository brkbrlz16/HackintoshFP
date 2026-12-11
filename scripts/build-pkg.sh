#!/bin/bash
# build-pkg.sh - package the daemon as an installer (.pkg). Run after `make daemon`.
#
# Installs:
#   /usr/local/hack-touchid/bin/  hfpd hfpctl hfp-sudo hfp-admin hfp-sign hfp-uninstall hfp-service
#                                 hfp-pamcheck hfp-authcheck
#   /usr/local/hack-touchid/lib/  libs/ (OpenCV for hfpd)
#   /Library/Security/HackintoshFP/pam_hfp.so    the sudo module: outside the folder above, so
#                                 deleting that folder by hand can never leave sudo pointing at a
#                                 missing module (sudo would stop working)
#   /usr/local/hack-touchid/HFPAgent.app             lock-screen agent
#   /Library/Security/SecurityAgentPlugins/HackintoshFP.bundle   admin-dialog plugin
#                                 (used only for the rights `hfp-admin enable` switches)
#   /Library/LaunchDaemons/org.hackintoshfp.hfpd.plist
#   /Library/LaunchAgents/org.hackintoshfp.agent.plist
# Keeps (never in the package): users/ (fingers), psk.bin, baseline.bin, policy.bin.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION="$(sed -n 's/^#define HFP_VERSION *"\(.*\)"/\1/p' src/daemon/hfp-protocol.h)"
OUT="build/HackintoshFP-daemon-$VERSION.pkg"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT

R="$T/root"
H="$R/usr/local/hack-touchid"
PAMDIR="$R/Library/Security/HackintoshFP"
mkdir -p "$H/bin" "$H/lib/libs" "$R/Library/LaunchDaemons" "$R/Library/LaunchAgents" \
         "$R/Library/Security/SecurityAgentPlugins" "$PAMDIR"
cp build/hfpd build/hfpctl build/hfp-pamcheck build/hfp-authcheck "$H/bin/"
cp scripts/hfp-sudo scripts/hfp-admin scripts/hfp-sign scripts/hfp-uninstall scripts/hfp-service "$H/bin/"
cp build/pam_hfp.so "$PAMDIR/"
cp launchd/org.hackintoshfp.hfpd.plist "$R/Library/LaunchDaemons/"
cp launchd/org.hackintoshfp.agent.plist "$R/Library/LaunchAgents/"

system_libs_only() {   # FILE: loaded into sudo / authorizationhost / the login session
  local d
  for d in $(otool -L "$1" | tail -n +2 | awk '{print $1}'); do
    case "$d" in /usr/lib/*|/System/*) ;; *) echo "$1 links $d - must use system libraries only" >&2; exit 1 ;; esac
  done
}
system_libs_only "$PAMDIR/pam_hfp.so"
nm -gU "$PAMDIR/pam_hfp.so" | grep -q '_pam_sm_authenticate$' || { echo "pam_sm_authenticate not exported" >&2; exit 1; }

# Authorization plugin bundle
AP="$R/Library/Security/SecurityAgentPlugins/HackintoshFP.bundle"
mkdir -p "$AP/Contents/MacOS"
cp build/HackintoshFP.so "$AP/Contents/MacOS/HackintoshFP"
cat > "$AP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleExecutable</key><string>HackintoshFP</string>
  <key>CFBundleIdentifier</key><string>org.hackintoshfp.authplugin</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>HackintoshFP</string>
  <key>CFBundlePackageType</key><string>BNDL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
</dict>
</plist>
PLIST
plutil -lint "$AP/Contents/Info.plist" >/dev/null
system_libs_only "$AP/Contents/MacOS/HackintoshFP"
nm -gU "$AP/Contents/MacOS/HackintoshFP" | grep -q '_AuthorizationPluginCreate$' \
  || { echo "AuthorizationPluginCreate not exported" >&2; exit 1; }
codesign --force --sign - --identifier org.hackintoshfp.authplugin "$AP"
codesign --verify --strict "$AP"

# Lock-screen agent: a background-only app, so Accessibility lists it by name. It receives the
# stored password, so: hardened runtime, fixed identifier (hfpd checks both), system libs only.
# The postinstall re-signs it with a certificate made on this Mac, so Accessibility survives
# upgrades; this ad-hoc signature is the fallback.
AA="$H/HFPAgent.app"
mkdir -p "$AA/Contents/MacOS" "$AA/Contents/Resources"
cp build/hfp-agent "$AA/Contents/MacOS/hfp-agent"
cat > "$AA/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleExecutable</key><string>hfp-agent</string>
  <key>CFBundleIdentifier</key><string>org.hackintoshfp.agent</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>HFP Agent</string>
  <key>CFBundleDisplayName</key><string>HFP Agent</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>LSBackgroundOnly</key><true/>
</dict>
</plist>
PLIST
plutil -lint "$AA/Contents/Info.plist" >/dev/null
system_libs_only "$AA/Contents/MacOS/hfp-agent"
AGENT_BIN="$AA/Contents/MacOS/hfp-agent"

# Sign the actual executable with Hardened Runtime.
codesign --force --sign - \
  --options runtime \
  --identifier org.hackintoshfp.agent \
  "$AGENT_BIN"

# Sign the containing app bundle with the same runtime option.
codesign --force --sign - \
  --options runtime \
  --identifier org.hackintoshfp.agent \
  "$AA"

# Verify the app bundle.
codesign --verify --strict --verbose=2 "$AA"

# Inspect the actual executable signature.
echo "HFP Agent signature:"
AGENT_SIGNATURE="$(codesign --display --verbose=4 "$AGENT_BIN" 2>&1)"
printf '%s\n' "$AGENT_SIGNATURE"

# Check the executable's CodeDirectory flags.
if ! printf '%s\n' "$AGENT_SIGNATURE" | grep -q 'flags=.*runtime'; then
  echo "ERROR: hfp-agent executable lacks the hardened runtime." >&2
  exit 1
fi

"$AGENT_BIN" --version

# hfpd links OpenCV statically when it was built by scripts/build-deps.sh (CI): nothing to
# bundle. Built against Homebrew's opencv@4 dylibs instead: bundle those next to it.
if otool -L "$H/bin/hfpd" | grep -E '^\s*(/usr/local/(opt|Cellar)|/opt/homebrew)' >/dev/null; then
  dylibbundler -od -b -x "$H/bin/hfpd" -d "$H/lib/libs" -p @executable_path/../lib/libs
  for f in "$H"/lib/libs/*.dylib; do codesign --force --sign - "$f"; done
  codesign --force --sign - "$H/bin/hfpd"
fi
echo "hfpd links:"; otool -L "$H/bin/hfpd"
LINKED="$H/bin/hfpd"
if ls "$H"/lib/libs/*.dylib >/dev/null 2>&1; then LINKED="$LINKED $(ls "$H"/lib/libs/*.dylib | tr '\n' ' ')"; fi
# shellcheck disable=SC2086
if otool -L $LINKED | grep -E '^\s*(/usr/local/(opt|Cellar)|/opt/homebrew)'; then
  echo "a Homebrew path is still linked" >&2; exit 1
fi

chmod 755 "$H/bin/"*
chmod 444 "$PAMDIR/pam_hfp.so"
chmod 644 "$R/Library/LaunchDaemons/org.hackintoshfp.hfpd.plist" "$R/Library/LaunchAgents/org.hackintoshfp.agent.plist"

S="$T/scripts"
mkdir -p "$S"
cp pkg/preinstall pkg/postinstall "$S/"
chmod 755 "$S/"*

# Bundles must land where the package says: otherwise Installer "relocates" them to any other
# copy with the same bundle id it finds on the disk.
C="$T/components.plist"
pkgbuild --analyze --root "$R" "$C"
n=0
while plutil -extract "$n" xml1 -o /dev/null "$C" 2>/dev/null; do
  plutil -replace "$n.BundleIsRelocatable" -bool NO "$C"
  n=$((n + 1))
done

pkgbuild --root "$R" --component-plist "$C" --scripts "$S" --identifier org.hackintoshfp.daemon \
         --version "$VERSION" --install-location / --ownership recommended "$OUT"
echo "built $OUT"
