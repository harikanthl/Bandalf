#!/bin/zsh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Builds a Developer ID-signed, notarized and stapled DMG of Bandalf for the Mac:
#   archive → Developer ID export → verify the signature → DMG → sign the DMG → notarize → staple → Gatekeeper check.
# Usage: scripts/release.sh <version> [build]      e.g. scripts/release.sh 0.1.0
# SKIP_NOTARIZE=1 for a local signing check. Nothing is uploaded: publishing (and Sparkle updates) come later.
# Modelled on ezRecord's scripts/release.sh (the owner's own); same certificate and notary profile.
set -euo pipefail

VERSION=${1:?usage: scripts/release.sh <version> [build]}
ROOT=${0:A:h:h}
BUILD=${2:-$(git -C "$ROOT" rev-list --count HEAD)}
OUT="$ROOT/build/release"
DIST="$ROOT/build/dist"
NOTARY_PROFILE=${NOTARY_PROFILE:-KekasatoriNotary}
DEV_ID="Developer ID Application: Harikanth Lingutla (2F5YSX6AK6)"

rm -rf "$OUT"; mkdir -p "$OUT" "$DIST"
cd "$ROOT"

echo "▸ Archiving Bandalf $VERSION ($BUILD)"
xcodebuild -project Bandalf.xcodeproj -scheme BandalfMac -configuration Release \
  -archivePath "$OUT/Bandalf.xcarchive" -destination 'generic/platform=macOS' archive \
  MARKETING_VERSION="$VERSION" CURRENT_PROJECT_VERSION="$BUILD" -quiet

echo "▸ Exporting with Developer ID"
xcodebuild -exportArchive -archivePath "$OUT/Bandalf.xcarchive" \
  -exportOptionsPlist scripts/ExportOptions.plist -exportPath "$OUT/export" -quiet
APP="$OUT/export/Bandalf.app"

echo "▸ Checking the signature"
codesign --verify --deep --strict --verbose=2 "$APP"
# Read each answer whole first: with pipefail, `grep -q` closing the pipe early would count as a failure.
ENTITLEMENTS=$(codesign -d --entitlements - "$APP" 2>/dev/null || true)
[[ "$ENTITLEMENTS" == *personal-information.location* ]] || { echo "✗ the location entitlement is missing (the Wi-Fi checks need it)"; exit 1; }
SIGNATURE=$(codesign -dv "$APP" 2>&1 || true)
[[ "$SIGNATURE" == *"(runtime)"* ]] || { echo "✗ hardened runtime is off"; exit 1; }
[[ "$SIGNATURE" == *"TeamIdentifier=2F5YSX6AK6"* ]] || { echo "✗ not signed by team 2F5YSX6AK6"; exit 1; }

echo "▸ Making the DMG"
# hdiutil can hit "Operation not permitted" imaging from protected folders: stage in /tmp.
STAGE=$(mktemp -d /tmp/bandalf-dmg.XXXXXX)
cp -R "$APP" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
DMG="$DIST/Bandalf-$VERSION.dmg"
rm -f "$DMG"
hdiutil create -volname "Bandalf" -srcfolder "$STAGE" -format UDZO -quiet "$DMG"
rm -rf "$STAGE"
codesign --force --sign "$DEV_ID" --timestamp "$DMG"

if [[ "${SKIP_NOTARIZE:-0}" == 1 ]]; then
  echo "▸ Skipping notarization (SKIP_NOTARIZE=1): for testing only"
  echo "✓ $DMG (signed, not notarized)"
  exit 0
fi

echo "▸ Notarizing (a few minutes)"
xcrun notarytool submit "$DMG" --keychain-profile "$NOTARY_PROFILE" --wait
xcrun stapler staple "$DMG"
xcrun stapler validate "$DMG"
spctl --assess --type open --context context:primary-signature -v "$DMG"

# The app inside must pass Gatekeeper too, as a user would open it.
MNT=$(mktemp -d /tmp/bandalf-mnt.XXXXXX)
hdiutil attach "$DMG" -mountpoint "$MNT" -nobrowse -quiet
spctl --assess --type execute -v "$MNT/Bandalf.app"
hdiutil detach "$MNT" -quiet
rmdir "$MNT"

echo "✓ $DMG (Developer ID signed, notarized, stapled)"
