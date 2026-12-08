#!/bin/bash
# Builds WGToggle.app (universal) and WGToggle.dmg into ./build
set -euo pipefail
cd "$(dirname "$0")"

APP=build/WGToggle.app
rm -rf build && mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

# App Intents (Shortcuts/Siri) need Xcode's metadata processor to be discoverable. With full Xcode (CI) the
# compiler also extracts constant values for it; with only the Command Line Tools the intents compile but
# Shortcuts won't list them. REQUIRE_APP_INTENTS=1 (CI) makes a missing processor an error.
AIP=$(xcrun --find appintentsmetadataprocessor 2>/dev/null || true)
CONSTS=()
if [ -n "$AIP" ]; then
  mkdir -p build/intents
  printf '%s' '["AppIntent","EntityQuery","AppEntity","TransientEntity","AppEnum","AppShortcutProviding","AppShortcutsProvider","AnyResolverProviding","AppIntentsPackage","DynamicOptionsProvider","EntityStringQuery","EnumerableEntityQuery","EntityPropertyQuery"]' > build/intents/protocols.json
  CONSTS=(-emit-const-values-path build/intents/WGToggle.swiftconstvalues -Xfrontend -const-gather-protocols-file -Xfrontend build/intents/protocols.json)
elif [ "${REQUIRE_APP_INTENTS:-}" = 1 ]; then
  echo "appintentsmetadataprocessor not found (needs Xcode)" >&2; exit 1
fi

for arch in arm64 x86_64; do
  extra=()
  [ "$arch" = arm64 ] && extra=("${CONSTS[@]+"${CONSTS[@]}"}")
  swiftc -O -wmo -module-name WGToggle -target $arch-apple-macos13 "${extra[@]+"${extra[@]}"}" -o build/WGToggle-$arch Sources/*.swift
done
lipo -create build/WGToggle-arm64 build/WGToggle-x86_64 -output "$APP/Contents/MacOS/WGToggle"
rm build/WGToggle-*

if [ -n "$AIP" ]; then
  ls "$PWD"/Sources/*.swift > build/intents/sources.txt
  echo "$PWD/build/intents/WGToggle.swiftconstvalues" > build/intents/consts.txt
  "$AIP" --toolchain-dir "$(dirname "$(dirname "$(dirname "$(xcrun --find swiftc)")")")" \
    --module-name WGToggle --sdk-root "$(xcrun --show-sdk-path)" \
    --xcode-version "$(xcodebuild -version | awk '/Build version/ {print $3}')" \
    --platform-family macOS --deployment-target 13.0 --target-triple arm64-apple-macos13.0 \
    --source-file-list build/intents/sources.txt --swift-const-vals-list build/intents/consts.txt \
    --output "$APP/Contents/Resources" --no-app-shortcuts-localization --deployment-aware-processing
  [ -d "$APP/Contents/Resources/Metadata.appintents" ] || { echo "App Intents metadata missing" >&2; [ "${REQUIRE_APP_INTENTS:-}" != 1 ]; }
  rm -rf build/intents
fi

cp Resources/Info.plist "$APP/Contents/"
# `wgtoggle` command line wrapper (Homebrew links it into bin/)
cat > "$APP/Contents/Resources/wgtoggle" <<'SH'
#!/bin/bash
# Resolve symlinks so the app bundle (and its settings) is found.
exec "$(dirname "$(/usr/bin/readlink -f "$0")")/../MacOS/WGToggle" cli "$@"
SH
chmod 755 "$APP/Contents/Resources/wgtoggle"
cp -R Resources/completions "$APP/Contents/Resources/"
# CI passes APP_VERSION (from the git tag) and BUILD_NUMBER
if [ -n "${APP_VERSION:-}" ]; then
  plutil -replace CFBundleShortVersionString -string "$APP_VERSION" "$APP/Contents/Info.plist"
fi
if [ -n "${BUILD_NUMBER:-}" ]; then
  plutil -replace CFBundleVersion -string "$BUILD_NUMBER" "$APP/Contents/Info.plist"
fi

# App icon rendered from an SF Symbol
swift Resources/make-icon.swift build/AppIcon.iconset
iconutil -c icns build/AppIcon.iconset -o "$APP/Contents/Resources/AppIcon.icns"
rm -rf build/AppIcon.iconset

# SIGN_IDENTITY="Developer ID Application: …" signs for distribution (hardened runtime, as notarization needs);
# without it the app is signed ad hoc
if [ -n "${SIGN_IDENTITY:-}" ]; then
  codesign --force --options runtime --timestamp --entitlements Resources/WGToggle.entitlements --sign "$SIGN_IDENTITY" "$APP"
  codesign --verify --strict "$APP"
else
  codesign --force --deep --sign - "$APP"
fi

# DMG with drag-to-Applications layout
STAGE=build/dmg
mkdir -p "$STAGE"
cp -R "$APP" "$STAGE/"
cp README.md "$STAGE/"
ln -s /Applications "$STAGE/Applications"
hdiutil create -volname WGToggle -srcfolder "$STAGE" -ov -format UDZO build/WGToggle.dmg >/dev/null
rm -rf "$STAGE"

if [ -n "${SIGN_IDENTITY:-}" ]; then
  codesign --force --timestamp --sign "$SIGN_IDENTITY" build/WGToggle.dmg
  # NOTARY_APPLE_ID, NOTARY_TEAM_ID, NOTARY_PASSWORD (an app-specific password): notarize and staple
  if [ -n "${NOTARY_APPLE_ID:-}" ]; then
    xcrun notarytool submit build/WGToggle.dmg --apple-id "$NOTARY_APPLE_ID" --team-id "$NOTARY_TEAM_ID" --password "$NOTARY_PASSWORD" --wait
    xcrun stapler staple build/WGToggle.dmg
    spctl --assess --type open --context context:primary-signature -v build/WGToggle.dmg
  fi
fi

echo "Built: $(pwd)/build/WGToggle.dmg"
