#!/bin/bash
# Build Taillight.app, with its tunnel inside, in build/<build number>/. Usage: build.sh [--release]
# Signs with what package/signing.yaml names (see signing.example.yaml), or ad hoc without it.
set -euo pipefail
cd "$(dirname "$0")/.."
PROFILE=debug
FLAGS=()
if [[ ${1:-} == --release ]]; then
    PROFILE=release
    FLAGS=(--release)
fi
TUNNEL_ID=com.brianmacy.taillight.tunnel
# macOS replaces an active system extension only with one of another CFBundleVersion, so each commit gets its own.
BUILD=$(git rev-list --count HEAD)
# Each build has its own folder, so a new one never replaces the one being installed.
OUT=build/$BUILD
APP=$OUT/Taillight.app
EXT=$APP/Contents/Library/SystemExtensions/$TUNNEL_ID.systemextension
ENTITLEMENTS=$OUT/entitlements
export MACOSX_DEPLOYMENT_TARGET=26.0

setting() { sed -nE "s/^$1: *\"?([^\"]*)\"? *$/\1/p" package/signing.yaml; }
if [[ -f package/signing.yaml ]]; then
    IDENTITY=$(setting identity)
    TEAM_ID=$(setting team_id)
    APP_PROFILE=$(setting app_profile)
    TUNNEL_PROFILE=$(setting tunnel_profile)
    NOTARY_PROFILE=$(setting notary_profile)
    TIMESTAMP=--timestamp
else
    # Ad hoc: the bundle can be checked but macOS will not run the extension.
    IDENTITY=-
    TEAM_ID=0000000000
    APP_PROFILE=
    TUNNEL_PROFILE=
    NOTARY_PROFILE=
    TIMESTAMP=--timestamp=none
fi
VERSION=$(sed -nE '/^\[workspace.package\]/,/^\[/s/^version = "(.*)"/\1/p' Cargo.toml)

cargo build ${FLAGS[@]+"${FLAGS[@]}"} --locked -p taillight-app -p taillight-tunnel
# deny.toml leaves out an advisory that is only about Intel.
for program in taillight taillight-tunnel; do
    [[ $(lipo -archs "target/$PROFILE/$program") == arm64 ]] || { echo "$program is not for Apple silicon alone" >&2; exit 1; }
done
rm -rf "$APP" "$ENTITLEMENTS"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$EXT/Contents/MacOS" "$ENTITLEMENTS"
cp "target/$PROFILE/taillight" "$APP/Contents/MacOS/Taillight"
cp "target/$PROFILE/taillight-tunnel" "$EXT/Contents/MacOS/$TUNNEL_ID"
fill() { sed -e "s/@VERSION@/$VERSION/g" -e "s/@BUILD@/$BUILD/g" -e "s/@TEAM_ID@/$TEAM_ID/g" "$1" > "$2"; }
fill package/app-Info.plist "$APP/Contents/Info.plist"
fill package/tunnel-Info.plist "$EXT/Contents/Info.plist"
fill package/app.entitlements "$ENTITLEMENTS/app.entitlements"
fill package/tunnel.entitlements "$ENTITLEMENTS/tunnel.entitlements"
# The app icon, in each size that its catalog names, and the accent colour.
ASSETS=$OUT/Assets.xcassets
rm -rf "$ASSETS"
cp -R package/Assets.xcassets "$ASSETS"
for size in 16 32 64 128 256 512 1024; do
    sips -s format png -z $size $size package/app-icon.svg --out "$ASSETS/AppIcon.appiconset/$size.png" >/dev/null
done
xcrun actool "$ASSETS" --compile "$APP/Contents/Resources" --app-icon AppIcon --platform macosx \
    --minimum-deployment-target "$MACOSX_DEPLOYMENT_TARGET" --errors --warnings \
    --output-partial-info-plist "$OUT/assets.plist" >"$OUT/actool.log" || { cat "$OUT/actool.log" >&2; exit 1; }
rm -rf "$ASSETS"
if [[ -n $APP_PROFILE ]]; then cp "$APP_PROFILE" "$APP/Contents/embedded.provisionprofile"; fi
if [[ -n $TUNNEL_PROFILE ]]; then cp "$TUNNEL_PROFILE" "$EXT/Contents/embedded.provisionprofile"; fi
plutil -lint -s "$APP/Contents/Info.plist" "$EXT/Contents/Info.plist" "$ENTITLEMENTS"/*.entitlements

sign() { codesign --force --options runtime "$TIMESTAMP" --sign "$IDENTITY" "$@"; }
# From the inside out, because the app's signature covers the extension.
sign --entitlements "$ENTITLEMENTS/tunnel.entitlements" "$EXT"
sign --entitlements "$ENTITLEMENTS/app.entitlements" "$APP"
codesign --verify --deep --strict "$APP"

# macOS activates a Developer ID system extension only if Apple has notarized it.
if [[ -n $NOTARY_PROFILE ]]; then
    ZIP=$OUT/Taillight.zip
    rm -f "$ZIP"
    ditto -c -k --keepParent "$APP" "$ZIP"
    if ! xcrun notarytool submit "$ZIP" --keychain-profile "$NOTARY_PROFILE" --wait; then
        echo "Notarizing failed. \"No Keychain password item found\" usually means this shell can't read the login" >&2
        echo "keychain (a sandbox, or ssh), not that the profile is gone: check with" >&2
        echo "  xcrun notarytool history --keychain-profile $NOTARY_PROFILE" >&2
        echo "from the same shell, then from Terminal, before storing it again." >&2
        exit 1
    fi
    rm -f "$ZIP"
    xcrun stapler staple "$APP"
    spctl -a -vvv -t exec "$APP"

    # The disk image people download: the app and a link to Applications, signed, notarized and stapled too.
    DMG=$OUT/Taillight-$VERSION-$BUILD.dmg
    STAGE=$OUT/dmg
    rm -rf "$STAGE" "$DMG"
    mkdir -p "$STAGE"
    ditto "$APP" "$STAGE/Taillight.app"
    ln -s /Applications "$STAGE/Applications"
    hdiutil create -quiet -volname "Taillight $VERSION" -srcfolder "$STAGE" -fs HFS+ -format UDZO "$DMG"
    rm -rf "$STAGE"
    codesign --force "$TIMESTAMP" --sign "$IDENTITY" "$DMG"
    xcrun notarytool submit "$DMG" --keychain-profile "$NOTARY_PROFILE" --wait
    xcrun stapler staple "$DMG"
    spctl -a -vvv -t open --context context:primary-signature "$DMG"
    echo "Disk image: $DMG"
elif [[ $IDENTITY != - ]]; then
    echo "Not notarized (no notary_profile in package/signing.yaml): macOS will not install its extension" >&2
fi
echo "Built $APP $VERSION ($BUILD), signed by ${IDENTITY/#-/ad hoc}"
