#!/usr/bin/env bash
# Publish an ANDROID APP update (never a server update) to the Android maintainer's release
# channel, github.com/meandherin/skwod-android-releases. Installed apps find it through
# Updater.MANIFEST_URL, show "Skwod app update available" and install it after the user taps.
#
#   apps/android/release-ota.sh "What changed, in one or two sentences."
#
# Before running: bump versionCode / versionName in own-build.properties (see RELEASING.md).
# Needs: keystore.properties (app signing), ~/skwod-signing/android-update-ed25519.pem (update
# signing), OpenSSL 3 (brew openssl@3), gh logged in as the maintainer.
set -euo pipefail
cd "$(dirname "$0")"
NOTES="${1:-}"
[ -n "$NOTES" ] || { echo "usage: $0 \"release notes\"" >&2; exit 2; }

REPO="meandherin/skwod-android-releases"
UPDATE_KEY="${SKWOD_UPDATE_KEY:-$HOME/skwod-signing/android-update-ed25519.pem}"
EXPECTED_CERT="b3524df6"   # first 8 hex of the release certificate's SHA-256 (README: signing)
export PATH="/opt/homebrew/opt/openssl@3/bin:${JAVA_HOME:+$JAVA_HOME/bin:}$PATH"
BT=$(ls -d "${ANDROID_HOME:-/opt/homebrew/share/android-commandlinetools}"/build-tools/* | sort -V | tail -1)

die() { echo "release-ota: $*" >&2; exit 1; }
[ -s "$UPDATE_KEY" ] || die "no update signing key at $UPDATE_KEY"
openssl version | grep -q '^OpenSSL 3' || die "OpenSSL 3 needed (brew install openssl@3)"
grep -q '^selfUpdate=true' keystore.properties || die "keystore.properties must have selfUpdate=true"

BUILD=$(sed -nE 's/^versionCode=([0-9]+)$/\1/p' own-build.properties)
VERSION=$(sed -nE 's/^versionName=([0-9.]+)$/\1/p' own-build.properties)
[ -n "$BUILD" ] && [ -n "$VERSION" ] || die "own-build.properties must set versionCode and versionName"
grep -qx "updateRepo=$REPO" own-build.properties || die "own-build.properties names another updateRepo"
TAG="v$BUILD"
if gh release view "$TAG" --repo "$REPO" >/dev/null 2>&1; then die "$TAG is already published: bump versionCode first"; fi
LATEST=$(gh release list --repo "$REPO" --limit 1 --json tagName -q '.[0].tagName' 2>/dev/null | tr -dc 0-9)
[ -z "$LATEST" ] || [ "$BUILD" -gt "$LATEST" ] || die "versionCode $BUILD is not higher than the published $LATEST"

echo "== Android app $VERSION ($BUILD): tests and release build"
./gradlew --no-daemon -q testDebugUnitTest assembleRelease
APK_SRC=app/build/outputs/apk/release/app-release.apk

# The apk must be THIS app, at THIS build, signed with the maintainer's certificate; Android
# would refuse anything else on the phones anyway, but refuse it here before it's published.
# (Whole outputs captured first: with pipefail, `| head` / `grep -q` would cut the pipe and abort.)
BADGING=$("$BT/aapt2" dump badging "$APK_SRC")
echo "$BADGING" | grep -q "name='com.skwod.app'" || die "apk is not com.skwod.app"
echo "$BADGING" | grep -q "versionCode='$BUILD'" || die "apk versionCode isn't $BUILD"
CERTS=$("$BT/apksigner" verify --print-certs "$APK_SRC") || die "apksigner couldn't verify the apk (is Java on PATH?)"
echo "$CERTS" | grep -i "SHA-256 digest" | grep -qi "$EXPECTED_CERT" \
  || die "apk isn't signed with the maintainer's release certificate"

OUT=$(mktemp -d "${TMPDIR:-/tmp}/skwod-ota.XXXXXX"); trap 'rm -rf "$OUT"' EXIT
APK="skwod-android-$BUILD.apk"
cp "$APK_SRC" "$OUT/$APK"
SHA=$(shasum -a 256 "$OUT/$APK" | cut -d' ' -f1)
URL="https://github.com/$REPO/releases/download/$TAG/$APK"
FULL_NOTES="Android app update — not a server update. $NOTES"

../../tools/release/sign-manifest.sh --key "$UPDATE_KEY" --build "$BUILD" --version "$VERSION" \
  --apk-file "$APK" --apk-url "$URL" --apk-sha256 "$SHA" --notes "$FULL_NOTES" \
  --commit "$(git rev-parse HEAD)" > "$OUT/manifest.json"
PUB=$(openssl pkey -in "$UPDATE_KEY" -pubout -outform DER | tail -c 32 | base64)
grep -qxF "updatePublicKey=$PUB" own-build.properties || die "the app doesn't pin this update key"
../../tools/release/verify-manifest.sh --pub "$PUB" "$OUT/manifest.json" --build "$BUILD" --apk-sha256 "$SHA" --apk-url "$URL" >/dev/null \
  || die "the signed manifest didn't verify"

echo "== Publishing $TAG to $REPO"
gh release create "$TAG" --repo "$REPO" --title "Skwod Android app $VERSION (app update)" \
  --notes "**Android app update** for the Skwod app on phones — this is not a server update.

$NOTES

Build $BUILD · SHA-256 \`$SHA\`" "$OUT/$APK" "$OUT/manifest.json"
echo "Done: phones running an older Android build will see the \"App update available\" banner in Skwod within a day,"
echo "or when the app is opened (after an hour), as a banner inside Skwod — or Settings (cog) → App updates → Check now."
