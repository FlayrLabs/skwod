#!/usr/bin/env bash
# Publish a packaged skwod release to the public release repo, where every Mac and Android install
# looks for updates:
#
#   ./package-release.sh          # builds, signs, notarizes → releases/<build>/
#   ./publish-release.sh <build>  # this script
#
# It creates the GitHub release v<build> in FlayrLabs/skwod-releases with the files from
# releases/<build>/ and marks it "latest", which is what makes
#   https://github.com/FlayrLabs/skwod-releases/releases/latest/download/appcast.xml    (macOS, Sparkle)
#   https://github.com/FlayrLabs/skwod-releases/releases/latest/download/manifest.json  (Android)
# point at it. From that moment every install with automatic checks on picks the release up within
# a day — so this is the irreversible step. It refuses to publish anything that is not notarized,
# not signed, or not the build it was asked for, and it never overwrites an existing release.
#
# Needs: gh, signed in to an account that can write to FlayrLabs/skwod-releases (a PUBLIC repo that
# holds binaries + feeds only — never push source there).
# Build 52: never with STATIC_ONLY in the environment. A partial dependency check (no cargo deny,
# no npm audit) must not be able to stand in for the release gate, whatever exported it.
if [ -n "${STATIC_ONLY:-}" ] && [ "${STATIC_ONLY}" != "0" ]; then
  echo "✗ STATIC_ONLY=${STATIC_ONLY} is set: the release gate does not run partially. Unset it and run again." >&2
  exit 2
fi
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="FlayrLabs/skwod-releases"

BUILD="${1:-}"
[[ "$BUILD" =~ ^[0-9]+$ ]] || { echo "usage: $0 <build>      e.g. $0 41" >&2; exit 2; }
TAG="v$BUILD"
DIR="$HERE/releases/$BUILD"
BASE="https://github.com/$REPO/releases"
MAC_ZIP="Skwod-$BUILD-macos.zip"; MAC_DMG="Skwod-$BUILD.dmg"; APK="skwod-$BUILD.apk"
FILES=("$MAC_ZIP" "$MAC_DMG" "$APK" appcast.xml manifest.json)
# Fixed-name copies of the DMG and apk, so skwod.io can link to
# releases/latest/download/Skwod.dmg and …/skwod.apk and never go stale.
STABLE_DMG="Skwod.dmg"; STABLE_APK="skwod.apk"
IMAGE="flayrlabs/skwod-server"

die() { echo "✗ $*" >&2; exit 1; }
WORK="$(mktemp -d "${TMPDIR:-/tmp}/skwod-publish.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

# ---- what is about to go public ----
[ -d "$DIR" ] || die "no $DIR — run ./package-release.sh first"
[ ! -e "$DIR/NOT-NOTARIZED-DO-NOT-PUBLISH" ] || die "releases/$BUILD is a dry run (not notarized) — re-run ./package-release.sh without SKWOD_SKIP_NOTARIZE"
[ ! -e "$DIR/UNVERIFIED-SOURCE-DO-NOT-PUBLISH" ] || die "releases/$BUILD was packaged with SKWOD_UNVERIFIED_SOURCE=1 (dirty/untagged tree or no dependency check) — package again from the tagged commit"
[ -s "$DIR/SOURCE" ] || die "releases/$BUILD/SOURCE is missing — this release does not say which commit it was built from; package again"
for f in "${FILES[@]}"; do [ -s "$DIR/$f" ] || die "releases/$BUILD/$f is missing"; done
# Notarized + stapled, checked on the files themselves rather than taken on trust.
xcrun stapler validate -q "$DIR/$MAC_DMG" || die "$MAC_DMG has no notarization ticket"
/usr/bin/ditto -x -k "$DIR/$MAC_ZIP" "$WORK/app"
xcrun stapler validate -q "$WORK/app/Skwod.app" || die "the app in $MAC_ZIP has no notarization ticket"
spctl --assess --type execute "$WORK/app/Skwod.app" || die "Gatekeeper rejects the app in $MAC_ZIP"
[ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$WORK/app/Skwod.app/Contents/Info.plist")" = "$BUILD" ] \
  || die "the app in $MAC_ZIP is not build $BUILD"
# The official signers, not just any (audit M12): Gatekeeper accepts every Developer ID, and any
# keystore makes an apk that installs. First installs from the site have nothing else to check.
"$HERE/tools/release/check-signers.sh" apple "$WORK/app/Skwod.app" || die "the app in $MAC_ZIP is not signed by the official team"
"$HERE/tools/release/check-signers.sh" apple "$DIR/$MAC_DMG" || die "$MAC_DMG is not signed by the official team"
"$HERE/tools/release/check-signers.sh" apk "$DIR/$APK" || die "$APK is not signed by the official certificate"
# Both feeds must point at THIS tag, or installs would be sent to files that don't exist.
grep -q "url=\"$BASE/download/$TAG/$MAC_ZIP\"" "$DIR/appcast.xml" || die "appcast.xml does not point at $TAG/$MAC_ZIP"
grep -q 'sparkle:edSignature="[A-Za-z0-9+/=]\{80,\}"' "$DIR/appcast.xml" || die "appcast.xml carries no EdDSA signature"
/usr/bin/python3 - "$DIR/manifest.json" "$BUILD" "$BASE/download/$TAG/$APK" "$(shasum -a 256 "$DIR/$APK" | awk '{print $1}')" <<'PY' \
  || die "manifest.json does not describe this build's apk (build, url, sha256, sig)"
import json, sys
a = json.load(open(sys.argv[1]))["android"]
ok = a["build"] == int(sys.argv[2]) and a["url"] == sys.argv[3] and a["sha256"] == sys.argv[4] and len(a["sig"]) >= 80
sys.exit(0 if ok else 1)
PY
# The feed and the manifest must be SIGNED: builds that require it stop updating otherwise.
grep -q '<!-- sparkle-signatures:$' "$DIR/appcast.xml" || die "appcast.xml is not a signed feed (no sparkle-signatures block)"
PINNED_UPDATE_PUB=$(grep -oE 'UPDATE_PUBLIC_KEY_B64 = "[^"]+"' "$HERE/apps/android/app/src/main/java/io/skwod/app/Updater.kt" | sed -E 's/.*"([^"]+)"/\1/')
"$HERE/tools/release/verify-manifest.sh" --pub "$PINNED_UPDATE_PUB" "$DIR/manifest.json" --build "$BUILD" \
  --apk-url "$BASE/download/$TAG/$APK" --apk-sha256 "$(shasum -a 256 "$DIR/$APK" | awk '{print $1}')" >/dev/null \
  || die "manifest.json's signed statement does not verify against the publisher key pinned in the apps"
# The post-quantum layer (ML-DSA-65), once the apps pin its key: the manifest's second signature,
# the statement in the appcast item that Mac builds check before downloading, and the files it pins.
PINNED_PQ_PUB=$(grep -oE 'static let pqPublisherKeyB64 = "[^"]*"' "$HERE/apps/apple/Sources/UpdateManifest.swift" | sed -E 's/.*"([^"]*)"/\1/')
if [ -n "$PINNED_PQ_PUB" ]; then
  "$HERE/tools/release/verify-manifest.sh" --pub "$PINNED_UPDATE_PUB" --pq-pub "$PINNED_PQ_PUB" "$DIR/manifest.json" --build "$BUILD" \
    --check-file "$DIR/$APK" --check-file "$DIR/$MAC_ZIP" --check-file "$DIR/$MAC_DMG" >/dev/null \
    || die "manifest.json has no valid post-quantum signature, or it does not pin these files (needs OpenSSL 3.5+)"
  "$HERE/tools/release/appcast-pq.sh" verify --pq-pub "$PINNED_PQ_PUB" "$DIR/appcast.xml" --zip "$DIR/$MAC_ZIP" \
    --url "$BASE/download/$TAG/$MAC_ZIP" --build "$BUILD" --manifest "$DIR/manifest.json" >/dev/null \
    || die "appcast.xml's item has no valid post-quantum statement for $MAC_ZIP — Macs that pin the key would refuse this update"
  echo "  ✓ post-quantum: manifest and appcast item verify against the pinned ML-DSA-65 key"
fi
VERSION=$(/usr/bin/python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["android"]["version"])' "$DIR/manifest.json")
NOTES_FILE="$DIR/release-notes.md"
[ -s "$NOTES_FILE" ] || { NOTES_FILE="$WORK/notes.md"; echo "skwod $VERSION ($BUILD)" > "$NOTES_FILE"; }
# The SHA-256 of what people download by hand, appended to the notes (on a copy: the notes in
# $DIR are left as written).
cp "$NOTES_FILE" "$WORK/notes-with-sums.md"
{
  printf '\n### SHA-256\n\n```\n'
  ( cd "$DIR" && shasum -a 256 "$MAC_DMG" "$APK" )
  printf '```\n'
} >> "$WORK/notes-with-sums.md"
NOTES_FILE="$WORK/notes-with-sums.md"

# ---- GitHub ----
command -v gh >/dev/null || die "gh (GitHub CLI) not found"
gh auth status >/dev/null 2>&1 || die "gh is not signed in (gh auth login)"
[ "$(gh repo view "$REPO" --json visibility -q .visibility 2>/dev/null)" = "PUBLIC" ] \
  || die "$REPO does not exist, is not public, or this account can't see it — create it (public, empty) first"
# The apps and the server ship together: the server image for this build must already be published
# (tag the public repo skwod-v<build> and approve the image first). SKWOD_SKIP_IMAGE_CHECK=1 skips
# this check only when the build changes nothing the server needs, and says so.
IMAGE_DIGEST=""
if [ "${SKWOD_SKIP_IMAGE_CHECK:-0}" = "1" ]; then
  echo "⚠️  not checking for ghcr.io/$IMAGE:$BUILD (SKWOD_SKIP_IMAGE_CHECK=1)" >&2
else
  # The digest that carries the tag <build>, verified the way hosts verify it, then printed in
  # the release notes (audit L52): hosts pin a digest, and need to find it somewhere.
  IMAGE_DIGEST="$(gh api "/orgs/${IMAGE%%/*}/packages/container/${IMAGE#*/}/versions?per_page=30" \
      -q ".[] | select(.metadata.container.tags | index(\"$BUILD\")) | .name" 2>/dev/null | head -n 1)"
  [ -n "$IMAGE_DIGEST" ] \
    || die "ghcr.io/$IMAGE:$BUILD is not published — publish the server image for this build first, so hosts and apps stay in step"
  [[ "$IMAGE_DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]] || die "ghcr.io/$IMAGE:$BUILD has an unexpected digest '$IMAGE_DIGEST'"
  "$HERE/deploy/verify-image.sh" "ghcr.io/$IMAGE@$IMAGE_DIGEST" >/dev/null \
    || die "ghcr.io/$IMAGE@$IMAGE_DIGEST (tag $BUILD) does not verify (deploy/verify-image.sh; needs cosign 3+)"
  # shellcheck disable=SC2016  # the backquotes are Markdown
  printf '\n### Server image\n\n```\nghcr.io/%s@%s\n```\n\nVerify: `deploy/verify-image.sh ghcr.io/%s@%s`\n' \
    "$IMAGE" "$IMAGE_DIGEST" "$IMAGE" "$IMAGE_DIGEST" >> "$NOTES_FILE"
fi
# Who signs the downloads, for anyone checking a first install. The authoritative copy is
# docs/SECURITY.md in the source repository ("Checking a first install"), not these notes,
# which live in the same repository as the files.
# shellcheck disable=SC2016  # the backquotes are Markdown
{
  printf '\n### Signing identities\n\n'
  printf -- '- Android apk certificate SHA-256: `%s`\n' "$("$HERE/tools/release/check-signers.sh" print | sed -n 's/^android_cert_sha256=//p')"
  printf -- '- Mac app and DMG: Developer ID team `%s`\n' "$("$HERE/tools/release/check-signers.sh" print | sed -n 's/^apple_team_id=//p')"
  printf -- '- Check them against https://github.com/FlayrLabs/skwod/blob/main/docs/SECURITY.md ("Checking a first install").\n'
  if [ -n "$PINNED_PQ_PUB" ]; then
    printf -- '- Post-quantum (ML-DSA-65) release key SHA-256: `%s`. `manifest.json` signs the SHA-256 of the DMG, the apk and the Mac zip: `tools/release/verify-manifest.sh --pub <Ed25519 key> --pq-pub <deploy/release-pq.pub> manifest.json --check-file <download>`.\n' \
      "$(printf '%s' "$PINNED_PQ_PUB" | base64 -d | shasum -a 256 | awk '{print $1}')"
  fi
  # Audit L43: the signed statement names the private build commit; this is the public source.
  # It holds the server and the encryption core the apps link, not the apps themselves.
  printf '\n### Source of the server and the encryption core\n\nhttps://github.com/FlayrLabs/skwod/tree/skwod-v%s\n\nThe apps are distributed as builds only; their own source is not published.\n' "$BUILD"
} >> "$NOTES_FILE"
if gh release view "$TAG" --repo "$REPO" >/dev/null 2>&1; then
  die "release $TAG already exists in $REPO — a published build is never replaced; bump the build (./bump-build.sh) and package again"
fi

cp "$DIR/$MAC_DMG" "$WORK/$STABLE_DMG"; cp "$DIR/$APK" "$WORK/$STABLE_APK"
echo "▸ publishing skwod $VERSION ($BUILD) to $REPO as $TAG"
( cd "$DIR" && gh release create "$TAG" --repo "$REPO" --latest \
    --title "skwod $VERSION ($BUILD)" --notes-file "$NOTES_FILE" "${FILES[@]}" "$WORK/$STABLE_DMG" "$WORK/$STABLE_APK" )

# ---- prove the feeds now serve this release ----
# The apps ask for .../releases/latest/download/<feed>; GitHub redirects to the tag and then to its
# asset host. Fetch both feeds the same way and compare them byte for byte with what was built.
# (GitHub can take a few seconds to move "latest".)
echo "▸ verifying the public feeds…"
ALLOWED_HOSTS="github.com release-assets.githubusercontent.com objects.githubusercontent.com"   # = Updater.kt REDIRECT_HOSTS
check() { # <path under releases/> <local file>
  local url="$BASE/$1" final host
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    if final=$(curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 -o "$WORK/got" -w '%{url_effective}' "$url") \
       && cmp -s "$WORK/got" "$2"; then
      host=$(printf '%s' "$final" | sed -E 's#^https://([^/:]+).*#\1#')
      case " $ALLOWED_HOSTS " in
        *" $host "*) echo "  ✓ $1  (served by $host)" ;;
        *) echo "  ⚠️  $1 is served by $host, which the Android app does NOT allow redirects to." >&2
           echo "     Android installs can't update until Updater.kt's REDIRECT_HOSTS includes it." >&2; return 1 ;;
      esac
      return 0
    fi
    sleep 3
  done
  echo "✗ $url does not serve this release's $(basename "$2")" >&2; return 1
}
fail=0
check "latest/download/appcast.xml" "$DIR/appcast.xml" || fail=1
check "latest/download/manifest.json" "$DIR/manifest.json" || fail=1
check "download/$TAG/$APK" "$DIR/$APK" || fail=1
check "download/$TAG/$MAC_ZIP" "$DIR/$MAC_ZIP" || fail=1
# What skwod.io's download buttons link to.
check "latest/download/$STABLE_DMG" "$DIR/$MAC_DMG" || fail=1
check "latest/download/$STABLE_APK" "$DIR/$APK" || fail=1
[ "$fail" = "0" ] || die "the release is published but the feeds don't check out — look at $BASE/tag/$TAG now"

echo "✓ skwod $VERSION ($BUILD) is live: $BASE/tag/$TAG"
echo "  Mac and Android installs with automatic checks on will pick it up within a day."
echo "  skwod.io's download buttons ($BASE/latest/download/$STABLE_DMG and …/$STABLE_APK) now give build $BUILD."
echo "  iOS: apps/apple/upload-ios.sh (TestFlight)."
