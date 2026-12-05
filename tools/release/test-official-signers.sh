#!/usr/bin/env bash
# Tests for check-signers.sh and for the places the official signing identities are published.
# No network, no keys: the apk check is exercised against a stand-in apksigner.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
C="$HERE/check-signers.sh"
ROOT="$(cd "$HERE/../.." && pwd)"
T="$(mktemp -d "${TMPDIR:-/tmp}/skwod-signers-test.XXXXXX")"; trap 'rm -rf "$T"' EXIT
fails=0
ok() { if "$@" >/dev/null 2>&1; then echo "  ✓ $*"; else echo "  ✗ should pass: $*" >&2; fails=$((fails + 1)); fi; }
no() { if "$@" >/dev/null 2>&1; then echo "  ✗ should refuse: $*" >&2; fails=$((fails + 1)); else echo "  ✓ refused: $*"; fi; }

CERT="$("$C" print | sed -n 's/^android_cert_sha256=//p')"
TEAM="$("$C" print | sed -n 's/^apple_team_id=//p')"
OTHER="$(printf '%064d' 0)"
: > "$T/x.apk"
fake() { # <name> <output lines…>: an apksigner that prints the given lines
  local f="$T/$1"; shift
  { echo '#!/bin/sh'; for l in "$@"; do printf "echo '%s'\n" "$l"; done; } > "$f"; chmod +x "$f"; echo "$f"
}
echo "apk"
ok env APKSIGNER="$(fake good "Signer #1 certificate SHA-256 digest: $CERT")" "$C" apk "$T/x.apk"
no env APKSIGNER="$(fake other "Signer #1 certificate SHA-256 digest: $OTHER")" "$C" apk "$T/x.apk"
no env APKSIGNER="$(fake two "Signer #1 certificate SHA-256 digest: $CERT" "Signer #2 certificate SHA-256 digest: $OTHER")" "$C" apk "$T/x.apk"
no env APKSIGNER="$(fake none "Verified using v2 scheme (APK Signature Scheme v2): true")" "$C" apk "$T/x.apk"
printf '#!/bin/sh\nexit 1\n' > "$T/fails"; chmod +x "$T/fails"
no env APKSIGNER="$T/fails" "$C" apk "$T/x.apk"
no env APKSIGNER="$T/missing" "$C" apk "$T/x.apk"
no env APKSIGNER="$(fake good2 "Signer #1 certificate SHA-256 digest: $CERT")" "$C" apk "$T/missing.apk"
echo "pins file"
printf 'android_cert_sha256=%s\napple_team_id=%s\n' "${CERT:0:63}" "$TEAM" > "$T/short.txt"
no env SKWOD_SIGNERS_FILE="$T/short.txt" "$C" print
printf 'android_cert_sha256=%s\n' "$CERT" > "$T/noteam.txt"
no env SKWOD_SIGNERS_FILE="$T/noteam.txt" "$C" print

echo "published values agree"
colon() { sed -E 's/(..)/\1:/g; s/:$//' <<<"$1"; }
check() { if eval "$2"; then echo "  ✓ $1"; else echo "  ✗ $1" >&2; fails=$((fails + 1)); fi; }
check "docs/SECURITY.md publishes the apk certificate" "grep -qF '$(colon "$CERT")' '$ROOT/docs/SECURITY.md'"
check "docs/SECURITY.md publishes the Apple Team ID" "grep -q 'Team ID \`$TEAM\`' '$ROOT/docs/SECURITY.md'"
check "package-release.sh signs with the pinned team" "grep -qx 'DEVID_TEAM=\"$TEAM\"' '$ROOT/package-release.sh'"
check "package-release.sh checks the apk signer" "grep -q 'check-signers.sh\" apk' '$ROOT/package-release.sh'"
check "publish-release.sh checks the apk, the app and the DMG" "[ \"\$(grep -c 'check-signers.sh\" a' '$ROOT/publish-release.sh')\" = 3 ]"
# The site's app-link pin, web/site.config.js: checked where the site's source is present (the
# team's full-source tree, or one level up). The public tree has no site source.
for site in "$ROOT/web/site.config.js" "$ROOT/../web/site.config.js"; do
  if [ -f "$site" ]; then
    up="$(colon "$CERT" | tr 'a-f' 'A-F')"
    check "$(basename "$(dirname "$site")")/site.config.js pins the same apk certificate" "grep -qF \"'$up'\" '$site'"
    check "$(basename "$(dirname "$site")")/site.config.js names the same Apple team" "grep -qF \"APPLE_TEAM_ID = '$TEAM'\" '$site'"
  fi
done
if [ "$fails" != 0 ]; then echo "✗ $fails signer test(s) failed" >&2; exit 1; fi
echo "✓ official-signer tests passed"
