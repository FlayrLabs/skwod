#!/usr/bin/env bash
# Is a release artifact signed by the official identity (tools/release/official-signers.txt)?
# Audit 2026-12-03, M12: "apk signature accepted" or a Gatekeeper pass is not enough; any
# certificate makes a valid apk, and Gatekeeper accepts any Developer ID.
#
#   check-signers.sh apk <file.apk>            exactly one signer, with the pinned certificate
#   check-signers.sh apple <Skwod.app | .dmg>  signed by the pinned Developer ID team
#   check-signers.sh print                     the pinned values, for release notes
#
# Fails closed: a missing tool (apksigner, codesign) is an error, never a skip.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PINS="${SKWOD_SIGNERS_FILE:-$HERE/official-signers.txt}"

die() { echo "check-signers: $*" >&2; exit 1; }
pin() { sed -nE "s/^$1=([0-9A-Za-z]+)\$/\\1/p" "$PINS"; }

CERT="$(pin android_cert_sha256)"
TEAM="$(pin apple_team_id)"
[[ "$CERT" =~ ^[0-9a-f]{64}$ ]] || die "no android_cert_sha256 (64 lower-case hex) in $PINS"
[[ "$TEAM" =~ ^[A-Z0-9]{10}$ ]] || die "no apple_team_id (10 characters) in $PINS"

find_apksigner() {
  if [ -n "${APKSIGNER:-}" ]; then printf '%s\n' "$APKSIGNER"; return; fi
  command -v apksigner 2>/dev/null && return
  find "${ANDROID_HOME:-$HOME/Library/Android/sdk}/build-tools" -name apksigner -type f 2>/dev/null | sort | tail -1
}

case "${1:-}" in
  apk)
    [ $# = 2 ] && [ -f "$2" ] || die "usage: $0 apk <file.apk>"
    tool="$(find_apksigner)"
    [ -n "$tool" ] && [ -x "$tool" ] || die "apksigner not found (Android SDK build-tools, or APKSIGNER=<path>): refusing to skip the signer check"
    out="$("$tool" verify --print-certs "$2" 2>&1)" || die "apksigner rejects $2"
    n="$(grep -cE '^Signer #[0-9]+ certificate SHA-256 digest: ' <<<"$out" || true)"
    [ "$n" = 1 ] || die "$2 has $n signers, expected exactly 1"
    got="$(sed -nE 's/^Signer #1 certificate SHA-256 digest: ([0-9a-f]{64})$/\1/p' <<<"$out")"
    [ "$got" = "$CERT" ] || die "$2 is signed by certificate ${got:-?}, not the official $CERT"
    echo "✓ $(basename "$2"): signed by the official certificate $CERT"
    ;;
  apple)
    [ $# = 2 ] && [ -e "$2" ] || die "usage: $0 apple <Skwod.app | file.dmg>"
    command -v codesign >/dev/null || die "codesign not found: refusing to skip the signer check"
    out="$(codesign -dv --verbose=2 "$2" 2>&1)" || die "codesign cannot read a signature on $2"
    grep -qx "TeamIdentifier=$TEAM" <<<"$out" || die "$2 is not signed by team $TEAM ($(grep '^TeamIdentifier=' <<<"$out" || echo 'no team'))"
    grep -q "^Authority=Developer ID Application: .* ($TEAM)\$" <<<"$out" || die "$2 is not signed with a Developer ID Application certificate of team $TEAM"
    echo "✓ $(basename "$2"): signed by Developer ID team $TEAM"
    ;;
  print)
    printf 'android_cert_sha256=%s\napple_team_id=%s\n' "$CERT" "$TEAM"
    ;;
  *) die "usage: $0 apk <file.apk> | apple <Skwod.app | file.dmg> | print" ;;
esac
