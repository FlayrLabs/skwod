#!/usr/bin/env bash
# ML-DSA-65 (FIPS 204) signatures for release artifacts, with nothing but OpenSSL 3.5 or newer.
#
#   mldsa65.sh check                              is an ML-DSA-capable openssl available? (prints it)
#   mldsa65.sh pub <key.pem>                      the raw 1952-byte public key, base64, on stdout
#   mldsa65.sh sign <key.pem> <label> <in> <out>  sign "<label>\n" || <in> bytes, raw signature to <out>
#   mldsa65.sh verify <pub b64> <label> <in> <sig>     exit 0 only when the signature verifies
#
# The format every Skwod verifier uses (the apps' CryptoKit code, verify-image.sh, the release
# scripts) and that `tools/release/fixtures/` pins:
#
#   - pure ML-DSA-65 with an EMPTY context string (no pre-hash, no context);
#   - the signed message is "<label>\n" followed by exactly the bytes of the document, so a
#     signature for one kind of document never verifies as another (domain separation);
#   - public keys travel as the raw 1952-byte encoding in base64 (what CryptoKit's
#     `MLDSA65.PublicKey(rawRepresentation:)` takes), not as SubjectPublicKeyInfo;
#   - a signature is the raw 3309 bytes.
#
# Which openssl: $SKWOD_OPENSSL if set, else the first of `openssl` on PATH and Homebrew's
# openssl@3 / openssl@3.5 / openssl@3.6 / openssl@4 that lists ML-DSA-65. There is no fallback
# and no skip: without one this exits 3 and says so.
set -euo pipefail

die() { echo "mldsa65.sh: $*" >&2; exit 1; }

find_openssl() {
  local c
  for c in ${SKWOD_OPENSSL:+"$SKWOD_OPENSSL"} openssl /opt/homebrew/opt/openssl@4/bin/openssl \
           /opt/homebrew/opt/openssl@3/bin/openssl /opt/homebrew/opt/openssl@3.6/bin/openssl \
           /opt/homebrew/opt/openssl@3.5/bin/openssl /usr/local/opt/openssl@3/bin/openssl; do
    command -v "$c" >/dev/null 2>&1 || continue
    if "$c" list -signature-algorithms 2>/dev/null | grep -qi 'ML-DSA-65'; then
      command -v "$c"; return 0
    fi
    # An explicit choice that cannot do it is an error, not something to look past.
    [ -n "${SKWOD_OPENSSL:-}" ] && [ "$c" = "$SKWOD_OPENSSL" ] && break
  done
  return 1
}
OPENSSL="$(find_openssl)" || {
  echo "mldsa65.sh: no openssl with ML-DSA-65 found (needs OpenSSL 3.5 or newer; set SKWOD_OPENSSL to its path)." >&2
  exit 3
}

# SubjectPublicKeyInfo header of an ML-DSA-65 key (OID 2.16.840.1.101.3.4.3.18), 22 bytes,
# followed by the 1952 raw key bytes.
SPKI_HEADER_HEX="308207b2300b0609608648016503040312038207a100"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/skwod-mldsa.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

raw_pub_to_der() { # <pub b64> <out.der>
  printf '%s' "$SPKI_HEADER_HEX" | xxd -r -p > "$2"
  printf '%s' "$1" | base64 -d >> "$2" 2>/dev/null || return 1
  [ "$(wc -c < "$2" | tr -d ' ')" = 1974 ]
}

labelled() { # <label> <in> <out>: "<label>\n" || bytes
  case "$1" in *[!a-z0-9.-]*|"") die "a label is lower-case letters, digits, '.' and '-' only" ;; esac
  { printf '%s\n' "$1"; cat "$2"; } > "$3"
}

case "${1:-}" in
  check)
    echo "$OPENSSL ($("$OPENSSL" version))"
    ;;
  pub)
    [ $# = 2 ] && [ -s "$2" ] || die "usage: pub <key.pem>"
    "$OPENSSL" pkey -in "$2" -pubout -outform DER -out "$WORK/pub.der" 2>/dev/null || die "not a private key openssl can read: $2"
    [ "$(head -c 22 "$WORK/pub.der" | xxd -p | tr -d '\n')" = "$SPKI_HEADER_HEX" ] || die "$2 is not an ML-DSA-65 key"
    tail -c 1952 "$WORK/pub.der" | base64 | tr -d '\n'; echo
    ;;
  sign)
    [ $# = 5 ] && [ -s "$2" ] && [ -f "$4" ] || die "usage: sign <key.pem> <label> <in> <out>"
    "$OPENSSL" pkey -in "$2" -pubout -outform DER -out "$WORK/pub.der" 2>/dev/null || die "not a private key openssl can read: $2"
    [ "$(head -c 22 "$WORK/pub.der" | xxd -p | tr -d '\n')" = "$SPKI_HEADER_HEX" ] || die "$2 is not an ML-DSA-65 key"
    labelled "$3" "$4" "$WORK/msg"
    "$OPENSSL" pkeyutl -sign -rawin -inkey "$2" -in "$WORK/msg" -out "$WORK/sig" 2>/dev/null || die "signing failed"
    [ "$(wc -c < "$WORK/sig" | tr -d ' ')" = 3309 ] || die "unexpected signature length"
    # Never hand out a signature that does not verify.
    "$OPENSSL" pkeyutl -verify -pubin -inkey "$WORK/pub.der" -keyform DER -rawin -in "$WORK/msg" -sigfile "$WORK/sig" >/dev/null 2>&1 \
      || die "the new signature does not verify"
    cp "$WORK/sig" "$5"
    ;;
  verify)
    [ $# = 5 ] || die "usage: verify <pub b64> <label> <in> <sig>"
    [ -f "$4" ] && [ -f "$5" ] || exit 1
    raw_pub_to_der "$2" "$WORK/pub.der" || die "the public key is not 1952 bytes of base64"
    [ "$(wc -c < "$5" | tr -d ' ')" = 3309 ] || exit 1
    labelled "$3" "$4" "$WORK/msg"
    "$OPENSSL" pkeyutl -verify -pubin -inkey "$WORK/pub.der" -keyform DER -rawin -in "$WORK/msg" -sigfile "$5" >/dev/null 2>&1
    ;;
  *)
    sed -n '2,8p' "$0" >&2; exit 2 ;;
esac
