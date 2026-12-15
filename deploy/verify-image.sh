#!/usr/bin/env bash
# Check an image reference before you run it as your skwod server.
#
#   deploy/verify-image.sh ghcr.io/flayrlabs/skwod-server@sha256:<64 hex>
#   deploy/verify-image.sh --format-only <reference>     # no network, no cosign: the pin only
#   deploy/verify-image.sh --pq-statement <file> <reference>   # the ML-DSA statement from elsewhere
#   deploy/verify-image.sh --cosign-only <reference>     # PARTIAL: the publish workflow's own check
#   deploy/verify-image.sh --pq-only <reference>         # PARTIAL: the ML-DSA check alone, offline
#
# 1. The reference must be pinned BY DIGEST. A tag (`:main`, `:latest`, `:v46`) is a name the
#    registry can point anywhere; a digest is the image's own hash, and Docker refuses content
#    that does not match it.
# 2. The digest must carry a cosign signature made by the release workflow of the source
#    repository (keyless: a short-lived certificate from Sigstore's Fulcio, bound to the GitHub
#    Actions identity below, recorded in the Rekor transparency log). Needs `cosign` >= 3 (the
#    workflow signs with cosign 3's bundle format).
# 3. Once deploy/release-pq.pub holds the publisher's post-quantum key (ML-DSA-65, FIPS 204), the
#    digest must ALSO carry a statement signed by that key: deploy/image-signatures/<build>.json
#    (made on the release machine by tools/release/sign-image.sh, after the image is published,
#    and committed with deploy/image.lock), or the file given with --pq-statement. cosign's
#    certificates are P-256 and Fulcio's and Rekor's keys are classical; this signature is the
#    one that still holds against a quantum computer. Needs OpenSSL 3.5 or newer (Debian 13,
#    Ubuntu 25.04, Fedora 42, Homebrew `openssl@3`); set SKWOD_OPENSSL to its path if it is not
#    the first `openssl` on PATH. Every digest needs its own statement, including older builds:
#    there is no build-number cutoff, which would let an old, unsigned image back in.
#    Without a key in deploy/release-pq.pub (checkouts from before it was published) only 1 and 2
#    apply, as before.
#
# An image you built yourself (`docker build -t skwod-server .`) needs none of this: you are
# the publisher. See docs/SELF-HOSTING.md.
set -euo pipefail

# Who must have signed (audit 2026-12-03, M11):
#
# - New builds: the publish workflow of the source repository AS IT IS ON MAIN
#   (.github/workflows/image-publish.yml@refs/heads/main), which image.yml calls on a
#   `skwod-v<n>` tag. Keyless signing certifies the called workflow, and a tag cannot change
#   what is on main, so a tag on an unreviewed commit cannot produce this identity.
# - Builds published before that change were signed by image.yml on their own tag. A tag is a
#   name that can be created (46, 49 and 54 were never published) or, without a tag ruleset,
#   moved, so each is accepted ONLY together with the commit it was actually built from
#   (the certificate's workflow SHA). Read from the public repository's tags and confirmed
#   against each published image's signature on 2026-12-03. Never add to this list: every new
#   build is signed as image-publish.yml@main.
#
# The certificate's identity, its GitHub repository extension, its issuer and (for the legacy
# builds) its workflow SHA are all checked.
NEW_IDENTITY="https://github.com/FlayrLabs/skwod/.github/workflows/image-publish.yml@refs/heads/main"
LEGACY_WORKFLOW="https://github.com/FlayrLabs/skwod/.github/workflows/image.yml@refs/tags/skwod-v"
LEGACY_BUILDS="
45 0f1afff03ce57637854ff945132d5895ebcbb2dd
47 0dc4df4c9aecbbb630671817eb753dc884bba760
48 730c1e1426df2164b37a73eb542eb18d3c624e83
50 7137d832bb4993bdeb5c677d1a4511cbfdccaab4
51 35338e1fc9490c23375acaa324b0c6a73de0b7be
52 f4abf6d031db286abe81d2a6e76870d6a1f5c770
53 af4025f4975e6220a6ad47318eed069264e6569a
55 c833ce76fb40dc5a7f73a46fc63c3ce9e14a1529
56 3c17bd862fa25eec1d4312817044cdb8847a5e5e
"
REPOSITORY="${SKWOD_IMAGE_REPOSITORY:-FlayrLabs/skwod}"
OIDC_ISSUER="https://token.actions.githubusercontent.com"

# The rule itself, without the network: is (certificate identity, workflow SHA) one we accept?
identity_ok() { # <identity> <workflow sha>
  [ "$1" = "$NEW_IDENTITY" ] && return 0
  local n sha
  while read -r n sha; do
    [ -n "$n" ] || continue
    [ "$1" = "$LEGACY_WORKFLOW$n" ] && [ "$2" = "$sha" ] && return 0
  done <<<"$LEGACY_BUILDS"
  return 1
}
if [ "${1:-}" = "--check-identity" ]; then
  [ $# = 3 ] || { echo "usage: $0 --check-identity <identity> <workflow sha>" >&2; exit 2; }
  identity_ok "$2" "$3" && exit 0 || exit 1
fi

FORMAT_ONLY=0 MODE=full PQ_STATEMENT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --format-only) FORMAT_ONLY=1; shift ;;
    --cosign-only) MODE=cosign; shift ;;
    --pq-only) MODE=pq; shift ;;
    --pq-statement) PQ_STATEMENT="${2:-}"; shift 2 ;;
    -*) echo "unknown option $1" >&2; exit 2 ;;
    *) break ;;
  esac
done
REF="${1:-${SKWOD_IMAGE:-}}"
[ -n "$REF" ] || { echo "usage: $0 [--format-only | --cosign-only | --pq-only] [--pq-statement <file>] <image@sha256:digest>" >&2; exit 2; }

if ! [[ "$REF" =~ ^[a-z0-9]([a-z0-9._/:-]*[a-z0-9])?@sha256:[0-9a-f]{64}$ ]]; then
  echo "✗ $REF is not pinned by digest." >&2
  echo "  Use <name>@sha256:<64 hex digits>. A tag can be moved by whoever can push to the registry." >&2
  exit 1
fi
echo "✓ pinned by digest"
[ "$FORMAT_ONLY" = "1" ] && exit 0

HERE="$(cd "$(dirname "$0")" && pwd)"
DIGEST="${REF##*@}"
# The repository the statement must name: the reference without its digest and without a tag
# (a tag is a ':' in the last path component; a registry port is not).
NAMETAG="${REF%@*}"; LAST="${NAMETAG##*/}"
if [[ "$LAST" == *:* ]]; then NAME="${NAMETAG%:*}"; else NAME="$NAMETAG"; fi
# The publisher's post-quantum key: one line of base64 (the raw 1952-byte ML-DSA-65 public key);
# lines starting with # are comments. Absent or empty: not published yet.
PQ_PUB="$(grep -v '^[[:space:]]*#' "$HERE/release-pq.pub" 2>/dev/null | tr -d ' \t\r\n' || true)"

pq_check() { # 0 = a statement for exactly this digest verifies against the pinned key
  local work cand found=0 openssl_bin c
  for c in ${SKWOD_OPENSSL:+"$SKWOD_OPENSSL"} openssl /opt/homebrew/opt/openssl@4/bin/openssl /opt/homebrew/opt/openssl@3/bin/openssl; do
    command -v "$c" >/dev/null 2>&1 || continue
    if "$c" list -signature-algorithms 2>/dev/null | grep -qi 'ML-DSA-65'; then openssl_bin="$(command -v "$c")"; break; fi
  done
  if [ -z "${openssl_bin:-}" ]; then
    echo "✗ no openssl with ML-DSA-65 (OpenSSL 3.5 or newer is needed to check the post-quantum signature; set SKWOD_OPENSSL)." >&2
    return 2
  fi
  work="$(mktemp -d "${TMPDIR:-/tmp}/verify-image-pq.XXXXXX")"
  # SubjectPublicKeyInfo for ML-DSA-65 (OID 2.16.840.1.101.3.4.3.18) around the raw key.
  /usr/bin/env python3 -I -c '
import base64, sys
raw = base64.b64decode(sys.argv[1], validate=True)
assert len(raw) == 1952
open(sys.argv[2], "wb").write(bytes.fromhex("308207b2300b0609608648016503040312038207a100") + raw)' "$PQ_PUB" "$work/pub.der" 2>/dev/null || true
  if [ "$(wc -c < "$work/pub.der" 2>/dev/null | tr -d ' ')" != 1974 ]; then
    echo "✗ deploy/release-pq.pub is not a base64 ML-DSA-65 public key" >&2; rm -rf "$work"; return 1
  fi
  local candidates=()
  if [ -n "$PQ_STATEMENT" ]; then candidates=("$PQ_STATEMENT")
  else for cand in "$HERE"/image-signatures/*.json; do [ -f "$cand" ] && candidates+=("$cand"); done; fi
  for cand in ${candidates[@]+"${candidates[@]}"}; do
    # Unpack; the statement is parsed only after its signature has verified.
    /usr/bin/env python3 -I -c '
import base64, json, sys
d = json.load(open(sys.argv[1]))
raw = base64.b64decode(d["statement"], validate=True); sig = base64.b64decode(d["mldsa65"], validate=True)
open(sys.argv[2] + "/msg", "wb").write(b"skwod-server-image-mldsa65-v1\n" + raw)
open(sys.argv[2] + "/statement", "wb").write(raw)
open(sys.argv[2] + "/sig", "wb").write(sig)' "$cand" "$work" 2>/dev/null || continue
    "$openssl_bin" pkeyutl -verify -pubin -inkey "$work/pub.der" -keyform DER -rawin -in "$work/msg" -sigfile "$work/sig" >/dev/null 2>&1 || continue
    if /usr/bin/env python3 -I -c '
import json, sys
s = json.loads(open(sys.argv[1], "rb").read())
ok = s.get("v") == 1 and s.get("kind") == "skwod-server-image" and s.get("digest") == sys.argv[2] and s.get("image") == sys.argv[3]
sys.exit(0 if ok else 1)' "$work/statement" "$DIGEST" "$NAME"; then
      found=1
      echo "✓ post-quantum (ML-DSA-65) statement by the publisher for this digest: build $(/usr/bin/env python3 -I -c 'import json,sys; print(json.loads(open(sys.argv[1],"rb").read())["build"])' "$work/statement") ($(basename "$cand"))"
      break
    fi
  done
  rm -rf "$work"
  [ "$found" = 1 ] && return 0
  echo "✗ no post-quantum statement signed by the publisher's key (deploy/release-pq.pub) for $DIGEST — do not run it." >&2
  echo "  It lives in deploy/image-signatures/<build>.json of the source repository (update your checkout), or pass one with --pq-statement." >&2
  return 1
}

if [ "$MODE" != cosign ]; then
  if [ -n "$PQ_PUB" ]; then
    pq_check || exit 1
  elif [ "$MODE" = pq ]; then
    echo "✗ --pq-only: no post-quantum key in deploy/release-pq.pub" >&2; exit 1
  else
    echo "  (no post-quantum publisher key in this checkout's deploy/release-pq.pub: checking the cosign signature only)"
  fi
fi
if [ "$MODE" = pq ]; then
  echo "⚠️  PARTIAL CHECK (--pq-only): the cosign signature was not checked." >&2
  exit 0
fi

command -v cosign >/dev/null 2>&1 || { echo "✗ cosign is not installed (https://docs.sigstore.dev/cosign/system_config/installation/)" >&2; exit 2; }
verify() { # <exact identity> [--certificate-github-workflow-sha <sha>]
  local id="$1"; shift
  cosign verify "$REF" --certificate-identity "$id" --certificate-oidc-issuer "$OIDC_ISSUER" \
    --certificate-github-workflow-repository "$REPOSITORY" "$@" >/dev/null 2>>"$ERRS"
}
ERRS="$(mktemp "${TMPDIR:-/tmp}/verify-image.XXXXXX")"; trap 'rm -f "$ERRS"' EXIT
partial() { [ "$MODE" = cosign ] && echo "⚠️  PARTIAL CHECK (--cosign-only): the post-quantum statement was not checked. Hosts run the full check." >&2; return 0; }
if verify "$NEW_IDENTITY"; then
  echo "✓ signed by the skwod release workflow ($NEW_IDENTITY)"
  partial; exit 0
fi
while read -r n sha; do
  [ -n "$n" ] || continue
  if verify "$LEGACY_WORKFLOW$n" --certificate-github-workflow-sha "$sha"; then
    echo "✓ signed by the skwod release workflow of build $n ($LEGACY_WORKFLOW$n, commit $sha)"
    partial; exit 0
  fi
done <<<"$LEGACY_BUILDS"
echo "✗ no valid signature by the skwod release workflow on $REF — do not run it." >&2
# cosign's own words for the last attempt: a network error is not a missing signature.
echo "  cosign said: $(tail -n 3 "$ERRS" | tr '\n' ' ')" >&2
exit 1
