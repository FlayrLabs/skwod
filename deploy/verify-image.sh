#!/usr/bin/env bash
# Check an image reference before you run it as your skwod server.
#
#   deploy/verify-image.sh ghcr.io/flayrlabs/skwod-server@sha256:<64 hex>
#   deploy/verify-image.sh --format-only <reference>     # no network, no cosign: the pin only
#
# 1. The reference must be pinned BY DIGEST. A tag (`:main`, `:latest`, `:v46`) is a name the
#    registry can point anywhere; a digest is the image's own hash, and Docker refuses content
#    that does not match it.
# 2. The digest must carry a cosign signature made by the release workflow of the source
#    repository (keyless: a short-lived certificate from Sigstore's Fulcio, bound to the GitHub
#    Actions identity below, recorded in the Rekor transparency log). Needs `cosign` >= 3 (the
#    workflow signs with cosign 3's bundle format).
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

FORMAT_ONLY=0
if [ "${1:-}" = "--format-only" ]; then FORMAT_ONLY=1; shift; fi
REF="${1:-${SKWOD_IMAGE:-}}"
[ -n "$REF" ] || { echo "usage: $0 [--format-only] <image@sha256:digest>" >&2; exit 2; }

if ! [[ "$REF" =~ ^[a-z0-9]([a-z0-9._/:-]*[a-z0-9])?@sha256:[0-9a-f]{64}$ ]]; then
  echo "✗ $REF is not pinned by digest." >&2
  echo "  Use <name>@sha256:<64 hex digits>. A tag can be moved by whoever can push to the registry." >&2
  exit 1
fi
echo "✓ pinned by digest"
[ "$FORMAT_ONLY" = "1" ] && exit 0

command -v cosign >/dev/null 2>&1 || { echo "✗ cosign is not installed (https://docs.sigstore.dev/cosign/system_config/installation/)" >&2; exit 2; }
verify() { # <exact identity> [--certificate-github-workflow-sha <sha>]
  local id="$1"; shift
  cosign verify "$REF" --certificate-identity "$id" --certificate-oidc-issuer "$OIDC_ISSUER" \
    --certificate-github-workflow-repository "$REPOSITORY" "$@" >/dev/null 2>>"$ERRS"
}
ERRS="$(mktemp "${TMPDIR:-/tmp}/verify-image.XXXXXX")"; trap 'rm -f "$ERRS"' EXIT
if verify "$NEW_IDENTITY"; then
  echo "✓ signed by the skwod release workflow ($NEW_IDENTITY)"
  exit 0
fi
while read -r n sha; do
  [ -n "$n" ] || continue
  if verify "$LEGACY_WORKFLOW$n" --certificate-github-workflow-sha "$sha"; then
    echo "✓ signed by the skwod release workflow of build $n ($LEGACY_WORKFLOW$n, commit $sha)"
    exit 0
  fi
done <<<"$LEGACY_BUILDS"
echo "✗ no valid signature by the skwod release workflow on $REF — do not run it." >&2
# cosign's own words for the last attempt: a network error is not a missing signature.
echo "  cosign said: $(tail -n 3 "$ERRS" | tr '\n' ' ')" >&2
exit 1
