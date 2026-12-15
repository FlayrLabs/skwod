#!/usr/bin/env bash
# The post-quantum release key (ML-DSA-65): make it offline, keep it with the other release keys,
# and put its PUBLIC half where the verifiers read it.
#
#   pq-release-key.sh generate [--out <file>]   make a new key (refuses to overwrite one); prints the public key
#   pq-release-key.sh store    [--in <file>]    add it to the secret store as RELEASE_MLDSA65_KEY_PEM_B64
#                                               (create only: never replaces a stored key), then read it
#                                               back and compare
#   pq-release-key.sh public   [--in <file>]    print the public key (base64, raw 1952 bytes)
#   pq-release-key.sh embed    --pub <base64>   write a public key into the places that pin it:
#                                               apps/apple/Sources/UpdateManifest.swift and deploy/release-pq.pub
#
# Default key file: apps/release_mldsa65_key.pem (gitignored, like the other release keys;
# restored on a build machine by ./fetch-signing-keys.sh). The store is the same Infisical folder
# as the other release keys, named the same way (environment or signing.env: SKWOD_SECRETS_URL,
# SKWOD_SECRETS_WORKSPACE, SKWOD_SECRETS_PATH, SKWOD_SECRETS_ENV, INFISICAL_TOKEN or
# INFISICAL_TOKEN_FILE; see the header of fetch-signing-keys.sh). The secret is the base64 of the
# key file's exact bytes, as for every other release key.
#
# This script never prints, logs or passes on a command line the private key or the access token.
# It needs OpenSSL 3.5 or newer (tools/release/mldsa65.sh finds one).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
NATIVE="$(cd "$HERE/../.." && pwd)"
SECRET_NAME="RELEASE_MLDSA65_KEY_PEM_B64"
DEFAULT_KEY="$NATIVE/apps/release_mldsa65_key.pem"
die() { echo "✗ $*" >&2; exit 1; }

CMD="${1:-}"; shift || true
KEYFILE="$DEFAULT_KEY" PUB=""
while [ $# -gt 0 ]; do
  case "$1" in
    --out|--in) KEYFILE="$2"; shift 2 ;;
    --pub) PUB="$2"; shift 2 ;;
    *) die "unknown option $1" ;;
  esac
done

fingerprint() { printf '%s' "$1" | base64 -d | shasum -a 256 | awk '{print $1}'; }

case "$CMD" in
  generate)
    [ ! -e "$KEYFILE" ] || die "$KEYFILE already exists: refusing to overwrite a key (move it away yourself if you really mean to replace it)"
    "$HERE/mldsa65.sh" check >/dev/null || exit 3
    OPENSSL="$("$HERE/mldsa65.sh" check | awk '{print $1}')"
    mkdir -p "$(dirname "$KEYFILE")"
    ( umask 077
      TMPKEY="$(mktemp "$(dirname "$KEYFILE")/.mldsa65.XXXXXX")"
      trap 'rm -f "$TMPKEY"' EXIT
      "$OPENSSL" genpkey -algorithm ML-DSA-65 -out "$TMPKEY" 2>/dev/null || die "openssl genpkey failed"
      chmod 600 "$TMPKEY"
      # Prove the key signs and verifies before it is kept.
      printf 'skwod key check' > "$TMPKEY.msg"
      if ! { "$HERE/mldsa65.sh" sign "$TMPKEY" skwod-key-check-v1 "$TMPKEY.msg" "$TMPKEY.sig" \
             && "$HERE/mldsa65.sh" verify "$("$HERE/mldsa65.sh" pub "$TMPKEY")" skwod-key-check-v1 "$TMPKEY.msg" "$TMPKEY.sig"; }; then
        rm -f "$TMPKEY.msg" "$TMPKEY.sig"; die "the new key does not sign and verify"
      fi
      rm -f "$TMPKEY.msg" "$TMPKEY.sig"
      # No-clobber move: if something appeared at $KEYFILE meanwhile, keep it and stop.
      ln "$TMPKEY" "$KEYFILE" 2>/dev/null || die "$KEYFILE appeared while generating; nothing was replaced"
      rm -f "$TMPKEY"
    )
    P="$("$HERE/mldsa65.sh" pub "$KEYFILE")"
    echo "✓ new ML-DSA-65 release key: $KEYFILE (mode 600)"
    echo "  public key SHA-256: $(fingerprint "$P")"
    echo "  public key (base64, not secret):"
    echo "$P"
    ;;
  public)
    [ -s "$KEYFILE" ] || die "no key at $KEYFILE"
    "$HERE/mldsa65.sh" pub "$KEYFILE"
    ;;
  store)
    [ -s "$KEYFILE" ] || die "no key at $KEYFILE"
    "$HERE/mldsa65.sh" pub "$KEYFILE" >/dev/null || die "$KEYFILE is not an ML-DSA-65 key"
    # shellcheck source=/dev/null
    [ -f "$NATIVE/signing.env" ] && . "$NATIVE/signing.env"
    for v in SKWOD_SECRETS_URL SKWOD_SECRETS_WORKSPACE SKWOD_SECRETS_PATH; do
      [ -n "${!v:-}" ] || die "$v is not set (environment or signing.env — see the header of fetch-signing-keys.sh)"
    done
    case "$SKWOD_SECRETS_URL" in https://*) ;; *) die "SKWOD_SECRETS_URL must start with https://" ;; esac
    TOKEN="${INFISICAL_TOKEN:-}"
    if [ -z "$TOKEN" ] && [ -n "${INFISICAL_TOKEN_FILE:-}" ]; then TOKEN="$(cat "$INFISICAL_TOKEN_FILE")"; fi
    [ -n "$TOKEN" ] || die "no access token (INFISICAL_TOKEN or INFISICAL_TOKEN_FILE)"
    W="$(mktemp -d "${TMPDIR:-/tmp}/skwod-pqkey.XXXXXX")"; chmod 700 "$W"
    trap 'rm -rf "$W"' EXIT
    # The token and the key go to curl in 0600 files, never on its command line (ps shows those).
    printf 'Authorization: Bearer %s\n' "$TOKEN" > "$W/auth"
    BASE="${SKWOD_SECRETS_URL%/}/api/v3/secrets/raw/$SECRET_NAME"
    CURL=(curl -sS --proto '=https' --proto-redir '=https' --max-redirs 0 -H @"$W/auth")
    get() { # -> HTTP status; body in $W/got.json
      "${CURL[@]}" -G -o "$W/got.json" -w '%{http_code}' \
        --data-urlencode "workspaceId=$SKWOD_SECRETS_WORKSPACE" \
        --data-urlencode "environment=${SKWOD_SECRETS_ENV:-prod}" \
        --data-urlencode "secretPath=$SKWOD_SECRETS_PATH" "$BASE"
    }
    decode() { /usr/bin/python3 -c 'import json,sys,base64; sys.stdout.buffer.write(base64.b64decode(json.load(open(sys.argv[1]))["secret"]["secretValue"]))' "$W/got.json" > "$W/stored"; }
    status="$(get)" || die "could not reach the secret store"
    case "$status" in
      200)
        decode || die "the store answered with something that is not a secret"
        if cmp -s "$W/stored" "$KEYFILE"; then echo "✓ $SECRET_NAME is already in the store and matches $KEYFILE"; exit 0; fi
        die "$SECRET_NAME already exists in the store with a DIFFERENT key. Nothing was changed. Keep both, and decide by hand which one is the release key." ;;
      404|400) ;;   # not there yet (Infisical answers 404, some versions 400)
      401|403) die "the access token may not read $SECRET_NAME (HTTP $status). Use a token with read and create rights on that folder. The key stays at $KEYFILE." ;;
      *) die "unexpected answer from the secret store (HTTP $status). The key stays at $KEYFILE." ;;
    esac
    /usr/bin/python3 - "$KEYFILE" "$W/body.json" "$SKWOD_SECRETS_WORKSPACE" "${SKWOD_SECRETS_ENV:-prod}" "$SKWOD_SECRETS_PATH" <<'PY'
import base64, json, os, sys
key, out, ws, env, path = sys.argv[1:6]
fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump({"workspaceId": ws, "environment": env, "secretPath": path, "type": "shared",
               "secretValue": base64.b64encode(open(key, "rb").read()).decode()}, f)
PY
    status="$("${CURL[@]}" -X POST -H 'Content-Type: application/json' --data-binary @"$W/body.json" -o "$W/post.json" -w '%{http_code}' "$BASE")" \
      || die "could not reach the secret store"
    rm -f "$W/body.json"
    case "$status" in
      200|201) ;;
      401|403) die "the access token may not create secrets in that folder (HTTP $status; a read-only token). Nothing was stored; the key stays at $KEYFILE. Run again with a token that may create secrets there." ;;
      *) die "the store refused to create $SECRET_NAME (HTTP $status). The key stays at $KEYFILE." ;;
    esac
    if ! { status="$(get)" && [ "$status" = 200 ] && decode && cmp -s "$W/stored" "$KEYFILE"; }; then
      die "stored, but reading $SECRET_NAME back did not give the same bytes — check the store by hand. The key stays at $KEYFILE."
    fi
    echo "✓ $SECRET_NAME stored in the secret store, read back and identical to $KEYFILE"
    ;;
  embed)
    [ -n "$PUB" ] || { [ -s "$KEYFILE" ] && PUB="$("$HERE/mldsa65.sh" pub "$KEYFILE")"; } || die "embed needs --pub <base64> (or a key file)"
    [ "$(printf '%s' "$PUB" | base64 -d 2>/dev/null | wc -c | tr -d ' ')" = 1952 ] || die "--pub is not a base64 ML-DSA-65 public key (1952 bytes)"
    SWIFT="$NATIVE/apps/apple/Sources/UpdateManifest.swift"
    if [ -f "$SWIFT" ]; then
      grep -q '^    static let pqPublisherKeyB64 = "' "$SWIFT" || die "no pqPublisherKeyB64 line in $SWIFT"
      /usr/bin/python3 - "$SWIFT" "$PUB" <<'PY'
import re, sys
p, pub = sys.argv[1:3]
s = open(p).read()
s, n = re.subn(r'^(    static let pqPublisherKeyB64 = )"[^"]*"', lambda m: m.group(1) + '"' + pub + '"', s, count=1, flags=re.M)
assert n == 1
open(p, "w").write(s)
PY
      echo "✓ apps/apple/Sources/UpdateManifest.swift: pqPublisherKeyB64"
    else
      echo "  (no apps/ in this tree: the Apple app's pin is set in the full-source tree)"
    fi
    {
      echo "# The Skwod publisher's post-quantum release key: ML-DSA-65 (FIPS 204), the raw 1952-byte"
      echo "# public key in base64. deploy/verify-image.sh requires a statement signed by it"
      echo "# (deploy/image-signatures/) for every server image. SHA-256 of the key: $(fingerprint "$PUB")"
      echo "$PUB"
    } > "$NATIVE/deploy/release-pq.pub"
    echo "✓ deploy/release-pq.pub"
    echo "  Commit both. From the next build, Mac updates, the iOS update link and server images need this key's signature."
    ;;
  *) sed -n '2,14p' "$0" >&2; exit 2 ;;
esac
