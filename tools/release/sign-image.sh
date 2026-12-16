#!/usr/bin/env bash
# Sign a published server image's digest with the post-quantum release key (ML-DSA-65).
#
#   tools/release/sign-image.sh --key <ml-dsa-65.pem> --build 77 --digest sha256:<64 hex> \
#       [--image ghcr.io/flayrlabs/skwod-server] [--now <unix seconds>]   > deploy/image-signatures/77.json
#
# The image is signed keylessly with cosign by the publish workflow (Fulcio P-256 certificate,
# Rekor entry), and that stays. This adds the second, post-quantum signature that
# deploy/verify-image.sh requires once deploy/release-pq.pub holds a key. It is made on the
# release machine, after image-publish.yml has published and cosign-signed the build, and its
# output is committed next to deploy/image.lock in the same commit that bumps the lock:
#
#   {"statement": base64 of {"v":1,"kind":"skwod-server-image","image":…,"build":77,
#                            "digest":"sha256:…","issued":…},
#    "mldsa65":   base64 ML-DSA-65 signature over "skwod-server-image-mldsa65-v1\n" + those bytes}
#
# Check the digest with `deploy/verify-image.sh --cosign-only <image>@<digest>` before signing it:
# this signature says the publisher vouches for exactly that digest.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
KEY="" BUILD="" DIGEST="" IMAGE="ghcr.io/flayrlabs/skwod-server" NOW=""
while [ $# -gt 0 ]; do
  case "$1" in
    --key) KEY="$2" ;; --build) BUILD="$2" ;; --digest) DIGEST="$2" ;; --image) IMAGE="$2" ;; --now) NOW="$2" ;;
    *) echo "sign-image.sh: unknown option $1" >&2; exit 2 ;;
  esac
  shift 2
done
die() { echo "sign-image.sh: $*" >&2; exit 1; }
[ -s "$KEY" ] || die "--key: no such key file"
[[ "$BUILD" =~ ^[0-9]+$ ]] || die "--build must be a number"
[[ "$DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]] || die "--digest must be sha256:<64 lowercase hex>"
[[ "$IMAGE" =~ ^[a-z0-9]([a-z0-9._/-]*[a-z0-9])?$ ]] || die "--image must be a repository name without tag or digest"
NOW="${NOW:-$(date +%s)}"
[[ "$NOW" =~ ^[0-9]+$ ]] || die "--now must be unix seconds"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/skwod-image-sig.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
/usr/bin/python3 - "$WORK/statement" "$IMAGE" "$BUILD" "$DIGEST" "$NOW" <<'PY'
import json, sys
out, image, build, digest, now = sys.argv[1:6]
s = {"v": 1, "kind": "skwod-server-image", "image": image, "build": int(build), "digest": digest, "issued": int(now)}
open(out, "wb").write(json.dumps(s, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii"))
PY
"$HERE/mldsa65.sh" sign "$KEY" skwod-server-image-mldsa65-v1 "$WORK/statement" "$WORK/sig" || die "signing failed (needs OpenSSL 3.5+)"
/usr/bin/python3 - "$WORK/statement" "$WORK/sig" <<'PY'
import base64, json, sys
print(json.dumps({"statement": base64.b64encode(open(sys.argv[1], "rb").read()).decode(),
                  "mldsa65": base64.b64encode(open(sys.argv[2], "rb").read()).decode()}, indent=2))
PY
