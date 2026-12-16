#!/usr/bin/env bash
# Tests for the post-quantum release signatures: mldsa65.sh, sign-manifest.sh --pq-key,
# verify-manifest.sh --pq-pub, appcast-pq.sh, sign-image.sh, deploy/verify-image.sh's ML-DSA
# check and pq-release-key.sh. THROWAWAY keys made here only; no network. Needs OpenSSL 3.5+
# (with ML-DSA-65) and python3: without them this FAILS, it does not skip.
#
#   tools/release/test-pq-release.sh                  run the tests
#   tools/release/test-pq-release.sh --write-fixture  also rewrite tools/release/fixtures/*-pq.*,
#                                                     which the Swift tests verify with CryptoKit
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
NATIVE="$(cd "$HERE/../.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/skwod-pq-test.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
fails=0 passed=0
ok() { echo "  ✓ $1"; passed=$((passed + 1)); }
bad() { echo "  ✗ $1" >&2; fails=$((fails + 1)); }
expect_ok() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
expect_fail() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then bad "$name"; else ok "$name"; fi; }

M="$HERE/mldsa65.sh"
"$M" check >/dev/null || { echo "✗ needs OpenSSL 3.5+ with ML-DSA-65 (set SKWOD_OPENSSL)" >&2; exit 1; }
OPENSSL="$("$M" check | awk '{print $1}')"

# ---- throwaway keys ----
"$OPENSSL" genpkey -algorithm ML-DSA-65 -out "$WORK/pq.pem" 2>/dev/null
"$OPENSSL" genpkey -algorithm ML-DSA-65 -out "$WORK/pq-other.pem" 2>/dev/null
openssl genpkey -algorithm ed25519 -out "$WORK/ed.pem" 2>/dev/null
"$OPENSSL" genpkey -algorithm ed25519 -out "$WORK/sparkle.pem" 2>/dev/null
PQ_PUB="$("$M" pub "$WORK/pq.pem")"; PQ_OTHER="$("$M" pub "$WORK/pq-other.pem")"
ED_PUB="$(openssl pkey -in "$WORK/ed.pem" -pubout -outform DER | tail -c 32 | base64)"
SPARKLE_PUB="$(openssl pkey -in "$WORK/sparkle.pem" -pubout -outform DER | tail -c 32 | base64)"

echo "▸ mldsa65.sh"
expect_ok "a public key is the raw 1952 bytes" test "$(printf '%s' "$PQ_PUB" | base64 -d | wc -c | tr -d ' ')" = 1952
printf 'some document' > "$WORK/doc"
"$M" sign "$WORK/pq.pem" skwod-test-v1 "$WORK/doc" "$WORK/doc.sig"
expect_ok "a signature is 3309 bytes" test "$(wc -c < "$WORK/doc.sig" | tr -d ' ')" = 3309
expect_ok "it verifies with its key and label" "$M" verify "$PQ_PUB" skwod-test-v1 "$WORK/doc" "$WORK/doc.sig"
expect_fail "…not with another key" "$M" verify "$PQ_OTHER" skwod-test-v1 "$WORK/doc" "$WORK/doc.sig"
expect_fail "…not under another label (domain separation)" "$M" verify "$PQ_PUB" skwod-other-v1 "$WORK/doc" "$WORK/doc.sig"
printf 'some documenT' > "$WORK/doc2"
expect_fail "…not over other bytes" "$M" verify "$PQ_PUB" skwod-test-v1 "$WORK/doc2" "$WORK/doc.sig"
head -c 3308 "$WORK/doc.sig" > "$WORK/short.sig"
expect_fail "…not truncated" "$M" verify "$PQ_PUB" skwod-test-v1 "$WORK/doc" "$WORK/short.sig"
expect_fail "an Ed25519 key is not taken as an ML-DSA key" "$M" sign "$WORK/ed.pem" skwod-test-v1 "$WORK/doc" "$WORK/x.sig"
expect_fail "a label with a newline or capitals is refused" "$M" sign "$WORK/pq.pem" "Skwod
x" "$WORK/doc" "$WORK/x.sig"
# The message really is "<label>\n" || bytes, pure ML-DSA, empty context: plain openssl agrees.
{ printf 'skwod-test-v1\n'; cat "$WORK/doc"; } > "$WORK/doc.msg"
"$OPENSSL" pkey -in "$WORK/pq.pem" -pubout -out "$WORK/pq.pub.pem" 2>/dev/null
expect_ok "the signed message is the label line followed by the bytes" \
  "$OPENSSL" pkeyutl -verify -pubin -inkey "$WORK/pq.pub.pem" -rawin -in "$WORK/doc.msg" -sigfile "$WORK/doc.sig"

echo "▸ sign-manifest.sh --pq-key / verify-manifest.sh --pq-pub"
NOW=1800000000
printf 'apk bytes' > "$WORK/skwod-46.apk"; printf 'zip bytes' > "$WORK/Skwod-46-macos.zip"; printf 'dmg bytes' > "$WORK/Skwod-46.dmg"
APK_SHA="$(shasum -a 256 "$WORK/skwod-46.apk" | awk '{print $1}')"
ZIP_SHA="$(shasum -a 256 "$WORK/Skwod-46-macos.zip" | awk '{print $1}')"
DMG_SHA="$(shasum -a 256 "$WORK/Skwod-46.dmg" | awk '{print $1}')"
ZIP_LEN="$(wc -c < "$WORK/Skwod-46-macos.zip" | tr -d ' ')"
BASE="https://github.com/FlayrLabs/skwod-releases/releases/download/v46"
openssl pkeyutl -sign -rawin -inkey "$WORK/sparkle.pem" -in "$WORK/Skwod-46-macos.zip" -out "$WORK/zip.edsig"
ZIP_ED="$(base64 < "$WORK/zip.edsig" | tr -d '\n')"
TF="https://testflight.apple.com/join/AbCd1234"
signm() { "$HERE/sign-manifest.sh" --key "$WORK/ed.pem" --build 46 --version 0.1.0 --apk-file skwod-46.apk \
  --apk-url "$BASE/skwod-46.apk" --apk-sha256 "$APK_SHA" --notes 'Fixes "things" & more.' --testflight "$TF" \
  --commit 0123456789abcdef0123456789abcdef01234567 --now "$NOW" "$@"; }
MAC=(--mac-file Skwod-46-macos.zip --mac-url "$BASE/Skwod-46-macos.zip" --mac-sha256 "$ZIP_SHA" --mac-length "$ZIP_LEN" --mac-ed-signature "$ZIP_ED")
signm --pq-key "$WORK/pq.pem" "${MAC[@]}" --file "Skwod-46.dmg=$DMG_SHA" > "$WORK/manifest.json"
signm > "$WORK/manifest-classical.json"
vm() { "$HERE/verify-manifest.sh" --pub "$ED_PUB" --now "$((NOW + 60))" "$@"; }
expect_ok "a hybrid manifest verifies with both keys" vm --pq-pub "$PQ_PUB" "$WORK/manifest.json" --build 46 --apk-sha256 "$APK_SHA" --testflight "$TF"
expect_ok "…and with the Ed25519 key alone, as older builds read it" vm "$WORK/manifest.json" --build 46
expect_fail "…not against another post-quantum key" vm --pq-pub "$PQ_OTHER" "$WORK/manifest.json"
expect_fail "a manifest without a post-quantum signature is refused when one is required" vm --pq-pub "$PQ_PUB" "$WORK/manifest-classical.json"
expect_ok "…and still accepted where none is required (additive)" vm "$WORK/manifest-classical.json" --build 46
expect_ok "the classical manifest has no macos pins and no signed_sig_mldsa65" /usr/bin/python3 - "$WORK/manifest-classical.json" <<'PY'
import base64, json, sys
m = json.load(open(sys.argv[1])); s = json.loads(base64.b64decode(m["signed"]))
assert "signed_sig_mldsa65" not in m and s["macos"] == {"build": 46, "version": "0.1.0"} and "files" not in s
PY
expect_ok "the hybrid statement pins the Mac archive and the DMG" /usr/bin/python3 - "$WORK/manifest.json" "$ZIP_SHA" "$ZIP_ED" "$DMG_SHA" "$ZIP_LEN" <<'PY'
import base64, json, sys
m = json.load(open(sys.argv[1])); s = json.loads(base64.b64decode(m["signed"]))
mac = s["macos"]
assert mac["sha256"] == sys.argv[2] and mac["ed_signature"] == sys.argv[3] and mac["length"] == int(sys.argv[5])
assert mac["file"] == "Skwod-46-macos.zip" and mac["url"].endswith("/v46/Skwod-46-macos.zip")
assert s["files"] == {"Skwod-46.dmg": sys.argv[4]}
assert len(base64.b64decode(m["signed_sig_mldsa65"])) == 3309
PY
expect_ok "--check-file accepts the DMG, the apk and the zip it pins" vm --pq-pub "$PQ_PUB" "$WORK/manifest.json" \
  --check-file "$WORK/Skwod-46.dmg" --check-file "$WORK/skwod-46.apk" --check-file "$WORK/Skwod-46-macos.zip"
mkdir -p "$WORK/evil"; printf 'evil dmg' > "$WORK/evil/Skwod-46.dmg"
expect_fail "--check-file refuses a different DMG" vm --pq-pub "$PQ_PUB" "$WORK/manifest.json" --check-file "$WORK/evil/Skwod-46.dmg"
printf 'x' > "$WORK/unknown.bin"
expect_fail "--check-file refuses a file the statement does not name" vm --pq-pub "$PQ_PUB" "$WORK/manifest.json" --check-file "$WORK/unknown.bin"
/usr/bin/python3 - "$WORK/manifest.json" "$WORK" <<'PY'
import base64, json, sys
m = json.load(open(sys.argv[1])); d = sys.argv[2]
s = json.loads(base64.b64decode(m["signed"]))
s["macos"]["sha256"] = "0" * 64
json.dump(dict(m, signed=base64.b64encode(json.dumps(s, sort_keys=True, separators=(",", ":")).encode()).decode()), open(d + "/m-tampered.json", "w"))
other = json.load(open(sys.argv[1])); other["signed_sig_mldsa65"] = base64.b64encode(b"\0" * 3309).decode()
json.dump(other, open(d + "/m-badpq.json", "w"))
PY
expect_fail "a rewritten statement is refused" vm --pq-pub "$PQ_PUB" "$WORK/m-tampered.json"
expect_fail "a zeroed post-quantum signature is refused" vm --pq-pub "$PQ_PUB" "$WORK/m-badpq.json"
expect_fail "a partial Mac pin is never signed" signm --mac-file Skwod-46-macos.zip
expect_fail "a non-https Mac URL is never signed" signm "${MAC[@]/https:/http:}"
expect_fail "a malformed --file is never signed" signm --file "Skwod-46.dmg=abc"
expect_fail "a missing post-quantum key file stops signing" signm --pq-key "$WORK/nope.pem"

echo "▸ appcast-pq.sh"
make_feed() { # <out> : a one-item feed shaped like generate_appcast's, with Sparkle's feed signature
  cat > "$1.content" <<XML
<?xml version="1.0" standalone="yes"?>
<rss xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle" version="2.0">
    <channel>
        <title>Skwod</title>
        <item>
            <title>46</title>
            <pubDate>Sat, 12 Dec 2026 10:00:00 +0000</pubDate>
            <sparkle:version>46</sparkle:version>
            <sparkle:shortVersionString>0.1.0</sparkle:shortVersionString>
            <description><![CDATA[Fixes things.]]></description>
            <enclosure url="$BASE/Skwod-46-macos.zip" length="$ZIP_LEN" type="application/octet-stream" sparkle:edSignature="$ZIP_ED"/>
        </item>
    </channel>
</rss>
XML
  feed_sign "$1.content" "$1"
}
feed_sign() { # <content> <out>: what sign_update does to a feed (Signing.swift: signAppcast)
  openssl pkeyutl -sign -rawin -inkey "$WORK/sparkle.pem" -in "$1" -out "$1.sig"
  { cat "$1"; printf '<!-- sparkle-signatures:\nedSignature: %s\nlength: %s\n-->\n' "$(base64 < "$1.sig" | tr -d '\n')" "$(wc -c < "$1" | tr -d ' ')"; } > "$2"
}
resign() { # <feed>: strip the block and sign again, as package-release.sh does with sign_update
  /usr/bin/python3 -c 'import sys; d=open(sys.argv[1],"rb").read(); at=d.rfind(b"<!-- sparkle-signatures:\n"); open(sys.argv[1]+".c","wb").write(d[:at] if at>=0 else d)' "$1"
  feed_sign "$1.c" "$1"
}
feed_ok() { # <feed>: Sparkle's own feed check, as package-release.sh runs it with openssl
  /usr/bin/python3 - "$1" "$WORK/fc" <<'PY'
import re, sys, base64
d = open(sys.argv[1], "rb").read(); at = d.rfind(b"<!-- sparkle-signatures:\n")
assert at >= 0
b = d[at:].decode(); assert int(re.search(r"^length:\s*(\d+)", b, re.M).group(1)) == at
open(sys.argv[2], "wb").write(d[:at]); open(sys.argv[2] + ".sig", "wb").write(base64.b64decode(re.search(r"^edSignature:\s*(\S+)", b, re.M).group(1)))
PY
  { printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00'; printf '%s' "$SPARKLE_PUB" | base64 -d; } > "$WORK/sparkle.pub.der"
  openssl pkeyutl -verify -pubin -inkey "$WORK/sparkle.pub.der" -keyform DER -rawin -in "$WORK/fc" -sigfile "$WORK/fc.sig" >/dev/null 2>&1
}
make_feed "$WORK/appcast.xml"
expect_ok "the generated feed carries a valid Sparkle feed signature" feed_ok "$WORK/appcast.xml"
expect_ok "embed puts the statement into the item" "$HERE/appcast-pq.sh" embed --manifest "$WORK/manifest.json" "$WORK/appcast.xml"
expect_fail "…which voids the old feed signature (it is removed)" grep -q 'sparkle-signatures' "$WORK/appcast.xml"
resign "$WORK/appcast.xml"
expect_ok "…and the re-signed feed verifies" feed_ok "$WORK/appcast.xml"
apv() { "$HERE/appcast-pq.sh" verify --pq-pub "$1" "$2" --zip "$WORK/Skwod-46-macos.zip" --url "$BASE/Skwod-46-macos.zip" --build 46 --manifest "$WORK/manifest.json"; }
expect_ok "verify: the item's statement verifies and pins this archive" apv "$PQ_PUB" "$WORK/appcast.xml"
expect_fail "verify: not against another post-quantum key" apv "$PQ_OTHER" "$WORK/appcast.xml"
expect_fail "embed refuses a feed that already carries a statement" "$HERE/appcast-pq.sh" embed --manifest "$WORK/manifest.json" "$WORK/appcast.xml"
expect_fail "embed refuses a manifest without a post-quantum signature" "$HERE/appcast-pq.sh" embed --manifest "$WORK/manifest-classical.json" "$WORK/appcast-x.xml"
# Each pinned fact, changed in the item after signing, is caught.
tamper() { # <name> <python expression on the text t>
  /usr/bin/python3 -c "import sys; t=open(sys.argv[1]).read(); t=$2; open(sys.argv[2],'w').write(t)" "$WORK/appcast.xml" "$WORK/t-$1.xml"
  if cmp -s "$WORK/appcast.xml" "$WORK/t-$1.xml"; then bad "the tampering for '$1' changed nothing"; return; fi
  resign "$WORK/t-$1.xml"
  expect_fail "verify refuses an item with $1" apv "$PQ_PUB" "$WORK/t-$1.xml"
}
tamper "another URL" "t.replace('v46/Skwod-46-macos.zip\"', 'v46/Skwod-46-macos2.zip\"')"
tamper "another length" "t.replace('length=\"$ZIP_LEN\"', 'length=\"$((ZIP_LEN + 1))\"')"
tamper "another EdDSA signature" "t.replace('$ZIP_ED', '$(printf 'A%.0s' {1..86})==')"
tamper "another version" "t.replace('<sparkle:version>46<', '<sparkle:version>47<')"
tamper "no statement" "__import__('re').sub(r'\\s*<skwod:releaseStatement .*?</skwod:releaseStatement>', '', t)"
printf 'zip bytez' > "$WORK/other.zip"
expect_fail "verify refuses a different archive of the same length" "$HERE/appcast-pq.sh" verify --pq-pub "$PQ_PUB" "$WORK/appcast.xml" \
  --zip "$WORK/other.zip" --url "$BASE/Skwod-46-macos.zip" --build 46

echo "▸ sign-image.sh / deploy/verify-image.sh"
D="sha256:$(printf 'image' | shasum -a 256 | awk '{print $1}')"
D2="sha256:$(printf 'other image' | shasum -a 256 | awk '{print $1}')"
mkdir -p "$WORK/deploy/image-signatures"
cp "$NATIVE/deploy/verify-image.sh" "$WORK/deploy/"
"$HERE/sign-image.sh" --key "$WORK/pq.pem" --build 77 --digest "$D" --now "$NOW" > "$WORK/deploy/image-signatures/77.json"
REF="ghcr.io/flayrlabs/skwod-server@$D"
vi() { "$WORK/deploy/verify-image.sh" "$@"; }
expect_fail "--pq-only refuses when no post-quantum key is pinned" vi --pq-only "$REF"
printf '# comment\n%s\n' "$PQ_PUB" > "$WORK/deploy/release-pq.pub"
expect_ok "a signed digest passes the post-quantum check" vi --pq-only "$REF"
expect_ok "…also when the reference carries a tag" vi --pq-only "ghcr.io/flayrlabs/skwod-server:77@$D"
expect_fail "another digest has no statement" vi --pq-only "ghcr.io/flayrlabs/skwod-server@$D2"
expect_fail "the statement names its image: another repository is refused" vi --pq-only "ghcr.io/evil/skwod-server@$D"
expect_ok "--pq-statement takes the statement from elsewhere" vi --pq-only --pq-statement "$WORK/deploy/image-signatures/77.json" "$REF"
"$HERE/sign-image.sh" --key "$WORK/pq-other.pem" --build 78 --digest "$D2" --now "$NOW" > "$WORK/deploy/image-signatures/78.json"
expect_fail "a statement by another key is refused" vi --pq-only "ghcr.io/flayrlabs/skwod-server@$D2"
/usr/bin/python3 - "$WORK/deploy/image-signatures/77.json" "$WORK/deploy/image-signatures/79.json" "$D2" <<'PY'
import base64, json, sys
d = json.load(open(sys.argv[1])); s = json.loads(base64.b64decode(d["statement"]))
s["digest"] = sys.argv[3]
d["statement"] = base64.b64encode(json.dumps(s, sort_keys=True, separators=(",", ":")).encode()).decode()
json.dump(d, open(sys.argv[2], "w"))
PY
expect_fail "a statement with its digest rewritten is refused" vi --pq-only "ghcr.io/flayrlabs/skwod-server@$D2"
printf '%s\n' "${PQ_PUB%????}" > "$WORK/deploy/release-pq.pub"
expect_fail "a malformed pinned key refuses everything" vi --pq-only "$REF"
printf '%s\n' "$PQ_PUB" > "$WORK/deploy/release-pq.pub"
expect_fail "the full check never passes without cosign's signature too" env PATH="/usr/bin:/bin" SKWOD_OPENSSL="$OPENSSL" "$WORK/deploy/verify-image.sh" "$REF"
expect_fail "the full check stops at the post-quantum check before cosign" env PATH="/usr/bin:/bin" SKWOD_OPENSSL="$OPENSSL" "$WORK/deploy/verify-image.sh" "ghcr.io/flayrlabs/skwod-server@$D2"
expect_fail "sign-image refuses a tag instead of a digest" "$HERE/sign-image.sh" --key "$WORK/pq.pem" --build 77 --digest latest

echo "▸ pq-release-key.sh"
T="$WORK/tree"; mkdir -p "$T/tools/release" "$T/apps/apple/Sources" "$T/deploy"
cp "$HERE/mldsa65.sh" "$HERE/pq-release-key.sh" "$T/tools/release/"
printf 'enum UpdateManifest {\n    static let pqPublisherKeyB64 = ""\n}\n' > "$T/apps/apple/Sources/UpdateManifest.swift"
expect_ok "generate makes a key" "$T/tools/release/pq-release-key.sh" generate
expect_ok "…mode 600" test "$(stat -f %Lp "$T/apps/release_mldsa65_key.pem" 2>/dev/null || stat -c %a "$T/apps/release_mldsa65_key.pem")" = 600
cp "$T/apps/release_mldsa65_key.pem" "$WORK/keep.pem"
expect_fail "generate refuses to overwrite a key" "$T/tools/release/pq-release-key.sh" generate
expect_ok "…and the key is untouched" cmp -s "$WORK/keep.pem" "$T/apps/release_mldsa65_key.pem"
expect_fail "generate prints no private key material" sh -c "'$T/tools/release/pq-release-key.sh' generate --out '$WORK/k2.pem' | grep -q 'PRIVATE'"
GEN_PUB="$("$T/tools/release/pq-release-key.sh" public)"
expect_ok "embed writes the public key into the Swift pin and deploy/release-pq.pub" "$T/tools/release/pq-release-key.sh" embed --pub "$GEN_PUB"
expect_ok "…the Swift pin" grep -q "static let pqPublisherKeyB64 = \"$GEN_PUB\"" "$T/apps/apple/Sources/UpdateManifest.swift"
expect_ok "…deploy/release-pq.pub" test "$(grep -v '^#' "$T/deploy/release-pq.pub")" = "$GEN_PUB"
expect_fail "embed refuses something that is not an ML-DSA-65 public key" "$T/tools/release/pq-release-key.sh" embed --pub "$ED_PUB"
expect_fail "store refuses a non-https store" env -i PATH="$PATH" SKWOD_SECRETS_URL=http://x SKWOD_SECRETS_WORKSPACE=w SKWOD_SECRETS_PATH=/p INFISICAL_TOKEN=t "$T/tools/release/pq-release-key.sh" store
expect_fail "store refuses without a store configured" env -i PATH="$PATH" "$T/tools/release/pq-release-key.sh" store

# store against a stand-in secret store on localhost (https with a throwaway certificate), so the
# create-only, read-back and read-only-token paths run for real.
echo "▸ pq-release-key.sh store (local stand-in store)"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
  -keyout "$WORK/tls.key" -out "$WORK/tls.crt" 2>/dev/null
cat > "$WORK/store.py" <<'PY'
import base64, http.server, json, ssl, sys, urllib.parse
state = {"secret": None, "mode": sys.argv[3]}
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _auth(self):
        if self.headers.get("Authorization") != "Bearer test-token": self.send_response(401); self.end_headers(); return False
        if state["mode"] == "readonly" and self.command == "POST": self.send_response(403); self.end_headers(); return False
        return True
    def do_GET(self):
        if not self._auth(): return
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        assert q["workspaceId"] == ["ws"] and q["secretPath"] == ["/p"] and q["environment"] == ["prod"]
        if state["secret"] is None: self.send_response(404); self.end_headers(); return
        body = json.dumps({"secret": {"secretValue": state["secret"]}}).encode()
        self.send_response(200); self.end_headers(); self.wfile.write(body)
    def do_POST(self):
        if not self._auth(): return
        assert self.path.endswith("/RELEASE_MLDSA65_KEY_PEM_B64")
        d = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        assert d["type"] == "shared" and d["workspaceId"] == "ws"
        state["secret"] = d["secretValue"]; self.send_response(200); self.end_headers(); self.wfile.write(b"{}")
s = http.server.HTTPServer(("127.0.0.1", 0), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(sys.argv[1], sys.argv[2])
s.socket = ctx.wrap_socket(s.socket, server_side=True)
print(s.server_address[1], flush=True)
s.serve_forever()
PY
start_store() { # <mode> -> sets STORE_PID, STORE_URL
  /usr/bin/python3 -u "$WORK/store.py" "$WORK/tls.crt" "$WORK/tls.key" "$1" > "$WORK/store.port" 2>"$WORK/store.err" &
  STORE_PID=$!
  for _ in $(seq 50); do [ -s "$WORK/store.port" ] && break; sleep 0.1; done
  [ -s "$WORK/store.port" ] || { bad "the stand-in store did not start: $(tail -1 "$WORK/store.err")"; STORE_URL="https://localhost:1"; return; }
  STORE_URL="https://localhost:$(head -1 "$WORK/store.port")"
}
storekey() { env -i PATH="$PATH" HOME="$HOME" CURL_CA_BUNDLE="$WORK/tls.crt" SKWOD_SECRETS_URL="$STORE_URL" SKWOD_SECRETS_WORKSPACE=ws \
  SKWOD_SECRETS_PATH=/p INFISICAL_TOKEN=test-token "$T/tools/release/pq-release-key.sh" store "$@"; }
start_store normal
expect_ok "store adds the key and reads it back" storekey
expect_ok "storing the same key again is a no-op" storekey
"$OPENSSL" genpkey -algorithm ML-DSA-65 -out "$WORK/different.pem" 2>/dev/null
expect_fail "store never replaces a different stored key" storekey --in "$WORK/different.pem"
kill "$STORE_PID" 2>/dev/null; wait "$STORE_PID" 2>/dev/null || true
start_store readonly
expect_fail "a read-only token stores nothing and says so" storekey
expect_ok "…and the key file is still there" test -s "$T/apps/release_mldsa65_key.pem"
kill "$STORE_PID" 2>/dev/null; wait "$STORE_PID" 2>/dev/null || true

if [ "${1:-}" = "--write-fixture" ]; then
  F="$HERE/fixtures"; mkdir -p "$F"
  cp "$WORK/manifest.json" "$F/manifest-pq.json"
  cp "$WORK/appcast.xml" "$F/appcast-pq.xml"
  printf '%s\n' "$ED_PUB" > "$F/manifest-pq.pub"
  printf '%s\n' "$PQ_PUB" > "$F/manifest-pq.mldsa65.pub"
  printf '%s\n' "$SPARKLE_PUB" > "$F/appcast-pq.sparkle.pub"
  echo "  ↻ wrote tools/release/fixtures/{manifest-pq.json,appcast-pq.xml,*.pub} (throwaway keys; issued $NOW)"
elif [ -s "$HERE/fixtures/manifest-pq.json" ]; then
  FPQ="$(cat "$HERE/fixtures/manifest-pq.mldsa65.pub")"
  expect_ok "the committed fixture manifest verifies with its own keys" "$HERE/verify-manifest.sh" --pub "$(cat "$HERE/fixtures/manifest-pq.pub")" \
    --pq-pub "$FPQ" --now "$((NOW + 60))" "$HERE/fixtures/manifest-pq.json" --build 46
  cp "$HERE/fixtures/appcast-pq.xml" "$WORK/fixture-appcast.xml"
  SPARKLE_PUB="$(cat "$HERE/fixtures/appcast-pq.sparkle.pub")"
  expect_ok "the committed fixture appcast carries a valid feed signature" feed_ok "$WORK/fixture-appcast.xml"
  expect_ok "the committed fixture appcast's statement verifies and is the fixture manifest's" "$HERE/appcast-pq.sh" verify \
    --pq-pub "$FPQ" "$WORK/fixture-appcast.xml" --zip "$WORK/Skwod-46-macos.zip" --url "$BASE/Skwod-46-macos.zip" --build 46 \
    --manifest "$HERE/fixtures/manifest-pq.json"
fi

if [ "$fails" != "0" ]; then echo "✗ $fails post-quantum release test(s) failed ($passed passed)" >&2; exit 1; fi
echo "✓ post-quantum release tests passed ($passed)"
