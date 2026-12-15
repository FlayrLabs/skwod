#!/usr/bin/env bash
# The post-quantum layer of the Mac update feed.
#
#   appcast-pq.sh embed  --manifest manifest.json appcast.xml
#   appcast-pq.sh verify --pq-pub <base64 raw ML-DSA-65 key> appcast.xml \
#                        --zip Skwod-<n>-macos.zip --url <enclosure url> --build <n> [--manifest manifest.json]
#
# Sparkle checks one Ed25519 key (SUPublicEDKey) over the archive and the feed, and that cannot be
# replaced. So the release's signed statement (tools/release/sign-manifest.sh: the same bytes as
# manifest.json's "signed", with its ML-DSA-65 signature) goes INTO the appcast item:
#
#   <skwod:releaseStatement xmlns:skwod="https://skwod.io/xmlns/release">base64 statement</…>
#   <skwod:releaseStatementMLDSA65 xmlns:skwod="…">base64 ML-DSA-65 signature</…>
#
# Its "macos" entry pins the archive's file name, URL, length, SHA-256 and the exact EdDSA
# signature the item's enclosure carries. A Mac build that pins a post-quantum key reads them in
# SparkleUpdater's `shouldProceedWithUpdate` and refuses the item, before anything is
# downloaded, unless the ML-DSA-65 signature verifies and every pinned fact equals the item's.
#
# `embed` edits the feed, which voids Sparkle's own feed signature (the trailing
# `<!-- sparkle-signatures:` block): it removes that block, and the caller re-signs the feed with
# Sparkle's `sign_update --ed-key-file <key> appcast.xml` (package-release.sh does, and then checks
# the result with openssl). `verify` is what package-release.sh and publish-release.sh run.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
NS="https://skwod.io/xmlns/release"
die() { echo "appcast-pq.sh: $*" >&2; exit 1; }
WORK="$(mktemp -d "${TMPDIR:-/tmp}/skwod-appcast-pq.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

CMD="${1:-}"; shift || true
MANIFEST="" PQ_PUB="" ZIP="" URL="" BUILD="" FEED=""
while [ $# -gt 0 ]; do
  case "$1" in
    --manifest) MANIFEST="$2"; shift 2 ;; --pq-pub) PQ_PUB="$2"; shift 2 ;;
    --zip) ZIP="$2"; shift 2 ;; --url) URL="$2"; shift 2 ;; --build) BUILD="$2"; shift 2 ;;
    -*) die "unknown option $1" ;;
    *) FEED="$1"; shift ;;
  esac
done
[ -s "$FEED" ] || die "no appcast file"

case "$CMD" in
  embed)
    [ -s "$MANIFEST" ] || die "embed needs --manifest manifest.json"
    /usr/bin/python3 - "$FEED" "$MANIFEST" "$NS" <<'PY' || die "could not embed the statement"
import base64, json, re, sys
feed, manifest, ns = sys.argv[1:4]
m = json.load(open(manifest))
statement, pq = m.get("signed"), m.get("signed_sig_mldsa65")
assert statement and pq, "the manifest has no statement or no post-quantum signature"
base64.b64decode(statement, validate=True); base64.b64decode(pq, validate=True)
data = open(feed, "rb").read().decode("utf-8")
# Sparkle's feed signature covers everything before this block; editing voids it.
at = data.rfind("<!-- sparkle-signatures:\n")
if at >= 0:
    data = data[:at]
assert data.count("</item>") == 1, "expected exactly one appcast item"
assert "skwod:releaseStatement" not in data, "the feed already carries a statement"
indent = re.search(r"\n([ \t]*)</item>", data)
pad = indent.group(1) + "    " if indent else "    "
insert = (f'{pad}<skwod:releaseStatement xmlns:skwod="{ns}">{statement}</skwod:releaseStatement>\n'
          f'{pad}<skwod:releaseStatementMLDSA65 xmlns:skwod="{ns}">{pq}</skwod:releaseStatementMLDSA65>\n')
head, tail = data.split("</item>")
head = head.rstrip(" \t")
if not head.endswith("\n"):
    head += "\n"
data = head + insert + (indent.group(1) if indent else "") + "</item>" + tail
open(feed, "wb").write(data.encode("utf-8"))
PY
    ;;
  verify)
    [ -n "$PQ_PUB" ] || die "verify needs --pq-pub"
    [ -f "$ZIP" ] && [ -n "$URL" ] && [[ "$BUILD" =~ ^[0-9]+$ ]] || die "verify needs --zip, --url and --build"
    /usr/bin/python3 - "$FEED" "$WORK" "$NS" "${MANIFEST:-}" <<'PY' || die "the appcast item carries no well-formed post-quantum statement"
import base64, json, sys, xml.etree.ElementTree as ET   # a feed this release machine just built
feed, work, ns, manifest = sys.argv[1:5]
sp = "{http://www.andymatuschak.org/xml-namespaces/sparkle}"
items = ET.parse(feed).getroot().findall("./channel/item")
assert len(items) == 1, "expected exactly one appcast item"
item = items[0]
st, sig = item.findtext(f"{{{ns}}}releaseStatement"), item.findtext(f"{{{ns}}}releaseStatementMLDSA65")
assert st and sig
raw = base64.b64decode(st.strip(), validate=True)
open(work + "/statement", "wb").write(raw)
open(work + "/sig", "wb").write(base64.b64decode(sig.strip(), validate=True))
enc = item.find("enclosure")
ver = enc.get(sp + "version") or item.findtext(sp + "version")
json.dump({"url": enc.get("url"), "length": enc.get("length"), "ed": enc.get(sp + "edSignature"), "version": ver},
          open(work + "/item.json", "w"))
if manifest:
    assert base64.b64decode(json.load(open(manifest))["signed"]) == raw, "the item's statement is not the manifest's"
PY
    "$HERE/mldsa65.sh" verify "$PQ_PUB" skwod-release-manifest-mldsa65-v1 "$WORK/statement" "$WORK/sig" \
      || die "the appcast item's ML-DSA-65 signature does NOT verify against the post-quantum key"
    /usr/bin/python3 - "$WORK" "$URL" "$BUILD" "$(stat -f %z "$ZIP" 2>/dev/null || stat -c %s "$ZIP")" "$(shasum -a 256 "$ZIP" | awk '{print $1}')" "$(basename "$ZIP")" <<'PY' \
      || die "the signed statement does not pin this archive and this appcast item"
import json, sys
work, url, build, size, sha, name = sys.argv[1:7]
s = json.loads(open(work + "/statement", "rb").read())
item = json.load(open(work + "/item.json"))
mac = s.get("macos") or {}
def need(ok, why):
    if not ok:
        print("appcast-pq.sh: " + why, file=sys.stderr); sys.exit(1)
need(s.get("v") == 1, "unknown statement version")
need(mac.get("build") == int(build) and item["version"] == build, "the build differs")
need(mac.get("file") == name, "the archive name differs")
need(mac.get("url") == url == item["url"], "the archive URL differs")
need(mac.get("length") == int(size) and item["length"] == size, "the archive length differs")
need(mac.get("sha256") == sha, "the archive SHA-256 differs")
need(bool(item["ed"]) and mac.get("ed_signature") == item["ed"], "the enclosure's EdDSA signature differs")
PY
    echo "✓ appcast item: ML-DSA-65 statement verifies and pins build $BUILD, $(basename "$ZIP") (length, SHA-256, EdDSA signature)"
    ;;
  *) sed -n '2,6p' "$0" >&2; exit 2 ;;
esac
