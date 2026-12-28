#!/usr/bin/env bash
# Write the release manifest (manifest.json) with a SIGNED STATEMENT of what the release is.
#
#   tools/release/sign-manifest.sh --key <ed25519.pem> --build 46 --version 0.1.0 \
#       --apk-file skwod-46.apk --apk-url https://…/skwod-46.apk --apk-sha256 <hex> \
#       [--notes "…"] [--testflight https://testflight.apple.com/join/…] [--commit <sha>] \
#       [--valid-days 120] [--now <unix seconds>] \
#       [--mac-file Skwod-46-macos.zip --mac-url https://…/Skwod-46-macos.zip --mac-sha256 <hex> \
#        --mac-length <bytes> --mac-ed-signature <base64>] [--file <name>=<sha256 hex> …] \
#       [--pq-key <ml-dsa-65.pem>] [--changelog <CHANGELOG.json>] [--iphone]   > manifest.json
#
# The manifest has two layers:
#
#   "signed"      base64 of the statement: a small JSON document naming, for each platform, the
#                 build number, version, download (apk url + SHA-256), release notes and — for
#                 iOS — the TestFlight / App Store link (macOS: build and version only, which the
#                 Mac uses to tell a stale feed), plus when it was issued, when it stops
#                 being fresh, and the source commit it was built from.
#   "signed_sig"  base64 Ed25519 signature by the update publisher key over
#                 "skwod-release-manifest-v1\n" followed by exactly those statement bytes.
#   "signed_sig_mldsa65"  (with --pq-key) base64 ML-DSA-65 signature by the post-quantum release
#                 key over "skwod-release-manifest-mldsa65-v1\n" followed by the SAME statement
#                 bytes (tools/release/mldsa65.sh). Builds that pin that key require both.
#
# With the --mac-* options the statement's "macos" entry also pins the Mac update archive: its
# file name, URL, length, SHA-256 and the exact EdDSA signature Sparkle's appcast carries for
# it. The same statement is embedded in the appcast item (tools/release/appcast-pq.sh), where
# the Mac app checks it before Sparkle downloads anything. "files" lists the SHA-256 of other
# downloads (the DMG), so a first install can be checked against a post-quantum signature too.
#
# With --changelog the statement carries "changelog": what changed in this build and the ones
# before it, newest first ([{"build", "version", "items": [{"text", "on"?}]}]; "on" lists the
# platforms a line is for: "iphone", "android", "mac"; absent = all). The apps list every entry
# newer than the build they are in the update window. Older entries are left out once the text
# passes 9000 bytes: the apps read no statement over 16 KB.
#
# With --iphone the statement has an "iphone" entry (build, version, notes): the build exists for
# iPhone / iPad. Apps up to build 87 do not read it ("ios" is theirs: it would send an App Store
# install to TestFlight); newer ones decide by how they were installed (UpdateChannel).
#
#   "android", "ios"   the same facts once more, UNSIGNED, in the shape earlier builds read.
#                 Builds that know the statement never read these (apart from Android < 13,
#                 which cannot check Ed25519 and takes only the bare build number from them).
#
# The apps verify the signature over the bytes as they arrive and only then parse them, so
# there is no canonical-JSON question: what was signed is what is read.
set -euo pipefail

KEY="" BUILD="" VERSION="" APK_FILE="" APK_URL="" APK_SHA="" NOTES="" TESTFLIGHT="" COMMIT="" VALID_DAYS=120 NOW=""
MAC_FILE="" MAC_URL="" MAC_SHA="" MAC_LEN="" MAC_EDSIG="" PQ_KEY="" CHANGELOG="" IPHONE="" FILES=()
while [ $# -gt 0 ]; do
  if [ "$1" = --iphone ]; then IPHONE=1; shift; continue; fi
  case "$1" in
    --key) KEY="$2" ;; --build) BUILD="$2" ;; --version) VERSION="$2" ;;
    --apk-file) APK_FILE="$2" ;; --apk-url) APK_URL="$2" ;; --apk-sha256) APK_SHA="$2" ;;
    --notes) NOTES="$2" ;; --testflight) TESTFLIGHT="$2" ;; --commit) COMMIT="$2" ;;
    --valid-days) VALID_DAYS="$2" ;; --now) NOW="$2" ;;
    --mac-file) MAC_FILE="$2" ;; --mac-url) MAC_URL="$2" ;; --mac-sha256) MAC_SHA="$2" ;;
    --mac-length) MAC_LEN="$2" ;; --mac-ed-signature) MAC_EDSIG="$2" ;;
    --file) FILES+=("$2") ;; --pq-key) PQ_KEY="$2" ;; --changelog) CHANGELOG="$2" ;;
    *) echo "sign-manifest.sh: unknown option $1" >&2; exit 2 ;;
  esac
  shift 2
done
die() { echo "sign-manifest.sh: $*" >&2; exit 1; }
[ -s "$KEY" ] || die "--key: no such key file"
[[ "$BUILD" =~ ^[0-9]+$ ]] || die "--build must be a number"
[ -n "$VERSION" ] || die "--version is required"
[[ "$APK_SHA" =~ ^[0-9a-f]{64}$ ]] || die "--apk-sha256 must be 64 lowercase hex digits"
[[ "$APK_URL" == https://* ]] || die "--apk-url must be https"
[ -n "$APK_FILE" ] || die "--apk-file is required"
[[ "$VALID_DAYS" =~ ^[0-9]+$ ]] && [ "$VALID_DAYS" -ge 1 ] || die "--valid-days must be a positive number"
# The only places an iOS "update" may lead. The apps check this again; refusing here keeps a
# typo from being signed.
if [ -n "$TESTFLIGHT" ]; then
  [[ "$TESTFLIGHT" =~ ^https://(testflight\.apple\.com|apps\.apple\.com)/[A-Za-z0-9/._-]+$ ]] \
    || die "--testflight must be an https://testflight.apple.com/… or https://apps.apple.com/… link"
fi
[ -z "$COMMIT" ] || [[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] || die "--commit must be a full 40-hex commit id"
NOW="${NOW:-$(date +%s)}"
[[ "$NOW" =~ ^[0-9]+$ ]] || die "--now must be unix seconds"
# The Mac archive: all five facts or none (a partial pin would be read as "nothing to check").
if [ -n "$MAC_FILE$MAC_URL$MAC_SHA$MAC_LEN$MAC_EDSIG" ]; then
  [ -n "$MAC_FILE" ] && [[ "$MAC_FILE" =~ ^[A-Za-z0-9._-]+$ ]] || die "--mac-file must be a bare file name"
  [[ "$MAC_URL" == https://* ]] || die "--mac-url must be https"
  [[ "$MAC_SHA" =~ ^[0-9a-f]{64}$ ]] || die "--mac-sha256 must be 64 lowercase hex digits"
  [[ "$MAC_LEN" =~ ^[1-9][0-9]*$ ]] || die "--mac-length must be a positive number"
  [[ "$MAC_EDSIG" =~ ^[A-Za-z0-9+/]{86}==$ ]] || die "--mac-ed-signature must be a base64 Ed25519 signature"
fi
for f in ${FILES[@]+"${FILES[@]}"}; do
  [[ "$f" =~ ^[A-Za-z0-9._-]+=[0-9a-f]{64}$ ]] || die "--file must be <name>=<64 lowercase hex>"
done
[ -z "$CHANGELOG" ] || [ -s "$CHANGELOG" ] || die "--changelog: no such file"
[ -z "$PQ_KEY" ] || [ -s "$PQ_KEY" ] || die "--pq-key: no such key file"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/skwod-manifest.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

# The two apk signatures (see package-release.sh): `sig` over the raw digest for builds <= 45,
# `sig2` over "skwod-android-update-v2\n<build>\n" + digest for build 46+.
printf '%s' "$APK_SHA" | xxd -r -p > "$WORK/apk.digest"
openssl pkeyutl -sign -rawin -inkey "$KEY" -in "$WORK/apk.digest" -out "$WORK/apk.sig"
{ printf 'skwod-android-update-v2\n%s\n' "$BUILD"; cat "$WORK/apk.digest"; } > "$WORK/apk.msg2"
openssl pkeyutl -sign -rawin -inkey "$KEY" -in "$WORK/apk.msg2" -out "$WORK/apk.sig2"
SIG=$(base64 < "$WORK/apk.sig" | tr -d '\n')
SIG2=$(base64 < "$WORK/apk.sig2" | tr -d '\n')

/usr/bin/python3 - "$WORK/statement" "$BUILD" "$VERSION" "$APK_FILE" "$APK_URL" "$APK_SHA" "$SIG2" "$NOTES" "$TESTFLIGHT" "$COMMIT" "$NOW" "$VALID_DAYS" \
    "$MAC_FILE" "$MAC_URL" "$MAC_SHA" "$MAC_LEN" "$MAC_EDSIG" "$CHANGELOG" "$IPHONE" ${FILES[@]+"${FILES[@]}"} <<'PY'
import json, sys
out, build, version, apk, url, sha, sig2, notes, testflight, commit, now, days = sys.argv[1:13]
mac_file, mac_url, mac_sha, mac_len, mac_edsig = sys.argv[13:18]
changelog, iphone = sys.argv[18:20]
files = dict(f.split("=", 1) for f in sys.argv[20:])
s = {"v": 1, "issued": int(now), "expires": int(now) + int(days) * 86400,
     "android": {"build": int(build), "version": version, "file": apk, "url": url,
                 "sha256": sha, "sig2": sig2, "notes": notes}}
# Every release has a Mac build under the same number. The Mac reads only this entry (with
# `issued` / `expires`) from the statement, to tell when its Sparkle feed holds it back (audit M13).
s["macos"] = {"build": int(build), "version": version}
# The Mac update archive, pinned under the post-quantum signature (appcast-pq.sh, SparkleUpdater).
if mac_file:
    s["macos"].update({"file": mac_file, "url": mac_url, "sha256": mac_sha,
                       "length": int(mac_len), "ed_signature": mac_edsig})
if files:
    s["files"] = files
if commit:
    s["commit"] = commit
if testflight:
    s["ios"] = {"build": int(build), "version": version, "testflight": testflight, "notes": notes}
if iphone:
    s["iphone"] = {"build": int(build), "version": version, "notes": notes}


def read_changelog(path):
    """Checked before it is signed: what is wrong here would be wrong on everyone's screen."""
    log, last, entries = json.load(open(path, encoding="utf-8")), None, []
    for e in log:
        assert set(e) == {"build", "version", "items"} and type(e["build"]) is int and e["version"] and e["items"], f"bad entry: {e}"
        assert last is None or e["build"] < last, "newest build first, each once"
        last = e["build"]
        for i in e["items"]:
            assert set(i) <= {"text", "on"} and 0 < len(i["text"].strip()) <= 300 and "\n" not in i["text"], f"bad line: {i}"
            assert "on" not in i or (i["on"] and set(i["on"]) <= {"iphone", "android", "mac"}), f"bad platforms: {i}"
        if e["build"] <= int(build):
            entries.append(e)
    assert entries and entries[0]["build"] == int(build), f"the changelog has no entry for build {build}"
    assert entries[0]["version"] == version, f"the changelog calls build {build} {entries[0]['version']}, not {version}"
    size = lambda: len(json.dumps(entries, separators=(",", ":")))
    while len(entries) > 1 and size() > 9000:
        entries.pop()
    assert size() <= 9000, "this build's entry is too long"
    return entries


if changelog:
    try:
        s["changelog"] = read_changelog(changelog)
    except (AssertionError, ValueError, KeyError, TypeError, AttributeError) as err:
        sys.exit(f"sign-manifest.sh: --changelog: {err}")
open(out, "wb").write(json.dumps(s, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii"))
PY
{ printf 'skwod-release-manifest-v1\n'; cat "$WORK/statement"; } > "$WORK/statement.msg"
openssl pkeyutl -sign -rawin -inkey "$KEY" -in "$WORK/statement.msg" -out "$WORK/statement.sig"

PQ_SIG_FILE=""
if [ -n "$PQ_KEY" ]; then
  "$(dirname "$0")/mldsa65.sh" sign "$PQ_KEY" skwod-release-manifest-mldsa65-v1 "$WORK/statement" "$WORK/statement.mldsa65" \
    || die "the post-quantum signature failed (needs OpenSSL 3.5+)"
  PQ_SIG_FILE="$WORK/statement.mldsa65"
fi

/usr/bin/python3 - "$WORK/statement" "$WORK/statement.sig" "$SIG" "$PQ_SIG_FILE" <<'PY'
import base64, json, sys
raw = open(sys.argv[1], "rb").read()
s = json.loads(raw)
legacy_android = dict(s["android"], sig=sys.argv[3])
m = {"android": legacy_android}
if "ios" in s:
    m["ios"] = {k: s["ios"][k] for k in ("build", "version", "testflight")}
m["signed"] = base64.b64encode(raw).decode()
m["signed_sig"] = base64.b64encode(open(sys.argv[2], "rb").read()).decode()
if sys.argv[4]:
    m["signed_sig_mldsa65"] = base64.b64encode(open(sys.argv[4], "rb").read()).decode()
print(json.dumps(m, indent=2))
PY
