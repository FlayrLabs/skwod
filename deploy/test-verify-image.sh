#!/usr/bin/env bash
# Tests for verify-image.sh's digest-pin rule and for the deploy files' own pins. No network.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
fails=0
D="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
yes() { if "$HERE/verify-image.sh" --format-only "$1" >/dev/null 2>&1; then echo "  ✓ accepted $1"; else echo "  ✗ should accept $1" >&2; fails=$((fails + 1)); fi; }
no() { if "$HERE/verify-image.sh" --format-only "$1" >/dev/null 2>&1; then echo "  ✗ should refuse $1" >&2; fails=$((fails + 1)); else echo "  ✓ refused  $1"; fi; }
yes "ghcr.io/flayrlabs/skwod-server@sha256:$D"
yes "ghcr.io/flayrlabs/skwod-server:v46@sha256:$D"
no "ghcr.io/flayrlabs/skwod-server:main"
no "ghcr.io/flayrlabs/skwod-server:latest"
no "ghcr.io/flayrlabs/skwod-server"
no "ghcr.io/flayrlabs/skwod-server@sha256:${D%?}"
no "ghcr.io/flayrlabs/skwod-server@sha256:${D}0"
no "ghcr.io/flayrlabs/skwod-server@sha256:REPLACE_WITH_THE_IMAGE_DIGEST"
no "ghcr.io/flayrlabs/skwod-server@md5:$D"

check() { if eval "$2"; then echo "  ✓ $1"; else echo "  ✗ $1" >&2; fails=$((fails + 1)); fi; }
# The files people copy: no mutable tag as a default, and the admin page on loopback.
check "docker-compose.yml has no default image" "! grep -Eq 'image: *\\\$\\{SKWOD_IMAGE:-' '$HERE/docker-compose.yml'"
check "docker-compose.yml requires SKWOD_IMAGE" "[ \"\$(grep -c 'image: \${SKWOD_IMAGE:?' '$HERE/docker-compose.yml')\" = 2 ]"
check "no :main / :latest image in the compose files" "! grep -REn 'image:.*:(main|latest)\\b' '$HERE' --include='*.yml'"
check "no :main tag anywhere in deploy/" "! grep -REn '(image:|<Repository>).*:main\\b' '$HERE' --include='*.yml' --include='*.xml'"
check "compose publishes the admin page on loopback by default" "grep -q '\"\${SKWOD_ADMIN_BIND:-127.0.0.1}:\${SKWOD_ADMIN_PORT:-3477}:3477\"' '$HERE/docker-compose.yml'"
# The admin page is a Port entry with a loopback host side (Unraid emits it in bridge mode only),
# never "-p" in ExtraParams (Docker refuses that on a container: network, so Apply/update fail).
check "the Unraid template publishes the admin page on loopback" "[ \"\$(grep -c 'Target=\"3477\"' '$HERE/unraid/skwod.xml')\" = 1 ] && grep 'Target=\"3477\"' '$HERE/unraid/skwod.xml' | grep -q 'Default=\"127.0.0.1:3477\" Mode=\"tcp\".*Type=\"Port\".*>127.0.0.1:3477</Config>'"
check "the Unraid template publishes nothing through ExtraParams" "! grep '<ExtraParams>' '$HERE/unraid/skwod.xml' | grep -Eq -- '(^|[ >])(-p|--publish)[ =]'"
# Unraid never checks a signature, so the template names ONE published build number (audit H1),
# never `latest` or another moving tag: nothing changes until the host changes it, and the host
# can check that exact image first. deploy/image.lock holds that build and the digest it was
# verified on; the template, the lock and the guide must agree.
lock_build="$(sed -nE 's/^build=([0-9]+)$/\1/p' "$HERE/image.lock")"
lock_digest="$(sed -nE 's/^digest=(sha256:[0-9a-f]{64})$/\1/p' "$HERE/image.lock")"
check "deploy/image.lock names one build and one digest" "[ -n '$lock_build' ] && [ -n '$lock_digest' ] && [ \"\$(grep -c '^build=' '$HERE/image.lock')\" = 1 ] && [ \"\$(grep -c '^digest=' '$HERE/image.lock')\" = 1 ]"
check "the lock's image passes the digest-pin rule" "'$HERE/verify-image.sh' --format-only 'ghcr.io/flayrlabs/skwod-server@$lock_digest' >/dev/null"
# Once the publisher's post-quantum key is published (deploy/release-pq.pub), the locked image must
# carry its ML-DSA-65 statement (deploy/image-signatures/<build>.json, tools/release/sign-image.sh):
# hosts' verify-image.sh refuses it otherwise. Needs OpenSSL 3.5+ then.
if grep -v '^[[:space:]]*#' "$HERE/release-pq.pub" 2>/dev/null | grep -q '[A-Za-z0-9]'; then
  check "the locked image has a post-quantum statement that verifies" "'$HERE/verify-image.sh' --pq-only 'ghcr.io/flayrlabs/skwod-server@$lock_digest' >/dev/null"
fi
check "the Unraid template names exactly the locked build" "[ \"\$(grep -c '<Repository>' '$HERE/unraid/skwod.xml')\" = 1 ] && grep -qx '  <Repository>ghcr.io/flayrlabs/skwod-server:$lock_build</Repository>' '$HERE/unraid/skwod.xml'"
check "the Unraid template does not default to a moving tag" "! grep -Eq '<Repository>[^<]*:(latest|main)<' '$HERE/unraid/skwod.xml'"
# Tags are build numbers (CURRENT_PROJECT_VERSION), not the app version, and not every build is
# published: 54 never was (53, then 55).
check "the locked build is not 54 (never published)" "[ '$lock_build' != 54 ]"
check "docs/UNRAID.md names the locked build and its digest" "grep -q 'ghcr.io/flayrlabs/skwod-server:$lock_build\`' '$HERE/../docs/UNRAID.md' && grep -q '$lock_digest' '$HERE/../docs/UNRAID.md' && ! grep -qE 'skwod-server:54([^0-9]|\$)' '$HERE/../docs/UNRAID.md'"
check "docs/UNRAID.md restores with the locked build, not latest" "! grep -qE '^ +ghcr\\.io/flayrlabs/skwod-server:latest \\\\\$' '$HERE/../docs/UNRAID.md'"
# The guide's cosign commands use exactly verify-image.sh's identities (and, for the locked
# legacy build, its commit).
new_id="$(sed -nE 's/^NEW_IDENTITY="(.*)"$/\1/p' "$HERE/verify-image.sh")"
lock_sha="$(sed -n '/^LEGACY_BUILDS="$/,/^"$/p' "$HERE/verify-image.sh" | sed -nE "s/^$lock_build ([0-9a-f]{40})\$/\\1/p")"
check "docs/UNRAID.md gives the cosign check for new builds with verify-image.sh's identity" "[ -n '$new_id' ] && grep -qF -- '--certificate-identity $new_id' '$HERE/../docs/UNRAID.md'"
check "docs/UNRAID.md checks the locked build's identity and commit, if it is a legacy build" "[ -z '$lock_sha' ] || { grep -qF -- '--certificate-identity https://github.com/FlayrLabs/skwod/.github/workflows/image.yml@refs/tags/skwod-v$lock_build' '$HERE/../docs/UNRAID.md' && grep -qF -- '--certificate-github-workflow-sha $lock_sha' '$HERE/../docs/UNRAID.md'; }"
check "docs/UNRAID.md never offers a regexp identity" "! grep -q -- '--certificate-identity-regexp' '$HERE/../docs/UNRAID.md'"
check "the template and guide explain that the tag is the build number" "grep -q 'not the app version' '$HERE/unraid/skwod.xml' && grep -q 'The tag is the build number, not the version the apps' '$HERE/../docs/UNRAID.md'"
# Unraid's Autostart (order, wait, off) owns starting it; a Docker restart policy overrides that.
check "the Unraid template sets no restart policy" "! grep '<ExtraParams>' '$HERE/unraid/skwod.xml' | grep -q -- '--restart'"
# dockerMan adds its own --pids-limit unless it finds '--pids-limit <n>' (with a space).
check "the Unraid template limits processes in the form dockerMan recognises" "grep '<ExtraParams>' '$HERE/unraid/skwod.xml' | grep -Eq -- '--pids-limit [0-9]+'"
check "the Unraid template masks the admin password" "grep 'Target=\"SKWOD_ADMIN_PASSWORD\"' '$HERE/unraid/skwod.xml' | grep -q 'Mask=\"true\"'"
check "the Unraid template's admin access defaults to local" "grep 'Target=\"SKWOD_ADMIN_ACCESS\"' '$HERE/unraid/skwod.xml' | grep -q 'Default=\"local|lan\"'"
check "the Unraid template keeps the privilege drop" "grep -q -- '--cap-drop=ALL --cap-add=CHOWN --cap-add=SETUID --cap-add=SETGID --security-opt no-new-privileges:true --read-only' '$HERE/unraid/skwod.xml'"
# The template offers every SKWOD_* setting the server reads (hosts were adding the upload limit
# by hand), and the check itself notices a setting that is missing, stale or undocumented.
check "the Unraid template lists every setting the server reads" "'$HERE/check-unraid-template.sh' >/dev/null"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
mkdir -p "$T/deploy/unraid" "$T/docs" "$T/server/src"
cp "$HERE/unraid/skwod.xml" "$T/deploy/unraid/"; cp "$HERE/../docs/UNRAID.md" "$T/docs/"; cp "$HERE"/../server/src/*.rs "$T/server/src/"
check "the template check passes on a plain copy" "SKWOD_CHECK_ROOT='$T' '$HERE/check-unraid-template.sh' >/dev/null 2>&1"
echo 'fn f() { std::env::var("SKWOD_BRAND_NEW_LIMIT_MB"); }' >"$T/server/src/zz_new.rs"
check "the template check fails on a setting the template lacks" "! SKWOD_CHECK_ROOT='$T' '$HERE/check-unraid-template.sh' >/dev/null 2>&1"
rm "$T/server/src/zz_new.rs"
grep -v 'Target="SKWOD_MAX_UPLOAD_MB"' "$HERE/unraid/skwod.xml" >"$T/deploy/unraid/skwod.xml"
check "the template check fails when the upload limit is removed" "! SKWOD_CHECK_ROOT='$T' '$HERE/check-unraid-template.sh' >/dev/null 2>&1"
{ grep -vx '</Container>' "$HERE/unraid/skwod.xml"; echo '  <Config Name="Old" Target="SKWOD_RENAMED_LONG_AGO" Default="" Mode="" Description="A setting the server no longer reads." Type="Variable" Display="advanced" Required="false" Mask="false"/>'; echo '</Container>'; } >"$T/deploy/unraid/skwod.xml"
check "the template check fails on a stale name" "! SKWOD_CHECK_ROOT='$T' '$HERE/check-unraid-template.sh' >/dev/null 2>&1"
cp "$HERE/unraid/skwod.xml" "$T/deploy/unraid/"; grep -v 'SKWOD_MAX_UPLOAD_MB' "$HERE/../docs/UNRAID.md" >"$T/docs/UNRAID.md"
check "the template check fails on a field the guide does not list" "! SKWOD_CHECK_ROOT='$T' '$HERE/check-unraid-template.sh' >/dev/null 2>&1"
check "the Unraid template is well-formed XML" "if command -v xmllint >/dev/null 2>&1; then xmllint --noout '$HERE/unraid/skwod.xml'; else python3 -I -c 'import sys, xml.etree.ElementTree as E; E.parse(sys.argv[1])' '$HERE/unraid/skwod.xml'; fi"
if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  check "compose refuses to start without SKWOD_IMAGE" "! (cd '$HERE' && env -u SKWOD_IMAGE docker compose -f docker-compose.yml config >/dev/null 2>&1)"
  check "compose accepts a digest-pinned SKWOD_IMAGE" "(cd '$HERE' && SKWOD_IMAGE=ghcr.io/flayrlabs/skwod-server@sha256:$D docker compose -f docker-compose.yml config >/dev/null 2>&1)"
fi
if [ "$fails" != "0" ]; then echo "✗ $fails deploy pin test(s) failed" >&2; exit 1; fi
echo "✓ deploy pin tests passed"
