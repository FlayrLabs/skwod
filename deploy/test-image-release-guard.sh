#!/usr/bin/env bash
# Tests for image-release-guard.sh and for the signer identity verify-image.sh pins. No network.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
G="$HERE/image-release-guard.sh"
fails=0
ok() { if "$@" >/dev/null 2>&1; then echo "  ✓ $*"; else echo "  ✗ should pass: $*" >&2; fails=$((fails + 1)); fi; }
no() { if "$@" >/dev/null 2>&1; then echo "  ✗ should refuse: $*" >&2; fails=$((fails + 1)); else echo "  ✓ refused: $*"; fi; }

T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
printf 'settings:\n  base:\n    CURRENT_PROJECT_VERSION: "45"\n' > "$T/project.yml"

echo "build-number"
ok "$G" build-number skwod-v45 "$T/project.yml"
if [ "$("$G" build-number skwod-v45 "$T/project.yml")" = 45 ]; then echo "  ✓ prints 45"; else echo "  ✗ does not print 45" >&2; fails=$((fails + 1)); fi
no "$G" build-number skwod-v46 "$T/project.yml"
no "$G" build-number main "$T/project.yml"
no "$G" build-number v45 "$T/project.yml"
no "$G" build-number skwod-v45x "$T/project.yml"
no "$G" build-number 'skwod-v45;id' "$T/project.yml"

echo "newer"
ok "$G" newer 45
ok "$G" newer 45 ""
ok "$G" newer 46 45
no "$G" newer 45 45
no "$G" newer 44 45
no "$G" newer 9 10
no "$G" newer 46 abc
no "$G" newer x 45

echo "on-main"
(
  cd "$T" && export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
  g() { git -c user.name=t -c user.email=t@t -c commit.gpgsign=false "$@"; }
  g init -q -b main r && cd r
  g commit -q --allow-empty -m one && g commit -q --allow-empty -m two
  g switch -q -c side HEAD~1 && g commit -q --allow-empty -m side
) >/dev/null
R="$T/r"
ok env GIT_DIR="$R/.git" "$G" on-main "$(git -C "$R" rev-parse main~1)" main
ok env GIT_DIR="$R/.git" "$G" on-main "$(git -C "$R" rev-parse main)" main
no env GIT_DIR="$R/.git" "$G" on-main "$(git -C "$R" rev-parse side)" main
no env GIT_DIR="$R/.git" "$G" on-main "$(git -C "$R" rev-parse side)" origin/main

echo "verify-image.sh signer identity"
V="$HERE/verify-image.sh"
id_ok() { if "$V" --check-identity "$1" "$2" >/dev/null 2>&1; then echo "  ✓ accepts $1 @ ${2:0:12}"; else echo "  ✗ should accept $1 @ $2" >&2; fails=$((fails + 1)); fi; }
id_no() { if "$V" --check-identity "$1" "$2" >/dev/null 2>&1; then echo "  ✗ should refuse $1 @ $2" >&2; fails=$((fails + 1)); else echo "  ✓ refuses $1 @ ${2:0:12}"; fi; }
P="https://github.com/FlayrLabs/skwod/.github/workflows/image-publish.yml"
W="https://github.com/FlayrLabs/skwod/.github/workflows/image.yml"
ANY="1111111111111111111111111111111111111111"
V45="0f1afff03ce57637854ff945132d5895ebcbb2dd"
V56="3c17bd862fa25eec1d4312817044cdb8847a5e5e"
# New builds: only the publish workflow as it is on main (audit M11), from any commit of main.
id_ok "$P@refs/heads/main" "$ANY"
id_no "$P@refs/heads/main-x" "$ANY"
id_no "$P@refs/heads/feature" "$ANY"
id_no "$P@refs/tags/skwod-v57" "$ANY"
id_no "https://github.com/someone/skwod/.github/workflows/image-publish.yml@refs/heads/main" "$ANY"
# A tag's own image.yml: only the builds signed that way before the change, each ONLY from the
# commit it was built from. A re-created or moved tag signs from another commit: refused.
id_ok "$W@refs/tags/skwod-v45" "$V45"
id_ok "$W@refs/tags/skwod-v56" "$V56"
id_no "$W@refs/tags/skwod-v56" "$ANY"
id_no "$W@refs/tags/skwod-v56" "$V45"
id_no "$W@refs/tags/skwod-v45" "$V56"
id_no "$W@refs/tags/skwod-v56" ""
id_no "$W@refs/tags/skwod-v46" "$ANY"   # never published: creating the tag gains nothing
id_no "$W@refs/tags/skwod-v54" "$ANY"
id_no "$W@refs/tags/skwod-v44" "$ANY"
id_no "$W@refs/tags/skwod-v57" "$ANY"
id_no "$W@refs/tags/skwod-v560" "$V56"
id_no "$W@refs/heads/main" "$V56"
id_no "$W@refs/tags/v56" "$V56"
id_no "$W@refs/tags/skwod-v56-rc" "$V56"
id_no "https://github.com/someone/skwod/.github/workflows/image.yml@refs/tags/skwod-v56" "$V56"
id_no "https://github.com/FlayrLabs/skwod/.github/workflows/ci.yml@refs/tags/skwod-v56" "$V56"
# The legacy list: one line per published build, a 40-hex commit each, no duplicates.
legacy="$(sed -n '/^LEGACY_BUILDS="$/,/^"$/p' "$V" | grep -E '^[0-9]+ ' || true)"
if [ -n "$legacy" ] && ! grep -vqE '^[0-9]+ [0-9a-f]{40}$' <<<"$legacy" && [ "$(cut -d' ' -f1 <<<"$legacy" | sort -u | wc -l)" = "$(wc -l <<<"$legacy")" ]; then
  echo "  ✓ legacy builds are each pinned to one commit ($(wc -l <<<"$legacy" | tr -d ' ') builds)"
else
  echo "  ✗ the legacy build list in verify-image.sh is malformed" >&2; fails=$((fails + 1))
fi
# shellcheck disable=SC2016  # the literal text of the script is matched
if grep -q -- '--certificate-github-workflow-sha "$sha"' "$V" && grep -q -- '--certificate-identity "$id"' "$V" && ! grep -q -- '--certificate-identity-regexp' "$V"; then
  echo "  ✓ verify-image.sh asks cosign for exact identities and the legacy commits"
else
  echo "  ✗ verify-image.sh does not pass exact identities and workflow SHAs to cosign" >&2; fails=$((fails + 1))
fi
# shellcheck disable=SC2016  # the literal text of the script is matched
if grep -q -- '--certificate-github-workflow-repository "$REPOSITORY"' "$HERE/verify-image.sh"; then
  echo "  ✓ verify-image.sh pins the workflow repository"
else
  echo "  ✗ verify-image.sh does not pin the workflow repository" >&2; fails=$((fails + 1))
fi

echo "workflow wiring (audit M11: the tagged commit is not the judge of its own release)"
WF="$HERE/../.github/workflows"
wf() { if eval "$2"; then echo "  ✓ $1"; else echo "  ✗ $1" >&2; fails=$((fails + 1)); fi; }
if [ -d "$WF" ]; then
  wf "image.yml publishes through image-publish.yml at main, by its full path" \
    "grep -qx '    uses: FlayrLabs/skwod/.github/workflows/image-publish.yml@main' '$WF/image.yml'"
  wf "image.yml itself never writes packages or signs" \
    "! grep -Eq 'cosign sign|skopeo copy --all|imagetools create|environment: release' '$WF/image.yml'"
  wf "image-publish.yml runs only as a called workflow" \
    "grep -A1 -x 'on:' '$WF/image-publish.yml' | grep -qx '  workflow_call:'"
  wf "image-publish.yml checks out main (its scripts), not the tagged commit" \
    "grep -qx '          ref: main' '$WF/image-publish.yml'"
  wf "image-publish.yml runs behind the release environment" \
    "grep -qx '    environment: release' '$WF/image-publish.yml'"
  wf "image-publish.yml re-runs the on-main guard" \
    "grep -q 'image-release-guard.sh on-main' '$WF/image-publish.yml'"
  wf "both read the build number from BUILD-NUMBER (the public tree has no apps/)" \
    "grep -q 'build-number \"\$REF_NAME\" BUILD-NUMBER' '$WF/image.yml' && grep -q 'GITHUB_SHA:BUILD-NUMBER' '$WF/image-publish.yml' && ! grep -q 'apps/' '$WF/image.yml' '$WF/image-publish.yml'"
  wf "every image job runs only in FlayrLabs/skwod" \
    "[ \"\$(grep -c \"if: github.repository == 'FlayrLabs/skwod'\" '$WF/image.yml')\" = 2 ] && grep -q \"if: github.repository == 'FlayrLabs/skwod'\" '$WF/image-publish.yml'"
fi

echo "build number"
ROOT="$HERE/.."
wf "BUILD-NUMBER carries the build number" "'$G' build-number \"skwod-v\$(sed -nE 's/^CURRENT_PROJECT_VERSION: \"([0-9]+)\"/\\1/p' '$ROOT/BUILD-NUMBER')\" '$ROOT/BUILD-NUMBER' >/dev/null"
if [ -f "$ROOT/apps/apple/project.yml" ]; then
  wf "BUILD-NUMBER agrees with apps/apple/project.yml (./bump-build.sh moves both)" \
    "[ \"\$(sed -nE 's/^ *CURRENT_PROJECT_VERSION: *\"([0-9]+)\".*/\\1/p' '$ROOT/BUILD-NUMBER')\" = \"\$(sed -nE 's/^ *CURRENT_PROJECT_VERSION: *\"([0-9]+)\".*/\\1/p' '$ROOT/apps/apple/project.yml' | head -n 1)\" ]"
fi

if [ "$fails" != 0 ]; then echo "✗ $fails release-guard test(s) failed" >&2; exit 1; fi
echo "✓ release-guard tests passed"
