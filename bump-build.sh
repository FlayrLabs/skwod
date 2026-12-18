#!/usr/bin/env bash
# Bump the build number on all three platforms in lockstep. Run before each new build you want to
# distinguish. The version people see (0.57) is left alone unless a new one is named.
#
#   ./bump-build.sh            # increment the current build number by 1
#   ./bump-build.sh 20         # set the build number to 20 explicitly
#   ./bump-build.sh 90 0.58    # ... and make it version 0.58 (server and crates: 0.58.0)
#
# Sources of truth:
#   All:     BUILD-NUMBER             -> CURRENT_PROJECT_VERSION = N (the release tag skwod-v<N> and
#                                        the server image are checked against it; it is the one
#                                        number the public source tree carries)
#   Apple:   apps/apple/project.yml   -> CURRENT_PROJECT_VERSION (CFBundleVersion) = N,
#                                        MARKETING_VERSION (CFBundleShortVersionString) = the version
#   Android: apps/android/app/build.gradle.kts -> versionCode = N, versionName = the version
#   Rust:    server/, host/ and the core workspace -> package version (+ their Cargo.lock)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
YML="$HERE/apps/apple/project.yml"
GRADLE="$HERE/apps/android/app/build.gradle.kts"
NUMBER="$HERE/BUILD-NUMBER"
[ -f "$YML" ] && [ -f "$GRADLE" ] || { echo "✗ no apps/ here: run this in the full source tree" >&2; exit 1; }

cur=$(grep -E 'CURRENT_PROJECT_VERSION: "[0-9]+"' "$YML" | grep -oE '[0-9]+')
shared=$(grep -E 'CURRENT_PROJECT_VERSION: "[0-9]+"' "$NUMBER" | grep -oE '[0-9]+')
[ "$cur" = "$shared" ] || { echo "✗ BUILD-NUMBER says $shared, apps/apple/project.yml says $cur: fix by hand first" >&2; exit 1; }
next="${1:-$((cur + 1))}"
version="${2:-}"
[[ "$next" =~ ^[0-9]+$ ]] || { echo "✗ the build number is a whole number, not '$next'" >&2; exit 1; }
[[ -z "$version" || "$version" =~ ^[0-9]+\.[0-9]+$ ]] || { echo "✗ the version looks like 0.58, not '$version'" >&2; exit 1; }

# The shared build number
sed -i '' -E "s/CURRENT_PROJECT_VERSION: \"[0-9]+\"/CURRENT_PROJECT_VERSION: \"$next\"/" "$NUMBER"

# Apple
sed -i '' -E "s/CURRENT_PROJECT_VERSION: \"[0-9]+\"/CURRENT_PROJECT_VERSION: \"$next\"/" "$YML"
# Android
sed -i '' -E "s/versionCode = [0-9]+/versionCode = $next/" "$GRADLE"

if [ -n "$version" ]; then
# The visible version, everywhere at once.
sed -i '' -E "s/MARKETING_VERSION: \"[0-9.]+\"/MARKETING_VERSION: \"$version\"/" "$YML"
sed -i '' -E "s/versionName = \"[0-9.]+\"/versionName = \"$version\"/" "$GRADLE"
python3 - "$version" "$HERE/server/Cargo.toml" "$HERE/host/Cargo.toml" "$HERE/core/Cargo.toml" "$HERE"/core/*/Cargo.toml <<'PY'
import re, sys
n = sys.argv[1]
for p in sys.argv[2:]:
    s = open(p).read()
    # our own crates depend on each other by path AND version; keep that version in step
    s = re.sub(r'(skwod-[a-z]+ = \{ path = "[^"]+", version = ")[0-9.]+(")', r'\g<1>%s.0\2' % n, s)
    if "version.workspace = true" in s:
        open(p, "w").write(s)
        continue
    if "[workspace.package]" in s:
        # the core workspace: its members take version.workspace
        s = re.sub(r'(\[workspace\.package\][^\[]*?\nversion = ")[0-9.]+(")', r'\g<1>%s.0\2' % n, s, count=1)
    else:
        # the [package] table's own version (the first `version =` line in the file)
        s = re.sub(r'(?m)^version = "[0-9.]+"', 'version = "%s.0"' % n, s, count=1)
    open(p, "w").write(s)
PY
# Keep each lockfile's own package entries in step (`--workspace` touches only our own packages,
# never a dependency). Release builds use --locked, so a mismatch would fail them.
for ws in core server host; do
  ( cd "$HERE/$ws" && cargo update --workspace --quiet ) || { echo "✗ cargo update --workspace failed in $ws" >&2; exit 1; }
done
fi

# Regenerate the Xcode project so the new build number lands in the pbxproj.
out="$( cd "$HERE/apps/apple" && xcodegen generate 2>&1 )" || { echo "$out" >&2; echo "✗ the numbers are changed, but the Xcode project was not regenerated" >&2; exit 1; }

echo "✓ build $cur → $next, version ${version:-$(grep -oE 'MARKETING_VERSION: "[0-9.]+"' "$YML" | head -1 | grep -oE '[0-9.]+')}"
echo "  rebuild each app to pick it up; the version shows in Profile (Apple) / Settings (Android)."
