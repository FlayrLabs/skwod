#!/usr/bin/env bash
# Build 52: the release scripts refuse to run with STATIC_ONLY set in the environment, so a
# partial dependency check (no cargo deny, no npm audit) can never stand in for the release gate.
# Each script is run from a COPY in an empty directory: whatever it would do after the guard has
# nothing to work on there, so this test is safe to run anywhere (it never packages or publishes).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/skwod-static-only-test.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
fails=0
for script in package-release.sh check-deps.sh publish-release.sh; do
  cp "$ROOT/$script" "$WORK/$script"
  for value in 1 yes; do
    out="$(cd "$WORK" && STATIC_ONLY="$value" timeout 20 bash "./$script" 1 2>&1)" && got=0 || got=$?
    if [ "$got" = 2 ] && grep -q "STATIC_ONLY" <<<"$out"; then echo "  ✓ $script refuses STATIC_ONLY=$value"
    else echo "  ✗ $script with STATIC_ONLY=$value (exit $got): $(head -3 <<<"$out")" >&2; fails=$((fails + 1)); fi
  done
done
# The explicit, labelled partial run of check-deps.sh is still there (and is not the gate).
grep -q -- '--static-only) STATIC_ONLY=1' "$ROOT/check-deps.sh" || { echo "  ✗ check-deps.sh lost --static-only" >&2; fails=$((fails + 1)); }
if [ "$fails" != 0 ]; then echo "static-only guard: $fails failed" >&2; exit 1; fi
echo "static-only guard: all passed"
