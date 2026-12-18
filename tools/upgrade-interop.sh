#!/usr/bin/env bash
# In-place upgrade interop: an OLD build sets up Alice (two devices) and Bob against an OLD
# server, then the devices are upgraded IN PLACE (same caches, same sessions) to THIS build one
# at a time, and every round checks DMs and channel messages both ways (A1 <-> B, A2 <-> B,
# A1 <-> A2) with no "couldn't decrypt" row and nothing missing. Then a contact resets on the
# old build (placeholders on A1) and the new build heals A1's state once the key is accepted.
#
#   tools/upgrade-interop.sh [OLD_REV]        # default: the previous build tag's commit
#
# Env: KEEP_OLD_TREE=1 keeps the old worktree; CARGO_TARGET_DIR is shared by both builds;
# OLD_SERVER_BIN=<path> uses an already-built old server instead of building it.
# The test it drives is core/skwod-core/tests/upgrade_interop_live.rs (skipped without this).
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
old_rev="${1:-41b930d0c}"
repo="$(git -C "$here" rev-parse --show-toplevel)"
sub="$(git -C "$here" rev-parse --show-prefix)"; sub="${sub%/}"   # where this tree sits in its repository (empty at the top)
work="$(mktemp -d)"
old_tree="$work/old"
target="${CARGO_TARGET_DIR:-$work/target}"
cleanup() {
  local code=$?
  [[ -n "${server_pid:-}" ]] && kill "$server_pid" 2>/dev/null || true
  if [[ -z "${KEEP_OLD_TREE:-}" ]]; then git -C "$repo" worktree remove --force "$old_tree" >/dev/null 2>&1 || true; fi
  # Gigabytes of build output; kept (with the server's log) only after a failure, or when asked.
  if [[ $code -eq 0 && -z "${KEEP_OLD_TREE:-}" ]]; then rm -rf "$work"; fi
  return "$code"
}
trap cleanup EXIT

git -C "$repo" worktree add --no-checkout --detach "$old_tree" "$old_rev" >/dev/null 2>&1
git -C "$old_tree" sparse-checkout set "${sub:-.}" >/dev/null
git -C "$old_tree" checkout --quiet "$old_rev" 2>/dev/null
old_native="$old_tree${sub:+/$sub}"
# The same driver test, in the old build.
cp "$here/core/skwod-core/tests/upgrade_interop_live.rs" "$old_native/core/skwod-core/tests/"

echo "== building the old server ($old_rev) and both cores"
# (From inside each tree: its rust-toolchain.toml picks the compiler.)
if [[ -n "${OLD_SERVER_BIN:-}" ]]; then
  old_server="$OLD_SERVER_BIN"
else
  (cd "$old_native/server" && CARGO_TARGET_DIR="$target/server-old" cargo build --quiet --bin skwod)
  old_server="$target/server-old/debug/skwod"
fi
bin_for() {  # print the test binary of the core at $1
  (cd "$1/core" && CARGO_TARGET_DIR="$target/core" cargo test --quiet -p skwod-core --test upgrade_interop_live --no-run --message-format=json 2>/dev/null) \
    | sed -n 's/.*"executable":"\([^"]*upgrade_interop_live[^"]*\)".*/\1/p' | tail -1
}
old_bin="$(bin_for "$old_native")"
new_bin="$(bin_for "$here")"
[[ -x "$old_bin" && -x "$new_bin" ]] || { echo "could not build the test binaries"; exit 1; }

port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"
# No owner, no gate: SKWOD_OPEN_SIGNUP on a server older than build 72, SKWOD_DEV_NO_OWNER (debug
# builds) from then on. Each ignores the other.
SKWOD_OPEN_SIGNUP=1 SKWOD_DEV_NO_OWNER=1 SKWOD_NO_P2P=true SKWOD_BLOB_FREE_FLOOR_MB=0 \
  "$old_server" run --listen "127.0.0.1:$port" --admin-listen off --data "$work/data" >"$work/server.log" 2>&1 &
server_pid=$!
for _ in $(seq 1 600); do curl -sf "http://127.0.0.1:$port/health" >/dev/null && break; sleep 0.1; done

export SKWOD_INTEROP_DIR="$work/state" SKWOD_INTEROP_BASE="http://127.0.0.1:$port"
phase() {  # phase <old|new> <phase> <round>
  local bin; [[ $1 == old ]] && bin="$old_bin" || bin="$new_bin"
  echo "== $3: $2 on the $1 build"
  SKWOD_INTEROP_PHASE="$2" SKWOD_INTEROP_ROUND="$3" "$bin" --exact upgrade_interop_phase --nocapture 2>&1 | grep -E '^\[|panicked|test result|^  '
  return "${PIPESTATUS[0]}"
}
phase old setup setup
phase old round:a1,a2,b r0-all-old
phase new round:a2 r1-a2-upgraded
phase old round:a1,b r2-old-peers
phase new round:a2,b r3-b-upgraded
phase old round:a1 r4-a1-old
phase new round:a2,b r5-new
phase old round:a1 r6-a1-old
echo "== in-place upgrade interop: OK"
# The already-damaged state: on the old build Bob resets (a fresh identity) and writes; A1 shows
# "couldn't decrypt"; the new build opens A1's cache, the user accepts, and the row is read.
export SKWOD_INTEROP_DB="$work/data/skwod.db"
phase old damage damage-old
phase new heal heal-new
echo "== damaged state heals: OK"
