#!/usr/bin/env bash
# Keeps deploy/unraid/skwod.xml complete: fails when the server reads a SKWOD_* setting that the
# Unraid template does not offer. Hosts were adding settings by hand (the upload limit) because
# the template had fallen behind the server.
#
#   deploy/check-unraid-template.sh            check this checkout
#   deploy/check-unraid-template.sh --list     print the three lists and exit
#
# What is compared:
#   read      every SKWOD_[A-Z0-9_]+ name that appears in server/src/**/*.rs. Names, not
#             `env::var(` calls: most settings are read through clap's `env =` or a helper.
#   template  every <Config ... Target="SKWOD_..."> of the template.
#   internal  the allowlist below: names the server knows that must NOT be a template field.
#
# It fails when
#   - a name is read but is neither in the template nor in the allowlist (add a Config entry, with
#     a row in docs/UNRAID.md, or allowlist it here with the reason);
#   - the template or the allowlist names something the server no longer reads (stale);
#   - a name is both in the template and in the allowlist;
#   - a template field is missing from docs/UNRAID.md;
#   - a Config entry lacks one of the attributes Unraid's form uses, or a secret is not masked
#     or carries a default.
# No network, no build. Bash 3.2 (macOS) and later.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="${SKWOD_CHECK_ROOT:-$HERE/..}"
TEMPLATE="$ROOT/deploy/unraid/skwod.xml"
GUIDE="$ROOT/docs/UNRAID.md"
SRC="$ROOT/server/src"

# name<space>why it is not a template field. One per line.
INTERNAL="
SKWOD_DATA fixed by the image (/data); the template's Data path decides where that is on the array
SKWOD_LISTEN fixed by the image (0.0.0.0:3000 inside the container); the API port is not published by the template
SKWOD_IMAGE read by skwod init only, which writes a Compose bundle; Unraid's Repository field is the image
SKWOD_ADMIN_PORT read by skwod init only, to print the admin page's address for its Compose bundle; Unraid's Admin page field sets the port
SKWOD_DEFAULT_PUSH_GATEWAY build-time (option_env! at compile time, a Dockerfile build argument); no effect at run time
SKWOD_DEV_INSECURE_PUSH_GATEWAY debug builds only; a release build cannot turn it on
SKWOD_DEV_NO_OWNER debug builds only (the live tests' server without an owner); a release build cannot turn it on
SKWOD_OPEN_SIGNUP not for a home server: once the owner has signed up, anyone who reaches the server could make an account without an invite
SKWOD_LIVEKIT_BIN path of the call server binary; the image ships it next to the server
SKWOD_LIVEKIT_BIND_IP test hook for a single-machine call test
SKWOD_LOCAL_PROOF_SECRET secret handed over by the desktop apps that supervise the server; never in a container
SKWOD_BACKUP_PASSPHRASE secret for skwod backup and restore, passed per command with docker exec -e; never stored in a template
SKWOD_BACKUP_OWNER_LOGIN secret for skwod backup (the Mac app); never stored in a template
SKWOD_TEST_POSTGRES tests only
SKWOD_PQ_REQUIRED post-quantum cutover switch: refuses apps older than build 77, so it stays off until the cutover is announced (docs/SECURITY.md)
SKWOD_PQ_SEAL_REQUIRED post-quantum cutover switch for mailbox seals: refuses older apps' mail, so it stays off until the cutover is announced (docs/SECURITY.md)
SKWOD_X placeholder in a comment, not a setting
"

fails=0
bad() { echo "  ✗ $1" >&2; fails=$((fails + 1)); }

for f in "$TEMPLATE" "$GUIDE"; do
  [ -f "$f" ] || { echo "✗ missing $f" >&2; exit 2; }
done
[ -d "$SRC" ] || { echo "✗ missing $SRC" >&2; exit 2; }

read_names="$(grep -rhoE 'SKWOD_[A-Z0-9_]+' "$SRC" --include='*.rs' | sort -u)"
template_names="$(grep -oE 'Target="SKWOD_[A-Z0-9_]+"' "$TEMPLATE" | sed -E 's/^Target="(.*)"$/\1/' | sort)"
internal_names="$(printf '%s\n' "$INTERNAL" | sed -nE 's/^(SKWOD_[A-Z0-9_]+) .+$/\1/p' | sort)"

if [ "${1:-}" = "--list" ]; then
  printf 'read by the server:\n%s\n\nin the template:\n%s\n\ninternal (allowlist):\n%s\n' "$read_names" "$template_names" "$internal_names"
  exit 0
fi

[ -n "$read_names" ] || bad "found no SKWOD_* name in $SRC (did the sources move?)"
has() { printf '%s\n' "$1" | grep -qx -- "$2"; }

# Every allowlist line has a name and a reason.
while IFS= read -r line; do
  [ -n "$line" ] || continue
  printf '%s\n' "$line" | grep -Eq '^SKWOD_[A-Z0-9_]+ .+$' || bad "allowlist line without a reason: $line"
done <<LINES
$INTERNAL
LINES

dups="$(printf '%s\n%s\n' "$template_names" "$internal_names" | sed '/^$/d' | sort | uniq -d)"
for n in $dups; do bad "$n is listed twice (twice in the template, or in the template and the allowlist)"; done

for n in $read_names; do
  has "$template_names" "$n" || has "$internal_names" "$n" || bad "the server reads $n, but deploy/unraid/skwod.xml has no field for it (add a Config entry and a row in docs/UNRAID.md, or allowlist it in deploy/check-unraid-template.sh with the reason)"
done
for n in $template_names; do
  has "$read_names" "$n" || bad "the template sets $n, which the server no longer reads (stale: remove or rename the Config entry)"
  grep -qF -- "\`$n\`" "$GUIDE" || bad "docs/UNRAID.md does not mention \`$n\` (add it to the settings tables)"
done
for n in $internal_names; do
  has "$read_names" "$n" || bad "the allowlist names $n, which the server no longer reads (remove it from deploy/check-unraid-template.sh)"
done

# Shape of the entries. One Config per line (the other checks in deploy/ rely on that too).
total="$(grep -c '<Config ' "$TEMPLATE" || true)"
whole="$(grep -cE '^  <Config .*(/>|</Config>)$' "$TEMPLATE" || true)"
[ "$total" = "$whole" ] || bad "every <Config> must be on one line of its own ($whole of $total are)"
while IFS= read -r line; do
  name="$(printf '%s\n' "$line" | sed -nE 's/.* Name="([^"]*)".*/\1/p')"
  for attr in Name Target Default Mode Description Type Display Required Mask; do
    printf '%s\n' "$line" | grep -q " $attr=\"" || bad "Config '$name' has no $attr attribute"
  done
  printf '%s\n' "$line" | grep -Eq ' Type="(Variable|Port|Path)"' || bad "Config '$name': Type must be Variable, Port or Path"
  printf '%s\n' "$line" | grep -Eq ' Display="(always|advanced)"' || bad "Config '$name': Display must be always or advanced"
  printf '%s\n' "$line" | grep -Eq ' Description="[^"]{20,}"' || bad "Config '$name' needs a real Description"
  if printf '%s\n' "$line" | grep -Eq ' Target="[A-Z0-9_]*(PASSWORD|PASSPHRASE|SECRET|TOKEN|KEY)[A-Z0-9_]*"'; then
    printf '%s\n' "$line" | grep -q ' Mask="true"' || bad "Config '$name' holds a secret and must have Mask=\"true\""
    printf '%s\n' "$line" | grep -Eq ' Default="".*/>$' || bad "Config '$name' holds a secret: its Default and value must be empty"
  fi
done <<LINES
$(grep '<Config ' "$TEMPLATE")
LINES

if [ "$fails" != "0" ]; then echo "✗ $fails Unraid template check(s) failed" >&2; exit 1; fi
echo "✓ Unraid template lists every setting the server reads ($(printf '%s\n' "$template_names" | grep -c .) fields, $(printf '%s\n' "$internal_names" | grep -c .) internal)"
