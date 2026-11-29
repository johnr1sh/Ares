#!/usr/bin/env bash
# Package exactly one provisioned peer identity for import by the ARES Android app.
set -euo pipefail
umask 077

if [[ "$#" -ne 3 ]]; then
  echo "usage: $0 <a|b> <provisioning-directory> <output.zip>" >&2
  exit 2
fi

ROLE="$1"
ROOT="$2"
OUTPUT="$3"

case "$ROLE" in
  a|b) ;;
  *) echo "peer role must be a or b" >&2; exit 2 ;;
esac

command -v zip >/dev/null 2>&1 || {
  echo "zip is required to package Android peer credentials" >&2
  exit 1
}

PEER_DIR="$ROOT/$ROLE"
for file in ca.der "$ROLE.der" "$ROLE-key.der" peer.pin session.id session.key nonce.state; do
  test -f "$PEER_DIR/$file" || {
    echo "missing provisioned credential: $PEER_DIR/$file" >&2
    exit 1
  }
done

OUT_DIR="$(dirname "$OUTPUT")"
OUT_NAME="$(basename "$OUTPUT")"
mkdir -p "$OUT_DIR"
OUT_DIR_ABS="$(cd "$OUT_DIR" && pwd)"
OUTPUT_ABS="$OUT_DIR_ABS/$OUT_NAME"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

for file in ca.der "$ROLE.der" "$ROLE-key.der" peer.pin session.id session.key nonce.state; do
  cp "$PEER_DIR/$file" "$TMP/$file"
done
printf '%s\n' "$ROLE" > "$TMP/peer.role"
chmod 600 "$TMP"/*

(
  cd "$TMP"
  zip -q -X "$OUTPUT_ABS" ca.der "$ROLE.der" "$ROLE-key.der" peer.pin session.id session.key nonce.state peer.role
)
chmod 600 "$OUTPUT_ABS"
echo "Created role-$ROLE Android credential bundle: $OUTPUT_ABS"
echo "Treat this ZIP as a private key: deliver it only to the matching peer device."
