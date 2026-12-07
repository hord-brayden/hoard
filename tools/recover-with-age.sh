#!/bin/sh
# Plan Z: open a .hoard vault with nothing but the open-source age tool and your Emergency Kit code.
# Works even if the Hoard website no longer exists. Needs: age 1.3 or newer (https://age-encryption.org),
# and jq or python3 to read the file.
#
#   ./recover-with-age.sh vault.hoard > my-vault.json
#
# age asks for a passphrase: type your Emergency Kit code EXACTLY as printed: capital letters, with the dashes
# (for example ABCDE-12345-...). Unlike the Hoard website, age doesn't forgive lowercase, spaces or O-for-0.
#
# The output is your whole vault UNENCRYPTED (JSON). Use it to move your data, then delete it and empty the trash.
set -eu
[ $# -eq 1 ] && [ -f "$1" ] || { echo "usage: $0 vault.hoard > my-vault.json" >&2; exit 2; }
command -v age >/dev/null || { echo "Install age first: https://age-encryption.org (macOS: brew install age)" >&2; exit 1; }
field() { # field <jq path> <python expression>
  if command -v jq >/dev/null; then jq -er "$1" "$FILE"
  else python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print($2)" "$FILE"; fi
}
FILE=$1
umask 077
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM
field '.recovery.wrapped' 'd["recovery"]["wrapped"]' | base64 -d > "$TMP/kit.age" || { echo "This file has no Emergency Kit entry." >&2; exit 1; }
field '.data' 'd["data"]' | base64 -d > "$TMP/data.age"
echo "Type your Emergency Kit code exactly as printed (capitals, with dashes):" >&2
age -d -o "$TMP/vault-key" "$TMP/kit.age"
age -d -i "$TMP/vault-key" "$TMP/data.age"
