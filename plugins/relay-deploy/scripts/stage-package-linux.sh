#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/dist/package-linux"
BIN="$ROOT/plugin/bin/mobihop-relay-deploy"
test -x "$BIN" || { echo "missing $BIN; run build-linux.sh first" >&2; exit 1; }
rm -rf "$OUT"
mkdir -p "$OUT/bin" "$OUT/ui"
sed -e 's|^entrypoint = .*|entrypoint = "bin/mobihop-relay-deploy"|' \
    -e 's|^supported_os = .*|supported_os = ["linux"]|' \
    "$ROOT/plugin/mhop-plugin.toml" > "$OUT/mhop-plugin.toml"
install -m 0755 "$BIN" "$OUT/bin/mobihop-relay-deploy"
cp "$ROOT/plugin/ui/index.html" "$ROOT/plugin/ui/app.js" "$OUT/ui/"
grep -q '^supported_os = \["linux"\]' "$OUT/mhop-plugin.toml"
grep -q '^entrypoint = "bin/mobihop-relay-deploy"' "$OUT/mhop-plugin.toml"
echo "staged: $OUT"
find "$OUT" -maxdepth 2 -type f -printf '%P %s bytes\n' | sort
