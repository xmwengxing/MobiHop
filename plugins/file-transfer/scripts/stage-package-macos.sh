#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REPO_ROOT="$(cd "$ROOT/../.." && pwd)"
OUT="$ROOT/dist/package-macos"
BIN="$ROOT/plugin/bin/mobihop-transfer"
test -x "$BIN" || { echo "missing $BIN; run build-macos.sh first" >&2; exit 1; }
rm -rf "$OUT"
mkdir -p "$OUT/bin" "$OUT/ui"
bash "$REPO_ROOT/tools/render-plugin-manifest.sh" "$ROOT" macos "$OUT/mhop-plugin.toml"
install -m 0755 "$BIN" "$OUT/bin/mobihop-transfer"
cp "$ROOT/plugin/ui/index.html" "$ROOT/plugin/ui/app.js" "$OUT/ui/"
grep -q '^supported_os = \["macos"\]' "$OUT/mhop-plugin.toml"
grep -q '^entrypoint = "bin/mobihop-transfer"' "$OUT/mhop-plugin.toml"
echo "staged: $OUT"
find "$OUT" -maxdepth 2 -type f -exec stat -f '%N %z bytes' {} \; | sed "s|^$OUT/||" | sort