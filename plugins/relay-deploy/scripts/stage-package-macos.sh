#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/dist/package-macos"
BIN="$ROOT/plugin/bin/mobihop-relay-deploy"
test -x "$BIN" || { echo "missing $BIN; run build-macos.sh first" >&2; exit 1; }
rm -rf "$OUT"
mkdir -p "$OUT/bin" "$OUT/ui"
sed -e 's|^entrypoint = .*|entrypoint = "bin/mobihop-relay-deploy"|' \
    -e 's|^supported_os = .*|supported_os = ["macos"]|' \
    "$ROOT/plugin/mhop-plugin.toml" > "$OUT/mhop-plugin.toml"
install -m 0755 "$BIN" "$OUT/bin/mobihop-relay-deploy"
# 复制整个 ui 目录（包含 index.html / app.js / logic.js / style.css，随包分发纯逻辑与样式）
cp -R "$ROOT/plugin/ui/." "$OUT/ui/"
test -f "$OUT/ui/index.html" && test -f "$OUT/ui/app.js" && test -f "$OUT/ui/logic.js" && test -f "$OUT/ui/style.css" || { echo "missing ui assets in $OUT/ui" >&2; exit 1; }
grep -q '^supported_os = \["macos"\]' "$OUT/mhop-plugin.toml"
grep -q '^entrypoint = "bin/mobihop-relay-deploy"' "$OUT/mhop-plugin.toml"
echo "staged: $OUT"
find "$OUT" -maxdepth 2 -type f -exec stat -f '%N %z bytes' {} \; | sed "s|^$OUT/||" | sort