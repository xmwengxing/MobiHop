#!/usr/bin/env bash
# Build the macOS native companion of file-transfer (universal x86_64 + arm64 by default).
# Env:
#   CARGO            cargo binary (default: $HOME/.cargo/bin/cargo)
#   MHOP_MACOS_TARGETS  space separated rust targets (default: "x86_64-apple-darwin aarch64-apple-darwin")
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/companion"
CARGO="${CARGO:-$HOME/.cargo/bin/cargo}"
TARGETS="${MHOP_MACOS_TARGETS:-x86_64-apple-darwin aarch64-apple-darwin}"

built=()
for t in $TARGETS; do
  "$CARGO" build --release --target "$t"
  built+=("target/$t/release/mobihop-transfer")
done

mkdir -p "$ROOT/plugin/bin"
OUT="$ROOT/plugin/bin/mobihop-transfer"
if [ "${#built[@]}" -eq 1 ]; then
  install -m 0755 "${built[0]}" "$OUT"
else
  lipo -create "${built[@]}" -output "$OUT"
  chmod 0755 "$OUT"
fi
echo "staged: $OUT"
lipo -info "$OUT"
shasum -a 256 "$OUT"
stat -f '%z bytes' "$OUT"