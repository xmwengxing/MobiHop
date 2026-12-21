#!/usr/bin/env bash
# Build the macOS native companion of relay-deploy (universal x86_64 + arm64 by default).
# Build-time esbuild requirement (CF Worker bundle): set ESBUILD_BINARY or have esbuild on PATH.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/companion"
CARGO="${CARGO:-$HOME/.cargo/bin/cargo}"
TARGETS="${MHOP_MACOS_TARGETS:-x86_64-apple-darwin aarch64-apple-darwin}"

built=()
for t in $TARGETS; do
  "$CARGO" build --release --target "$t"
  built+=("target/$t/release/mobihop-relay-deploy")
done

mkdir -p "$ROOT/plugin/bin"
OUT="$ROOT/plugin/bin/mobihop-relay-deploy"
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