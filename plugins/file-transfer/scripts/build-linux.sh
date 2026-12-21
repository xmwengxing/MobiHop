#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CARGO="${CARGO:-$HOME/.cargo/bin/cargo}"
TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT}/companion/target}"
cd "$ROOT/companion"
"$CARGO" build --release --target-dir "$TARGET_DIR"
mkdir -p "$ROOT/plugin/bin"
install -m 0755 "$TARGET_DIR/release/mobihop-transfer" "$ROOT/plugin/bin/mobihop-transfer"
echo "staged: $ROOT/plugin/bin/mobihop-transfer"
sha256sum "$ROOT/plugin/bin/mobihop-transfer"
stat -c '%s bytes' "$ROOT/plugin/bin/mobihop-transfer"