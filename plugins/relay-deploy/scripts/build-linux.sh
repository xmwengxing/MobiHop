#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CARGO="${CARGO:-$HOME/.cargo/bin/cargo}"
TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT}/companion/target}"
cd "$ROOT/companion"
"$CARGO" build --release --target-dir "$TARGET_DIR"
mkdir -p "$ROOT/plugin/bin"
install -m 0755 "$TARGET_DIR/release/mobihop-relay-deploy" "$ROOT/plugin/bin/mobihop-relay-deploy"
echo "staged: $ROOT/plugin/bin/mobihop-relay-deploy"
sha256sum "$ROOT/plugin/bin/mobihop-relay-deploy"
stat -c '%s bytes' "$ROOT/plugin/bin/mobihop-relay-deploy"