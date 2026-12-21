#!/usr/bin/env bash
# Build the Linux native companion of remote-desktop and its dev-only probe.
# Staging into dist/package-linux is done by stage-package-linux.sh.
# Env: CARGO (default ~/.cargo/bin/cargo), CARGO_TARGET_DIR (default <root>/target)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CARGO="${CARGO:-$HOME/.cargo/bin/cargo}"
TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT}/target}"

cd "${ROOT}"
"$CARGO" build --release -p mobihop-rd-companion --bin mobihop-rd-host --bin mrd-probe
mkdir -p "${ROOT}/plugin/bin" "${ROOT}/dist/dev"
install -m 0755 "${TARGET_DIR}/release/mobihop-rd-host" "${ROOT}/plugin/bin/mobihop-rd-host"
install -m 0755 "${TARGET_DIR}/release/mrd-probe" "${ROOT}/dist/dev/mrd-probe"
echo "staged: ${ROOT}/plugin/bin/mobihop-rd-host"
sha256sum "${ROOT}/plugin/bin/mobihop-rd-host"
stat -c '%s bytes' "${ROOT}/plugin/bin/mobihop-rd-host"