#!/usr/bin/env bash
# Build the macOS native companion of remote-desktop and stage an independent macOS package.
# Universal x86_64 + arm64 by default. Also builds the dev-only probe into dist/dev/mrd-probe.
# Env:
#   CARGO               cargo binary (default: $HOME/.cargo/bin/cargo)
#   MHOP_MACOS_TARGETS  space separated rust targets (default: "x86_64-apple-darwin aarch64-apple-darwin")
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STAGE="${ROOT}/dist/package-macos"
CARGO="${CARGO:-$HOME/.cargo/bin/cargo}"
TARGETS="${MHOP_MACOS_TARGETS:-x86_64-apple-darwin aarch64-apple-darwin}"

cd "${ROOT}"
hosts=()
probes=()
for t in $TARGETS; do
  "$CARGO" build --release --target "$t" -p mobihop-rd-companion --bin mobihop-rd-host --bin mrd-probe
  hosts+=("${ROOT}/target/$t/release/mobihop-rd-host")
  probes+=("${ROOT}/target/$t/release/mrd-probe")
done

rm -rf "${STAGE}" "${ROOT}/dist/dev"
mkdir -p "${STAGE}/bin" "${ROOT}/dist/dev"
if [ "${#hosts[@]}" -eq 1 ]; then
  install -m 0755 "${hosts[0]}" "${STAGE}/bin/mobihop-rd-host"
  install -m 0755 "${probes[0]}" "${ROOT}/dist/dev/mrd-probe"
else
  lipo -create "${hosts[@]}" -output "${STAGE}/bin/mobihop-rd-host"
  lipo -create "${probes[@]}" -output "${ROOT}/dist/dev/mrd-probe"
  chmod 0755 "${STAGE}/bin/mobihop-rd-host" "${ROOT}/dist/dev/mrd-probe"
fi
cp -r "${ROOT}/plugin/ui" "${STAGE}/ui"

# Generate macOS-specific manifest (entrypoint without .exe, supported_os = ["macos"]).
sed \
  -e 's/supported_os = \["windows"\]/supported_os = ["macos"]/' \
  -e 's|entrypoint = "bin/mobihop-rd-host.exe"|entrypoint = "bin/mobihop-rd-host"|' \
  "${ROOT}/plugin/mhop-plugin.toml" > "${STAGE}/mhop-plugin.toml"
grep -q '^supported_os = \["macos"\]' "${STAGE}/mhop-plugin.toml"
grep -q '^entrypoint = "bin/mobihop-rd-host"' "${STAGE}/mhop-plugin.toml"

lipo -info "${STAGE}/bin/mobihop-rd-host"
if command -v codesign >/dev/null 2>&1; then
  # Apple Silicon requires at least an ad-hoc signature before executing Mach-O binaries.
  codesign --force --sign "${MHOP_MACOS_SIGN_IDENTITY:--}" "${STAGE}/bin/mobihop-rd-host"
  codesign --force --sign "${MHOP_MACOS_SIGN_IDENTITY:--}" "${ROOT}/dist/dev/mrd-probe"
fi
ls -lh "${STAGE}/mhop-plugin.toml" "${STAGE}/bin/mobihop-rd-host" "${ROOT}/dist/dev/mrd-probe"
echo "install with: mobihop plugin install \"${STAGE}\" --data-dir <node-data-dir>"