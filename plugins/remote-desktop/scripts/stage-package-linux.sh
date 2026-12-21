#!/usr/bin/env bash
# Stage an independent Linux plugin directory package for remote-desktop
# (bin/mobihop-rd-host + ui + linux manifest; entrypoint without .exe).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${ROOT}/dist/package-linux"
BIN="${ROOT}/plugin/bin/mobihop-rd-host"
test -x "${BIN}" || { echo "missing ${BIN}; run build-linux.sh first" >&2; exit 1; }
rm -rf "${OUT}"
mkdir -p "${OUT}/bin"
install -m 0755 "${BIN}" "${OUT}/bin/mobihop-rd-host"
cp -r "${ROOT}/plugin/ui" "${OUT}/ui"
sed \
  -e 's/supported_os = \["windows"\]/supported_os = ["linux"]/' \
  -e 's|entrypoint = "bin/mobihop-rd-host.exe"|entrypoint = "bin/mobihop-rd-host"|' \
  "${ROOT}/plugin/mhop-plugin.toml" > "${OUT}/mhop-plugin.toml"
grep -q '^supported_os = \["linux"\]' "${OUT}/mhop-plugin.toml"
grep -q '^entrypoint = "bin/mobihop-rd-host"' "${OUT}/mhop-plugin.toml"
echo "staged: ${OUT}"
find "${OUT}" -maxdepth 2 -type f -printf '%P %s bytes\n' | sort