#!/bin/sh
# 构建群晖 DSM 7.x 安装包（tar.gz，root 安装脚本）——最小构建（CLI-only）的 mobihop。
#
# 用法（仓库根目录，WSL/Linux）：
#   tools/build-dsm-installer.sh --arch armv7|amd64|arm64 --bin <mobihop 二进制> \
#       [--version 0.2.0] [--out-dir dist/installers]
#
# 说明：
#   --arch   目标架构，只用于产物命名与 README 说明：
#              armv7 → armv7 DSM device（armada38x）等 32 位 ARM
#              amd64 → x86_64 DSM 7.x
#              arm64 → 64 位 ARM（需确认 DSM armv8 平台用户态位数）
#   --bin    用 tools/build-linux-cli.sh --arch <同架构> 产出的最小构建二进制（glibc ≤ 2.28）
#
# 产物：<out-dir>/MobiHop-<version>-dsm-<arch>.tar.gz
#   MobiHop-<version>-dsm-<arch>/
#     install.sh  uninstall.sh  README.txt  LICENSE
#     bin/mobihop
#     conf/node.toml.default   （@PREFIX@ 占位，install.sh 替换为安装前缀）
#
# 为什么不是 SPK：DSM 7 不允许未签名第三方套件以 root 运行，而 MobiHop 需要 root
# 创建 TUN/路由/iptables；因此这里直接生成可解压安装的 tar.gz 包。
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
ARCH=""
BIN=""
VERSION=""
OUT_DIR="$ROOT/dist/installers"

while [ $# -gt 0 ]; do
  case "$1" in
    --arch) ARCH=${2:?--arch 需要参数}; shift 2 ;;
    --bin) BIN=${2:?--bin 需要参数}; shift 2 ;;
    --version) VERSION=${2:?--version 需要参数}; shift 2 ;;
    --out-dir) OUT_DIR=${2:?--out-dir 需要参数}; shift 2 ;;
    -h|--help) sed -n '2,26p' "$0"; exit 0 ;;
    *) echo "未知参数: $1" >&2; exit 2 ;;
  esac
done

[ -n "$ARCH" ] || { echo "缺少 --arch armv7|amd64|arm64" >&2; exit 2; }
[ -n "$BIN" ] || { echo "缺少 --bin <mobihop 二进制>" >&2; exit 2; }
[ -f "$BIN" ] || { echo "缺少二进制: $BIN" >&2; exit 1; }
[ -n "$VERSION" ] || VERSION=$(grep -m1 '^version = ' "$ROOT/Cargo.toml" | sed 's/.*"\(.*\)".*/\1/' | tr -d '\r')
case "$ARCH" in
  armv7|amd64|arm64) ;;
  *) echo "--arch 支持 armv7 | amd64 | arm64" >&2; exit 2 ;;
esac

TEMPLATE_DIR="$ROOT/packaging/dsm"
STAGE=$(mktemp -d "${TMPDIR:-/tmp}/mobihop-dsm.XXXXXX")
trap 'rm -rf "$STAGE"' EXIT
NAME="MobiHop-${VERSION}-dsm-${ARCH}"
PKG="$STAGE/$NAME"
mkdir -p "$PKG/bin" "$PKG/conf"

cp "$BIN" "$PKG/bin/mobihop"
chmod 0755 "$PKG/bin/mobihop"
cp "$TEMPLATE_DIR/conf/node.toml.default" "$PKG/conf/node.toml.default"
chmod 0644 "$PKG/conf/node.toml.default"
cp "$TEMPLATE_DIR/installer/install.sh" "$PKG/install.sh"
cp "$TEMPLATE_DIR/installer/uninstall.sh" "$PKG/uninstall.sh"
chmod 0755 "$PKG/install.sh" "$PKG/uninstall.sh"
sed -e "s/@VERSION@/${VERSION}/g" -e "s/@ARCH@/${ARCH}/g" \
    "$TEMPLATE_DIR/installer/README.txt.in" >"$PKG/README.txt"
chmod 0644 "$PKG/README.txt"
[ -f "$ROOT/LICENSE" ] && cp "$ROOT/LICENSE" "$PKG/LICENSE"

# Windows 工作区检出的脚本可能带 CRLF：DSM 的 sh 不认 \r
for f in "$PKG/install.sh" "$PKG/uninstall.sh" "$PKG/conf/node.toml.default" "$PKG/README.txt"; do
  sed -i 's/\r$//' "$f"
done

mkdir -p "$OUT_DIR"
OUT="$OUT_DIR/${NAME}.tar.gz"
rm -f "$OUT"
tar -C "$STAGE" --owner=0 --group=0 --numeric-owner -czf "$OUT" "$NAME"

echo "== dsm installer: $OUT"
ls -l "$OUT"
echo "== contents =="
tar -tzvf "$OUT"
echo "== sha256 =="
sha256sum "$OUT"