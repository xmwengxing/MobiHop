#!/bin/bash
# Linux armhf 安装包（树莓派 / NAS 等 32 位 ARM 设备）——仅 CLI（无桌面端 / 无内置插件）。
#
# 前置：
#   1) 本机有 cargo 与 mobihop-bundle（脚本会用 mobihop-bundle 生成干净的 CLI-only deb 树）；
#   2) 提供 armv7 的 mobihop 二进制（zig 交叉编译，glibc 天花板 2.28，见 docs/ROADMAP.md §40）。
#
# 用法（仓库根目录，WSL/Linux）：
#   ./tools/build-armhf-deb.sh <armv7 mobihop 二进制路径> [版本号]
# 产物：dist/installers/MobiHop-<ver>-linux-armhf.deb
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${1:?"用法: tools/build-armhf-deb.sh <armv7 mobihop 二进制> [版本号]"}
VER=${2:-$(grep -m1 '^version = ' "$ROOT/Cargo.toml" | sed 's/.*"\(.*\)".*/\1/' | tr -d '\r')}
OUT="$ROOT/dist/installers/MobiHop-$VER-linux-armhf.deb"

[ -f "$BIN" ] || { echo "缺少二进制 $BIN"; exit 1; }

export PATH="$HOME/.cargo/bin:$PATH"
CARGO="${CARGO:-$(command -v cargo || true)}"
[ -n "$CARGO" ] || { echo "cargo not found; install rustup or set CARGO" >&2; exit 1; }

NATIVE=$(mktemp -d "${TMPDIR:-/tmp}/mobihop-armhf.XXXXXX")
TREE_OUT=$(mktemp -d "${TMPDIR:-/tmp}/mobihop-armhf-tree.XXXXXX")
trap 'rm -rf "$NATIVE" "$TREE_OUT"' EXIT

# 生成 CLI-only 的 deb 树（不带 --desktop-bin / --plugins-dir，与完整版树分离）。
(
  cd "$ROOT"
  "$CARGO" run -q -p mobihop-bundle -- \
    --target linux --version "$VER" --out "$TREE_OUT" --docs "$ROOT"
)
TREE="$TREE_OUT/MobiHop-$VER-linux"
[ -d "$TREE" ] || { echo "缺少 deb 树 $TREE"; exit 1; }
cp -R "$TREE/." "$NATIVE/"

# 架构与 libc 下限都按 armv7 实际构建回填：zig 交叉编译时 glibc 天花板是 2.28，
# 写成 amd64 的 2.31/2.39 会让旧设备装不上或装上跑不起来。
sed -i "s/^Architecture: .*/Architecture: armhf/" "$NATIVE/DEBIAN/control"
sed -i "s/^Depends: .*/Depends: libc6 (>= 2.28)/" "$NATIVE/DEBIAN/control"
cp "$BIN" "$NATIVE/usr/bin/mobihop"

chmod 0755 "$NATIVE" "$NATIVE/DEBIAN" "$NATIVE/DEBIAN/postinst" "$NATIVE/DEBIAN/prerm" "$NATIVE/DEBIAN/postrm"
chmod 0755 "$NATIVE/usr/bin/mobihop"
find "$NATIVE" -type d -exec chmod 0755 {} +
find "$NATIVE" -type f -exec chmod 0644 {} +
chmod 0755 "$NATIVE/DEBIAN/postinst" "$NATIVE/DEBIAN/prerm" "$NATIVE/DEBIAN/postrm" "$NATIVE/usr/bin/mobihop"

mkdir -p "$ROOT/dist/installers"
dpkg-deb --build --root-owner-group "$NATIVE" "$OUT" >/dev/null
echo "--- control ---"
dpkg-deb --field "$OUT" Package Version Architecture Depends
echo "--- files ---"
dpkg-deb --contents "$OUT" | awk 'NR<=12'
echo "--- artifact ---"
ls -l "$OUT"
sha256sum "$OUT"