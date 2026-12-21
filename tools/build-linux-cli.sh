#!/bin/bash
# 构建 Linux CLI-only（最小构建）的 `mobihop` 单二进制，glibc 天花板固定 2.28。
#
# 用法（仓库根目录，WSL/Linux）：
#   tools/build-linux-cli.sh --arch armv7|arm64|amd64 [--out <文件>] [--full] [--target-dir <目录>]
#
# 选项：
#   --arch        目标架构（必填）：armv7 → armv7-unknown-linux-gnueabihf（cortex_a9+neon）
#                                  arm64 → aarch64-unknown-linux-gnu
#                                  amd64 → x86_64-unknown-linux-gnu
#   --out         把产物复制到该路径（缺省只留在 cargo 的 target 目录）
#   --full        完整构建（带 agent/host）；缺省为最小构建（--no-default-features）
#   --target-dir  传给 cargo 的 CARGO_TARGET_DIR（缺省沿用环境变量或仓库 target/）
#
# 前置：
#   1) WSL/Linux 本机有 cargo + 已安装对应 rust target
#      （armv7-unknown-linux-gnueabihf / aarch64-unknown-linux-gnu / x86_64-unknown-linux-gnu）；
#   2) 有 zig：优先 `python3 -m ziglang`（P1 已实测 0.17.1），否则 PATH 里的 `zig`；
#      可用 MHOP_ZIG_CMD 显式指定；
#   3) 归档器用系统 `ar`（GNU ar 与目标架构无关；有对应交叉 binutils 时优先用它）。
#
# 产物：<target-dir>/<rust-target>/release/mobihop（或 --out 指定路径）
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
ARCH=""
OUT=""
FULL=0
TARGET_DIR=${CARGO_TARGET_DIR:-}
GLIBC_CEIL=${MHOP_GLIBC_CEIL:-2.28}

while [ $# -gt 0 ]; do
  case "$1" in
    --arch) ARCH=${2:?--arch 需要参数}; shift 2 ;;
    --out) OUT=${2:?--out 需要参数}; shift 2 ;;
    --full) FULL=1; shift ;;
    --target-dir) TARGET_DIR=${2:?--target-dir 需要参数}; shift 2 ;;
    -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
    *) echo "未知参数: $1" >&2; exit 2 ;;
  esac
done

case "$ARCH" in
  armv7)
    RUST_TARGET=armv7-unknown-linux-gnueabihf
    ZIG_TARGET="arm-linux-gnueabihf.$GLIBC_CEIL"
    ZIG_CPU="cortex_a9+neon"
    AR_TOOL=arm-linux-gnueabihf-ar
    OBJDUMP=arm-linux-gnueabihf-objdump
    ;;
  arm64)
    RUST_TARGET=aarch64-unknown-linux-gnu
    ZIG_TARGET="aarch64-linux-gnu.$GLIBC_CEIL"
    ZIG_CPU=""
    AR_TOOL=aarch64-linux-gnu-ar
    OBJDUMP=aarch64-linux-gnu-objdump
    ;;
  amd64)
    RUST_TARGET=x86_64-unknown-linux-gnu
    ZIG_TARGET="x86_64-linux-gnu.$GLIBC_CEIL"
    ZIG_CPU=""
    AR_TOOL=ar
    OBJDUMP=objdump
    ;;
  *) echo "--arch 只支持 armv7 | arm64 | amd64（收到: ${ARCH:-空}）" >&2; exit 2 ;;
esac

# 保留既有 PATH（容器里的 rustup 位于 /usr/local/cargo/bin 等非 ~/.cargo 路径）。
export PATH="$HOME/.cargo/bin:/usr/local/cargo/bin:$HOME/.local/bin:${PATH:-/usr/local/bin:/usr/bin:/bin}"
command -v cargo >/dev/null || { echo "cargo not found (请先安装 rustup / 设置 PATH)" >&2; exit 1; }
if ! rustup target list --installed 2>/dev/null | grep -qx "$RUST_TARGET"; then
  echo "缺少 Rust target: $RUST_TARGET（先执行: rustup target add $RUST_TARGET）" >&2
  exit 1
fi

if [ -z "${MHOP_ZIG_CMD:-}" ]; then
  if python3 -c 'import ziglang' >/dev/null 2>&1; then
    MHOP_ZIG_CMD="python3 -m ziglang"
  elif command -v zig >/dev/null 2>&1; then
    MHOP_ZIG_CMD=zig
  else
    echo "找不到 zig（需要 python3 -m ziglang 或 PATH 中的 zig）" >&2
    exit 1
  fi
fi
export MHOP_ZIG_TARGET="$ZIG_TARGET" MHOP_ZIG_CPU="$ZIG_CPU" MHOP_ZIG_CMD

WRAP="$ROOT/tools/zigcc.sh"
chmod +x "$WRAP"
if [ -z "$AR_TOOL" ] || ! command -v "$AR_TOOL" >/dev/null 2>&1; then
  AR_TOOL=$(command -v ar || true)
fi
[ -n "$AR_TOOL" ] || { echo "找不到 ar 归档器" >&2; exit 1; }

TRIPLE_LOWER=$(printf '%s' "$RUST_TARGET" | tr '-' '_')
TRIPLE_UPPER=$(printf '%s' "$RUST_TARGET" | tr '[:lower:]-' '[:upper:]_')
export "CC_${TRIPLE_LOWER}=$WRAP"
export "AR_${TRIPLE_LOWER}=$AR_TOOL"
export "CARGO_TARGET_${TRIPLE_UPPER}_LINKER=$WRAP"

if [ -n "$TARGET_DIR" ]; then
  export CARGO_TARGET_DIR="$TARGET_DIR"
fi

FEATURES=(--no-default-features)
if [ "$FULL" = 1 ]; then FEATURES=(); fi

echo "== build: arch=$ARCH target=$RUST_TARGET zig-target=$ZIG_TARGET cpu=${ZIG_CPU:-default} glibc<=$GLIBC_CEIL full=$FULL"
( cd "$ROOT" && cargo build --release -p mobihop-cli "${FEATURES[@]}" --target "$RUST_TARGET" )

ACTUAL_DIR=${CARGO_TARGET_DIR:-"$ROOT/target"}
BIN="$ACTUAL_DIR/$RUST_TARGET/release/mobihop"
[ -f "$BIN" ] || { echo "缺少构建产物 $BIN" >&2; exit 1; }

if [ -n "$OUT" ]; then
  mkdir -p "$(dirname "$OUT")"
  cp "$BIN" "$OUT"
  BIN="$OUT"
fi

echo "== artifact: $BIN"
ls -l "$BIN"
if command -v file >/dev/null 2>&1; then file "$BIN" || true; fi
if command -v "$OBJDUMP" >/dev/null 2>&1; then
  MAX_GLIBC=$("$OBJDUMP" -T "$BIN" 2>/dev/null | grep -o 'GLIBC_[0-9.]*' | sort -uV | tail -1 || true)
  echo "== max GLIBC symbol: ${MAX_GLIBC:-<none>}"
fi
sha256sum "$BIN"