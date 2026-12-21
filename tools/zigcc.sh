#!/bin/bash
# zig cc 通用包装器：把 cc-rs / rustc 传入的 `--target=...` / `-target ...` 过滤掉，
# 改用固定的「zig 目标三元组 + glibc 天花板」（由 tools/build-linux-cli.sh 导出）。
#
# 环境变量：
#   MHOP_ZIG_TARGET  必填，例如 arm-linux-gnueabihf.2.28 / aarch64-linux-gnu.2.28 / x86_64-linux-gnu.2.28
#   MHOP_ZIG_CPU     可选，例如 cortex_a9+neon（armv7）
#   MHOP_ZIG_CMD     可选，默认 "python3 -m ziglang"（也可设为 zig）
set -euo pipefail

ZIG_TARGET=${MHOP_ZIG_TARGET:?"MHOP_ZIG_TARGET 未设置"}
ZIG_CMD=${MHOP_ZIG_CMD:-python3 -m ziglang}

args=()
skip=0
for a in "$@"; do
  case "$a" in
    --target=*) continue ;;
    -target) skip=1; continue ;;
    # aarch64-unknown-linux-gnu 的 rustc 会默认追加该链接参数；zig 0.17.1 的 lld
    # 同时不认 --fix- 与 --no-fix- 两种写法（实测报 unsupported linker arg），只能去掉。
    # 代价：Cortex-A53 的 erratum 843419 链接期变通不生效（其余 CPU 无影响）。
    -Wl,--fix-cortex-a53-843419) continue ;;
  esac
  if [ "$skip" = 1 ]; then skip=0; continue; fi
  args+=("$a")
done

cpu=()
if [ -n "${MHOP_ZIG_CPU:-}" ]; then cpu=("-mcpu=${MHOP_ZIG_CPU}"); fi

read -r -a ZIG <<<"$ZIG_CMD"
exec "${ZIG[@]}" cc -target "$ZIG_TARGET" "${cpu[@]}" "${args[@]}"