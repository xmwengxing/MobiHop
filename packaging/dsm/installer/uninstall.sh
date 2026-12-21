#!/bin/sh
# MobiHop 群晖 DSM 7.x 卸载脚本：停止并移除 rc.d 服务与程序；
# 默认保留 node.toml 与 data/（身份/密钥/Token），加 --purge 才整目录删除。
set -eu
[ "$(id -u)" = "0" ] || { echo "请以 root 运行：sudo sh $0" >&2; exit 1; }
PREFIX=${MHOP_DSM_PREFIX:-/volume1/mobihop}
BIN="$PREFIX/bin/mobihop"
RC=/usr/local/etc/rc.d/mobihop.sh
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

if [ -f "$RC" ]; then
    sh "$RC" stop >/dev/null 2>&1 || true
fi
if [ -x "$BIN" ]; then
    "$BIN" service uninstall --init rc >/dev/null 2>&1 || rm -f "$RC"
else
    rm -f "$RC"
fi
if [ "$(readlink /usr/local/bin/mobihop 2>/dev/null || true)" = "$BIN" ]; then
    rm -f /usr/local/bin/mobihop
fi

if [ "${1:-}" = "--purge" ]; then
    rm -rf "$PREFIX"
    echo "已卸载 MobiHop 并删除 $PREFIX（含配置与数据）"
else
    rm -f "$BIN" "$PREFIX/LICENSE"
    rmdir "$PREFIX/bin" 2>/dev/null || true
    echo "已卸载 MobiHop 服务与程序；保留配置与数据：$PREFIX"
    echo "（如需一并删除：sudo sh $0 --purge）"
fi