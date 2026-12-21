#!/bin/sh
# MobiHop 容器入口：默认 `mobihop up --config ${MHOP_CONFIG:-/etc/mobihop/node.toml}`；
# 传入其它子命令时原样透传（`docker run --rm mobihop/node:0.2.0 status --data-dir /var/lib/mobihop`）。
set -eu
CONFIG=${MHOP_CONFIG:-/etc/mobihop/node.toml}
TEMPLATE=/usr/share/mobihop/node.toml.default
MOBIHOP=/usr/local/bin/mobihop

if [ "${1:-}" = "" ] || [ "${1:-}" = "up" ]; then
    if [ ! -f "$CONFIG" ]; then
        mkdir -p "$(dirname "$CONFIG")"
        cp "$TEMPLATE" "$CONFIG"
        chmod 0600 "$CONFIG"
        echo "[mobihop] 已生成默认配置 $CONFIG（未入网；Web 控制台 http://<IP>:19900/）" >&2
    fi
    # exec 让 mobihop 直接成为 PID 1，docker stop 的 SIGTERM 走其优雅停机路径。
    exec "$MOBIHOP" up --config "$CONFIG"
fi
exec "$MOBIHOP" "$@"