#!/bin/sh
# MobiHop 群晖 DSM 7.x root 安装脚本（armv7 / x86_64 / aarch64）
#
# 为什么不是 SPK：DSM 7 不允许**未签名**第三方套件以 root 运行（实测 DSM 7.2.2
# `synopkg install` 报 319 invalid package privilege content），而群晖官方开发文档
# 要求所有第三方套件 `conf/privilege` 使用 `run-as: package`；MobiHop 需要 root
# 创建 TUN、配置路由与 iptables，因此以 root 身份通过 SSH 安装，并注册
# /usr/local/etc/rc.d/mobihop.sh（DSM 开机自动调用 start）。
#
# 用法（解压目录内）：sudo sh install.sh
# 可选：MHOP_DSM_PREFIX=/volume1/mobihop（默认）
set -eu
[ "$(id -u)" = "0" ] || { echo "请以 root 运行：sudo sh $0" >&2; exit 1; }
SRC=$(cd "$(dirname "$0")" && pwd)
PREFIX=${MHOP_DSM_PREFIX:-/volume1/mobihop}
BIN="$PREFIX/bin/mobihop"
CONF="$PREFIX/node.toml"
RC=/usr/local/etc/rc.d/mobihop.sh
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

echo "== MobiHop DSM 安装：$PREFIX =="
# 注意：不能对解压目录里的二进制用 -x 判断——DSM 的 /tmp 等目录可能是 noexec，
# 权限位为 0755 时 `[ -x ]` 仍返回假；在 /volume1 上是正常可执行的。
[ -f "$SRC/bin/mobihop" ] || { echo "安装包缺少 bin/mobihop" >&2; exit 1; }

if [ -f "$RC" ]; then
    echo "-- 停止已有服务"
    sh "$RC" stop >/dev/null 2>&1 || true
fi

mkdir -p "$PREFIX/bin" "$PREFIX/data"
cp "$SRC/bin/mobihop" "$BIN.new"
chmod 0755 "$BIN.new"
mv -f "$BIN.new" "$BIN"
[ -f "$SRC/LICENSE" ] && cp "$SRC/LICENSE" "$PREFIX/LICENSE"

if [ ! -f "$CONF" ]; then
    sed "s|@PREFIX@|$PREFIX|g" "$SRC/conf/node.toml.default" > "$CONF"
    chmod 0600 "$CONF"
    echo "-- 已写入默认配置 $CONF（未入网，打开 Web 控制台创建/加入网络）"
else
    echo "-- 保留既有配置 $CONF"
fi

ln -sfn "$BIN" /usr/local/bin/mobihop
"$BIN" service install --init rc --config "$CONF"
sh "$RC" start

echo
echo "== 安装完成 =="
echo "Web 控制台:   http://<NAS-IP>:19900/"
echo "控制 API Token: $PREFIX/data/mhop-rpc.token"
echo "服务控制:     sudo sh $RC {status|stop|restart}"
echo "卸载:         sudo sh \"$SRC/uninstall.sh\"（默认保留配置与数据）"