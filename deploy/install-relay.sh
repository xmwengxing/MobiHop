#!/usr/bin/env bash
# MobiHop 中继服务器安装脚本（Linux + systemd）
#
# 四件事：装二进制 → 初始化身份与令牌 → 写 /etc/default/mobihop-relay → 起服务。
# 幂等：重复执行不会换 NodeId、也不会换令牌，只重启服务。
#
# 用法：
#   sudo bash deploy/install-relay.sh --binary target/release/mobihop-relay \
#        --public-addr 203.0.113.10:51820
#   sudo bash deploy/install-relay.sh --relay-only              # 零知识盲中继（无令牌）
#   sudo bash deploy/install-relay.sh --token <已有令牌>        # 与客户端已有令牌对齐
#
# 选项：
#   --binary PATH        本机 mobihop-relay 路径
#                        （默认 /usr/local/bin/mobihop-relay，不存在则回退 ./target/release/mobihop-relay）
#   --relay-only         盲中继（--relay-only，不生成也不接受令牌）
#   --token TOKEN        令牌中继的准入令牌（≥ 8 字节；不给则由 --init 生成并落盘复用）
#   --listen ADDR        UDP 监听地址（默认 0.0.0.0:51820）
#   --tcp-listen ADDR    TCP 监听地址（默认与 --listen 同端口，实现 UDP + TCP 双协议中继）
#   --no-tcp             关闭 TCP 监听，仅监听 UDP
#   --public-addr ADDR   对外地址 IP:端口（默认：本机首个非回环 IPv4 + --listen 的端口）
#   --data-dir DIR       身份 / 令牌目录（默认 /var/lib/mobihop-relay）
#   -h, --help           显示本帮助
set -euo pipefail

MARKER="# 由 deploy/install-relay.sh 写入；修改后 systemctl restart mobihop-relay"

die() {
  echo "错误：$*" >&2
  exit 1
}

usage() {
  # 只打印文件头的注释块（第一个非注释行之前），不会把代码打出来。
  awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "${BASH_SOURCE[0]}"
}

BIN_SRC=""
BIN_DST="/usr/local/bin/mobihop-relay"
RELAY_ONLY=0
TOKEN=""
LISTEN="0.0.0.0:51820"
TCP_LISTEN=""
DISABLE_TCP=0
PUBLIC_ADDR=""
DATA_DIR="/var/lib/mobihop-relay"
ENV_FILE="/etc/default/mobihop-relay"
UNIT_SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/mobihop-relay.service"
UNIT_DST="/etc/systemd/system/mobihop-relay.service"

while [ $# -gt 0 ]; do
  case "$1" in
    --binary) BIN_SRC="${2:?--binary 缺少取值}"; shift 2 ;;
    --relay-only) RELAY_ONLY=1; shift ;;
    --token) TOKEN="${2:?--token 缺少取值}"; shift 2 ;;
    --listen) LISTEN="${2:?--listen 缺少取值}"; shift 2 ;;
    --tcp-listen) TCP_LISTEN="${2:?--tcp-listen 缺少取值}"; shift 2 ;;
    --no-tcp) DISABLE_TCP=1; shift ;;
    --public-addr) PUBLIC_ADDR="${2:?--public-addr 缺少取值}"; shift 2 ;;
    --data-dir) DATA_DIR="${2:?--data-dir 缺少取值}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "未知参数：$1（--help 看用法）" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || die "需要 root：sudo bash $0 $*"
[ -f "$UNIT_SRC" ] || die "找不到 unit 文件 $UNIT_SRC（请从仓库 deploy/ 目录运行本脚本）"

PORT="${LISTEN##*:}"
case "$PORT" in
  ''|*[!0-9]*) die "--listen 端口非法：$LISTEN" ;;
esac

if [ -z "$BIN_SRC" ]; then
  if [ -x "$BIN_DST" ]; then
    BIN_SRC="$BIN_DST"
  elif [ -x ./target/release/mobihop-relay ]; then
    BIN_SRC=./target/release/mobihop-relay
  else
    die "找不到 mobihop-relay：用 --binary 指定（先 cargo build --release -p mobihop-relay）"
  fi
fi
[ -x "$BIN_SRC" ] || die "$BIN_SRC 不存在或不可执行"

if [ -z "$PUBLIC_ADDR" ]; then
  HOST_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  if [ -n "$HOST_IP" ]; then
    PUBLIC_ADDR="${HOST_IP}:${PORT}"
    echo "提示：未给 --public-addr，暂用本机地址 $PUBLIC_ADDR（云服务器请改成公网 IP:端口，供客户端回填）"
  else
    echo "提示：未给 --public-addr，且探测不到本机地址；客户端需要手填 <公网 IP>:${PORT}"
  fi
fi

echo "==> 1/5 安装二进制到 $BIN_DST"
if [ "$(readlink -f "$BIN_SRC")" != "$(readlink -f "$BIN_DST" 2>/dev/null || echo "")" ]; then
  install -m 0755 "$BIN_SRC" "$BIN_DST"
fi
install -d -m 0700 "$DATA_DIR"

echo "==> 2/5 初始化身份与令牌（data_dir=$DATA_DIR）"
INIT_ARGS=(--init --listen "$LISTEN" --data-dir "$DATA_DIR")
[ -n "$PUBLIC_ADDR" ] && INIT_ARGS+=(--public-addr "$PUBLIC_ADDR")
if [ "$RELAY_ONLY" -eq 1 ]; then
  INIT_ARGS+=(--relay-only)
elif [ -n "$TOKEN" ]; then
  INIT_ARGS+=(--token "$TOKEN")
fi

TOKEN_SOURCE=existing
if [ -n "$TOKEN" ]; then
  TOKEN_SOURCE=explicit
fi
if [ -f "$DATA_DIR/identity.key" ]; then
  echo "    已有身份，沿用 NodeId（不重新生成）"
  NODE_ID="$("$BIN_DST" --print-node-id --data-dir "$DATA_DIR")"
  # 令牌可能已经存在：读回环境文件里的那份，避免配置文件与初始化结果不一致。
  if [ "$RELAY_ONLY" -eq 0 ] && [ -z "$TOKEN" ]; then
    TOKEN="$(sed -n 's/.*--token \([^ "][^ ]*\).*/\1/p' "$ENV_FILE" 2>/dev/null | head -n1 || true)"
  fi
else
  INIT_OUT="$("$BIN_DST" "${INIT_ARGS[@]}")"
  printf '%s\n' "$INIT_OUT"
  NODE_ID="$(printf '%s\n' "$INIT_OUT" | sed -n 's/^MOBIHOP_RELAY_NODE_ID=//p' | head -n1)"
  if [ "$RELAY_ONLY" -eq 0 ] && [ -z "$TOKEN" ]; then
    TOKEN="$(printf '%s\n' "$INIT_OUT" | sed -n 's/^MOBIHOP_RELAY_TOKEN=//p' | head -n1)"
    TOKEN_SOURCE=generated
  fi
fi
[ -n "$NODE_ID" ] || die "未能取得 NodeId（先手工执行：$BIN_DST ${INIT_ARGS[*]}）"
if [ "$RELAY_ONLY" -eq 0 ] && [ -z "$TOKEN" ]; then
  TOKEN="$("$BIN_DST" --init --listen "$LISTEN" --data-dir "$DATA_DIR" | sed -n 's/^MOBIHOP_RELAY_TOKEN=//p' | head -n1)"
  [ -n "$TOKEN" ] || die "未能取得准入令牌"
fi

echo "==> 3/5 写 $ENV_FILE"
if [ "$DISABLE_TCP" -eq 0 ] && [ -z "$TCP_LISTEN" ]; then
  TCP_LISTEN="$LISTEN"
fi
TCP_FLAG=""
if [ "$DISABLE_TCP" -eq 0 ] && [ -n "$TCP_LISTEN" ]; then
  TCP_FLAG=" --tcp-listen $TCP_LISTEN"
fi
if [ "$RELAY_ONLY" -eq 1 ]; then
  RELAY_ARGS="--relay-only --listen $LISTEN${TCP_FLAG} --data-dir $DATA_DIR"
else
  RELAY_ARGS="--listen $LISTEN${TCP_FLAG} --token $TOKEN --data-dir $DATA_DIR"
fi
install -m 0600 /dev/null "$ENV_FILE"
{
  echo "$MARKER"
  echo "# 中继进程的完整参数；改完 systemctl restart mobihop-relay 生效。"
  echo "RELAY_ARGS=\"$RELAY_ARGS\""
} >"$ENV_FILE"

echo "==> 4/5 安装 systemd unit 并启动"
install -m 0644 "$UNIT_SRC" "$UNIT_DST"
systemctl daemon-reload
systemctl enable mobihop-relay >/dev/null 2>&1 || true
systemctl restart mobihop-relay

echo "==> 5/5 等待监听 UDP $PORT$([ -n "$TCP_FLAG" ] && echo " + TCP ${TCP_LISTEN##*:}")"
LISTENING=0
for _ in $(seq 1 20); do
  if command -v ss >/dev/null 2>&1; then
    ss -lun 2>/dev/null | grep -q ":${PORT} " && LISTENING=1
  else
    netstat -lun 2>/dev/null | grep -q ":${PORT} " && LISTENING=1
  fi
  [ "$LISTENING" -eq 1 ] && break
  sleep 0.5
done
if [ "$LISTENING" -eq 1 ]; then
  echo "    已在监听 UDP $PORT"
else
  echo "    ⚠️ 10 秒内没看到 UDP $PORT 监听，下面是服务状态："
  systemctl --no-pager --lines=20 status mobihop-relay || true
fi
if [ -n "$TCP_FLAG" ]; then
  TCP_PORT="${TCP_LISTEN##*:}"
  TCP_LISTENING=0
  for _ in $(seq 1 10); do
    if command -v ss >/dev/null 2>&1; then
      ss -ltn 2>/dev/null | grep -q ":${TCP_PORT} " && TCP_LISTENING=1
    else
      netstat -ltn 2>/dev/null | grep -q ":${TCP_PORT} " && TCP_LISTENING=1
    fi
    [ "$TCP_LISTENING" -eq 1 ] && break
    sleep 0.5
  done
  if [ "$TCP_LISTENING" -eq 1 ]; then
    echo "    已在监听 TCP $TCP_PORT（支持 TCP 中继转发）"
  else
    echo "    ⚠️ 未检测到 TCP $TCP_PORT 监听，请检查 mobihop-relay 版本与日志"
  fi
fi

echo
echo "================ 中继已就绪 ================"
echo "模式      : $([ "$RELAY_ONLY" -eq 1 ] && echo '零知识盲中继（--relay-only）' || echo '令牌中继')"
echo "NodeId    : $NODE_ID"
echo "对外地址  : ${PUBLIC_ADDR:-<公网 IP>:${PORT}}"
if [ "$RELAY_ONLY" -eq 0 ]; then
  case "$TOKEN_SOURCE" in
    generated)
      echo "准入令牌  : $TOKEN"
      echo "            （只显示这一次；副本在 $DATA_DIR/relay.token 与 $ENV_FILE，均 0600）"
      ;;
    explicit)
      echo "准入令牌  : 使用 --token 指定的值（未回显，已写入 $ENV_FILE）"
      ;;
    *)
      echo "准入令牌  : 沿用已有令牌（未变更）。查看：sudo grep -o '\\-\\-token [^ ]*' $ENV_FILE"
      ;;
  esac
fi
echo
echo "放行入站 UDP${TCP_FLAG:+ 与 TCP} ${PORT}（云厂商安全组 + 主机防火墙），例如："
echo "  ufw allow ${PORT}/udp"
if [ -n "$TCP_FLAG" ]; then
  echo "  ufw allow ${TCP_LISTEN##*:}/tcp"
fi
echo "  firewall-cmd --add-port=${PORT}/udp --permanent && firewall-cmd --reload"
if [ -n "$TCP_FLAG" ]; then
  echo "  firewall-cmd --add-port=${TCP_LISTEN##*:}/tcp --permanent && firewall-cmd --reload"
fi
echo
echo "客户端配置（node.toml）："
echo "[[relays]]"
echo "node_id = \"$NODE_ID\""
echo "addr    = \"${PUBLIC_ADDR:-<公网 IP>:${PORT}}\""
if [ "$RELAY_ONLY" -eq 1 ]; then
  echo "blind   = true"
else
  echo "token   = \"<上面的准入令牌>\""
fi
echo
echo "MobiHop 用户：把上面的 NodeId 与地址填进「组网 → 高级选项 → 服务器中继」，"
echo "或直接粘贴本脚本输出的 MOBIHOP_RELAY_* 行到「粘贴部署输出回填」。"
echo "排查：systemctl status mobihop-relay --no-pager；journalctl -u mobihop-relay -f"
