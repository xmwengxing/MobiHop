# 快速开始 · 命令行

## 适用场景

你在无桌面的 Linux 服务器、NAS 或自动化脚本中部署 MobiHop，希望通过 CLI 生成身份、用一条邀请链接入网并启动节点。

## 前置条件

- 已安装 `mobihop` 可执行文件（npm 包 `@mobihop/cli` 或官方安装包 / 源码构建）。
- 启动节点需要管理员 / root 权限以创建 TUN 虚拟网卡。
- 有一个数据目录（下文用 `~/.mobihop`），以及网络中另一台已运行节点生成的邀请链接；或由管理员提供网络名、PSK、seed/中继参数。

## 分步操作

### 1. 生成身份（可选，`join` 也会自动生成）

```bash
mobihop keygen --data-dir ~/.mobihop
```

记录输出的 NodeId 与身份公钥；私钥保存在数据目录内，不要外发。

### 2. 生成邀请（在已有节点上）

```bash
mobihop invite --config node.toml \
  --blind-relay 203.0.113.10:52018=<RELAY_NODE_ID> \
  --virtual-ipv4 10.77.0.2/24 \
  --ttl-seconds 3600
```

- 盲中继场景使用 `--blind-relay <ADDR>=<NODE_ID>`；有 seed 信任锚时用 `--seed <ADDR>=<NODE_ID>=<PUBKEY>`（可重复）。
- 输出一行 `mobihop://join/v1/...`，它等价于入网凭据，只能通过安全渠道传递。
- 可先加 `--dry-run` 查看脱敏结果。

### 3. 在新设备入网

```bash
mobihop join 'mobihop://join/v1/<...>' \
  --data-dir ~/.mobihop \
  --virtual-ipv4 10.77.0.2/24
mobihop up --config ~/.mobihop/mobihop.toml
mobihop peers
```

`join` 会校验链接、复用或生成身份、原子写出 `mobihop.toml`；已存在配置默认拒绝覆盖，除非显式 `--force`。`--dry-run` 只打印脱敏后的 TOML 预览，不写盘。

### 4. 用 JSON 做自动化

大多数只读命令支持 `--json`，便于脚本消费：

```bash
mobihop status --json
mobihop peers --json
mobihop routes --json
```

完整命令表见 [CLI 参考](../05-security-and-reference/cli-reference.md)。

## 预期结果与验证

- `mobihop status` 显示「已知节点 ≥ 1」「链路数 ≥ 1」。
- `mobihop peers` 能看到对端虚拟 IP、RTT、丢包和直连/中继徽章。
- `ping <对端虚拟 IP>` 有回复。

## 常见问题与安全提示

- 无 TUN 权限时会启动失败；请用 `sudo` 或管理员终端运行 `mobihop up`。
- 盲中继链接生成的配置只写 `[[relays]] blind = true`，不写 `relay_token`，也不需要 seed。
- 如果 `join` 提示地址变化，重启节点即可应用；更多字段说明见 [配置参考](../05-security-and-reference/config-reference.md)。
- `mobihop invite` 生成的是离线链接；需要「临时协助 + 断开」时用 GUI / WebUI 或控制 API。

---

**上一篇：** [快速开始 · 图形界面](quickstart-gui.md) · **返回：** [文档首页](../README.md) · **下一篇：** [概览与拓扑](../02-core-features/overview-topology.md)