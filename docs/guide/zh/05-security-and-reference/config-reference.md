# 配置参考

## 适用场景

你需要手写或审阅 `node.toml`，理解关键字段的含义、默认值与生效时机，避免把 WSS、UDP 中继、Seed 与出口策略混在一起。

## 前置条件

- 已运行 `mobihop keygen` 或在数据目录中存在身份密钥；配置中的 `data_dir` 应与启动时一致。
- 修改配置前备份原文件；涉及监听、TUN、出口能力或故障策略的字段通常需要重启节点。

## 最小配置示例

```toml
network_name   = "my-net"
psk            = "<NETWORK_PSK>"
listen         = "0.0.0.0:52018"
virtual_ipv4   = "10.77.0.1/24"
interface_name = "mobihop0"
data_dir       = "~/.mobihop"
local_api_listen = "127.0.0.1:19900"

[[seeds]]
addr            = "203.0.113.20:52018"
node_id         = "<SEED_NODE_ID>"
identity_pubkey = "<SEED_IDENTITY_PUBKEY_HEX>"
```

> 不要提交真实 PSK、私钥或 Token。示例中的占位符不能直接用于生产。

## 字段速查

### 基础与身份

| 字段 | 说明 |
|---|---|
| `network_name` | 网络标识；同一网络所有成员必须一致 |
| `psk` | 网络共享密钥，同时用于成员准入与部分密钥派生；邀请链接包含它 |
| `virtual_ipv4` | 本机虚拟 IPv4 与网段，例如 `10.77.0.1/24`；同网络内不可重复 |
| `interface_name` | TUN 接口名，默认 `mobihop0` |
| `data_dir` | 身份、状态、Token 与日志的数据目录 |
| `listen` | 数据面监听地址；默认 `0.0.0.0:52018`，可写具体 IP 限定网卡 |

### 本地控制台

| 字段 | 说明 |
|---|---|
| `local_api_listen` | 本地控制 API / WebUI 监听地址；桌面默认 `127.0.0.1:19900`，容器模板为 `0.0.0.0:19900` |
| `local_api_token` / 数据目录内 Token | 控制 API 使用 Bearer Token；不要暴露给不可信网络 |

### 到达点：Seed / 中继 / 边缘

| 字段 | 说明 |
|---|---|
| `[[seeds]]` | 可信直连对端：`addr`、`node_id`、`identity_pubkey`，可选 `ws` / `ws_only` / `ws_fingerprint` |
| `[[relays]]` | UDP/TCP 中继条目（严格字段集，不接受条目内 `token`）：`addr`、`node_id`（盲中继可留空自动发现）、`priority`（可选）、`blind`（是否零知识盲中继）、`tcp`（可选，同时走 TCP 传输） |
| `relay_token` | **顶层只写**中继准入令牌（非盲中继使用，不在 `[[relays]]` 内写 `token`）：控制 API / 配置存储只写不回显，快照仅返回 `relayTokenConfigured` 布尔值；更新其它配置传 `null`/省略时保留原值，修改后需重启节点生效（`requiresRestart` 标记 `relayToken`） |
| `[edge]` | 自建 Cloudflare WSS 边缘房间：`mode`（仅 `"custom"`）、`url`（只到域名/端口，不含 `/mesh/` 路径）、`connect_ip_mode`（`"auto_dns"` / `"custom"`）、`connect_ip`（仅 `connect_ip_mode = "custom"` 时写入与回显）。已下线的托管官方线路（`"official"`）与官方优选 IP 模式（`"official_auto"`）会在 TOML 反序列化与校验阶段明确报错拒绝 |
| `bootstrap-pins.json`（数据目录） | 域名到达点自动发现后钉扎的 NodeId；身份变化会拒绝自动切换 |

> 云监测上报令牌（`monitoring_token`）同样在配置中只写：API 更新里 `monitoringToken` 传 `null`（或省略）时保留已有令牌，不会把未填密码误解为清空。在「中继部署」插件界面应用 CF 到达点或撤销上次变更时也遵循这一保留规则。

### 传输与路径

| 字段 | 说明 |
|---|---|
| `mtu` | 虚拟接口 MTU，默认 1380；不是所有场景都越大越好 |
| `listen_dual` | 未指定地址监听时是否使用 IPv4/IPv6 双栈，默认 `true` |
| `stun_servers` | 公共 STUN 探测服务器列表；设为 `[]` 关闭主动探测 |
| `stun_probe_timeout_ms` | STUN 单轮超时，默认 1500（100..=30000） |
| `port_mapping` | `off`（默认）/ `auto` / `upnp` / `natpmp` / `pcp`；仅 IPv4 |
| `port_mapping_gateway` / `port_mapping_lease_secs` | NAT-PMP/PCP 网关与租期 |
| `public_addr` | 手工声明公网地址（仅公网单播；地址族必须与监听 socket 一致） |

### 控制面与隔离

| 字段 | 说明 |
|---|---|
| `control_endpoint` | 自托管控制面地址；省略则仅靠共享 PSK 组网 |
| `control_heartbeat_ms` | 控制面心跳间隔，需 ≤ 10 秒以保证撤销 30 秒内生效 |
| 出口能力 / 配额 / 故障策略 | 由 WebUI「路由与出口」配置；部分字段需重启后生效 |

## 生效时机与验证

- 修改 `listen`、`virtual_ipv4`、`interface_name`、`mtu`、出口能力 / 故障策略：重启节点。
- 修改 `[[seeds]]` / `[[relays]]` / `[edge]`：配置重载或重启后按声明重建链路。
- 修改 `local_api_listen`：重启后生效；访问 URL 与 Token 对应更新。

```bash
mobihop config-ensure --config node.toml
mobihop status --json
```

## 常见问题与安全提示

- **同一字段放错段**：WSS 边缘房间写 `[edge]`，UDP 自建中继写 `[[relays]]`，Seed 写 `[[seeds]]`。
- **`public_addr` 填私网 / CGNAT**：启动校验会拒绝；这类地址外部不可达。
- **配置泄露**：备份与 issue 中移除 `psk`、`token`、身份私钥与 `local_api_token`；优先使用 `mobihop keygen` 生成并由系统文件权限保护。

---

**上一篇：** [CLI 参考](cli-reference.md) · **返回：** [文档首页](../README.md) · **下一篇：** [兼容性说明](compatibility.md)
