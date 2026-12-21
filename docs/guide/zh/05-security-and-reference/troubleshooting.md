# 常见故障排查

## 适用场景

组网不通、反复走中继、页面连不上控制 API、插件无法安装或界面打不开时，按本页从最常见的根因开始排查。

## 先做三件事

1. 确认双方节点都在线，且 `network_name`、`psk` 一致。
2. 从两端分别 `ping` 对方虚拟 IP；`mobihop status --json` 与 `mobihop peers --json` 核对已知节点、链路、会话、RTT 与丢包。
3. 查看「日志与排障 → 事件时间线」与诊断包，确认问题发生的时间点；不要把未脱敏的 Token 或 PSK 发到公开渠道。

## 常见问题对照

| 现象 | 可能原因 | 处理 |
|---|---|---|
| **能发现对端但 100% 丢包** | 对称 NAT（NAT4）且没有可用中继，或防火墙拦 UDP | 配置自建中继 / WSS 边缘房间；检查云安全组与宿主防火墙；在体检页确认 NAT 类型 |
| **完全看不到对端** | PSK / 网络名不一致、没有共同到达点、邀请未完成 | 核对配置；确认 seed/中继可达；重新生成邀请并 `join` |
| **总是显示经中继** | 打洞失败、NAT4、传输阈值过于敏感 | 检查 NAT 与端口映射；调整传输策略；`mobihop paths` 看切换原因 |
| **子网路由不通** | 网关未转发、 firewall 拦截、下一跳节点离线 | 开启 `net.ipv4.ip_forward`，放行转发链，确认路由条目与下一跳 |
| **浏览器连不上本地 API** | 节点未启动、地址端口不对、Token 过期、容器用了 127.0.0.1 | 确认 `local_api_listen`；桌面看托盘；容器用宿主机 IP；重读 `data_dir/mhop-rpc.token` |
| **页面显示演示数据** | 开启了 Mock（`mhop.mock=1`）或后端不可达回退 | 清除 `mhop.mock` 并刷新；确认节点/后端版本与进程 |
| **TUN 创建失败** | 没有管理员 / root、缺 `/dev/net/tun` 或 `wintun.dll` | 用管理员 / root 运行；安装依赖；Windows 重新运行安装器或 `fetch-wintun` |
| **服务启动失败** | 配置语法、数据目录权限、端口占用 | `mobihop config-ensure`、`mobihop service status`、查看服务日志与事件日志 |
| **插件安装被拒绝（未签名 / UntrustedKey）** | 发布公钥未信任，或包被篡改 / 撤销 | 用 `mobihop plugin trust add <pub>` 信任正确公钥；确认包哈希；不要绕签名 |
| **插件界面无法打开** | 插件未启用、升级后回到未启用、capability 过期 | 在「已安装」重新审阅权限并启用；刷新页面；检查插件签名状态 |
| **插件中心显示未接入仓库** | 后端没有 PluginStore（最小容器镜像 / Mock） | 换完整构建，或确认 `mhopd` 已启动 |
| **升级失败** | 清单签名错误、产物不匹配、健康检查失败 | `update verify` 校验签名与产物；查看历史；必要时 `update rollback` |
| **远程开机无效** | 辅助设备不在同一广播域、BIOS / 网卡未启用、快速启动 | 见 [远程开机](../02-core-features/wake-on-lan.md) 逐项核对 |

## 常用诊断命令

```bash
mobihop status --json
mobihop peers --json
mobihop routes --json
mobihop paths --json
mobihop diag --json
mobihop plugin list --json
```

## 进一步定位

- **吞吐骤降 / 零星丢包**：先查 `UdpRcvbufErrors` 并按 [性能调优](../04-self-hosting-and-ops/performance-tuning.md) 提升 UDP 接收缓冲。
- **控制面问题**：检查 TLS、心跳间隔与时间同步；详见 [自托管控制面](../04-self-hosting-and-ops/self-hosted-control.md)。
- **出口 / ACL**：在安全页模拟 ACL，确认规则匹配；核对出口节点在线状态与 fail-closed 行为。
- 仍无法解决时，导出脱敏诊断包并记录发生时间、平台、版本与复现步骤。

## 预期结果与验证

- 按对照表处理后，问题现象消失，`status` / `peers` 与双向 `ping` 恢复正常。
- 若需要进一步报告，诊断包不含明文凭据，且包含可定位问题的版本与时间线。

## 常见问题与安全提示

- **不要在生产环境批量关闭安全策略来「试一下」**：只针对具体环节最小化调整，并保留审计。
- **不要公开贴完整邀请链接、Token 或私钥**；示例命令中的 `<...>` 必须替换为你自己的值，不要复制文档占位符。
- 平台特定的安装与打包问题见 [Docker 与 NAS](../04-self-hosting-and-ops/docker-and-nas.md)。

---

**上一篇：** [兼容性说明](compatibility.md) · **返回：** [文档首页](../README.md) · **下一篇：** [常见问题 FAQ](faq.md)