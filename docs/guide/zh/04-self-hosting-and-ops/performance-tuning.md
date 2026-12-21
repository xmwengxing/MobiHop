# 性能调优

## 适用场景

小流量正常，但跑高速链路时掉速、出现零星丢包，或者想知道为什么路径总是从直连切到中继。你希望按实测结论调整内核与节点参数。

## 前置条件

- 有管理员 / root 权限修改内核参数；Linux 上半数调优是全局 `sysctl` 参数，必须在 init netns（宿主机）设置。
- 先确认基本组网正常、无防火墙拦截，并知道当前路径与 NAT 类型（见 [网络体检与优化](../02-core-features/optimize-and-doctor.md)）。
- 调优前记录当前值和基线吞吐，改动后逐项对比。

## 第一步：提升 UDP 接收缓冲（大流量必做）

默认内核 UDP 接收缓冲常见为 212992 字节，高速链路上一次调度停顿就可能溢出丢包。实测把上限提高到 8 MiB 并让节点请求更大 `SO_RCVBUF`：

```bash
# 全局参数，root 权限，只能在宿主机 init netns 设置
sudo sysctl -w net.core.rmem_max=8388608
# 持久化（按发行版选择 /etc/sysctl.d/ 或 /etc/sysctl.conf）
echo 'net.core.rmem_max=8388608' | sudo tee /etc/sysctl.d/99-mobihop-rcvbuf.conf

# 让节点请求更大的接收缓冲（上限会被钳制到 8 MiB）
MH_UDP_RCVBUF=4194304 mobihop up --config mobihop.toml
```

验证是否还有溢出：

```bash
netstat -su | grep -i rcvbuf    # 或 nstat -az UdpRcvbufErrors
```

若 `RcvbufErrors` 持续增长，继续检查缓冲值与 CPU 调度；若归零且吞吐提升，保持该设置。仓库实测曾把 `RcvbufErrors` 从 954 降到 0，单流吞吐提升约 9%。

## 第二步：批量收包（Linux）

Linux 节点默认已启用 `recvmmsg` 批量收包（`DEFAULT_BATCH=16`）。除非有明确测量需求，不要关闭；需要显式调整时通过节点启动参数控制，并记录基线。

## 第三步：路径与 NAT

- 路径评分 = `RTT + 丢包×500ms + 中继惩罚(15ms)`，带滞回与冷却；切换原因记录在 `mobihop paths`。
- NAT4（对称）与同为对称的对端无法打洞，必须配置可用中继；不要把这种情况误判为加密或协议慢。
- 传输策略页可以调整降级/回切阈值；改动后观察 RTT、丢包与 `paths` 记录，避免频繁抖动。
- 有公网 IPv6 且上游放行入站时，可把对端 IPv6 地址写进 seed，绕过 NAT 直连；否则优先中继兜底。

## 第四步：MTU、DPLPMTUD 与 MSS 钳制

默认 MTU 避免常见隧道封装导致分片。节点默认启用每路径 DPLPMTUD 探测（`pmtu_probe_enabled = true`）与 TCP SYN/SYN-ACK MSS 钳制（`tcp_mss_clamp = true`），自动适配受限路径并生成 ICMP Packet Too Big 反馈。跨不同网络时若仍发现大包异常，可在「网络体检与优化」查看 `pmtuStatus` 并核验 `ping -M do -s <size>`（或平台等价命令）。

## 第五步：QoS 公平调度、选路偏好与 Peer Relay

- **端到端 QoS 调度**：v2 帧头携带 `qos_class`（控制 / 交互 / 大包），每对端收包队列按字节高水位配额与 2:1 加权 DRR 调度，确保高负载下 `Ping`、`AgentRpcStream`、ICMP/DNS 与 TCP ACK 不被大文件流饿死。
- **选路偏好与防抖**：可通过 `path_preference` 设为 `"balanced"`（默认）、`"low_latency"` 或 `"high_throughput"`；生产运行时默认启用最小驻留与连续样本防抖，故障切换仍即时生效，中继限速拒绝率升高时自动切往空闲备用中继。
- **Peer Relay（默认关闭）**：仅在明确需要让某台稳定在线的节点充当低负载 Peer Relay 时，显式设置 `peer_relay_enabled = true`（可选 `peer_relay_max_kbps` 限速）；移动设备会自动标记受限提示，避免意外耗电或耗流量。
- **实验性 Linux 内核卸载（默认关闭）**：可在具备支持内核的 Linux 高 PPS 环境下显式尝试 `MH_UDP_GSO=1` / `MH_UDP_GRO=1`；不支持时自动回退至 `sendmmsg` / `recvmmsg`。
- **控制面轻量化**：周期反熵采用 Digest-First 摘要比对并配合贪心合包与紧凑索引路由计算，稳态下仅交换轻量摘要帧。

## 预期结果与验证

- `UdpRcvbufErrors` 不再增长；吞吐对比基线有提升且丢包下降。
- `mobihop paths` 中不再无故频繁切换；直连/中继比例符合网络条件。
- 大包测试与常规 `ping` 均正常，服务重启后参数仍生效（内核参数已持久化，节点环境变量按你的服务配置注入）。

## 常见问题与安全提示

- **只在容器 / netns 内改 `rmem_max` 无效**：该参数必须在宿主机 init netns 设置；容器共享宿主内核参数但受权限限制。
- **不要盲目关闭批量收包或无限增大缓冲**：会增加内存占用与延迟抖动；以指标为准。
- **Windows**：默认路径与缓冲策略不同；先确认网卡驱动、电源管理与防火墙。
- 建议结合自身网络环境测量吞吐，并据此调整 MTU、缓冲与中继设置。

---

**上一篇：** [Docker 与 NAS](docker-and-nas.md) · **返回：** [文档首页](../README.md) · **下一篇：** [安全与 ACL](../05-security-and-reference/security-and-acl.md)