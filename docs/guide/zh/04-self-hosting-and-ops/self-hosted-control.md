# 自托管控制面

## 适用场景

你需要在团队或组织内按设备注册 / 撤销节点、分配虚拟 IP、下发 ACL 策略并保留审计，而不是仅依赖全网共享 PSK 入网。控制面是可选组件；不部署也可正常组网。

## 前置条件

- 一台可运行 `mobihop-control` 的 Linux 主机和可写数据目录（内嵌 SQLite，无需外部数据库）。
- 生产环境准备 TLS 证书（可用 `--tls-cert/--tls-key` 直连 TLS，或放在 TLS 反向代理之后）；明文 HTTP 只允许回环调试。
- 规划网络名与虚拟地址池，确保不与现有网络冲突。

## 启动控制面

```bash
mobihop-control --listen 127.0.0.1:19900 \
  --data-dir /var/lib/mobihop-control \
  --network my-net \
  --pool 10.77.0.0/24
```

生产环境示例（使用 TLS 证书）请为 `mobihop-control` 配置 systemd 或容器托管，并限制 `--listen` 只暴露在受信任网络 / 反向代理之后。数据卷备份需包含 `--data-dir`（SQLite 数据库与控制面元数据）。

## 节点接入

在节点配置 `node.toml` 中添加：

```toml
control_endpoint = "https://control.example.com:19900"
control_heartbeat_ms = 5000     # ≤ 10s，保证撤销在 30s 内生效
```

重启节点后，节点会向控制面注册并定期心跳。请确保节点与控制面时间同步（NTP），避免证书与心跳校验异常。

## 预期结果与验证

- 控制面日志显示节点注册与心跳；节点 `mobihop status` 中出现控制面连接状态。
- 在控制面撤销某台设备后，该设备在约 30 秒内失去网络访问；需要时重新注册并下发权限。
- ACL 禁止的访问无法通过，放行的流量正常转发。

## 常见问题与安全提示

- **控制面不可用**：节点仍按本地配置运行，但无法接收新的注册 / 撤销 / ACL 变更；控制面恢复后节点重新同步。
- **TLS 配置**：不要把明文控制面暴露到公网；反向代理必须正确传递客户端信息并限制来源。
- **数据保护**：`--data-dir` 中包含注册信息与策略，按数据库敏感级别备份和限制文件权限。
- 更多控制面与节点配置细节见 [安全与 ACL](../05-security-and-reference/security-and-acl.md)。

---

**上一篇：** [自托管盲中继](self-hosted-relay.md) · **返回：** [文档首页](../README.md) · **下一篇：** [服务与升级](services-and-upgrade.md)