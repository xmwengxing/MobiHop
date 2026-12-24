# 自托管盲中继

## 适用场景

两台设备都在 NAT 后且无法打洞，你希望在自己的云服务器上运行一个**零知识盲中继**，只转发密文、不需要知道网络 PSK 或 seed 信任锚。

## 前置条件

- 一台有公网 IPv4 的 Linux 云服务器，云厂商安全组与主机防火墙放行 `52018/udp`（或你选择的端口）。
- 已取得 `mobihop-relay` 二进制（官方安装包 / 对应发行版，或 `cargo build --release -p mobihop-relay`）。
- 盲中继只负责转发，不替代端到端加密；客户端仍需相同的网络名与 PSK。

## 分步操作（推荐：一键脚本）

```bash
# 在仓库根目录、本机执行；把二进制上传到服务器后由脚本安装 systemd
sudo bash deploy/install-relay.sh \
  --binary target/release/mobihop-relay \
  --relay-only \
  --listen 0.0.0.0:52018 \
  --public-addr 203.0.113.10:52018
```

脚本输出末尾会给出 `NodeId`、对外地址和一段可直接粘贴的 `[[relays]]` 配置。或者手工初始化：

```bash
sudo install -m 0755 mobihop-relay /usr/local/bin/mobihop-relay
sudo install -d -m 0700 /var/lib/mobihop-relay
sudo mobihop-relay --init --relay-only \
  --listen 0.0.0.0:52018 \
  --public-addr 203.0.113.10:52018 \
  --data-dir /var/lib/mobihop-relay
```

`--init` 只生成（或复用）身份并打印 NodeId / 地址，不启动服务。随后配置 systemd：

```bash
sudo install -m 0600 /dev/null /etc/default/mobihop-relay
echo 'RELAY_ARGS="--relay-only --listen 0.0.0.0:52018 --data-dir /var/lib/mobihop-relay"' \
  | sudo tee /etc/default/mobihop-relay >/dev/null
sudo install -m 0644 deploy/mobihop-relay.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now mobihop-relay
```

## 客户端配置

```toml
[[relays]]
node_id = "<RELAY_NODE_ID>"
addr    = "203.0.113.10:52018"
blind   = true
```

也可以让节点启动时自动发现盲中继 NodeId（`node_id` 留空，解析结果钉扎在 `<data_dir>/bootstrap-pins.json`，身份变化会拒绝自动切换）：

```toml
[[relays]]
addr  = "203.0.113.10:52018"
blind = true
```

也可以在 WebUI「网络管理 → 网络配置档案 → 编辑档案 → 自建中继 / WSS 边缘房间」填写。Cloudflare Worker 盲中继（WSS 边缘房间）见 [中继部署插件](../03-agents-and-plugins/plugin-relay-deploy.md)。

> **使用令牌（非盲）模式时**：`[[relays]]` 内设置 `blind = false`（可配 `tcp = true` 同时启用 TCP 传输），准入令牌写在**顶层 `relay_token`**（`[[relays]]` 条目不接受 `token` 字段）：
>
> ```toml
> relay_token = "<YOUR_RELAY_TOKEN>"
>
> [[relays]]
> addr  = "203.0.113.10:52018"
> blind = false
> tcp   = true
> ```
>
> 通过配置存储 API 更新时，`relay_token` 是只写秘密字段（快照只回 `relayTokenConfigured`），修改后需重启节点生效；传 `null` 可保留原令牌。
>
> **使用「中继部署」插件生成脚本时**：插件生成的是自包含 bash 脚本（编译期内嵌 `mobihop-relay.service`），无需在服务器上克隆仓库或存在 `deploy/` 目录；上面第 41 行的 `deploy/mobihop-relay.service` 路径只适用于手头已有仓库检出时的手动部署方式。

## 验证

```bash
systemctl is-active mobihop-relay
ss -lunp | grep 52018
journalctl -u mobihop-relay -n 20 --no-pager
mobihop-relay --print-node-id --data-dir /var/lib/mobihop-relay
```

盲中继每 10 秒输出按房间聚合的 `[stats]`。客户端 `mobihop status` 或拓扑里应看到经中继路径；`mobihop paths` 会记录直连 / 中继切换原因。

## 常见问题与安全提示

- **令牌中继 vs 盲中继**：令牌中继需要 `--listen ... --token <准入令牌>`，令牌准入与网络 PSK 分离；盲中继使用 `--relay-only`，客户端不需要写 `relay_token`。两者都只转发密文。
- **UDP 被运营商封锁**：令牌中继可增加 `--ws-listen 0.0.0.0:8443 --ws-cert ... --ws-key ...` 提供 WSS 入站；证书由你自备。盲中继不支持 WSS 入站。
- **安全组 / 防火墙**：中继正常不代表直连可达，先放行 UDP 端口；不要把中继管理端口暴露给公网。
- 详细步骤见 [服务与升级](services-and-upgrade.md) 与 [诊断与日志](../05-security-and-reference/diagnostics-logs.md)。

---

**上一篇：** [插件开发](../03-agents-and-plugins/plugin-authoring.md) · **返回：** [文档首页](../README.md) · **下一篇：** [自托管控制面](self-hosted-control.md)