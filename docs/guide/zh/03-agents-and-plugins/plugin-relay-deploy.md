# 中继部署插件

## 适用场景

你想给跨 NAT 网络部署一个到达点，希望用图形界面完成 Cloudflare 盲中继创建、云服务器安装命令生成、回填与回滚，或者管理边缘优选 IP 与压测。

## 前置条件

- 已安装并启用官方内置插件「中继部署」（`com.mobihop.relay-deploy`，示例版本 `0.1.0`）。
- Cloudflare 路径需要一个具有 Workers / D1 / 自定义域权限的 API Token 与托管域名；自建路径需要一台公网云服务器（脚本由你在服务器上执行，节点不保存 SSH 凭据）。
- Cloudflare 令牌通过环境变量或部署表单提供，不要写进命令行参数或提交到仓库。

## 分步操作（图形界面）

1. 在「插件 → 获取插件」安装「中继部署」，审阅权限（例如 `native_rpc`、`native_data_dir`、`relay_apply`、`network_read`、`device_read`）并启用。
2. 打开插件界面，在「部署实例与账号」保存 Cloudflare 账号，或在「部署方式」选择 Cloudflare / VPS 路径。
3. **Cloudflare**：填写令牌与子域，选择托管域名；可选纯信令模式（只转发信令帧，业务流量不走该中继，仍保留云监测台）。复核部署并确认。
4. **云服务器自建**：生成安装命令并复制到服务器执行；把输出粘贴回来解析，插件会回填到达点。
5. 在结果页点击「应用为当前到达点」（宿主会弹出原生二次确认），或复制生成的配置片段写入「网络管理 → 网络配置档案 → 编辑档案 → WSS 边缘房间 / 自建中继」。
6. 在「边缘优选 IP 与压测」添加候选来源或粘贴自定义 IP，执行 TCP 初筛 → TLS(SNI) + `/health` 实连 → 可选带宽压测，按上限与覆盖规则保存；可一键设为固定连接 IP。

![插件中心 · 获取插件](../../../assets/screenshots/zh/17-plugins-market.webp)

## 命令行路径

```bash
# Cloudflare 一键部署（必须 --yes；令牌走环境变量）
MH_CLOUDFLARE_TOKEN='<token>' MH_CLOUDFLARE_ACCOUNT_ID='<account>' \
  mobihop relay-deploy cloudflare --domain relay.example.com --yes

# 云服务器自建：生成安装命令（节点不接触服务器凭据）
mobihop relay-deploy self-hosted --public-addr 203.0.113.10:52018

# 把执行输出粘贴回来并回填到达点
mobihop relay-deploy parse --output "$(cat relay-init.txt)"

# 应用为当前到达点（必须 --yes）
mobihop relay-deploy apply --kind selfHosted --addr 203.0.113.10:52018 --blind --yes

# 核对已有实例，避免重复部署
mobihop relay-deploy instances

# 部署出错时回滚
mobihop relay-deploy rollback --yes
```

> 重型子命令由插件 Companion 异步作业执行，`apply` 仍经本地控制 API 的唯一写路径。节点与插件使用的数据目录必须一致；插件未安装或未启用时命令会明确失败并给出安装提示。

## 预期结果与验证

- 插件界面显示部署成功，`instances` 只列出一个当前实例。
- 在节点配置中可以看到对应 `[edge]` 或 `[[relays]]` 条目；概览页路径不再长期停留在失败状态。
- 纯信令模式可在部署结果 `signalingOnly` 与 `/health` 的 `features.signalingOnly` 中核对。

## 常见问题与安全提示

- **Cloudflare 令牌安全**：令牌只进不回，存入 `data_dir/relay-secrets/`（0600），响应只显示掩码；监测台密码通常只显示一次，请立即保存。
- **不要重复部署**：同一时间只保留一份中继实例，部署前先查看已存在实例。
- **WSS 与 UDP 别填错位置**：Cloudflare 走 `[edge]`，自建中继走 `[[relays]]`。
- 更多步骤见 [自建中继](../04-self-hosting-and-ops/self-hosted-relay.md) 与 [Docker 与 NAS](../04-self-hosting-and-ops/docker-and-nas.md)。

---

**上一篇：** [文件传输插件](plugin-file-transfer.md) · **返回：** [文档首页](../README.md) · **下一篇：** [远程桌面插件](plugin-remote-desktop.md)