# 服务与升级

## 适用场景

你希望 MobiHop 节点常驻后台、开机自启、崩溃自动重启，并了解签名升级清单的验证与失败回滚流程。

## 前置条件

- 已安装 `mobihop` 与节点配置；服务安装需要管理员 / root。
- Linux 使用 systemd；Windows 使用 SCM；群晖 DSM 7.x 使用 root 安装包附带的 rc.d 脚本。
- 升级清单 `mobihop-update.json` 必须由发布私钥签名；升级前备份配置与数据目录。

## 服务状态与进程

完整 WebUI 的「服务与系统 → 服务与进程」（`#service-process`）显示节点进程、控制 API、服务注册与系统集成状态（入口 `#service-registration`、`#service-system` 分别查看注册信息与系统环境）。页面可执行允许的启停与修复操作，但修改服务注册通常需要管理员权限。

![服务与进程](../../../assets/screenshots/zh/22-service-process.webp)

命令行常用：

```bash
mobihop service status
sudo mobihop service install
sudo mobihop service uninstall
```

Linux 卸载服务默认保留节点配置与数据目录；Windows 卸载会先停止服务再删除注册信息。

## 签名升级清单

升级清单包含版本、平台产物地址与校验值，并由发布密钥签名。客户端流程：

1. 发布侧生成并签名清单（私钥是 32 字节十六进制，可用 `@file` 指向密钥文件）。
2. 客户端验证签名，必要时核对本地产物哈希。
3. 执行升级：验签 → 备份 → 替换 → 重启服务 → 健康检查；失败自动回滚。
4. 手工回滚只依赖版本号和历史备份，不需要旧代码。

```bash
# 校验清单签名（--pubkey 为发布公钥的 32 字节十六进制，或 @公钥文件）
mobihop update verify --manifest mobihop-update.json --pubkey @publisher.pub
# 应用升级（验签 → 备份 → 替换 → 重启服务 → 健康检查 → 失败自动回滚）
sudo mobihop update apply --manifest mobihop-update.json --pubkey @publisher.pub \
  --artifact MobiHop-0.2.1-linux-amd64.deb --restart-service
# 手工回滚到 <target>.prev
sudo mobihop update rollback
```

> 远程升级涉及替换运行中的二进制与重启服务，请先核对升级清单，并用非生产节点验证。

## 预期结果与验证

- `mobihop service status` 显示服务已注册并运行；重启主机后节点自动恢复。
- 升级后 `mobihop --version` 与目标版本一致，健康检查通过；失败时自动回到旧版本。
- 服务日志中能看到升级与回滚步骤，没有静默覆盖用户配置。

## 常见问题与安全提示

- **服务起不来**：检查数据目录权限、`node.toml` 语法与 TUN 权限；Windows 查看事件日志或服务包装器输出。
- **升级前备份**：至少备份 `node.toml`、身份密钥、`data_dir/`；不要把私钥和 Token 放到公开备份。
- **不要把更新清单私钥放进节点**：节点只需要发布公钥验证签名。
- 排障请见 [诊断与日志](../05-security-and-reference/diagnostics-logs.md) 与 [常见问题](../05-security-and-reference/troubleshooting.md)。

---

**上一篇：** [自托管控制面](self-hosted-control.md) · **返回：** [文档首页](../README.md) · **下一篇：** [Docker 与 NAS](docker-and-nas.md)