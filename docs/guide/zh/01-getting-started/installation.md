# 安装

## 适用场景

你准备在 Windows、Linux、macOS、群晖 DSM 或 Docker 主机上安装 MobiHop 节点，并希望先确认系统和权限前提。

## 前置条件

- 支持的操作系统：Windows 10/11 x64、主流 Linux（含 Ubuntu 24.04 / Debian 系）、macOS、群晖 DSM 7.x（root 安装包或 Container Manager）及 Docker 主机。
- 创建 TUN 虚拟网卡需要管理员 / root 权限；Linux 需要 `iproute2`（容器镜像已内置）和 `/dev/net/tun`。
- Windows 需要 `wintun.dll`；官方安装包会随附，源码运行时需自行放到程序目录或系统路径。
- 组网需要至少一个可达的到达点：同网段/公网可达的 seed、UDP 中继，或 WSS 边缘房间。

## 分步操作

### 方式 A：使用官方安装包（推荐给最终用户）

1. 从发行页下载对应平台的安装包：Windows NSIS 安装器、Linux `deb`、macOS Universal `.app`/`.pkg`/`.dmg`、群晖 DSM root 安装包或 Docker 离线 tar。
2. 安装前校验同目录的 `SHA256SUMS.txt` 或安装器校验值。
3. 运行安装器并按提示完成安装。Windows 会注册系统服务并安装托盘；Linux 安装后可用 `mobihop service install` 注册 systemd；macOS 将应用放入「应用程序」。
4. 打开桌面快速面板或浏览器访问完整控制台，进入下一步「创建或加入网络」。

### 方式 B：命令行 / 无桌面（CLI）

- 已发布 npm CLI 后可通过 `npm install -g @mobihop/cli` 安装（等价于全局 `mobihop` 命令；包内只封装平台二进制，不执行安装脚本）。
- 或从源码构建：先构建前端 `cd ui && npm ci && npm run build`，再 `cargo build --release -p mobihop`，产物为 `target/release/mobihop`。
- Linux 容器用户可直接使用 `deploy/docker-compose.node.yml`，无需在宿主手动安装。

### 方式 C：群晖 DSM root 安装包 / NAS 与容器

群晖 DSM 7.x 有两种方式：

- 支持 Container Manager 的机型使用 Docker 离线镜像 / Compose，步骤见 [Docker 与 NAS](../04-self-hosting-and-ops/docker-and-nas.md)。
- 不支持 Container Manager 的机型（常见于 armv7 低端机型）使用 DSM root 安装包。登录 NAS 后执行：

  ```sh
  tar xzf MobiHop-<版本>-dsm-<架构>.tar.gz
  cd MobiHop-<版本>-dsm-<架构>
  sudo sh install.sh
  ```

  安装后访问 `http://<NAS-IP>:19900/`（Token 位于 `/volume1/mobihop/data/mhop-rpc.token`），或编辑 `/volume1/mobihop/node.toml` 配置组网，然后执行 `sudo sh /usr/local/etc/rc.d/mobihop.sh restart`。完整步骤、文件路径、服务控制与 Seed/WSS 组网示例见 [Docker 与 NAS](../04-self-hosting-and-ops/docker-and-nas.md)。

## 预期结果与验证

```bash
mobihop --version
mobihop --help
```

能打印版本号和命令列表即可。首次启动节点前，请确认 TUN 权限；Linux 可检查 `ls -l /dev/net/tun`，Windows 确认安装目录存在 `wintun.dll`。

## 常见问题与安全提示

- **不要**把 `.local/`、`data_dir/` 中的身份私钥、`mhop-rpc.token` 或包含 PSK 的邀请链接提交到 Git 或贴进公开聊天。
- 端口：默认数据面 `52018/udp`；若启用本地控制台，`local_api_listen` 默认只绑定 `127.0.0.1:19900`。容器使用 host 网络时 `19900/tcp` 对所有网卡可见，请用防火墙限制来源。
- 安装后若提示缺少 TUN 或无法创建 `mobihop0`，先以管理员 / root 运行，再查阅 [常见故障排查](../05-security-and-reference/troubleshooting.md)。

---

**上一篇：** [产品介绍](introduction.md) · **返回：** [文档首页](../README.md) · **下一篇：** [快速开始 · 图形界面](quickstart-gui.md)